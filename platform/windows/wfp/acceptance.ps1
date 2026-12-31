# Run from a trusted checkout. Build once before requesting elevation and
# check the test binary's digest again in the elevated shell.
[CmdletBinding()]
param(
    [ValidateSet('Inspect','Verify','Install','Test')][string]$Action = 'Inspect',
    [string]$Package,
    [string]$Sdk = "${env:ProgramFiles(x86)}\Windows Kits\10",
    [string]$Version = '10.0.26100.0',
    [ValidateSet('x64','arm64')][string]$Architecture,
    [switch]$Elevate,
    [switch]$IncludePid,
    [string]$TestBinary,
    [string]$TestDigest,
    [ValidatePattern('^[0-9a-f]{32}$')][string]$ResultPipe
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path "$PSScriptRoot/../../..").Path
$native = if (($env:PROCESSOR_ARCHITEW6432 + $env:PROCESSOR_ARCHITECTURE) -match 'ARM64') { 'arm64' } else { 'x64' }
if (!$Architecture) { $Architecture = $native }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$service = 'CorduitPid'
$bfe = Get-Service -Name BFE
$pidDriver = [ServiceProcess.ServiceController]::GetDevices() | Where-Object ServiceName -eq $service
$loaded = $null -ne $pidDriver -and $pidDriver.Status -eq 'Running'
if ($Action -eq 'Inspect') {
    $certificates = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object {
        $_.HasPrivateKey -and $_.NotBefore -le (Get-Date) -and $_.NotAfter -gt (Get-Date)
    })
    [pscustomobject]@{
        NativeArchitecture=$native; Elevated=$admin; BFE=$bfe.Status.ToString()
        PidDriver=if ($pidDriver) { $pidDriver.Status.ToString() } else { 'Missing' }
        CanRequestElevation=(!$admin -and [Environment]::UserInteractive)
        SubmissionSignerCandidates=$certificates.Count
    }
    return
}
if ($Action -eq 'Verify' -or $Action -eq 'Install') {
    if (!$Package) { throw 'Supply -Package with the returned Microsoft-signed package directory.' }
    $packageRoot = (Resolve-Path -LiteralPath $Package).Path
    $inf = Join-Path $packageRoot 'corduit_pid.inf'
    $sys = Join-Path $packageRoot 'corduit_pid.sys'
    $cat = Join-Path $packageRoot 'corduit_pid.cat'
    foreach ($item in $sys,$cat,$inf) {
        $file = Get-Item -LiteralPath $item
        if ($file.PSIsContainer -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Expected a regular file: $item"
        }
    }
    if ((Get-FileHash -LiteralPath $inf).Hash -ne (Get-FileHash "$PSScriptRoot/corduit_pid.inf").Hash) {
        throw 'Unexpected service INF. Use the matching source release.'
    }
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($sys))
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw 'Invalid DOS header' }
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadUInt32()
        $machine = if ($Architecture -eq 'x64') { 0x8664 } else { 0xaa64 }
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $machine) {
            throw "Incorrect PID driver architecture for $Architecture"
        }
    } finally { $reader.Dispose() }
    $tool = Join-Path $Sdk "bin\$Version\$native\signtool.exe"
    $signature = Get-AuthenticodeSignature -LiteralPath $cat
    if ($signature.Status -ne 'Valid') { throw "Untrusted driver catalog ($($signature.Status)). Supply a Microsoft-signed return package." }
    & $tool verify /kp /v $cat
    if ($LASTEXITCODE) { throw "Kernel catalog signature check failed ($LASTEXITCODE)" }
    foreach ($member in $inf,$sys) {
        & $tool verify /kp /v /c $cat $member
        if ($LASTEXITCODE) { throw "Kernel catalog check failed for $member ($LASTEXITCODE)" }
    }
    Get-FileHash -LiteralPath $inf,$sys,$cat -Algorithm SHA256
    if ($Action -eq 'Verify') { return }
    if (!$admin -or $Architecture -ne $native -or ![Environment]::Is64BitProcess) { throw 'Install requires an elevated native-architecture host.' }
    if ($bfe.Status -ne 'Running') { throw 'Base Filtering Engine is stopped.' }
    if ($loaded) { throw 'Stop active PID policies and the current service before upgrading.' }
    # A primitive driver has DefaultInstall sections and no matching PnP device.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CorduitSetup {
    [DllImport("newdev.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern bool DiInstallDriverW(IntPtr hwnd, string inf, uint flags, out bool restart);
}
'@
    $restart = $false
    if (![CorduitSetup]::DiInstallDriverW([IntPtr]::Zero, $inf, 0, [ref]$restart)) {
        throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
    if ($restart) { throw 'SetupAPI requires a reboot before the PID service can start.' }
    $driver = [ServiceProcess.ServiceController]::new($service)
    try {
        if ($driver.Status -ne 'Running') { $driver.Start() }
        $driver.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    } finally { $driver.Dispose() }
    return
}

if (!$TestBinary) {
    Push-Location $root
    try {
        $artifacts = & cargo test --locked --lib --all-features --no-run --message-format=json
        if ($LASTEXITCODE) { throw "Test build failed ($LASTEXITCODE)" }
        $bins = @($artifacts | ForEach-Object { ConvertFrom-Json -InputObject $_ } | Where-Object {
            $_.reason -eq 'compiler-artifact' -and $_.executable -and $_.profile.test -and $_.target.src_path -eq (Join-Path $root 'src\lib.rs')
        })
        if ($bins.Count -ne 1) { throw 'Expected one Corduit library test executable.' }
        $TestBinary = $bins[0].executable
        $TestDigest = (Get-FileHash -LiteralPath $TestBinary).Hash
    } finally { Pop-Location }
}
if (!$admin -and $Elevate) {
    # RunAs starts a new console. Send the test transcript back over a one-way
    # local pipe so the caller sees the exact failing operation and exit code.
    $name = [Guid]::NewGuid().ToString('N')
    $pipe = [IO.Pipes.NamedPipeServerStream]::new($name, 'In', 1, 'Byte', 'Asynchronous')
    try {
        $connected = $pipe.BeginWaitForConnection($null, $null)
        $argsForAdmin = @('-NoProfile','-ExecutionPolicy','RemoteSigned','-File',('"'+$PSCommandPath+'"'),'-Action','Test','-TestBinary',('"'+$TestBinary+'"'),'-TestDigest',$TestDigest,'-ResultPipe',$name)
        if ($IncludePid) { $argsForAdmin += '-IncludePid' }
        $run = Start-Process (Get-Process -Id $PID).Path -Verb RunAs -ArgumentList $argsForAdmin -PassThru
        if (!$connected.AsyncWaitHandle.WaitOne(15000)) { throw 'The RunAs process did not open the acceptance transcript. Check UAC and PowerShell policy.' }
        $pipe.EndWaitForConnection($connected)
        $logReader = [IO.StreamReader]::new($pipe)
        try { while ($null -ne ($line = $logReader.ReadLine())) { $line } } finally { $logReader.Dispose() }
        $run.WaitForExit()
        if ($run.ExitCode) { throw "Elevated acceptance exited with $($run.ExitCode)." }
    } finally { $pipe.Dispose() }
    return
}
if ($ResultPipe) {
    $sender = [IO.Pipes.NamedPipeClientStream]::new('.', $ResultPipe, 'Out')
    $sender.Connect(5000)
    $writer = [IO.StreamWriter]::new($sender)
    $writer.AutoFlush = $true
    [Console]::SetOut($writer)
    [Console]::SetError($writer)
    if (!$admin) { throw 'RunAs did not supply an elevated token.' }
}
if (!$admin) { Write-Warning 'Using the current standard token. Use -Elevate for administrator acceptance.' }
if ($bfe.Status -ne 'Running') { throw 'Base Filtering Engine is stopped.' }
if ($TestDigest -notmatch '^[0-9A-Fa-f]{64}$' -or (Get-FileHash -LiteralPath $TestBinary).Hash -ne $TestDigest) {
    throw 'The test executable changed after compilation.'
}
$cases = @(
    'wintun::verification::live_adapter_round_trip',
    'netstack::windows_route::adapter::integration::wintun_egress_and_restoration',
    'netstack::wfp::tests::dynamic_session_installs_and_removes_only_its_own_filters'
)
if ($IncludePid) { $cases += 'netstack::wfp::tests::pid_redirect_recovers_the_original_dual_stack_destination' }
if ($IncludePid -and !$loaded) { [Console]::WriteLine('PID service unavailable. The fourth test requires the Microsoft-signed driver.') }
$failed = @()
[Console]::WriteLine("Elevated=$admin BFE=$($bfe.Status) CorduitPid=$loaded")
$previousGuard = $env:CORDUIT_TEST_PID_GUARD
try {
    $env:CORDUIT_TEST_PID_GUARD = if ($IncludePid -and $loaded) { '1' } else { $null }
    foreach ($case in $cases) {
        [Console]::WriteLine("Running $case")
        $log = & $TestBinary --ignored --exact $case --color=never --show-output --test-threads=1
        $rc = $LASTEXITCODE
        foreach ($line in $log) { [Console]::WriteLine($line) }
        if ($rc -or !($log -match '^test result: ok\. 1 passed;')) { $failed += $case }
    }
} finally { $env:CORDUIT_TEST_PID_GUARD = $previousGuard }
if ($failed.Count) { throw "Failed Windows tests: $($failed -join ', ')" }
