# Build the optional ALE PID callout in a WDK developer environment.
[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')][string]$Architecture = 'x64',
    [string]$Version = '10.0.26100.0',
    [string]$Sdk = "${env:ProgramFiles(x86)}\Windows Kits\10",
    [string]$Wdk = $Sdk,
    [string]$Output = "$PSScriptRoot\..\..\..\target\wfp",
    [switch]$Package,
    [switch]$Submission,
    [ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$SigningThumbprint,
    [string]$InfVerif,
    [string]$Inf2Cat
)

$ErrorActionPreference = 'Stop'
if ($SigningThumbprint -and !$Submission) { throw '-SigningThumbprint requires -Submission.' }
$arch = if ($Architecture -eq 'x64') { 'AMD64' } else { 'ARM64' }
$include = Join-Path $Wdk "Include\$Version\km"
$shared = Join-Path $Sdk "Include\$Version\shared"
$library = Join-Path $Wdk "Lib\$Version\km\$Architecture"
$directory = [IO.Directory]::CreateDirectory((Join-Path $Output $Architecture)).FullName
$source = Join-Path $PSScriptRoot 'corduit_pid.c'
$object = Join-Path ([IO.Directory]::CreateDirectory((Join-Path $Output 'obj')).FullName) "corduit_pid-$Architecture.obj"
$driver = Join-Path $directory 'corduit_pid.sys'
$symbols = Join-Path $directory 'corduit_pid.pdb'
$inf = Join-Path $PSScriptRoot 'corduit_pid.inf'
$catalog = Join-Path $directory 'corduit_pid.cat'
if (Test-Path -LiteralPath $catalog) {
    throw 'The output already contains a catalog. Choose a fresh -Output to preserve the existing package.'
}
foreach ($file in "$include\fwpsk.h", "$shared\ntdef.h", "$library\fwpkclnt.lib") {
    if (!(Test-Path -LiteralPath $file)) { throw "Missing SDK or WDK file $file" }
}
& clang-cl "--target=$($Architecture.Replace('x64', 'x86_64').Replace('arm64', 'aarch64'))-pc-windows-msvc" `
    /c /O2 /Z7 /Brepro /W4 /WX /kernel /GS /Zl /guard:cf "/D_${arch}_" /D_KERNEL_MODE `
    /DNTDDI_VERSION=0x0A000008 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 `
    "/imsvc$include" "/imsvc$include\crt" "/imsvc$shared" "/imsvc$Sdk\Include\$Version\ucrt" `
    "/Fo$object" $source
if ($LASTEXITCODE) { throw "Driver compilation failed ($LASTEXITCODE)" }
& lld-link /driver /subsystem:native "/machine:$Architecture" /entry:GsDriverEntry /nodefaultlib `
    /dynamicbase /nxcompat /integritycheck /guard:cf /opt:ref /opt:icf /release `
    /debug:full /Brepro "/pdb:$symbols" /pdbaltpath:corduit_pid.pdb `
    "/out:$driver" "/libpath:$library" $object ntoskrnl.lib fwpkclnt.lib BufferOverflowFastFailK.lib
if ($LASTEXITCODE) { throw "Driver link failed ($LASTEXITCODE)" }
Copy-Item -LiteralPath $inf -Destination $directory -Force
if ($Package -or $Submission) {
    $hostArch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
    if (!$InfVerif) { $InfVerif = Join-Path $Wdk "Tools\$Version\$hostArch\infverif.exe" }
    if (!$Inf2Cat) { $Inf2Cat = Join-Path $Wdk "bin\$Version\x86\Inf2Cat.exe" }
    $id = if ($Architecture -eq 'x64') { '10_GE_X64' } else { '10_GE_ARM64' }
    & $InfVerif /w (Join-Path $directory 'corduit_pid.inf')
    if ($LASTEXITCODE) { throw "InfVerif failed ($LASTEXITCODE)" }
    & $Inf2Cat "/driver:$directory" "/os:$id"
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath $catalog -PathType Leaf)) {
        throw "Inf2Cat failed ($LASTEXITCODE)"
    }
    Write-Host "Unsigned catalog generated for $Architecture."
    Get-FileHash -LiteralPath $catalog -Algorithm SHA256
}
Get-FileHash -LiteralPath $driver -Algorithm SHA256
if ($Submission) {
    # Hardware dashboard submissions require one driver directory per CAB.
    # Keep the manifest and MakeCab reports outside the driver package.
    $staging = [IO.Directory]::CreateDirectory((Join-Path $Output "submission\$Architecture")).FullName
    $cab = Join-Path $staging "corduit_pid-$Architecture.cab"
    if (Test-Path -LiteralPath $cab) { throw 'A submission already exists in this output.' }
    Push-Location $staging
    try {
        $directives = @(
            '.OPTION EXPLICIT', '.Set Cabinet=ON', '.Set Compress=ON', '.Set CompressionType=MSZIP',
            '.Set MaxDiskSize=0', ".Set CabinetNameTemplate=corduit_pid-$Architecture.cab",
            '.Set DiskDirectory1=.', ('.Set DestinationDir='+$Architecture)
        )
        foreach ($ext in 'inf','sys','cat','pdb') { $directives += '"..\..\'+$Architecture+'\corduit_pid.'+$ext+'"' }
        Set-Content -LiteralPath 'package.ddf' -Value $directives -Encoding ascii
        & "$env:WINDIR\System32\makecab.exe" /F package.ddf
        if ($LASTEXITCODE -or !(Test-Path -LiteralPath $cab -PathType Leaf)) { throw 'MakeCab failed.' }
        if ($SigningThumbprint) {
            $sign = Join-Path $Sdk "bin\$Version\$hostArch\signtool.exe"
            & $sign sign /sha1 $SigningThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $cab
            if ($LASTEXITCODE) { throw "Submission signing failed ($LASTEXITCODE)" }
            & $sign verify /pa /tw $cab
            if ($LASTEXITCODE) { throw "Submission verification failed ($LASTEXITCODE)" }
        }
        Get-FileHash -LiteralPath $cab -Algorithm SHA256
    } finally { Pop-Location }
}
