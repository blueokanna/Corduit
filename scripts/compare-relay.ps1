# Windows x64. Supply the local relay benchmark and unmodified release assets.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Driver,
    [Parameter(Mandatory)][string]$Assets,
    [ValidateRange(1, 100)][int]$Rounds = 4,
    [ValidateSet('0.1.0+3', '0.1.1+3')][string]$ConcordVersion = '0.1.0+3',
    [switch]$ConcordOnly,
    [switch]$Socks5Udp
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Assert-ReleaseHash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) {
        throw "SHA256 mismatch for $Path"
    }
}

function Expand-ReleaseExe($Archive, $Digest, $Entry, $OutputPath) {
    $path = Join-Path $Assets $Archive
    Assert-ReleaseHash $path $Digest
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $path).Path)
    try {
        [IO.Compression.ZipFileExtensions]::ExtractToFile($zip.GetEntry($Entry), $OutputPath)
    } finally {
        $zip.Dispose()
    }
}

function New-RelayCommand($File, $Arguments, $Directory) {
    $info = [Diagnostics.ProcessStartInfo]::new($File, $Arguments)
    $info.UseShellExecute = $false
    $info.WorkingDirectory = $Directory
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['PATH'] = [Environment]::SystemDirectory
    foreach ($key in 'USERPROFILE','HOME','APPDATA','LOCALAPPDATA','TEMP','TMP','XDG_CONFIG_HOME') {
        $info.EnvironmentVariables[$key] = $Directory
    }
    return $info
}

function Invoke-RelayTrial($Name, $Round) {
    $dir = (New-Item -ItemType Directory -Path (Join-Path $root "$Round-$Name")).FullName
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { $port = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
    $arguments = switch ($Name) {
        'corduit' { "--serve $port" }
        'concord' { 'run -c bench.yaml -d .' }
        'mihomo' { '-d . -f bench.yaml' }
        'sing-box' { 'run -c bench.json' }
    }
    if ($Name -in 'concord','mihomo') {
        @"
socks-port: $port
allow-lan: false
bind-address: 127.0.0.1
mode: direct
log-level: warning
ipv6: false
dns: {enable: false}
tun: {enable: false, auto-route: false}
geo-auto-update: false
rules: ["MATCH,DIRECT"]
"@ | Set-Content -LiteralPath (Join-Path $dir 'bench.yaml') -Encoding ascii
    } elseif ($Name -eq 'sing-box') {
        @"
{
  "log": {"level":"warn"},
  "inbounds": [{"type":"socks","listen":"127.0.0.1","listen_port":$port}],
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {"final":"direct"}
}
"@ | Set-Content -LiteralPath (Join-Path $dir 'bench.json') -Encoding ascii
    }
    $info = New-RelayCommand (Join-Path $root "$Name.exe") $arguments $dir
    $info.RedirectStandardInput = $true
    $proxy = [Diagnostics.Process]::Start($info)
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            if ($proxy.HasExited) {
                throw "Round $Round $Name exited during startup with code $($proxy.ExitCode)"
            }
            if ($timer.Elapsed.TotalSeconds -gt 10) {
                throw "Round $Round $Name did not accept connections on 127.0.0.1:$port within 10 seconds"
            }
            $socket = [Net.Sockets.TcpClient]::new()
            try { $socket.Connect([Net.IPAddress]::Loopback, $port); break }
            catch [Net.Sockets.SocketException] { Start-Sleep -Milliseconds 25 }
            finally { $socket.Dispose() }
        }
        $tcp = @(Get-NetTCPConnection -State Listen -OwningProcess $proxy.Id)
        $udp = @(Get-NetUDPEndpoint -OwningProcess $proxy.Id -ErrorAction SilentlyContinue)
        if ('127.0.0.1' -notin $tcp.LocalAddress) { throw "$Name missing IPv4 listener" }
        foreach ($endpoint in $tcp + $udp) {
            if ($endpoint.LocalPort -ne $port -or ![Net.IPAddress]::IsLoopback($endpoint.LocalAddress)) {
                throw "$Name unexpected listener $($endpoint.LocalAddress) $($endpoint.LocalPort)"
            }
        }
        $clientDir = (New-Item -ItemType Directory -Path (Join-Path $dir 'driver')).FullName
        $driverArgs = if ($Socks5Udp) { '--socks5-udp' } else { '' }
        $load = New-RelayCommand (Join-Path $root 'corduit.exe') $driverArgs $clientDir
        $load.EnvironmentVariables['CORDUIT_BENCH_PROXY'] = "127.0.0.1:$port"
        $load.EnvironmentVariables['CORDUIT_BENCH_PID'] = [string]$proxy.Id
        $load.RedirectStandardOutput = $true
        $client = [Diagnostics.Process]::Start($load)
        try {
            if (!$client.WaitForExit(60000)) { throw "$Name driver timeout" }
            $line = $client.StandardOutput.ReadToEnd().Trim()
            $complete = if ($Socks5Udp) {
                $line -match 'requests=4096 replies=8192 .*batch_p99_us='
            } else {
                $line -match 'rtt_p99_us=' -and $line -match 'parallel_MiB_s='
            }
            if ($client.ExitCode -ne 0 -or $proxy.HasExited -or !$complete) {
                throw "Round $Round $Name trial failed $line"
            }
            "round=$Round name=$Name $line"
        } finally {
            if (!$client.HasExited) { $client.Kill(); $client.WaitForExit() }
            $client.Dispose()
        }
    } finally {
        $proxy.StandardInput.Close()
        if ($Name -eq 'corduit') { [void]$proxy.WaitForExit(2000) }
        if (!$proxy.HasExited) { $proxy.Kill(); $proxy.WaitForExit() }
        $proxy.Dispose()
    }
}

$root = (New-Item -ItemType Directory -Path (Join-Path $PSScriptRoot "..\benches\.relay-$([guid]::NewGuid())")).FullName
try {
    $acl = Get-Acl -LiteralPath $root
    $acl.SetAccessRuleProtection($true, $false)
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $root -AclObject $acl
    Copy-Item -LiteralPath $Driver -Destination (Join-Path $root 'corduit.exe')
    $concordDigest = @{
        '0.1.0+3' = '6ddccdbb94b4fb5de537ea2f649142a4fca306826711729fd099ef42cbb94d42'
        '0.1.1+3' = 'f1f4bdc92fa0b06cf4cd639998fe8493a400c2288c431529c981d642d58d674b'
    }[$ConcordVersion]
    $concordAsset = "concord-v$($ConcordVersion.Replace('+', '.'))-x86_64-pc-windows-msvc.exe"
    Copy-Item -LiteralPath (Join-Path $Assets $concordAsset) -Destination (Join-Path $root 'concord.exe')
    Assert-ReleaseHash (Join-Path $root 'concord.exe') $concordDigest
    if ($ConcordOnly -or $Socks5Udp) {
        $pair = 'corduit','concord'
        for ($round = 1; $round -le $Rounds; $round++) {
            Invoke-RelayTrial $pair[($round - 1) % 2] $round
            Invoke-RelayTrial $pair[$round % 2] $round
        }
        return
    }

    Expand-ReleaseExe 'mihomo-windows-amd64-v1.19.35.zip' '802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18' `
        'mihomo-windows-amd64.exe' (Join-Path $root 'mihomo.exe')
    Expand-ReleaseExe 'sing-box-1.14.10-windows-amd64.zip' 'd7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77' `
        'sing-box-1.14.10-windows-amd64/sing-box.exe' (Join-Path $root 'sing-box.exe')
    Assert-ReleaseHash (Join-Path $root 'mihomo.exe') 'ae3ac5ffb692123e0ab06a0a2620a73381d945a5222ed9c3a843038e0c203db0'
    Assert-ReleaseHash (Join-Path $root 'sing-box.exe') '60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663'

    # Each engine occupies each position and follows each other engine once per block.
    $engines = 'corduit','concord','mihomo','sing-box'
    for ($round = 1; $round -le $Rounds; $round++) {
        foreach ($offset in 0,1,3,2) {
            Invoke-RelayTrial $engines[($round - 1 + $offset) % 4] $round
        }
    }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
