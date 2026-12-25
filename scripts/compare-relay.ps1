# Windows x64. Supply the local relay benchmark and unmodified release assets.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Driver,
    [Parameter(Mandatory)][string]$Assets,
    [ValidateRange(1, 100)][int]$Rounds = 4,
    [ValidateSet('0.1.0+3', '0.1.1+3')][string]$ConcordVersion = '0.1.0+3',
    [switch]$ConcordOnly,
    [switch]$Socks5Udp,
    [string]$UdpBaseline,
    [switch]$RouteRules,
    [switch]$TraceStages,
    [switch]$Record,
    [ValidateSet('1.19.35', '1.19.36')][string]$MihomoVersion = '1.19.35',
    [ValidateSet('1.14.10', '1.14.11')][string]$SingBoxVersion = '1.14.10',
    [ValidateSet('5.53.0')][string]$V2RayVersion,
    [switch]$AllTcpPeers
)

$ErrorActionPreference = 'Stop'
if ($TraceStages -and ($Record -or $Socks5Udp -or !($RouteRules -or $ConcordOnly))) {
    throw 'Use -TraceStages with -RouteRules or -ConcordOnly for a separate diagnostic run.'
}
if (($RouteRules -or $Record) -and ($Socks5Udp -or $ConcordOnly)) {
    throw 'Use -Record or -RouteRules separately from -Socks5Udp and -ConcordOnly.'
}
if ($UdpBaseline -and (!$Socks5Udp -or $ConcordOnly)) {
    throw 'Use -UdpBaseline with -Socks5Udp to compare two Corduit builds and Concord.'
}
if ($V2RayVersion -and ($UdpBaseline -or $ConcordOnly -or $Record)) {
    throw 'Use -V2RayVersion with the default TCP workload, -Socks5Udp, or -RouteRules.'
}
if ($AllTcpPeers -and (!$V2RayVersion -or $Socks5Udp -or $RouteRules)) {
    throw 'Use -AllTcpPeers with -V2RayVersion and the default TCP workload.'
}
if ($AllTcpPeers -and !$PSBoundParameters.ContainsKey('Rounds')) { $Rounds = 10 }
if ($UdpBaseline -and !$PSBoundParameters.ContainsKey('Rounds')) { $Rounds = 12 }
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

function Invoke-RelayTrial($Name, $Round, $Policy = '') {
    $dir = (New-Item -ItemType Directory -Path (Join-Path $root "$Round-$Name-$Policy")).FullName
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try { $port = $listener.LocalEndpoint.Port } finally { $listener.Stop() }
    $arguments = switch ($Name) {
        'corduit' { "--serve $port" }
        'baseline' { "--serve $port" }
        'concord' { 'run -c bench.yaml -d .' }
        'mihomo' { '-d . -f bench.yaml' }
        'sing-box' { 'run -c bench.json' }
        'v2ray' { 'run -c bench.json' }
    }
    if ($RouteRules -and $Name -eq 'corduit') {
        $arguments += " $Policy"
    } elseif ($Name -in 'concord','mihomo') {
        $mode = 'direct'
        $routing = 'rules: ["MATCH,DIRECT"]'
        if ($RouteRules) {
            $mode = 'rule'
            $rule = if ($Policy -eq 'script') { 'SCRIPT,select,DIRECT' } else { 'IP-CIDR,127.0.0.1/32,DIRECT,no-resolve' }
            $resources = (New-Item -ItemType Directory -Path (Join-Path $dir 'mitm\resources') -Force).FullName
            '$done({matched: $request.hostname === "127.0.0.1"})' | Set-Content -LiteralPath (Join-Path $resources 'select.js') -Encoding ascii
            $routing = @"
mitm:
  enable: true
  script:
    - select = type=rule,script-path=select.js
rules: ["$rule", "MATCH,REJECT"]
"@
        }
        @"
socks-port: $port
allow-lan: false
bind-address: 127.0.0.1
mode: $mode
log-level: warning
ipv6: false
dns: {enable: false}
tun: {enable: false, auto-route: false}
geo-auto-update: false
$routing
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
    } elseif ($Name -eq 'v2ray') {
        $extraOutbound = ''
        $routing = ''
        if ($RouteRules) {
            $extraOutbound = ',{"protocol":"blackhole","tag":"reject"}'
            $routing = @"
  ,"routing": {"domainStrategy":"AsIs","rules":[
    {"type":"field","ip":["127.0.0.1/32"],"outboundTag":"direct"},
    {"type":"field","network":"tcp,udp","outboundTag":"reject"}
  ]}
"@
        }
        @"
{
  "log": {"loglevel":"warning"},
  "inbounds": [{"protocol":"socks","listen":"127.0.0.1","port":$port,
                  "settings":{"auth":"noauth","udp":true,"ip":"127.0.0.1"}}],
  "outbounds": [{"protocol":"freedom","tag":"direct"}$extraOutbound]$routing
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
        $driverArgs = if ($RouteRules) { '--route-rules' } elseif ($Socks5Udp) { '--socks5-udp' } else { '' }
        if ($TraceStages) { $driverArgs = "$driverArgs --trace-stages".Trim() }
        $load = New-RelayCommand (Join-Path $root 'corduit.exe') $driverArgs $clientDir
        $load.EnvironmentVariables['CORDUIT_BENCH_PROXY'] = "127.0.0.1:$port"
        $load.EnvironmentVariables['CORDUIT_BENCH_PID'] = [string]$proxy.Id
        $load.RedirectStandardOutput = $true
        $client = [Diagnostics.Process]::Start($load)
        try {
            if (!$client.WaitForExit(60000)) { throw "$Name driver timeout" }
            $line = $client.StandardOutput.ReadToEnd().Trim()
            $complete = if ($RouteRules) {
                $line -match '^warmup=32 echoes=256 rejected=1 .*connect_p99_us='
            } elseif ($Socks5Udp) {
                $line -match 'requests=4096 replies=8192 .*batch_p99_us='
            } else {
                $line -match 'rtt_p99_us=' -and $line -match 'parallel_MiB_s='
            }
            if ($TraceStages) {
                $marker = if ($RouteRules) { ' max_close_ns=' } else { 'stream_7_ns=' }
                if (!$line.Contains($marker)) { throw 'Driver did not report the requested stages.' }
            }
            if ($client.ExitCode -ne 0 -or $proxy.HasExited -or !$complete) {
                throw "Round $Round $Name trial failed $line"
            }
            if ($RouteRules) { $line = "policy=$Policy $line" }
            "round=$Round name=$Name $line"
        } finally {
            if (!$client.HasExited) { $client.Kill(); $client.WaitForExit() }
            $client.Dispose()
        }
    } finally {
        $proxy.StandardInput.Close()
        if ($Name -in 'corduit','baseline') { [void]$proxy.WaitForExit(2000) }
        if (!$proxy.HasExited) { $proxy.Kill(); $proxy.WaitForExit() }
        $proxy.Dispose()
    }
}

$root = (New-Item -ItemType Directory -Path (Join-Path $PSScriptRoot "..\target\relay-$([guid]::NewGuid())")).FullName
try {
    $acl = Get-Acl -LiteralPath $root
    $acl.SetAccessRuleProtection($true, $false)
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $root -AclObject $acl
    Copy-Item -LiteralPath $Driver -Destination (Join-Path $root 'corduit.exe')
    if ($V2RayVersion) {
        Expand-ReleaseExe 'v2ray-windows-64.zip' `
            '46ee170d031ea3be79cc583e61e6335a612e4c87925deed2a7179b0a5fb79f60' `
            'v2ray.exe' (Join-Path $root 'v2ray.exe')
        "Corduit server and shared client driver SHA-256: $((Get-FileHash (Join-Path $root 'corduit.exe')).Hash.ToLowerInvariant())"
        "V2Ray v$V2RayVersion SHA-256: $((Get-FileHash (Join-Path $root 'v2ray.exe')).Hash.ToLowerInvariant())"
        if (!$AllTcpPeers) {
            $pair = 'corduit','v2ray'
            for ($round = 1; $round -le $Rounds; $round++) {
                Invoke-RelayTrial $pair[($round - 1) % 2] $round 'native'
                Invoke-RelayTrial $pair[$round % 2] $round 'native'
            }
            return
        }
    }
    $concordDigest = @{
        '0.1.0+3' = '6ddccdbb94b4fb5de537ea2f649142a4fca306826711729fd099ef42cbb94d42'
        '0.1.1+3' = 'f1f4bdc92fa0b06cf4cd639998fe8493a400c2288c431529c981d642d58d674b'
    }[$ConcordVersion]
    $concordAsset = "concord-v$($ConcordVersion.Replace('+', '.'))-x86_64-pc-windows-msvc.exe"
    Copy-Item -LiteralPath (Join-Path $Assets $concordAsset) -Destination (Join-Path $root 'concord.exe')
    Assert-ReleaseHash (Join-Path $root 'concord.exe') $concordDigest
    if ($UdpBaseline) {
        # All three proxies use the current driver. Balance every permutation over six rounds.
        $previous = Join-Path $root 'baseline.exe'
        Copy-Item -LiteralPath $UdpBaseline -Destination $previous
        $currentHash = (Get-FileHash -LiteralPath (Join-Path $root 'corduit.exe')).Hash.ToLowerInvariant()
        $baselineHash = (Get-FileHash -LiteralPath $previous).Hash.ToLowerInvariant()
        if ($currentHash -eq $baselineHash) { throw 'UDP baseline and current build are identical' }
        $order = 'baseline corduit concord','corduit concord baseline','concord baseline corduit',
                 'concord corduit baseline','baseline concord corduit','corduit baseline concord'
        $samples = @(for ($round = 1; $round -le $Rounds; $round++) {
            foreach ($name in $order[($round - 1) % $order.Count].Split(' ')) {
                "protocol=udp $(Invoke-RelayTrial $name $round)"
            }
        })
        if ($samples.Count -ne 3 * $Rounds) { throw 'Incomplete UDP measurements' }
        "Corduit server and shared client driver SHA-256: $currentHash"
        "Corduit baseline SHA-256: $baselineHash"
        "Concord v$ConcordVersion SHA-256: $concordDigest"
        $samples
        return
    }
    if ($Record) {
        # Emit a self-contained log only after every workload has succeeded.
        $trial = @{Driver=(Join-Path $root 'corduit.exe'); Assets=$Assets; ConcordVersion=$ConcordVersion; Rounds=$Rounds}
        $samples = @(
            & $PSCommandPath @trial -Socks5Udp | ForEach-Object { "protocol=udp $_" }
            & $PSCommandPath @trial -ConcordOnly | ForEach-Object { "protocol=tcp $_" }
            if ($RouteRules) {
                & $PSCommandPath @trial -RouteRules | ForEach-Object { "protocol=route $_" }
            }
        )
        $perRound = if ($RouteRules) { 8 } else { 4 }
        if ($samples.Count -ne $perRound * $Rounds) { throw 'Incomplete relay measurements' }
        "Corduit server and shared client driver SHA-256: $((Get-FileHash $trial.Driver).Hash.ToLowerInvariant())"
        "Concord v$ConcordVersion SHA-256: $concordDigest"
        $samples
        return
    }
    if ($RouteRules) {
        # Balance positions and immediate predecessors every four rounds.
        $cases = 'corduit native','corduit script','concord native','concord script'
        for ($round = 1; $round -le $Rounds; $round++) {
            foreach ($offset in 0,1,3,2) {
                $name, $policy = $cases[($round - 1 + $offset) % 4].Split(' ')
                Invoke-RelayTrial $name $round $policy
            }
        }
        return
    }
    if ($ConcordOnly -or $Socks5Udp) {
        $pair = 'corduit','concord'
        for ($round = 1; $round -le $Rounds; $round++) {
            Invoke-RelayTrial $pair[($round - 1) % 2] $round
            Invoke-RelayTrial $pair[$round % 2] $round
        }
        return
    }

    $mihomo = @{
        '1.19.35' = @('802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18',
                      'ae3ac5ffb692123e0ab06a0a2620a73381d945a5222ed9c3a843038e0c203db0')
        '1.19.36' = @('be7d4d65be38412824e1e2b0a416ca05ddacaaf74153756b4f0b7285c678cde7',
                      'f57bb7a7989c0a47aa48d397d0a7bd389e04780a1d2021afb34ad84da851d9aa')
    }[$MihomoVersion]
    $singBox = @{
        '1.14.10' = @('d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77',
                      '60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663')
        '1.14.11' = @('8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405',
                      '221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6')
    }[$SingBoxVersion]
    Expand-ReleaseExe "mihomo-windows-amd64-v$MihomoVersion.zip" $mihomo[0] `
        'mihomo-windows-amd64.exe' (Join-Path $root 'mihomo.exe')
    $singBoxArchive = "sing-box-$SingBoxVersion-windows-amd64"
    Expand-ReleaseExe "$singBoxArchive.zip" $singBox[0] `
        "$singBoxArchive/sing-box.exe" (Join-Path $root 'sing-box.exe')
    Assert-ReleaseHash (Join-Path $root 'mihomo.exe') $mihomo[1]
    Assert-ReleaseHash (Join-Path $root 'sing-box.exe') $singBox[1]

    $engines = 'corduit','concord','mihomo','sing-box'
    if ($AllTcpPeers) {
        "Concord v$ConcordVersion SHA-256: $concordDigest"
        "mihomo v$MihomoVersion SHA-256: $($mihomo[1])"
        "sing-box v$SingBoxVersion SHA-256: $($singBox[1])"
        $engines += 'v2ray'
    }
    for ($round = 1; $round -le $Rounds; $round++) {
        # For five engines, reversing the second block balances immediate predecessors.
        $offsets = if (!$AllTcpPeers) { 0,1,3,2 }
            elseif (($round - 1) % 10 -lt 5) { 0,1,4,2,3 }
            else { 3,2,4,1,0 }
        foreach ($offset in $offsets) {
            Invoke-RelayTrial $engines[($round - 1 + $offset) % $engines.Count] $round
        }
    }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
