# Windows x64. Supply the local relay benchmark and unmodified release assets.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Driver,
    [Parameter(Mandatory)][string]$Assets,
    [ValidateRange(1, 100)][int]$Rounds = 4,
    [ValidateSet('0.1.0+3', '0.1.1+3')][string]$ConcordVersion = '0.1.0+3',
    [switch]$ConcordOnly,
    [switch]$Socks5Udp,
    [switch]$AllUdpPeers,
    [string]$UdpBaseline,
    [switch]$RouteRules,
    [switch]$TraceStages,
    [switch]$ReuseFirstTunnel,
    [switch]$FreshTransfers,
    [switch]$Record,
    [ValidateSet('1.19.35', '1.19.36')][string]$MihomoVersion = '1.19.35',
    [ValidateSet('1.14.10', '1.14.11')][string]$SingBoxVersion = '1.14.10',
    [ValidateSet('5.53.0')][string]$V2RayVersion,
    [switch]$AllTcpPeers,
    [string]$TcpBaseline,
    [switch]$TcpPair,
    [switch]$TcpRecovery,
    [string]$ProcessLog,
    [string]$StartProcessLog,
    [ValidateRange(0, 600)][int]$BuildWaitSeconds = 0,
    [string]$ShutdownLog,
    [switch]$ShadowsocksIdle,
    [string]$ShadowsocksBaseline,
    [ValidateSet('aes-128-gcm', '2022-blake3-aes-128-gcm')][string]$ShadowsocksMethod = 'aes-128-gcm',
    [long]$ProcessorMask = 0,
    [long]$DriverProcessorMask = 0
)

$ErrorActionPreference = 'Stop'
if (($StartProcessLog -and !$ProcessLog) -or ($BuildWaitSeconds -and !$StartProcessLog)) {
    throw 'Use -StartProcessLog with -ProcessLog to record both boundaries when waiting for build tools.'
}
if (($ProcessLog -or $ShutdownLog) -and ($Record -or $RouteRules -or ($Socks5Udp -and !$UdpBaseline) -or $ConcordOnly -or ($V2RayVersion -and !$AllTcpPeers))) {
    throw 'Use trial logs with the standard TCP, recovery, Shadowsocks idle or UDP baseline comparisons.'
}
if ($ReuseFirstTunnel -and ($Record -or $Socks5Udp -or $RouteRules -or $ShadowsocksIdle)) {
    throw 'Use -ReuseFirstTunnel with a standalone TCP workload.'
}
if ($FreshTransfers -and ($ReuseFirstTunnel -or $Record -or $Socks5Udp -or $RouteRules -or $ShadowsocksIdle -or $TcpRecovery)) {
    throw 'Use -FreshTransfers with a standalone TCP workload and separate connections for upload, download and duplex.'
}
if ($ShadowsocksBaseline -and !$ShadowsocksIdle) {
    throw 'Use -ShadowsocksBaseline with -ShadowsocksIdle.'
}
if ($PSBoundParameters.ContainsKey('ShadowsocksMethod') -and !$ShadowsocksIdle) {
    throw 'Use -ShadowsocksMethod with -ShadowsocksIdle.'
}
if ($ShadowsocksIdle -and ($RouteRules -or $Record -or $TraceStages -or $Socks5Udp -or $ConcordOnly -or $V2RayVersion)) {
    throw 'Run -ShadowsocksIdle separately from the other workloads.'
}
if ($TraceStages -and ($Record -or $Socks5Udp -or !($RouteRules -or $ConcordOnly -or $TcpPair))) {
    throw 'Use -TraceStages with -RouteRules, -TcpPair or -ConcordOnly for a separate diagnostic run.'
}
if (($RouteRules -or $Record) -and ($Socks5Udp -or $ConcordOnly)) {
    throw 'Use -Record or -RouteRules separately from -Socks5Udp and -ConcordOnly.'
}
if ($UdpBaseline -and (!$Socks5Udp -or $ConcordOnly)) {
    throw 'Use -UdpBaseline with -Socks5Udp to compare two Corduit builds and Concord.'
}
if ($AllUdpPeers -and (!$Socks5Udp -or $ConcordOnly -or $UdpBaseline -or $V2RayVersion)) {
    throw 'Use -AllUdpPeers with -Socks5Udp for Corduit, Concord, mihomo and sing-box.'
}
if ($V2RayVersion -and ($UdpBaseline -or $ConcordOnly -or $Record)) {
    throw 'Use -V2RayVersion with the default TCP workload, -Socks5Udp, or -RouteRules.'
}
if ($AllTcpPeers -and (!$V2RayVersion -or $Socks5Udp -or $RouteRules)) {
    throw 'Use -AllTcpPeers with -V2RayVersion and the default TCP workload.'
}
if ($TcpBaseline -and ($Socks5Udp -or $RouteRules -or $Record -or ($TraceStages -and !$TcpPair) -or $ConcordOnly -or $V2RayVersion -or $ShadowsocksIdle)) {
    throw 'Use -TcpBaseline with TCP throughput or recovery comparisons.'
}
if ($TcpPair -and (!$TcpBaseline -or $TcpRecovery -or $ReuseFirstTunnel)) {
    throw 'Use -TcpPair with -TcpBaseline and eight dedicated parallel download tunnels.'
}
if ($TcpRecovery -and ($ConcordOnly -or $Socks5Udp -or $RouteRules -or $Record -or $TraceStages -or $ReuseFirstTunnel -or $ShadowsocksIdle -or $V2RayVersion)) {
    throw 'Run -TcpRecovery with the standard peer set and optional -TcpBaseline.'
}
if ($TcpPair -and !$PSBoundParameters.ContainsKey('Rounds')) { $Rounds = 8 }
elseif (($AllTcpPeers -or $TcpBaseline) -and !$PSBoundParameters.ContainsKey('Rounds')) { $Rounds = 10 }
if ($UdpBaseline -and !$PSBoundParameters.ContainsKey('Rounds')) { $Rounds = 12 }
if ($ShadowsocksBaseline -and !$PSBoundParameters.ContainsKey('Rounds')) { $Rounds = 5 }
$ssPassword = if ($ShadowsocksMethod -eq 'aes-128-gcm') { 'corduit-bench-local' }
    else { 'AAECAwQFBgcICQoLDA0ODw==' }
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

function Start-RelayProcess($Command, [long]$Mask) {
    if (!$Mask) { return [Diagnostics.Process]::Start($Command) }
    # Apply the inherited mask before the child runtime starts its scheduler.
    $parent = [Diagnostics.Process]::GetCurrentProcess()
    $original = $parent.ProcessorAffinity
    try {
        $parent.ProcessorAffinity = [IntPtr]$Mask
        $child = [Diagnostics.Process]::Start($Command)
    } finally {
        $parent.ProcessorAffinity = $original
        $parent.Dispose()
    }
    return $child
}

function New-TrialLog([string]$Path) {
    $logPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $stream = [IO.File]::Open($logPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
        $writer.AutoFlush = $true
        return $writer
    } catch {
        $stream.Dispose()
        throw
    }
}

# Both samples are outside the timed interval. Only delay a trial before
# launch. Never skip, interrupt or replace a trial because of a build.
function Write-TrialProcessSample([int]$Round, [string]$Name, [switch]$BeforeLaunch) {
    $writer = if ($BeforeLaunch) { $startProcessWriter } else { $processWriter }
    if (!$writer) { return }
    $limit = if ($BeforeLaunch) { 1000 * $BuildWaitSeconds } else { 0 }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $compilerNames = 'cargo','rustc','clang','clang++','link','ld.lld','cl'
    while ($true) {
        $tools = @(Get-Process -Name ($compilerNames + 'qemu-system-x86_64') -ErrorAction SilentlyContinue)
        try {
            $remaining = $limit - $timer.ElapsedMilliseconds
            $building = $tools.Where({ $_.ProcessName -in $compilerNames }, 'First')
            if (!$building.Count -or $remaining -le 0) {
                $writer.WriteLine("$([DateTime]::Now.ToString('o')),$Round,$Name,$($tools.Count),$($tools.ProcessName -join ' ')")
                return
            }
            # A process can finish before the handle is opened. Take a new
            # snapshot after it exits, including any replacement compiler.
            try { [void]$building[0].WaitForExit([int]$remaining) }
            catch [System.InvalidOperationException] { continue }
            catch [System.ComponentModel.Win32Exception] {
                # Some process handles cannot be opened by a non-elevated user.
                # Keep the same time limit and retain the last observation.
                Start-Sleep -Milliseconds ([Math]::Min(100, [int]$remaining))
            }
        } finally {
            foreach ($tool in $tools) { $tool.Dispose() }
        }
    }
}

function Test-LoopbackUdpPort([Net.IPEndPoint]$Endpoint) {
    $socket = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetwork,
        [Net.Sockets.SocketType]::Dgram, [Net.Sockets.ProtocolType]::Udp)
    try {
        $socket.ExclusiveAddressUse = $true
        $socket.Bind($Endpoint)
        return $true
    } catch [Net.Sockets.SocketException] {
        if ($_.Exception.SocketErrorCode -in 'AddressAlreadyInUse','AccessDenied') { return $false }
        throw
    } finally {
        $socket.Dispose()
    }
}

function New-LoopbackPort {
    # SOCKS listeners can bind UDP on the same port even in a TCP workload.
    for ($attempt = 0; $attempt -lt 32; $attempt++) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
        try {
            $listener.ExclusiveAddressUse = $true
            $listener.Start()
            if (Test-LoopbackUdpPort $listener.LocalEndpoint) { return $listener.LocalEndpoint.Port }
        } finally {
            $listener.Stop()
        }
    }
    throw 'Could not select an IPv4 loopback port available for TCP and UDP'
}

function Wait-RelayPort($Proxy, $Name, $Port) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        if ($Proxy.HasExited) { throw "$Name exited during startup with code $($Proxy.ExitCode)" }
        if ($timer.Elapsed.TotalSeconds -gt 10) { throw "$Name did not listen on 127.0.0.1:$Port within 10 seconds" }
        $socket = [Net.Sockets.TcpClient]::new()
        try { $socket.Connect([Net.IPAddress]::Loopback, $Port); return }
        catch [Net.Sockets.SocketException] { Start-Sleep -Milliseconds 25 }
        finally { $socket.Dispose() }
    }
}

function Invoke-RelayTrial($Name, $Round, $Policy = '', [int]$BackendPort = 0) {
    $label = $Name
    if ($TcpPair) { $Name = @{reference='baseline'; candidate='corduit'}[$label] }
    $dir = (New-Item -ItemType Directory -Path (Join-Path $root "$Round-$Name-$Policy")).FullName
    $port = New-LoopbackPort
    $arguments = switch ($Name) {
        'corduit' { "--serve $port" }
        'baseline' { "--serve $port" }
        'concord' { 'run -c bench.yaml -d .' }
        'mihomo' { '-d . -f bench.yaml' }
        'sing-box' { 'run -c bench.json' }
        'v2ray' { 'run -c bench.json' }
    }
    if ($BackendPort -and $Name -in 'corduit','baseline') {
        $arguments = '--serve-profile bench.json'
        @"
{
  "general": {"mode":"rule","log_level":"warn"},
  "inbounds": [{"type":"socks5","tag":"bench","listen":"127.0.0.1","port":$port}],
  "outbounds": [{"type":"direct","tag":"DIRECT"},
                {"type":"shadowsocks","tag":"ss","server":"127.0.0.1","port":$BackendPort,
                 "cipher":"$ShadowsocksMethod","password":"$ssPassword","udp":false}],
  "rules": [{"type":"match","outbound":"ss"}]
}
"@ | Set-Content -LiteralPath (Join-Path $dir 'bench.json') -Encoding ascii
    } elseif ($RouteRules -and $Name -eq 'corduit') {
        $arguments += " $Policy"
    } elseif ($Name -in 'concord','mihomo') {
        $mode = 'direct'
        $routing = 'rules: ["MATCH,DIRECT"]'
        if ($BackendPort) {
            $mode = 'rule'
            $routing = @"
proxies:
  - {name: ss, type: ss, server: 127.0.0.1, port: $BackendPort, cipher: $ShadowsocksMethod, password: '$ssPassword', udp: false}
rules: ["MATCH,ss"]
"@
        }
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
        $outbound = if ($BackendPort) {
            '{"type":"shadowsocks","tag":"ss","server":"127.0.0.1","server_port":' + $BackendPort + ',"method":"' + $ShadowsocksMethod + '","password":"' + $ssPassword + '"}'
        } else { '{"type":"direct","tag":"direct"}' }
        $final = if ($BackendPort) { 'ss' } else { 'direct' }
        @"
{
  "log": {"level":"warn"},
  "inbounds": [{"type":"socks","listen":"127.0.0.1","listen_port":$port}],
  "outbounds": [$outbound],
  "route": {"final":"$final"}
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
    $collectIo = $TraceStages -and $TcpPair -and $Name -eq 'corduit'
    if ($collectIo) {
        $info.EnvironmentVariables['CORDUIT_RELAY_IO_STATS'] = '1'
        $info.RedirectStandardError = $true
    }
    $proxy = Start-RelayProcess $info $ProcessorMask
    $measured = $false
    try {
        if ($collectIo) { $ioOutput = $proxy.StandardError.ReadToEndAsync() }
        Wait-RelayPort $proxy "Round $Round $Name" $port
        if ($ProcessorMask -and $proxy.ProcessorAffinity.ToInt64() -ne $ProcessorMask) {
            throw "$Name did not inherit processor mask $ProcessorMask"
        }
        $tcp = @(Get-NetTCPConnection -State Listen -OwningProcess $proxy.Id)
        $udp = @(Get-NetUDPEndpoint -OwningProcess $proxy.Id -ErrorAction SilentlyContinue)
        if ('127.0.0.1' -notin $tcp.LocalAddress) { throw "$Name missing IPv4 listener" }
        foreach ($endpoint in $tcp) {
            if ($endpoint.LocalPort -ne $port -or ![Net.IPAddress]::IsLoopback($endpoint.LocalAddress)) {
                throw "$Name unexpected listener $($endpoint.LocalAddress) $($endpoint.LocalPort)"
            }
        }
        foreach ($endpoint in $udp) {
            # Corduit's accept loop has a self-connected loopback wake socket.
            if (![Net.IPAddress]::IsLoopback($endpoint.LocalAddress) -or
                ($endpoint.LocalPort -ne $port -and $Name -notin 'corduit','baseline')) {
                throw "$Name unexpected UDP endpoint $($endpoint.LocalAddress) $($endpoint.LocalPort)"
            }
        }
        $clientDir = (New-Item -ItemType Directory -Path (Join-Path $dir 'driver')).FullName
        $driverArgs = if ($BackendPort) { '--shadowsocks-idle' }
            elseif ($RouteRules) { '--route-rules' }
            elseif ($Socks5Udp) { '--socks5-udp' }
            elseif ($TcpRecovery) { '--tcp-recovery' }
            else { '' }
        if ($TraceStages) { $driverArgs = "$driverArgs --trace-stages".Trim() }
        if ($ReuseFirstTunnel) { $driverArgs = "$driverArgs --reuse-first-tunnel".Trim() }
        if ($FreshTransfers) { $driverArgs = "$driverArgs --fresh-transfers".Trim() }
        $load = New-RelayCommand (Join-Path $root 'corduit.exe') $driverArgs $clientDir
        $load.EnvironmentVariables['CORDUIT_BENCH_PROXY'] = "127.0.0.1:$port"
        $load.EnvironmentVariables['CORDUIT_BENCH_PID'] = [string]$proxy.Id
        $load.RedirectStandardOutput = $true
        $load.RedirectStandardError = $true
        $client = Start-RelayProcess $load $DriverProcessorMask
        try {
            if ($DriverProcessorMask -and $client.ProcessorAffinity.ToInt64() -ne $DriverProcessorMask) {
                throw "$Name driver did not inherit processor mask $DriverProcessorMask"
            }
            # Per-stream diagnostics can exceed the redirected pipe capacity.
            $output = $client.StandardOutput.ReadToEndAsync()
            $diagnostic = $client.StandardError.ReadToEndAsync()
            if (!$client.WaitForExit(60000)) { throw "$Name driver timeout after 60 seconds" }
            $line = $output.GetAwaiter().GetResult().Trim()
            if ($client.ExitCode -ne 0 -or $proxy.HasExited) {
                $detail = $diagnostic.GetAwaiter().GetResult().Trim()
                throw "Driver exit $($client.ExitCode), proxy exited $($proxy.HasExited). $line $detail"
            }
            $complete = if ($BackendPort) {
                $line -match '^verified_connections=400 destination=corduit-relay-bench\.invalid .*idle_threads_start=' -and
                    $line -match 'closed_private='
            } elseif ($RouteRules) {
                $line -match '^warmup=32 echoes=256 rejected=1 .*connect_p99_us='
            } elseif ($Socks5Udp) {
                $line -match 'requests=4096 replies=8192 .*batch_p99_us='
            } elseif ($TcpRecovery) {
                $line -match '^resets=32 recovered=32 half_closes=8 reply_bytes=16777216 reset_median_ns=[1-9][0-9]* reset_max_ns=[1-9][0-9]* reconnect_median_ns=[1-9][0-9]* reconnect_max_ns=[1-9][0-9]*$'
            } else {
                $line -match 'rtt_p99_us=' -and $line -match 'parallel_MiB_s='
            }
            if ($TraceStages) {
                $marker = if ($RouteRules) { ' max_close_ns=' } else { 'stream_7_ns=' }
                if (!$line.Contains($marker)) { throw 'Driver did not report the requested stages.' }
            }
            if (!$TcpRecovery -and ($TcpBaseline -or $ReuseFirstTunnel -or ($TraceStages -and !$RouteRules))) {
                $first = if ($ReuseFirstTunnel) { 0 } else { 1 }
                if (!$line.Contains("parallel_first=$first ") -or !$line.Contains('parallel_bytes=268435456 ') -or
                    $line -notmatch ' parallel_ns=[1-9][0-9]* ') {
                    throw 'Wrong TCP workload or stale driver. Rebuild the relay benchmark in a separate target directory.'
                }
            }
            if (!$complete) {
                $detail = $diagnostic.GetAwaiter().GetResult().Trim()
                throw "Round $Round $Name incomplete measurement $line $detail"
            }
            if ($RouteRules) { $line = "policy=$Policy $line" }
            $measured = $true
            "round=$Round name=$label $line"
        } finally {
            if (!$client.HasExited) { $client.Kill(); $client.WaitForExit() }
            $client.Dispose()
        }
    } finally {
        try {
            # Only the two Corduit builds implement the benchmark's stdin stop signal.
            $corduit = $Name -in 'corduit','baseline'
            $timer = if ($corduit -and $measured -and $shutdownWriter) { [Diagnostics.Stopwatch]::StartNew() }
            $proxy.StandardInput.Close()
            if ($corduit) {
                $exited = $proxy.WaitForExit(2000)
                if ($timer) {
                    $timer.Stop()
                    $code = if ($exited) { $proxy.ExitCode } else { 'timeout' }
                    $shutdownWriter.WriteLine("round=$Round name=$label elapsed_ns=$($timer.Elapsed.Ticks * 100) exit=$code")
                }
                if ($measured -and (!$exited -or $proxy.ExitCode -ne 0)) {
                    throw "Round $Round $Name did not shut down cleanly"
                }
                if ($measured -and $collectIo) {
                    $counters = @($ioOutput.GetAwaiter().GetResult() -split '\r?\n' | Where-Object { $_ -match '^relay_io=\{.*\}$' })
                    if ($counters.Count -ne 1) { throw "Round $Round missing relay I/O counters. Build the diagnostic driver with --features relay-diagnostics." }
                    "diagnostic=$Round name=$label $($counters[0])"
                }
            }
        } finally {
            if (!$proxy.HasExited) { $proxy.Kill(); $proxy.WaitForExit() }
            $proxy.Dispose()
        }
    }
}

function Invoke-ShadowsocksTrial($Name, $Round) {
    $dir = (New-Item -ItemType Directory -Path (Join-Path $root "$Round-$Name-peer")).FullName
    $port = New-LoopbackPort
    @"
{
  "log": {"level":"error"},
  "inbounds": [{"type":"shadowsocks","listen":"127.0.0.1","listen_port":$port,
                "method":"$ShadowsocksMethod","password":"$ssPassword","network":"tcp"}],
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {"rules":[{"domain":"corduit-relay-bench.invalid","action":"route",
                      "outbound":"direct","override_address":"127.0.0.1"},
                    {"action":"reject"}]}
}
"@ | Set-Content -LiteralPath (Join-Path $dir 'server.json') -Encoding ascii
    $peer = Start-RelayProcess (New-RelayCommand (Join-Path $root 'sing-box.exe') 'run -c server.json' $dir) $DriverProcessorMask
    try {
        Wait-RelayPort $peer 'Shadowsocks server' $port
        if ($DriverProcessorMask -and $peer.ProcessorAffinity.ToInt64() -ne $DriverProcessorMask) {
            throw "Shadowsocks server did not inherit processor mask $DriverProcessorMask"
        }
        Invoke-RelayTrial $Name $Round '' $port
        if ($peer.HasExited) { throw 'Shadowsocks server exited during measurement.' }
    } finally {
        if (!$peer.HasExited) { $peer.Kill(); $peer.WaitForExit() }
        $peer.Dispose()
    }
}

function Invoke-MeasuredTrial([string]$Name, [int]$Round) {
    Write-TrialProcessSample $Round $Name -BeforeLaunch
    try {
        # Publish one result only after the driver and proxy have both stopped.
        $trialResult = if ($ShadowsocksIdle) {
            Invoke-ShadowsocksTrial $Name $Round
        } else {
            Invoke-RelayTrial $Name $Round
        }
        $trialResult
    } catch {
        "round=$Round name=$Name failed=1 reason=$($_.Exception.Message -replace '\r?\n', ' ')"
        if (!$TcpRecovery) { throw }
        $script:failedRecoveryTrials++
    } finally {
        Write-TrialProcessSample $Round $Name
    }
}

$processWriter = $null
$startProcessWriter = $null
$shutdownWriter = $null
$root = (New-Item -ItemType Directory -Path (Join-Path $PSScriptRoot "..\target\relay-$([guid]::NewGuid())")).FullName
try {
    if ($FreshTransfers -and !$TcpPair) { 'tcp_mode=fresh' }
    if ($ProcessLog) { $processWriter = New-TrialLog $ProcessLog }
    if ($StartProcessLog) { $startProcessWriter = New-TrialLog $StartProcessLog }
    if ($ShutdownLog) { $shutdownWriter = New-TrialLog $ShutdownLog }
    $acl = Get-Acl -LiteralPath $root
    $acl.SetAccessRuleProtection($true, $false)
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $root -AclObject $acl
    $driverCopy = Join-Path $root 'corduit.exe'
    $driverDigest = (Get-FileHash -LiteralPath $Driver).Hash
    Copy-Item -LiteralPath $Driver -Destination $driverCopy
    Assert-ReleaseHash $driverCopy $driverDigest
    if ($TcpBaseline) {
        $baseline = Join-Path $root 'baseline.exe'
        $baselineDigest = (Get-FileHash -LiteralPath $TcpBaseline).Hash
        Copy-Item -LiteralPath $TcpBaseline -Destination $baseline
        Assert-ReleaseHash $baseline $baselineDigest
        if ($driverDigest -eq $baselineDigest) { throw 'TCP baseline and current build are identical' }
    }
    if ($TcpPair) {
        # Run both builds with the same driver. Alternate which runs first.
        $mode = if ($FreshTransfers) { 'fresh' } else { 'reused' }
        "mode=proxy-pair proxy_mask=$ProcessorMask driver_mask=$DriverProcessorMask reference_mode=$mode candidate_mode=$mode"
        "reference SHA-256: $baselineDigest"
        "candidate SHA-256: $driverDigest"
        "driver SHA-256: $driverDigest"
        $pair = 'reference','candidate'
        for ($round = 1; $round -le $Rounds; $round++) {
            Invoke-MeasuredTrial $pair[($round - 1) % 2] $round
            Invoke-MeasuredTrial $pair[$round % 2] $round
        }
        Assert-ReleaseHash $driverCopy $driverDigest
        Assert-ReleaseHash $baseline $baselineDigest
        return
    }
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
                "protocol=udp $(Invoke-MeasuredTrial $name $round)"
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
        $trial = @{Driver=(Join-Path $root 'corduit.exe'); Assets=$Assets; ConcordVersion=$ConcordVersion; Rounds=$Rounds;
                   ProcessorMask=$ProcessorMask; DriverProcessorMask=$DriverProcessorMask}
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
    if ($ConcordOnly -or ($Socks5Udp -and !$AllUdpPeers)) {
        if ($TraceStages) {
            "Corduit SHA-256: $((Get-FileHash -LiteralPath (Join-Path $root 'corduit.exe')).Hash)"
            "Concord v$ConcordVersion SHA-256: $concordDigest"
            "Processor masks proxy=$ProcessorMask driver=$DriverProcessorMask"
        }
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
    if ($ShadowsocksIdle) {
        if ($ShadowsocksBaseline) {
            $baseline = Join-Path $root 'baseline.exe'
            $baselineDigest = (Get-FileHash -LiteralPath $ShadowsocksBaseline).Hash
            Copy-Item -LiteralPath $ShadowsocksBaseline -Destination $baseline
            Assert-ReleaseHash $baseline $baselineDigest
            if ($driverDigest -eq $baselineDigest) { throw 'Shadowsocks baseline and current build are identical' }
            "Baseline SHA-256: $baselineDigest"
            $engines += 'baseline'
        }
        "Shadowsocks $ShadowsocksMethod outbound via sing-box $SingBoxVersion"
        "Processor masks proxy=$ProcessorMask driver_and_server=$DriverProcessorMask"
        "Corduit driver SHA-256: $driverDigest"
        "Concord v$ConcordVersion SHA-256: $concordDigest"
        "mihomo v$MihomoVersion SHA-256: $($mihomo[1])"
        "sing-box v$SingBoxVersion SHA-256: $($singBox[1])"
        for ($round = 1; $round -le $Rounds; $round++) {
            foreach ($offset in 0..($engines.Count - 1)) {
                $name = $engines[($round - 1 + $offset) % $engines.Count]
                Invoke-MeasuredTrial $name $round
            }
        }
        Assert-ReleaseHash $driverCopy $driverDigest
        if ($ShadowsocksBaseline) { Assert-ReleaseHash $baseline $baselineDigest }
        return
    }
    if ($TcpBaseline) {
        "Corduit baseline SHA-256: $baselineDigest"
        $engines += 'baseline'
    }
    if ($AllTcpPeers) {
        "Concord v$ConcordVersion SHA-256: $concordDigest"
        "mihomo v$MihomoVersion SHA-256: $($mihomo[1])"
        "sing-box v$SingBoxVersion SHA-256: $($singBox[1])"
        $engines += 'v2ray'
    } elseif ($AllUdpPeers -or $TcpBaseline -or $TcpRecovery -or $ProcessorMask -or $DriverProcessorMask) {
        "Processor masks proxy=$ProcessorMask driver=$DriverProcessorMask"
        "Corduit driver SHA-256: $driverDigest"
        "Concord v$ConcordVersion SHA-256: $concordDigest"
        "mihomo v$MihomoVersion SHA-256: $($mihomo[1])"
        "sing-box v$SingBoxVersion SHA-256: $($singBox[1])"
    }
    $failedRecoveryTrials = 0
    for ($round = 1; $round -le $Rounds; $round++) {
        # For five engines, reversing the second block balances immediate predecessors.
        $offsets = if ($engines.Count -eq 4) { 0,1,3,2 }
            elseif (($round - 1) % 10 -lt 5) { 0,1,4,2,3 }
            else { 3,2,4,1,0 }
        foreach ($offset in $offsets) {
            $name = $engines[($round - 1 + $offset) % $engines.Count]
            Invoke-MeasuredTrial $name $round
        }
    }
    Assert-ReleaseHash $driverCopy $driverDigest
    if ($TcpBaseline) { Assert-ReleaseHash $baseline $baselineDigest }
    if ($failedRecoveryTrials) { throw "$failedRecoveryTrials TCP recovery trials failed" }
} finally {
    if ($shutdownWriter) { $shutdownWriter.Dispose() }
    if ($startProcessWriter) { $startProcessWriter.Dispose() }
    if ($processWriter) { $processWriter.Dispose() }
    Remove-Item -LiteralPath $root -Recurse -Force
}
