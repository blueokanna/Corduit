# Run every ordering of the same three Windows TUN DNS drivers once.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Baseline,
    [Parameter(Mandatory)][string]$Heap,
    [Parameter(Mandatory)][string]$Fast,
    [ValidateRange(0, 600)][int]$WaitSeconds = 0
)

$ErrorActionPreference = 'Stop'
$drivers = [ordered]@{baseline = $Baseline; heap = $Heap; fast = $Fast}
$hashes = @{}
foreach ($name in $drivers.Keys) {
    $hashes[$name] = (Get-FileHash -LiteralPath $drivers[$name] -Algorithm SHA256).Hash
}
if (@($hashes.Values | Sort-Object -Unique).Count -ne 3) { throw 'Expected three distinct executables.' }

function Get-DnsTrialProcesses([int]$WaitMilliseconds = 0) {
    $names = 'cargo','rustc','link','cl','clang','clang++','ld.lld','qemu-system-x86_64'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $observed = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
        try {
            $remaining = $WaitMilliseconds - $timer.ElapsedMilliseconds
            if (!$observed.Length -or $remaining -le 0) { return ($observed.ProcessName -join ',') }
            try { [void]$observed[0].WaitForExit([int]$remaining) }
            catch [System.InvalidOperationException] { continue }
            catch [System.ComponentModel.Win32Exception] { return ($observed.ProcessName -join ',') }
        } finally {
            foreach ($process in $observed) { $process.Dispose() }
        }
    }
}

$order = 'baseline heap fast','heap fast baseline','fast baseline heap',
         'fast heap baseline','baseline fast heap','heap baseline fast'
$logging = $env:RUST_LOG
$probe = $env:CORDUIT_RELAY_IO_STATS
try {
    $env:RUST_LOG = 'warn'
    $env:CORDUIT_RELAY_IO_STATS = '0'
    'Workload: relay --tun-dns, 65536 checked queries per trial'
    foreach ($name in $drivers.Keys) { "$name sha256=$($hashes[$name])" }
    # Wait only before the whole rotation. Preserve every trial, including
    # any compilation or VM activity that starts after the initial snapshot.
    $wait = 1000 * $WaitSeconds
    for ($i = 0; $i -lt $order.Length; $i++) {
        foreach ($name in $order[$i].Split(' ')) {
            $trial = "round=$($i + 1) build=$name"
            "$trial start_background_processes=$(Get-DnsTrialProcesses $wait)"
            $wait = 0
            $lines = & $drivers[$name] --tun-dns
            $exitCode = $LASTEXITCODE
            $end = Get-DnsTrialProcesses
            $lines
            "$trial end_background_processes=$end"
            if ($exitCode -ne 0 -or $lines.Count -ne 3 -or $lines[0] -notmatch '^dns_pid=\d+$' -or
                $lines[1] -ne 'dns_idle_checkpoint' -or $lines[2] -notmatch ' names=16384 queries=65536 batch=32 .* queries_per_s=[1-9]\d*$') {
                throw "Incomplete TUN DNS trial $trial"
            }
        }
    }
    foreach ($name in $drivers.Keys) {
        if ((Get-FileHash -LiteralPath $drivers[$name]).Hash -ne $hashes[$name]) {
            throw "Executable changed during rotation for $name"
        }
    }
} finally {
    $env:RUST_LOG = $logging
    $env:CORDUIT_RELAY_IO_STATS = $probe
}
