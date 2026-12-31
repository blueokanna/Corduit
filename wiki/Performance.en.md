# Performance measurements

[简体中文](Performance.md) · [Integration guide](Home.en.md) · [Verification](Verification.md)

The [PID routing build](#windows-build-with-local-pid-routing) has a separate four-round comparison and a live Wintun run. The tables below retain the original TCP tuning results for comparison.

## Windows 11 loopback comparison

Windows 11 x64 · Intel Core i7-11850H, rustc 1.100.1, Concord 0.1.1+3, mihomo 1.19.36, sing-box 1.14.11

The proxies ran one at a time on a Windows 11 x64 loopback host with default processor affinity. The 112 samples cover seven groups and four rotating rounds. Six groups compare four engines. The rule group compares native and scripted policy in two engines. After 32 warm-ups, each policy trial measured 256 connections and checked one refusal. Median native rule P99 was **753.80 µs** for Corduit and 732.90 µs for Concord. Timing included SOCKS negotiation, outbound dialing, echo and close. [Measurements](../benches/records/windows-relay-tuning.zip)

The TCP client established and verified 128 tunnels. Upload and download each moved 256 MiB. Full duplex moved 512 MiB. Eight additional connections downloaded 256 MiB in parallel. The reused group ran the first three phases on one tunnel. The fresh group opened one per phase. Throughput timing started after setup. CPU covers the proxy process for the whole trial. Memory samples cover idle, post-transfer and post-close states. Tables show four-round medians, except slowest reset and reconnect, which use the maximum across rounds. Bold marks a unique best result in each four-engine row. A zero CPU reading can fall below the sampling resolution.

Both initial TCP modes showed build processes at one sample boundary. The archive retains each 16-trial cohort in `diagnostics/`. The tables use complete four-round repeats with the same binaries. [Benchmark script](../scripts/compare-relay.ps1) · [Replay checks](../scripts/benchmark_records.py)
Peer versions match the platform integration run. The archive includes 60 observations from five exploratory builds and 32 paired observations of the previous and accepted builds, plus 112 samples in the peer tables. The receive-window budget limits requested socket settings. Physical residency depends on Windows.

Median eight-stream download reached **6,103.60 MiB/s** on reused tunnels, 0.21% below Concord at 6,116.40 MiB/s. With fresh tunnels Corduit reached **8,452.00 MiB/s**. It beat Concord and mihomo in three of four rounds each and sing-box in all four. Proxy CPU time exceeded sing-box by 81.60 ms/GiB in the reused group and 75.20 ms/GiB in the fresh group. Median loaded private commit of **3.55 and 3.56 MiB** was the lowest in both groups.

## TCP changes against the previous build

Both connection modes ran eight pairs on the same host. The previous build ran first in odd rounds and the new build ran first in even rounds. Each pair shared a client and origin binary. Each proxy ran in a new process. The table gives medians across eight trials of each binary. Wins count strictly better results in the same round. [Per-round data and process logs](../benches/records/windows-relay-tuning.zip)

| Connection mode and metric | Previous | Current | Current wins |
| --- | ---: | ---: | ---: |
| Reused · eight downloads (MiB/s) | 3,735.80 | 5,856.05 | 6/8 |
| Reused · CPU (ms/GiB) | 700.00 | 612.40 | 6/8 |
| Reused · upload (MiB/s) | 2,153.35 | 2,102.95 | 5/8 |
| Reused · download (MiB/s) | 1,932.50 | 2,004.80 | 2/8 |
| Reused · full duplex (MiB/s) | 1,961.85 | 2,070.90 | 4/8 |
| Reused · RTT P99 (µs) | 109.05 | 113.35 | 4/8 |
| Fresh · eight downloads (MiB/s) | 5,552.05 | 5,637.40 | 4/8 |
| Fresh · CPU (ms/GiB) | 637.20 | 669.20 | 5/8 |
| Fresh · upload (MiB/s) | 1,722.90 | 2,197.20 | 6/8 |
| Fresh · download (MiB/s) | 2,137.00 | 1,790.45 | 3/8 |
| Fresh · full duplex (MiB/s) | 1,646.25 | 1,716.40 | 5/8 |
| Fresh · RTT P99 (µs) | 98.95 | 110.55 | 3/8 |

The eight-stream median rose 56.8% on reused connections. Dividing total bytes by total time across eight rounds gives 4,249.23 and 5,301.88 MiB/s, a 24.8% increase. With fresh connections the aggregate rate fell from 5,571.85 to 5,305.65 MiB/s. The paired runs and four-engine trials below used independent schedules. Host scheduling affects both.

After 128 KiB, each busy Windows loopback receive direction can request a larger queue. The first two request 1.5 MiB each. Further requests use up to 2 MiB. The process allows 12 enlarged directions with a combined ceiling of 24 MiB. Each direction restores the original setting after 32 ms without write progress once pending bytes have drained. This releases the quiet upload queue during a long download. Median private commit under load rose by 20 KiB in the reused group and 10 KiB in the fresh group. Process private commit excludes some kernel socket storage. [Receive queues](../src/common/stream/tcp/pool/window.rs)

Five other candidates ran six pairs each. Four workers lost all six eight-stream trials. Smaller receive windows, wider reads under contention and longer worker turns also regressed on individual metrics. The archive includes all 60 exploratory samples.

With 400 idle Shadowsocks connections, median private commit was **3.91 MiB** for AES-128-GCM and **3.83 MiB** for the 2022 method. In SOCKS5 UDP, Corduit handled 31,274.50 requests/s and used 171.50 ms of proxy CPU. Concord handled 31,816.15 requests/s. Corduit's longest reset took 482.90 µs. The other three ranged from 115.50 to 177.10 µs.

## Seven workloads over four rounds

TCP, UDP and recovery ran over SOCKS5. The UDP driver verified 8,192 replies for 4,096 requests per trial. Shadowsocks used a separate sing-box 1.14.11 server, 400 verified flows and an eight-second idle window. The rules section measures the entire connect-and-echo operation. Launch rotation does not isolate unrelated host scheduling. [Raw input](../benches/records/windows-relay-tuning.zip)

### TCP · reused connections

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Upload (MiB/s) | **1,858.65** | 1,257.75 | 1,237.20 | 208.45 |
| Download (MiB/s) | **2,173.40** | 1,074.95 | 900.30 | 184.30 |
| Full duplex (MiB/s) | **1,769.80** | 1,219.55 | 1,667.60 | 344.05 |
| Eight downloads (MiB/s) | 6,103.60 | **6,116.40** | 6,042.55 | 2,402.00 |
| RTT P50 (µs) | **57.50** | 62.20 | 60.00 | 58.05 |
| RTT P95 (µs) | 78.55 | **75.20** | 85.25 | 85.60 |
| RTT P99 (µs) | 125.40 | **112.30** | 114.85 | 113.25 |
| Proxy CPU (ms/GiB) | 631.60 | 912.80 | 1,025.20 | **550.00** |
| Idle private (MiB) | **2.78** | 6.15 | 64.27 | 61.18 |
| Loaded private (MiB) | **3.55** | 6.56 | 67.56 | 67.92 |
| After close, private (MiB) | **3.03** | 5.93 | 67.73 | 68.63 |
| Loaded RSS (MiB) | **12.13** | 19.29 | 32.14 | 42.57 |

### TCP · new connections

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Upload (MiB/s) | **1,708.90** | 1,288.10 | 1,259.25 | 244.00 |
| Download (MiB/s) | **1,872.40** | 1,332.95 | 1,244.35 | 204.60 |
| Full duplex (MiB/s) | **1,654.15** | 1,228.10 | 1,584.55 | 299.55 |
| Eight downloads (MiB/s) | **8,452.00** | 6,174.70 | 5,929.20 | 1,962.55 |
| RTT P50 (µs) | **57.70** | 57.90 | 63.70 | 61.95 |
| RTT P95 (µs) | **76.20** | 82.95 | 86.50 | 88.55 |
| RTT P99 (µs) | 120.00 | 119.90 | **118.35** | 127.80 |
| Proxy CPU (ms/GiB) | 581.60 | 843.60 | 1,024.80 | **506.40** |
| Idle private (MiB) | **2.76** | 6.07 | 65.95 | 61.04 |
| Loaded private (MiB) | **3.56** | 6.50 | 68.21 | 67.99 |
| After close, private (MiB) | **3.03** | 5.92 | 68.37 | 67.92 |
| Loaded RSS (MiB) | **12.20** | 19.28 | 32.22 | 42.92 |

### SOCKS5 UDP

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Requests (/s) | 31,274.50 | **31,816.15** | 17,808.35 | 29,909.90 |
| Batch P50 (µs) | **248.45** | 249.15 | 435.40 | 260.45 |
| Batch P95 (µs) | 314.05 | **305.85** | 550.80 | 309.80 |
| Batch P99 (µs) | 384.40 | **353.50** | 703.75 | 357.80 |
| Proxy CPU (ms) | **171.50** | 297.00 | 422.00 | 304.50 |
| Loaded RSS (MiB) | **11.77** | 19.21 | 31.27 | 36.09 |
| Loaded private (MiB) | **3.38** | 6.31 | 66.82 | 62.28 |

### Reset and reconnect

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Reset median (µs) | **41.40** | 47.00 | 44.23 | 59.23 |
| Slowest reset (µs) | 482.90 | **115.50** | 123.10 | 177.10 |
| Reconnect median (µs) | **460.20** | 461.07 | 1,605.40 | 564.45 |
| Slowest reconnect (µs) | **749.50** | 1,351.60 | 2,198.80 | 1,294.50 |

### 400 idle Shadowsocks connections · AES-128-GCM

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Idle private (MiB) | **3.91** | 10.65 | 75.65 | 72.90 |
| Idle RSS (MiB) | **13.20** | 23.96 | 39.38 | 46.94 |
| Idle threads | **10.00** | 21.00 | 21.00 | 24.00 |
| Proxy CPU (ms) | 0.00 | 0.00 | 16.00 | 0.00 |
| One core (%) | 0.00 | 0.00 | 0.20 | 0.00 |
| RTT P50 (µs) | **82.20** | 87.60 | 89.55 | 84.55 |
| RTT P95 (µs) | **117.35** | 127.50 | 129.55 | 122.60 |
| RTT P99 (µs) | **142.05** | 156.45 | 166.40 | 143.05 |

### 400 idle Shadowsocks connections · 2022 BLAKE3 AES-128-GCM

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Idle private (MiB) | **3.83** | 10.83 | 79.84 | 84.36 |
| Idle RSS (MiB) | **13.16** | 24.10 | 43.46 | 52.24 |
| Idle threads | **10.00** | 21.00 | 21.00 | 23.00 |
| Proxy CPU (ms) | 0.00 | 0.00 | 23.50 | 0.00 |
| One core (%) | 0.00 | 0.00 | 0.30 | 0.00 |
| RTT P50 (µs) | **79.60** | 85.90 | 83.00 | 82.65 |
| RTT P95 (µs) | 121.80 | 128.55 | **119.50** | 122.35 |
| RTT P99 (µs) | 155.60 | 159.25 | **155.15** | 156.10 |

### Rule execution

| Metric | Corduit native | Corduit script | Concord script | Concord native |
| --- | ---: | ---: | ---: | ---: |
| Connection P50 (µs) | 486.60 | 491.40 | 1,159.25 | 481.75 |
| Connection P95 (µs) | 648.65 | 651.30 | 1,449.85 | 627.75 |
| Connection P99 (µs) | 753.80 | 771.60 | 1,641.60 | 732.90 |
| Loaded RSS (MiB) | 11.48 | 11.48 | 19.79 | 18.54 |

### Previous build · Windows dial change

The single-address path now waits for `ConnectEx` to complete and updates the socket context before passing the stream to the relay. The rule fixture includes SOCKS negotiation, an outbound connection, one echo and shutdown. It warms up 32 times, measures 256 connections per trial and checks a rejection. The recovery fixture verifies 32 resets and reconnects, then eight half-closes with 16 MiB of replies per trial. These two builds ran in separate time windows. [Dial implementation](../src/common/socket/connect_ex.rs) · [Rule fixture](../benches/relay/Code/rules.rs) · [Recovery fixture](../benches/relay/Code/recovery.rs)

| Corduit metric | Earlier local build | Platform build |
| --- | ---: | ---: |
| Native rule P99 (µs) | 24,739.05 | 841.45 |
| Script rule P99 (µs) | 21,074.75 | 707.55 |
| Reconnect median (µs) | 14,308.08 | 490.65 |
| Reused upload (MiB/s) | 2,024.95 | 1,462.85 |
| Fresh download (MiB/s) | 1,586.90 | 1,827.25 |
| Fresh eight-stream download (MiB/s) | 6,311.10 | 4,997.00 |

An intermediate build failed a Windows half-close test with error 10057. A preliminary fresh run timed out waiting for sing-box in round three. Both are in the [previous archive](../benches/records/windows-platform-access.zip) under `diagnostics/`. The platform build completed all 112 retained trials and passed the immediate half-close case on 2,048 connections. [Socket tests and platform results](Verification.md)

## Windows build with local PID routing

Lowering the loopback queue threshold from 128 to 64 KiB and the bulk threshold from 256 to 128 KiB produced an eight-stream median of 7,639.80 MiB/s against 7,807.00 MiB/s in six pairs. CPU time fell from 524.80 to 512.40 ms/GiB. The release keeps the original thresholds. The paired and peer trials below used the standard thresholds.

The same Windows host ran seven workloads in four rotating rounds for 112 accepted samples. The standard proxy profile activates socket lookup only when a process rule needs it. The fixed peers were Concord 0.1.1+3, mihomo 1.19.36 and sing-box 1.14.11. Groups with compiler activity were repeated in full. The original samples are in `diagnostics/`. Values below are four-round medians. [Raw trials, process samples and summaries](../benches/records/windows-pid-routing.zip)

| Workload | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Reused eight-stream download (MiB/s) | 4,598.30 | 5,754.00 | 5,686.70 | 3,627.25 |
| Reused proxy CPU (ms/GiB) | 712.80 | 837.60 | 893.60 | 762.40 |
| Reused loaded private commit (MiB) | 3.54 | 6.53 | 67.67 | 68.27 |
| Reused loopback RTT P99 (µs) | 138.25 | 110.40 | 101.50 | 161.20 |
| Fresh eight-stream download (MiB/s) | 4,999.50 | 6,200.25 | 6,123.45 | 2,625.20 |
| Fresh proxy CPU (ms/GiB) | 668.40 | 737.60 | 818.80 | 688.00 |
| Fresh loaded private commit (MiB) | 3.59 | 6.49 | 68.30 | 67.95 |
| Fresh loopback RTT P99 (µs) | 127.10 | 124.55 | 131.85 | 152.20 |
| UDP requests/s | 32,901.15 | 32,407.30 | 22,314.30 | 32,586.80 |
| UDP batch P99 (µs) | 467.55 | 455.70 | 642.65 | 520.85 |
| Slowest reset (µs) | 510.85 | 108.85 | 91.90 | 126.15 |
| Slowest reconnect (µs) | 976.70 | 1,102.05 | 1,988.95 | 854.20 |
| AES-128-GCM idle private commit (MiB) | 3.89 | 10.63 | 75.79 | 72.16 |
| SS2022 idle private commit (MiB) | 3.83 | 10.84 | 79.45 | 84.89 |

Native route connection P99 was 1,173.70 µs for Corduit and 2,157.10 µs for Concord. Eight paired trials per mode compared the prior build and the PID build. Eight-stream aggregate rates fell from 3,339.79 to 3,022.71 MiB/s on reused sockets and from 4,922.51 to 4,536.76 MiB/s on fresh sockets. Median proxy CPU fell from 1,018.8 to 968.4 and from 693.6 to 662.4 ms/GiB respectively. Both builds use the same relay queue settings.

## Elevated Windows packet path

One 15-second trial per path ran on the same x64 host. Each trial combined four bulk transfers, short TCP exchanges and DNS. Rates use the measured elapsed time including drain. Request counts cover the workload interval. [Native workload logs](../benches/records/windows-pid-routing.zip)

| Path | Bytes transferred | MiB/s | Short TCP successes | TCP P99 (µs) | DNS successes | DNS P99 (µs) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 77,275,136,000 | 4,897.67 | 2,742 | 228 | 2,736 | 254 |
| SOCKS5 | 45,296,844,800 | 2,869.76 | 2,629 | 1,491 | 2,564 | 1,737 |
| Wintun | 2,481,913,856 | 155.24 | 2,089 | 6,337 | 2,145 | 5,666 |

All three paths completed every short TCP and DNS request. The TUN stack counted 71 non-unicast UDP drops and zero TCP retransmissions. The 15 Wintun samples reported zero full queues, ring saturation or driver send errors. These measurements include the Windows adapter and userspace TCP stack. [Adapter fixture](../src/netstack/windows_route/adapter/integration.rs)

## Earlier regression workloads with a standard token

Four lanes through SOCKS moved 52,307,623,936 bytes in 15 seconds. All 2,678 short TCP exchanges and 2,627 DNS lookups succeeded. Their P99 values were 474 and 684 µs. The direct group moved 83,589,791,744 bytes. Windows denied the dedicated TUN adapter request with error 5. The child exited, the driver received EOF and the benchmark returned 101.

With 4 MiB backpressured, the reverse half-close took 261 µs. UDP rule churn used 512 associations and completed 4,096 requests in 651 ms. The in-process DNS workload resolved 65,536 queries for 16,384 names at 1,480,983 queries/s. Each of these workloads ran once. [Current workload logs](../benches/records/windows-relay-tuning.zip)

## Additional workloads from the platform build

The 15-second SOCKS workload transferred 54,474,440,704 bytes on four lanes. All 2,670 short TCP exchanges and 2,615 DNS queries succeeded. TCP P99 was 739 µs and DNS P99 was 1,044 µs. The direct control transferred 85,607,120,896 bytes. Windows denied adapter creation with error 5 in the TUN variant. The child exited, the harness saw EOF, and no TUN rate was recorded.

| Corduit workload | Observed result |
| --- | --- |
| TCP backpressure | The reverse half-close arrived in 321 µs with 4 MiB backpressured. |
| UDP rule churn | 512 associations and 4,096 requests in 650 ms. First batch P99 was 6,466 µs. |
| SolidTCP | 128 connections and 16 MiB per direction. The ordinary and eight-loss runs took 179 and 176 ms respectively. |
| TUN DNS fixture | 65,536 queries for 16,384 names at 934,914 queries/s. Loaded private commit was 5.45 MiB. |
| Rule provider | 300,000 rules loaded in 692.51 ms. 100,000 lookups with 50,000 hits took 42.42 ms. |
| Country database | Four runs per mode. Sharing the mapping changed median load time from 11.533 to 10.255 ms and median peak working set from 20.10 to 12.61 MiB. |
| WireGuard | The release build verified 16 MiB in each direction. Upload took 218.99 ms and download took 153.49 ms. UDP P99 was 128.4 µs for 512 measured 256-byte requests. |

The additional workloads used a single run unless the row specifies repetitions. The archive includes every Sudoku codec variant, the mixed workload, the Geo database digest and the TUN permission failure. [Workloads and process logs](../benches/records/windows-platform-access.zip) · [DNS pressure](Verification.md#dns-pressure-and-queue-budgets)

## Reproduce the paired TCP run

Build both revisions with the same Cargo profile. Set `$driver` to the current benchmark and `$reference` to the previous binary. The `pairs/` directory in the archive records both SHA-256 digests and the execution order.

```powershell
foreach ($mode in @('reused', 'fresh')) {
    $pair = @{
        Driver=$driver; Assets=$assets; TcpBaseline=$reference; TcpPair=$true
        Rounds=8; FreshTransfers=($mode -eq 'fresh'); BuildWaitSeconds=90
        ProcessLog="${mode}-end.csv"; StartProcessLog="${mode}-start.csv"
        ShutdownLog="${mode}-shutdown.csv"
    }
    ./scripts/compare-relay.ps1 @pair | Out-File "${mode}-pair.txt" -Encoding utf8
}
```

## Reproduce the four-engine comparison

Run PowerShell 7 at the repository root. Build `cargo bench --locked --bench relay --no-run` and assign the executable Cargo prints to `$driver`. Put the three release assets in `$assets`. The runner verifies each executable against the digest for its selected release. Each group uses four rounds. The launch positions rotate through all four positions. The rule trial compares the native and script paths in Corduit and Concord. The remaining trials include mihomo and sing-box.

```powershell
$ErrorActionPreference = 'Stop'
$common = @{
    Driver = $driver
    Assets = $assets
    Rounds = 4
    ConcordVersion = '0.1.1+3'
    MihomoVersion = '1.19.36'
    SingBoxVersion = '1.14.11'
}
function Run-Trial([string]$name, [hashtable]$options) {
    ./scripts/compare-relay.ps1 @common @options | Out-File "$name.txt" -Encoding utf8
    $rows = @(Select-String -Path "$name.txt" -Pattern '^round=')
    if ($rows.Count -ne 16 -or ($rows.Line -match ' failed=')) {
        throw "Incomplete workload $name"
    }
}
Run-Trial route @{RouteRules=$true}
Run-Trial recovery @{TcpRecovery=$true}
Run-Trial tcp @{}
Run-Trial fresh @{FreshTransfers=$true}
Run-Trial udp @{Socks5Udp=$true; AllUdpPeers=$true}
Run-Trial idle @{ShadowsocksIdle=$true}
Run-Trial ss2022 @{ShadowsocksIdle=$true; ShadowsocksMethod='2022-blake3-aes-128-gcm'}
python -B scripts/summarize_relay.py tcp.txt --four-tcp --rounds 4
python -B scripts/summarize_relay.py fresh.txt --four-tcp --rounds 4
python -B scripts/summarize_relay.py udp.txt --four-udp --rounds 4
python -B scripts/summarize_relay.py recovery.txt --tcp-recovery --rounds 4
python -B scripts/summarize_relay.py idle.txt --shadowsocks-idle --rounds 4
python -B scripts/summarize_relay.py ss2022.txt --shadowsocks-idle --rounds 4
python -B scripts/benchmark_records.py
```

Both archives include replayable rule measurements. The current `current/route.txt` adds the verified driver and Concord SHA-256 digests and a `protocol=route` prefix to each record. `diagnostics/` retains the original output. `python -B scripts/benchmark_records.py` checks digests, launch order, payloads, process samples, exits and medians, then prints aggregate eight-stream rates. [Current measurements](../benches/records/windows-relay-tuning.zip) · [Platform build](../benches/records/windows-platform-access.zip)

```powershell
Expand-Archive ./benches/records/windows-relay-tuning.zip -DestinationPath target/platform-records
python -B scripts/summarize_relay.py target/platform-records/current/route.txt --route-only --rounds 4
```

## Earlier Windows paired trials

![Aggregate single and eight-stream download changes, and reused-connection RTT P99](assets/windows-tcp.en.webp)

The Windows relay reads up to eight single-segment buffers per turn in the candidate build. It was built before the Tsubasa extensions and compared with `6a6464f` on Windows 11 x64 with a Core i7-11850H and Rust 1.100.1. The same candidate driver ran three IPv4 loopback SOCKS5 DIRECT batches, with eight pairs per connection mode in each batch. The proxy used processor mask `255`. The driver and origin used `65280`. All 96 proxy processes exited cleanly.

Each trial opened 128 connections. The fresh mode used separate connections for upload, download, and full duplex. The reused mode ran those phases on one connection. Both modes measured eight other connections in parallel. Each one-way phase and the eight-stream test transferred 256 MiB. Full duplex transferred 512 MiB. Throughput timing began after connection setup.

### Throughput

Changes compare aggregate throughput against the baseline, using the total bytes and elapsed time for each phase. The filtered rows omit a pair if either build showed a compiler or build tool at a sampled boundary. Samples were taken at the start and end of each run.

| Connections and sample | Pairs | Upload | Single download | Full duplex | Eight-stream download |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fresh | 24 | +9.52% | +8.10% | −17.11% | −3.19% |
| Reused | 24 | +5.40% | +9.75% | +2.44% | −6.48% |
| Fresh, filtered | 16 | +3.90% | +10.06% | −3.23% | −1.88% |
| Reused, filtered | 21 | +11.51% | +11.18% | +7.18% | −1.14% |

Removing one filtered pair at a time produced gains of 0.85% to 22.78% for fresh single-stream download. The ranges for eight-stream download were −9.53% to +3.52% with fresh connections and −5.66% to +3.19% with reused connections. Eight-stream download stayed below baseline on aggregate, and fresh full-duplex throughput also regressed.

### Latency and memory

RTT P99 is the 99th percentile round-trip time in each trial. The table shows the median across trials and the proxy's median private commit after load. Windows plain TCP shares a 512 KiB bulk buffer pool. Single-segment reads run for up to eight iterations within the 512 KiB relay budget per direction. [Relay implementation](../src/common/stream/tcp.rs)

| Connections and sample | RTT P99, baseline → candidate (µs) | Private commit, baseline → candidate (MiB) |
| --- | ---: | ---: |
| Fresh | 130.95 → 133.90 | 3.467 → 3.475 |
| Reused | 130.75 → 123.10 | 3.457 → 3.477 |
| Fresh, filtered | 131.40 → 134.55 | 3.467 → 3.496 |
| Reused, filtered | 129.80 → 121.20 | 3.465 → 3.477 |

### Byte-budget experiment

The experimental build charged each iteration for its read buffer or pending write size. It ran six pairs per mode against the eight-iteration build. All 24 processes exited cleanly. Boundary samples showed zero compiler, build tool, or virtual machine processes.

| Connections | Single download | Eight-stream download | RTT P99, eight iterations → experiment (µs) |
| --- | ---: | ---: | ---: |
| Fresh | +21.20% | −18.18% | 140.75 → 124.50 |
| Reused | +79.66% | +9.48% | 133.65 → 136.10 |

The fresh eight-stream result ranged from −26.20% to −9.96% after removing one pair at a time. The current build uses the eight-iteration scheme. [Raw timings, process samples, and shutdown records](../benches/records/2026-12-30.zip)

### Paired trial reproduction

Build each relay executable with `cargo bench --locked --bench relay --no-run`. Set `$candidate` and `$baseline` to the executable paths printed by Cargo. Set processor masks to valid, disjoint groups of logical processors on the test host.

```powershell
.\scripts\compare-relay.ps1 -TcpPair -Driver $candidate -TcpBaseline $baseline `
    -Assets target -Rounds 8 -FreshTransfers -ProcessorMask 255 -DriverProcessorMask 65280 `
    -StartProcessLog target/tcp-starts.csv -ProcessLog target/tcp-processes.csv `
    -ShutdownLog target/tcp-shutdown.csv
```

Omit `-FreshTransfers` to measure reused connections. Record throughput, RTT, CPU, private commit, and the boundary samples for each batch. Run `python -B scripts/benchmark_records.py` to check the archived inputs and exits and recompute results. [Comparison runner](../scripts/compare-relay.ps1) · [Record verification](../scripts/benchmark_records.py)

| Workload | Entry point | Measurements |
| --- | --- | --- |
| Sustained mixed load | `relay --mixed-direct raw 15`, `socks 15`, and `tun 15` | Four verified downloads, TCP echo, DNS queries, retransmissions, and CPU. TUN requires system privileges and an unused `198.19.91.0/24`. |
| TCP backpressure | `relay --tcp-backpressure` | Reverse traffic and half-close while a slow reader stalls a write. |
| TUN DNS pressure | `cargo test --locked --test tun_dns_pressure -- --nocapture` | Fake-IP A and static AAAA under proxy DoH and TCP DNS slot pressure. |
| UDP rule churn | `relay --udp-rule-churn` | Reply sources, payloads, and session isolation for multiple clients. |

For stage timings, build the candidate with `relay-diagnostics` and run `-TcpPair -TraceStages`. The probe measures read and write calls, pending write drain time, and bulk buffer misses. `get_windows_tun_io_stats` reports Wintun queue depth, capacity rejections, and full send ring events. [Mixed workload driver](../benches/relay/Code/mixed.rs) · [DNS pressure test](../tests/tun_dns_pressure.rs)

## Historical comparisons

The report at a fixed revision covers earlier Windows peer comparisons, Linux and Wintun tests, IPv4 and IPv6 relays, rule indexes, and DNS. It includes the measurement conditions, individual trials, and failed runs. [Historical performance report](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/wiki/Performance.md) · [Historical regression records](https://github.com/blueokanna/Corduit/tree/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery) · [Benchmark drivers](../benches/relay/Code)
