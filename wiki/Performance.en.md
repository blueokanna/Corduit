# Performance measurements

[简体中文](Performance.md) · [Integration guide](Home.en.md) · [Verification](Verification.md)

## Windows TCP loopback

![Aggregate single and eight-stream download changes, and reused-connection RTT P99](assets/windows-tcp.en.webp)

The candidate permits eight iterations for Windows single-segment reads. It was built before the Tsubasa extensions and compared with `6a6464f` on Windows 11 x64 with a Core i7-11850H and Rust 1.100.1. The same candidate driver ran three IPv4 loopback SOCKS5 DIRECT batches, with eight pairs per connection mode in each batch. The proxy used processor mask `255`. The driver and origin used `65280`. All 96 proxy processes exited cleanly.

Each trial opened 128 connections. The fresh mode used separate connections for upload, download, and full duplex. The reused mode ran those phases on one connection. Both modes measured eight other connections in parallel. Each one-way phase and the eight-stream test transferred 256 MiB. Full duplex transferred 512 MiB. Throughput timing began after connection setup.

### Throughput

Changes compare aggregate throughput against the baseline, using the total bytes and elapsed time for each phase. The filtered rows omit a pair if either build showed a compiler or build tool at a sampled boundary. Samples were taken at the start and end of each run.

| Connections and sample | Pairs | Upload | Single download | Full duplex | Eight-stream download |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fresh, all | 24 | +9.52% | +8.10% | −17.11% | −3.19% |
| Reused, all | 24 | +5.40% | +9.75% | +2.44% | −6.48% |
| Fresh, filtered | 16 | +3.90% | +10.06% | −3.23% | −1.88% |
| Reused, filtered | 21 | +11.51% | +11.18% | +7.18% | −1.14% |

Removing one filtered pair at a time produced gains of 0.85% to 22.78% for fresh single-stream download. The ranges for eight-stream download were −9.53% to +3.52% with fresh connections and −5.66% to +3.19% with reused connections. Eight-stream download stayed below baseline on aggregate, and fresh full-duplex throughput also regressed.

### Latency and memory

RTT P99 is the 99th percentile round-trip time in each trial. The table shows the median across trials and the proxy's median private commit after load. Windows plain TCP shares a 512 KiB bulk buffer pool. Single-segment reads run for up to eight iterations within the 512 KiB relay budget per direction. [Relay implementation](../src/common/stream/tcp.rs)

| Connections and sample | RTT P99, baseline → candidate (µs) | Private commit, baseline → candidate (MiB) |
| --- | ---: | ---: |
| Fresh, all | 130.95 → 133.90 | 3.467 → 3.475 |
| Reused, all | 130.75 → 123.10 | 3.457 → 3.477 |
| Fresh, filtered | 131.40 → 134.55 | 3.467 → 3.496 |
| Reused, filtered | 129.80 → 121.20 | 3.465 → 3.477 |

### Byte-budget experiment

The experimental build charged each iteration for its read buffer or pending write size. It ran six pairs per mode against the eight-iteration build. All 24 processes exited cleanly. Boundary samples showed zero compiler, build tool, or virtual machine processes.

| Connections | Single download | Eight-stream download | RTT P99, eight iterations → experiment (µs) |
| --- | ---: | ---: | ---: |
| Fresh | +21.20% | −18.18% | 140.75 → 124.50 |
| Reused | +79.66% | +9.48% | 133.65 → 136.10 |

The fresh eight-stream result ranged from −26.20% to −9.96% after removing one pair at a time. The current build uses the eight-iteration scheme. [Raw timings, process samples, and shutdown records](../benches/records/2026-12-30.zip)

## Reproduction and diagnostics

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
