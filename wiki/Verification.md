# Integration verification

[简体中文](Verification.zh-CN.md) · [Integration guide](Home.en.md) · [Performance](Performance.en.md) · [Protocols](Transports.md)

Record the revision, build features, target triple, and peer version with each run. The tables distinguish workspace tests, independent peer trials, cross-compilation, and device checks.

## Workspace results

Windows x64 workspace checks ran with the concurrent speed-test DNS and native Tsubasa changes. Rust 1.100.1 initially encountered a DNS reload timeout. The test passed in isolation and in the full rerun. [Archived suite totals and peer output](../benches/records/2026-12-30.zip)

| Toolchain | Default passed / ignored | All features passed / ignored | Failures in completed runs |
| --- | ---: | ---: | ---: |
| Rust 1.97.0 | 2,457 / 171 | 2,603 / 193 | 0 |
| Rust 1.100.1 | 2,457 / 171 | 2,603 / 193 | 0 |

| Check | Result |
| --- | --- |
| Static checks | All-target, all-feature Clippy with warnings denied and Rust formatting passed. |
| Independent peers | 33 sing-box 1.14.11 cases and nine Go DNS cases passed on Windows. |
| Rust 1.95 MSRV | Windows all features, `std`, `ip-tunnel`, and `no_std` checked. Cortex-M0, Linux x64, and Android ARM64 checked. |
| Android NDK r28c | Rust 1.97.0 cross-checked ARM64, ARMv7, x86_64, and i686. |
| HarmonyOS | Rust 1.100.1 cross-checked ARM64. |
| Hosted matrix | The updated Ubuntu Tsubasa TUN job and macOS/iOS runtime remain pending for these changes. [Workflow](../.github/workflows/ci.yml) |

## Public HTTPS speed test

![Download and upload rates for one pair of public direct and proxied Cloudflare measurements](assets/public-speed.en.webp)

Corduit RPC used a temporary IPv4 profile with concurrent AliDNS and Cloudflare DoH. It resolved the target through the engine and used sing-box 1.14.11 for the named proxy path. Both measurements reached Cloudflare London (LHR) and completed 8 MiB down and 2 MiB up. The latency column measures the HTTPS `/meta` request on the established TLS connection.

| Path | Download (Mbit/s) | Upload (Mbit/s) | `/meta` (ms) | HTTP CONNECT |
| --- | ---: | ---: | ---: | --- |
| Direct | 22.32 | 8.66 | 250.42 | 0 |
| sing-box | 28.45 | 1.87 | 257.25 | 1 to the selected public IP |

The named outbound connected to an IP literal and TLS verified `speed.cloudflare.com`. The system-DNS control on the same host failed at direct connect (10,032 ms) and proxied TLS (10,052 ms). The recorded rates describe this pair of transfers. [DNS configuration](Configuration.md#并发加密-dns) · [RPC record](../benches/records/2026-12-30.zip)

On Windows, set `SING_BOX` to the path of the verified peer executable. Build the library and pass one `--doh` option per upstream.

```powershell
cargo rustc --locked --lib --crate-type cdylib
python -B scripts/check_speed.py --library target/debug/corduit.dll --sing-box $env:SING_BOX `
    --alidns-ipv4 --doh https://223.5.5.5/dns-query --doh https://1.1.1.1/dns-query
```

## Tsubasa and Nowhere interoperability

The Windows trials used the Tsubasa v313.05 relay with outer IPv4 UDP and inner IPv4 and IPv6. The TCP origin ran a separate gVisor stack and verified each connection's tunnel source address. [Protocol settings](Transports.md#tsubasa-and-nowhere) · [Peer records](../benches/records/2026-12-30.zip)

| Configuration | Observed result |
| --- | --- |
| Base IP mode | UDP delivery for both inner address families. |
| ML-KEM-768, two paths | Recovered after dropping four key-exchange datagrams in each direction. The same association carried both families after path 0 was cut. |
| Random and TLS-prefixed UDP | Both wrappers and path failover passed. |
| TLS prefix and FEC | UDP payloads arrived intact after dropping one application source frame in each direction. |
| ML-KEM-768, 16 paths | Observed all 16 path phases under one session ID and verified delivery after cutting path 0. |
| Base and combined modes, full-duplex TCP | 16 connections across both inner families. Each transferred 640 KiB to the origin and 608 KiB in return. |

An earlier Linux base-IP run passed all four combinations of inner and outer address families, with 16 full-duplex TCP connections and 12 UDP exchanges. It included a fragmented 1,220-byte payload. The updated Linux runner adds hybrid multipath and TLS-prefix FEC tests, plus yamabiko streams and Nowhere TLS and QUIC through SOCKS5. Run it on Ubuntu 24.04 x64 with `/dev/net/tun`, `sudo`, Python, OpenSSL, and `iproute2`. The script verifies the pinned peer release hashes. [Linux base-IP record](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/linux-hot16-tunnel.txt) · [Runner](../scripts/check_tunnel_peers.py)

```sh
cargo rustc --locked --lib --crate-type cdylib
assets="$PWD/target/tunnel-peers"
python3 -B scripts/check_tunnel_peers.py --prepare --assets "$assets"
sudo -n unshare --net -- sh -ec '
    ip link set lo up
    ip addr add 192.0.2.91/32 dev lo
    ip -6 addr add 2001:db8::91/128 dev lo nodad
    exec python3 -B scripts/check_tunnel_peers.py --assets "$1" --library "$2"
' sh "$assets" "$PWD/target/debug/libcorduit.so"
```

### Linux native peer suite

The Ubuntu 24.04 job provisions temporary keys and a point-to-point TUN inside a network namespace. It runs two OpenSSH and four OpenVPN 2.6 peer tests. The command assumes OpenSSH Server, OpenVPN, OpenSSL, `iproute2`, `jq`, and an available `/dev/net/tun`. [Runner](../scripts/check_native_peers.sh) · [CI job](../.github/workflows/ci.yml)

```bash
set -euo pipefail
sudo install -d -m 0755 /run/sshd
binary=$(cargo test --locked --all-features --lib --no-run --message-format=json |
    jq -ser 'map(select(.reason == "compiler-artifact" and .target.name == "corduit" and .executable != null)) | select(length == 1) | .[0].executable')
sudo env CORDUIT_TEST_SSH_PAM=yes unshare --net -- \
    sh scripts/check_native_peers.sh "$binary" "$(id -un)"
```

### Native Sudoku client

The upstream Go v0.5.2-2 fixture verifies 32 configurations covering classic and packed uplink, raw TCP, legacy HTTP, WebSocket, and HTTP sessions. The tests include a 65,534-byte TCP echo, a 60,000-byte domain datagram, and repeated replies to IPv6 UDP. [Go peer](../tests/fixtures/sudoku/main.go) · [Protocol settings](Transports.md#sudoku)

Build the peer with `go -C tests/fixtures/sudoku build -mod=readonly -o ../../../target/sudoku-peer .`, set `CORDUIT_SUDOKU_PEER` to its path, and run `cargo test --locked --all-features --lib native_sudoku_tcp_and_datagrams -- --ignored`.

### Sudoku SOCKS5 bridge

In an isolated Linux network namespace, set `CORDUIT_SUDOKU` to the official v0.5.2-2 binary. Run `cargo test --locked --all-features --test transport_interop -- --ignored --exact sudoku_official_socks5_bridge`. It verifies half-close, dual-stack datagrams, stable mappings, and client isolation. [Test](../tests/transport_interop.rs) · [Peer release](https://github.com/SUDOKU-ASCII/sudoku/releases/tag/v0.5.2-2)

## Profiles and HTTP actions

### Module imports and HTTP actions

| Corpus or suite | Result |
| --- | --- |
| Offline ClashModule import | 797 of 827 archived documents passed strict import. Of the accepted documents, 455 referenced external scripts or files. |
| Local HTTP response replays | 32 of 454 script identifiers covered across 24 documents. Of 36 verified document/identifier pairs, 34 rewrote a body and two returned an authorized redirect. |
| Panel fixtures | Six WASM panels tested against local inputs and peers. |

These results cover profile import, manifests, and host-supplied WASM actions. Use `cargo test --locked --all-features --test profile_edits` for offline tests. The corpus preparation and response replay scripts verify the pinned inputs before running. [Profile workflows](Profile-Workflows.md) · [Corpus preparation](../scripts/prepare_clash_corpus.py) · [Replay report](../scripts/check_response_replays.py)

## Platform and client integration

### LAN discovery and file transfer

On Ubuntu, two unprivileged LocalSend CLI 1.19.1 peers on veth-connected network namespaces discovered each other by alias. Three trials transferred 12 files of 1,048,579 bytes under ordinary and strict TUN routing. Every received byte matched. The fixture also checked A and AAAA, IPv6 multicast, ULA TCP, and route restoration. Run `scripts/check_localsend.py` with the local library and a verified LocalSend binary on a test host with `/dev/net/tun`. [Runner](../scripts/check_localsend.py) · [Linux record](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-localsend.txt)

#### Android LocalSend

Two Android API 35 x86_64 emulators ran LocalSend 1.19.1 on virtual Wi-Fi. Each mode completed two IPv4 file transfers of 1,048,579 bytes, one in each direction. The receivers' files matched the senders' SHA-256 digests and matched byte for byte. [Cleanup and read-back record](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/android-localsend-cleanup.txt)

| Mode | Completed file transfers |
| --- | ---: |
| VPN disabled | 2 / 2 |
| Ordinary VPN | 2 / 2 |
| Strict DNS | 2 / 2 |

### Native traffic policy

| Platform | Verified scope and pending work |
| --- | --- |
| Linux | Privileged fixtures exercise dual-stack TUN and TPROXY, cgroup v2 UID marking, route rollback, and teardown in isolated namespaces. [Linux tests](../tests/linux_tun.rs) |
| Windows Server 2025 | An elevated guest exercised WFP session isolation, Wintun forwarding, and restoration of owned routes and interface settings. [Wintun test](../src/netstack/windows_route/adapter/integration.rs) |
| Android | An API 35 emulator passed rooted TUN DNS and teardown. The UID-marking trial reached `BPF_LINK_CREATE` and returned `EPERM`. UID capture requires a compatible device. [UID policy tests](../tests/linux_tun/ebpf.rs) |
| Apple | Earlier cross-checks covered macOS and iOS. Portable Swift tests on Windows covered packet batching, backpressure, and app scope. Signed-device traffic and per-app MDM assignment need runtime verification. [Packet Tunnel](Apple-Packet-Tunnel.md) |

The native Windows backend has two test levels. `cargo test --locked --all-features --lib wintun::` checks ring layout, wraparound, publication order and shutdown without creating a network interface. Run the following cases in an elevated PowerShell session on a disposable Windows machine. The first checks a local ICMP exchange on a temporary adapter. The second verifies dual-stack egress and restoration of the adapter settings. Both can stage a signed driver in the Windows driver store.

```powershell
cargo test --locked --all-features --lib -- --ignored --exact wintun::verification::live_adapter_round_trip
cargo test --locked --all-features --lib -- --ignored --exact netstack::windows_route::adapter::integration::wintun_egress_and_restoratio
```

### ArcadiaPlus

Earlier Windows integration runs passed 65 Rust tests, 57 Flutter integration tests, and one packaged WASM check per default and all-feature DLL. The Flutter suite passed 768 tests with 14 skips. Android emulator checks covered discovery, VPN handover, and strict DNS. The ARM64 HarmonyOS package and bridge were inspected on Windows. Device authorization, trust-store access, and VPN traffic await a signed-device run. [Windows client record](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/windows-hot24-arcadia.txt) · [HarmonyOS package record](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery/ohos-hot15-arm64.txt)

## Local CI and fuzzing

```sh
python -B scripts/prepare_wiki.py --check
python -B scripts/benchmark_records.py
cargo test --locked --workspace --all-features
```

`python -B scripts/ci_local.py --list` lists the local CI checks. `python -B scripts/check_sing_box.py` verifies the pinned peer and runs the independent transport cases. [CI runner](../scripts/ci_local.py) · [sing-box runner](../scripts/check_sing_box.py)

### Coverage-guided fuzzing

```sh
python -B scripts/fuzz_profiles.py --runs 512
python -B scripts/fuzz_profiles.py --target wasm_transform --runs 4096
python -B scripts/fuzz_profiles.py --target wire_packets --runs 32768
```

The weekly workflow runs 50,000 profile, 100,000 WASM, and 1,000,000 packet iterations with a recorded seed. The default corpus and failure directories are under `target`. Pass `--seed` to repeat the sequence and `--work` to select a temporary directory. [Fuzz runner](../scripts/fuzz_profiles.py)

## Historical verification

Earlier results include the Windows half-close regression, Linux workspace and ABI checks, transport peer recipes, Android emulator runs, and mobile packaging. The detailed report and original samples are available at fixed revisions. [Historical integration report](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/wiki/Verification.md) · [Historical records](https://github.com/blueokanna/Corduit/tree/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery)
