# Integration verification

[简体中文](Verification.zh-CN.md) · [Integration guide](Home.en.md) · [Performance](Performance.en.md) · [Protocols](Transports.md)

Record the revision, build features, target triple, and peer version with each run. The tables distinguish workspace tests, independent peer trials, cross-compilation, and device checks.

## Windows PID routing and adapter acceptance

The x64 workspace passed 2,516 tests with default features, 2,663 with all features and 2,174 with `std` only. The three runs had zero failures and ignored 172, 194 and 72 cases respectively. An elevated run exercised three native cases separately. It matched both IPv4 and IPv6 Wintun datagrams to the correct child PID before filtering, with the allowed policy and after restoration. Local SOCKS5 routing and the TUN bridge use the same numeric rule. [PID setup](Platform-Access.md#route-local-clients-by-pid)

The acceptance archive includes the four standard-token failures and the elevated transcript. The final driver check returned `NotFound` when querying the PID callout. Both packages passed architecture, catalog generation and PDB identity checks. The verifier rejected both unsigned catalogs and both cross-architecture substitutions. [Windows test records](../benches/records/windows-pid-routing.zip)

## Windows TCP and Wintun regression run

The three feature sets ran independently on Windows x64. The targeted TCP, receive queue, Wintun, dial and WFP group passed 84 tests and skipped 2 privileged cases.[Test summaries and measurements](../benches/records/windows-relay-tuning.zip)

| Configuration | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| Default | 2,511 | 0 | 172 |
| All features | 2,658 | 0 | 194 |
| `std` with default features disabled | 2,169 | 0 | 72 |

Two loopback tests cover receive-window lifetime. One keeps downloads active while upload goes quiet, then checks the original upload window and the separate download timer. The other fills every permit, checks the initial and shared receive settings, and verifies that overload preserves the next socket's original size. The enlarged-queue requests share a 24 MiB process budget. [Windows tests](../src/common/stream/tcp/pool/window.rs)

Run `cargo test --locked --all-features --lib -- common::stream::tcp::pool::window:: wintun::session::` on Windows for the queue and reservation tests. Replay the stored Windows comparison with `python -B scripts/benchmark_records.py`. [TCP measurements](Performance.en.md)
Rust 1.97.0 and 1.100.1 agreed on pass and ignore counts for the default and all-feature runs. Rust 1.95.0 checked all features, `std`, `ip-tunnel` and the core configuration. C11 and C++17 hosts linked and loaded the Windows DLL. The sing-box suite passed 33 cases and the DNS suite passed nine. Independent peers, network changes and WireGuard benchmarks ran under separate filters. These groups overlap. Each table row counts a single workspace invocation.

### Platform integration build

The platform-access build ran on Windows 11 x64 with the locked workspace. The totals include integration and documentation tests. The same case may run in several feature configurations. Ignored tests require separate fixtures.

| Configuration | Passed | Failed | Ignored |
| --- | ---: | ---: | ---: |
| Default | 2,507 | 0 | 172 |
| All features | 2,654 | 0 | 194 |
| `std` with default features disabled | 2,165 | 0 | 72 |

Rust 1.97.0 and 1.100.1 returned identical default and all-feature counts. The `std` run used 1.100.1. The first 1.97 invocation stopped at `E0463` because its Windows standard library directory was empty. Both reruns completed using a separate sysroot populated from the distribution verified against Rust's installed channel manifest. [Workspace records](../benches/records/windows-platform-access.zip)

An intermediate build failed the immediate half-close check with Winsock error 10057. The final Windows single-address dial waits for `ConnectEx` completion and calls `SO_UPDATE_CONNECT_CONTEXT`. The regression case passed 32 consecutive invocations covering 2,048 connections. The ring, queue, WFP, socket and TCP subset passed 117 cases with three privileged cases ignored. Clippy with warnings denied, the module boundary test, the core build, public API docs and the C11 and C++17 contracts passed. The standalone sing-box suite passed 33 cases and the Go resolver suite passed nine. [Windows dial](../src/common/socket/connect_ex.rs) · [Portable contracts](../tests/ffi_contract.c)

`cargo check --locked --workspace --all-features --tests` also passed for Windows ARM64, Linux x64, macOS ARM64, iOS ARM64, Android ARM64 and x86-64, and OHOS ARM64. These checks exercise Rust conditional compilation. Each native runtime has its own acceptance criteria below. [Current build, results and errors](../benches/records/windows-platform-access.zip) · [Host integration](Platform-Access.md)

### Independent peers and stress checks

We ran these peer cases separately using `--ignored`. The serial and DNS selections share one network-change test. The archive lists the selected cases by name and gives SHA-256 digests for the peer executables. The workspace totals above count each feature configuration separately.

| Fixture | Current Windows result |
| --- | --- |
| Concord 0.1.1+3 and mihomo 1.19.36 | Both passed the Shadowsocks client checks. The mihomo trial included UDP over TCP. |
| sing-box 1.14.11 | 33 interoperability cases passed. A separate run with the Windows DLL exercised 18 IPv6 endpoint configurations for HTTP, SOCKS5 and Shadowsocks. |
| Go DNS and network changes | Nine resolver-suite cases passed. Eight use Go fixtures and one checks network generation changes. The serial group passed seven network-change tests and the native Sudoku test. |
| Independent protocol peers | Eight cases passed across HTTP/2 inspection, Naive HTTP/3, CSTP, GPST, AmneziaWG, SSH UDP and Mieru. The Mieru case runs multiple record modes. |
| Profile routing | Seven file formats, 44 domain and 24 process probes, process-name fallback, a UDP sender check and three verified chained transfers passed. |
| Rust and Python checks | 207 Python tests passed. The comparison replay checks four rounds of seven groups. Earlier paired records run through their own validators. |

The two manual release WireGuard benchmarks passed separately. Reproduce with the pinned sing-box path in `CORDUIT_SING_BOX`. [Timing code](../src/engine/outbound/ip_stack/wireguard_tests.rs) · [Measured rates](Performance.en.md) · [Workload archive](../benches/records/windows-platform-access.zip)

```powershell
cargo test --locked --release --all-features --lib wireguard_tests::wireguard_ -- --ignored --test-threads=1 --nocapture --skip interop
python -B scripts/check_ipv6_proxies.py --library $library --sing-box $env:CORDUIT_SING_BOX
python -B scripts/check_profile_paths.py --library $library --sing-box $env:CORDUIT_SING_BOX
```

### Wintun reservation tracking

The Windows x64 tests use unregistered rings. A 1 MiB ring has 262,144 aligned header positions. The cursor tracks up to eight owners with eight inline 32-bit offsets. The ninth simultaneous reservation allocates a 32 KiB completion bitmap. The test holds the first packet open, completes 512 later packets, then crosses the threshold and finishes in reverse order. It checks that the driver-visible tail advances only when the first owner finishes and that bitmap capacity returns to zero. A separate test repairs a malformed header and retries the same completion. [Session tests](../src/wintun/session.rs)

### DNS pressure and queue budgets

The local resolver fixture filled the proxied DoH slots and the TCP DNS queue. Corduit rejected one excess request and expired 68 upstream requests. All pending answers drained in 1,513 ms with a 1,500 ms upstream budget. The idle and saturated A P99 values were 127 and 76 µs. AAAA took 79 and 78 µs. These are single-run observations. [Pressure fixture](../tests/tun_dns_pressure.rs)

Each tunnel has separate 1 MiB payload budgets for ingress and egress. Four of the 128 receive slots and four maximum packet lengths are reserved for DNS at the admission boundary. The pressure tests check that a failed send restores both credits and closing a receiver wakes the correct session. [Queue tests](../src/netstack/tun.rs) · [Packet flow](../src/netstack/tun/packet_flow.rs)

### Earlier workspace run

The previous Windows x64 run included concurrent speed-test DNS and native Tsubasa changes. Rust 1.100.1 initially encountered a DNS reload timeout. The case passed in isolation and in the full rerun. [Archived suite totals and peer output](../benches/records/2026-12-30.zip)

| Toolchain | Default passed / ignored | All features passed / ignored | Failures in completed runs |
| --- | ---: | ---: | ---: |
| Rust 1.97.0 | 2,457 / 171 | 2,603 / 193 | 0 |
| Rust 1.100.1 | 2,457 / 171 | 2,603 / 193 | 0 |

### Reproduce the platform build

Run these commands from the repository root. For the Windows half-close test, each invocation opens 32 ordinary and 32 cancellable connections.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --no-fail-fast
cargo test --locked --workspace --all-features --no-fail-fast
cargo test --locked --workspace --no-default-features --features std --no-fail-fast
cargo check --locked --workspace --no-default-features --all-targets
cargo test --locked --no-default-features --test module_layers
cargo test --locked --all-features --test tun_dns_pressure -- --nocapture
python -B scripts/benchmark_records.py
python -B scripts/prepare_wiki.py --check
```

The recovery test uses a loopback listener with separate cancellable and ordinary dials. Each connection sends `query` before the target accepts, half-closes its write side and reads the target's reply. The same suite checks refusal from a reserved port and propagates the Winsock error to the caller before the relay starts.

```powershell
$case = 'common::socket::tests::freshly_duplicated_dial_delivers_fin_before_accept_and_keeps_the_read_half'
1..32 | ForEach-Object {
    $output = cargo test --locked --lib -- --exact $case --color=never
    if ($LASTEXITCODE -or !($output -match '^test result: ok\. 1 passed;')) {
        throw "Windows half-close failed in iteration $_"
    }
}
```

| Check | Result |
| --- | --- |
| Static checks | All-target, all-feature Clippy with warnings denied and Rust formatting passed. |
| Pinned peers | Concord 0.1.1+3, mihomo 1.19.36 and sing-box 1.14.11 passed the selected Windows cases. The comparison uses the same executable digests. |
| Rust 1.95 MSRV | `cargo check` passed on Windows x64 with all features, `std`, `ip-tunnel` and the core build. The seven target checks above used the current stable toolchain. |
| Android | This run checked ARM64 and x86-64. The API 35 emulator ran the x86-64 build. |
| HarmonyOS | Checked `aarch64-unknown-linux-ohos`. The bridge passed a C syntax check with the public N-API headers. |
| Hosted matrix | The updated Ubuntu Tsubasa TUN job and macOS/iOS runtime remain pending for these changes. [Workflow](../.github/workflows/ci.yml) |

## Public HTTPS speed test

The current Windows DLL completed both DNS configurations. The driver checked 8 MiB down and 2 MiB up per path with certificate verification enabled. The test used one transfer per cell. Both proxy paths used the pinned sing-box HTTP outbound. The server selected a different point of presence for the two system-resolver requests. [Current RPC results](../benches/records/windows-platform-access.zip)

| Resolver | Path | Server | Download (Mbit/s) | Upload (Mbit/s) | `/meta` (ms) |
| --- | --- | --- | ---: | ---: | ---: |
| System | Direct | LAX | 39.63 | 13.27 | 203.13 |
| System | sing-box | HKG | 70.76 | 29.28 | 84.96 |
| Concurrent DoH | Direct | LHR | 28.49 | 8.45 | 511.87 |
| Concurrent DoH | sing-box | LHR | 29.19 | 8.43 | 258.85 |

### Archived public transfers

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
python -B scripts/check_speed.py --library target/debug/corduit.dll --sing-box $env:SING_BOX
```

## Tsubasa and Nowhere interoperability

The earlier Windows trials used the Tsubasa v313.05 relay with outer IPv4 UDP and inner IPv4 and IPv6. The TCP origin ran a separate gVisor stack and verified each connection's tunnel source address. [Protocol settings](Transports.md#tsubasa-and-nowhere) · [Peer records](../benches/records/2026-12-30.zip)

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

Windows 11 x64 returned error 5 under the standard token at `SetupDiCreateDeviceInfoW` in both Wintun cases, `FwpmTransactionBegin0` in the dynamic WFP case and `FwpmCalloutAdd0` in the redirect case. The elevated run used a running BFE service. [Platform setup](Platform-Access.md) · [Acceptance runner](../platform/windows/wfp/acceptance.ps1)

| Current build | Result | Runtime check still needed |
| --- | --- | --- |
| Windows x64 and ARM64 | Windows x64 passed live Wintun ICMP, dual-stack egress and restoration and dynamic WFP filter isolation. A SOCKS5 test sent data through one process and rejected a second instance of the same executable. Both kernel packages passed InfVerif and Inf2Cat. | Both submission CABs and catalogs are unsigned. The PID redirect case stopped at the registration check for `CorduitPid`. The selected-process egress guard and transparent redirect still require Microsoft signing and live validation on each architecture. |
| Android 15 x86-64, API 35 | 56 runtime checks passed. The VPN app established a dual-stack tunnel, stopped and restarted. Each of two sessions verified three TCP and three UDP echoes of 1,200 random bytes through the emulator gateway. | Run on Android-compatible HarmonyOS 3 and 4 hardware. |
| Privileged Android 15 | Native TUN forwarded DNS and released the interface. Eight consecutive isolated TPROXY tests passed with a separate UID and veth origin. They covered IPv4/IPv6, bidirectional TCP, UDP source preservation, empty datagrams, resource conflicts and cleanup. | The kernel accepted `BPF_PROG_LOAD` and rejected `BPF_LINK_CREATE` with `EPERM`. The TPROXY tests exercise Netfilter. |
| macOS and iOS | Rust target checks passed. Swift sources parsed, and the portable packet-input fixture ran on Windows. | Build with the Apple SDK and sign the extension. Verify TCP half-close, UDP peer identity, network changes, per-app scope and PF anchor removal on authorized systems. |
| HarmonyOS NEXT | OHOS ARM64 Rust check and strict C syntax check of the N-API bridge passed. | Build and sign the ArkTS module with the target SDK. Verify process protection, dual-stack egress and teardown on a device. |

#### Device acceptance

Record the OS build, entitlement or service identity, engine hash and host version. For each capture path, use a dual-stack origin and a second UID or PID as the bypass control. Check the origin's peer address, the engine's inbound tag and the bytes in each direction. Revoke authorization during a transfer, reconnect and verify that closing the old session cannot stop its replacement. Compare routes, DNS settings and filters before startup and after shutdown.

An earlier Android fixture timed out on UDP. It placed the relay and origin in the same namespace. The relay's temporary reply socket could receive traffic intended for the mock origin when both bound the original endpoint. The current fixture moves the origin behind a veth pair, drops the client to a separate UID and uses the production policy helper for interception. [UID fixture](../tests/linux_tun/android_tproxy.rs) · [Datagram assertions](../tests/linux_tun/tproxy.rs)

The Android tests run in a new network namespace on a dedicated API 35 userdebug emulator. Build `cargo test --locked --target x86_64-linux-android --test linux_tun --no-run` with the NDK linker, copy the reported executable to `/data/local/tmp/corduit-net` and set mode `700`. The test embeds the checked-in shell policy. The selected UID must traverse both listeners, and the direct origin must observe a new upstream source port. The fixture compares both mangle tables, both policy databases and the owned route table before startup and after termination. [Test source](../tests/linux_tun/android_tproxy.rs)

```sh
adb -s "$SERIAL" shell su 0 unshare -n -- /data/local/tmp/corduit-net --ignored --exact ebpf::rooted_tun_forwards_host_routed_dns_and_stops
adb -s "$SERIAL" shell su 0 unshare -n -- /data/local/tmp/corduit-net --ignored --exact tproxy::android::dual_stack_relay_and_policy_teardown
adb -s "$SERIAL" shell su 0 unshare -n -- /data/local/tmp/corduit-net --ignored --exact ebpf::runtime_uid_policy_forwards_dns_and_cleans_up_on_stop
```

The following table summarizes earlier platform runs and the repository's privileged fixtures.

| Platform | Verified scope and pending work |
| --- | --- |
| Linux | Privileged fixtures exercise dual-stack TUN and TPROXY, cgroup v2 UID marking, route rollback, and teardown in isolated namespaces. [Linux tests](../tests/linux_tun.rs) |
| Windows Server 2025 | An elevated guest exercised WFP session isolation, Wintun forwarding, and restoration of owned routes and interface settings. [Wintun test](../src/netstack/windows_route/adapter/integration.rs) |
| Android | An API 35 emulator passed rooted TUN DNS and teardown. The UID-marking trial reached `BPF_LINK_CREATE` and returned `EPERM`. UID capture requires a compatible device. [UID policy tests](../tests/linux_tun/ebpf.rs) |
| Apple | Earlier cross-checks covered macOS and iOS. Portable Swift tests on Windows covered packet batching, backpressure, and app scope. Signed-device traffic and per-app MDM assignment need runtime verification. [Packet Tunnel](Apple-Packet-Tunnel.md) |

Run the ring and queue tests in a regular Windows shell. The tests exercise the native mapping, wraparound, concurrent publication, queue pressure and shutdown. `VirtualQuery` measures the committed ring mapping for a session before driver registration. The result excludes packet queues, allocator overhead and the rest of the process.

```powershell
cargo test --locked --all-features --lib -- wintun:: netstack::tun::wintun_io:: netstack::packet_queue:: --show-output
```

Run the first command under a standard token. Two instances of the same executable use the same SOCKS5 destination. One exchanges data and the other receives SOCKS5 status 2. The bridge fixture supplies live TCP and UDP endpoints before the first send.

```powershell
cargo test --locked --all-features --lib -- process_pid windows_loopback_pid local_pid_rules tun_bridge_routes_live_owners
./platform/windows/wfp/acceptance.ps1 -Action Test -Elevate
./platform/windows/wfp/acceptance.ps1 -Action Test -Elevate -IncludePid
```

Run the elevated cases on a disposable Windows machine. The first two can stage the signed Wintun package and verify ICMP, dual-stack egress and restoration of adapter settings. The third checks ownership of the WFP filters. With `-IncludePid` and a running `CorduitPid` service, the egress case also exercises the PID guard. The fourth case requires the signed service and IPv4 and IPv6 routes to the test destinations. It checks the original addresses and child PID at both TCP listeners.

```powershell
cargo test --locked --all-features --lib -- --ignored --exact wintun::verification::live_adapter_round_trip
cargo test --locked --all-features --lib -- --ignored --exact netstack::windows_route::adapter::integration::wintun_egress_and_restoration
cargo test --locked --all-features --lib -- --ignored --exact netstack::wfp::tests::dynamic_session_installs_and_removes_only_its_own_filters
cargo test --locked --all-features --lib -- --ignored --exact netstack::wfp::tests::pid_redirect_recovers_the_original_dual_stack_destination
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

### crates.io release checks

From a clean working tree, build the packaged source and then run Cargo's publish dry run.

```sh
cargo package --locked --jobs 1
cargo publish --dry-run --locked --jobs 1
```

Windows CI also builds the packaged source with one Cargo job. This limits concurrent compiler memory use when Windows reports `os error 1455` or rustc fails to load `core` or `std` metadata. Associated type errors such as `E0223` can follow those failures. With cached dependencies, add `--offline` to `cargo package` to verify the archive while the crates.io index is unreachable.

### Coverage-guided fuzzing

```sh
python -B scripts/fuzz_profiles.py --runs 512
python -B scripts/fuzz_profiles.py --target wasm_transform --runs 4096
python -B scripts/fuzz_profiles.py --target wire_packets --runs 32768
```

The weekly workflow runs 50,000 profile, 100,000 WASM, and 1,000,000 packet iterations with a recorded seed. The default corpus and failure directories are under `target`. Pass `--seed` to repeat the sequence and `--work` to select a temporary directory. [Fuzz runner](../scripts/fuzz_profiles.py)

## Historical verification

Earlier results include the Windows half-close regression, Linux workspace and ABI checks, transport peer recipes, Android emulator runs, and mobile packaging. The detailed report and original samples are available at fixed revisions. [Historical integration report](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/wiki/Verification.md) · [Historical records](https://github.com/blueokanna/Corduit/tree/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery)
