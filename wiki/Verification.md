# Integration tests

[简体中文](Verification.zh-CN.md) · [Integration guide](Home.en.md) · [Profile workflows](Profile-Workflows.md)

Record the engine revision, enabled features, client lockfile and target triple with each run. An offline import verifies local configuration. A successful network trial additionally requires a compatible peer, DNS policy and operating system permissions.

## Engine checks

### 0.5.2 dual stack and interoperability

The [Windows workspace retest](../benches/relay/2026-12-29-direct/windows-052-checks-final.txt) after the ARM64 and mobile trust store changes passed 2,425 tests with default features and 2,570 with all features. The respective 171 and 193 ignored tests are excluded from those totals. Four builds without default features, both Clippy runs and formatting passed. The HarmonyOS ARM64 library and tests compiled with all features and warnings treated as errors. This last check did not run on a device.

The [Ubuntu 24.04 retest](../benches/relay/2026-12-29-direct/linux-052-dual.txt) used one default-feature library built with Rust 1.97.0. Each of three trials ran the bilingual Mesh examples, two independent Tailscale `derper` servers and the official sing-box 1.14.11 peer. The examples verified 36 bidirectional TCP connections. IPv6-only HTTP, SOCKS5 and Shadowsocks listeners handled 108 TCP streams and 72 UDP exchanges. All three trials checked seven rule formats, ten application presets, live process ownership and nine hop destinations each. The fallback kept the same middle and exit after the primary stopped.

The first trial and a separate run of the [Linux CI network namespace step](../.github/workflows/ci.yml) each passed all 19 DERP tests. The step assigns two local addresses before dropping privileges. The [outage results](Paths-and-Mesh.md#duplex-tcp-retransmission-during-regional-failover) distinguish UDP submissions around process termination from requests sent after both devices observed recovery. These tests use local peers and do not establish public IPv6 reachability.

The `native` build delegates inbound TLS handshakes to Courierust 1.1.4 and updates mobile CA loading. The [Windows joint suite](../benches/relay/2026-12-29-direct/windows-052-joint-native.txt) passed all 135 tests, retaining the 132 from `ack` and adding fragmented retries, CA directory selection and verification time. In [three concurrent dialing runs](../benches/relay/2026-12-29-direct/windows-052-tcp-native.txt), only the IPv6 sing-box listener was reachable. Every run confirmed both blocked IPv4 control connections. After 24 bidirectional transfers each process had 14 threads and no pending SYNs.

The first [overlapping builds](../benches/relay/2026-12-29-direct/windows-052-native-initial.txt) exhausted Windows commit capacity. After shutting down the Linux guest and staggering the builds, the [`native` workspace](../benches/relay/2026-12-29-direct/windows-052-checks-native.txt) passed 24 suites in each configuration. Default features had 2,425 passes and 171 ignored tests. All features had 2,570 passes and 193 ignored tests. The 59 selected tests passed three times. Four `--no-default-features` checks, formatting and both all-target Clippy runs passed. The `thumbv6m-none-eabi` build checks protocol cores only.

The [same Windows revision](../benches/relay/2026-12-29-direct/windows-052-interop-native.txt) passed both C11 and C++17 contracts with the default DLL and all 33 official sing-box cases across three test binaries. Separate runs covered [IPv6 proxy endpoints](../benches/relay/2026-12-29-direct/windows-052-ipv6-native.txt), [rule import and proxy chains](../benches/relay/2026-12-29-direct/windows-052-profile-native.txt) and [six slow DoH trials](../benches/relay/2026-12-29-direct/windows-052-dns-native.txt). The [Linux guest](../benches/relay/2026-12-29-direct/linux-052-dial-native.txt) passed 106 tests with 23 ignored. It also exercised cancellation, Headscale over DERP and LocalSend over a real TUN.

The earlier [`ack` workspace](../benches/relay/2026-12-29-direct/windows-052-checks-ack.txt) passed with both default features (2,424 passed, 171 ignored) and all features (2,569 passed, 193 ignored). Its first all-feature run hit Winsock error 10048. The [HTTP forwarding fixture](../tests/http_forwarding.rs) now holds its port during initialization and verifies an address conflict before choosing a new port. [Twelve runs with two test threads](../benches/relay/2026-12-29-direct/windows-052-http-ack.txt) passed before running the workspace again.

The [December 30 joint suite](../benches/relay/2026-12-29-direct/windows-052-joint-ack.txt) passed 132 tests with one test thread and `--include-ignored --exact`. The run used two standalone Tailscale `derper` processes, Pion TURN, the Go DNS and Mesh peers and sing-box 1.14.11. It retained the [previous 123 cases](../benches/relay/2026-12-29-direct/windows-052-hosts.txt) and covered duplex TCP recovery, Hysteria, TUIC and concurrent dialing. [Eleven capabilities and deployment limits](Paths-and-Mesh.md) · [In-flight DERP outages](../benches/relay/2026-12-29-direct/windows-052-duplex-ack.txt) · [Earlier workspace and slow DoH](../benches/relay/2026-12-29-direct/windows-052-checks-hosts.txt)

To exercise two blocked IPv4 addresses alongside the IPv6 proxy on Windows, run `python -B scripts/check_tcp_race.py --library "$env:LIBRARY" --sing-box "$env:SING_BOX"`. The script first confirms both control SYNs, then takes a single TCP table snapshot immediately after 24 bidirectional transfers. [Six alternating pairs](../benches/relay/2026-12-29-direct/windows-052-tcp-race.txt) showed 48 residual SYNs with the threaded dialer and zero with caller-owned sockets in every pair. The build with TCP ACK correction also had zero residual SYNs in three further trials. The first control check that failed to observe both SYNs is retained. [IPv6 proxy tests on the same build](../benches/relay/2026-12-29-direct/windows-052-ipv6-ack.txt)

`courierust 1.1.4` continues to export `ThreadPool` from `courierust_pool`. Its HTTP/2 connection receive budget is opt-in. The [HTTP inbound](../src/engine/inbound/http/h2.rs) and MITM share a per-connection memory budget. [XHTTP](../src/engine/outbound/transport/h2.rs) and [Sudoku](../src/engine/outbound/sudoku/session/h2.rs) return stream credit as data drains. After the h2c 101 response, the reload test reads the complete response on stream 1 and checks rule counters before reloading and opening the next stream. [Earlier timing failure](../benches/relay/2026-12-29-direct/linux-052-h2-before.txt) · [Linux retest and three Headscale registrations per trial](../benches/relay/2026-12-29-direct/linux-052-headscale-lan.txt)

On Windows, set `LIBRARY` and `SING_BOX` to the corresponding paths and run `python -B scripts/check_ipv6_proxies.py --library "$env:LIBRARY" --sing-box "$env:SING_BOX"`. The official sing-box 1.14.11 peer listens only on `::1`. Local DNS supplies two IPv4 addresses without listeners and one reachable IPv6 address for the dual-stack name. Three runs verified 54 configurations, 108 bidirectional TCP streams and 72 UDP exchanges. The pinned proxy cases also check that no query reaches the DNS peer. [Initial UDP timeout and retests](../benches/relay/2026-12-29-direct/windows-052-ipv6.txt)

#### Android native runtime

The [0.5.2 Android run and earlier failures](../benches/relay/2026-12-29-direct/android-052-runtime.txt) used an API 35 x86_64 emulator and a test executable built with Rust 1.97.0 and NDK 28.2.13676358. Under UID 2000, the first handover passed in a fresh process, 66 main tests passed in 30.62 seconds and 19 tests against two official Tailscale `derper` 1.104.4 processes passed in 96.00 seconds. No selected tests were skipped. The main suite covered installed CA roots, both HTTPS speed paths and cancellation, DNS snapshots, Fake-IP, Mesh roaming and dual-stack TCP recovery after losing acknowledgements in both directions. The 19 DERP test names match the Windows and Linux records. The runner confirmed that the original ADB reverse mappings were restored.

The first two runs failed on hard-link creation and test directory permissions. The snapshot test passed after [staging the link on the emulator](../scripts/check_android_runtime.py) and letting the store create its own `0700` subdirectory. On the third run, three-device discovery timed out once during Gossip. With the same executable and the original six-second limit per discovery method, this test passed in the next three main runs and five separate runs of 3.65 to 4.16 seconds each. The cause of the timeout remains unknown. ADB disconnected twice during the third DERP test with two `tcp:0` registrations. One host log recorded `disallowed connect`. The full suite completed with distinct explicit ports.

#### ARM64 and `no_std`

The [cross-compilation record](../benches/relay/2026-12-29-direct/windows-052-arm-checks.txt) retains the initial `pmull` configuration warning and soft-float ABI errors. Rust's AArch64 `aes` compile-time feature includes PMULL. Runtime detection can check PMULL separately. The hardware implementations compile only for ABIs that allow NEON. `aarch64-unknown-none-softfloat` uses the software path.

With warnings treated as errors, six ARM64 targets and an extra `+aes` build passed with default features disabled. The soft-float assembly contained no `aese`, `aesd` or `pmull`. For HarmonyOS, Rust 1.97.0 checked four protocol cores together and Rust 1.100.1 checked the library and tests with all features. These checks cover compilation and instruction selection only.

#### Courierust 1.1.4 integration review

The main and fuzz locks resolve the same crates.io package with SHA-256 `433818930985eca7a3cbe6a5dee8e9292720f743fe0565c990f2573acb20ae41`. Direct references span 159 Rust files and 20 Courierust modules under `src`, nine files under `tests` and one benchmark. ArcadiaPlus uses Courierust through Corduit. Comparing the two published `src` trees for 1.1.3 and 1.1.4 found 67 changed files among 131 Rust files, including 11 additions.

| Call sites | Compatibility and capacity |
| --- | --- |
| [Inbound TLS](../src/engine/inbound/protocol/tls.rs) | Courierust sets the ServerHello and HelloRetryRequest record versions and handles fragmented ClientHello messages and the compatibility ChangeCipherSpec on retry. Vision still limits each read to one record to leave direct data in the same TCP segment untouched. |
| [Trust anchors and time](../src/common/roots.rs) | The process caches system roots. Connectors refresh `ClientConfig::now` each Unix second. HarmonyOS reads `/etc/security/certificates`. Android uses the legacy directory only when the Conscrypt APEX directory is absent. Each mobile platform uses one system store. |
| HTTP/1 and VPNs | HEAD responses keep the upstream content length. OpenVPN offers TLS 1.3 suites compatible with the ECDSA certificate curve. GPST and CSTP keep ECDHE with AES-GCM for TLS 1.2. |
| [HTTP/2 inbound](../src/engine/inbound/http/h2.rs) and [budget tests](../src/engine/inbound/http/h2/tests.rs) | Up to 128 concurrent streams per connection, a 256 KiB initial stream window and a 64 KiB header list. The application shares a 64 MiB body allowance. The extra connection window budget remains off because waiting for a complete body before calling `release_buffered` could stall a stream. |
| XHTTP and Sudoku | Both use `auto_release_credit: false` and return stream credit through `release_data` as data drains or is discarded. Connection credit is independent. |
| [Proxied DNS](../src/dns/proxied/stream.rs), [RPC](../src/rpc/server.rs) and [HTTP headers](../src/engine/inbound/http.rs) | Duplicate checks still use `get_all` after the `HeaderName` storage change. Buffered bodies are accessed through `as_bytes`. Speed downloads drain in chunks. |
| [Executor](../src/common/exec.rs) and [network changes](../src/common/socket/transport.rs) | The `ThreadPool` implementation moved to `threaded`. Its constructors, submission and worker count APIs remain available. Long blocking connections run separately. Dialers install the socket factory before reading the network generation because installation advances it. Windows TCP forwarding uses its own socket notifications and WSAPoll. |

#### Reproducing TLS 1.3 retries

`cargo test --locked --lib fragmented_tls_retry` splits the handshake headers of both ClientHello messages across records. It covers a missing compatibility record, a valid one and an invalid ChangeCipherSpec payload. The test closes the write side before Finished and checks the plaintext record versions, the retry random and whether a ServerHello follows.

With CPython 3.15 and OpenSSL 3.5, run `python -B scripts/check_tls_retry.py --library "$LIBRARY"` against the local shared library. The client verifies the `localhost` certificate on plain VLESS and Vision listeners. It offers either an X25519 share or only a P-256 share on the first flight. An OpenSSL message callback confirms the actual HelloRetryRequest. Each case completes TLS 1.3 and VLESS authentication and checks 4,099 bytes in each direction on IPv4 loopback.

[Three alternating rounds on Windows with OpenSSL 3.5.9](../benches/relay/2026-12-29-direct/windows-052-tls-native.txt) completed 12 connections each on `ack` with `HelloIo` and `native` after its removal. Each build received six retry requests. All 24 connections passed certificate verification and bidirectional payload checks.

### LAN discovery and file transfer

[After the TLS reader and system CA changes](../benches/relay/2026-12-29-direct/linux-052-dial-native.txt), Linux passed 106 focused tests with 23 ignored. Three Headscale trials verified three devices each. Nine stops with blocked SYNs took 92–97 ms. All six trials with one family blocked left no pending SYNs. LocalSend discovered peers by alias in both normal and strict routing modes. Four file transfers matched byte for byte. Dual-stack DNS, IPv6 multicast, ULA TCP and route restoration passed. The CA test used temporary directories. Reading the system store on mobile devices still needs verification.

The [December 30 Linux guest](../benches/relay/2026-12-29-direct/linux-052-dial-ack.txt) passed 103 focused tests with 23 ignored. Three Headscale trials each verified three registered devices with direct WireGuard traffic blocked. With DERP SYNs blocked, nine stops took 94–97 ms and left no pending SYNs. Six dual-stack trials found no losing SYN at the first TLS byte or after shutdown. The [first archive](../benches/relay/2026-12-29-direct/linux-052-ack-initial.txt) omitted `check_profile_paths.py`, so LocalSend could not start. The rebuilt fixture used the same library digest. All four file transfers passed. [Mesh and SNAT changes](../benches/relay/2026-12-29-direct/linux-052-mesh-ack.txt) · [Application rules](../benches/relay/2026-12-29-direct/linux-052-profile-ack.txt)

Use a disposable Linux system with Python 3.12+, iproute2, nftables, util-linux and `/dev/net/tun`. Point `LOCALSEND` at a verified [LocalSend CLI 1.19.1](https://github.com/localsend/localsend/releases/tag/v1.19.1) executable.

```sh
cargo rustc --locked --lib --crate-type cdylib
sudo python3 -B scripts/check_localsend.py --library target/debug/libcorduit.so --localsend "$LOCALSEND"
```

The [script](../scripts/check_localsend.py) runs two unprivileged official clients in separate network namespaces connected by veth. One endpoint runs a real TUN with `MATCH,REJECT`. Each sender discovers the other device by alias, with `224.0.0.167:53317` packets counted at the receiving interface. Three trials checked 12 random files of 1,048,579 bytes each in both directions under ordinary and strict routing. Every byte matched. Each trial checked dual-stack capture, local A and AAAA answers before and after transfers, and route restoration. IPv6 multicast to `ff02::fb`, its unicast reply and ULA TCP were separate socket tests. [Results](../benches/relay/2026-12-29-direct/linux-052-localsend.txt)

A [Windows Server 2025 guest](../benches/relay/2026-12-29-direct/windows-052-lan.txt) verified direct private IPv4 and ULA requests through the default WinINet client, WFP session cleanup, and Winsock multicast reception and unicast replies for the LocalSend, mDNS, LLMNR and SSDP groups under Wintun. The Winsock fixture uses local multicast loopback. Physical Wi-Fi and separate hardware remain untested.

### Earlier regressions

Run these commands from the Corduit root. The tests use local listeners and temporary directories. Tests requiring external binaries or elevated privileges have separate entry points.

The Windows receive buffer candidate passed 2,427 all-feature workspace tests on Windows x86-64, with 167 ignored. All 45 targeted relay regressions passed, including the Windows buffer budget and preservation of larger receive buffers. Separate peer runs passed 32 sing-box cases, three Concord, mihomo and GOST cases, and six QUIC cases. The preceding hardened build passed 2,421 all-feature workspace tests on Ubuntu. C11 and C++17 contracts linked and ran against native libraries on both platforms. [C ABI tests](../tests/ffi_contract.c) · [Relay measurements](Performance.md#共享转发线程的配对复测)

After removing the receive buffer experiment and its two Windows-specific tests, the Windows workspace passed 2,425 tests with all features, zero failures and 167 ignored. Clippy passed for all targets with warnings treated as errors. [Why the adjustment was reverted](Performance.md#windows-八路下载十轮复核)

One diagnostic run reused an experimental executable from a shared Cargo target directory. The executable digest exposed the mismatch. We archived that run separately, rebuilt the library and driver, and verified all eight new samples. In round two, seven Corduit downloads finished within 35.03 ms. The last stream finished writing at 90.36 ms and completed verification at 90.84 ms. The four-round diagnostic medians were 3,248.60 MiB/s for Corduit and 4,203.55 for Concord. [Final trace](../benches/relay/windows-x64-2026-12-27-parallel-reviewed-trace.txt)

During the eight-stream review, the earlier Linux exhaustion test accepted a connection before the test released a descriptor. Filling the table with files left a race with temporary descriptors. The isolated child now lowers `RLIMIT_NOFILE` to three after opening the sockets and waits for `accept` to return `EMFILE`. It restores the limit, verifies delivery of the queued connection and stops under the lower limit. All 40 targeted tests, 30 additional exhaustion runs and the three privileged TUN cases passed on Ubuntu. [Listener regression](../src/common/listener.rs)

Corduit's TLS 1.3 and QUIC tests both reject the test CA's client-authentication-only leaf. OpenSSL also returned error 26 for `sslserver` and accepted the same leaf for `sslclient`. The IKEv2 test checks the configured gateway identity against the signed `IDr` and the certificate SAN. A fixed-path QUIC test checks that the response carries the authenticated challenge and that the datagram is padded to 1,200 bytes. [Certificate and path checks](Security.md)

The controller regression keeps an HTTP connection open across a secret rotation and checks that the next request with the old secret is rejected. It verifies rollback after a failed bind or profile update, then checks rebinding and shutdown. [Controller regression](../tests/controller_reload.rs)

```sh
cargo test --locked --all-features --lib -- rejects_a_trusted_client_auth_only_certificate gateway_identity_uses_the_certificate_san path_response_uses_the_authenticated_challenge_and_minimum_datagram_size
cargo test --locked --all-features --test controller_reload
```

On Windows or Linux, `python scripts/ci_local.py --list` lists the local CI checks. Run `python scripts/ci_local.py --filter module_layers` for the dependency-boundary check, or omit the filter to run all listed checks serially. The runner prints the path to the full log. [Local CI runner](../scripts/ci_local.py)

`python3 scripts/source_sizes.py` compares Rust sources under `src/` with `HEAD`, including new files. The Linux CI summary uses the first parent of the tested commit. A moved file appears as new. Counts include tests and comments. Use the dependency test below to check which modules a change connects.

```sh
cargo test --locked --no-default-features --test module_layers
cargo test --locked --no-default-features --features std --lib engine::config::validator
cargo test --locked --all-features --lib engine::config::
cargo test --locked --all-features --lib engine::wasm_vm::tests
cargo test --locked --no-default-features --features quic --lib outbound::quic_session::
cargo test --locked --all-features --test connection_dns
cargo test --locked --all-features --test udp_network_generation --test dns_socket_factory
cargo test --locked --all-features --test http_forwarding
cargo test --locked --all-features --lib -- shared_direct_reader udp_reply_uses_the_pinned_datagram_port
cargo test --locked --all-features --lib -- live_listener_ live_refresh_ shared_trusted_code_ named_scripts_ wasm_rewrites_request_
cargo test --locked --all-features --lib native_dial_and_selection_keep_their_instance_across_reload
cargo test --locked --all-features --lib ordinary_connect_returns_one_reply_after_dial_or_rejection
cargo test --locked --all-features --lib authenticated_udp_association_reuses_control_and_delivers_multiple_replies
cargo test --locked --all-features --lib -- nonblocking_submission_only_uses_the_live_mapping_of_its_owner udp_reply_uses_the_pinned_datagram_port_and_rejects_another_sender
cargo test --locked --all-features --lib outbound::group::
cargo test --locked --all-features --lib terminates_client_tls_decrypts_and_reencrypts_upstream
cargo test --locked --all-features --lib wasm_rewrites_request_and_response_inside_verified_tls
cargo test --locked --all-features --lib inbound::mitm::policy::tests
```

The [module test](../tests/module_layers.rs) scans platform and feature branches for imports, re-exports and qualified paths from `engine::config` into `inbound`, `outbound`, `routing` or `script`. It does not expand procedural macros. In a `std` build without `ip-tunnel`, the single-node validator must accept a valid CONNECT-UDP endpoint and reject CONNECT-IP with the missing feature name. The full build also checks ShadowTLS version, certificate verification aliases and every configured handshake name.

`connection_dns` uses two resolvers with different answers for `shared.test`. Reloading or stopping one engine must leave the other engine's live connection and resolver intact. The selector test uses identical group names and checks the actual UDP capability after changing one selection.

Install any custom Courierust socket factory before starting the first resolver or outbound session. Corduit retains an [existing factory](../tests/dns_socket_factory.rs). A [fresh-process test](../tests/udp_network_generation.rs) opens a UDP mapping before DNS initialization, verifies that the same port still works and then checks that a network change invalidates the mapping and discards late replies.

Live DNS tests switch upstreams on an open TCP connection and over UDP, retain the previous index after refresh failure and isolate in-flight queries across membership changes. A staged subscription uses the candidate profile's domain provider. TLS routing tests check the method, source address, rewritten URL and User-Agent against the actual rule hit.

Run `python scripts/check_android_runtime.py --ndk <ndk-directory> --serial <device-serial>` on an authorized ARM64 Android device. The [runner](../scripts/check_android_runtime.py) uses a temporary directory and removes the test files. In an earlier run a PLK110 passed 45 serial loopback tests. A separate process verified that a handover before the first persistent profile discards snapshots of unknown origin. The run left the installed APK, Wi-Fi and cellular settings unchanged.

For the 0.5.2 Android suite, install the matching Rust target and put `adb` on `PATH`. The default ABI is `arm64-v8a`. The runner verifies the uploaded executable's SHA-256 and checks the system trust store under the ADB shell identity. The two HTTPS speed paths use a private CA and a local server. No public throughput is measured.

To include Mesh, give the runner the device's non-loopback IPv4 address and the path to an official Tailscale `derper` executable for the host. For an x86_64 emulator, run the following from the repository root.

```sh
python3 -B scripts/check_android_runtime.py --ndk "$ANDROID_NDK_HOME" --serial "$ANDROID_SERIAL" \
  --abi x86_64 --derper "$DERPER" --ipv4 "$DEVICE_IPV4"
```

The two relays run on host loopback with separate certificates and identities. For each temporary host port the runner requests the same port on the device using `adb reverse --no-rebind`, checks both mappings with `--list` and removes its own mappings on exit. If a port is occupied, the run fails without replacing the existing mapping. Discovery uses the device's UDP interface. This setup exercises the Android client, TLS, region selection and the upgrade to UDP. It does not simulate a carrier NAT or the VPN service's socket protection.

Some API 35 images deny `link(2)` to the ADB shell. On an isolated `userdebug` emulator, add `--emulator-snapshot-link` to let `su 0 ln` create a second name for the shell's private test file. The runner checks the emulator serial, build type, QEMU property and shell UID before using `su`. All tests run as UID 2000. The DNS snapshot test checks the inode and link count, rejects the pair, accepts the file after removing the alias and rejects a symlink. The option is unavailable on phones.

- Simulate 2,050 unreachable Fake-IP dials after an early SOCKS5 acknowledgement. The client sends no FIN. Each reset must empty the connection table and permit immediate reuse of the same four-tuple. A single-address pool also checks that an old UDP association cannot deliver traffic to a new lease holder.
- Switch the same name between two loopback DNS servers, then revoke physical DNS. Both the engine and the open listener must stop returning old answers. Private queries must stay out of the default group. Other tests cover AAAA, negative answers and upstream CNAME loops through local aliases. To repeat these checks, run `cargo test --locked --all-features --lib -- --include-ignored network_change_ imported_dns_qx_alias_ --test-threads=1`.

To verify age keys, run `go build -o ../../target/age-peer .` in `tests/age_peer` and set `CORDUIT_AGE_PEER` to the executable's absolute path. From the repository root, run `cargo test --locked --all-features --lib age_keys_with_go_peer -- --ignored`. Corduit generated 16 disposable key pairs each for X25519, MLKEM768-X25519 and OpenSSH Ed25519. The [Go peer](../tests/age_peer/main.go) parsed all 48 pairs using `filippo.io/age` 1.4.0, encrypted a message, decrypted it and verified the plaintext for each pair. The peer performs file encryption and decryption. This test covers key interoperability only.

The Fake-IP regressions check provider-reference validation, GeoSite matching and live provider updates. SolidTCP tests cover the exclusion decision on intercepted UDP and TCP. The Material Symbols tests check valid axis settings through YAML and RustBinary round trips and reject invalid values. [Configuration tests](../src/engine/config/import/tests.rs) · [Router tests](../src/engine/routing.rs) · [SolidTCP tests](../src/netstack/solidtcp/dns.rs)

The TLS tests create two independent CAs. The proxy checks the origin certificate against the origin CA and the client checks the proxy leaf against the inspection CA. A WASM guest changes the request path and user agent, preserves the original query, removes the response server name and sets `Cache-Control`. The tests also check that malformed decisions and busy workers return HTTP 502, and that a HEAD response contains no body.

The [TUN bridge test](../src/engine/inbound/mitm/tun_tests.rs) uses separate trust roots to distinguish inspection from TLS passthrough. Run `cargo test --locked --all-features --lib tun_mitm_`. It checks the two listener allowlists, SNI, ALPN, original destination IP, source port, DSCP and revocation on an open connection. It uses the in-process TUN registration path on loopback and requires no OS tunnel device.

Build the [Go client and origins](../tests/fixtures/inspection-h2/main.go) with `go build -o target/inspection-h2 tests/fixtures/inspection-h2/main.go`. Set `CORDUIT_INSPECTION_H2_PEER` to the executable's absolute path and run `cargo test --locked --all-features --test inspection_h2 -- --ignored --nocapture`. One authenticated CONNECT carries a held request, a rewritten POST, local responses and a new request after revocation. The client verifies that the other streams finish before it releases the held response and that the original policy still applies to it. Both HTTP/2 and HTTP/1.1 TLS origins run this sequence. The HTTP/2 origin also checks stream cancellation and a 320 KiB gRPC payload with status trailers.

Both origins check Brotli request and response rewriting, removal of stale encoding headers, the default `identity` request and an explicitly selected `gzip, deflate, br` list. A truncated Brotli upload receives HTTP 400. Separate policy tests cover HEAD, Range, an absent header, oversized optional scripts and URL changes that enter or leave body inspection.

The Go client checks a HEAD representation length of 4,000,000,000 bytes at both origins and 2 bytes for a local reply. It verifies no body for HEAD, 204, 205 and 304. The 204 and 304 fixtures omit the length and 205 carries zero. The [buffer tests](../src/engine/inbound/http/h2/tests.rs) fill the connection budget with another stream and verify these replies still complete without reserving DATA. Separate HTTP/1.1 tests preserve an explicit 304 representation length.

Go calculates SHA-256 and SHA-512 for empty and 320 KiB bodies in both directions. Both origins verify upload trailers. Bad upload digests and conflicting request transforms return 400 without reaching the origin. Duplicate, oversized, extra or credential-bearing upload trailers and header/trailer duplicates trigger `PROTOCOL_ERROR` on the affected stream. Go uses a separate pool for these cases because its HTTP/2 client retires the connection after that reset. Invalid or repeated origin digests return 502. A Brotli rewrite removes the original digest, while the unchanged gRPC payload retains its digest and status trailers.

Build the [Go DNS peer](../tests/fixtures/dns/main.go) with `go -C tests/fixtures/dns build -mod=readonly -o ../../../target/dns-peer .` and set `CORDUIT_DNS_PEER` to its absolute path. Run `cargo test --locked --all-features --lib -- --include-ignored --test-threads=1 with_go_resolvers proxy_dns_ explicit_doh_groups_`. Three `[Host]` policies survive RustBinary export and send separate queries over TCP, DoQ and DoH3. The peer checks framing, TLS server names and the custom HTTP/3 path. The default UDP resolver must receive no query.

The [SOCKS5 peer](../tests/fixtures/dns/proxy.go) checks TCP DNS, DoT and DoH through nested selectors. Tests cover node bootstrap, rejected certificates and names, redirects, mismatched DNS IDs, truncated frames, retries and reloads. `Age: 13` and `max-age=30` leave 17 seconds. `no-store` yields zero. The [cache tests](../src/dns/proxied/tests.rs) check eviction, late answers, worker failure, retained permits after timeout and cancellation during a network change. Run these tests serially because the last case changes the process network generation.

The DoH race on ports 8450 and 8451 uses a new synchronization channel for each query pair. Both requests must arrive before 8451 returns a mismatched DNS ID. Only after Corduit closes that connection can 8450 return `192.0.2.23`. This checks concurrent dispatch, response validation and recovery across reloads without relying on relative network latency.

The [UDP ASSOCIATE peer](../tests/fixtures/dns/udp.go) terminates QUIC inside SOCKS5 and checks the source address and destination on each packet. DoQ cases cover a missing FIN, extra bytes, truncation and the DNS transaction ID. DoH3 cases check the POST authority and path, split DATA frames, media type, redirect rejection and cache lifetime. Separate tests switch outbound modes on isolated engines and verify that a rejected route cannot reuse a cached answer. A controlled two-server lookup checks that the first valid response cancels a blocked peer.

`imported_host_ordered_patterns_and_system_snapshot_route_engine_and_client_queries` checks resolver order, a host-supplied DNS snapshot and a UDP cache hit over TCP with a new query ID. The [proxy host tests](../tests/profile_edits/proxy_hosts.rs) check the final destination, intermediate hop and UoT control names. For both UoT versions the two-hop relay accounts for nine bytes uploaded and six downloaded across one-shot and persistent exchanges.

An ordinary SOCKS5 CONNECT client waits until the upstream handshake completes. The test covers replies 0 through 8 and maps unknown status values to general failure. When IP-based sniffing needs the first client bytes, the proxy may have to acknowledge CONNECT earlier. UDP tests keep the control connection open, submit twice and check multiple replies. The [delivery model](Home.en.md#transport-checks) varies by transport.

The [group tests](../src/engine/outbound/group/failover_tests.rs) replace a file subscription while a SOCKS5 handshake is waiting. They check both refusal and success, including which peer receives the first application bytes. A retired endpoint must not update the new group’s health, dial timing or TLS response timing. Nested policies share a five-attempt limit. An HTTP CONNECT peer returns 401, 403, 407 and 502 in separate connections. Only the 502 response permits another dial. No application bytes may reach the refusing peer.

## Rule sets and WebAssembly

Build the [profile policy](Profile-Workflows.md#build-the-local-policy) before running `profile_policy`. One test builds a separate copy with minimal groups, `PROTOCOL,QUIC` and per-endpoint DNS enabled. The default policy declares 44 MRS resources. The optional QUIC rule adds `geosite/cn.mrs`. Set `CORDUIT_POLICY_MRS_DIR` to the snapshot root to check all declared files against their domain or address behavior. Record the snapshot revision or file digests because upstream branch contents can change.

Set `CORDUIT_SING_BOX` to the absolute path of a verified sing-box 1.14.11 executable with WireGuard and gVisor. The [SRS comparison](../tests/srs_interop.rs) compiles rules with sing-box, compares exact domains, suffixes, IP ranges and logical conditions, then verifies that unsupported updates retain the last good set.

The [transport tests](../tests/transport_interop.rs) run authenticated SOCKS5, Shadowsocks and VMess against separate peers. Each test checks a single-hop HTTP probe, an HTTP CONNECT second hop and two UDP submissions on one mapping with two replies each. The VMess test also interleaves replies for two clients using the same destination and checks that surplus replies from blocking exchanges stay isolated. Other tests cover three-hop Shadowsocks, Naive HTTP/2 authentication and userspace WireGuard in direct and chained configurations. The peer routes only the test destinations to local services.

```sh
python3 scripts/check_sing_box.py
```

The [runner](../scripts/check_sing_box.py) now checks 33 named tests across three binaries. The original 32 passed on Ubuntu 24.04.5 x86_64 and Windows x64 with sing-box 1.14.11 on December 27. The [December 30 Windows run](../benches/relay/2026-12-29-direct/windows-052-interop-ack.txt) passed all 33, including Hysteria2 fallback from silent IPv4 to IPv6. CI verifies the release archive before starting the peer. The Snell v4, Trojan, VLESS and Shadowsocks listener tests use 18 sing-box client configurations. They cover VLESS length framing, PacketAddr, XUDP and Vision over TLS 1.3 with XUDP, plus Shadowsocks 2017 and 2022. Each run checks bidirectional TCP, repeated UDP submissions, two replies to the first datagram and a stable origin-side mapping. Separate tests cover Snell v6 in both directions, TUIC v5 and both Hysteria versions.

The same Windows record covers C11 and C++17 clients linked to the default DLL, 65 tunnel regressions with 18 external or manual cases skipped, and 11 policy tests. The rebuilt Wasm module matched the hash used by the [ArcadiaPlus bridge tests](../benches/relay/2026-12-29-direct/windows-052-bridge-ack.txt). The tests include a 512-endpoint subscription, the trusted input limit and preservation of providers across an FFI edit.

The [VLESS tests](../src/engine/outbound/vless/interop.rs) use a second local TLS 1.3 service for REALITY. They exercise TCP, Vision, gRPC, HTTP/2, WebSocket and HTTPUpgrade with XUDP. TCP and Vision also reject a wrong public key and a wrong short ID. Vision verifies three 12,000-byte round trips inside a nested TLS connection. Other cases exercise explicit plaintext VLESS and the HTTP/2 transport shared by VMess and Trojan.

The [Warp2Clash test](../src/engine/outbound/ip_stack/wireguard_tests/warp.rs) uses a sing-box userspace WireGuard endpoint and a local adapter for the three reserved bytes. It checks dual-stack TCP and UDP, CNAME resolution, TCP retry after truncation, a mismatched DNS transaction, secondary resolver selection, NXDOMAIN and cancellation. This test never contacts Cloudflare.

The SOCKS5 tests exercise UoT v1 and v2 in both directions. `authenticated_socks5_uot_versions` connects to an authenticated sing-box server and checks IPv4, IPv6, remote DNS, multiple replies and client isolation. `socks5_ingress_uot_with_sing_box` connects sing-box to Corduit's SOCKS5 and mixed listeners. Only UDP requests matching the listener tag, authenticated user and loopback destination can reach the origin. The test checks IPv4 and IPv6 replies, stable mappings and two-client isolation. Omit `udp-over-tcp` for standard UDP ASSOCIATE. [Test source](../tests/transport_interop.rs)

`relay_uot_with_sing_box` runs SOCKS5, Shadowsocks 2017 and Shadowsocks 2022 AES-128 exits with both UoT versions. Only the entry resolver knows the exit's hostname. The test checks TCP, UDP to IPv4, IPv6 and peer-resolved names, multiple replies and two-client isolation. A separate library test replaces a chain member and checks association retirement. `http_forwarding` matches the configured tag, transport and actual source port on plain requests and CONNECT through both HTTP and mixed listeners. [Relay peer test](../tests/transport_interop.rs) · [HTTP routing test](../tests/http_forwarding.rs)

The [Shadowsocks 2022 listener tests](../src/engine/inbound/protocol/tests/sip022.rs) pair each of AES-128, AES-256 and ChaCha20 with native UDP, UoT v1 and UoT v2. In the other direction, seven configurations cover native UDP for all three methods, one SIP023 identity key for each AES method, AES-128 with UoT v1 and ChaCha20 with UoT v2. These cases check IPv4, IPv6, remote DNS and two simultaneous clients. The three-hop test runs separately for 2017 and 2022, including 65,535-byte and 65,536-byte writes and a reply after half-close. A local test changes the UDP source port and checks replay rejection across a listener restart. Longer identity chains have no independent peer coverage.

VMess runs with plain UDP, PacketAddr and XUDP on IPv4 and IPv6. Plain UDP and XUDP also test remote name resolution and delivery to the original domain callback. PacketAddr rejects names before submission. PacketAddr and legacy UoT lack an initial destination. The [test peer](../src/engine/outbound/test_peer.rs) uses an authenticated loopback UDP relay to restrict forwarding to the test addresses and ports.

Domain tests cover AnyTLS with UoT v1/v2 and Snell v4/v5 clients. The Snell server uses sing-box's v5 listener. Only the peer maps `v4.test` and `v6.test` to loopback. It keeps the IP in replies with `udp_disable_domain_unmapping`. The test checks the IP, port, mapping and two responses to each submission. The AnyTLS test also retires an idle TLS session on a simulated network change.

With `CORDUIT_SING_BOX` pointing at sing-box 1.14.11, run `cargo test --locked --all-features --lib sing_box_snell_v6 -- --ignored` for TCP and UDP interoperability in both directions in all three v6 modes. `reference_server_shadowtls_legacy` checks v1 with TLS 1.2 and v2 with TLS 1.2 and 1.3, including session tickets, a multi-record echo and a TCP half-close. [Snell tests](../src/engine/outbound/snell.rs) · [ShadowTLS test](../src/engine/outbound/shadowtls/legacy.rs)

The AmneziaWG fixture pins the official Go device at `v3.1.20261221`. Build it with `go -C tests/fixtures/amneziawg build -trimpath -o ../../../target/amneziawg-peer.exe .`, set `CORDUIT_AMNEZIAWG_PEER` to that executable, and run `cargo test --locked --lib amneziawg_interop_with_official_device -- --ignored`. The two settings exercise fixed and ranged headers, PSK authentication, TCP and repeated UDP replies. [Fixture](../tests/fixtures/amneziawg/main.go) · [Test](../src/engine/outbound/ip_stack/wireguard_tests.rs)

For embedded builds, `snell-core` provides the v6 shaping profile, `shadowtls-core` provides v2 record headers and handshake HMAC, and `wireguard-core` includes AmneziaWG datagram framing. The three features were checked together on `thumbv6m-none-eabi` with Rust 1.95.0 and default features disabled.

The [Hysteria2 test](../src/engine/outbound/quic_interop.rs) changes the process-wide network generation while a UDP exchange is pending. It checks that late replies from the old mapping are discarded and that the next submission can receive replies. Run the peer tests serially. This test simulates the host notification and does not switch physical interfaces.

Build the [CSTP](../tests/fixtures/cstp/main.go) and [GPST](../tests/fixtures/cstp/gpst.go) peer with `go -C tests/fixtures/cstp build -mod=readonly -o ../../../target/ssl-vpn-peer .`. Set `CORDUIT_CSTP_PEER` to the executable's absolute path. Run `cargo test --locked --no-default-features --features ip-tunnel --lib -- --include-ignored --test-threads=1 ssl_vpn:: cstp:: gpst::`. The [tests](../src/engine/outbound/ssl_vpn/tests.rs) use Go TLS 1.2 and 1.3 with a private gVisor network. They cover 65,537-byte TCP transfers with half-close, two replies per UDP datagram from zero to the negotiated payload limit, split routes, DNS with excluded answers, liveness and gateway shutdown. The GPST peer also checks form encoding, fixed-length and chunked XML, and a fragmented `START_TUNNEL` marker. These tests use temporary certificates and local session values. They do not establish compatibility with a production Cisco or Palo Alto gateway.

Run `cargo test --locked --all-features --lib sstp` to exercise the PPP state machine and the local TLS peer. Tests cover cancellation, endpoint failover, authentication refusal, IPCP, and IPv6CP identifier collisions and acknowledgements. The dual-stack test verifies SSTP binding before network negotiation, a coalesced echo request, IPv4 UDP, IPv6 UDP with both source scopes, and an IPv6 TCP exchange. [Tests](../src/engine/outbound/sstp.rs)

For an independent SSTP check, configure an IPv4 UDP echo service and an HTTP endpoint reachable through PPP. Set `CORDUIT_SSTP_PORT` and `CORDUIT_SSTP_CA_CERT` (PEM file path). Supply `CORDUIT_SSTP_USER` and `CORDUIT_SSTP_PASS` through the test environment. Use `CORDUIT_SSTP_SERVER`, `CORDUIT_SSTP_SNI`, `CORDUIT_SSTP_UDP_TARGET` and `CORDUIT_SSTP_HTTP_URL` to override the endpoints below. Run once per authentication method with a matching server configuration.

For IPv6, set `CORDUIT_SSTP_IPV6_ADDRESS` to the static address routed through the PPP link or `link-local`. Set `CORDUIT_SSTP_UDP_TARGET` and `CORDUIT_SSTP_HTTP_URL` to reachable IPv6 endpoints on that link. Use brackets around IPv6 literals in both values.

```sh
CORDUIT_SSTP_AUTH=pap cargo test --locked --all-features --lib sstp_interop_with_external_server -- --ignored
CORDUIT_SSTP_AUTH=mschapv2 cargo test --locked --all-features --lib sstp_interop_with_external_server -- --ignored
```

The isolated Alpine Linux VM used accel-ppp 1.13.0-r1 on `127.0.0.1:443` with SNI `vpn.example.com` and SHA-256 binding. PAP and MS-CHAPv2 both completed IPCP, returned `ping` from `10.126.126.1:9998` and passed an HTTP probe to `http://10.126.126.1:8081/`. EAP-MSCHAPv2 has local state-machine coverage only. The VM had no external network interface.

The [association test](../src/engine/outbound/uot/interop.rs) uses both `127.0.0.1` and `::1` as UDP destinations. It exercises UoT v1 and v2 over AnyTLS, Naive and Shadowsocks 2017, plus native Trojan framing. Two clients send two requests each. The origin checks distinct, stable source ports and sends two replies per request in reverse client order. Each reply must reach the correct client with the original target address.

Windows CI verifies Concord `v0.1.0+3` and `v0.1.1+3`, mihomo `v1.19.36` and GOST `v3.3.3` before running each peer. Both Concord releases and mihomo connect from loopback SOCKS5 to Corduit's authenticated Shadowsocks listener using TCP and native UDP. Mihomo also runs with UoT v1 and v2. Corduit connects to the GOST server over IPv4 and IPv6, with both immediate and deferred status, and verifies authentication rejection. The GOST cases carry TCP and UDP to both address families and check stable mappings and two-client isolation. Set `CORDUIT_CONCORD`, `CORDUIT_MIHOMO` and `CORDUIT_GOST` to the verified binaries for local runs. [Test source](../tests/transport_interop.rs)

```sh
cargo test --locked --all-features --test transport_interop -- --ignored --exact --test-threads=1 concord_shadowsocks mihomo_shadowsocks_and_uot gost_v1_external_peer
```

The pinned sing-box tests run Hysteria v1, Hysteria2 and TUIC v5 with IPv4 and IPv6 QUIC endpoints and corresponding TCP and UDP origins. They also run an HTTP CONNECT second hop. Hysteria2 checks association retirement on a network change. Set `CORDUIT_TUIC_V4` to tuic-server 0.8.5 and select `reference_server_tuic_v4_roundtrip` for the older protocol. On Windows that server requires an IPv6 loopback UDP origin. Both TUIC versions exercise `native` and `quic` modes. With incorrect credentials, the peer can close the connection after authentication or when the first stream opens. The origin must receive no connection. [QUIC tests](../src/engine/outbound/quic_interop.rs)

Windows CI verifies the release hashes and runs the standalone [TUIC v4 server](https://github.com/tuic-protocol/tuic/releases/tag/0.8.5), [TUIC v5 server](https://github.com/tuic-protocol/tuic/releases/tag/tuic-server-1.0.0), Hysteria v1, Hysteria2 and ShadowQUIC on loopback. Each case starts in a fresh test process. ShadowQUIC opens its first UDP association before TCP. To repeat the TUIC v5 case, set `CORDUIT_TUIC_V5` to tuic-server 1.0.0 and select `reference_server_tuic_roundtrip`. The [CI check](../.github/workflows/ci.yml) requires all six cases to run and pass.

[Hysteria v1.3.5](https://github.com/HyNetworks/hysteria/releases/tag/v1.3.5) sizes reply fragments from the advertised QUIC DATAGRAM frame limit. For a 1,200-byte UDP payload, Corduit advertises 1,171 bytes per frame, leaving 29 bytes for the short header, eight-byte connection ID, four-byte packet number and authentication tag. The frame limit includes the type and any length field. Set `CORDUIT_HYSTERIA_V1` to the verified executable and run `cargo test --locked --all-features --lib reference_server_v1_ -- --ignored --test-threads=1`. Both cases must pass, including a 2,400-byte UDP echo and rejection when the server disables UDP.

For [ShadowQUIC 0.4.16](https://github.com/spongebob888/shadowquic/releases/tag/v0.4.16), verify the release digest for your platform and set `CORDUIT_SHADOWQUIC` to the executable. Run `cargo test --locked --all-features --lib -- --ignored --exact engine::outbound::shadowquic::tests::reference_server_tcp_udp_and_authentication`. Confirm that one test ran. The [test](../src/engine/outbound/shadowquic/tests.rs) checks TCP in both directions, two independent UDP mappings to the same destination, two replies per request and rejection of an incorrect password. A rejected session must leave the cache empty.

The standalone Hysteria2 `v2.9.0` and ShadowQUIC `v0.4.16` Windows x64 executables both passed their exact peer cases on `f13b8e2`. Set `CORDUIT_HYSTERIA_V2` and run the exact case `engine::outbound::quic_interop::tcp::reference_server_v2_roundtrip` for the standalone Hysteria2 server. Concord `v0.1.1+3` also passed `concord_shadowsocks`. [Hysteria2 release](https://github.com/HyNetworks/hysteria/releases/tag/app%2Fv2.9.0) · [ShadowQUIC release](https://github.com/spongebob888/shadowquic/releases/tag/v0.4.16)

The Windows dependency-update run passed the independent sing-box, Concord, mihomo, GOST, TUIC v4 and v5, and Hysteria v1 and v2 checks. ShadowQUIC initially exited with `WSAEADDRINUSE`. The readiness probe could briefly bind the server's UDP port during startup. The test now waits for a successful authenticated handshake. Four successive runs passed the full TCP, UDP and wrong-password case. [ShadowQUIC test](../src/engine/outbound/shadowquic/tests.rs)

The [local listener tests](../src/engine/inbound/protocol/tests.rs) open two XUDP sessions to the same destination over one TLS connection. They check distinct source ports, interleaved replies, closing one session and reusing its ID. Shadowsocks tests reserve both TCP and UDP on each port before starting the engine. They send empty datagrams to a single-character host, check replay rejection across listeners and reloads, and verify isolation between engines. The rollback test keeps UDP occupied and releases TCP so only the UDP bind can fail. Separate IPv4 and IPv6 checks reject duplicate TCP listeners and unicast UDP bindings, then rebind after the first socket closes.

On Windows, an exclusive wildcard UDP socket can block a port that TCP just selected. `exclusive_udp_wildcard_only_retries_ephemeral_pairs` reproduces Winsock error 10013 with `SO_EXCLUSIVEADDRUSE`. A Shadowsocks listener requesting port zero releases TCP and tries a new port, up to 16 attempts in total. A fixed port returns the original error immediately.

DIRECT and ShadowsocksR tests keep the reply sink alive across a disconnect. A delayed packet for the retired mapping must never appear on the next association. The [earlier Xray run](Performance.md#vlessvmess-和-trojan-互通验证) covered 28 combinations. The current [matrix](../src/engine/outbound/vless/interop.rs) adds HTTPUpgrade for VLESS, VMess, VMess with XUDP and Trojan. Put a verified Xray executable and a disposable localhost `cert.pem` and `key.pem` in `CORDUIT_XRAY_DIR`. Run `cargo test --locked --all-features --lib xray_loopback -- --ignored --test-threads=1` for all 32 combinations.

`reference_server_stream_udp` exercises UoT v1 and v2 over HTTP CONNECT, SOCKS4a, NaiveProxy and Shadowsocks, plus Trojan's own framing. The [NaiveProxy tests](../src/engine/outbound/naive.rs) check certificate rejection, HTTP 407 and a SOCKS4a second hop over HTTP/2 and HTTP/3. Both tunnels resume bidirectional transfers after a 50 ms idle read timeout. Closing the write side twice succeeds, a later write fails and the client can still receive the peer's final bytes. The HTTP/3 case also cancels a blocked read. `reference_server_naive_h3_uot` verifies both UoT versions over QUIC.

`public_key_pins_match_der_spki_for_ec_and_rsa` checks EC and RSA leaf keys against digests calculated independently with Node.js. `naive_public_key_pins_survive_profile_and_subscription_import` covers RustBinary, subscription fields, conflicting aliases, malformed Base64 and the eight-key limit. Run `cargo test --locked --all-features --lib reference_server_naive_ -- --ignored --test-threads=1` with `CORDUIT_SING_BOX` set to check key mismatches, rotation and concurrent tunnels over both transports. A separate TLS peer verifies that a failed trust, hostname or key check receives no HTTP request.

Build the [quic-go peer](../tests/fixtures/naive-h3/main.go) with `go -C tests/fixtures/naive-h3 build -mod=readonly -o ../../../target/naive-h3-peer .` and set `CORDUIT_NAIVE_H3_PEER` to its absolute path. Run `cargo test --locked --all-features --lib -- --ignored --test-threads=1 naive_h3_pending_connect naive_h3_fixed_output`. The peer validates the CONNECT authority, credentials and padding headers, then sends 103 without a final response in the cancellation and deadline cases. The peer never opens the requested destination.

The same peer rejects any CONNECT carrying the marker from the wrong-key trial. That trial must return a public key mismatch before the peer observes a request. The test checks that no cancellation hook remains after each of the three outcomes.

The framing case checks eight records in each direction and the switch to unframed data. The client rotates 1, 2, 17, 3 and 257-byte buffers across split headers, empty records, 255-byte padding and a 65,535-byte payload. FIN during a header, payload or padding must report `InvalidData`.

Set `CORDUIT_SING_BOX` and run `python scripts/measure_naive.py --loopback`. The [driver](../scripts/measure_naive.py) prints the source digest of its temporary release build. Four runs used the same Windows x64 executable built with Rust 1.100.1, digest `2589666360e8ffbc9cb507ca80c86e38c1905ce4d3baf450233ae49bdd40ef2f`. The first overlapped another build.

Each [HTTP/2 memory test](../benches/relay/naive_receive.rs) reports the median of nine iterations after one warmup. The first six deliver 8 MiB each. `padded-fin` delivers 1,024 bytes with 255 bytes of Naive padding and outer HTTP/2 padding, using 1,200-byte input chunks and single-byte application reads. Allocation counts include buffer growth and flow control and exclude tunnel setup, destination storage, TLS and sockets. The pending application queue retained zero capacity in all seven cases.

| Input | Allocations | Requested bytes | First run (µs) | Three repeats (µs) |
| --- | ---: | ---: | ---: | ---: |
| `tiny` | 2 | 4,122 | 58,577 | 37,280 / 43,581 / 36,325 |
| `coalesced` | 3 | 36,899 | 3,026 | 2,988 / 2,752 / 2,667 |
| `full` | 3 | 36,899 | 1,211 | 920 / 1,229 / 1,180 |
| `fragmented` | 3 | 36,899 | 1,563 | 972 / 1,530 / 1,063 |
| `short` | 3 | 36,899 | 2,077 | 1,397 / 2,213 / 1,524 |
| `padded` | 3 | 36,899 | 2,091 | 1,315 / 1,894 / 2,677 |
| `padded-fin` | 1 | 4,096 | 14 | 7 / 8 / 8 |

On established sing-box 1.14.11 loopback tunnels, each run measured 128 round trips of 64 bytes after 16 warmups and five byte-checked 8 MiB downloads after one warmup. Download rates varied widely across runs. These measurements exclude connection setup, power consumption and comparisons with other clients.

| Run | HTTP/2 p50/p95 (µs) | HTTP/2 median MiB/s | HTTP/3 p50/p95 (µs) | HTTP/3 median MiB/s |
| --- | ---: | ---: | ---: | ---: |
| First | 114/175 | 97.0 | 171/249 | 41.1 |
| Repeat 1 | 76/97 | 282.2 | 108/155 | 55.6 |
| Repeat 2 | 80/106 | 161.4 | 120/152 | 51.7 |
| Repeat 3 | 86/129 | 178.5 | 118/163 | 52.5 |

The [ShadowTLS tests](../src/engine/outbound/shadowtls/interop.rs) run v1, v2 and v3 with inner Shadowsocks AES-128-GCM. Each version checks the default certificate policy, an incorrect inner password, a TCP echo, an HTTP probe and two independent UDP associations per address family and UoT version.

### Module imports and HTTP actions

Run `cargo test --locked --all-features --test profile_edits` for offline imports. To replay the two Surge indexes and six public documents, set `CORDUIT_SURGE_SNAPSHOT` to a local JSON array of `[path, 200, text]` triples. The [test](../tests/profile_edits.rs) lists the exact paths. Run `cargo test --locked --all-features --lib --test profile_edits -- host_supplied_surge --ignored --nocapture`. One test invokes the local C ABI. The other installs the static rules and checks the resulting responses, paths and header values without visiting the target sites. A script identifier in a manifest does not establish JavaScript compatibility.

Set `CORDUIT_CLASH_PAGE` to the saved ClashModule page for `full_static_catalog`. The pinned snapshot has 508 modules, 304 rewrites and 17 rule resources after URL deduplication. Live catalogs can change independently of the engine.

Set `CORDUIT_CLASH_CORPUS` to a JSON array of `[URL, ID, text]` triples and run `cargo test --locked --all-features --test profile_edits host_supplied_clash_qx_forced_filter_policies -- --ignored`. With explicit `force-policy=REJECT`, the 17 filters yielded 100,052 rules, including 41 suffix rules with implicit wildcards. ArcadiaPlus `test/qx_corpus_test.dart` checked 13 refreshable providers and four one-time copies against the same snapshot and local 0.5.0 engine. These counts cover only the rule resources.

From the ArcadiaPlus root, run `dart compile exe scripts/benchmark_qx.dart -o qx-preview.exe` and `./qx-preview.exe <path-to-catalog-corpus.json>`. The script verifies corpus SHA-256 `ab6d93ca956019de26847be0d9616ba880e00bcb6fa8b6a8999a8e0fc6cc824d`. On Windows x64 with an i7-11850H and Dart 3.14.4 AOT, the run order was current, previous, previous, current. Each run used three independent child processes with three warmups and 20 samples each. Each cell reports the median of six per-process measurements for that version.

| `QxFilter.preview` on 17 preloaded filters | P50 | P95 | Peak process RSS |
| --- | ---: | ---: | ---: |
| Previous | 368.24 ms | 423.51 ms | 75.69 MiB |
| Current | 89.80 ms | 100.65 ms | 74.89 MiB |

Timing excludes download, file caching and engine loading. RSS includes the runtime, inputs and JSON decoding. Mobile power use and proxy throughput were outside the measurement.

Build the [response filters](Profile-Workflows.md#response-filters), then run `cargo test --locked --all-features --lib compiled_response_guest_ -- --ignored --nocapture` to compare the two text interfaces and test the 1 MiB body limit and the independent 10 million fuel budget. `cargo test --locked --all-features --test http_inspection response_guest_binding_ -- --ignored` checks local binding permissions.

Set `CORDUIT_SURGE_SNAPSHOT` for the archived Amap, Xiaohongshu, Xianyu v8 and Xiaocan v13 modules. Run `python scripts/prepare_loon_corpus.py target/loon --fetch` to retrieve five Loon plugins and the Surge declarations for Xianyu v9 and Xiaocan v14. The [script](../scripts/prepare_loon_corpus.py) pins commits and SHA-256 digests. Omit `--fetch` for offline verification. Set `CORDUIT_LOON_DIR` to the absolute path of `target/loon` and run `cargo test --locked --all-features --lib -- --ignored --test-threads=1 archived_loon_ archived_surge_modules_run_compiled_http_guests archived_xianyu_ archived_xiaocan_`. The tests install the archived declarations and process local requests and responses without using production accounts or executing remote scripts.

Set `CORDUIT_CLASH_CORPUS` to the pinned catalog and run `cargo test --locked --all-features --lib host_supplied_clash_reader_news_and_ad_modules_run_compiled_responses -- --ignored`. The test rebuilds the manifests for `sg-212`, `sg-230`, `sg-400` and `sg-438`, installs the compiled guest and checks URL selection, 403 responses and the WeRead synchronization timestamp. The reference Git blobs are `5cf932685a5a73fe2df0ef96f4aa67c9ff1ce288` (ad networks), `30dd48682172a28f665b27aa093e8383d3eb6d1c` (WeRead), `9b7c03e1cf08401da24f7eed33699e68a46d30d3` (Tencent News) and `e5c2707ba66005405c0c55611360ab02b64b7879` (Qidian).

Run `cargo test --locked --all-features --lib --test http_inspection -- --include-ignored --test-threads=1 host_supplied_clash_tieba_ host_supplied_clash_qx_ host_supplied_clash_amdc_ qx_amdc_ qx_binary_opt_in_ binary_response_abi_`. The `sg-437` and `qx-284` replays check preservation of unknown Protobuf fields, malformed lengths and duplicate or rewritten queries. The QX tests also cover Bing (`qx-269`), Cainiao (`qx-271`) and the AMDC declaration shared by `qx-266`, `qx-271`, `qx-275` and `qx-283`. An HTTP origin on loopback checks binary replacement and preservation of validators on errors and partial responses. These fixtures exercise selected responses without production accounts.

Run `python scripts/verify_response_sources.py target/references --fetch` to retrieve the 41 [pinned source files](../scripts/verify_response_sources.py) as text. Omit `--fetch` to check the Git blob IDs and SHA-256 digests offline. The verifier compares the bundled [Bilibili character pairs](../scripts/response-filter/src/qx/subtitle-pairs.txt) against the first occurrence of each character in the pinned source. `--write-subtitle-pairs` regenerates the table. The references include WeChat article placements (`qx-97`), both zmqcherish Weibo scripts (`qx-98`), People's Daily (`qx-151`), Zhihu (`qx-313`) and historical versions of Amap, Coolapk and Xiaohongshu. The runtime consumes only host-supplied WASM.

`cargo test --locked --manifest-path scripts/response-filter/Cargo.toml` checks both text interfaces for the WeChat applets (`qx-267`), Caiyun (`qx-270`), Chelaile (`qx-272`), Keep (`qx-276`), Reddit (`qx-281`), SMZDM (`qx-282`) and Ximalaya (`qx-288`). Cases include escaped Unicode, duplicate keys, late errors, numeric precision, array positions, object enumeration order, intermediate output growth and the 1 MiB limit. The `host_supplied_clash_qx_` tests above use the archived declarations and compiled WASM.

Run `python -X utf8 scripts/check_response_replays.py target` with the pinned page and corpus. The [report](../scripts/check_response_replays.py) checks archive digests, builds the guest, verifies exact test names and matches each observed action to a strict manifest. Local replays covered 32 of 454 distinct HTTP script identifiers, 36 of 555 document/identifier pairs and 24 of 439 documents containing HTTP scripts. Of these pairs, 34 changed response bodies and two returned authorized 302 responses (`qx-0` and `qx-294`). A document counts once when any operation succeeds. `qx-0` contributes nine of its ten identifiers. Its separate 12306 request rule and the two fixed `qx-286` search templates are excluded. Run `python scripts/test_response_replays.py` to check rejection of missing, duplicate, misclassified or misattributed evidence.

The release guest measured 1,222,838 bytes (SHA-256 `6d5157c5cc2e62d9335180ee7fec45c2e046eb7a3698902499d06fe6ffddb3bf`). The `--no-default-features` build measured 906,498 bytes (SHA-256 `7f5cd7f69fb5ab8df524914b95330c7a792ca8a638fe073d0e8188739c2da675`). Set `CORDUIT_RESPONSE_NO_HTML` to this second WASM file and run `cargo test --locked --all-features --lib response_filter_without_html_preserves_html_pages -- --ignored` to check that Zhihu, Douban and both WeChat confirmation scripts forward the original page. A separate `wasm_aliases` test binds all ten `qx-0` identifiers to one program. Both text interfaces returned the same 40 Xiaohongshu records. Fuel measures interpreter work. Linear memory excludes host allocations and network traffic.

| Input | Interface | Fuel | Linear memory in bytes |
| --- | --- | ---: | ---: |
| 80 mixed records | JSON | 2,277,392 | 1,376,256 |
| 80 mixed records | `transform_http_text_v1` | 790,498 | 1,310,720 |
| 1 MiB with one long field | Text | 9,012,418 | 2,359,296 |
| 60,000 identical records, 960,012 bytes | Text | 2,358,519 | 2,228,224 |
| 30,000 identical pairs, 720,012 bytes | Text | 3,904,091 | 2,293,760 |
| 30,000 pairs with distinct numeric IDs, 937,792 bytes | Text | 5,641,832 | 2,883,584 |
| 30,000 quoted decimal IDs and ranks, 817,808 bytes | Text | 3,320,509 | 2,097,152 |
| 30,000 IDs with a fixed prefix, 847,808 bytes | Text | 3,321,927 | 2,097,152 |
| 30,000 IDs with a fixed suffix, 847,808 bytes | Text | 3,321,882 | 2,097,152 |
| GDT, 1,048,571 bytes expanded to 1 MiB | Text | 9,019,635 | 2,359,296 |
| Tieba Protobuf, 1 MiB with opaque fields | Binary | 113,692 | 2,359,296 |
| Caiyun feed, 1 MiB | Text | 9,026,133 | 2,359,296 |
| WeChat applet, 1,048,568 bytes of mostly Chinese text | Text | 2,951,890 | 2,359,296 |
| WeChat confirmation, 65,536 bytes (`qx-0`) | Text | 4,334,839 | 1,507,328 |
| WeChat confirmation, 65,536 bytes (`qx-294`) | Text | 4,335,077 | 1,507,328 |
| Bilibili CC, 2,048 distinct cues, 170,763 bytes | Text | 7,555,024 | 1,638,400 |

The 1 MiB nested search and follow feeds used 9,018,615 and 9,019,136 fuel respectively. The ID and subtitle tests compare the complete output across decimal width changes. A separate 847,808-byte feed with alternating ID suffixes, a dense 1 MiB Protobuf sample and an 8,192-cue subtitle sample each exhausted the 10 million fuel budget. The next independent invocation succeeded in each case. GDT input of 1,048,572 bytes remained unchanged because the replacement would exceed the body limit. Both WeChat filters forwarded the 65,537-byte page unchanged and returned the expected redirect on the next small page.

The five pinned repository archives supplied 827 of the 829 URLs. The two extra `hongguo-lite` resources were unavailable. With `MATCH,DIRECT` as the base profile, `DIRECT` for lists without an action and no parameter overrides, 797 documents passed strict import and 30 failed. The accepted set comprised 484 modules, 299 rewrites and 14 rule lists. Of those, 455 declared scripts or external files and 342 had neither dependency. The importer preserved 102,130 routes and compiled 7,577 HTTP actions. The task manifests contained 16 generic scripts, 9 cron jobs, 1 event and 15 panels. These counts cover import and manifest reconstruction. They do not measure JavaScript compatibility or live service behavior.

`qx-168` retains three actions and two script identifiers. Fixed-output WASM guests verify dispatch for `apiios_dq.xiangha.com` and `apiios.xiangha.com`. The URL rule mentioning `appweb_dq.xiangha.com` cannot authorize that host. Go verifies the certificate against the CONNECT name `api_dq.example.test` independently of SNI. Missing or incorrect SNI yields no HTTP response. Matching SNI permits a local HTTP/1.1 response and HTTP/2 rewriting. Removal blocks new streams and new CONNECT requests. `qx_legacy_name_requires_both_listener_and_https_binding_after_reload` checks listener permissions again after reload.

The [response tests](../src/engine/inbound/mitm/policy/response_tests.rs) compare the Map Local text in `sg-365` and `sg-366` byte for byte, including the incomplete JSON on line 40. They also check five separate JSON edits per document. `sg-501` and `sg-503` exercise DualSubs host selection and TCP scope. `sg-159`, `sg-160` and `sg-496` exercise BiliBili binary response dispatch. Fixed-output WASM guests verify script selection and replacement. The tests do not run the original subtitle translation or binary filtering code.

`sg-321` through `sg-324` each contain an empty jq program on line 27. Each fails strict import. Explicit `skip_empty_jq` reports that line and retains six routes and 25 HTTP actions per document. Separate tests replay the reviewed text and check five response paths per module, including recursive deletion, nested menu filters and the remaining comment filter.

The following checks use [explicit import options](Profile-Workflows.md) and remain outside the strict success count. `sg-500` needs only `system_dns`. The C ABI test checks 29 address mappings, 196 resolver policies, 11 upstream groups and 32 uses of the snapshot with no omissions. Four AliDNS DoQ addresses come from the same module's static mapping. `sg-103` uses `arguments: {ability: ""}` for two HTTP declarations and a cron job. `qx-291` repairs line 29 and replays six HTTP actions with a reviewed WASM substitute.

`host_supplied_clash_syntax_repairs_replay_with_no_omitted_actions` checks the corrected identifiers in `qx-192`, the 26 active actions in `qx-99` and the schedule and argument in `sg-164`. The redirect in `qx-99` cannot add its missing host to the inspection list. With `jq-prune-object-values` on line 24, `sg-455` and `sg-456` each retain nine routes and 16 HTTP actions. The response tests verify nested filtering and local replies on both gateway names. The original jq fails compilation. Adding a space before `end` alone leaves the sample entries intact.

`profile_module_arguments` finds optional inputs in 40 of the strict imports. `host_supplied_task_parameters_compile_and_replay_archived_declarations` separately checks the required names, types and line numbers for `sg-29`, `sg-125`, `sg-126`, `sg-305`, `sg-403` and `sg-404`. The test supplies values through the C ABI and reconstructs the task manifests without using accounts. `cargo test --locked --all-features --test http_forwarding --test http_inspection` covers proxy authentication, scope changes, origin TLS passthrough, HEAD metadata, compression and body limits on loopback.

To reproduce the offline check, save the original page as `target/clash-module-index.html`. Place the five GitHub archives in `target/` as `<repository>.zip`, using the commits in [prepare_clash_corpus.py](../scripts/prepare_clash_corpus.py). Run `python -X utf8 scripts/prepare_clash_corpus.py`. The script checks the page and corpus digests and each archive revision. It reads the selected entries without extracting the archive. A newer page requires its own baseline.

Set `CORDUIT_CLASH_PAGE`, `CORDUIT_CLASH_CORPUS` and `CORDUIT_CLASH_SAMPLES` to the absolute paths of the saved page, `target/catalog-corpus.json` and `target/`. Run `cargo test --locked --all-features --lib --test profile_edits -- --ignored --nocapture full_static_catalog strict_clash_catalog_imports host_supplied_clash`. The focused cases exercise C ABI import, DNS mappings and selected responses through the MITM policy handler. They use saved modules and local request and response bodies. No third-party script runs during these checks.

To check the [six panel implementations](Profile-Workflows.md#tasks-and-panels), build the guest and set `CORDUIT_CLASH_CORPUS` as above. Run `cargo test --locked --all-features --lib --test module_tasks -- --include-ignored --test-threads=1 module_tasks:: dns_panel_ traffic_panel_ network_panels_ clock_events_`. The C ABI tests use saved module text and explicit input data. A UDP peer checks A and AAAA cache refresh and restart isolation. Private test roots and loopback HTTPS peers exercise subscription HEAD, download length and encoding, a separate 204 response, five parallel POSTs and dual-stack WARP trace through CONNECT. These tests require no public service. `live_panel_download_renders_the_measured_bytes` is a separate opt-in download.

On Linux, run `cargo test --locked --all-features --lib transparent::udp::tests` for IPv4 and IPv6 destination metadata and malformed control messages. The ignored `replies_use_the_original_source_and_release_the_socket` test requires permission to set `IP_TRANSPARENT`.

[Linux CI](../.github/workflows/ci.yml) runs the [dual-stack Netfilter test](../tests/linux_tun/tproxy.rs) with `ip`, `nft`, `veth`, `nft_tproxy`, `CAP_SYS_ADMIN` and `CAP_NET_ADMIN`. It checks loopback first, then connects three isolated network namespaces with two virtual Ethernet pairs. The gateway marks intercepted packets and routes them locally. The origin has no return route to the clients. Two clients contact two destinations and verify stable mappings, correct reply sources, delayed and empty replies, and port reuse after shutdown. Verify the deployed firewall and routing policy separately.

The [Snell listener tests](../src/engine/inbound/protocol/tests/snell.rs) run both ends in Corduit. Versions 3, 4 and 5 each cover PING, TCP across record boundaries, interleaved IPv4 and IPv6 destinations, empty datagrams, multiple replies, mapping reuse and shutdown. Negative cases cover incorrect client IDs, disabled UDP, malformed records and replay after a same-key reload. The [nested chain test](../src/engine/outbound/ssr.rs) runs SSR and Snell in both orders behind SOCKS5. It checks each hostname, the first response bytes and a 17,000-byte upload.

The [three-hop loopback test](../src/engine/outbound/mieru/wire.rs) sends a SOCKS5 request, a GOST Relay CONNECT and a Mieru v3 handshake over one socket. It checks immediate and deferred GOST responses, the destination names, application bytes bundled with the Mieru reply and a return write. The peer runs in the test process.

The local chain tests carry an HTTP CONNECT handshake and the first application bytes through Snell v3–v5, ShadowsocksR AES-256-CFB and userspace OpenVPN. The Snell v4/v5 peer waits for CONNECT and combines its tunnel status with the HTTP response. Other cases check cancellation while Snell v3 waits for a reply and reject incompatible second hops before opening a VPN. The independent OpenVPN server fixture verifies an HTTP CONNECT second hop over each negotiated address family. Smart tests split TLS headers across reads to check routing decisions. [Chain tests](../src/engine/outbound/group/chain.rs) · [OpenVPN peer test](../src/engine/outbound/openvpn/tests.rs)

Run `cargo test --locked --all-features --lib -- socks5_udp_across mesh_tests service_tests failed_publication` for local tests with no additional executable. The two-engine test checks source pinning, remote DNS, reply delivery, byte counters and both control sockets. The mesh fixture uses an isolated control server and a WireGuard peer. Validate enrollment and ACLs on an authorized tailnet before deploying the [port mappings](Transports.md#rootless-tailnet-services).

### SSH and Mieru loopback peers

For an unprivileged test, build the [Go SSH peer](../tests/fixtures/ssh-tun/main.go) with `go -C tests/fixtures/ssh-tun build -mod=readonly -o ../../../target/ssh-tun-peer .` and set `CORDUIT_SSH_TUN_PEER` to its path. Run `cargo test --locked --all-features --lib ssh_udp_independent_dual_stack_peer -- --ignored`. The peer checks the OpenSSH tunnel request, address families, IP lengths and checksums. One SSH session carries 820 IPv4 and 820 IPv6 packets with two replies each. This test uses `x/crypto/ssh` and does not open a system TUN device.

The SSH test connects to `127.0.0.1` and pins the server's Ed25519 host key. Set `CORDUIT_SSH_TEST_PORT`, `CORDUIT_SSH_TEST_USER`, `CORDUIT_SSH_TEST_HOST_KEY` and exactly one of `CORDUIT_SSH_TEST_PASSWORD` or `CORDUIT_SSH_TEST_PRIVATE_KEY`. Permit `direct-tcpip` to the loopback origin and run `cargo test --locked --all-features --lib -- --ignored --exact engine::outbound::ssh::tests::sshd_loopback`. The origin waits for EOF before returning all 3,145,741 bytes. OpenSSH 10.2p1 passed both authentication methods in the Alpine guest. Linux CI runs the public key case in its own network namespace. [Test](../src/engine/outbound/ssh/tests.rs) · [Runner](../scripts/check_native_peers.sh)

The Linux UDP case uses `PermitTunnel point-to-point` and a preconfigured `tun75`. One authenticated SSH session carries 553 datagrams per address family, including odd-length and full-MTU IPv6 payloads. The test verifies two replies per datagram and crosses the client's receive window with a 256 KiB rekey limit. OpenSSH 10.2p1 also passed the Alpine guest checks for dual-stack UDP, flow control and rekeying. [Runner](../scripts/check_native_peers.sh)

For Mieru v3, set `CORDUIT_MIERU_PORT`, `CORDUIT_MIERU_USER` and `CORDUIT_MIERU_PASSWORD` for a TCP listener on `127.0.0.1`. Set `allowLoopbackIP` for the test user and run `cargo test --locked --all-features --test transport_interop -- --ignored --exact mieru_v3_loopback`. The published `mita` v3.41.0 Linux amd64 binary passed in a guest with a loopback-only network. It carried TCP CONNECT, an HTTP CONNECT second hop, stable UDP mappings, two-client replies and one-shot UDP exchanges over its TCP transport. [Test](../tests/transport_interop.rs) · [Mieru release](https://github.com/enfein/mieru/releases/tag/v3.41.0)

Set `CORDUIT_MIERU_LOW_ENTROPY` to 32, 40, 48, or 56 to exercise low-entropy TCP records. On `mita`, enable the corresponding `trafficPattern.lowEntropy` or choose a different mode to exercise asymmetric framing. Loopback checks passed in ordinary mode and in the 32/56, 40/48, 48/40, and 56/32 client/server mode pairs. Each check transferred 33,013 bytes in each direction and exercised UDP associations. [Traffic-pattern options](https://github.com/enfein/mieru/blob/v3.41.0/docs/traffic-pattern.md#low-entropy-pattern)

To run all five configurations locally, build the [mita test peer](../tests/fixtures/mieru/main.go) with `go -C tests/fixtures/mieru build -mod=readonly -o ../../../target/mieru-peer .`. Set `CORDUIT_MIERU_PEER` to the executable and run `cargo test --locked --all-features --test transport_interop -- --ignored --exact mieru_v3_upstream_record_modes`. Each case starts the upstream v3.41.0 server with a fresh password and a loopback TCP listener. The test uses IPv4 and IPv6 UDP origins. It does not exercise an outer UDP transport.

### Native Sudoku client

The peer generates share links using the upstream encoder. In legacy mode it checks the HTTP method, path root and authority before handing the stream to the upstream handshake. For WS and WSS it checks the path, Host override and rejection of an invalid bearer. WSS also checks SNI and HTTP/1.1 ALPN. Each WebSocket mode exercises an HTTP CONNECT second hop, cancellation during setup, coalesced greeting bytes and bidirectional data after setup.

Build the [loopback peer](../tests/fixtures/sudoku/main.go) with `go -C tests/fixtures/sudoku build -mod=readonly -o ../../../target/sudoku-peer .` and point `CORDUIT_SUDOKU_PEER` at that executable. Run `cargo test --locked --all-features --lib native_sudoku_tcp_and_datagrams -- --ignored --nocapture`. The peer uses the upstream v0.5.2-2 Go server handshake and UDP codec. It checks `UplinkPacked` on each connection across 24 classic and eight packed uplink configurations. The classic handshake cases also check all five padding positions at 0% and 100%. Layout tests include identical ASCII uplinks with distinct downlink tables.

All 32 configurations exercise a 65,534-byte TCP echo and a 60,000-byte domain datagram. For IPv6 the peer returns two replies per datagram at payload sizes of 0, 1, 255, 16,360, 16,361, 16,362, 16,384, 60,000 and 65,527 bytes. The test checks both replies and their source. The length and address fields occupy 23 bytes of the first authenticated record, leaving 16,361 bytes for data. The client rejects 65,528 bytes locally. Raw TCP, legacy and HTTP requests check write half-close. WS and WSS close both directions together.

The duplex POST cases explicitly switch the upstream `stream` link to `stream-one`. The [session peer](../tests/fixtures/sudoku/session.go) drops the first upload acknowledgment after processing the request and ends the first GET without an EOF trailer. It checks the retry, download renewal, FIN and close requests. `auto` covers a TLS peer restricted to `poll` and a failed first download after token issuance. For `stream` and `poll` over HTTP/2, a Go reverse proxy terminates TLS and checks that GET and POST share a client connection. The upstream HTTPMask server handles the session over HTTP/1.1. These cases include an HTTP CONNECT second hop.

`relabeled_clues_match_exhaustive_enumeration` verifies the content and order of all 25,728 unique puzzles against 288 grids. The read-only inventory occupies 10,464 bytes and each classic permutation table takes 1,152 bytes. `every_four_cell_assignment_has_the_expected_solution_count` independently checks all 465,920 four-cell assignments for zero, one or multiple solutions. The `sudoku-core` tests also verify ASCII aliases and reverse mappings for 420 custom layouts.

Run `cargo bench --locked --no-default-features --features sudoku-core --bench sudoku_codec` for the [fixed-buffer codecs](../benches/sudoku_codec.rs). Each round encodes 64 records of 16,414 bytes and decodes the continuous stream, checking every output byte. Each invocation takes the median of 11 rounds after one warmup. The table shows the median of three such results for the current decoder, interleaved with the previous build on Windows x64 and Rust 1.100.1. All 12 cases made zero heap allocations after preallocation. Other builds ran concurrently. These memory measurements exclude AEAD, networking and power consumption.

| Encoding | Optional padding | Wire bytes | ASCII decode MiB/s | Entropy decode MiB/s | `xpxvvpvv` decode MiB/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Classic | 0% | 4,201,984 | 36.3 | 34.1 | 31.4 |
| Classic | 10% | 4,727,307 | 31.7 | 33.2 | 31.4 |
| Packed | 0% | 1,401,448 | 340.6 | 314.0 | 335.2 |
| Packed | 10% | 1,541,019 | 210.8 | 210.3 | 225.0 |

### Sudoku SOCKS5 bridge

In a disposable Linux network namespace with loopback up, set `CORDUIT_SUDOKU` to the official v0.5.2-2 program and run `cargo test --locked --all-features --test transport_interop -- --ignored --exact sudoku_official_socks5_bridge`. The test starts the official client and server with ephemeral credentials and forces global proxy routing. It checks a 33,013-byte TCP transfer in both directions with half-close, IPv4 and IPv6 UDP, stable mappings, client isolation, multiple replies and upstream failure. [Test](../tests/transport_interop.rs) · [Sudoku release](https://github.com/SUDOKU-ASCII/sudoku/releases/tag/v0.5.2-2)

### OpenVPN control protection

Run `cargo test --locked --features ip-tunnel --lib openvpn::` for local TLS and userspace tunnel tests. Five [control packet vectors](../src/engine/outbound/openvpn/protection.rs) use expected bytes calculated separately with Node's HMAC and AES-CTR APIs. The loopback peer uses the same control protection code as the client. Tests cover modified packets, replay, reordered delivery and a lost UDP reset. The retry must carry a fresh outer packet ID.

The Linux runner starts OpenVPN 2.6 in the same isolated namespace. OpenVPN 2.6.23 passed three dual-stack `tls-crypt` cases with TLS 1.3. These cover P-256 over both outer transports and P-384 over UDP. On each inner family, the test makes an HTTP request and checks both a one-shot UDP exchange and two asynchronous UDP replies. A fourth case uses an IPv4 tunnel and password authentication over TLS 1.2. [Runner](../scripts/check_native_peers.sh)

To use a separate server, set `CORDUIT_OPENVPN_SERVER`, `CORDUIT_OPENVPN_PORT`, `CORDUIT_OPENVPN_UDP_ECHO` and `CORDUIT_OPENVPN_HTTP_URL`. Supply profile fields as uppercase environment variables with the same prefix and convert hyphens to underscores, as in `CORDUIT_OPENVPN_TLS_CRYPT`. Run `cargo test --locked --features ip-tunnel --lib openvpn_26_external_peer -- --ignored`. [Profile fields](Transports.md#openvpn-control-channel)

### Linux native peer suite

Run the suite as a non-root user with `sudo` on an Ubuntu 24.04 test host with `/dev/net/tun` available. The script provisions temporary keys and a point-to-point TUN inside a new network namespace. It runs two OpenSSH cases and four OpenVPN 2.6 cases, with a 45-second deadline for each Rust test. A failing case reports its test name, exit status or timeout, and the corresponding server log. [CI workflow](../.github/workflows/ci.yml) · [Runner](../scripts/check_native_peers.sh)

```bash
set -euo pipefail
sudo apt-get update
sudo apt-get install --no-install-recommends openssh-server openvpn openssl iproute2 jq
sudo install -d -m 0755 /run/sshd
binary=$(cargo test --locked --all-features --lib --no-run --message-format=json |
    jq -ser 'map(select(.reason == "compiler-artifact" and .target.name == "corduit" and .executable != null)) | select(length == 1) | .[0].executable')
sudo env CORDUIT_TEST_SSH_PAM=yes unshare --net -- \
    sh scripts/check_native_peers.sh "$binary" "$(id -un)"
```

### Tsubasa and Nowhere interoperability

On Ubuntu 24.04 x64 with `/dev/net/tun`, Python 3.11 or later, OpenSSL and `iproute2`, build the C ABI and verify the pinned release assets. The test exercises Tsubasa and yamabiko v313.05 in TCP stream mode and Nowhere v3.7.1 over TLS and QUIC. Corduit connects to each official client's SOCKS5 port and verifies both TCP directions and UDP replies from two destinations. [Peer runner](../scripts/check_tunnel_peers.py)

```bash
cargo rustc --locked --lib --crate-type cdylib
assets="$PWD/target/tunnel-peers"
python3 scripts/check_tunnel_peers.py --prepare --assets "$assets"
sudo -n unshare --net -- sh -ec '
    ip link set lo up
    ip addr add 192.0.2.91/32 dev lo
    exec python3 scripts/check_tunnel_peers.py --assets "$1" --library "$2"
' sh "$assets" "$PWD/target/debug/libcorduit.so"
```

### Where the relay avoids copies

On Linux, [plain TCP](../src/common/stream/tcp.rs) becomes eligible for [splice](../src/common/stream/tcp/splice.rs) after 256 KiB in one direction and a complete write of at least 16 KiB. Prefix inspection must finish first. Each polling loop can hold one empty pipe, with 32 pipes per process. A short write moves only the remaining bytes into the bounded pending buffer. If the kernel or the caller's signal mask prevents this path, regular socket I/O continues. This avoids moving eligible bytes through user space. The kernel may still copy pages.

A Linux 6.12.123 guest ran a debug relay with DIRECT, native and Wasm rules. An independent socket client checked 100,686,120 bytes and both half-closes across 24 streams per run. With `SIGPIPE` already blocked, `tracefs` recorded zero `splice` calls. With the normal mask, 23,817,124 bytes entered pipes and 23,141,056 reached sockets through `splice`. The buffered path delivered the remaining 676,068 bytes after 54 short or blocked writes. This test checks fallback and data integrity under backpressure. It does not measure throughput.

[SOCKS5 UDP](../src/engine/socks5_udp.rs) sends the header and borrowed payload as one vectored message on supported sockets. The queue retains the original receive buffer for payloads of at least 32 KiB and charges its full capacity. Smaller queued payloads use compact storage.

[SolidTCP](../src/netstack/solidtcp/send.rs) reads proxy responses directly into its retransmission queue. A wrapped write uses both free slices. The read size starts at 256 bytes and grows on full reads up to 16 KiB. Only acknowledged bytes can leave the queue during normal transmission.

In [eight Windows pairs](Performance.md#直接读入重传队列), the median paired difference in working set was −46 KiB at 128 idle connections and −36 KiB after transfer. Both elapsed medians were 174 ms. Median process CPU rose from 187.5 to 204 ms. Run `python scripts/compare_solidtcp.py benches/relay/windows-x64-2026-12-25-solidtcp.jsonl` to verify the records. Add `--record BASE CANDIDATE` with two relay executables and a new log path to repeat the test.

In [16 additional pairs](../benches/relay/windows-x64-2026-12-25-solidtcp-repeat.jsonl) with the same executables, idle working set and private memory fell in all 16 pairs. The median paired savings were 40 and 44 KiB. Median CPU times were 211.5 and 218.5 ms. Paired CPU time fell in eight trials, tied in three and rose in five, with a median change of −0.5 ms. The CPU result varied between runs.

[QUIC](../src/protocol/quic/transport.rs) removes header protection in the receive buffer and reuses decoded ACK ranges. With two-byte packet numbers, the sender copies only the first 18 ciphertext bytes for header protection. A vectored UDP write sends the protected header and the original ciphertext together. Salamander and XPlus transform both slices in place. Authentication, encryption and reassembly still require storage.

When a 1-RTT packet contains just [one DATAGRAM frame](../src/protocol/quic/datagram.rs), the 64-entry receive queue keeps the authenticated plaintext and exposes the payload as a slice. Mixed packets still use the general decoder. The public `Vec<u8>` API removes the prefix in place after releasing the connection lock.

The [protected packet benchmark](../benches/relay/quic_protected.rs) compares `eaed7cc` and `1c7e152` on Windows x64 with Rust 1.97.0. Each case uses 32 warmups and 4,096 distinct protected packets. Counting starts at header removal and includes decryption, frame processing, ACK tracking and dequeue. A 1,024-byte single frame with a two-byte length averaged 6.16 → 5.16 allocation requests and 2,773.98 → 1,749.98 requested bytes. All five nonempty single-frame cases saved one allocation and exactly the payload length. An empty frame and packets with a leading or trailing PING were unchanged. Socket I/O and relay dispatch are outside this measurement. [Raw counts](../benches/relay/windows-x64-2026-12-25-quic-protected.txt) · `python scripts/compare_quic_datagrams.py --protected --record new-run.txt`

For TUIC v4/v5 and Hysteria v1/v2, the [UDP reader](../src/engine/outbound/quic_relay/associations.rs) borrows an unfragmented reply from the decoded frame and releases the association lock before calling the sink. One-shot replies crossing a channel need owned bytes. [Reassembly](../src/engine/outbound/quic_relay/fragments.rs) stores only accepted, incomplete fragments. The fragment that fills the last gap goes straight into the result. Tests check slice identity and complete a 65,535-byte reassembly buffer in all 255 possible final positions. Delivery still enforces the smaller UDP payload limit for the destination.

[ShadowQUIC](../src/engine/outbound/shadowquic/udp.rs) keeps the decoded packet until dispatch. The callback borrows the bytes after the two-byte server ID. For a one-shot reply, the reader removes the ID in place and transfers the buffer to the channel. With panic unwinding enabled, the shared TUIC, Hysteria and ShadowQUIC readers retire the affected association if a callback panics. Tests check that a second client still receives its replies. Callbacks run synchronously and must return promptly.

Hysteria v1 borrows domain names and formats IP literals on the stack. For UDP, v2 formats the destination once in a 261-byte stack buffer shared by all fragments of a message. The [encoding benchmark](../benches/relay/hysteria_addresses.rs) compared `1c7e152` and `f130576` on Windows x64 with Rust 1.97.0. Each version encoded an 800-byte payload for IPv4, IPv6, `example.com` and a 255-byte name, with 32 warmups and 4,096 byte-checked messages per case. All eight cases went from 2–4 heap requests to one, exactly the encoded length. For v2 with IPv6, requests fell from 4 to 1 and requested bytes from 889 to 826. The benchmark stops before QUIC encryption and transmission. [Raw counts](../benches/relay/windows-x64-2026-12-25-hysteria-addresses.txt) · `python scripts/compare_quic_datagrams.py --addresses --record new-run.txt`

The [relay allocation benchmark](../benches/relay/quic_datagrams.rs) compared `b5ea29b` with `8210140` on Windows x64 using Rust 1.97.0's test profile. Each case warmed up for 32 operations and then checked 4,096 IPv4 datagrams byte for byte. The table gives mean heap requests per datagram, including reallocation requests.

| Operation | Calls before → after | Requested bytes before → after |
| --- | ---: | ---: |
| TUIC v4/v5 and Hysteria v1/v2, 1,024-byte reply | 1 → 0 | 1,024 → 0 |
| TUIC v5 and Hysteria v1/v2, three 800-byte fragments in order 2, 0, 1 | 5 → 4 | 5,088 → 4,200 |
| TUIC v5, encode address and 1,024-byte payload | 4 → 1 | 2,103 → 1,041 |

Reply measurements start with the decoded QUIC payload and end at the synchronous callback. They exclude sockets, QUIC decryption, frame decoding and association setup. These counts do not measure throughput. Check the [record](../benches/relay/windows-x64-2026-12-25-quic-datagrams.txt) with `python scripts/compare_quic_datagrams.py benches/relay/windows-x64-2026-12-25-quic-datagrams.txt`. To repeat the run, use `python scripts/compare_quic_datagrams.py --record new-run.txt` with both commits available locally and the locked dependencies cached. The [runner](../scripts/compare_quic_datagrams.py) instruments temporary Git archives only.

The [receive queue](../src/protocol/quic/transport/receive.rs) takes ownership of decoded, in-order STREAM payloads. It combines small adjacent chunks to bound queue metadata. Each stream and handshake level allows up to 1,024 disjoint out-of-order runs. At that limit, duplicates and frames that close gaps still work. Overlap removal, compaction, decoding and reads into application buffers can still copy bytes.

The [Windows queue benchmark](Performance.md#quic-流接收队列) compared `0a7faa9` with `4a4aeb9` in 12 alternating pairs per case. Median time for 32 ordered 1,152-byte frames per batch fell 85.56%. With 512 such frames in reverse order, it fell 95.60%. Single-byte frames took 9.04% longer. A full batch used 96–1,248 more bytes of buffer and descriptor capacity, while draining released the payloads. These measurements exclude decryption, sockets and thread wakeups.

The queue now skips empty gap lookups and appends one byte directly when coalescing tiny frames. In [two retests](Performance.md#单字节帧复测) against `4a4aeb9`, median time for single-byte frames fell 3.40% and 4.04%, with 10 and 6 wins in 12 pairs. The second median paired difference was +0.04715 ms. Capacity samples were unchanged. Run `python scripts/compare_quic_receive.py benches/relay/windows-x64-2026-12-25-quic-tiny-1.txt` and repeat with `quic-tiny-2.txt` to check both runs.

Each packet number space tracks up to 8,192 outstanding packets, with 16 additional slots for timeout probes. [STREAM recovery](../src/protocol/quic/transport/transmit.rs) references byte ranges in the send queue. A probe resends only the first missing range of each STREAM frame and sets FIN only at the original final offset. A sent DATAGRAM still counts toward congestion control, but recovery drops its payload.

The [QUIC chain and ShadowQUIC checks](../src/engine/outbound/quic_interop.rs) exchange four 65,537-byte blocks on the same stream. The origin changes each byte before replying. The client checks the complete response across packet boundaries.

A separate [loopback relay](../src/engine/outbound/quic_interop/tcp/loss.rs) exercises TUIC v5, Hysteria and Hysteria2 over IPv4 and IPv6. In each direction it counts short-header datagrams of at least 1,000 bytes, drops number 12 and numbers 48–50, delays number 24 until the next datagram and duplicates number 36. The test requires both the expected fault counts and the full transformed response on all six connections.

Run `cargo test --locked --all-features --lib -- common::stream::tcp:: engine::socks5_udp:: common::datagram:: protocol::quic::transport:: protocol::quic::obfs:: netstack::solidtcp::send::` on each target. The Linux cases check the bulk threshold, byte accounting, pipe reuse, backpressure, cancellation and prefix inspection. A child process restores the default `SIGPIPE` disposition before testing a broken write.

### SOCKS5 loopback measurements

On December 27, 2026, the tuned build and its hardened baseline shared one driver with Concord 0.1.1+3, mihomo 1.19.36 and sing-box 1.14.11. Both workloads ran for five balanced rounds on the same Windows x64 host. With 128 idle DIRECT tunnels, Corduit's median private commit was 2.73 MiB versus 5.63, 64.04 and 60.30 MiB for the peers, respectively. Median proxy CPU was 550.40 ms/GiB, lower than all three. Median upload and RTT P95 trailed Concord and mihomo. Download and duplex throughput trailed mihomo. Eight-stream download at 1,951.60 MiB/s and RTT P99 at 162.20 µs trailed all three peers. [DIRECT trials](../benches/relay/windows-x64-2026-12-27-relay-followup-tcp.txt)

A separate four-round trace against Concord showed how late streams affected aggregate throughput. In round four, six Corduit streams finished within 42.15 ms and the final two took 96.13 and 100.33 ms. Corduit won three of the four traced rounds. [Per-stream timings](../benches/relay/windows-x64-2026-12-27-relay-followup-parallel-trace.txt)

The five original rates were 1,951.6, 3,110.6, 1,542.8, 1,367.6 and 5,597.1 MiB/s. All 16 sender and receiver threads start from one timestamp. Each receiver verifies 32 MiB, so the median rate corresponds to roughly 131.17 ms for the last receiver to finish. The original driver reused one tunnel after 1 GiB of traffic. The updated driver uses eight tunnels with only the connectivity probe in their history. Pass `-ReuseFirstTunnel` to repeat the earlier selection. Keep the two workloads in separate logs. [Timing and validation](Performance.md#windows-八路下载分段复测)

Ten balanced rounds with the updated driver measured 3,581.60 MiB/s for the same original executable, 5,035.45 for Concord, 5,233.90 for mihomo and 3,064.50 for sing-box. The experimental 512 KiB Windows receive buffer reached a median of 5,040.70 MiB/s but won only five rounds against the original. Across 2,560 MiB per proxy it delivered 2,949.98 MiB/s versus 3,111.64 for the original. Its CPU time rose from 593.60 to 756.00 ms/GiB and RTT P99 rose from 130.55 to 156.50 µs. We reverted the change. The log labels the experimental build `corduit` and the original `baseline`. [Ten rounds](../benches/relay/windows-x64-2026-12-27-parallel-tcp.txt) · [Per-stream trace](../benches/relay/windows-x64-2026-12-27-parallel-trace.txt) · [Earlier tunnel selection](../benches/relay/windows-x64-2026-12-27-parallel-reuse-trace.txt)

With 400 idle Shadowsocks AES-128-GCM tunnels, Corduit dropped from 20 to 11 threads and from 4.29 to 3.82 MiB in median private commit against the hardened baseline. Its idle RSS, private commit and thread count beat all three peers in every round. Median post-idle RTT P99 was 279.10 µs versus 324.60 µs for the baseline. Concord and mihomo measured 243.40 and 254.50 µs. Median P95 trailed all three peers. [Shadowsocks trials](../benches/relay/windows-x64-2026-12-27-relay-followup-shadowsocks.txt) · [Benchmark settings and reproduction commands](Performance.md#共享转发线程的配对复测)

Four paired runs in the Ubuntu VM used the same Shadowsocks workload. Corduit reduced idle threads from 16 to 7 and median RSS from 13.43 to 13.21 MiB against its hardened baseline. Both builds recorded zero CPU increment, context switches and scheduler wakeups in each eight-second idle interval. The tuned build's median post-idle RTT P99 rose from 302.60 to 479.55 µs. [Ubuntu trials](../benches/relay/linux-x64-2026-12-27-relay-followup-shadowsocks.txt) · [Linux reproduction commands](Performance.md#ubuntu-空闲线程复测)

The dependency-updated build and its pre-review baseline then shared a driver with the three peers for ten balanced Windows TCP rounds. Median eight-stream download was 2,860.60 MiB/s versus 1,595.50 for the baseline, 5,505.70 for Concord and 4,219.50 for mihomo. Across the ten trials, Corduit delivered 2,330.81 MiB/s and its slowest round took 315.18 ms. Corduit's median CPU was 606.40 ms/GiB and the median idle private commit was 2.74 MiB. Both were lower than Concord and mihomo. All four throughput medians and the RTT P99 median trailed both peers. The table includes single-stream results and paired wins. [TCP records](../benches/relay/windows-x64-2026-12-27-socket-tcp.txt) · [Medians and aggregate rates](Performance.md#windows-更新后构建的十轮-tcp-对照)

The same five builds completed 25 AES-128-GCM trials with 400 idle Shadowsocks tunnels per trial. Corduit had the lowest thread count and private commit among the four engines in each round. Its median private commit was 3.82 MiB and its post-idle median RTT P99 was 283.70 µs. Each peer had a lower P50, P95 and P99 median. [Shadowsocks records](../benches/relay/windows-x64-2026-12-27-socket-shadowsocks.txt)

With `2022-blake3-aes-128-gcm`, the same workload verified 10,000 tunnels across 25 trials. Corduit's median idle private commit was 3.79 MiB. Its median post-idle P99 was 320.80 µs, versus 253.80 for Concord, 243.90 for mihomo, 231.70 for sing-box and 284.90 for the Corduit baseline. These trials used plugin-free connections. [Shadowsocks 2022 records](../benches/relay/windows-x64-2026-12-27-socket-shadowsocks-2022.txt)

The Windows completion-queue experiment improved eight-stream aggregate throughput from 3,021.76 to 3,842.02 MiB/s over eight TCP pairs, with higher idle memory and lower single-stream download throughput. Preposting the next read in each direction reduced aggregate throughput from 4,588.67 to 3,571.47 MiB/s in its own eight pairs, while increasing CPU and the slowest round. Both experiments were discarded. [Completion pairs](../benches/relay/windows-x64-2026-12-27-socket-completion-queue-full.txt) · [Preposted reads](../benches/relay/windows-x64-2026-12-27-socket-completion-queue-pipeline-full.txt)

Zero-byte receive notifications with overlapped sends under backpressure reduced short-run aggregate throughput from 4,110.20 to 3,528.48 MiB/s. Limiting reads only in the upload direction improved the median upload rate from 803.70 to 1,005.60 MiB/s, with lower single-stream download and higher CPU in the full comparison. [Zero-byte receives](../benches/relay/windows-x64-2026-12-27-socket-completion-queue-hybrid.txt) · [Upload read limit](../benches/relay/windows-x64-2026-12-27-socket-upload-32-full.txt)

The Windows recovery driver verified 800 successful reconnects after upstream resets and 200 replies after a client half-close across 25 trials. Both Corduit builds shut down cleanly in all five rounds after the runner closed standard input. Corduit's median reconnect was 567.25 µs and its worst was 15.437 ms. The worst reconnects for Concord and mihomo were 1.218 and 2.171 ms. A PowerShell variable name collision invalidated the first collection attempt. The corrected runner completed all 25 trials. [Recovery trials](../benches/relay/windows-x64-2026-12-27-socket-recovery.txt) · [Initial collection failures](../benches/relay/windows-x64-2026-12-27-socket-recovery-runner-failed.txt)

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-relay-followup-tcp.txt --tcp-baseline --rounds 5
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-relay-followup-parallel-trace.txt --parallel-trace --rounds 4
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-parallel-tcp.txt --tcp-baseline --rounds 10
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-parallel-trace.txt --parallel-trace --rounds 4
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-parallel-reuse-trace.txt --parallel-trace --rounds 4
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-relay-followup-shadowsocks.txt --shadowsocks-idle --rounds 5
```

### Windows TCP receive queues and notifications

On supported versions of Windows, a worker waiting only for reads on both ends of every tunnel uses one-shot, level-triggered `ProcessSocketNotifications`. The worker checks all tunnels after at most 32 consecutive single-reader notifications. Pending writes, half-closed streams, buffered plaintext and unavailable or failed notifications use `WSAPoll`. Tests exercise stale completion keys, cancellation, rearming across the 32-event boundary and a reply after FIN. [Worker tests](../src/common/stream/tcp/pool/notifications.rs) · [Queue limits](../src/common/stream/tcp/pool/window.rs)

The first build with larger loopback receive queues (`F7449116`) exceeded Concord on all four throughput medians in ten Windows rounds. Eight-stream download was 5,508.40 MiB/s versus 4,620.95 for Concord and 5,692.90 for mihomo. The ten-round aggregate was 5,622.84 MiB/s. Build tools were present at the end of two of the 50 measurements. The report retains both and shows how omitting the two entire rounds affects the comparison. The worst reconnect took 22.780 ms. [TCP trials](../benches/relay/windows-x64-2026-12-27-flow-burst-tcp.txt) · [Process samples](../benches/relay/windows-x64-2026-12-27-flow-burst-tcp-processes.txt) · [Recovery](../benches/relay/windows-x64-2026-12-27-flow-burst-recovery.txt)

A separate diagnostic left earlier tunnels open while downloading on six successive groups of eight. The first build could retain every queue permit on idle sockets. After 32 ms without write progress in either direction, the worker tries to restore the original receive buffer for each direction with no pending write. It releases the permit only on successful restoration or socket closure. Over four pairs, the last four groups recorded six stalls over 3.5 ms with 2 MiB queues versus 43 for the control. With 1.5 MiB queues, there were two versus 54 in a separate comparison. These timings include sampling overhead. [Diagnostic results](Performance.md#持续使用和更换八条连接)

In a paired diagnostic, all 195 reconnects that took over 5 ms coincided with delays while recording the destination address. DIRECT now passes the successful dial address alongside the socket, including when multiple resolved addresses race. An unspecified address still requires a peer lookup. With proxy instrumentation disabled, the first build had 107 reconnects over 5 ms in 1,920 attempts. Build `2AC28B4E` had none in 1,920. Reconnect P99 fell from 16.171 to 0.728 ms. [Stage timings](../benches/relay/windows-x64-2026-12-27-flow-firstbyte-1536-4-96-8-stages.txt) · [Paired reconnects](../benches/relay/windows-x64-2026-12-27-flow-selected-stages.txt)

The same build (`2AC28B4E`) completed ten TCP rounds and five recovery rounds against three peers and an earlier Corduit build. Upload, download and RTT P99 medians improved over both Concord and mihomo. Eight-stream download reached 5,395.65 MiB/s versus 6,460.80 and 6,095.65 respectively. Duplex throughput fell short of mihomo by 7.59%. The slowest reconnect took 891.70 µs, but the median remained 21.90 µs above Concord. None of the 75 end-of-trial process samples showed a compiler or the test VM. [TCP comparison](Performance.md#windows-空闲回收与地址复用的十轮对照) · [Recovery trials](../benches/relay/windows-x64-2026-12-27-flow-selected-recovery.txt)

The worker now uses the peer from `accept` and the successful dial address when checking whether each receive queue can grow. Tests cover IPv4, IPv6, mapped addresses, wildcard addresses, non-loopback traffic and deferred reclamation during a blocked write. If notification registration fails, the worker rebuilds the poll set and deadlines before using `WSAPoll`. [Queue tests](../src/common/stream/tcp/pool/window.rs) · [Notification tests](../src/common/stream/tcp/pool/notifications.rs)

When both peers are on loopback, the relay queries the sending socket's `TCP_MAXSEG` after successfully growing the receive queue. A sustained transfer uses that read limit while at least three queue permits are in use. The ordinary 128 KiB limit remains in effect for a single duplex tunnel, failed queries and values outside 32,769–65,535 bytes. This choice leaves the four-operation limit and short-write handling intact. A ten-round paired experiment improved aggregate eight-stream throughput from 4,997.69 to 6,892.15 MiB/s, winning eight rounds. The experiment used a separate binary. [Read-size experiments](Performance.md#按并发量调整读取上限的实验) · [Paired measurements](../benches/relay/windows-x64-2026-12-27-flow-crowded.txt)

The first two ten-round runs of `A154603C` detected build tools at the end of 25 and 31 of their 50 trials, respectively. The second run won eight of ten eight-stream rounds against each of Concord and mihomo. In the two complete rounds without a detection, mihomo had higher duplex throughput and lower RTT P99. Both runs remain available with process and shutdown records. [First comparison](Performance.md#windows-分段读取首轮测量与编译干扰) · [Repeat comparison](Performance.md#同一份分段读取程序的第二组十轮)

The relay checks custom stream read and write counts before indexing buffers or recording progress. A wrapper can modify the entire slice even if it returns a short count, fails or panics. The relay marks that slice before calling the wrapper and clears it before reuse. The TCP socket path tracks the largest prefix filled by Winsock. Tests check the actual recycled allocation and reject oversized counts with `InvalidData`. [Buffer pool](../src/common/stream.rs) · [Read and write tests](../src/common/stream/tcp.rs)

### Fastun 0.2.0

The root crate and fuzz harness resolve Fastun 0.2.0. Cargo resolved the other updates with Rust 1.95 and the existing feature selections. The Windows all-target, all-feature and no-default-feature checks and the Android arm64 all-target, all-feature check passed on Rust 1.95. Rust 1.95 and the Android API 24 NDK also linked an AArch64 ELF shared library with all features. The OSV query returned no advisories for the 158 distinct locked registry package versions across the five lockfiles.

Fastun supplies the supported Unix TUN backends. Wintun supplies Windows TUN. The first dependency check passed 72 targeted tests on Ubuntu with one ignored, and 2,429 workspace tests on Windows with 167 ignored. [Dependencies](../Cargo.toml) · [OSV](https://osv.dev/) · [TUN backend](../src/netstack/tun.rs)

### Full regression run for `A693DAE2`

The table covers `cargo test --locked --workspace --all-features` on the source used for the Windows benchmark. On both platforms the [public API test](../tests/public_api.rs) opened ten loopback SOCKS5 tunnels through the mixed listener. Each direction transferred 37 blocks of 65,543 bytes, with distinct connection, direction and sequence markers. After a quiet interval, each client closed its write half and received a final reply followed by EOF. The suite also checked both README profiles, controller authentication during reload and buffer cleanup on stream errors.

| Platform | Rust | Passed | Failed | Ignored |
|---|---|---:|---:|---:|
| Windows x64, build 26300 | 1.100.1 | 2,446 | 0 | 167 |
| Ubuntu 24.04.5 VM, Linux 6.8.0-155 | 1.97.0 | 2,428 | 0 | 174 |

Windows Clippy passed for all features and targets with warnings treated as errors. Both platforms linked and ran the [C11 and C++17 contracts](../tests/ffi_contract.c) and passed 32 [sing-box cases](../scripts/check_sing_box.py) separately. Windows also passed three cases with Concord, mihomo and GOST and six with TUIC v4/v5, Hysteria v1/v2 and ShadowQUIC. All three [privileged Linux tests](../tests/linux_tun.rs) passed, including LocalSend across namespaces, preservation of the existing Tailnet routes and cleanup of UID routing rules. The 14 child socket producers used by the eBPF cases are excluded from this count. The Windows host ran the system Tailscale service without an elevated test process. Live Wintun coexistence with that service remains unverified.

On Windows the profile policy and traffic panel passed five and one unit tests respectively. The response filter passed 91 tests with default features and 84 with default features disabled. The two `wasm32-unknown-unknown` release binaries matched the [published response filter digests](#rule-sets-and-webassembly). Running the compiled modules in Corduit passed 12 response tests, one binding authorization test, two panel tests, five profile policy tests and one FFI test that retained the providers after applying a local policy. These 21 host tests ran separately from the workspace suite.

### Windows loopback measurements for `A693DAE2`

The first run stopped after 44 measurements. A fresh ten-round comparison used the same executable and retained the 3.797 s duplex transfer in round four. Corduit won 8 upload, 9 download, 8 duplex and 9 eight-stream rounds against Concord. Against mihomo the counts were 9, 10, 7 and 8. The median eight-stream rates were 4,424.45 MiB/s for Corduit, 2,234.40 for Concord and 1,852.80 for mihomo. Summing bytes and elapsed times across all ten rounds put Corduit's duplex rate at 493.36 MiB/s, below Concord's 558.07 MiB/s. The median of the per-round RTT P99 values was 146.20 µs, compared with 158.10 for Concord, 6,563.10 for mihomo and 140.35 for the earlier Corduit build.

Five recovery rounds verified 800 reconnections and 400 MiB of replies after 200 half-closes. The median reconnect and echo times were 909.50 µs for Corduit, 825.80 for Concord and 2,397.95 for mihomo. Build tools were present at one or both sampling points in all 75 TCP and recovery trials. These results cannot establish a consistent lead under an idle host. Only the two Corduit builds received the benchmark's graceful shutdown signal. [Results, process samples and shutdown records](Performance.md#缓冲区清理版的五方复测) · [Interrupted run](Performance.md#缓冲区清理版的首次运行中断)

The two Shadowsocks workloads each verified 10,000 tunnels across the five proxies. Each trial checked all 400 tunnels after the idle period, then measured 512 one-byte round trips on the first tunnel after 32 warm-ups. Corduit's median P99 was 500.20 µs with AES-128-GCM and 1,698.80 µs with 2022-blake3-aes-128-gcm. It beat mihomo in two of five rounds for each method. Its worst 2022 P99 was 11,690.30 µs, above Concord's 8,747.40 µs. Build tools were present in all 50 trials. [AES-128-GCM records](../benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss.txt) · [2022 records](../benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss22.txt)

### Windows comparison of the short-read candidate `2208A8EB`

All 125 trials completed. The candidate won nine of ten upload and nine of ten download rounds against Concord. It won four duplex and four eight-stream rounds against Concord and three duplex rounds against mihomo. Its median eight-stream rate was 3,648.55 MiB/s, below Concord's 4,075.40 and the previous build's 4,469.20. Median reconnect and echo time rose from 648.70 to 712.50 µs. Both Corduit builds exited cleanly 25 times each.

The median P99 for the warmed Shadowsocks tunnel was 268.00 µs with AES-128-GCM and 212.30 µs with 2022-blake3-aes-128-gcm. The previous build recorded 262.40 and 205.10 µs in the same rounds. Every trial included at least one observation of a build tool. QEMU was also present in 17 trials. Keeping only complete TCP rounds with no QEMU observation left eight rounds in which the candidate trailed Concord on both duplex and eight-stream medians. [All trials and sensitivity analysis](Performance.md#合并短消息读取的五方对照)

### Relay callback containment and dependency refresh

Six public API regressions failed before the fix and passed after it. They cover timeout and readiness callbacks, a transport that rejects a timeout, errors and panics during shutdown, a panicking read payload, a deferred handshake and cancellation hooks. A shutdown error on one endpoint leaves the other endpoint eligible for release. The isolated Windows build also passed 65 targeted unit tests, nine public API and module-layer tests and all-target, all-feature Clippy. [Fault regressions](../tests/relay_faults.rs) · [Transfer shutdown](../src/common/stream.rs) · [Cancellation hooks](../src/signal/cancel.rs)

The root and fuzz lockfiles retain Fastun 0.2.0 and resolve flate2 1.2.0, proc-macro2 1.0.113 and syn 3.0.11. Cargo 1.95 found no further compatible updates across the five lockfiles. OSV returned no known advisories for the 158 distinct registry versions queried. [Main lockfile](../Cargo.lock) · [Fuzz lockfile](../fuzz/Cargo.lock)

The Windows release driver `30458159` was built with Rust 1.100.1 and default features. Its 620 build inputs match the reviewed copy. The SHA-256 of that input manifest is `685ca87ca81cdb2cb7ca98e9b90bd42d1e10910a0bf5986333cf3f55dc7c6fec`.

Ten five-proxy TCP rounds verified 62.5 GiB. Median single-stream download was 932.75 MiB/s. Duplex throughput was 769.10 MiB/s, below Concord's 871.30 and mihomo's 970.25. Eight-stream aggregate throughput was 3,925.20 MiB/s versus 4,768.32 for the previous Corduit build. The deficit remained when omitting any single paired round. The median RTT P99 was 133.25 µs and the longest clean shutdown took 292.323 ms. Build tools were observed in all 50 trials and QEMU in 26. [Ten rounds and sensitivity analysis](Performance.md#回调隔离与依赖更新后的五方复测)

Five recovery rounds verified 800 reconnections and 200 half-close replies. Corduit's median reconnect and echo time was 528.95 µs, compared with 584.65 for Concord and 1,895.20 for mihomo. The slowest reset was 495.00 µs, above Concord's 179.30 and mihomo's 220.80. The first Shadowsocks 2017 batch ended after six complete trials when mihomo could not bind its loopback UDP port. The runner now checks both protocols during port selection. [Recovery log](../benches/relay/windows-x64-2026-12-28-flow-bounded-safe-recovery.txt) · [Interrupted batch](../benches/relay/windows-x64-2026-12-28-flow-bounded-safe-ss-interrupted.txt)

### Windows integration build `3C28D67D`

The ten TCP rounds transferred 62.5 GiB across five proxies. Corduit won eight rounds against Concord in each throughput test. Median eight-stream throughput was 4,863.50 MiB/s, compared with 4,666.70 for Concord and 3,287.20 for mihomo. Median duplex throughput fell 1.79% short of mihomo. Including the 1.070 s duplex transfer in round ten put Corduit 0.28% behind Concord on total bytes per elapsed second. Median RTT P99 was 139.20 µs, but Corduit beat Concord on P99 in only four rounds. All 50 trials included observations of both QEMU and build tools. [Measurements and sensitivity to individual rounds](Performance.md#短消息与套接字通知集成版的五方复测)

All 800 reconnections and 200 half-close replies passed across five recovery rounds. Corduit's median reconnect and echo time was 612.00 µs. The longest reset took 688.50 µs, compared with 678.70 for Concord. QEMU was present at every sampled boundary. [Recovery log](../benches/relay/windows-x64-2026-12-28-flow-bounded-recovery.txt)

### Historical Windows relay measurements

On Windows x64, `b0fa3a8` and Concord `v0.1.1+3` completed [64 trials](../benches/relay/windows-x64-2026-12-25-owned.txt). TCP download and duplex medians were 28.55% and 16.21% higher for Corduit. Upload was 3.41% lower and eight-stream download was 1.62% lower, with four wins each on the latter. Proxy CPU was lower in all eight TCP pairs (687.60 versus 912.80 ms/GiB by median). Median UDP throughput was 31,065.50 versus 29,898.80 requests/s. Scripted connection and echo P50 was 474.50 versus 1,142.90 µs. These default-feature IPv4 loopback trials exclude QUIC, Linux `splice` and system TUN. [Paired ranges](Performance.md#转发缓冲区调整后的回环对照)

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-owned.txt --rounds 8 --require-routes
```

Two [Windows TCP experiments](Performance.md#两项未采用的-windows-tcp-调整) were discarded after 12 pairs each. Shorter bursts won five eight-stream trials. Raising the loopback receive buffer to 1 MiB won one, and proxy CPU rose in all twelve. Single-stream download improved by 66.61% in the second experiment.

After the socket initialization fix, `18ac269` and Concord `v0.1.1+3` completed [64 trials](../benches/relay/windows-x64-2026-12-25-network.txt) on Windows x64 IPv4 loopback. Median UDP throughput was 30,716.70 versus 29,340.25 requests/s. TCP duplex throughput was higher in all eight pairs, while eight-stream download was lower in six (4,316.70 versus 6,098.05 MiB/s by median). Scripted connection and echo P50 was 457.05 versus 1,092.40 µs. Corduit's native-rule P99 reached 14,767.0 µs in round six. The original timing cannot identify which stage stalled. [Medians and paired ranges](Performance.md#网络初始化修复后的回环对照)

For separate diagnostics, use `-RouteRules -TraceStages` with the [runner](../scripts/compare-relay.ps1). The P99 and slowest connections each report TCP setup, SOCKS5 greeting, CONNECT request through reply, echo and close in nanoseconds. `-ConcordOnly -TraceStages` reports the eight download completion times from a common start. The extra clock reads affect timing, so the runner keeps diagnostics separate from `-Record`.

The [UDP retest](../benches/relay/windows-x64-2026-12-25-grouped-udp.txt) used one client driver for `d46d1f6`, `dce417a` and Concord `v0.1.1+3`. Each of the six orders ran twice. Median throughput was 31,467.70, 27,812.60 and 29,921.50 requests/s respectively. The shared readers were faster than the previous build in all 12 rounds and faster than Concord in 11. Median batch P99 was 334.45, 379.80 and 363.95 µs. Median proxy CPU rose from 204 to 218.5 ms per trial, below Concord's 328.5 ms. These results cover IPv4 loopback DIRECT on Windows x64.

Pass `-Socks5Udp -UdpBaseline <previous.exe> -ConcordVersion 0.1.1+3 -Rounds 12` to the [runner](../scripts/compare-relay.ps1) with `-Driver` and `-Assets`. Save the output as ASCII and run `python scripts/summarize_relay.py <log> --udp-baseline`. [Medians and paired differences](Performance.md#direct-udp-共享读取线程复测)

On `dce417a`, each Concord release (`v0.1.1+3` and `v0.1.0+3`) ran eight rounds of TCP, UDP and four routing cases. The [Windows x64 log](../benches/relay/windows-x64-2026-12-25-policies.txt) records the executable hashes and all 128 trials. To repeat a series, pass `-ConcordVersion 0.1.1+3 -Rounds 8 -Record -RouteRules` to the [runner](../scripts/compare-relay.ps1) and save its output as ASCII. Run `python scripts/summarize_relay.py <log> --require-routes` to verify each round and report medians and paired differences.

Against `v0.1.1+3`, native `IP-CIDR` rules gave median connection and echo P50s of 440.75 µs for Corduit and 439.55 µs for Concord. The equivalent [integer Wasm and QuickJS rules](../benches/relay/rules.rs) gave 436.70 and 1,054.60 µs. Each trial checked rejection of `127.0.0.2` and timed 256 allowed tunnels to `127.0.0.1` after 32 warmups. This includes TCP setup, SOCKS5 negotiation and a one-byte echo. The result applies to this address predicate only. It cannot establish the relative cost of JSON scripts, profile transforms or the interpreters in isolation.

Corduit's single-stream TCP download was faster in all eight pairs (1,358.15 versus 1,126.50 MiB/s by median). Its median eight-stream download was lower (5,364.25 versus 6,165.80 MiB/s). UDP throughput was lower in every pair (26,993.45 versus 30,179.25 requests/s), with lower proxy CPU (196 versus 336 ms per trial) and working set (11.29 versus 19.08 MiB). [Full table](Performance.md#http-规则和动态-dns-构建与-concord-对照)

The `v0.1.0+3` series gave scripted P50 medians of 448.40 and 1,059.25 µs. The log retains two high Corduit native-rule P99s, 1,838.6 µs in round four against `v0.1.1+3` and 16,090.1 µs in round five against `v0.1.0+3`. The measurements do not identify their cause.

Run `cargo bench --locked --bench relay -- --socks5-udp` for the [UDP workload](../benches/relay/udp.rs). Each batch sends eight requests to one of two alternating destinations and checks all sixteen replies. The [initial five runs](../benches/relay/windows-x64-2026-12-24-socks5-udp.txt) used an earlier build.

The [paired data](../benches/relay/windows-x64-2026-12-24-socks5-udp-paired.txt) cover two builds of Corduit 0.4.9, each tested against Concord v0.1.0+3 for 12 rounds. The proxies took turns running first. Each process handled 32 warmup batches and 512 timed batches. In the second series, the median batch P99 was 320.35 µs for Corduit and 370.55 µs for Concord. The corresponding working sets were 11.21 and 18.71 MiB at the end of the timed phase. The confidence interval for the median paired throughput difference included zero. These runs measure IPv4 loopback in direct mode. Batch times include validation, and the memory samples do not capture peaks.

On Windows, pass `-Rounds 12 -Socks5Udp` to the [comparison script](../scripts/compare-relay.ps1) with `-Driver` set to the release benchmark and `-Assets` to the directory containing the pinned Concord executable. The recorded runs launched the driver directly under the host's existing execution policy.

The [TCP data](../benches/relay/windows-x64-2026-12-24-socks5-tcp-paired.txt) cover 12 rounds each for Corduit 0.4.9, Concord v0.1.0+3, mihomo v1.19.35 and sing-box 1.14.10. Each engine ran three times in each position. Each trial opened 128 tunnels, verified 1.25 GiB of bulk traffic and measured 512 one-byte echoes on a separate tunnel. Corduit and Concord used 618.80 and 824.80 ms of proxy CPU per GiB respectively. Corduit's median throughput was lower in all four workloads. The paired intervals for throughput and RTT included zero. Omit `-Socks5Udp` and supply all three release assets for the TCP comparison.

On `f13b8e2`, all 64 alternating TCP and UDP trials against Concord `v0.1.0+3` and `v0.1.1+3` completed. Against `v0.1.1+3`, Corduit downloaded 1,099.65 versus 880.65 MiB/s and used 687.60 versus 912.40 ms of proxy CPU per GiB. UDP completed 27,071.75 versus 29,028.80 requests/s with working sets of 11.23 versus 19.15 MiB. The download, TCP CPU, UDP throughput and UDP working-set differences kept their signs across the eight newer-release pairs. Results apply to this IPv4 loopback workload. Pass `-ConcordVersion 0.1.1+3 -Rounds 8` with `-ConcordOnly` for TCP or `-Socks5Udp` for UDP. [Raw data](../benches/relay/windows-x64-2026-12-25-concord-paired.txt) · [Runner](../scripts/compare-relay.ps1)

The [four-engine TCP retest](../benches/relay/windows-x64-2026-12-25-four-tcp.txt) reused the `b0fa3a8` driver for 32 trials and 40 GiB on Windows IPv4 loopback. Corduit used less proxy CPU than Concord `v0.1.1+3` in all eight rounds (694.00 versus 874.80 ms/GiB by median). Eight-stream download was 10.85% lower by median, with four wins each. Mihomo exceeded Corduit’s full-duplex throughput in every round and sing-box had the lowest median proxy CPU. Run `python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-four-tcp.txt --four-tcp` to check rotation and recompute the [medians and win counts](Performance.md#四内核八轮-tcp-复测).

The [next 32 trials](../benches/relay/windows-x64-2026-12-25-four-tcp-c306efd.txt) used Corduit `c306efd`, the same Concord release, mihomo `v1.19.36` and sing-box `1.14.11`. Against Concord, median proxy CPU was 23.81% lower, upload throughput was 24.02% lower and RTT P99 was 6.06% higher. Eight-stream download was 19.78% faster by median but fell to 1,395.60 MiB/s in round eight. Both upload and eight-stream download changed direction between batches. The TCP workload bypasses QUIC. [All ten metrics and reproduction commands](Performance.md#c306efd-与新版对端的-tcp-对照)

The [paired retest](Performance.md#c306efd-与-concord-的配对复测) reused the two binaries in eight alternating rounds. Median eight-stream download fell 5.74% below Concord, while proxy TCP CPU stayed lower in every round. Corduit completed 30,908.30 versus 29,961.40 UDP requests/s and used 187.50 versus 320.50 ms of proxy CPU per round. The scripted SOCKS5 connection and echo took 473.80 versus 1,161.65 µs at P50. This includes the full connection and echo. [Raw measurements](../benches/relay/windows-x64-2026-12-25-paired-c306efd.txt)

### Resource regressions

The timer regression cancels 10,000 pending jobs while one earlier deadline stays armed. The queue must retain exactly one job and one deadline index entry. A separate check cancels a repeating timer after its callback has rearmed and verifies that it releases captured state. [Timer tests](../src/common/timer.rs)

HTTP tests deliver the response one byte at a time across fixed-length, chunked and close-delimited bodies. They also check that EOF at the body limit succeeds and that an extra byte is rejected. Geo database tests check concurrent first use of a category and bound the number and size of missing labels retained for warnings. [HTTP tests](../src/engine/inbound/forward.rs) · [Geo database tests](../src/geodata/geo/mod.rs)

Run `cargo bench --locked --bench rule_provider -- --inline-domains` to time the production router with one, eight or 100,000 matching inline rules. The benchmark verifies the selected rule and outbound in every lookup. It excludes rule compilation and measures synthetic lookups on one thread. The eight-run Windows medians for 100,000 lookups with one matching rule were 27.091 ms on `d720763` and 22.298 ms after the audit. [Benchmark source](../benches/rule_provider.rs) · [Performance record](Performance.md)

## Coverage-guided fuzzing

```sh
python3 scripts/fuzz_profiles.py --runs 512
python3 scripts/fuzz_profiles.py --target wasm_transform --runs 4096
python3 scripts/fuzz_profiles.py --target wire_packets --runs 32768
```

Linux CI runs the targets independently with Clang and compiler-rt. The weekly workflow varies the recorded seed and runs 50,000 profile, 100,000 WebAssembly and 1,000,000 packet iterations. A failed run retains any crash, timeout or out-of-memory input as an artifact. Pass `--seed` to reproduce the mutation sequence.

Profile generation includes quoted HTTP conditions, reusable scripts and live DNS policies. The Wasm target compares the result of a named JSON predicate against the original URL or User-Agent bytes, including invalid UTF-8 and characters that need JSON escaping. The packet target checks [QUIC ACK ranges](../src/protocol/quic/transport/ack.rs) against a receive bitmap and uses signed arithmetic to detect invalid gaps and lengths.

The packet target also checks QUIC stream reassembly against a byte bitmap. It varies frame order, overlap and read size at offsets near zero and the 62-bit limit. With fresh corpora on Windows x64, seeds `20261227` and `20261228` each completed 1,000,000 iterations. After the single-byte change, final `cov` was 1,909 and 1,812 respectively, with 4,728 counters and 4,728 PCs.

Windows x64 runs used the targets in `b9678d5`, fresh corpora and seed `20261226`. Both packet runs included QUIC ACKs and the SolidTCP sender. The table reports libFuzzer's final `cov` and the number of entries in each of the two LLVM tables. Coverage varies between runs, even with the same seed. These runs used coverage instrumentation only.

| Target | Iterations | `cov` | Counters and PCs |
| --- | ---: | ---: | ---: |
| `profile_roundtrip` | 50,000 | 11,723 | 88,601 |
| `wasm_transform` | 100,000 | 4,921 | 184,635 |
| `wire_packets` | 1,000,000 × 2 | 1,517 / 1,514 | 3,729 |

- [Profiles](../fuzz/fuzz_targets/profile_roundtrip.rs) compares YAML and RustBinary round trips across `rematch`, both orders of `src` and `no-resolve`, nested rules, role-specific DNS, Fake-IP rule references, group strategies, `disable-udp`, Material Symbols axes and transport options.
- [WebAssembly](../fuzz/fuzz_targets/wasm_transform.rs) feeds raw modules and mutated function bodies to the production decoder. Independent Rust models check integer expressions, fills, overlapping copies and unaligned loads. A 16-slot table model verifies initialization, growth, null entries and indirect calls after mutations. The guest has bounded memory and fuel and no host imports.
- [Packets](../fuzz/fuzz_targets/wire_packets.rs) compares streaming and borrowed SOCKS and UoT address decoders, checks STUN normalization and exercises IPv4 and IPv6 TCP/UDP. It compares SIP022 plaintext headers with a separate streaming parser and the replay bitmap with a list of packet numbers. It also compares streaming and complete SSTP frames and checks control attributes and PPP round trips. Generated packets cover atomic IPv6 fragments, truncation and payload corruption. Ordinary IPv6 UDP requires a nonzero checksum.
- An independent array model checks TUIC and Hysteria fragment order and payloads across two associations and two packet IDs each. Inputs vary duplicate indices, empty fragments, source addresses, fragment counts and association retirement.

The [SolidTCP sender check](../fuzz/fuzz_targets/solidtcp_sender.rs) compares every emitted payload against the input using absolute offsets. It varies sequence wraparound, cumulative and duplicate ACKs, invalid ACKs, timeouts, window reopening and FIN. The model checks the remaining queue budget after each operation.

The [runner](../scripts/fuzz_profiles.py) requires matching LLVM counter and PC table sizes, nonzero final coverage and the requested run count. Corpora and failing inputs live under `target/profile-fuzz`, `target/wasm-fuzz` and `target/wire-fuzz`. Use `--work` for a separate directory and `--runs` for longer runs. `CLANG` selects the compiler and `CORDUIT_LIBFUZZER` overrides the runtime archive path. On MSVC the runner locates `clang_rt.asan_dynamic_runtime_thunk-x86_64.lib` for x64 coverage boundaries. Use `--runtime` to override its path. AddressSanitizer requires separate instrumentation. Keep production credentials out of the corpus.

## Compatibility and device acceptance

Corduit supports Snell v3–v6, WireGuard with AmneziaWG 1.x and 2.x datagram settings, and ShadowTLS v1–v3. Corduit accepts `URL-REGEX` and `USER-AGENT` on visible HTTP requests. Named `SCRIPT` rules use `wasm-scripts` and require porting JavaScript predicates to Wasm. The SOCKS5 and Shadowsocks fixtures cover traffic forwarding. Check profile compatibility separately. [Concord v0.1.1+3 feature list](https://github.com/concord-net/concord/tree/v0.1.1%2B3) · [Corduit rules](Rules.md)

Mieru uses TCP for the outer transport. SSH supports TCP forwarding and optional UDP over an OpenSSH point-to-point tunnel. SSTP supports IPCP and optional IPv6CP. SolidTCP reassembles inbound IPv4 and IPv6 at the TUN ingress, before transport validation and DNS interception. Each stack holds up to 64 reassembly keys for 60 seconds from their first fragment. Overlap discards the datagram and reserves its key until expiry. Live `rule-set:` and `geosite:` selectors support both DNS upstream selection and Fake-IP exclusion. [Reassembly](../src/netstack/solidtcp/fragment.rs) · [Transports](Transports.md) · [DNS configuration](Configuration.md)

All five [isolated tailnet cases](../src/engine/outbound/tailscale/tests/mesh_tests.rs) passed on Windows. They check TCP half-close, UDP source identity, multiple replies and revocation of existing flows. On December 28 the Windows Tailscale service was running and its adapter was up. The backend reported `NoState` with no assigned tailnet addresses. All three IPv4 routes on the adapter were link-local (`169.254.0.0/16`). Live Wintun coexistence still requires an elevated test process, a connected backend and an authorized tailnet peer. [Apple Packet Tunnel](Apple-Packet-Tunnel.md) execution and per-app routing need a signed build on eligible hardware.

## Native traffic policy

**Apple** uses [Packet Tunnel](Apple-Packet-Tunnel.md) for full and per-app routing. Run the Swift scope tests and type-check both SDK targets in the iOS CI job. Verify selected and unselected apps on signed devices, including a missing or stale MDM assignment. A routing mismatch must stop startup before the engine reads the profile.

**Linux and rooted Android** require cgroup v2 BPF links, the initial user namespace, BPF and network administration privileges. Use a dedicated cgroup subtree and reserve one unused mark bit. `UidSelection::Only(&uids)` requires a nonempty list. `Except` excludes the listed UIDs. Both accept up to 256 real UIDs. The attaching UID stays exempt and must remain stable. Only new TCP and UDP sockets are marked. Other bits are preserved. Android security policy may restrict attachment and `netd` can change marks. Verify both on the device.

| Route owner | Setup and shutdown |
| --- | --- |
| Corduit Linux runtime | Start the native TUN with `auto-route: false`. In its network namespace call `api::attach_tun_uid_policy(&directory, table, priority, bit, users)`. `api::detach_tun_uid_policy()` stops marking new sockets. Routes remain until TUN shutdown, including after detach. Stop the TUN before attaching another policy. |
| Corduit on rooted Android | Run the process engine as real and effective UID 0. Set `tun.enable: false` and `tun.auto-route: false`. With no Android VPN descriptor or socket protection callback registered, call `api::start_rooted_android_tun(mode, ipv6)` with a dedicated IPv6 interface address and prefix. Attach the cgroup policy using the Linux API above. Call `api::disable_tun_mode()` for teardown. |
| Rust host with a configured dual-stack TUN | Keep the guard returned by [`SocketMarkRoutes::attach(&directory, tun, table, priority, bit, users)`](../src/netstack/ebpf/routes.rs). It installs routes and masked rules with netlink, verifies both families and attaches eBPF last. `detach()` stops marking. Call `stop()` before closing the TUN and retry any failed cleanup. |
| Host-owned policy routes | Install both masked `fwmark` rules and routes, keeping the local table first. Call [`SocketMarkLink::attach(&directory, bit, users)`](../src/netstack/ebpf/native.rs). Drop the link before removing host rules. |

For managed routes reserve an empty table other than 0 or 253–255 and an unused priority in 1–32,765. The runtime checks that the descriptor names a cgroup v2 directory and loads the kernel-verified program before changing routing. It attaches the program only after both tables are live. Existing sockets retain their marks. Drain them before reusing the bit. Abrupt process exit closes the BPF link but can leave rules and routes behind. Inspect both families before restarting. The [Linux tests](../tests/linux_tun/ebpf.rs) use isolated network namespaces and temporary cgroups to check conflicts, rollback, UID filtering, TCP SYNs, UDP payloads, DNS replies and repeated shutdown. See the [CI invocation](../.github/workflows/ci.yml).

An isolated x86_64 Alpine guest running Linux 6.12.123 passed 1,874 all-feature library tests, six DNS integration cases, both HTTP forwarding tests and the privileged TUN, eBPF and transparent UDP checks. For Android, link the `linux_tun` fixture with the NDK compiler for the test device's ABI. Run `--ignored --exact ebpf::runtime_uid_policy_forwards_dns_and_cleans_up_on_stop` as root inside `unshare -n` on a disposable device with writable cgroup v2 and `/dev/net/tun`. The test checks marked and unmarked lookups, DNS replies for both families, detach and cleanup on both TUN and engine shutdown. [Test source](../tests/linux_tun/ebpf.rs)

On Ubuntu 24.04.5 x86_64 with Linux 6.8.0-155, `global_capture_and_teardown` sent LocalSend discovery traffic over a veth to a second network namespace and verified a TCP transfer on port 53317 while TUN was up. The fixture checked that dual-stack Tailnet routes in table 52 survived startup, failed startup and shutdown. Ordinary TCP, DNS and the default Fake-IP range still selected TUN. The two privileged UID policy tests also passed. [Linux tests](../tests/linux_tun.rs) · [CI invocation](../.github/workflows/ci.yml)

All-feature Android cross-checks cover arm64, armv7, x86_64 and i686. In a separate runtime check, an x86_64 Android 15 emulator with kernel 6.6.50 passed `ebpf::rooted_tun_forwards_host_routed_dns_and_stops`. That test uses host routes to verify DNS through fastun over IPv4 and IPv6 and removal of the interface on engine shutdown. The same kernel loaded the BPF program and verified the policy routes, then rejected `BPF_LINK_CREATE` with `EPERM`. UID-based capture on Android still needs a device that permits this attachment. [Android CI matrix](../.github/workflows/ci.yml)

**Windows.** After starting Wintun, call `guard_applications(&paths)` on the active `WindowsRouteManager` obtained from `api::get_windows_route_manager()`. Release the manager read lock immediately and retain the returned [WFP guard](../src/netstack/wfp.rs). The host supplies 1–256 absolute executable paths. The engine executable is excluded from use as a target. WFP blocks non-loopback connections using another next-hop interface. This includes physical bypass routes. TUN routing still determines the next hop. Connections opened by separate services, such as a system DNS resolver, require their own policy.

Keep the guard through route teardown if applications must remain blocked. Dropping the guard, process exit or a Base Filtering Engine restart removes the dynamic policy. Reinstall it after service restart or adapter replacement.

Wintun setup uses IP Helper and requires interface DNS APIs available from Windows 10 build 18362. The runtime records routes by interface LUID, prefix and next hop. Normal shutdown removes owned addresses and restores MTU, metric and static IPv4 DNS only where the installed values remain in place. Retry failed shutdown before restarting. Windows has no atomic compare-and-delete for a route recreated with identical attributes. Coordinate other route managers and inspect the adapter after a crash.

The elevated tests cover BFE session isolation and disposable Wintun traffic. With an eligible LAN route, the Wintun test opens a Winsock socket to exercise a cached LocalSend path and then checks the multicast egress after route setup. A separate executable verifies loopback and dual-stack traffic. The test also checks restoration of DNS, interface settings and owned routes. Both tests passed on an elevated Windows Server 2025 guest (build 26100). [BFE test](../src/netstack/wfp/tests.rs) · [Wintun test](../src/netstack/windows_route/adapter/integration.rs)

The current Windows entry point uses WFP and Wintun. A native eBPF driver requires its own build, signing and device validation. [eBPF for Windows native code generation](https://github.com/microsoft/ebpf-for-windows/blob/main/docs/NativeCodeGeneration.md)

## ArcadiaPlus

The integration build uses Corduit 0.5.2 at `../../Corduit` relative to ArcadiaPlus `rust/Cargo.toml`. Run these Windows commands from the initialized ArcadiaPlus Flutter workspace with sibling checkouts. Set `SING_BOX` to a verified official executable. The public test transfers 20 MiB of payload in total.

```powershell
python scripts/check_engine_dependencies.py
cargo build --locked --manifest-path rust/Cargo.toml
$lib = (Resolve-Path rust/target/debug/rust_lib_arcadiaplus.dll).Path
flutter test --no-pub "--dart-define=ARCADIA_SPEED_LIBRARY=$lib" "--dart-define=ARCADIA_SING_BOX=$env:SING_BOX" test/core_speed_live_test.dart
```

The dashboard test uses Flutter Rust Bridge with a SOCKS-only inbound and a `REJECT` catch-all. It cancels a stalled TLS handshake, then verifies the direct and selected proxy paths with zero and one HTTP CONNECT requests respectively. It checks the exit IP, ISP, city and server city in memory. Public results omit exit identity. [Earlier public transfers including slow samples](../benches/relay/2026-12-29-direct/windows-052-speed-hosts.txt)

On December 30 the [default and all-feature Windows DLLs](../benches/relay/2026-12-29-direct/windows-052-bridge-native.txt) built with Rust 1.97.0 each passed 65 Rust tests with five ignored. Both passed 56 Flutter integration tests using the actual DLL and policy Wasm module. All-feature Clippy, [dependency checks, formatting and 111 Python tests](../benches/relay/2026-12-29-direct/windows-052-arcadia-native.txt) also passed.

The [route retest](../benches/relay/2026-12-29-direct/windows-052-arcadia-routes.txt) enabled versioned cases from 0.5.1 onward. On each DLL, 56 integration checks and one separate packaged Wasm check passed. Three simultaneous origin listeners kept the ports distinct. Each read the active route before responding. The mapped hostname went through Shadowsocks 2022 and, after reload, Snell 6. The numeric loopback address produced only `front/DIRECT`. A successful HTTP response to that address alone cannot verify a proxy hop. The separate Flutter workspace run passed 761 tests with 14 skips. Static analysis reported no issues.

The [Android debug APK](../benches/relay/2026-12-29-direct/android-052-arcadia.txt) passed signature and export checks for ARMv7, ARM64 and x86_64. All 19 libraries across the two 64-bit ABIs passed 16 KiB alignment checks. On an API 35 x86_64 emulator, a separate app UID verified 15 CONNECT echoes and reused the Fake-IP lease before the first DNS lookup after Wi-Fi was disabled. The VPN network ID stayed constant until shutdown. All 20 tagged IPv4 discovery packets left through `wlan0` or `eth0`, with zero `tun+` matches. IPv6 mDNS was checked by route only. The emulator had no physical LAN receiver.

A fresh emulator ran the same APK with [strict DNS enabled in Settings](../benches/relay/2026-12-29-direct/android-052-strict.txt). The sole DoT upstream was deliberately unavailable. Two rounds of TCP and UDP queries to `10.0.2.2` and `fd00::53` returned eight static answers and eight `SERVFAIL` responses. The IPv4 and IPv6 counters saw no packets to port 53 outside `tun+` during the probe. The host received all four IPv4 control markers and no TCP or UDP markers on port 853. Both before and after disabling Wi-Fi, the VPN kept both default routes and excluded only multicast and limited broadcast. All 20 IPv4 discovery markers left outside `tun+`. The runner verified VPN shutdown and removal of its counters and ADB reverse mappings.

The [public retest](../benches/relay/2026-12-29-direct/windows-052-speed-native.txt) records two configurations for each DLL and Corduit RPC. With system DNS the direct TCP connection timed out and TLS failed after proxy CONNECT. Add `--dart-define=ARCADIA_SPEED_ALIDNS_IPV4=true` to the Flutter command to select AliDNS DoH and IPv4 for just the test profiles. Both DLLs then completed both paths through verified HTTPS. The proxy listened only on `::1`. Direct and proxy reached London and Hong Kong on the default build, in reverse order on the all-feature build. Different sites prevent a comparison of proxy overhead. Earlier [`ack` bridge results](../benches/relay/2026-12-29-direct/windows-052-bridge-ack.txt) and [public measurements](../benches/relay/2026-12-29-direct/windows-052-speed-ack.txt) are separate.

After the [earlier ARM64 package](../benches/relay/2026-12-29-direct/windows-052-arcadia-ack-ohos.txt), the [system CA build](../benches/relay/2026-12-29-direct/windows-052-arcadia-native-ohos.txt) exposed an invalid `pmull` configuration check. The [corrected unsigned HAP](../benches/relay/2026-12-29-direct/windows-052-arcadia-arm-ohos.txt) built with Rust 1.97.0 and Flutter `3.41.10-ohos-1.0.0` passed static analysis, 151 tests and both artifact checks. Rust emitted no warnings. The package is 159,751,241 bytes with SHA-256 `8a1fd5c3c33985efcc9c8b44a8340f4d6fd4fcee4906e45c73493790a52c5cd7`. Both native libraries contain `/etc/security/certificates`. `hdc` found no device. Signing, system trust store access, VPN authorization, socket protection and network handover still require device testing.

The [ArcadiaPlus record](../benches/relay/2026-12-29-direct/windows-052-arcadia.txt) includes 761 Flutter passes with 14 skips, 65 default-feature Rust passes with five ignored, and all 56 native integration checks. A public direct test failed after about 45 seconds in a combined run. Both paths completed on a separate retest with the same DLL. The HarmonyOS build used Flutter 3.41.10 and Dart 3.11.5. Static analysis, 151 focused tests and unsigned ARM64 HAP assembly passed. Verification covered 339 Flutter assets, the VPN extension, speed commands on both sides, Rust exports and the QuickJS Wasm license. `hdc` found no attached device.

After building the policy module, check rule import, route persistence, IPv4 and an IPv6 proxy pinned to `::1`. The environment variable enables Windows tests that load the real DLL.

```powershell
$wasm = (Resolve-Path ../Corduit/scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm).Path
$env:FRB_DART_LOAD_EXTERNAL_LIBRARY_NATIVE_LIB_DIR = Split-Path $lib
flutter test --no-pub -j 1 "--dart-define=RULESET_NATIVE_LIBRARY=$lib" "--dart-define=PROFILE_POLICY_WASM=$wasm" test/configured_proxy_engine_test.dart test/routing_mode_persistence_test.dart test/ordered_routes_test.dart test/profile_import_test.dart test/profile_download_test.dart
flutter test --no-pub -j 1 "--dart-define=RULESET_NATIVE_LIBRARY=$lib" "--dart-define=PROFILE_POLICY_WASM=$wasm" --plain-name 'packaged WASM policy and native transport validation' test/profile_resources_test.dart
```

To exercise the provider cache and native validator together, pass `--dart-define=PROFILE_POLICY_MRS_DIR=PATH` with the local snapshot root. The test serves the recorded bytes through a test HTTP client.

The share-link fixtures cover SS, VMess over WebSocket, VLESS over gRPC, Trojan over WebSocket, authenticated SOCKS5 with an IPv6 literal and Hysteria2. Each link is checked individually and again in plain and Base64 lists. Tests verify all required members, the final route and native configuration acceptance. These eight documents represent specific supported options. They do not measure the success rate of live subscriptions.

## Device checks

| Check | Evidence to retain |
| --- | --- |
| HarmonyOS file access | Signed build identifier, OS version, picker cancellation, UTF-8 import, oversized file rejection and reopening the saved copy after restart. |
| Subscription refresh | HTTP status, content type, byte count and whether a failed update left the working profile intact. Remove credentials, query strings and document bodies. |
| WebDAV conflict | Create a private test resource, change it from a second client, then verify the first client receives HTTP 412 on a stale update. |
| System capture | Compare routing tables before startup and after shutdown. Exercise both address families, DNS and a live connection during network changes. Check teardown after a failed startup. |
| Throughput and latency | Record MTU, transport, concurrent flows, packet sizes, loss, throughput, latency percentiles and CPU cost on the same device. Keep loopback and real TUN runs separate. |
