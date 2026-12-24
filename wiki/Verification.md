# Integration tests

[简体中文](Verification.zh-CN.md) · [Integration guide](Home.en.md) · [Profile workflows](Profile-Workflows.md)

Record the engine revision, enabled features, client lockfile and target triple with each run. An offline import verifies local configuration. A successful network trial additionally requires a compatible peer, DNS policy and operating system permissions.

## Engine checks

Run these commands from the Corduit root. The tests use local listeners and temporary directories. Tests requiring external binaries or elevated privileges have separate entry points.

`python3 scripts/source_sizes.py` compares Rust sources under `src/` with `HEAD`, including new files. The Linux CI summary uses the first parent of the tested commit. A moved file appears as new. Counts include tests and comments. Use the dependency test below to check which modules a change connects.

```sh
cargo test --locked --no-default-features --test module_layers
cargo test --locked --all-features --test connection_dns
cargo test --locked --all-features --lib native_dial_and_selection_keep_their_instance_across_reload
cargo test --locked --all-features --lib ordinary_connect_returns_one_reply_after_dial_or_rejection
cargo test --locked --all-features --lib authenticated_udp_association_reuses_control_and_delivers_multiple_replies
cargo test --locked --all-features --lib outbound::group::
cargo test --locked --all-features --lib terminates_client_tls_decrypts_and_reencrypts_upstream
cargo test --locked --all-features --lib wasm_rewrites_request_and_response_inside_verified_tls
cargo test --locked --all-features --lib inbound::mitm::policy::tests
```

`connection_dns` uses two resolvers with different answers for `shared.test`. Reloading or stopping one engine must leave the other engine's live connection and resolver intact. The selector test uses identical group names and checks the actual UDP capability after changing one selection. The [module test](../tests/module_layers.rs) checks dependency direction across platform and feature branches.

The TLS tests create two independent CAs. The proxy checks the origin certificate against the origin CA and the client checks the proxy leaf against the inspection CA. A WASM guest changes the request path and user agent, preserves the original query, removes the response server name and sets `Cache-Control`. The tests also check that malformed decisions and busy workers return HTTP 502, and that a HEAD response contains no body.

An ordinary SOCKS5 CONNECT client waits until the upstream handshake completes. The test covers replies 0 through 8 and maps unknown status values to general failure. When IP-based sniffing needs the first client bytes, the proxy may have to acknowledge CONNECT earlier. UDP tests keep the control connection open, submit twice and check multiple replies. The [delivery model](Home.en.md#transport-checks) varies by transport.

The [group tests](../src/engine/outbound/group/failover_tests.rs) replace a file subscription while a SOCKS5 handshake is waiting. They check both refusal and success, including which peer receives the first application bytes. A retired endpoint must not update the new group’s health, dial timing or TLS response timing. Nested policies share a five-attempt limit. An HTTP CONNECT peer returns 401, 403, 407 and 502 in separate connections. Only the 502 response permits another dial. No application bytes may reach the refusing peer.

## Rule sets and WebAssembly

Build the [profile policy](Profile-Workflows.md#build-the-local-policy) before running `profile_policy`. One test builds a separate copy with minimal groups, the UDP 443 rule and per-endpoint DNS enabled. The default policy declares 44 MRS resources. The optional UDP rule adds `geosite/cn.mrs`. Set `CORDUIT_POLICY_MRS_DIR` to the snapshot root to check all declared files against their domain or address behavior. Record the snapshot revision or file digests because upstream branch contents can change.

Set `CORDUIT_SING_BOX` to the absolute path of a verified sing-box 1.14.10 executable with WireGuard and gVisor. The [SRS comparison](../tests/srs_interop.rs) compiles rules with sing-box, compares exact domains, suffixes, IP ranges and logical conditions, then verifies that unsupported updates retain the last good set.

The [transport tests](../tests/transport_interop.rs) run authenticated SOCKS5, Shadowsocks and VMess against separate peers. Each test checks a single-hop HTTP probe, an HTTP CONNECT second hop and two UDP submissions on one mapping with two replies each. The VMess test also interleaves replies for two clients using the same destination and checks that surplus replies from blocking exchanges stay isolated. Other tests cover three-hop Shadowsocks, Naive HTTP/2 authentication and userspace WireGuard in direct and chained configurations. The peer routes only the test destinations to local services.

```sh
python3 scripts/check_sing_box.py
```

The [runner](../scripts/check_sing_box.py) checks 18 named tests across three binaries. The listener tests run 18 sing-box client configurations covering Snell v4, Trojan, VLESS with length framing, PacketAddr, XUDP or Vision over TLS 1.3 with XUDP, and Shadowsocks 2017 and 2022. Each run checks bidirectional TCP, repeated UDP submissions, two replies to the first datagram and a stable origin-side mapping. With Vision, the client opens an inner TLS 1.3 connection and verifies three 12,000-byte round trips. Other tests reverse the VLESS client and server roles and exercise TUIC v5 and both Hysteria versions.

The [Shadowsocks 2022 listener tests](../src/engine/inbound/protocol/tests/sip022.rs) pair each of AES-128, AES-256 and ChaCha20 with native UDP, UoT v1 and UoT v2. In the other direction, seven configurations cover native UDP for all three methods, one SIP023 identity key for each AES method, AES-128 with UoT v1 and ChaCha20 with UoT v2. These cases check IPv4, IPv6, remote DNS and two simultaneous clients. The three-hop test runs separately for 2017 and 2022, including 65,535-byte and 65,536-byte writes and a reply after half-close. A local test changes the UDP source port and checks replay rejection across a listener restart. Longer identity chains have no independent peer coverage.

VMess runs with plain UDP, PacketAddr and XUDP on IPv4 and IPv6. Plain UDP and XUDP also test remote name resolution and delivery to the original domain callback. PacketAddr rejects names before submission. PacketAddr and legacy UoT lack an initial destination. The [test peer](../src/engine/outbound/test_peer.rs) uses an authenticated loopback UDP relay to restrict forwarding to the test addresses and ports.

Domain tests cover AnyTLS with UoT v1/v2 and Snell v4/v5 clients. The Snell server uses sing-box's v5 listener. Only the peer maps `v4.test` and `v6.test` to loopback. It keeps the IP in replies with `udp_disable_domain_unmapping`. The test checks the IP, port, mapping and two responses to each submission. The AnyTLS test also retires an idle TLS session on a simulated network change.

The [Hysteria2 test](../src/engine/outbound/quic_interop.rs) changes the process-wide network generation while a UDP exchange is pending. It checks that late replies from the old mapping are discarded and that the next submission can receive replies. Run the peer tests serially. This test simulates the host notification and does not switch physical interfaces.

Run `cargo test --locked --all-features --lib sstp` to exercise the PPP state machine and the [local TLS peer](../src/engine/outbound/sstp.rs). Tests cover cancellation, a 502 followed by PAP rejection on another address, invalid LCP and IPCP replies, unsupported compression, and an echo request arriving with the final IPCP acknowledgement.

For an independent SSTP check, configure an IPv4 UDP echo service and an HTTP endpoint reachable through PPP. Set `CORDUIT_SSTP_PORT` and `CORDUIT_SSTP_CA_CERT` (PEM file path). Supply `CORDUIT_SSTP_USER` and `CORDUIT_SSTP_PASS` through the test environment. Use `CORDUIT_SSTP_SERVER`, `CORDUIT_SSTP_SNI`, `CORDUIT_SSTP_UDP_TARGET` and `CORDUIT_SSTP_HTTP_URL` to override the endpoints below. Run once per authentication method with a matching server configuration.

```sh
CORDUIT_SSTP_AUTH=pap cargo test --locked --all-features --lib sstp_interop_with_external_server -- --ignored
CORDUIT_SSTP_AUTH=mschapv2 cargo test --locked --all-features --lib sstp_interop_with_external_server -- --ignored
```

The isolated Alpine Linux VM used accel-ppp 1.13.0-r1 on `127.0.0.1:443` with SNI `vpn.example.com` and SHA-256 binding. PAP and MS-CHAPv2 both completed IPCP, returned `ping` from `10.126.126.1:9998` and passed an HTTP probe to `http://10.126.126.1:8081/`. EAP-MSCHAPv2 has local state-machine coverage only. The VM had no external network interface.

The [association test](../src/engine/outbound/uot/interop.rs) uses both `127.0.0.1` and `::1` as UDP destinations. It exercises UoT v1 and v2 over AnyTLS, Naive and Shadowsocks 2017, plus native Trojan framing. Two clients send two requests each. The origin checks distinct, stable source ports and sends two replies per request in reverse client order. Each reply must reach the correct client with the original target address.

The QUIC proxy tests also run an HTTP CONNECT second hop. TUIC v4 uses a separate server. Set `CORDUIT_TUIC_V4` to tuic-server 0.8.5 and select `reference_server_tuic_v4_roundtrip`. On Windows this server requires an IPv6 loopback UDP origin. ShadowQUIC uses `CORDUIT_SHADOWQUIC` and `reference_server_tcp_udp_and_authentication`.

The [local listener tests](../src/engine/inbound/protocol/tests.rs) open two XUDP sessions to the same destination over one TLS connection. They check distinct source ports, interleaved replies, closing one session and reusing its ID. Shadowsocks tests send empty datagrams to a single-character host, check replay rejection across listeners and reloads, and verify isolation between engines. Additional cases cover recovery from a UDP bind conflict and TCP-only operation.

DIRECT and ShadowsocksR tests keep the reply sink alive across a disconnect. A delayed packet for the retired mapping must never appear on the next association. For the independent Xray tests, see the [28 transport combinations and archive hashes](Performance.md#vlessvmess-和-trojan-互通验证).

On Linux, run `cargo test --locked --all-features --lib transparent::udp::tests` for IPv4 and IPv6 destination metadata and malformed control messages. The ignored `replies_use_the_original_source_and_release_the_socket` test requires permission to set `IP_TRANSPARENT`.

[Linux CI](../.github/workflows/ci.yml) runs the [dual-stack Netfilter test](../tests/linux_tun/tproxy.rs) with `ip`, `nft`, `veth`, `nft_tproxy`, `CAP_SYS_ADMIN` and `CAP_NET_ADMIN`. It checks loopback first, then connects three isolated network namespaces with two virtual Ethernet pairs. The gateway marks intercepted packets and routes them locally. The origin has no return route to the clients. Two clients contact two destinations and verify stable mappings, correct reply sources, delayed and empty replies, and port reuse after shutdown. Verify the deployed firewall and routing policy separately.

The [Snell listener tests](../src/engine/inbound/protocol/tests/snell.rs) run both ends in Corduit. Versions 3, 4 and 5 each cover PING, TCP across record boundaries, interleaved IPv4 and IPv6 destinations, empty datagrams, multiple replies, mapping reuse and shutdown. Negative cases cover incorrect client IDs, disabled UDP, malformed records and replay after a same-key reload. The [nested chain test](../src/engine/outbound/ssr.rs) runs SSR and Snell in both orders behind SOCKS5. It checks each hostname, the first response bytes and a 17,000-byte upload.

The [chain tests](../src/engine/outbound/group/chain.rs) carry an HTTP CONNECT handshake and the first application bytes through Snell v3–v5, ShadowsocksR AES-256-CFB and userspace OpenVPN. The Snell v4/v5 peer waits for CONNECT and combines its tunnel status with the HTTP response. Other cases check cancellation while Snell v3 waits for a reply and reject incompatible second hops before opening a VPN. These chains and GOST Relay use local test peers. Interoperability with their official servers remains unverified. Smart tests split TLS headers across reads to check routing decisions. Certificate verification is tested separately.

Run `cargo test --locked --all-features --lib -- socks5_udp_across mesh_tests service_tests failed_publication` for local tests with no additional executable. The two-engine test checks source pinning, remote DNS, reply delivery, byte counters and both control sockets. The mesh fixture uses an isolated control server and a WireGuard peer. Validate enrollment and ACLs on an authorized tailnet before deploying the [port mappings](Transports.md#rootless-tailnet-services).

### OpenVPN control protection

Run `cargo test --locked --features ip-tunnel --lib openvpn::` for local TLS and userspace tunnel tests. Five [control packet vectors](../src/engine/outbound/openvpn/protection.rs) use expected bytes calculated separately with Node's HMAC and AES-CTR APIs. The loopback peer uses the same control protection code as the client. Tests cover modified packets, replay, reordered delivery and a lost UDP reset. The retry must carry a fresh outer packet ID.

For a separate OpenVPN 2.6 server, set `CORDUIT_OPENVPN_SERVER`, `CORDUIT_OPENVPN_PORT`, `CORDUIT_OPENVPN_UDP_ECHO` (tunnel IPv4 address and port) and `CORDUIT_OPENVPN_HTTP_URL`. Provide the [profile fields](Transports.md#openvpn-control-channel) as uppercase environment variables with the same prefix and replace hyphens with underscores, for example `CORDUIT_OPENVPN_TLS_CRYPT`. Run `cargo test --locked --features ip-tunnel --lib openvpn_26_external_peer -- --ignored` and confirm that one test ran. Use a local key file and keep credentials out of logs.

The [SOCKS5 UDP benchmark](../benches/relay/udp.rs) runs with `cargo bench --locked --bench relay -- --socks5-udp`. It measures batches of eight requests and sixteen verified replies across two alternating destinations. See the [five-run data](../benches/relay/windows-x64-2026-12-24-socks5-udp.txt) for process memory and batch latency.

## Coverage-guided fuzzing

```sh
python3 scripts/fuzz_profiles.py --runs 512
python3 scripts/fuzz_profiles.py --target wasm_transform --runs 4096
python3 scripts/fuzz_profiles.py --target wire_packets --runs 32768
```

Linux CI runs all three targets with Clang and compiler-rt.

- [Profiles](../fuzz/fuzz_targets/profile_roundtrip.rs) compares YAML and RustBinary round trips across `rematch`, both orders of `src` and `no-resolve`, nested rules, role-specific DNS, group strategies, `disable-udp`, icons and transport options.
- [WebAssembly](../fuzz/fuzz_targets/wasm_transform.rs) feeds raw modules and mutated function bodies to the production decoder. Independent Rust models check integer expressions, fills, overlapping copies and unaligned loads. A 16-slot table model verifies initialization, growth, null entries and indirect calls after mutations. The guest has bounded memory and fuel and no host imports.
- [Packets](../fuzz/fuzz_targets/wire_packets.rs) compares streaming and borrowed SOCKS address decoders, checks STUN normalization and exercises IPv4 and IPv6 TCP/UDP. It compares SIP022 plaintext headers with a separate streaming parser and the replay bitmap with a list of packet numbers. It also compares streaming and complete SSTP frames and checks control attributes and PPP round trips. Generated packets cover atomic IPv6 fragments, truncation and payload corruption. Ordinary IPv6 UDP requires a nonzero checksum.

The [runner](../scripts/fuzz_profiles.py) checks LLVM edge counters, nonzero coverage and the completed run count. Corpora and failing inputs live under `target/profile-fuzz`, `target/wasm-fuzz` and `target/wire-fuzz`. Use `--work` for a separate directory and `--runs` for longer runs. `CLANG` selects the compiler and `CORDUIT_LIBFUZZER` overrides the runtime archive path. On MSVC the runner locates `clang_rt.asan_dynamic_runtime_thunk-x86_64.lib` for x64 coverage boundaries. Use `--runtime` to override its path. AddressSanitizer requires separate instrumentation. Keep production credentials out of the corpus.

## Native traffic policy

**Apple** uses [Packet Tunnel](Apple-Packet-Tunnel.md) for full and per-app routing. Run the Swift scope tests and type-check both SDK targets in the iOS CI job. Verify selected and unselected apps on signed devices, including a missing or stale MDM assignment. A routing mismatch must stop startup before the engine reads the profile.

**Linux and rooted Android** require cgroup v2 BPF links, the initial user namespace, BPF and network administration privileges. Use a dedicated cgroup subtree and reserve one unused mark bit. `UidSelection::Only(&uids)` requires a nonempty list. `Except` excludes the listed UIDs. Both accept up to 256 real UIDs. The attaching UID stays exempt and must remain stable. Only new TCP and UDP sockets are marked. Other bits are preserved. Android security policy may restrict attachment and `netd` can change marks. Verify both on the device.

| Route owner | Setup and shutdown |
| --- | --- |
| Corduit Linux runtime | Start the native TUN with `auto-route: false`. In its network namespace call `api::attach_tun_uid_policy(&directory, table, priority, bit, users)`. `api::detach_tun_uid_policy()` stops marking new sockets. Routes remain until TUN shutdown, including after detach. Stop the TUN before attaching another policy. |
| Rust host with a configured dual-stack TUN | Keep the guard returned by [`SocketMarkRoutes::attach(&directory, tun, table, priority, bit, users)`](../src/netstack/ebpf/routes.rs). It installs routes and masked rules with netlink, verifies both families and attaches eBPF last. `detach()` stops marking. Call `stop()` before closing the TUN and retry any failed cleanup. |
| Host-owned policy routes | Install both masked `fwmark` rules and routes, keeping the local table first. Call [`SocketMarkLink::attach(&directory, bit, users)`](../src/netstack/ebpf/native.rs). Drop the link before removing host rules. |

For managed routes reserve an empty table other than 0 or 253–255 and an unused priority in 1–32,765. Existing sockets retain their marks. Drain them before reusing the bit. Abrupt process exit closes the BPF link but can leave rules and routes behind. Inspect both families before restarting. The [Linux tests](../tests/linux_tun/ebpf.rs) use isolated network namespaces and temporary cgroups to check conflicts, rollback, UID filtering, TCP SYNs, UDP payloads, DNS replies and repeated shutdown. See the [CI invocation](../.github/workflows/ci.yml).

**Windows.** After starting Wintun, call `guard_applications(&paths)` on the active `WindowsRouteManager` obtained from `api::get_windows_route_manager()`. Release the manager read lock immediately and retain the returned [WFP guard](../src/netstack/wfp.rs). The host supplies 1–256 absolute executable paths. The engine executable is excluded from use as a target. WFP blocks non-loopback connections using another next-hop interface. This includes physical bypass routes. TUN routing still determines the next hop. Connections opened by separate services, such as a system DNS resolver, require their own policy.

Keep the guard through route teardown if applications must remain blocked. Dropping the guard, process exit or a Base Filtering Engine restart removes the dynamic policy. Reinstall it after service restart or adapter replacement.

Wintun setup uses IP Helper and requires interface DNS APIs available from Windows 10 build 18362. The runtime records routes by interface LUID, prefix and next hop. Normal shutdown removes owned addresses and restores MTU, metric and static IPv4 DNS only where the installed values remain in place. Retry failed shutdown before restarting. Windows has no atomic compare-and-delete for a route recreated with identical attributes. Coordinate other route managers and inspect the adapter after a crash.

The elevated tests cover [BFE session isolation](../src/netstack/wfp/tests.rs) and [disposable Wintun traffic](../src/netstack/windows_route/adapter/integration.rs). The latter creates an adapter, installs two documentation host routes, checks loopback and dual-stack traffic from a separate executable, then checks cleanup. Run only on a disposable elevated host.

## ArcadiaPlus

The Windows commands below assume sibling `ArcadiaPlus` and `Corduit` checkouts, an initialized Flutter workspace and a built policy. Run them in ArcadiaPlus. The first dependency check uses the release lock. The second uses the local engine configuration and its own lock.

```powershell
python scripts/check_engine_dependencies.py
$lock = '.build/sibling-corduit/Cargo.lock'
if (!(Test-Path $lock)) {
    New-Item -ItemType Directory -Force (Split-Path $lock) | Out-Null
    Copy-Item rust/Cargo.lock $lock
}
cargo +stable --config .cargo/sibling-corduit.toml update --manifest-path rust/Cargo.toml -p corduit --precise 0.4.9
python scripts/check_engine_dependencies.py --sibling-corduit
cargo +stable --config .cargo/sibling-corduit.toml build --locked --manifest-path rust/Cargo.toml
$lib = (Resolve-Path rust/target/debug/rust_lib_arcadiaplus.dll).Path
$wasm = (Resolve-Path ../Corduit/scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm).Path
flutter test --no-pub -j 1 "--dart-define=RULESET_NATIVE_LIBRARY=$lib" "--dart-define=PROFILE_POLICY_WASM=$wasm" test/ordered_routes_test.dart test/profile_import_test.dart test/profile_download_test.dart
```

To exercise the provider cache and native validator together, pass `--dart-define=PROFILE_POLICY_MRS_DIR=PATH` with the local snapshot root. The test serves the recorded bytes through a test HTTP client. Add `--dart-define=EXPECT_EXTENDED_TRANSPORTS=true` to require the local build to accept both Vision flows, XUDP, AnyTLS, GOST Relay, SSH, Mieru, OpenVPN and ShadowQUIC. Each check compares the synthetic endpoint with the converted profile. To check release 0.4.8, omit `--config .cargo/sibling-corduit.toml` from the build and keep only the native library argument and test paths in the Flutter command. The release checks require all nine extensions to be rejected.

The share-link fixtures cover SS, VMess over WebSocket, VLESS over gRPC, Trojan over WebSocket, authenticated SOCKS5 with an IPv6 literal and Hysteria2. Each link is checked individually and again in plain and Base64 lists. Tests verify all required members, the final route and native configuration acceptance. These eight documents represent specific supported options. They do not measure the success rate of live subscriptions.

## Device checks

| Check | Evidence to retain |
| --- | --- |
| HarmonyOS file access | Signed build identifier, OS version, picker cancellation, UTF-8 import, oversized file rejection and reopening the saved copy after restart. |
| Subscription refresh | HTTP status, content type, byte count and whether a failed update left the working profile intact. Remove credentials, query strings and document bodies. |
| WebDAV conflict | Create a private test resource, change it from a second client, then verify the first client receives HTTP 412 on a stale update. |
| System capture | Compare routing tables before startup and after shutdown. Exercise both address families, DNS and a live connection during network changes. Check teardown after a failed startup. |
| Throughput and latency | Record MTU, transport, concurrent flows, packet sizes, loss, throughput, latency percentiles and CPU cost on the same device. Keep loopback and real TUN runs separate. |
