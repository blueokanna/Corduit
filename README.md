# Corduit

[简体中文](README.zh-CN.md) · [Integration guide](wiki/Home.en.md) · [WASM and WebDAV](wiki/Profile-Workflows.md) · [API reference](https://docs.rs/corduit) · [GitHub Wiki](https://github.com/blueokanna/Corduit/wiki)

[![Crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B-blue)](Cargo.toml)

Corduit is a synchronous Rust network engine for applications that manage proxy listeners, DNS policy and packet tunnels in their own process. A host can validate a subscription offline, select an outbound for each connection, reload a profile and inspect traffic through the same engine instance. Protocol codecs can also be built with `no_std + alloc`.

This README describes the **0.5.2 source tree**. The registry badge and docs.rs refer to the published crate. Check the host application's lockfile before relying on a new API.

## Lawful use

Use Corduit with authorization from the network and device owners. You are responsible for complying with applicable laws on telecommunications, network access, export controls, and sanctions. Some jurisdictions, including mainland China, restrict the provision or use of proxies, VPNs and tunnels to circumvent state network controls. The maintainers may close issues and pull requests that facilitate unlawful use.

Corduit is available under the PolyForm Noncommercial License 1.0.0. [License](LICENSE)

## Run a local check

Install Rust 1.95 or later and the C toolchain for the target. From the checkout, run either command independently.

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

[Minimal](examples/minimal.rs) opens a mixed HTTP/SOCKS5 listener on `127.0.0.1:17890`, reads its status and stops it. [RPC server](examples/rpc_server.rs) checks the health endpoint, an authenticated RPC request and an in-process call on port `17895`. Set `CORDUIT_PORT` or `CORDUIT_RPC_PORT` to change the corresponding port. Both programs exit after the check.

## Embed the engine

```rust
use corduit::engine::{Config, Corduit};

fn load(path: &std::path::Path) -> Result<Corduit, Box<dyn std::error::Error>> {
    let profile = Config::import_file(path)?;
    let engine = Corduit::from_profile(profile)?;
    engine.start()?;
    Ok(engine)
}
```

Keep the returned instance for the lifetime of the service. Use `reload_profile` for a replacement and `stop` during shutdown. `Corduit::new` accepts a typed configuration without external providers. `new_process_default` installs the compatibility state used by legacy process-wide APIs. Give those APIs one owner. Platform VPN capture and system routes also require explicit lifecycle management by the host.

| Host | Interface | Starting point |
| --- | --- | --- |
| Rust service or desktop app | Typed engine and instance-specific resolver, dialer and tracker | [Typed configuration](examples/typed_config.rs) |
| Native app or language binding | C ABI with JSON or RustBinary messages | [Calls and buffer ownership](wiki/Home.en.md#native-clients) |
| Local control panel | Authenticated HTTP or WebSocket RPC | [Control plane](wiki/Home.en.md#control-plane) |
| Apple Network Extension | Dual-stack Packet Tunnel with destination routes or signed macOS app rules. Per-app VPN on iOS and iPadOS requires MDM. | [Integration and signing](wiki/Apple-Packet-Tunnel.md) |

## Configuration and routing

`Config::import_file` reads JSON, YAML, TOML and RustBinary (`.rbin`). Each profile can contain up to 16 MiB. Keep the complete `ImportedConfig` to retain provider declarations.

The importer checks native profiles and supported Clash and Mihomo fields, including group references, rule targets and protocol options. It runs the same protocol parsers as the engine without creating outbounds or connection pools. Local VPN profiles may require access to certificate and key files. [Subscription restrictions](wiki/Profile-Workflows.md#import-and-activation) apply before those files can be read.

For a [URI subscription](src/engine/config/import/links.rs), supply one share link per line or encode the list once with Base64 or Base64URL. Supported schemes include `ss://`, `trojan://`, `socks5://`, `vmess://` and `vless://`. The importer accepts up to 10,000 links. It never follows a URL found inside the decoded list.

```yaml
mixed-port: 17890
bind-address: 127.0.0.1
allow-lan: false
mode: rule
rules:
  - DOMAIN-SUFFIX,example.org,DIRECT
  - MATCH,REJECT
```

Rules run in order. Conditions include domains and regular expressions, address ranges, ports, inbound identity, process metadata, GeoIP, Geosite, external rule sets and WebAssembly. `AND`, `OR` and `NOT` combine conditions. Process rules require metadata from the host. `no-resolve` avoids initiating a lookup for an address condition. Place an explicit terminal rule to define the unmatched case.

Groups support manual selection, latency testing, fallback, load balancing and adaptive `smart` selection. Smart tracks TCP setup and the first TLS response separately. Nested `fallback`, `url-test` and `smart` groups can try up to five distinct nodes within five seconds after a transient dial failure. Each handshake has its own deadline. Forwarded application data is never replayed.

Subscription refreshes reuse unchanged nodes and their probe results. Changing a server or credentials under an existing name resets the affected node’s health and rebuilds the groups that depend on it. Manual selections survive while the selected name remains a member.

Nodes and groups can carry Material Symbols metadata, including family, fill, weight, grade and optical size. Rust hosts can read these settings through `OutboundConfig::icon_metadata()` and render them in their own interface. [Icon configuration](wiki/Configuration.md#图标元数据)

A `relay` group chains two to eight distinct static TCP hops. Only the first hop is dialed locally. Snell, ShadowsocksR, Mieru and GOST Relay without TLS can run at any position. GOST Relay over TLS, OpenVPN, AnyConnect, GlobalProtect, SSTP and Tsubasa must come first. These IP tunnels require a unicast IP literal for the second hop. IPv6 requires a matching tunnel configuration and successful negotiation. See [hop restrictions](wiki/Transports.md#failover-and-ordered-chains) for the full list.

A SOCKS5 or plugin-free Shadowsocks exit with `udp-over-tcp: true` can carry UDP through the entire chain. Select v1 when the exit requires it. Each chain keeps its own associations and the earlier hops need only TCP. [Relay UDP configuration](wiki/Transports.md#failover-and-ordered-chains)

For UDP, automatic groups check destination and reply address support before selecting a member. A Snell listener needs a numeric reply source even for a domain target. UoT v2 uses per-packet addresses in this case. See [UDP routing](wiki/Transports.md#choosing-a-udp-path) for peer requirements.

### Routing, private networks and path diagnostics

- Import JSON, YAML, TOML, CSV, NDJSON, JSON5 and HJSON rule documents with `ProfileEdits::from_file`. Bind a site or an application preset such as `airlane` to an existing outbound. Use `policy-tree` to share branches and `explain_route` to inspect a decision before applying traffic.
- Define an entry, optional intermediate hops and a fixed exit with `chains`. Alternative entries preserve the rest of the path. A failed authentication stops the attempt.
- Use a local `tailscale` outbound with `mesh` to connect trusted WireGuard devices without registration. Exchange public keys and bootstrap endpoints out of band. Direct UDP is the default. Cloudflare STUN, DERP regions and forced TURN are opt-in. A reachable path is still necessary.
- For UDP failover, configure two independent DERP regions and set `mesh.derp.redundant-udp: true` on both devices. All configured regions stay connected. Each unfragmented UDP datagram travels over up to two healthy links with the same WireGuard counter. The receiver accepts at most one copy. Relay traffic can double. [Outage tests and limits](wiki/Paths-and-Mesh.md#duplex-tcp-retransmission-during-regional-failover)
- Import the supported sing-box listeners, outbounds and `route` rules directly. The importer checks TLS, UDP framing and transport options before activation. Overlapping ports and ranges form a union within each direction. Source and destination constraints must both match.
- `type: tsubasa` carries IPv4 and IPv6 through a Tsubasa v2 session. Set `post-quantum: true` to require X25519 with ML-KEM-768. Set `paths` to open up to 16 UDP flows in the same session. Use yamabiko for native Tsubasa streams. [Transport configuration](wiki/Transports.md#tsubasa-and-nowhere)
- A Windows host can explicitly select a running loopback HTTP or mixed listener through `enable_system_proxy`. The Rust API and authenticated RPC expose `measure_speed` for direct and named proxy measurements. Each run sends traffic to Cloudflare. The host application displays the reported exit and test site.

[Configuration and security boundaries](wiki/Paths-and-Mesh.md) · [Test coverage and limitations](wiki/Verification.md) · [Measurements](wiki/Performance.md)

### Desktop capture and DNS

The process API installs TUN routes after the listeners start. This dual-stack profile sends traffic through the physical interface, uses DNS over TLS and saves the resolver cache once a minute. Strict routing requires both IPv4 and IPv6 default routes. For single-stack hosts, set `strict-route: false`. Protect the cache directory as it contains browsing metadata.

```yaml
mixed-port: 17890
mode: rule
ipv6: true
dns:
  nameserver: ["tls://1.1.1.1:853#cloudflare-dns.com"]
  dnssec: true
  persist:
    path: ./corduit-cache/dns
    save-interval-ms: 60000
tun:
  enable: true
  stack: solidtcp
  mtu: 1500
  auto-route: true
  strict-route: true
  auto-detect-interface: true
  dns-mode: native
  dns-hijack: ["any:53"]
  route-exclude-address: ["192.168.0.0/16", "fd00::/8"]
rules: ["MATCH,DIRECT"]
```

`native` returns real addresses. `hijack` follows `dns.enhanced-mode`. By default, `auto` intercepts UDP port 53 and includes TCP port 53 when Fake-IP is enabled. Queries that need real records use the configured resolver, with client ECS removed. `disabled` routes DNS like other traffic. Explicit interception selectors replace the defaults. [Platform requirements](wiki/Home.en.md#packet-capture)

Desktop hosts can use TUN capture with the system proxy switched off. Keep a loopback SOCKS5 or mixed listener for SolidTCP. [TUN and proxied DoH configuration](wiki/Configuration.md#仅使用-tun)

LocalSend uses UDP multicast to `224.0.0.167:53317` for discovery and a unicast TCP connection to the peer for file transfers. Keep multicast on the LAN interface. If the VPN captures the peer's address, route that traffic through `DIRECT` before the catch-all rule. [Linux TUN tests](wiki/Verification.md#lan-discovery-and-file-transfer) and [two Android emulators](wiki/Verification.md#android-localsend) verified file transfers in both directions. The Android runs covered ordinary VPN settings and strict DNS.

Use `nameserver-policy` for client queries and `proxy-server-nameserver-policy` for node hostnames. Both accept domain patterns, `rule-set:<domain-provider>` and `geosite:<category>`. A comma-separated key shares one upstream group across selectors. Use `direct-nameserver` for direct dials. [Split DNS configuration](wiki/Configuration.md#节点和直连分流)

TCP DNS, DoT and DoH can follow outbound rules or use an explicit proxy group. DoQ and DoH3 also require the `quic` feature and a UDP-capable outbound. Surge modules opt in with `encrypted-dns-follow-outbound-mode = true`. Configure `proxy-server-nameserver` separately for proxy hostnames. A failed proxy exchange never triggers a direct retry. [Endpoint syntax and cache limits](wiki/Profile-Workflows.md#import-and-activation)

Set `dns.concurrent-encrypted-dns: true` and list your encrypted upstreams in `dns.nameserver`. On a cache miss, Corduit queries them concurrently and uses the first positive answer for each record type. Empty answers and name errors can complete the query only when no positive answer arrives within its budget. The speed test uses the configured resolver for both paths. A proxied measurement sends the selected IP through the named outbound and verifies TLS for `speed.cloudflare.com`. [DNS selection and bootstrap](wiki/Configuration.md#并发加密-dns)

Set `dns.dnssec: true` to validate signed answers locally. `dnssec-trust-anchors` accepts custom DS records. Local validation requires a resolver configuration without an explicit proxy group, outbound-mode routing or concurrent encrypted queries. [DNSSEC configuration](wiki/Configuration.md#dnssec-与-masque)

When TUN uses Fake-IP, `fake-ip-filter` accepts domain patterns, `rule-set:<domain-provider>` and `geosite:<category>`. Each query uses current rule data. Matches receive real answers by default. In `whitelist` mode, only matching names qualify for synthetic addresses. [Fake-IP filter configuration](wiki/Configuration.md#fake-ip-过滤)

Hosts can call `notify_network_change` in the engine process after a physical handover. Corduit retires old DNS answers and keeps valid Fake-IP leases. [Sniffer settings](wiki/Configuration.md#sniffer) control HTTP Host, TLS SNI and QUIC v1/v2 Initial inspection by port, with source and destination network exclusions. Destination replacement defaults to off.

The in-process `generate_age_key` method creates X25519, MLKEM768-X25519 and OpenSSH Ed25519 identities and returns unencrypted private material. `age_recipient` validates an identity and returns its public recipient. Key generation under `no_std + alloc` requires a caller-supplied secure random source. [Age key API](wiki/Methods-Reference.md#age-密钥)

### Profile tools

- [Local profile copies](wiki/Profile-Workflows.md#modules-rules-and-local-copies) combine subscriptions with selected rules, DNS presets and a metered WASM transform. Hosts can browse Surge and ClashModule catalogs, preview Quantumult X resource bundles offline, review skipped lines and bind supported HTTP actions to authorized origins. Remote JavaScript requires a host-supplied WASM replacement.
- [Module verification](wiki/Verification.md#module-imports-and-http-actions) covers 827 archived ClashModule documents. Of the 797 that passed strict import, 455 require host-supplied scripts or files. Local [Rust WASM replays](wiki/Profile-Workflows.md#response-filters) exercised 32 of 454 HTTP script identifiers across 24 documents. Of the 36 verified document/identifier pairs, 34 changed response bodies and two issued authorized WeChat redirects. [The report](scripts/check_response_replays.py) lists the verified identifiers and gaps in partially covered documents. Separate tests cover Surge and Loon declarations and [six WASM panels](wiki/Profile-Workflows.md#tasks-and-panels).
- [WebAssembly](wiki/Profile-Workflows.md#webassembly-interfaces) supports profile transforms, routing predicates and [HTTP policies for authorized TLS inspection](wiki/Profile-Workflows.md#http-policies). Each invocation starts with fresh state, a finite budget and no host imports by default. Rust hosts can link functions for reviewed profile transforms through `apply_trusted` or compile once with `TrustedProfileScript` for repeated calls.
- [The policy module](scripts/profile-policy/) generates regional and service groups, DNS settings and MRS provider declarations from a proxy list. Its configuration is compiled into the module. Review remote sources before activation.
- [WebDAV](wiki/Profile-Workflows.md#webdav-concurrency) reads and writes one HTTPS resource. Creation uses `If-None-Match: *`. Updates require a strong ETag for the same resource. The host decides when to activate a download.

## Transport support

The [protocol guide](wiki/Transports.md) covers UDP framing, authenticated listeners, failover and rootless tailnet port forwarding. The [verification guide](wiki/Verification.md) separates local regression tests from independent peer checks.

| Path | Scope |
| --- | --- |
| Listeners | HTTP, SOCKS5, mixed, Shadowsocks 2017 and 2022, Snell v3–v6, and authenticated Trojan, VLESS and GOST Relay v1 over TLS. SOCKS5 and mixed listeners accept UDP ASSOCIATE and UoT v1/v2. Each VLESS connection can carry up to 64 concurrent XUDP sessions. Authorized TLS inspection supports HTTP/1.1 and opt-in HTTP/2. On Linux and Android, REDIRECT accepts TCP. TPROXY accepts TCP and can bind UDP on the same port with `udp: true`. |
| HTTP and SOCKS outbounds | HTTP CONNECT with optional TLS, SOCKS4/4a TCP and SOCKS5 CONNECT. SOCKS5 supports UDP ASSOCIATE. HTTP CONNECT, SOCKS4a and SOCKS5 can use UoT v1/v2 with a compatible peer. |
| Shadowsocks | AEAD 2017 and [Shadowsocks 2022](wiki/Transports.md#shadowsocks-2022) support TCP, native UDP and UoT v1/v2 in both directions. Each listener uses one credential. AES 2022 outbounds support SIP023 identity headers. TCP plugins require UoT for datagrams. |
| ShadowsocksR, Snell | SSR supports native UDP for selected methods. Snell v3–v6 clients and listeners carry UDP over TCP. The listener routes each datagram independently and requires an IP source for replies. |
| VMess, VLESS, Trojan | Clients share TCP, WebSocket, HTTPUpgrade, HTTP/2, gRPC and XHTTP transports. VMess clients and both ends of VLESS support plain UDP framing, PacketAddr for IP destinations and XUDP. Vision requires raw TCP with TLS 1.3 or REALITY and carries UDP over XUDP. Trojan carries addressed UDP frames over a reusable TLS stream. |
| [Sudoku](wiki/Transports.md#sudoku) | Native KIP over raw TCP, a legacy HTTP prelude, WS/WSS, a duplex HTTP/1.1 POST or separate HTTP/1.1 and HTTP/2 streams. Each direction can use classic clues or packed groups. The uplink defaults to classic. Addressed UDP uses a separate tunnel. `sudoku-core` and `naive-core` provide fixed-buffer codecs for `no_std + alloc`. |
| Naive and MASQUE | Naive uses HTTP/2 or HTTP/3 CONNECT with optional UoT v1/v2. MASQUE supports CONNECT-UDP over HTTP/1.1, HTTP/2 or HTTP/3 and CONNECT-IP over HTTP/1.1 or HTTP/2 with `ip-tunnel`. HTTP/3 requires `quic`. |
| Stream protocols | AnyTLS over TLS with UoT v1/v2, GOST Relay v1, Mieru v3 over TCP and SSH with a pinned host key. SSH uses `direct-tcpip` for TCP and supports UDP via OpenSSH point-to-point forwarding with `ip-tunnel`. ShadowQUIC requires `quic`. |
| Native traffic policy | On Linux and rooted Android, cgroup v2 eBPF marks new TCP and UDP sockets by UID. Corduit or the host can manage dual-stack policy routes. Windows uses IP Helper for Wintun routing and optional dynamic WFP filters to restrict selected executables to Wintun and loopback. See [platform checks](wiki/Verification.md#native-traffic-policy). |
| [AnyConnect CSTP](wiki/Transports.md#anyconnect-cstp) | The host supplies the `webvpn` cookie after login. CSTP v1 carries IPv4 and IPv6 TCP, UDP and gateway DNS over verified TLS. Interactive login and DTLS are outside this transport. |
| [GlobalProtect GPST](wiki/Transports.md#globalprotect-gpst) | The host supplies a gateway username and `authcookie`. GPST carries TCP, UDP and DNS over verified TLS within the gateway's IP routes. Portal login, HIP reporting and ESP are unsupported. |
| IP tunnels and overlays | WireGuard accepts [WARP configurations](wiki/Transports.md#wireguard-and-warp) with dual-stack addresses and in-tunnel DNS. Other transports include IKEv2/IPsec, Tailscale/Headscale and EasyTier. [SSTP](wiki/Transports.md#sstp) carries TCP and UDP over verified TLS and PPP with IPCP and optional IPv6CP. [OpenVPN](wiki/Transports.md#openvpn-control-channel) uses `ip-tunnel` for IPv4 or dual-stack userspace TUN with AES-GCM, `tls-auth` and `tls-crypt` v1. Some modes require elevated privileges or native network APIs. |
| Optional transports | ShadowTLS v1–v3 carry TCP and support UDP through inner Shadowsocks with UoT v1/v2. TUIC v4 uses a token and v5 uses a UUID and password. Both support native datagrams and UDP over QUIC streams. Hysteria v1 and Hysteria2 support TCP and UDP. Hysteria2 requires server permission and QUIC DATAGRAM for UDP. |

[Rootless tailnet services](wiki/Transports.md#rootless-tailnet-services) map selected TCP and UDP ports to loopback services through the Rust userspace stack. Each node has its own identity and does not need a system TUN device. Network-wide traffic capture has separate platform requirements.

SOCKS5 UDP keeps an authenticated control connection per association and destination, accepts multiple replies, discards SOCKS5 fragments and pins the relay to the control peer. Set `udp: false` for a TCP-only server. Start TUN capture through the platform API. SolidTCP reassembles incoming IPv4 and IPv6 packets before TCP, UDP and DNS dispatch.

`Config::endpoint_capabilities()` reports each declared listener and outbound by index, including missing Cargo features and the UDP delivery model. See [transport checks](wiki/Home.en.md#transport-checks) before enabling capture. For live counters and log events, use the [authenticated WebSocket](wiki/Home.en.md#control-plane).

### Build selection

The [default features](Cargo.toml) include `std`, TLS, `reality` (which enables `tls13`), WireGuard, IKEv2, SSTP, Tailscale, EasyTier and `tls-mitm`. Compiling inspection support leaves it inactive until a listener is configured. `tuic`, `hysteria` and `hysteria2` each enable `quic`. `shadowtls` is opt-in. Check the exact build before importing a profile on another platform.

```sh
cargo build --locked --release
cargo check --locked --no-default-features
cargo check --locked --no-default-features --features std
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
```

## Operational boundaries

CI checks pinned Concord, GOST, mihomo and sing-box releases on loopback. The QUIC matrix covers IPv4 and IPv6 TCP and UDP over Hysteria, Hysteria2 and TUIC v5. Windows also runs standalone TUIC v4/v5, Hysteria2 and ShadowQUIC servers. Coverage-guided fuzzing exercises profiles, WebAssembly and packets, with longer runs each week. [Integration tests](wiki/Verification.md)

On Ubuntu 24.04, CI uses OpenSSH and OpenVPN 2.6 to verify TCP forwarding and dual-stack tunnel traffic in an isolated Linux network namespace. [Reproduce the Linux peer checks](wiki/Verification.md#linux-native-peer-suite)

Keep listeners on loopback unless remote access is intentional. Protect controller tokens, CA keys, subscription URLs and provider caches. [TLS inspection](wiki/Profile-Workflows.md#authorized-tls-inspection) requires authorized clients, a dedicated signing CA and independent origin verification. CONNECT and explicitly linked TUN flows can use HTTP/1.1 or buffered HTTP/2. HTTP/3, protocol upgrades and bidirectional streaming RPCs are outside the inspection path.

Windows limits the shared bulk buffer pool for plain TCP to 512 KiB. After the half-close fix, [16 paired loopback trials per mode](wiki/Performance.md#修复-windows-tcp-半关闭后的复测) against `6a6464f` showed 11.73% higher aggregate full-duplex throughput on reused connections and 14.29% on separate connections. Reused downloads gained 1.45% overall, with eight wins in 16 pairs. Median RTT P99 rose from 89.65 to 99.70 µs in that group. Separate connections lost 4.36% on single-stream downloads and 8.48% on eight-stream downloads. [Idle memory and peer comparisons](wiki/Verification.md#socks5-loopback-measurements) · [TUN and DNS load tests](wiki/Performance.md)

Report reproducible defects through [GitHub Issues](https://github.com/blueokanna/Corduit/issues). Include the revision, enabled features, target, address family and a redacted profile. Remove tokens, passwords, subscription URLs and private keys. See [LICENSE](LICENSE) for distribution terms.
