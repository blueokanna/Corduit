# Corduit

Corduit is an embeddable Rust proxy engine. HTTP, SOCKS5 and TUN inbounds share a rule
engine. The synchronous API exposes DNS policy, connection accounting and configuration
reloads. Packet codecs also build with `no_std + alloc`.

[![Crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![docs.rs](https://img.shields.io/docsrs/corduit)](https://docs.rs/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-blue)](Cargo.toml)

[简体中文](README.zh-CN.md) · [Configuration](wiki/Configuration.md) · [Host integration](wiki/Rust-API.md#arcadiaplus) · [Benchmarks](#loopback-benchmark) · [Wiki](https://github.com/blueokanna/Corduit/wiki)

---

## Legal notice — read before building or running anything

Corduit is a network engineering toolkit: proxy protocols, a rule router, DNS and a
userspace TCP/IP stack. It is published for **lawful use only**.

- **Your local law governs.** Nothing in this repository, its license or its documentation
  grants any permission the law applying to you does not already give you. You alone are
  responsible for how you use it.
- **Do not use it to break the law.** In some jurisdictions, mainland China included,
  providing or using a proxy, VPN or tunnel service to bypass state network controls is
  illegal. Corduit grants no right to do that, and the maintainers neither authorize nor
  support it.
- **TUIC, Hysteria and Hysteria2 are opt-in.** They are disabled Cargo features (`tuic`,
  `hysteria`, `hysteria2`) and are absent from a default build; enabling them is your own
  decision.
- **Unlawful use gets no support.** Issues, pull requests and discussions that would enable
  unlawful use will be closed.
- **No warranty, no liability.** The software is provided as is. See [LICENSE](LICENSE),
  whose additional licensor terms make lawful use a condition of every license granted.
- **This is not legal advice.** If you are unsure whether your intended use is lawful,
  consult a qualified lawyer in your jurisdiction before building or running anything.

---

## Contents

- [Motivation](#motivation)
- [At a glance](#at-a-glance)
- [Protocol support](#protocol-support)
- [Architecture](#architecture)
- [Execution model](#execution-model)
- [Building](#building)
- [Running the engine](#running-the-engine)
- [Configuration](#configuration)
- [Rule engine](#rule-engine)
- [TUN data path](#tun-data-path)
- [Loopback benchmark](#loopback-benchmark)
- [Security model](#security-model)
- [Testing and continuous integration](#testing-and-continuous-integration)
- [Platform support](#platform-support)
- [Project layout](#project-layout)
- [Known limitations](#known-limitations)
- [License](#license)

## Motivation

A host can validate a subscription offline, inspect its routing rules and load the same profile
into the running engine. Keeping import and execution in one library lets the host report a
broken reference before it redirects traffic. NextJson 0.1.6 decodes JSON, TOML and single-document
YAML into the same typed model. Corduit preserves each YAML key through decoding, checks for
duplicates after unescaping and limits alias expansion. RustBinary 0.1.10 encodes complete
profiles and C ABI messages. The lockfile excludes the Serde family.

## At a glance

| Area | What is implemented |
| --- | --- |
| **Inbounds** | `http`, `socks5`, `mixed` (protocol auto-detection), `mitm` (TLS interception with a local CA); Linux/Android TCP `redir` and `tproxy`; TUN through the in-tree userspace stack |
| **Outbounds** | `direct`, `reject`, `socks5`, `socks4`/`socks4a`, `http` (plain or TLS), `shadowsocks` (2017 AEAD + SIP003 plugins), `shadowsocksr`, `snell` v4/v5, `vmess`, `vless`, `trojan`, `wireguard`, `ikev2`, `sstp`, `tailscale`, `easytier`, `naive`, `masque`, `connect-ip`, and the opt-in `shadowtls` v3, `tuic` v5, `hysteria` v1, `hysteria2` |
| **Policy groups** | `selector`, `url-test` with hysteresis, `fallback`, `load-balance` with round-robin, consistent hashing, sticky sessions or `smart` selection, and ordered TCP `relay` chains |
| **Rule types** | `domain`, `domain-suffix`, `domain-keyword`, `domain-regex`, `geosite`, `geoip`, `ip-cidr`, `src-ip-cidr`, `src-port`, `dst-port`, `in-port`/`in-type`/`in-name`/`in-user`, `process-name`, `process-path`, `network`, `rule-set`, `proxy-mode`, `wasm`, `and`/`or`/`not`, `match` |
| **Rule sets** | sing-box source JSON and SRS v1–5. Mihomo text and YAML/JSON payloads, plus domain and CIDR MRS v1 |
| **Geo data** | `geosite.dat` (categories), `geoip.dat` and `Country.mmdb` (address ownership) |
| **DNS** | [RecurseX 0.2.7](https://crates.io/crates/recurse-x/0.2.7) with dual-stack bootstrap, split DNS, DNSSEC validation, MASQUE CONNECT-UDP, persistent caches and a UDP/TCP listener |
| **Runtime** | Hot reload, per-connection accounting, JSON-RPC control plane, C ABI, Android JNI |

## Protocol support

### Inbounds

| Type | Notes |
| --- | --- |
| `http` | CONNECT and absolute-URI forwarding, optional authentication |
| `socks5` | CONNECT, UDP ASSOCIATE, username/password authentication |
| `mixed` | One listener that detects HTTP or SOCKS5 from the first bytes without consuming them |
| TUN | In-tree userspace TCP/IP (`netstack`), with a fake-IP pool and a DNS responder |
| `redir` | Linux/Android TCP REDIRECT inbound. Reads the original destination from `SO_ORIGINAL_DST` and shares the router and outbound relay with SOCKS5 |
| `tproxy` | Linux/Android TCP TPROXY inbound. Sets `IP_TRANSPARENT` before bind and obtains the preserved destination through `getsockname`. The host must install policy routing and netfilter rules |
| `tun` (as an `inbounds` entry) | Rejected during validation. TUN is started through the platform API |
| `mitm` (`tls-mitm`) | Local TLS interception proxy: accepts HTTP `CONNECT`, terminates client TLS with a certificate signed by a configured or generated local CA (`ca-cert`/`ca-key` or `ca-cert-file`/`ca-key-file`, optional `upstream-ca-cert`), and forwards HTTP/1.1 through normal routing to the selected outbound over verified TLS. Request and response bodies are streamed with bounded buffers (Content-Length and chunked framing are validated and forwarded incrementally; per-message streaming limit 4 GiB). Decrypted request metadata is logged on `corduit::mitm` |

### Outbounds

| Type | Notes |
| --- | --- |
| `direct`, `reject` | Direct dial; fail-closed rejection |
| `socks5`, `socks4`/`socks4a` | SOCKS proxy clients |
| `http` | HTTP proxy with optional TLS |
| `shadowsocks` | 2017 AEAD ciphers; SIP003 plugins `obfs`, `v2ray-plugin`, `shadow-tls` resolved in-tree |
| `shadowsocksr` | TCP with `origin`, `auth_sha1_v4`, `auth_aes128_md5` or `auth_aes128_sha1` |
| `snell` | v4 and v5, `obfs: http` / `obfs: tls` |
| `vmess` | TCP and UDP over TCP or WebSocket with optional TLS, or over XHTTP and gRPC with TLS. UDP exchanges reuse a bounded cache of destination streams. |
| `vless` | TCP and length-framed UDP over raw TLS, WebSocket, XHTTP or gRPC. Persistent UDP associations are scoped to a client and destination. |
| `trojan` | TCP and UDP over raw TLS, WebSocket, XHTTP or gRPC. TLS is required. |
| `wireguard` | TCP and UDP over a shared userspace tunnel. One IPv4 or IPv6 inner address per outbound. Up to 256 flows. Requires `wireguard`. |
| `naive` | One TCP stream per HTTP/2 CONNECT, verified TLS, optional Basic authentication, padding types 1 and 0, and legacy `Padding` negotiation |
| `masque` / `connect-udp` | CONNECT-UDP over verified TLS. Defaults to HTTP/2 or HTTP/1.1. With `quic`, set `alpn: [h3]` for HTTP/3 Datagrams or RFC 9297 capsules. |
| `connect-ip` | TCP and UDP over RFC 9484 capsules on HTTP/2 or HTTP/1.1 with verified TLS. Requires `ip-tunnel`. |
| `shadowtls` v3, `tuic` v5, `hysteria` v1, `hysteria2` | Feature-gated (`shadowtls`, `tuic`, `hysteria`, `hysteria2`) |
| `ikev2` | Native IKEv2/IPsec client over UDP 500/4500 (NAT-T detection and explicit `nat-t`, non-ESP marker and keepalives, INVALID_KE and cookie retries) with ESP AES-GCM-16, ChaCha20-Poly1305 or AES-CBC+HMAC-SHA2 (X25519/MODP-2048). Without NAT-T, IKE stays on UDP 500 and ESP uses raw IP protocol 50 sockets (fail-closed when the platform/privilege is unavailable). Authentication: pre-shared key, EAP-MSCHAPv2, or X.509 certificates with RFC 7427 SHA-2 signatures (RSA, ECDSA P-256/P-384, Ed25519; legacy ECDSA 9/10 fallback) and SPKI SHA-1 CERTREQ. Post-handshake INFORMATIONAL/DPD responses and probes, peer-initiated IKE SA rekey (new DH exchange, role switch, old-SA DELETE and message-counter reset), peer-initiated CHILD_SA rekey, DELETE handling. Inner TCP/UDP traffic uses the shared in-process IP stack. Requires `ikev2` |
| `sstp` | Native MS-SSTP v1 client over verified TLS (`ca-cert`/`sni`), HTTP `SSTP_DUPLEX_POST` upgrade, Call Connect ACK/Connected crypto binding (SHA-1/SHA-256), and PPP with LCP + PAP, MS-CHAPv2 (including RFC 3079 HLAK) or EAP-MSCHAPv2 + IPCP. TCP/UDP relay over the shared IP stack. Requires `sstp` |
| `tailscale` | Official Tailscale control plane and Headscale via ts2021 Noise IK (`Noise_IK_25519_ChaChaPoly_BLAKE2s`) over HTTP upgrade, HTTP/2 register and streaming `/machine/map` (zstd frame support), WireGuard data plane over direct UDP with DERP relay fallback (trusted TLS/`ca-cert` and `sha256-raw:` pinning). The home DERP connection is kept warm so peers can initiate relayed traffic, DERP handshake waits for ServerInfo admission, and IPv4/IPv6 DERP endpoints are tried in turn. Also supports a static WireGuard peer (`peer-public-key`/`private-key` + `server`/`port` or `endpoint`). Options: `auth-key`, `control-url`, `hostname`, `state-file`, `node-key`/`machine-key`, `control-key`, `mtu`, `advertise-exit-node`. Requires `tailscale` |
| `easytier` | Native EasyTier peer protocol over TCP (`tcp://host:port`): `HandShake` protobuf handshake with network-secret digest, default AES-128-GCM payload encryption (plus AES-256-GCM/ChaCha20/XOR primitives), OSPF route synchronization (`OspfRouteRpc` / `SyncRouteInfo` with fragmented RPC packets and peer/connection topology), and Data packets carrying inner IP traffic to peers or through a seed/static peer. `secure-mode`/`secureMode` enables the Noise XX handshake (`Noise_XX_25519_ChaChaPoly_SHA256`, secret proof, root-key session) and per-direction/per-epoch AEAD traffic keys with `epoch || seq` nonces and replay protection; it requires `network-secret`. Options: `network-name`, `network-secret`, `local-address`, `peer-id`, `hostname`, `mtu`, `secure-mode`, `server`/`port` (or `peer`/`static-peer`). Requires `easytier` |

The default feature set enables `std`, `tls`, `wireguard`, `ikev2`, `sstp`, `tailscale`, `easytier` and `tls-mitm`. The IKEv2 handshake/ESP/authentication/rekey/DPD paths, SSTP control/crypto-binding/PPP paths, Tailscale ts2021/HTTP2/WireGuard/DERP paths, EasyTier classic and secure-mode handshake/route-sync/data paths, and TLS MITM streaming relay are covered by in-tree protocol and loopback integration tests.

Opt-in interoperability tests cover real external peers and services (`#[ignore]`, run with `-- --ignored`): `ikev2_psk_interop_with_strongswan`, `ikev2_cert_interop_with_strongswan` (RSA/ECDSA certificates) and `ikev2_eap_interop_with_strongswan` against strongSwan 6.1.0; `ikev2_session_control_interop_with_strongswan` verifies DPD and peer-initiated CHILD_SA rekey with short timers; `ikev2_ike_rekey_interop_with_strongswan` verifies repeated peer-initiated IKE SA rekeys, old-SA deletion, role reversal and uninterrupted inner traffic while keeping the same tunnel generation (and the PSK suite also passes with `NAT_T=false` over raw IP protocol 50 ESP); `sstp_interop_with_external_server` against accel-ppp 1.15.0; `control_plane_interop_with_headscale` and `derp_relay_interop_with_headscale` against Headscale 0.29.8 (the latter registers two nodes and exercises real embedded DERP relay plus the full outbound UDP data plane); and `easytier_interop_with_reference_node` plus `easytier_secure_mode_interop_with_reference_node` against official EasyTier 2.6.4 in classic and secure modes. The environment variables for each test are listed in the configuration wiki.

The [NaiveProxy test](src/engine/outbound/naive.rs) used a separate sing-box 1.14.10 server. It verified certificate rejection, HTTP 407 for invalid credentials, and byte-for-byte transfers in both directions up to 131,073 bytes. Padding type 1 applies to the first eight records in each direction independently.

MASQUE CONNECT-UDP accepts one explicit ALPN value (`h3`, `h2` or `http/1.1`). HTTP/3 and HTTP/2 require extended CONNECT in the peer's initial SETTINGS before sending proxy credentials. HTTP/3 uses QUIC DATAGRAM when both peers enable it. With the current 1,200-byte packet budget, the first request can carry up to 1,150 UDP payload bytes in one DATAGRAM, subject to a smaller peer limit. Larger payloads fail without closing the association. A peer without HTTP/3 Datagrams uses capsules on the request stream.

[CONNECT-IP](src/engine/outbound/masque/ip.rs) requests an address and waits for routes at `/.well-known/masque/ip/*/*/`. IPv4 and IPv6 use separate tunnels with a 1,280-byte MTU and up to 256 flows each. A UDP association keeps its destination IP and source port. The engine checks each packet against current routes using the final TCP or UDP protocol, including after [supported IPv6 extension headers](src/engine/outbound/masque/ip/packet.rs). Routes apply only inside the process. Withdrawing the active address closes that tunnel. HTTP/3 is unavailable for this outbound.

The [HTTP/2 interoperability test](src/engine/outbound/masque/ip/tests.rs) used Xray 26.11.9 on Windows x64 loopback. Both inner address families transferred 131,073 TCP bytes in each direction and reused a UDP mapping after a full-MTU datagram. The client rejected an untrusted certificate and the server returned 401 for incorrect credentials.

The [masque-go 0.7.0 test](src/engine/outbound/quic_interop.rs) verified certificate rejection, empty payloads and multiple replies. It accepted 1,150 bytes, rejected 1,151 and 2,400 bytes, then completed 220 more round trips on the same UDP mapping across a QUIC key update. On Windows x64 loopback, the median of four P50 measurements for a 256-byte echo was 19.16 ms with the receive timeout and 1.35 ms with event notifications. Concurrent builds affected scheduling. [Method and all 1,600 samples](wiki/Performance.md#masque-http3-数据报回环)

A `relay` group lists 2–8 distinct static nodes in connection order. SOCKS5, SOCKS4a, HTTP CONNECT and Shadowsocks 2017 AEAD without plugins work at any hop. HTTPS proxies, NaiveProxy, WireGuard and CONNECT-IP can serve as the entry. Both IP tunnels require a numeric unicast address at hop 2. It must match the WireGuard tunnel family or fall within a CONNECT-IP route that permits TCP. Only the entry is dialled locally. Setup and latency probes traverse the full chain within one deadline. The engine rejects unsupported hops, dynamic membership and nested groups. A failed hop ends the request. [Three-hop interoperability test](wiki/Configuration.md#shadowsocks-多跳互通)

The [QUIC interoperability tests](src/engine/outbound/quic_interop.rs) passed on Windows x64 loopback with Hysteria 1.3.5, Hysteria 2.14.1 and tuic-server 1.0.0. Each rejected an incorrect password and an untrusted certificate, carried two HTTP 204 requests and reported an HTTP 503 as a failed probe. Hysteria 1 supports TCP only. Hysteria 2 and both TUIC v5 UDP modes returned 17-byte and 2,400-byte payloads. The TUIC stream test then returned 105 more packets on the same client. The test server allowed 4,096-byte external UDP packets.

TUIC v5 uses NewReno and rejects BBR, CUBIC and 0-RTT. Hysteria 2 `up` caps new STREAM and DATAGRAM payloads across the connection in Mbps. Retransmissions do not consume additional credit. `down` advertises the receive rate.

The [WireGuard tests](src/engine/outbound/ip_stack/wireguard_tests.rs) cover IPv4 and IPv6 inner TCP retransmission, half-close, concurrent UDP associations and delayed packets during rekeying. A separate sing-box 1.14.10 peer on Windows x64 verified a pre-shared key, two replies to one UDP request and HTTP probes that accepted 204 and rejected 503. The peer is a test fixture only. [Cookie challenge tests](src/protocol/wireguard/cookie.rs) cover authentication, retry limits and expiry locally.

The WireGuard driver wakes on network input, application activity and IP stack timers. On Windows x64, the median of four P50 round-trip measurements for a 256-byte UDP echo on an established encrypted loopback tunnel fell from 15,559.10 µs to 90.35 µs. [Method, percentiles and raw samples](wiki/Performance.md#wireguard-udp-加密回环)

With a separate sing-box peer, one TCP connection over IPv4 loopback carried 16 MiB in each direction per run. Median payload throughput across five runs was **69.68 MiB/s upload** and **98.49 MiB/s download**. The relay tests also verified CONNECT inside WireGuard and tunnel reuse after a single flow timed out or was cancelled. [TCP measurements and process CPU time](wiki/Performance.md#wireguard-tcp-加密回环)

The [Xray interoperability suite](src/engine/outbound/vless/interop.rs) covers 21 combinations
on Windows loopback. Each of the three protocols passed TCP and UDP checks to IPv4 and IPv6
targets over raw TLS, WebSocket, XHTTP `stream-one`, `stream-up`, `packet-up` and gRPC `Tun`
and `TunMulti`. The VLESS `Tun` run also checked 120 replies across 40 live associations.
The Xray `v26.11.9` listener used IPv4 loopback. REALITY was outside the test scope.

XHTTP and gRPC require HTTP/2 negotiated by ALPN. WebSocket uses HTTP/1.1. The importer
rejects XTLS Vision, XUDP, XMUX, separate XHTTP download settings, XHTTP over HTTP/3 and
Shadowsocks 2022 ciphers.

## Architecture

```
        client ──▶ inbound ──▶ router ──▶ policy group ──▶ outbound ──▶ server
                     │           │
                     │           └── rule table · rule providers · geo databases
                     └── netstack (TUN) · DNS resolver · connection tracker
```

- **`engine/config`** — the validated configuration model and the encoding layer that maps
  profile dialects onto it.
- **`engine/routing`** — rule compilation and matching. Rules are compiled once (regexes,
  CIDRs, port ranges, transports), and domain/suffix lookups are indexed so an ordered rule
  table stays ordered without a linear scan per connection.
- **`engine/ruleset`** — the binary rule-set decoders (`.srs`, `.mrs`), the compressed domain
  set they share, and the headless rule model both formats decode into.
- **`engine/geo`** — the Geo databases: strict protobuf decoding, per-category and
  per-country compilation on first use, merged address interval sets.
- **`engine/outbound`** — one module per protocol, plus the policy groups.
- **`engine/inbound`** — the listeners.
- **`dns`** — the profile-to-resolver adaptation on top of RecurseX.
- **`netstack`** — the userspace stack: TCP state machine, UDP sessions, TUN integration,
  platform routing.
- **`protocol`**, **`crypto`** — the wire codecs and the cryptographic primitives, both
  `no_std`-compatible.
- **`common`** — synchronisation primitives, sockets, buffered streams, timers,
  cancellation, and the HTTP client used by provider updates.

`protocol` and `crypto` build independently of `engine`. The configuration validator uses
SolidTCP's DNS selector parser so that validation and packet dispatch accept the same targets.

## Execution model

The engine uses synchronous I/O with explicit thread ownership.

- [Courierust](https://crates.io/crates/courierust) schedules short tasks on a work-stealing pool.
- On Unix and Windows, SOCKS5 and HTTP CONNECT tunnels routed directly to a DIRECT outbound
  share workers after the handshake. Each worker handles up to 32 tunnels using `poll` or
  `WSAPoll`. A tunnel retains its listener slot until it closes, including after a one-way FIN.
- Blocking transports use the connection thread and a separate upload worker. Network operations
  use deadlines and cancellation where the transport supports them.

## Building

Corduit requires Rust 1.95 or newer and uses edition 2024. Builds with `std` need a target C
toolchain for `ring`, the DNSSEC dependency of RecurseX. The `.srs` decoder
uses `zlib-rs`, and `.mrs` decompression uses the Rust implementation in `engine::ruleset::zstd`.
Cargo resolves registry dependencies through `Cargo.lock`. CI checks the entire lockfile for
Serde packages and checks the repository for vendored sources.

```bash
cargo build --locked --release
cargo build --locked --release --no-default-features --features std
```

### Feature flags

| Feature | Default | Effect |
| --- | --- | --- |
| `std` | yes | The threaded engine layer (implies `tls`) |
| `ikev2` | yes | Native IKEv2/IPsec outbound (implies `std`, `ip-tunnel` and `ikev2-core`) |
| `sstp` | yes | Native MS-SSTP outbound (implies `std`, `ip-tunnel` and `sstp-core`) |
| `tailscale` | yes | Tailscale/Headscale control plane, DERP and WireGuard data plane (implies `std`, `ip-tunnel` and `wireguard`) |
| `easytier` | yes | EasyTier peer protocol, classic and secure modes (implies `std`, `ip-tunnel` and `easytier-core`) |
| `tls-mitm` | yes | TLS interception `mitm` inbound with a local CA (implies `std` and `tls`) |
| `solidtcp-core` | no | `no_std + alloc` SolidTCP packet codec, TCP send queue and sparse reassembly |
| `ikev2-core` | no | `no_std + alloc` IKEv2 packet, DH, ESP and SA codecs |
| `sstp-core` | no | `no_std + alloc` SSTP frame, control and PPP codecs |
| `wireguard-core` | no | `no_std + alloc` WireGuard Noise handshake and authenticated transport |
| `tailscale-core` | no | `no_std + alloc` Tailscale key and NaCl box primitives |
| `easytier-core` | no | `no_std + alloc` EasyTier framing, protobuf messages and packet crypto |
| `tls` | yes | TLS client/server layers used by the TLS-based outbounds |
| `ip-tunnel` | via `wireguard` | In-process IP stack and MASQUE CONNECT-IP |
| `wireguard` | yes | WireGuard protocol and outbound, enables `ip-tunnel` |
| `quic` | no | The in-tree QUIC v1 transport (RFC 9000/9001/9002) and HTTP/3 for MASQUE CONNECT-UDP |
| `tuic`, `hysteria`, `hysteria2` | no | The respective outbounds (imply `quic`) |
| `tls13-core` | no | TLS 1.3 `ClientHello` generation and wire codecs |
| `reality-core` | no | REALITY wire helpers (implies `tls13-core`) |
| `tls13` | no | The synchronous TLS 1.3 client (implies `std` and `tls13-core`) |
| `reality`, `shadowtls` | no | REALITY and ShadowTLS v3 clients (imply `tls13`) |

Use `default-features = false` for `no_std + alloc`. The base build includes
SOCKS-style address and STUN codecs and cryptographic primitives. Enable
`solidtcp-core`, `ikev2-core`, `sstp-core`, `tls13-core` or `reality-core` to add portable protocol code.
`solidtcp-core` exposes the same checked IPv4/IPv6/TCP/UDP wire codec used by
the desktop stack, plus its cumulative-ACK sender and bounded out-of-order
reassembly primitives. Firmware supplies the device and monotonic timestamp.
IKEv2 and SSTP operations that create private keys, nonces or challenges return
an explicit entropy error until the board integration supplies a secure random
source. No deterministic fallback is used.
WireGuard, Tailscale and EasyTier expose caller-provided entropy adapters or
explicit-nonce APIs for the same board integration boundary.

## Running the engine

```bash
cargo run --locked --example json_api
```

`api::start_proxy_from_file` reads JSON, YAML, TOML and RustBinary (`.rbin`) profiles.
For in-memory text, use `api::start_proxy_from_yaml` for YAML or JSON and
`api::start_proxy_from_toml` for TOML. Each has a corresponding `reload_config_from_*` method.
For typed embedding, pass `engine::Config` to `engine::Corduit::new` and call `start` and `stop`.
[Examples](examples) · [Rust API](wiki/Rust-API.md)

## Configuration

`Config::import_file`, `import_json`, `import_yaml`, `import_toml` and `import_binary` validate
native and Clash-style profiles offline. `ImportedConfig::to_yaml()` and `to_binary()` export
the native configuration, including both provider lists and unencrypted credentials.
Profiles and proxy subscriptions each have a 16 MiB input limit. The importer rejects
duplicate keys, unsupported settings, group cycles, unknown rules and unresolved references.
An invalid node or target fails the import without changing the route to `DIRECT`.
Startup and reload validate Geo resources referenced by nested rules before activating the new table. With a nonempty table, the router skips default database discovery unless a rule needs external Geo data. `GEOIP,LAN` and `GEOIP,PRIVATE` use local address checks. An empty table still prepares country lookup for automatic CN bypass. Host installation and DNS response filters can load databases independently.

Readers of the same path share immutable bytes after a full content check. The last reader releases the data. With two live readers of a 7,903,639-byte `Country.mmdb` on Windows x64, median process peak working set fell from **20.08 MiB to 12.58 MiB**. Load times overlapped. [Method and eight runs](wiki/Performance.md#mmdb-共享读取)

YAML profiles accept one document, up to 48 levels of nesting and 524,288 parsing events.
A single mapping alias under `<<` supplies shallow defaults. Explicit keys take precedence
regardless of order. Stored anchors and expanded aliases share an additional budget of
524,288 nodes and 16 MiB of text. Recursive aliases and custom tags fail validation.

Custom domain lists can use `RULE-SET` or explicitly map categories with
[`geosite-providers`](wiki/Rules.md#geosite-providers). Unmapped `GEOSITE` conditions
require a database even when a provider has the same name.

Startup and reload resolve subscription hosts with the incoming profile. Subsequent refreshes
use the active resolver. A failed refresh keeps the last valid nodes and rules. Groups using
`use` pick up added and removed members when the new registry goes live.

Courierust 1.1.3 provides HTTP/1.1, HTTP/2, standard TLS and gRPC codecs. Downloads with an
explicit resolver use HTTP/1.1 over a preconnected socket, retaining the original Host and TLS
identity. HTTPS redirects cannot downgrade to HTTP. Corduit handles Xray stream framing,
REALITY and protocol-specific ClientHello extensions.

This native profile binds a mixed HTTP/SOCKS5 listener to loopback and sends all traffic
to the direct outbound.

```json
{
  "general": { "mode": "rule", "log_level": "info" },
  "inbounds": [
    { "type": "mixed", "tag": "local", "listen": "127.0.0.1", "port": 7890 }
  ],
  "outbounds": [{ "type": "direct", "tag": "DIRECT" }],
  "rules": [{ "type": "match", "payload": "", "outbound": "DIRECT" }]
}
```

Smart accepts `strategy: smart` on `load-balance` groups or `type: smart` in Clash profiles.
Configure up to eight HTTP(S) targets with `url` or `urls`. Selection prefers the same service,
then the same address family, and weighs latency, jitter, active TCP relays and recent failures.
Probe data expires after three intervals or 30 seconds, whichever is longer. Destination failures
trigger a 5–60 second cooldown. Queueing a UDP packet does not confirm delivery. Remote DNS
can obscure the final IP family.

Status and traffic summaries count the same active records as the connection list. The fourth
value of `get_connection_stats()` is the active count. The first is cumulative. HTTP CONNECT
and SOCKS5 avoid DNS queries for display. Direct TCP records the connected peer. When a remote
proxy resolves the name, the destination IP may remain unknown.

RecurseX 0.2.7 handles profile lookups and DNS servers captured before desktop TUN startup.
Each physical network snapshot has its own cache. Plain UDP retries a truncated response over
TCP at the same endpoint. `use-hosts: false` disables static mappings for the engine and TUN. Bootstrap creates
one RecurseX forwarder per address and preserves the TLS identity. An explicit IP identity must
match the address being dialed. A failed policy lookup stays in its upstream group.
With only policy groups configured, unmatched names fail locally without querying root servers.
The engine, DNS listener and TUN share RecurseX host matching. An exact pin takes precedence
over a wildcard. Bare `fake-ip-filter` entries still match the domain and its subdomains.

`dns.enable` controls the standalone UDP/TCP listener. Engine lookups and TUN interception
use the DNS policy independently. RecurseX encodes replies and Corduit owns the reversible
Fake-IP leases. Real TUN address replies carry up to 60 seconds of their remaining TTL.
Stale addresses carry a zero TTL. In `native` mode, other IN records such as TXT and MX
pass through the engine resolver with the configured TTL caps. `query-budget-ms` and
`stale-window-secs` bound query time and stale reuse. `get_dns_stats` reads engine counters
without starting a lookup.

- **DNSSEC** validates signatures locally with the default trust anchors or the DS records in
  `dns.dnssec-trust-anchors`. Named upstreams need a literal bootstrap address. Synthesized
  TUN address replies always clear AD.
- **MASQUE** uses `masque://192.0.2.10:443/192.0.2.53:53#relay.example` to identify the proxy,
  destination and certificate name. Replace the documentation addresses with real endpoints.
  RecurseX verifies TLS and negotiates HTTP/1.1 CONNECT-UDP before sending DNS datagrams.
  A MASQUE default group cannot fall back to direct DNS.
- **Persistence** is opt-in. `dns.persist.path` names a private directory. The engine, listener
  and separate fallback resolver write distinct snapshots scoped to the DNS policy. Snapshots
  contain unencrypted DNS data. `persist_dns_cache` flushes initialized engine caches and returns
  the entry count. Both the process API and `Corduit::stop()` wait for the final snapshot on
  orderly shutdown. Restored entries retain their expiry time and lose their validation status.

With concurrent TCP dialing enabled, up to four workers interleave IPv4 and IPv6 candidates
and continue beyond the first four under one deadline.
[Profile reference](wiki/Configuration.md) · [Rules and Geo databases](wiki/Rules.md)

## Rule engine

Text rule providers build the domain and address indexes as they read entries. Releasing processed key ranges during domain index construction reduced the median peak working set from **129.43 to 43.42 MiB** for 300,000 suffixes and from **291.18 to 119.59 MiB** for one million. These Windows x64 measurements cover an isolated Corduit process. Load and lookup times overlapped between builds. [Method and raw samples](wiki/Performance.md#文本规则集加载)

The first matching rule in configuration order determines the outbound. Domain and suffix indexes
reduce the number of candidates while preserving that order. The `no-resolve` flag prevents an
IP-based rule from triggering DNS resolution. Clash profiles can mix string rules with objects such as
`{match: 'NETWORK,udp', action: route, outbound: datagrams}`. `route` requires an existing outbound.
`direct` and `reject` take no outbound. The predicate can include logical conditions and rule-set references.

`WASM,<hex module>,<outbound>` runs a WebAssembly v1 predicate in the [in-tree Rust interpreter](src/engine/routing/wasm.rs). The sole export `matches` takes 14 `i32` values and returns a nonzero `i32` on a match. It reads protocol, ports and addresses already available to the router. Predicates support forward branches, indexed `br_table` dispatch and early returns. Imports, function calls, loops, memory and DNS access are unavailable. The limits are 4 KiB and 1,024 instructions per module, 64 modules and 16,384 instructions per configuration. Each `br_table` target consumes one additional instruction slot. [Argument order and supported instructions](wiki/Rules.md#webassembly-路由条件)

The importer detects the rule-set format from content unless `format` selects a decoder. Use `srs` or
`binary` for sing-box SRS, `mrs` for Mihomo MRS and `text` or `txt` for text. Explicit SRS defaults to
`behavior: classical`. A `domain` or `ipcidr` declaration requires every rule to contain just that condition.
Failed validation preserves the active index. MRS validation checks the Zstandard frame checksum when present.

Mihomo domain payloads treat `example.com` as an exact match and `+.example.com` as a match for
both the domain and its subdomains. The supported classical rules and sing-box conditions are
listed in [Rule providers](wiki/Rules.md#41-rule-provider规则集).

Loopback, private and link-local destinations and local hostnames use direct egress. In rule
mode, a matching reject rule still rejects the connection. For TCP tunnels to a literal IP,
Corduit can use TLS SNI or HTTP Host as a match input while keeping the original dial address.
The probe is limited to 150 ms and 16 KiB, and leaves the client's payload in the receive queue.
For an unmapped address in the allocatable Fake-IP pool, TUN uses the same limits to recover a
nonlocal hostname and routes that name with the original TCP port. A failed recovery resets the
TCP flow. UDP to unmapped Fake-IP addresses is dropped.

## TUN data path

Start the engine with a loopback-accessible SOCKS5 or mixed inbound. Corduit checks SOCKS5
negotiation and authentication before replacing a tunnel. While a tunnel is attached, stop it
before changing the inbound endpoint, its credentials, IPv6 policy or client DNS mappings.
The same check applies to REST updates for the installed engine.

The process API installs desktop capture after the inbound starts when `tun.enable` is true.
This profile sends matching traffic directly through the physical interface. It requires
both IPv4 and IPv6 default routes. Set `strict-route: false` on single-stack networks.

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

`solidtcp` is the only stack. By default, `auto` handles IN-class A and AAAA queries on UDP
port 53 and forwards other queries. `native` uses real addresses and `hijack` follows
`dns.enhanced-mode`. Both default to TCP and UDP port 53. Explicit selectors replace those
defaults. `disabled` leaves DNS packets on the ordinary routing path.
See [TUN settings](wiki/Configuration.md#tun) for device naming and record types.

| Platform | Capture and egress |
| --- | --- |
| Linux | `fastun`, `/dev/net/tun` and `iproute2`. Requires interface and route privileges. Outbound sockets use `SO_BINDTODEVICE`. |
| macOS | Native `utun` with `IP_BOUND_IF` and `IPV6_BOUND_IF`, or a host-managed Network Extension. |
| Windows | Corduit captures traffic through Wintun and binds outbound sockets to the selected physical interfaces. Global mode requires a proxy address with a usable egress. |
| iOS | The [Packet Tunnel Provider](wiki/Apple-Packet-Tunnel.md) exchanges raw IP packets through `NEPacketTunnelFlow`. The app and extension require matching entitlements and signing. |
| Android | `VpnService` supplies a descriptor and protects outbound sockets via JNI. |
| HarmonyOS | `VpnExtensionAbility` supplies the descriptor and protects each socket or obtains a process exemption. |

Before enabling capture on Linux or macOS, Corduit verifies the TCP and UDP socket hooks
and tests binding to the physical egress for each captured family. This also covers DIRECT
dials in rule mode. Missing egress for a captured family returns `NetworkUnreachable`.
Two `/1` routes per family preserve more specific LAN routes. Teardown removes routes in
reverse order and retains failed entries for retry. The [Linux namespace test](tests/linux_tun.rs)
checks global capture, physical TCP source addresses in `rule` and `direct` modes, dual-stack
exclusions, DNS, rollback and teardown. It passed in an Alpine guest running Linux 6.18.68
under QEMU with a private network namespace and no external interface. The same guest passed
the snapshot permission checks and the embedded engine's offline DNS restart test.
System-wide routing on macOS and Windows and packet delivery through a signed iOS extension
still require validation on those platforms.

If the only resolver is a local stub such as `127.0.0.53`, configure an independent DNS
upstream by IP or provide `default-nameserver` for bootstrap before enabling capture.
See [ArcadiaPlus host integration](wiki/Rust-API.md#arcadiaplus) for desktop and Apple setup.

The host VPN service owns authorization, routes, DNS and MTU. Match the engine's default of
1400 bytes in the host settings. See the [C header](include/corduit_vpn.h) for session IDs,
packet buffers, callback lifetime and return codes. The Apple bridge accepts raw IP packets
without an address-family prefix. On HarmonyOS, report a process exemption only after
`protectProcessNet` succeeds. Otherwise register a synchronous socket protector before startup.

Linux negotiates TCP and UDP offload with the kernel. OpenBSD can use TCP offload. `fastun`
completes receive checksums, splits aggregated frames and batches writes. Device readers share
16 KiB slabs. The egress queue takes ownership of generated packets and is bounded by both
1 MiB and 512 packets. Borrowed host packets, driver I/O and encryption can still require copies.

### Relay memory and timeouts

Plain TCP on Unix and Windows borrows 32 KiB on demand. A direction holds a buffer across a
readiness wait only while bytes remain unsent. Sustained transfers can borrow one of eight
64 KiB buffers shared across the process. If all eight are busy, forwarding continues at 32 KiB.
Blocking transports use 16 KiB per direction. UDP readers borrow receive storage when the socket
becomes readable. The small-frame cache retains up to 128 buffers of 2 KiB each.

SolidTCP schedules SOCKS5 negotiation separately from forwarding. Up to 16 dialers serve a
FIFO of 128 waiting connections. The ten-second budget includes queue time. Excess connections
receive a reset. Idle dialers exit after three seconds. Each readiness worker handles up to 32
established streams and shares a 16 KiB read buffer across them. The first groups are spread
across up to eight logical CPUs, with more groups allocated as capacity fills.

The native upload ring grows on demand. Its default 128 KiB budget includes out-of-order data.
The response queue holds up to 80 KiB per flow by default. Draining the upload ring can reopen
a zero window with an explicit ACK. Cleanup releases empty buffers after at least five seconds
of inactivity. The optional channel API also limits outstanding uploads to 128 chunks.

Up to four UDP dialers handle 64 pending associations, with at most eight datagrams per flow
and 1 MiB of queued storage in total. Pending and established associations together are limited
to the smaller of 1,024 and `max_sessions`. One worker monitors replies and SOCKS5 control
connections. Each transport belongs to one session, so a late close cannot remove its replacement.

VLESS UDP on Unix and Windows groups up to 32 associations per receive worker. Each worker
waits for socket readiness, drains buffered protocol data and checks idle sessions twice a
second. A partial datagram expires after 30 seconds. An idle association expires after 90 seconds.

Where the socket supports all keepalive settings, probes start after 45 seconds and repeat every
15 seconds, with a limit of three probes. A relay with no payload progress in either direction
closes after 90 seconds. A stalled TCP write has a separate 60-second deadline.

### Loopback benchmark

Run `cargo bench --locked --bench relay` on a desktop host. The [driver](benches/relay.rs)
starts Corduit in a separate process with a loopback SOCKS5 listener and a DIRECT outbound.
It samples proxy memory with one and 128 established tunnels and four seconds after closing them.
Memory is reported in bytes, including private committed bytes on Windows. Throughput is measured
in MiB/s for upload, download, simultaneous transfer in both directions and eight concurrent
downloads. Each phase verifies the received bytes.

To measure an existing SOCKS5 proxy, set `CORDUIT_BENCH_PROXY` to its loopback socket address
and `CORDUIT_BENCH_PID` to its process ID. The [Windows runner](scripts/compare-relay.ps1)
rotated four engines through four positions on one shared Windows x64 host. Each trial started
a fresh proxy process and verified 1.25 GiB of data, for a total of 20 GiB. The table reports
four-run medians for Corduit `0.4.6`, Concord `v0.1.0+3`, mihomo `v1.19.35` and sing-box
`v1.14.10`. The workload uses IPv4 loopback and SOCKS5 DIRECT throughout.

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Private commit at 128 idle tunnels (MiB) | 2.684 | 6.080 | 63.635 | 60.732 |
| Private commit increase from 1 to 128 tunnels (MiB) | 0.799 | 1.197 | 3.801 | 4.049 |
| Idle working set (MiB) | 10.330 | 18.557 | 28.408 | 36.547 |
| Proxy CPU time (ms/GiB) | 1062.80 | 1293.60 | 1456.00 | 994.00 |
| Upload (MiB/s) | 770.10 | 781.45 | 564.35 | 91.35 |
| Download (MiB/s) | 816.15 | 674.25 | 481.85 | 88.90 |
| Duplex (MiB/s) | 686.50 | 678.65 | 796.15 | 180.90 |
| Eight-stream download (MiB/s) | 5070.65 | 3688.15 | 2024.45 | 1808.45 |
| Established tunnel RTT P50 (µs) | 74.35 | 72.90 | 90.40 | 108.70 |
| Established tunnel RTT P95 (µs) | 118.15 | 125.85 | 300.95 | 428.55 |
| Established tunnel RTT P99 (µs) | 174.55 | 179.00 | 683.15 | 692.90 |

Corduit had the lowest median idle private commit and the highest median download rates.
Concord led on uploads and median P50 RTT, mihomo on duplex throughput and sing-box on CPU
time per GiB. Corduit's eight-stream throughput ranged from 1594.80 to 6820.00 MiB/s.
Two earlier attempts stopped before completing all four rounds. Their records are separate.
These results exclude system TUN, upstream DNS, encrypted outbounds, Smart routing, WAN links
and mobile devices.

[Raw trials](benches/relay/windows-x64-2026-12-19-shutdown.txt) · [Method, ranges and interrupted runs](wiki/Performance.md#引擎停机快照修复构建)

### Synthetic stack tests

These Corduit-only tests include packet generation and verification on Windows x64. They use
in-memory queues and leave the host's interfaces and routes unchanged. The [original paired
trials](benches/relay/windows-x64-2026-12-19-stack.txt) and [subsequent builds](wiki/Performance.md#tun-dns-合成测量)
are reported separately.

- `cargo bench --locked --bench relay -- --solidtcp` verifies 128 TCP flows through a local SOCKS5
  peer, then exchanges 16 MiB in each direction on one flow. Median private commit with 128 idle
  flows was 2.377 MiB. Transfer time ranged from 172 to 65,589 ms, with a median of 1,070.5 ms.
  The third trial took 65,589 ms and remains in the results. A [separate six-trial run](benches/relay/windows-x64-2026-12-19-solidtcp-repeat.txt)
  ranged from 235 to 293 ms. The cause of the delay remains unresolved.
- `cargo bench --locked --bench relay -- --tun-dns` submits 65,536 UDP A queries for 16,384 names
  in batches of 32. The [six trials](benches/relay/windows-x64-2026-12-19-dns-shutdown.txt) verified
  replies, unique Fake-IP leases and stable reuse with zero queue drops. Median throughput was
  1,032,738.5 queries/s, ranging from 953,592 to 1,139,953. This workload exercises local Fake-IP
  allocation with default filters. It excludes upstream lookups, DNSSEC, MASQUE and snapshot I/O.

## Security model

- A profile that selects a disabled protocol fails validation. Global routing requires
  a configured proxy outbound.
- The C ABI bounds request size. RustBinary additionally rejects trailing bytes and limits
  collection sizes and nesting. Rule-set decompression is capped at 64 MiB.
- JSON-RPC binds to loopback and requires authentication. The external HTTP controller
  requires a secret for non-loopback binds.
- TLS certificate verification is enabled by default. The cryptographic test suite includes
  known-answer vectors for primitives implemented in `crypto`.

Details are in [`wiki/Security.md`](wiki/Security.md).

## Testing and continuous integration

```bash
cargo test --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
python3 scripts/check_dependency_policy.py
cargo audit --file Cargo.lock --deny warnings
```

The suite covers the pure codecs with known-answer and property tests, the rule engine with
ordering and precedence tests, the binary format decoders with byte-exact fixtures (including
hand-assembled ones, so a decoder cannot be validated only against its own writer), and the
engine end to end over loopback.

CI tests Linux, macOS and Windows. It also checks the declared MSRV, Android, iOS and
HarmonyOS targets, and the bare-metal `no_std` build. The separate security workflow runs RustSec
against the complete lockfile and treats advisories and yanked versions as failures. Cross-target
checks verify compilation and lints. They do not replace native VPN-provider or route tests on
physical devices.

## Platform support

| Platform | Status |
| --- | --- |
| Linux | Privileged dual-stack capture and teardown exercised in an isolated QEMU network namespace |
| macOS, Windows | Desktop engine and native capture implementations. Privileged `utun` and Wintun operation still require host verification |
| Android | Engine and JNI bridge support; `VpnService` lifecycle and socket protection remain host-owned |
| iOS | Engine and Network Extension integration support; entitlements and device runtime remain host-owned |
| HarmonyOS (`target_env = ohos`) | Engine and VPN descriptor support; the VPN extension and device runtime remain host-owned |
| `no_std + alloc` targets | The protocol core compiles; the threaded engine does not |

## Project layout

```
src/
  engine/    config, routing, ruleset, geo, inbound, outbound, dns, providers
  netstack/  userspace TCP/IP, TUN integration, platform routing
  dns/       profile → RecurseX adaptation, listening resolver
  protocol/  wire codecs: TLS 1.3, QUIC, WebSocket, WireGuard, address types
  crypto/    AEAD, hashes, KDFs, stream ciphers, RNG
  common/    sync primitives, sockets, streams, timers, HTTP client
  api.rs     typed synchronous facade
  rpc/       JSON-RPC control plane
  ffi.rs     C ABI
```

## Known limitations

Transparent `redir` and `tproxy` currently cover TCP only. UDP interception requires a separate
ancillary-destination and association path, and the host must provide the matching firewall and
policy-routing transaction. The repository does not currently ship an eBPF program, AF_XDP UMEM
path, `io_uring` relay, kernel TLS splice, MPTCP/FEC aggregator or Android LKM. Those components
must not be advertised as enabled capabilities until their kernel objects, privilege model,
ABI compatibility checks and device tests are part of the build.

| Area | Status | Consequence |
| --- | --- | --- |
| Hostname recovery | TCP TLS ClientHello SNI, HTTP Host and DNS mappings | QUIC Initial packets and encrypted ClientHello names remain outside the probe's scope |
| Native desktop TUN capture | Linux and macOS split-default routing with physical-interface binding | Requires `iproute2` or the native route tools, privileges, and an available physical default route |
| IP packets | IPv4 and IPv6 TCP/UDP, including IPv6 atomic fragments | Packets requiring IP reassembly and general ICMP forwarding are unsupported |
| Sub-rules (`sub-rules` sections) | Not implemented | Use a named rule provider for reusable match conditions |
| `.srs` client conditions (`wifi_ssid`, `package_name`, …) | Recognised and refused | The rule set is rejected with the condition named; a set without them loads |
| Policy group nesting | Up to 32 levels | Validation rejects cycles and deeper chains |
| `DOMAIN-KEYWORD` matching | Linear in the keyword count | Keep keyword sets small, or express them as `domain-regex` |

## Support

Report defects and feature requests through [GitHub Issues](https://github.com/blueokanna/Corduit/issues).
For network failures, include the build revision, platform, affected address family and a minimal
redacted profile. Remove subscription URLs, credentials and private keys before sharing logs.

<a href="https://star-history.com/#blueokanna/Corduit&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date&theme=dark">
    <img alt="Star history" src="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date" width="640">
  </picture>
</a>

## License

See [LICENSE](LICENSE). Corduit is released for lawful use only: it is a network engineering
tool for proxy protocols, routing, DNS and userspace TCP/IP.
