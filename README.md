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
broken reference before it redirects traffic. NextJson 0.1.6 handles JSON, TOML, typed decoding
and YAML output. Saphyr supplies YAML events for duplicate-key checks and bounded alias expansion.
RustBinary 0.1.10 encodes complete profiles and C ABI messages. The lockfile excludes the Serde family.

## At a glance

| Area | What is implemented |
| --- | --- |
| **Inbounds** | `http`, `socks5`, `mixed` (protocol auto-detection); TUN through the in-tree userspace stack |
| **Outbounds** | `direct`, `reject`, `socks5`, `socks4`/`socks4a`, `http` (plain or TLS), `shadowsocks` (2017 AEAD + SIP003 plugins), `shadowsocksr`, `snell` v4/v5, `vmess`, `vless`, `trojan`, `wireguard`, `naive`, and the opt-in `shadowtls` v3, `tuic` v5, `hysteria` v1, `hysteria2` |
| **Policy groups** | `selector`, `url-test` with hysteresis, `fallback`, `load-balance` with round-robin, consistent hashing, sticky sessions or `smart` selection |
| **Rule types** | `domain`, `domain-suffix`, `domain-keyword`, `domain-regex`, `geosite`, `geoip`, `ip-cidr`, `src-ip-cidr`, `src-port`, `dst-port`, `in-port`/`in-type`/`in-name`/`in-user`, `process-name`, `process-path`, `network`, `rule-set`, `proxy-mode`, `and`/`or`/`not`, `match` |
| **Rule sets** | sing-box source JSON and SRS v1–5. Mihomo text and YAML/JSON payloads, plus domain and CIDR MRS v1 |
| **Geo data** | `geosite.dat` (categories), `geoip.dat` and `Country.mmdb` (address ownership) |
| **DNS** | [RecurseX 0.2.7](https://crates.io/crates/recurse-x/0.2.7) with dual-stack bootstrap, suffix policies, cached fallback, answer filtering and an optional DNS listener |
| **Runtime** | Hot reload, per-connection accounting, JSON-RPC control plane, C ABI, Android JNI |

## Protocol support

### Inbounds

| Type | Notes |
| --- | --- |
| `http` | CONNECT and absolute-URI forwarding, optional authentication |
| `socks5` | CONNECT, UDP ASSOCIATE, username/password authentication |
| `mixed` | One listener that detects HTTP or SOCKS5 from the first bytes without consuming them |
| TUN | In-tree userspace TCP/IP (`netstack`), with a fake-IP pool and a DNS responder |
| `redir`, `tproxy`, `tun` (as an `inbounds` entry) | Rejected during validation. TUN is started through the platform API |

### Outbounds

| Type | Notes |
| --- | --- |
| `direct`, `reject` | Direct dial; fail-closed rejection |
| `socks5`, `socks4`/`socks4a`, `http` | Plain or TLS-wrapped HTTP proxy |
| `shadowsocks` | 2017 AEAD ciphers; SIP003 plugins `obfs`, `v2ray-plugin`, `shadow-tls` resolved in-tree |
| `shadowsocksr` | TCP with `origin`, `auth_sha1_v4`, `auth_aes128_md5` or `auth_aes128_sha1` |
| `snell` | v4 and v5, `obfs: http` / `obfs: tls` |
| `vmess` | TCP and UDP over TCP or WebSocket with optional TLS, or over XHTTP and gRPC with TLS. UDP exchanges reuse a bounded cache of destination streams. |
| `vless` | TCP and length-framed UDP over raw TLS, WebSocket, XHTTP or gRPC. Persistent UDP associations are scoped to a client and destination. |
| `trojan` | TCP and UDP over raw TLS, WebSocket, XHTTP or gRPC. TLS is required. |
| `wireguard` | Userspace WireGuard client (feature `wireguard`) |
| `naive` | NaiveProxy client |
| `shadowtls` v3, `tuic` v5, `hysteria` v1, `hysteria2` | Feature-gated (`shadowtls`, `tuic`, `hysteria`, `hysteria2`) |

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

The dependency direction is one-way: `protocol` and `crypto` know nothing about `engine`,
and `engine` never reaches into `netstack` internals.

## Execution model

The engine uses synchronous I/O with explicit thread ownership.

- [Courierust](https://crates.io/crates/courierust) schedules short tasks on a work-stealing pool.
- On Unix and Windows, SOCKS5 and HTTP CONNECT tunnels routed directly to a DIRECT outbound
  share workers after the handshake. Each worker handles up to 32 tunnels using `poll` or
  `WSAPoll`. A tunnel retains its listener slot until it closes, including after a one-way FIN.
- Blocking transports use the connection thread and a separate upload worker. Network operations
  use deadlines and cancellation where the transport supports them.

## Building

The minimum supported Rust version is 1.95. The crate uses edition 2024. The `.srs` decoder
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
| `tls` | yes | TLS client/server layers used by the TLS-based outbounds |
| `wireguard` | yes | The WireGuard protocol and outbound |
| `quic` | no | The in-tree QUIC v1 transport (RFC 9000/9001/9002) |
| `tuic`, `hysteria`, `hysteria2` | no | The respective outbounds (imply `quic`) |
| `tls13-core` | no | TLS 1.3 `ClientHello` generation and wire codecs |
| `reality-core` | no | REALITY wire helpers (implies `tls13-core`) |
| `tls13` | no | The synchronous TLS 1.3 client (implies `std` and `tls13-core`) |
| `reality`, `shadowtls` | no | REALITY and ShadowTLS v3 clients (imply `tls13`) |

Use `default-features = false` for `no_std + alloc`. The base build includes
SOCKS-style address and STUN codecs and cryptographic primitives. Enable
`tls13-core` or `reality-core` to add their portable protocol code.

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
Startup and reload also validate referenced Geo resources, including nested rules.

YAML anchors and aliases can share node settings. A single mapping alias under `<<` supplies
shallow defaults. Explicit keys win regardless of their position. Expansion has a separate
budget of 524,288 nodes and 16 MiB of text. For custom domain lists, use `RULE-SET` or map
specific categories in the Corduit extension `geosite-providers`. Unmapped `GEOSITE`
conditions still require a database, even when a provider has the same name.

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

RecurseX 0.2.7 handles profile lookups and DNS servers captured before desktop TUN startup.
Each snapshot has its own cache. A truncated UDP answer triggers a TCP retry at the same
endpoint. `use-hosts: false` disables static mappings for the engine and TUN. Bootstrap creates
one RecurseX forwarder per address and preserves the TLS identity. An explicit IP identity must
match the address being dialed. A failed policy lookup stays in its upstream group.
With only policy groups configured, unmatched names fail locally without querying root servers.
The engine, DNS listener and TUN share RecurseX host matching. An exact pin takes precedence
over a wildcard. Bare `fake-ip-filter` entries still match the domain and its subdomains.

RecurseX encodes TUN DNS replies. Corduit owns the reversible Fake-IP leases. Real upstream
answers carry at most 60 seconds of their remaining TTL, with a zero TTL for stale answers.
`query-budget-ms`, `max-ttl-cap`, `negative-ttl-cap` and `stale-window-secs` control resolver
behavior. `get_dns_stats` reads the active engine resolver without starting a lookup.
With concurrent TCP dialing enabled, up to four workers interleave IPv4 and IPv6 candidates
and continue beyond the first four under one deadline.
[Profile reference](wiki/Configuration.md) · [Rules and Geo databases](wiki/Rules.md)

## Rule engine

The first matching rule in configuration order determines the outbound. Domain and suffix indexes
reduce the number of candidates while preserving that order. The `no-resolve` flag prevents an
IP-based rule from triggering DNS resolution. Rule-set formats and Geo databases are detected from
file contents. MRS validation checks the Zstandard frame checksum when present.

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

| Platform | Capture and egress |
| --- | --- |
| Linux | `fastun`, `/dev/net/tun` and `iproute2`. Requires interface and route privileges. Outbound sockets use `SO_BINDTODEVICE`. |
| macOS | Native `utun` with `IP_BOUND_IF` and `IPV6_BOUND_IF`, or a host-managed Network Extension. |
| Windows | Wintun with physical interface binding and proxy route exclusions. Global mode currently requires an IPv4 gateway and an IPv4 proxy address. |
| iOS | The Network Extension passes raw IP packets through `NEPacketTunnelFlow` or supplies a tunnel descriptor. |
| Android | `VpnService` supplies a descriptor and protects outbound sockets via JNI. |
| HarmonyOS | `VpnExtensionAbility` supplies the descriptor and protects each socket or obtains a process exemption. |

Before enabling capture on Linux or macOS, Corduit verifies the TCP and UDP socket hooks
and tests binding to the physical egress for each captured family. This also covers DIRECT
dials in rule mode. Missing egress for a captured family returns `NetworkUnreachable`.
Two `/1` routes per family preserve more specific LAN routes. Teardown removes routes in
reverse order and retains failed entries for retry. The [Linux namespace test](tests/linux_tun.rs)
checks global capture, physical TCP source addresses in `rule` and `direct` modes, DNS and
rollback. It requires a privileged Linux host with a TUN device.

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
rotated four engines through four positions, with a fresh process for each trial. All 16 trials
verified 1.25 GiB each. The table reports medians for Corduit `0.4.6`, Concord `v0.1.0+3`,
mihomo `v1.19.35` and sing-box `v1.14.10` on the same Windows x64 host. This comparison
predates the dependency reductions and the RecurseX TUN wire codec.

| Metric | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| Private commit at 128 idle tunnels (MiB) | 2.668 | 6.047 | 63.826 | 61.230 |
| Private commit increase from 1 to 128 tunnels (MiB) | 0.789 | 1.238 | 4.098 | 3.955 |
| Idle working set (MiB) | 10.197 | 18.510 | 28.299 | 36.580 |
| Proxy CPU time (ms/GiB) | 731.20 | 1024.80 | 1018.80 | 756.40 |
| Upload (MiB/s) | 855.65 | 1077.50 | 1125.05 | 108.75 |
| Download (MiB/s) | 640.95 | 877.75 | 895.65 | 105.30 |
| Duplex (MiB/s) | 965.55 | 956.55 | 1178.35 | 177.80 |
| Eight-stream download (MiB/s) | 5448.05 | 4408.30 | 3925.95 | 2323.75 |
| Established tunnel RTT P95 (µs) | 110.75 | 100.75 | 111.80 | 97.10 |

Corduit recorded the lowest median idle private commit and CPU time per GiB, and the highest
eight-stream download rate. Mihomo led on single-stream transfers and duplex throughput.
Sing-box had the lowest P95 RTT. Corduit's single-stream download varied from 457.00 to
1469.30 MiB/s across four trials. These shared-host IPv4 loopback measurements exclude TUN,
DNS, encrypted outbounds, Smart routing, WAN links and mobile devices.
[Raw trials](benches/relay/windows-x64-2026-12-19-bounded.txt) · [Method and ranges](wiki/Performance.md)

### Synthetic stack tests

The [six paired trials](benches/relay/windows-x64-2026-12-19-stack.txt) ran on the same Windows
build. Both tests include packet generation and verification. Neither uses a system TUN device
or changes host routes. Only Corduit ran these workloads.

- `cargo bench --locked --bench relay -- --solidtcp` verifies 128 TCP flows through a local SOCKS5
  peer, then exchanges 16 MiB in each direction on one flow. Median private commit with 128 idle
  flows was 2.377 MiB. Transfer time ranged from 172 to 65,589 ms, with a median of 1,070.5 ms.
  The third trial took 65,589 ms and remains in the results. A [separate six-trial run](benches/relay/windows-x64-2026-12-19-solidtcp-repeat.txt)
  ranged from 235 to 293 ms. The cause of the delay remains unresolved.
- `cargo bench --locked --bench relay -- --tun-dns` submits 65,536 queries for 16,384 names in
  batches of 32. All six trials verified DNS replies, unique Fake-IP leases and stable reuse with
  zero queue drops. Median throughput was 822,227 queries/s, ranging from 71,602 to 1,169,440.
  A [separate six-run build with the RecurseX wire codec](benches/relay/windows-x64-2026-12-19-recursex-dns.txt)
  recorded a median of 990,390 queries/s. Run 2 took 1,421 ms and remains in the sample.
  A [six-run repeat after the DNS policy changes](benches/relay/windows-x64-2026-12-19-dns-policies.txt)
  reached a median of 1,172,007 queries/s and took 55–59 ms per run. All three builds exercised
  local Fake-IP allocation with default filters, without contacting upstream DNS.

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
| Linux, macOS, Windows | Engine support and desktop CI; privileged capture requires a native host test |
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

Starring the repository is the easiest way to support the project. Bugs and feature requests go to [GitHub Issues](https://github.com/blueokanna/Corduit/issues).

<a href="https://star-history.com/#blueokanna/Corduit&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date&theme=dark">
    <img alt="Star history" src="https://api.star-history.com/svg?repos=blueokanna/Corduit&type=Date" width="640">
  </picture>
</a>

## License

See [LICENSE](LICENSE). Corduit is released for lawful use only: it is a network engineering
tool for proxy protocols, routing, DNS and userspace TCP/IP.
