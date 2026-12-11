# Corduit

A synchronous network proxy engine for Rust with a `no_std + alloc` protocol core. The
standard-library build provides policy routing, DNS integration, a userspace TCP/IP stack
and platform TUN adapters. Configuration and JSON control interfaces use NextJson, and
the binary C ABI uses RustBinary.

[![Crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![docs.rs](https://img.shields.io/docsrs/corduit)](https://docs.rs/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-blue)](Cargo.toml)

- Chinese documentation → [README.zh-CN.md](README.zh-CN.md)
- Full documentation → [Wiki](https://github.com/blueokanna/Corduit/wiki) (FFI, RPC, method reference)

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
- [Security model](#security-model)
- [Testing and continuous integration](#testing-and-continuous-integration)
- [Platform support](#platform-support)
- [Project layout](#project-layout)
- [Known limitations](#known-limitations)
- [License](#license)

## Motivation

Corduit coordinates listeners, routing decisions and outbound transports through one
configuration model. The synchronous API lets applications embed the engine in an existing
threading model. Portable wire codecs and cryptographic primitives can also be used independently
of the engine.

## At a glance

| Area | What is implemented |
|---|---|
| **Inbounds** | `http`, `socks5`, `mixed` (protocol auto-detection); TUN through the in-tree userspace stack |
| **Outbounds** | `direct`, `reject`, `socks5`, `socks4`/`socks4a`, `http` (plain or TLS), `shadowsocks` (2017 AEAD + SIP003 plugins), `shadowsocksr`, `snell` v4/v5, `vmess`, `vless`, `trojan`, `wireguard`, `naive`, and the opt-in `shadowtls` v3, `tuic` v5, `hysteria` v1, `hysteria2` |
| **Policy groups** | `selector`, `url-test` (with hysteresis), `fallback`, `load-balance` (round-robin / consistent hashing / sticky sessions), `relay` |
| **Rule types** | `domain`, `domain-suffix`, `domain-keyword`, `domain-regex`, `geosite`, `geoip`, `ip-cidr`, `src-ip-cidr`, `src-port`, `dst-port`, `in-port`/`in-type`/`in-name`/`in-user`, `process-name`, `process-path`, `network`, `rule-set`, `proxy-mode`, `and`/`or`/`not`, `match` |
| **Rule sets** | Text / YAML / JSON payloads; `.srs` (versions 1–5, zlib); `.mrs` (container version 1, zstd) |
| **Geo data** | `geosite.dat` (categories), `geoip.dat` and `Country.mmdb` (address ownership) |
| **DNS** | [RecurseX](https://crates.io/crates/recurse-x) resolver; profile-side policy, upstream bootstrap, answer filtering, optional listening resolver |
| **Runtime** | Hot reload, per-connection accounting, JSON-RPC control plane, C ABI, Android JNI |

## Protocol support

### Inbounds

| Type | Notes |
|---|---|
| `http` | CONNECT and absolute-URI forwarding, optional authentication |
| `socks5` | CONNECT, UDP ASSOCIATE, username/password authentication |
| `mixed` | One listener that detects HTTP or SOCKS5 from the first bytes without consuming them |
| TUN | In-tree userspace TCP/IP (`netstack`), with a fake-IP pool and a DNS responder |
| `redir`, `tproxy`, `tun` (as an `inbounds` entry) | Rejected during validation. TUN is started through the platform API |

### Outbounds

| Type | Notes |
|---|---|
| `direct`, `reject` | Direct dial; fail-closed rejection |
| `socks5`, `socks4`/`socks4a`, `http` | Plain or TLS-wrapped HTTP proxy |
| `shadowsocks` | 2017 AEAD ciphers; SIP003 plugins `obfs`, `v2ray-plugin`, `shadow-tls` resolved in-tree |
| `shadowsocksr` | Full protocol/obfs matrix |
| `snell` | v4 and v5, `obfs: http` / `obfs: tls` |
| `vmess`, `vless`, `trojan` | Full client implementations, including multiplexing where the protocol defines it |
| `wireguard` | Userspace WireGuard client (feature `wireguard`) |
| `naive` | NaiveProxy client |
| `shadowtls` v3, `tuic` v5, `hysteria` v1, `hysteria2` | Feature-gated (`shadowtls`, `tuic`, `hysteria`, `hysteria2`) |

The Shadowsocks outbound reports an explicit configuration error for 2022 ciphers.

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

- A work-stealing pool runs short tasks. [Courierust](https://crates.io/crates/courierust)
- Long-lived relays run on dedicated threads and observe cancellation tokens.
- Network operations use deadlines and cancellation where the transport supports them.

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
|---|---|---|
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

Use `api::start_proxy_from_file` to load a JSON profile from disk. In-memory profiles use
`api::start_proxy_from_yaml`, a historical API name that accepts JSON. For typed embedding,
construct `engine::Config`, pass it to `engine::Corduit::new`, and manage the lifecycle
through `start` and `stop`. [Examples](examples) · [Rust API](wiki/Rust-API.md)

## Configuration

The engine profile is a JSON object. This profile binds a mixed HTTP/SOCKS5 listener to
loopback and explicitly routes all connections through the direct outbound.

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

[`wiki/Configuration.md`](wiki/Configuration.md) documents every key;
[`wiki/Rules.md`](wiki/Rules.md) documents the rule engine, the rule-set formats and the Geo
databases in detail.

## Rule engine

The first matching rule in configuration order determines the outbound. Domain and suffix indexes
reduce the number of candidates while preserving that order. The `no-resolve` flag prevents an
IP-based rule from triggering DNS resolution. Binary rule-set and Geo database formats are detected
from their contents.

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

CI tests Linux, macOS and Windows. It also checks the declared MSRV, Android and iOS targets,
and the bare-metal `no_std` build. The separate security workflow runs RustSec against the
complete lockfile and treats advisories and yanked versions as failures.

## Platform support

| Platform | Status |
|---|---|
| Linux, macOS, Windows | Supported; desktop CI |
| Android | Supported (`jni` bridge, TUN through `VpnService`) |
| iOS | Supported (TUN; `sysinfo`-based metrics replaced by platform APIs) |
| HarmonyOS (`target_env = ohos`) | Supported for the engine layer |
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
|---|---|---|
| Traffic sniffing (TLS ClientHello SNI / HTTP Host recovery) | Not implemented | Hostnames come from the DNS side (fake-IP, redir-host). A client that dials a literal IP cannot match domain rules; use `ip-cidr` / `geoip` for those flows |
| Sub-rules (`sub-rules` sections) | Not implemented | Use a named rule provider plus a `rule-set` rule |
| `.srs` client conditions (`wifi_ssid`, `package_name`, …) | Recognised and refused | The rule set is rejected with the condition named; a set without them loads |
| Policy group nesting | Up to 32 levels | Validation rejects cycles and deeper chains |
| `DOMAIN-KEYWORD` matching | Linear in the keyword count | Keep keyword sets small, or express them as `domain-regex` |

## License

See [LICENSE](LICENSE). Corduit is released for lawful use only: it is a network engineering
tool for proxy protocols, routing, DNS and userspace TCP/IP.
