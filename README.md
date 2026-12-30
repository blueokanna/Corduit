# ![Corduit](wiki/assets/corduit.webp)

[简体中文](README.zh-CN.md) · [Integration guide](wiki/Home.en.md) · [Protocols](wiki/Transports.md) · [Benchmarks](wiki/Performance.en.md) · [GitHub Wiki](https://github.com/blueokanna/Corduit/wiki)

[![Crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)

Corduit is a synchronous Rust network engine for embedding proxy listeners, DNS policy, and packet tunnels in an application process. A host can validate a profile offline, route TCP and UDP traffic, reload policy, and inspect live connections through the same engine instance.

This guide covers the **0.5.2 source tree**, which requires Rust **1.95 or later**. The published API follows the version in the host's `Cargo.lock`. [Release API](https://docs.rs/corduit)

## Local checks

Install Rust and the target's C toolchain. Run the examples independently from the repository root.

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

The first example starts a mixed HTTP/SOCKS5 listener on `127.0.0.1:17890` and checks its lifecycle. The second checks health, authenticated RPC, and an in-process method on port `17895`. Both close their listeners before exiting. Use `CORDUIT_PORT` or `CORDUIT_RPC_PORT` to select another port. [Examples](examples/)

## Embed the engine

```rust
use corduit::engine::{Config, Corduit};
use std::path::Path;

fn start_engine(path: &Path) -> Result<Corduit, Box<dyn std::error::Error>> {
    let engine = Corduit::from_profile(Config::import_file(path)?)?;
    engine.start()?;
    Ok(engine)
}
```

Keep the instance for the lifetime of the service. Pass a complete `ImportedConfig` to `reload_profile` to retain provider declarations, and call `stop` during shutdown. Assign one owner to the process-wide compatibility API and system routes.

| Host | Interface | Reference |
| --- | --- | --- |
| Rust application | Typed engine and instance-specific DNS, dialing, and counters | [Rust API](wiki/Rust-API.md) |
| Native application | C ABI with JSON or RustBinary | [Buffer ownership and calls](wiki/Home.en.md#native-clients) |
| Local control panel | Authenticated HTTP or WebSocket RPC | [Control plane](wiki/Home.en.md#control-plane) |
| Apple Network Extension | Dual-stack Packet Tunnel and per-app routing | [Integration and signing](wiki/Apple-Packet-Tunnel.md) |

## Engine capabilities

| Area | Scope | Reference |
| --- | --- | --- |
| Profiles | JSON, YAML, TOML, RustBinary, and supported Clash, Mihomo, sing-box, and share-link imports. Metered WebAssembly transforms and WebDAV updates with strong ETags. | [Profile workflows](wiki/Profile-Workflows.md) |
| Routing | Ordered domain, address, process, and rule-set matching. Manual selection, latency testing, fallback, load balancing, `smart`, and ordered relay chains. | [Routing and private networks](wiki/Paths-and-Mesh.md) |
| Proxy transports | HTTP and SOCKS, Shadowsocks, Snell, VMess, VLESS, Trojan, NaiveProxy, and QUIC outbounds. UDP delivery depends on the protocol, peer, and build features. | [Protocol reference](wiki/Transports.md) |
| IP tunnels | Dual-stack userspace forwarding through WireGuard, MASQUE CONNECT-IP, OpenVPN, Tsubasa v2 and other supported tunnels. Tsubasa IP mode offers ML-KEM-768, up to 16 UDP paths, FEC, and UDP wrappers. | [Tsubasa and Nowhere](wiki/Transports.md#tsubasa-and-nowhere) |
| Platform integration | TUN capture, Windows Wintun and WFP, Android socket protection, and Apple Packet Tunnel. Selected protocol codecs support `no_std + alloc`. | [Packet capture](wiki/Home.en.md#packet-capture) · [Cargo features](Cargo.toml) |

### Desktop capture and DNS

Validate the loopback listener before enabling capture. SolidTCP needs a SOCKS5 or mixed listener on loopback. Strict dual-stack routing requires both default routes. `Config::endpoint_capabilities()` reports transport support for the selected build. [Desktop configuration](wiki/Configuration.md#tun) · [Capability checks](wiki/Home.en.md#transport-checks)

<details>
<summary>Dual-stack desktop profile with DNS over TLS</summary>

Use the process-wide startup API to install the desktop routes. This profile validates DNSSEC locally and saves the resolver cache once a minute.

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

</details>

`dns.concurrent-encrypted-dns` is opt-in. On a cache miss, the first valid positive answer wins for each record type. A proxied `measure_speed` request connects through the named outbound to the selected IP and verifies TLS for `speed.cloudflare.com`. [DNS selection](wiki/Configuration.md#并发加密-dns)

## Measured results

![Windows loopback download changes and reused-connection RTT P99](wiki/assets/windows-tcp.en.webp)

| Test | Result |
| --- | --- |
| Windows TCP, fresh connections | Single download **+8.10%** and eight-stream download **−3.19%** against `6a6464f` |
| Windows TCP, reused connections | Median RTT P99 **130.75 → 123.10 µs** and eight-stream download **−6.48%** |
| Public HTTPS speed test | **22.32 Mbit/s** direct and **28.45 Mbit/s** through sing-box 1.14.11, with 8 MiB downloaded and 2 MiB uploaded per path |
| Windows workspace | **2,457** default-feature and **2,603** all-feature tests passed on both Rust 1.97.0 and 1.100.1 |
| Tsubasa v313.05 relay | Dual-stack inner UDP, path failover, bidirectional FEC recovery, and **16** full-duplex TCP connections |

The Windows loopback comparison used 24 pairs per connection mode. The public rates describe a single IPv4 run with concurrent AliDNS and Cloudflare DoH. [Benchmark methodology](wiki/Performance.en.md) · [Verification and pending checks](wiki/Verification.md)

## License and support

Use Corduit with the authorization of the network and device owners and in accordance with applicable law. The PolyForm Noncommercial License 1.0.0 governs use and distribution. [License](LICENSE)

Include the revision, target, features, and a redacted configuration in defect reports. [GitHub Issues](https://github.com/blueokanna/Corduit/issues)
