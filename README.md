# Corduit

<img align="right" src="wiki/assets/switch-cat.gif" width="22%" alt="An orange tabby dozing on a network switch with blinking port LEDs">

[![crates.io](https://img.shields.io/crates/v/corduit)](https://crates.io/crates/corduit)
[![CI](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml/badge.svg)](https://github.com/blueokanna/Corduit/actions/workflows/ci.yml)

Corduit is a Rust proxy engine for embedding in applications and network services. It accepts HTTP and SOCKS5 on a single port and captures IP packets through platform TUN interfaces. The synchronous Rust API and C ABI expose DNS configuration, TCP and UDP routing, live rule updates and traffic counters.

[简体中文](README.zh-CN.md) · [Guide](wiki/Home.en.md) · [Protocols](wiki/Transports.md) · [Benchmarks](wiki/Performance.en.md) · [Wiki](https://github.com/blueokanna/Corduit/wiki)

## Try it locally

Install **Rust 1.95+** and a C toolchain for your target. Run either [example](examples/) from the repository root.

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

- [`minimal`](examples/minimal.rs) starts an HTTP and SOCKS5 proxy on `127.0.0.1:17890`, prints its status, then exits.
- [`rpc_server`](examples/rpc_server.rs) checks `/health` and makes an authenticated `get_version` call on port `17895`.

## Embed the engine

The example uses the [current source tree](Cargo.toml). Match the [API documentation](https://docs.rs/corduit) to the version in your `Cargo.lock`.

```rust
use corduit::engine::{Config, Corduit};
use std::path::Path;

fn start_engine(path: &Path) -> Result<Corduit, Box<dyn std::error::Error>> {
    let engine = Corduit::from_profile(Config::import_file(path)?)?;
    engine.start()?;
    Ok(engine)
}
```

`Config::import_file` validates the profile offline. Keep the engine instance to inspect connections and call `stop` at shutdown. When you reload, pass the entire `ImportedConfig` to `reload_profile` so the engine keeps the provider declarations. Give system routes and the process-wide compatibility API a single owner each.

| Host | Interface | Reference |
| --- | --- | --- |
| Rust application | Typed engine and instance-specific DNS, dialing, and counters | [Rust API](wiki/Rust-API.md) |
| Native application | C ABI with JSON or RustBinary | [Buffer ownership and calls](wiki/Home.en.md#native-clients) |
| Local control panel | Authenticated HTTP or WebSocket RPC | [Control plane](wiki/Home.en.md#control-plane) |
| Apple Network Extension | Dual-stack Packet Tunnel, managed per-app routing and macOS transparent proxy | [Integration and signing](wiki/Apple-Packet-Tunnel.md) |
| Android and HarmonyOS | VPN service, transparent capture and the HarmonyOS NEXT VPN extension | [Platform integration](wiki/Platform-Access.md) |

## Engine capabilities

| Area | Scope | Reference |
| --- | --- | --- |
| Profiles | JSON, YAML, TOML, RustBinary, Clash, Mihomo, sing-box, share links and self-contained OpenVPN clients. WebAssembly transforms have resource limits. WebDAV updates use strong ETags. | [Import a profile](wiki/Profile-Workflows.md#import-and-activation) |
| Routing | Ordered domain, address, process, and rule-set matching. Manual selection, latency testing, fallback, load balancing, `smart`, and ordered relay chains. | [Routing and private networks](wiki/Paths-and-Mesh.md) |
| Proxy transports | HTTP and SOCKS, Shadowsocks, Snell, VMess, VLESS, Trojan, NaiveProxy, and QUIC outbounds. UDP delivery depends on the protocol, peer, and build features. | [Protocol reference](wiki/Transports.md) |
| IP tunnels | Dual-stack userspace forwarding through WireGuard, MASQUE CONNECT-IP, OpenVPN, Tsubasa v2 and other supported tunnels. Tsubasa IP mode offers ML-KEM-768, up to 16 UDP paths, FEC, and UDP wrappers. | [Tsubasa and Nowhere](wiki/Transports.md#tsubasa-and-nowhere) |
| Platform integration | Windows Wintun and WFP, Apple Network Extension and utun, Android VPN and TPROXY, and HarmonyOS VPN extension. | [Platform requirements](wiki/Platform-Access.md) · [Build features](Cargo.toml) |

### Choose a capture path

| Host | Application integration | Privileged integration |
| --- | --- | --- |
| Windows | `PROCESS-PID` routes local proxy clients under a standard user token. | Wintun uses the signed adapter. Per-PID egress enforcement and transparent TCP redirection require the Microsoft-signed `CorduitPid` driver. |
| macOS | Packet Tunnel or a transparent TCP/UDP provider | A host-configured utun with a private PF anchor for UID restrictions. |
| iOS | Packet Tunnel with system authorization and optional managed app assignment | A privileged system image must supply the utun descriptor and PF access. |
| Android and HarmonyOS 3/4 with Android compatibility | `VpnService` owns the descriptor and protects outbound sockets. | Native TUN with cgroup UID policy, or dual-stack iptables TPROXY. |
| HarmonyOS NEXT | `VpnExtensionAbility` protects the extension process before starting the packet path. | Native TUN requires device and routing permissions on the system image. |

The integration guide covers entitlements, driver signing, reserved policy resources and shutdown order. The verification record identifies which paths carried traffic on this build. [Platform access](wiki/Platform-Access.md) · [Test coverage](wiki/Verification.md#native-traffic-policy)

### Desktop capture and DNS

Validate the loopback listener before enabling capture. SolidTCP needs a SOCKS5 or mixed listener on loopback. Strict dual-stack routing requires both default routes. `Config::endpoint_capabilities()` reports transport support for the selected build. [Desktop configuration](wiki/Configuration.md#tun) · [Capability checks](wiki/Home.en.md#transport-checks)

#### Windows TUN

Corduit implements adapter management and packet I/O in Rust. Native x64 and ARM64 builds with `std` link the backend directly into the engine and run without `wintun.dll`. The Windows kernel still requires a signed Wintun driver. When a compatible package is missing, Corduit stages the embedded `.inf`, `.cat` and `.sys` files for the host architecture through SetupAPI. Creating the adapter and configuring routes require administrator rights. [Rust backend](src/wintun/mod.rs) · [Driver installation](src/wintun/driver.rs)

Corduit sizes each ring from the interface MTU, up to 4 MiB per direction. At MTU 1400 or 1500, each ring has 1 MiB of capacity. On Windows x64 with 4 KiB pages, the pair commits 2,232,320 bytes per session, including headers and wraparound space. [Ring layout](src/wintun/session.rs)

| Queue | Packet limit | Payload budget |
| --- | ---: | ---: |
| Driver to stack | 128 queued | 1 MiB, with headroom for DNS under load |
| Stack to driver | 512 queued | 1 MiB, including the packet in the writer |

The `is_wintun_available` RPC checks process and OS architecture. During capture, `get_windows_tun_io_stats` reports queue peaks, admission drops and send-ring saturation once per second. The elevated adapter tests verify packet delivery and route restoration. [Windows verification](wiki/Verification.md#native-traffic-policy)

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

## Performance and verification

At MTU 1500, Windows `VirtualQuery` measured **2.13 MiB** of committed memory for both Wintun rings before adapter registration, down from 8.13 MiB. Each ring tracks up to eight outstanding packets inline. A ninth concurrent reservation allocates a 32 KiB completion bitmap for a 1 MiB ring. Draining the ring releases the bitmap. [Ring implementation](src/wintun/session.rs) · [Memory test](wiki/Verification.md#native-traffic-policy)

The Windows 11 x64 PID build delivered **4,598.30 MiB/s** over eight reused loopback tunnels and **4,999.50 MiB/s** with fresh tunnels. Corduit used the least proxy CPU time per GiB and the least loaded private memory in both groups. Concord led eight-stream throughput. On the live Wintun path, 2,089 short TCP exchanges and 2,145 DNS requests succeeded during a 15-second mixed workload. [Four-engine comparison](wiki/Performance.en.md#windows-build-with-local-pid-routing) · [Workloads and test records](benches/records/windows-pid-routing.zip)

| Test | Observations |
| :--- | :--- |
| [Public HTTPS](wiki/Verification.md#public-https-speed-test) | Concurrent DoH resolved both paths to the LHR site. Direct download reached 28.49 Mbit/s. The sing-box path reached 29.19 Mbit/s. |
| [Windows workspace](wiki/Verification.md) | Default features passed 2,516 tests and skipped 172. All features passed 2,663 and skipped 194. The elevated x64 run passed Wintun packet I/O, dual-stack egress and restoration, and WFP session isolation. |
| [Android 15](wiki/Verification.md#native-traffic-policy) | VPN restart, rooted TUN DNS and eight UID-specific TPROXY trials passed on an x86-64 emulator. The cgroup link returned `EPERM`. |
| [Earlier Tsubasa v313.05 trial](wiki/Verification.md) | Verified dual-stack UDP, path failover, bidirectional FEC recovery and 16 concurrent full-duplex TCP connections. |

## License and support

Use Corduit with the authorization of the network and device owners and in accordance with applicable law. The PolyForm Noncommercial License 1.0.0 governs use and distribution. [License](LICENSE)
