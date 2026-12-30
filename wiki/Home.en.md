# Integration guide

<img align="right" src="assets/switch-cat.gif" width="22%" alt="An orange tabby dozing on a switch, with the port LEDs blinking below">

[简体中文](Home.md) · [Source and build](../README.md) · [Release API](https://docs.rs/corduit)

Start with the local proxy and RPC examples, then embed Corduit in your app. Your app manages the listening ports and credentials. For system-wide routing, check the [packet capture requirements](#packet-capture) for your platform.

## First run

These examples use the [current source tree](../Cargo.toml). Install Rust 1.95 or later and a C toolchain for your target, then run the commands from the repository root.

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

Both examples exit on their own. If a port is busy, set `CORDUIT_PORT` to change the [proxy](../examples/minimal.rs) port from `17890` or `CORDUIT_RPC_PORT` to change the [RPC server](../examples/rpc_server.rs) port from `17895`.

## Engine lifecycle

```mermaid
flowchart LR
    Import["Import profile"] --> Build["Build engine"] --> Start["Bind and start"] --> Serve["Serve traffic"]
    Serve -->|Profile update| Reload["Validate and reload"] --> Serve
    Serve -->|Shutdown| Stop["Stop and release resources"]
```

`Config::import_file` reads up to 16 MiB of JSON, YAML, TOML, or RustBinary and returns `ImportedConfig`. Keep the complete value for `Corduit::from_profile` and `reload_profile`. For concurrent instances, assign distinct listener addresses and cache paths. Use `new_process_default` for the instance that owns compatibility APIs. Handle synchronous calls on a worker thread in graphical applications. [Rust API](Rust-API.md) · [Profiles](Profile-Workflows.md#import-and-activation) · [Architecture](Architecture.en.md)

| Host | Integration |
| --- | --- |
| Rust application | Create an engine with `Corduit::from_profile` or `Corduit::new`. Call `start`, retain the instance, and call `stop` during shutdown. [Typed example](../examples/typed_config.rs) |
| C ABI or Flutter binding | Call `corduit_call` or `corduit_call_binary` on a worker thread. [Native clients](#native-clients) |
| Local dashboard | Use the authenticated loopback HTTP or WebSocket service. [Control plane](#control-plane) |
| Apple Network Extension | Integrate the packet flow ABI in the extension process. [Packet Tunnel](Apple-Packet-Tunnel.md) |

## Native clients

`corduit_call` takes NUL-terminated UTF-8 strings for the method and JSON arguments. Use `NULL` for a method with no arguments. Read the status before decoding the result. Copy returned strings and release them once with `corduit_string_free`, including error results and strings from `corduit_methods()` or `corduit_api_version()`.

`corduit_call_binary` takes a RustBinary buffer of at most 64 MiB and returns a pointer and length. Keep inputs alive through the call, then release the response with `corduit_binary_free`. [ABI declarations](../include/corduit.h) · [FFI reference](FFI-API.md)

## Control plane

`api::start_rpc_server` starts a loopback service. Pass a private URL-safe token. Port zero selects an available port. Read the bound address through `api::get_rpc_server_status` and call `api::stop_rpc_server` on shutdown.

| Endpoint | Contract |
| --- | --- |
| `GET /health` | Control service liveness. |
| `POST /rpc` | Bearer token and a UTF-8 JSON object such as `{"method":"get_version"}`. |
| `GET /ws?token=TOKEN` | WebSocket upgrade. Requests are serialized on each socket. An authenticated socket can subscribe to `traffic` and `logs`. |

Requests accept `method` and optional named `params`. Success returns `code: 0` and `data`. Failure returns `code: 1` and `error`. The request and message limit is 16 MiB. Telemetry version 1 sends cumulative counters and up to 64 new log lines per event, at most once per second. Handle WebSocket pings and keep connection URLs private. [RPC reference](RPC-API.md) · [Method reference](Methods-Reference.md)

## Transport checks

`Config::endpoint_capabilities()` reports listener and outbound support by index, including missing Cargo features and the UDP delivery contract. It checks the local build. Confirm server credentials, negotiation, and selected group members with an independent peer. [Transport reference](Transports.md) · [Build features](../Cargo.toml)

| UDP capability | Delivery |
| --- | --- |
| `Association` | An active association can receive multiple replies. Keep its reply sink and any SOCKS5 control stream alive. |
| `SingleReply` | One reply at most for each submission. |
| `NegotiatedAssociation` | Multiple replies after the peer negotiates UDP, as with Hysteria2. |
| `NegotiatedSingleReply` | Compatibility value for earlier reports. |
| `SelectedMember` | The selected leaf determines support. |
| `Unsupported` | Check the peer, feature, and outbound options before activation. |

`relay_udp_packet` is a blocking single-reply operation. For sustained UDP, use `udp_submit` and retain the same `UdpReplySink` for the client. SOCKS5 or plugin-free Shadowsocks can carry UDP through a `relay` chain when the exit supports UoT. [UDP delivery](Transports.md#choosing-a-udp-path) · [Relay restrictions](Transports.md#failover-and-ordered-chains)

## Packet capture

Verify routing exclusions, bootstrap DNS, and the physical gateway before starting capture. Give one component ownership of route changes and rollback. [Desktop profile](Configuration.md#tun) · [Native traffic policy](Verification.md#native-traffic-policy)

| Platform | Host requirements |
| --- | --- |
| Windows | Native x64 or ARM64 process. The built-in Rust Wintun backend requires elevation to create adapters and configure routes. |
| Linux, macOS, and BSD | TUN access and route permissions. |
| Android and HarmonyOS | VPN authorization, descriptor, and upstream socket protection. |
| Apple Network Extension | Signed Packet Tunnel extension and platform-managed tunnel settings. iOS and iPadOS per-app routing requires MDM. [Integration](Apple-Packet-Tunnel.md) |

## Verification

| Test environment | Recorded result |
| --- | --- |
| Windows x64 workspace | 2,457 default-feature and 2,603 all-feature tests passed with Rust 1.97.0 and 1.100.1. |
| Windows IPv4 loopback | Fresh single-stream download +8.10%, fresh eight-stream download −3.19%, and reused-connection RTT P99 130.75 → 123.10 µs. |
| Independent Tsubasa v313.05 relay | Dual-stack inner UDP, path failover, bidirectional FEC recovery, and 16 full-duplex TCP connections. |
| Public Cloudflare HTTPS | 22.32 Mbit/s direct and 28.45 Mbit/s through sing-box in one IPv4 run with two DoH upstreams. |

[Test scope and reproduction](Verification.md) · [Paired measurements](Performance.en.md)

## Reference

| Topic | Documentation |
| --- | --- |
| Routing, chain selection, and private mesh | [Path and mesh guide](Paths-and-Mesh.md) · [Rule reference](Rules.md) |
| Profile imports, WASM, and WebDAV | [Profile workflows](Profile-Workflows.md) |
| Listener, outbound, DNS, and TUN settings | [Configuration reference](Configuration.md) · [Protocol reference](Transports.md) |
| Credentials, trust boundaries, and diagnostics | [Security](Security.md) · [Troubleshooting](Troubleshooting.md) |
