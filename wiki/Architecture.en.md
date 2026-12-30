# Architecture

[简体中文](Architecture.md) · [Integration guide](Home.en.md) · [Performance](Performance.en.md)

Corduit runs synchronously in the host process. Each engine owns its listeners, routing, resolver, and outbounds. The process-default instance also manages compatibility APIs, RPC, and platform network resources.

## Components and call paths

```mermaid
flowchart LR
    Host["Host application"] --> API["Rust API / C ABI / RPC"] --> Engine["Engine instance"]
    Engine --> Ingress["Listeners and packet capture"] --> Route["Classification and routing"]
    Route --> DNS["DNS policy and cache"]
    DNS --> Route
    Route --> Egress["Outbound handshake"] --> Relay["TCP relay / UDP association"]
```

The diagram shows runtime calls. Run `cargo test --locked --no-default-features --test module_layers` to check source dependencies. Offline validation uses the production protocol parsers before creating outbounds, UDP associations, or pools. Imports from restricted sources check local file references before parsing credentials. [Dependency test](../tests/module_layers.rs) · [Profile validator](../src/engine/config/validator.rs)

| Component | Responsibility |
| --- | --- |
| `runtime` | Own the default instance and coordinate process APIs, platform sockets, and routes. |
| `engine` | Build listeners, rules, and outbounds. Refreshes reuse unchanged nodes and rebuild the affected group dependencies. |
| `dns` | Compile split DNS, proxy-node, and direct policies. Cache entries by resolver role and upstream group, and retire old answers on network change. |
| `wintun` | Own the Windows software adapter, signed driver package and packet rings. Expose a session and borrowed receive packets to `netstack`. |
| `netstack` | Handle TUN, IPv4 and IPv6 reassembly, userspace forwarding, and Fake-IP leases. |
| `protocol`, `common` | Frame protocols and handle handshakes, dialing, sockets, and relays. |

## DNS and routing

General, proxy-node, and direct lookups use their respective policies. A dual-stack lookup selects one upstream group and handles A and AAAA independently. Dynamic rule selectors use one policy snapshot before looking up a cache entry. Subsequent queries use the updated policy and the selected group's cache. [Instance network policy](../src/engine/network.rs) · [Address selection](../src/dns/address.rs)

On a cache miss with concurrent encrypted DNS enabled, Corduit selects an answer for each record type. Proxied speed tests use general DNS policy, and direct speed tests use direct policy. The proxy receives the selected IP. TLS and HTTP retain the `speed.cloudflare.com` identity. [DNS configuration](Configuration.md#并发加密-dns)

```mermaid
flowchart TD
    DNS["Query one record type"] --> Upstreams["Query encrypted upstreams concurrently"]
    Upstreams --> Inspect["Check responses as they arrive"] --> Answer{"Valid positive answer?"}
    Answer -->|Received| Select["Use the first valid result"]
    Answer -->|Queries pending| Inspect
    Answer -->|Completed without one| Failure["Return a negative result or error in priority order"]
```

Rules are evaluated in order. Policy trees, named rule tables, and structured actions use the same compiler. Address conditions with `no-resolve` can use addresses already known to the router. Automatic groups share the dial deadline and attempted-node history. They continue only for eligible errors before application data is submitted. [Rules](Rules.md) · [Compiler](../src/engine/config/rule_compiler.rs) · [Group retry](../src/engine/outbound/group/candidate.rs)

## Forwarding and capacity

| Path | Scheduling and limits |
| --- | --- |
| TCP | Relay starts after the upstream handshake and handles cancellation, half-close, and accounting. On Windows, single-segment reads allow up to eight iterations per turn. Plain TCP shares a 512 KiB bulk pool. |
| SOCKS5 UDP | Each control connection has a bounded queue and an association. Routing, DNS, and I/O run outside the queue lock. Closing the control connection ends the association. |
| DIRECT UDP | Unix and Windows can share reply readers. A reader manages up to four sockets and reads up to 16 replies from each ready socket per pass. |
| SolidTCP | A relay worker handles up to 32 connections. Per-connection queues keep pending writes bounded while other connections progress. |
| QUIC outbounds | Each outbound owns its session cache. Dial and handshake run outside the cache lock. Each connection has at most one UDP reader. Network changes retire old connections and associations. |
| Userspace IP tunnels | Application signals, network input, and stack timers drive each tunnel. The MTU and receive queue govern batch size. Replies are delivered outside the stack lock. |

Short tasks can use Courierust's work-stealing pool. Blocking lookups use dedicated, reusable workers. Long-lived connections are limited by listener admission. SolidTCP tracks window updates, retransmission, and FIN in the send queue. [TCP relay](../src/common/stream/tcp.rs) · [SolidTCP relay](../src/netstack/solidtcp/stack/tcp_relay.rs) · [DIRECT UDP](../src/engine/outbound/direct/replies.rs) · [QUIC sessions](../src/engine/outbound/quic_session.rs)

## Control interfaces

```mermaid
flowchart LR
    FFI["C ABI"] --> Trusted["In-process dispatch"]
    RPC["HTTP / WebSocket"] --> Remote["Token and remote permissions"]
    Trusted --> Dispatch["Method dispatch and validation"]
    Remote --> Dispatch
    Dispatch --> API["Typed API"]
    Rust["Rust host"] --> API
```

FFI and RPC share dispatch and argument validation. VPN descriptors and socket protection callbacks require an in-process caller. RPC requests and WebSocket messages are capped at 16 MiB. RustBinary FFI inputs are capped at 64 MiB. Each WebSocket connection has its own subscription and log cursor, and telemetry uses cumulative counters. [Dispatch](../src/rpc/mod.rs) · [RPC API](Home.en.md#control-plane) · [Security model](Security.md)

## Profile reload

```mermaid
sequenceDiagram
    participant Host
    participant Engine as ProxyManager
    participant Listener

    Host->>Engine: Submit replacement profile
    Engine->>Engine: Build outbounds, compile rules, validate references
    alt Preparation fails
        Engine-->>Host: Return error
    else Ready to bind
        Engine->>Listener: Prepare replacement listeners
        alt Bind fails
            Listener->>Listener: Close new listeners and attempt to restore old listeners
            Listener-->>Engine: Report startup and recovery status
            Engine-->>Host: Return error
        else Bind succeeds
            Engine->>Engine: Replace outbounds, rule tables, and configuration
            Engine->>Listener: Release connection handlers
            Engine-->>Host: Return success
        end
    end
```

`ProxyManager` serializes reloads. Rebinding can briefly interrupt acceptance of new connections. Established relays keep running. On desktop platforms, route teardown reverses the recorded setup steps during shutdown or a failed start. Apple network settings are owned by the Packet Tunnel extension. [Host integration](Home.en.md#engine-lifecycle) · [Desktop routes](../src/netstack/route/desktop.rs) · [Packet Tunnel](Apple-Packet-Tunnel.md)

## Protocol libraries and features

Courierust provides shared HTTP, TLS, WebSocket, gRPC, and QUIC codecs. Corduit owns connection state, protocol-specific handshakes, outbound selection, and traffic control. The engine, RPC, DNS listener, and OS capture require `std`. Selected codecs and cryptographic primitives build with `no_std + alloc`. Check a minimal build with `cargo check --locked --no-default-features`. [Cargo features](../Cargo.toml)
