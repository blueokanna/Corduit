# Corduit integration guide

[简体中文](Home.md) · [Profiles, WASM and WebDAV](Profile-Workflows.md) · [Integration tests](Verification.md) · [Source and build options](../README.md) · [Release API](https://docs.rs/corduit)

This guide covers the 0.5.2 source tree. The host application owns the network service, user authorization and shutdown. Check the version in the application's `Cargo.lock` and the features for the target that will actually run it. See [routing, private mesh and speed tests](Paths-and-Mesh.md).

## First run

Use Rust 1.95 or newer and a C toolchain for the target. Run the following checks separately from the repository root. Both examples close their sockets before exiting.

```sh
cargo run --locked --example minimal
cargo run --locked --example rpc_server
```

The [minimal program](../examples/minimal.rs) exercises the proxy lifecycle on `127.0.0.1:17890`. The [RPC check](../examples/rpc_server.rs) uses `127.0.0.1:17895`. Set `CORDUIT_PORT` and `CORDUIT_RPC_PORT` to use different ports. Neither check requires administrative privileges or changes the system routes.

## Rust hosts

For a local checkout next to the host, use `corduit = { path = "../Corduit" }` under `[dependencies]`. An application can keep several independent `Corduit` instances. Give each one distinct listener ports and cache paths. Use `new_process_default` only for the instance that supplies the process API. The process log ring and OS routes have a wider scope than an individual engine.

```rust
use corduit::engine::{Config, Corduit};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = Config::import_yaml(
        "mixed-port: 17890\nbind-address: 127.0.0.1\nrules: ['MATCH,REJECT']",
    )?;
    for endpoint in profile.config.endpoint_capabilities() {
        println!("{endpoint:?}");
    }
    let engine = Corduit::from_profile(profile)?;
    engine.start()?;
    engine.stop()?;
    Ok(())
}
```

Keep the engine alive between `start` and `stop` while serving clients. Parse a replacement with `Config::import_file` and pass the complete result to `reload_profile`. Retain the last working document until activation succeeds. An import can validate a provider declaration without retrieving the provider. Test the resolved policy and intended destinations before accepting traffic.

For a typed `engine::Error`, use `code()` for the category and `std::error::Error::source()` for the cause. `io_cause()` finds the first I/O error in the chain, including errors wrapped by listener setup and outbound dialing. `engine::outbound::Socks5Failure::from_error(&error)` identifies a peer refusal and exposes its RFC 1928 `status()`. The process API keeps its string-based `CorduitError` variants. Use the native engine interface when you need the underlying cause. Keep raw diagnostics and configuration values out of client-facing reports.

## Transport checks

See [Protocols and forwarding](Transports.md) for wire modes, deployment constraints, relay order and tailnet services.

`Config::endpoint_capabilities()` enumerates inbounds first, then outbounds. `index` starts at zero in each list. Entries contain the direction, protocol, numeric version where applicable, missing feature, TCP support and UDP delivery model. They omit endpoint names and credentials. A typed configuration can be inspected before validation. Strict import already rejects disabled protocols. Include the field path and feature name when reporting a failure.

| UDP delivery | Interpretation |
| --- | --- |
| `Association` | An active submission path can receive more than one response. SOCKS5 keeps the TCP control socket open. |
| `SingleReply` | Each call to `udp_submit` can deliver at most one reply. |
| `NegotiatedAssociation` | Hysteria2 can deliver multiple responses once the peer enables UDP and QUIC DATAGRAM. `udp: false` disables this path locally. |
| `NegotiatedSingleReply` | Retained for compatibility with consumers of earlier capability reports. |
| `SelectedMember` | A group's active member determines delivery. Check the selected leaf after switching. |
| `Unsupported` | Check the protocol, Cargo features, plugin and `udp` option. Relay chains carry TCP only. |

For VMess, `Association` describes `udp_submit`. Reuse the same `UdpReplySink` for a client to retain its mapping and receive late or multiple replies. The blocking `relay_udp_packet` API returns at most one reply. VMess opens a separate stream for each blocking exchange.

On Unix and Windows, the SOCKS5 listener uses [shared readers](../src/engine/outbound/direct/replies.rs) for nonblocking DIRECT UDP replies. Each worker handles up to four sockets and drains at most 16 replies per ready socket per pass. Each association retains its own destination mappings. Custom callbacks and systems without an IPv4 loopback signal socket use dedicated readers.

These are local capabilities. A successful import cannot establish whether a server accepts the chosen credentials, transport options or UDP mode. The [build manifest](../Cargo.toml) lists the dependencies of every feature. Enable `tuic`, `hysteria` or `hysteria2` for the corresponding QUIC protocol. `reality`, `tls13` and `shadowtls` are separate build choices.

## Profiles and rules

`Config::import_file` accepts JSON, YAML, TOML and RustBinary profiles up to 16 MiB. Use `Config::import_json` or `Config::import_yaml` for documents held in memory. Clash profiles with no port keys use the local mixed listener on port 7890. Explicitly choose the listening address and ports for deployment.

```yaml
mixed-port: 17890
bind-address: 127.0.0.1
allow-lan: false
mode: rule
rules:
  - 'AND,((NETWORK,tcp),(DOMAIN-SUFFIX,example.org),(DST-PORT,443)),DIRECT'
  - {match: 'IP-CIDR,192.0.2.0/24', action: reject, no-resolve: true}
  - MATCH,REJECT
```

In rule mode the first matching rule wins. The first line permits TCP to `example.org` and its subdomains on port 443. The address condition can match an existing IP without issuing a DNS query. The final line rejects other destinations. `route` takes an `outbound` name. `direct` and `reject` take no target. Logical conditions nest up to eight levels. Supply process metadata for `PROCESS-NAME-REGEX` and `PROCESS-PATH-REGEX`. A missing process identity cannot satisfy a positive process match.

`RULE-SET` references a declared provider. Check the provider's format, behavior, path and update source together. A domain list and an IP list have different lookup requirements. Keep caches in a private directory and verify the update source. A structurally valid rule set can still change which traffic leaves through a proxy. See [profile transforms and routing predicates](Profile-Workflows.md#webassembly-interfaces) and [HTTP policies](Profile-Workflows.md#http-policies) for the WASM interfaces.

### Routing metadata and DNS

`SUB-RULE,(NETWORK,tcp),web` enters the `web` list under `sub-rules` for TCP. A miss resumes the calling list. Named tables may nest eight levels. Cycles and missing tables prevent activation. A match counts against the calling rule in the main table. `no-resolve` skips a new DNS lookup and can reuse addresses already obtained during this decision. The `src` modifier selects the source address, including for `RULE-SET` with an `ipcidr` provider.

`src` and `no-resolve` may appear together in either order. The source address requires no DNS lookup. Repeating a modifier fails import. For SRS, MRS and sing-box source JSON, `ipcidr` accepts only destination address ranges and `domain` accepts only domain tables. Auto-detection applies the same checks. Use `classical` for mixed conditions, inversion or logical groups. A rejected update leaves the active index and cache intact.

`IP-SUFFIX` and `SRC-IP-SUFFIX` compare low-order address bits. `IP-ASN` and `SRC-IP-ASN` require a separate ASN database, selectable with `CORDUIT_ASN_DB`. `DOMAIN-WILDCARD`, `PROCESS-NAME-WILDCARD` and `PROCESS-PATH-WILDCARD` accept `*` and `?` in route rules and in nested classical provider rules.

`REMATCH-NAME` compares the current name, initially supplied by `RouteRequest.rematch_name`. A `rematch` target updates metadata and restarts matching before any connection opens.

```yaml
proxies:
  - {name: mark, type: rematch, target-rematch-name: checked}
  - {name: inspect, type: rematch, target-sub-rule: web}
sub-rules:
  web: ['DST-PORT,443,DIRECT', 'MATCH,REJECT']
rules:
  - 'REMATCH-NAME,checked,inspect'
  - 'DOMAIN-SUFFIX,example.org,mark'
  - 'MATCH,REJECT'
```

`mark` sets `checked` and starts again at the top of the current table. `inspect` preserves the name and jumps to `web`, which permits only port 443. Supply at least one target field. Omitted fields retain their values. An empty name clears the marker. An empty or unknown table name selects the main table.

Use `rematch` only as a rule target. Groups, proxy providers and relay chains cannot contain it. Up to eight jumps share one DNS result and one WASM fuel budget. Repeated states, excess jumps and a jump without a terminal match reject the connection. A completed decision counts once against the first matching main rule.

The in-process SolidTCP bridge preserves the original source endpoint and DSCP. UDP uses the first packet's DSCP for the association. Process rules can request socket ownership through Windows IP Helper or Linux and Android `/proc`. Only Linux and Android supply UID from those tables. Ambiguous or inaccessible metadata stays absent. Process names are unsuitable for authentication.

HTTP, mixed HTTP and decrypted HTTPS evaluate each request separately. `URL-REGEX` matches the effective URL including its query, with default ports omitted. `USER-AGENT` matches the entire field with case-sensitive `*` and single-byte `?`. Double-quote payloads containing commas. `HTTP-METHOD,GET/HEAD` accepts either exact token. Plain CONNECT exposes only the outer method and User-Agent. [Named WebAssembly predicates](Profile-Workflows.md#webassembly-interfaces) can read these fields.

Use CONNECT for HTTPS. The plaintext HTTP relay returns 400 for absolute `https://` targets to avoid sending requests in the clear. Duplicate `Host`, `User-Agent` and `Proxy-Authorization` fields are rejected before routing.

`proxy-server-hosts`, `proxy-server-nameserver-policy` and `proxy-server-nameserver` apply to proxy endpoints. Shared static hosts win. A policy-only endpoint resolver uses ordinary DNS for unmatched names. `direct-nameserver` handles direct connections. Enable `direct-nameserver-follow-policy` to honor ordinary policy matches first. Each role has a separate cache. A timeout or negative answer from a selected upstream group does not trigger a system lookup or a retry through another group.

Both policy maps accept up to 64 live selectors each. Static domain patterns take precedence, followed by `rule-set:<domain-provider>` and then `geosite:<category>`, sorted by name within each class. Both address families use one decision. Refreshes apply to subsequent lookups, including the UDP/TCP listener and TUN. Each dynamic group uses its own memory-only cache. Pin subscription download hosts with `hosts` or a static domain policy when a live source is still loading.

`get_dns_stats` reports initialized dynamic caches under `live_groups`, separately from `primary` and `fallback`. Within each role (`general` or `proxy-server`), sorted policy keys receive IDs starting at 2. Selectors under one key share a counter set. Read `stats.queries` and `stats.cache_hits` for each group. The standalone listener keeps its own counters and applies one per-client quota across transports and groups.

With `dns.listen: 127.0.0.1:0`, read `Corduit::dns_listener_addr()` after startup and each reload to get the shared UDP/TCP endpoint. It returns `None` if the listener is disabled, stopped or failed to bind.

Nodes and groups can carry `icon` metadata, such as `material:auto_awesome` or an HTTPS URL without credentials, query or fragment. The host controls rendering and downloads.

## Native clients

`corduit_call(method, args_json)` takes NUL-terminated UTF-8 strings. Use a named JSON object for the arguments, or `NULL` for a method with no arguments. Read `code` before interpreting `data`. A successful call returns JSON, a failed call returns UTF-8 diagnostic text. Copy the result and release the pointer once with `corduit_string_free`, including on errors. Free the result of `corduit_methods()` and `corduit_api_version()` the same way.

`corduit_call_binary(method, payload, len)` takes RustBinary bytes and returns a pointer with an explicit length. Release the original response with `corduit_binary_free`. Never use the host allocator for either result. The request limit is 64 MiB. Keep the input buffers alive until the call returns. Run blocking calls off the UI thread. The [ABI declarations](FFI-API.md) and [packet flow header](../include/corduit_vpn.h) give the layouts and signatures.

## Control plane

`api::start_rpc_server` starts a loopback service. Pass a fresh, private, URL-safe token from the host. Port zero requests an available port. `api::get_rpc_server_status` returns the bound address and whether authentication is set. The status omits the token. Stop the service with `api::stop_rpc_server`.

| Endpoint | Contract |
| --- | --- |
| `GET /health` | Unauthenticated liveness check. A healthy control server can exist while the proxy is stopped. |
| `POST /rpc` | `Authorization: Bearer <token>` and a UTF-8 JSON body such as `{"method":"get_version"}`. |
| `ws://127.0.0.1:PORT/ws?token=TOKEN` | One request per message. Keep the URL out of logs and browser history. |

Corduit uses a `method` string and optional `params` object. Success returns `code: 0` and `data`. Failure returns `code: 1` and `error`. Requests and WebSocket messages are limited to 16 MiB. Check HTTP status as well as the response code. Serialize outstanding requests on each socket because the envelope has no request ID.

An authenticated WebSocket can send `{"method":"subscribe","params":{"topics":["traffic","logs"]}}`. The success response precedes events. A new subscription replaces the previous one on that connection. Select one or both topics. Unrecognized and duplicate topics fail without changing the subscription.

Version 1 events have `event: "telemetry"` and `version: 1`. Expect at most one event per second. `traffic` contains the cumulative byte counters, connection count and uptime returned by `get_traffic_stats_dto`, or `null` if unavailable. Calculate throughput from counter differences and elapsed time, resetting the baseline when totals decrease. `logs` contains up to 64 new process log lines in chronological order. `dropped` counts unseen lines that were evicted, cleared or exceeded the batch limit. Treat logs as private. Unselected fields are absent.

Send `{"method":"unsubscribe"}` to cancel. The returned boolean says whether a subscription existed. Disconnecting releases it. Answer WebSocket pings even when the client sends no commands. The separate REST controller returns a single sample for `/traffic` and `/memory`. It has a separate bind address and secret.

## Packet capture

Start with a working loopback proxy. Enable system capture only after validating the route exclusions, physical gateway and bootstrap DNS. The [desktop profile](../README.md#desktop-capture-and-dns) enables strict dual-stack routing. A single-stack host needs a different route policy. Use a single owner for system routes and restore them on shutdown and failed startup.

| Platform | Host responsibility |
| --- | --- |
| Windows | Provide Wintun and privileges to change adapter settings and routes. Validate the driver source and architecture. |
| Linux, macOS and BSD | Grant TUN access and route permissions. Test in an isolated network environment before changing the default route. |
| Android and HarmonyOS | Obtain system VPN authorization and provide the descriptor and socket protection through the in-process integration. Re-establish the physical path after a network switch. |
| Apple Network Extension | Use the [packet flow API](Apple-Packet-Tunnel.md) in the extension process. The extension owns capture and credentials. |

The userspace stack handles IPv4 and IPv6 TCP and UDP. Test route removal, reconnects, DNS and long-lived connections on the target OS. Strict routing alone cannot block packets after the host exits. Deploy OS firewall policy if that is required.

## Security and troubleshooting

Keep listeners private by default. Restrict access to credentials, resolver snapshots, profile backups, controller tokens and CA keys. Review [TLS inspection](Profile-Workflows.md#authorized-tls-inspection) with the client owner before installing a signing certificate. Validate the origin separately. Keep certificate verification enabled on production connections.

| Symptom | First check |
| --- | --- |
| Import fails | Check document size, UTF-8, duplicate keys, field path and features. HTML login pages can arrive with HTTP 200. |
| Listener fails to start | Check the address, port ownership and permissions. Verify the underlying listener before enabling TUN. |
| Unexpected route | Compare the configured mode, first matching rule, provider revision, DNS results and selected group member. |
| UDP stops while TCP works | Check delivery mode, peer negotiation and the SOCKS5 control connection. Fragmented SOCKS5 datagrams are discarded. |
| Update conflict | Fetch the current strong ETag and compare content before retrying a WebDAV write. |

For a reproducible report include the source revision, target triple, features, a minimal redacted document and observed behavior. The [performance record](Performance.md) identifies the builds, workloads and measurement conditions for published results.
