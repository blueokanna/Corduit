# Routing, private networks and path diagnostics in 0.5.2

[简体中文与十一项核对](Paths-and-Mesh.zh-CN.md) · [Profile workflows](Profile-Workflows.md) · [Verification](Verification.md) · [Performance records](Performance.md)

## Choose a route for a site or application

Use `ProfileEdits::from_file(path, target, false)` for UTF-8 files or `ProfileEdits::parse_rules(text, format, target)` for in-memory documents. The in-process `profile_copy` method accepts a base `source` and one of `text`, `file` or `url`. Set `rule_format` explicitly for pasted or downloaded documents. Review the resulting copy before starting or reloading the engine.

```json
{
  "source": "rules: ['MATCH,DIRECT']",
  "rule_format": "csv",
  "text": "type,payload,outbound\nDOMAIN-SUFFIX,media.example,REJECT\nPROCESS-NAME,editor.exe,DIRECT",
  "rule_presets": [{"name":"airlane", "target":"DIRECT"}]
}
```

| Format | Accepted structure |
|---|---|
| JSON, YAML, JSON5, HJSON | An array or an object containing only a `rules` or `payload` array. Rows can be rule strings, native rules or `match` and `action` objects. |
| TOML | A `rules` or `payload` array. |
| NDJSON, JSONL | One JSON value per nonempty line. Quote string rules. |
| CSV | One record per line. Supported headers include `type,payload,outbound`, `type,payload,target`, `type,payload`, `match,action,outbound` and `rule`. Quote embedded commas. Supply `target` for the two-column form. |

The limits are 16 MiB and 100,000 rules. Explicit formats fail on an invalid row. `rule_format` cannot be combined with module import, `routes_only: true` or a Quantumult X resource selection. `profile_presets.applications` lists each preset's name, domain suffixes and process names. `airlane` covers `airlane.cloud`, its subdomains, `AirLane` and `AirLane.exe`. Other offline scopes include `openai`, `claude`, `github`, `telegram`, `discord`, `steam`, `youtube`, `netflix` and `spotify`. Each needs a target. Process matching requires the host or inbound to supply process metadata.

In rule mode, HTTP, SOCKS5 and mixed listeners can identify a local application if both ends use loopback addresses. Corduit uses IP Helper on Windows and `/proc` on Linux and Android. TUN uses the original flow endpoints. Provide a fallback rule for remote clients and for missing or ambiguous socket ownership. Process names are unsuitable for authentication.

Each request on a persistent HTTP connection and each HTTP/2 stream uses the current rules. A SOCKS5 UDP association looks up the sender of the first valid datagram. The TCP control connection can belong to another application. Reloading leaves established TCP tunnels on their original paths.

## Share policy branches and keep the same exit

Replace the reserved endpoints in this configuration with your own authorized proxies. The editor and the corporate domain share a branch that sends TCP through the office chain and rejects other traffic. The final denial keeps UDP from falling through to a direct rule when the chain cannot carry it.

```yaml
mixed-port: 17890
proxies:
  - { name: primary, type: socks5, server: 127.0.0.1, port: 1081 }
  - { name: backup, type: socks5, server: 127.0.0.1, port: 1082 }
  - { name: gateway, type: http, server: gate.example, port: 3128 }
  - { name: fixed, type: http, server: exit.example, port: 3128 }
chains:
  - name: office
    entry: primary
    alternate-entries: [backup]
    via: [gateway]
    exit: fixed
    disable-udp: true
policy-tree:
  entry: start
  classifiers:
    internal: DOMAIN-SUFFIX,corp.example
    editor: PROCESS-NAME,editor.exe
    tcp: NETWORK,TCP
  actions: { tunnel: office, deny: REJECT, local: DIRECT }
  nodes:
    start:
      - { when: internal, next: restricted }
      - { when: editor, next: restricted }
      - { then: local }
    restricted:
      - { when: tcp, then: tunnel }
      - { then: deny }
```

`when` references a predicate, `then` an action and `next` a child table. A child miss resumes the parent. The entry runs before top-level `rules` and needs a default action if there are no following rules. Graphs allow up to 1,024 nodes, 4,096 classifiers and 4,096 actions. Import checks cycles, unused declarations and expansion cost. Compiled tables share the flow's DNS and Wasm budgets.

Each chain allows up to eight entry choices and six intermediate hops. Omit `via` for two hops. The compiler builds a Relay for each complete path, keeping the intermediate hops and exit fixed. Each hop must support the requested transport.

With multiple entries, the generated Fallback uses `passive: true`. It learns from actual dials and starts no background probes. Two consecutive failures give other available paths priority for 30 seconds. A success clears that history. If all paths are cooling down, the group can still try them in order. Manually declared Fallback groups use active probes by default.

A transient dial failure can select another entry before TCP handoff. Authentication rejection stops the attempt. A top-level passive group allows up to eight attempts, other automatic groups up to five. Nested relay selections share the outer count and five-second retry window. The window limits when another attempt can start. Individual dials have their own timeouts. Corduit never replays application data. [Six Windows trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-profile-routing.txt) checked the actual targets logged by sing-box at every hop, including the two fixed hops after the primary stopped.

Call `explain_route` with `{"domain":"portal.corp.example","port":443,"network":"tcp"}`. Optional fields include `ip`, `process_name` and `process_path`. The result contains `outbound`, `steps` and `truncated`. A preview records up to 256 steps and may resolve DNS. It leaves routing counters and rejection budgets unchanged and opens no destination connection.

## Connect two devices without an account

Enable the `tailscale` feature. Call `generate_mesh_key` separately in each process. Store `node_key` privately on that device. Exchange and verify only `public_key` over a trusted channel. The following template publishes a local HTTPS service to one peer. Replace both key placeholders before use.

```yaml
socks-port: 17890
proxies:
  - name: private
    type: tailscale
    node-key: "<local node_key>"
    mesh:
      addresses: ["100.64.7.1", "fd01:7::1"]
      listen-port: 42000
      peers:
        - name: laptop
          key: "<peer public_key>"
          addresses: ["100.64.7.2", "fd01:7::2"]
          allow-services: ["tcp/8443"]
    mesh-inbound:
      - { network: tcp, port: 8443, target: "127.0.0.1:443" }
rules:
  - DOMAIN-SUFFIX,mesh,private
  - IP-CIDR,100.64.7.0/24,private,no-resolve
  - IP-CIDR6,fd01:7::/64,private,no-resolve
  - MATCH,DIRECT
```

On the client use its own private key and the publisher's public key. Replace the documentation addresses in `endpoints` with the publisher's reachable UDP endpoints. Omit any unavailable family. Here only the publisher needs a reachable fixed endpoint. The client can use an ephemeral UDP port.

```yaml
socks-port: 17890
proxies:
  - name: private
    type: tailscale
    node-key: "<local node_key>"
    mesh:
      addresses: ["100.64.7.2", "fd01:7::2"]
      peers:
        - name: office
          key: "<peer public_key>"
          addresses: ["100.64.7.1", "fd01:7::1"]
          endpoints: ["192.0.2.10:42000", "[2001:db8::10]:42000"]
rules:
  - DOMAIN-SUFFIX,mesh,private
  - IP-CIDR,100.64.7.0/24,private,no-resolve
  - IP-CIDR6,fd01:7::/64,private,no-resolve
  - MATCH,DIRECT
```

Validate both local profiles with `Config::import_yaml` or start each one with the in-process `start_proxy_from_yaml` method. `profile_copy` rejects private rosters and `test_config` expects engine JSON. Pass `office.mesh:8443` to SOCKS5 with remote name resolution, or use `100.64.7.1:8443` or `[fd01:7::1]:8443`. For HTTPS, use a hostname covered by the service certificate and leave verification enabled. If both peers are behind NAT, they may need to exchange endpoints and originate traffic from both sides.

- A local roster has 1–256 peers. Keys, device names and addresses must be unique. Use one private or CGNAT IPv4 host and/or one ULA IPv6 host per device. IPv6 needs an MTU of at least 1,280. A peer accepts up to 16 UDP endpoints. In rule mode the LAN guard permits only exact peer addresses for the selected private outbound. Global and direct modes retain their LAN bypass.
- Every published TCP or UDP port requires an explicit peer grant. Remote subscriptions cannot declare private rosters, service mappings or state files. Removing a grant requires updating the local configuration. Discovery cannot grant access or change address ownership.
- The private signalling format uses authenticated, encrypted contact lists and increasing sequence numbers within a 120-second clock window. Keep clocks synchronized. Kademlia uses eight contacts per bucket, up to three queries per round and twelve neighbours per lookup. Periodic gossip and bounded flooding distribute candidates. A matching authenticated ICE response is needed to promote a discovered endpoint. The CONNECT, ACCEPT and SYNC exchange coordinates simultaneous probes. Interoperability with general-purpose WebRTC and libp2p signalling has not been established.

### NAT traversal and relay operation

Direct UDP is the default. `mesh.stun` accepts up to four literal server addresses with ports. `cloudflare-stun: true` resolves `stun.cloudflare.com:3478` once per network attachment, keeping at most one address of each family. The STUN server sees the source IP and port. A mapping alone cannot guarantee reachability behind a restrictive firewall or symmetric NAT.

To enable DERP, add `derp: {host: relay.example, port: 443}` under `mesh` or use this regional configuration. An optional `home-derp` on each peer overrides the local home region for that peer.

```yaml
derp:
  home: 1
  redundant-udp: false
  regions:
    - id: 1
      nodes: [{host: relay-a.example}, {host: relay-b.example}]
    - id: 2
      nodes:
        - {host: relay-c.example, port: 443, ipv4: "192.0.2.12", ipv6: "2001:db8::12"}
```

Replace the documentation addresses with reachable relay addresses. A private node accepts a DNS name or IP in `host`. With a DNS name you can also specify one unicast address per family in `ipv4` and `ipv6`. Setting either field restricts dialing to the listed addresses and disables DNS lookups for that node. TLS and HTTP retain the original hostname. If TCP, TLS, HTTP upgrade or DERP authentication fails, the remaining addresses share the original deadline and trust requirements.

Private profiles accept up to eight regions and eight nodes per region. TLS uses normal certificate validation by default. A `pin` is the 64-digit hexadecimal SHA-256 digest of the leaf certificate DER, verified independently. Plan pin rotation before changing certificates.

By default an outbound-only client keeps its home connection open. Other regions open on demand and expire after 90 idle seconds. Publishing `mesh-inbound` services or enabling `redundant-udp` keeps **every configured region** connected. Each relay sees the device's address and public identity. Each region uses one worker and two queues, each limited to 256 KiB of payload and 128 packets. Omitting `mesh.derp` disables all relay connections.

`redundant-udp: true` requires at least two distinct regions. Enable it at both ends for bidirectional protection. Corduit encrypts each unfragmented inner UDP packet once. Two relay queues can share that allocation while retaining separate connection identifiers. WireGuard rejects the second copy using the session counter. IP fragments, TCP, direct UDP, discovery, handshakes and keepalives stay on one path. A saturated queue, an unreachable peer or a simultaneous outage can still cause loss. Use separate failure domains and budget for up to twice the relayed UDP traffic.

After a new contact passes ICE or a verified endpoint changes, the next Gossip round is scheduled within 250 ms. Other rounds retain the three-second interval. A newly learned address without a verified path gets up to two further checks 750 ms apart. A new hint takes priority. Each check has a distinct transaction ID.

The publisher answers a valid private WireGuard initiation in the region where it arrived. It adopts the return region after the first authenticated transport packet under the new keys. Both devices need a common reachable region. A private peer can switch after an outage, health warning, departure or handshake timeout. Managed Tailscale follows its control plane. Region heartbeats run every 30 seconds and require a matching Pong. Congestion, expired packets, a replaced network map or revoked permissions can cause drops.

Before WireGuard starts, private devices can use DERP to coordinate direct UDP checks. Encrypted `FOUND`, `ACCEPT` and `SYNC` replies use the request's region. If a `CONNECT` goes unanswered for over five seconds, the next scheduled attempt can use another configured region. This may open an additional relay connection, even for a client. These messages do not change the WireGuard return region. When both address families are available, the driver can try the other family 750 ms after the first probe if ICE has yet to verify a direct path.

Each authenticated TLS connection has a local identifier. Replacing the connection requires a new WireGuard handshake, even in the same region. Queued ciphertext and `PeerGone` events stay bound to the original connection. With UDP redundancy, an unexpired session can still deliver datagrams through a healthy alternate during the handshake. The first copy to arrive confirms the session key without displacing a live handshake path. The eight-worker limit includes workers shutting down.

In a managed Tailscale `DERPMap`, an absent or empty `IPv4` or `IPv6` field permits DNS fallback for that family. `none`, an invalid address or a family mismatch disables that family. Corduit tries fixed addresses first, then up to eight distinct DNS candidates interleaved by address family. Regions with only `STUNOnly` nodes cannot relay data. A `NoMeasureNoHome` region can serve a peer that specifies it even when this device has no eligible home.

Rust callers can continue to construct `DerpRegion { id, nodes }` and `Netmap { self_node, peers, derp }`. `Netmap::apply` retains home candidates. Use `ControlMap::apply` to preserve peer-only regions across deltas and `ControlMap::region(id)` to query either set.

Store managed `state-file` data in a private directory with a separate file per identity. It contains unencrypted keys. Corduit accepts a nonempty JSON object of up to 16 KiB with `machine_key`, `node_key` and `disco_key`. Missing keys can be generated. Duplicate, unknown and malformed fields fail validation. Typed public keys cannot substitute for private keys. Corduit writes an exclusive temporary file in the same directory, syncs it and renames it over the destination. Unix creation mode is `0600`. On Windows, restrict access through the directory ACL.

A region Pong confirms connectivity to the server. On direct UDP, DERP and TURN paths, private peers track WireGuard activity separately. After receiving data a peer sends one empty keepalive if it has sent no reply within 10 seconds. `PeerGone` or 15 seconds without an authenticated transport reply causes the next outgoing payload to trigger a handshake. Sending more data or passing an ICE check leaves that deadline unchanged.

When a verified ICE request arrives from a new port, the driver checks the return path to that address. A matching authenticated response from that address promotes the candidate. The previous direct path can stay in use for up to 25 seconds after its last successful check. Handshake queues have a separate 25-second packet lifetime and hold up to 64 packets and 256 KiB per peer. The driver checks route ownership again before release. Published service replies stay out of this queue. The responder waits for authenticated transport under the new keypair before sending. Delayed packets under the previous keypair cannot switch the active path. Handshake retries cease when the queue drains.

`mesh.turn` takes `server`, `username` and `password` for a forced UDP relay with long-term credentials. It requires fixed endpoints of the server's address family, at least one per peer and at most 32 in total. The maximum MTU is 65,344. TURN excludes DERP and direct STUN discovery. Neither relay is enabled automatically.

Use the in-process `mesh_status` with `tag` to inspect a running driver. It returns public identities, overlay addresses, listeners, mappings, TURN allocation state, peer paths and per-region connection, ping, departure and drop counters. The snapshot makes no connections. `session_valid` indicates key lifetime. Confirm end-to-end service availability with a real request.

## Reaching a proxy over IPv6

Use a hostname, `2001:db8::7` or `"[2001:db8::7]"` for `server` and set `port` separately. Allow IPv6 lookups with `dns.ipv6`. TUN clients also need top-level `ipv6: true` for AAAA answers. The Fake-IP pool leases IPv4 addresses. The following mapping retains the server name while pinning its address for proxy connections. Replace the documentation address and check for higher-priority entries in ordinary `hosts`.

```yaml
ipv6: true
dns:
  ipv6: true
  proxy-server-hosts:
    edge.example: '2001:db8::7'
```

Serial TCP dialing tries the other address family second and limits the first dual-stack attempt to three seconds. All attempts share the original deadline. With `tcp-concurrent: true`, the calling thread on Windows and Unix [waits for up to four connections](../src/common/socket/race.rs) and reserves time for later addresses. The dial closes the other sockets before returning a winner, a cancellation or a timeout. The QUIC dialer for Hysteria, Hysteria2, TUIC, ShadowQUIC, MASQUE and NaiveProxy retries recoverable transport failures. Certificate and protocol failures stop the dial.

SOCKS5 UDP uses the address family negotiated on the control connection. Native SS and SSR prefer a successful TCP peer for 60 seconds if the network and outbound still match and the peer remains in the current DNS answers. On a cold UDP-only path, the OS can accept a datagram for an unreachable first address. Corduit never duplicates the payload to try another server. Use a literal IPv6 address or the mapping above when only IPv6 works. The [sing-box results](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ipv6.txt) cover 18 HTTP, SOCKS5 and Shadowsocks combinations per run, including UDP before TCP with an IPv6 pin.

## System capture and speed measurements

Start a loopback HTTP or mixed listener before calling `enable_system_proxy` with its `port`. Use `is_system_proxy_enabled` to check ownership. Call `disable_system_proxy` before changing that listener. Corduit merges the active WinINet proxy exceptions with local, private, link-local and multicast exceptions. IPv6 entries use brackets, including `[::1]` and `[fd*]`. Normal shutdown restores the saved flags, server and bypass list only if all three still match the applied settings. Failed restores can be retried. PAC URLs, VPN connections and WinHTTP machine policy remain untouched. The snapshot lives in memory. Check the user's settings after an abnormal exit. [Windows Server 2025 results](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-lan.txt)

Keep the default LAN bypass for nearby device discovery and connections. On Windows the Wintun route manager preserves physical multicast paths for LocalSend, mDNS, LLMNR and SSDP. [Official LocalSend transfers on Linux](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-localsend.txt) covered ordinary and strict routes. Check unicast routing separately when explicitly capturing LAN traffic. VLAN boundaries, wireless client isolation and firewalls can still block discovery or transfers.

The TUN UDP path filters multicast, unspecified and known broadcast addresses before DNS or SOCKS5 processing. Fake-IP leases exclude directed broadcasts of both the configured pool and the adapter prefix. A host ending in `.255` can still be valid on a larger network. In [four alternating Wintun trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-unicast.txt) the updated driver filtered 20 non-unicast packets per trial. The DNS and TCP workload opened no UDP relay associations, compared with 1,024 per trial before filtering. Median private commit fell from 147,812,352 to 13,576,192 bytes in this guest.

Use the authenticated `measure_speed` RPC with `{"path":"direct"}` or `{"path":"proxy","tag":"office"}`. Rust hosts call `corduit::api::measure_speed(None, &cancel)` or pass `Some("office")` on a blocking worker. Give each run its own `corduit::common::CancellationToken`. Hosts such as ArcadiaPlus own the UI. Corduit rejects a proxy group selecting DIRECT and permits one measurement at a time. Each run contacts `speed.cloudflare.com` over one authenticated TLS connection, downloads 8 MiB and uploads 2 MiB. Latency measures the metadata request. The reported IP, ISP and city belong to the exit. The server operator, city and IATA code describe the testing site. Missing fields stay empty.

All three [public tests](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed.txt) used the DLL and authenticated RPC. A temporary local sing-box 1.14.11 proxy logged zero CONNECT requests for direct and exactly one for proxy in each run. The first run reached Hong Kong and Los Angeles respectively, with distinct IPv6 exits. In each of the next two runs the paths shared an IPv6 exit and reached Hong Kong. The log omits the actual exit addresses, ISPs and cities. These samples include public network and server conditions. To repeat the 20 MiB transfer, run `python -B scripts/check_speed.py --library "$LIBRARY" --sing-box "$SING_BOX"` with the two binary paths.

Use `corduit::api::speed_proxy_tags()` to populate an outbound picker. The [public runs](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-hosts.txt) include a 2.35 Mbps direct download and two independent ArcadiaPlus tests through Flutter Rust Bridge. Each app test also cancels a stalled TLS handshake. Only the app renders the speed test. The core provides no `/speed` page.

Each test has a shared 45-second budget. Slow or stalled links may fail to complete the 10 MiB transfer. The UI leaves speeds unavailable on failure. A [later direct run](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia.txt) failed after about 45 seconds without recording the operation. A separate retest with the same DLL downloaded at 65.92 Mbps directly through Hong Kong and 2.02 Mbps via the proxy through Los Angeles. The two sites differ, so the speed ratio cannot isolate proxy overhead.

The [December 30 public test](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-ack.txt) recorded both paths independently. System DNS gave one loopback IPv4 address and two unreachable IPv6 addresses. Direct TCP timed out and the proxy failed during TLS after CONNECT. Adding `--alidns-ipv4` to `check_speed.py` selected IPv4 via `https://223.5.5.5/dns-query` in the temporary Corduit and sing-box profiles. Both tests verified the hostname certificate and reached Hong Kong (HKG) through the same public exit. Download and upload measured 94.88 and 36.68 Mbps directly, and 93.90 and 28.65 Mbps via the proxy. The proxy observed zero and one CONNECT requests respectively. This opt-in test setting leaves the user's DNS configuration unchanged.

Cancelling a speed test or retiring a DERP region wakes the caller waiting on DNS. The system resolver may still run, but its late answer cannot start a connection. Each process allows up to 32 such queries and releases the slot only when resolution finishes. Excess requests fail immediately. Ordinary proxy lookups use separate capacity. On Windows and Unix each readiness wait for a cancellable TCP connect lasts at most 100 ms. Overall shutdown also includes scheduling and cleanup. A synchronous proxy dial by name or IP inherits cancellation only for the duration of the speed test call. Asynchronous protocols and shared connections have their own cancellation behavior.

The [earlier cancellation build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-cancel.txt) observed distinct IPv6 exits. Direct download/upload through Hong Kong measured 57.49/28.99 Mbps and the proxy path through Los Angeles measured 2.51/11.66 Mbps. The temporary HTTP proxy recorded zero and one CONNECT requests respectively.

In the [retest after the TLS changes](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-native.txt), system DNS still failed on both paths. With `--alidns-ipv4`, RPC measured 83.29/76.29 Mbps directly and 97.41/72.96 Mbps via proxy through the same IPv4 exit in the Hong Kong test. Both ArcadiaPlus DLLs also completed both paths using an IPv6-only proxy listener with IPv4 egress. The measurements do not establish current public IPv6 connectivity.

## Import boundaries and verification

Run `python -B scripts/check_mesh_guide.py --library "$LIBRARY"` with a local shared library and Python 3.12 or newer. The [test](../scripts/check_mesh_guide.py) loads the two YAML profiles above in separate processes. Only the publisher has a fixed UDP port. Temporary keys, ports and a local TCP service replace the placeholders and HTTPS endpoint. [Three Windows rounds](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-mesh-guide.txt) covered both language versions over IPv4 and IPv6 loopback. All 36 TCP connections through the name and both overlay addresses carried 32,771 verified bytes each way and delivered the server FIN. This test requires no external network.

The [Windows recovery run](../benches/records/2026-12-30-recovery/windows-hot11-network.txt) passed 156 joint tests. The [Linux run](../benches/records/2026-12-30-recovery/linux-hot11-network.txt) exercised port preservation, port translation, a lost initial ICE check, IPv6 and a mid-session SNAT change. Both platforms passed the same 19 `derper` scenarios. Each cross-region check verifies the authenticated return path. The delayed-publisher case exercises the backup while the primary registration is still pending.

Earlier records cover the [135-test suite](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-joint-native.txt), [123-test suite](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts.txt), [registration failures](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing.txt), [standalone derper](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-hosts.txt), [Headscale](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-lan.txt), [dual-stack discovery](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-lan.txt) and [application routing](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-profile-lan.txt).

Clash and Mihomo profiles use the supported node, group, DNS, provider and rule fields. The [sing-box subset](../src/engine/config/import/sing_box.rs) handles mixed, SOCKS and HTTP listeners, selected outbound types and logical route conditions. A missing listener list on a sing-box node list uses `127.0.0.1:7890`. An explicitly empty list is rejected. Without `route.final` the original first outbound remains the default. User references are checked before adding an internal direct outbound. VLESS defaults to plain TCP without an enabled TLS block and defaults to XUDP unless `packet_encoding` is explicitly empty. VMess defaults to ordinary packet framing. URI lists support a single Base64 or Base64URL envelope, including Shadowsocks, Trojan, SOCKS5, VMess v2, VLESS, Sudoku and Naive links in the supported dialects. Invalid entries fail the import.

To reproduce the direct path test on a disposable Linux host, install Python 3.12+, iproute2, nftables and util-linux. The [script](../scripts/check_private_mesh.py) creates separate network namespaces. The two gateways drop unsolicited UDP packets. Outbound traffic creates the mappings. Roaming changes the port on one gateway while the other peer remains reachable. The peers exchange bootstrap addresses in advance and need no Internet connection.

In the endpoint-dependent test, the first gateway exposes port 42000 to a local STUN server and port 42011 to the other peer. The roster lists only 42000. The second gateway admits packets from a remote IP for 30 seconds after sending traffic to that IP. The test requires a verified return path on 42011 before it sends application data. Two gateways that both restrict return traffic to an exact IP and port can still block this exchange.

The [six-topology Linux run](../benches/records/2026-12-30-recovery/linux-hot15-network.txt) completed 72 UDP exchanges and 36 TCP streams without a relay. In a separate roaming case, the peer authenticated the port change from 42000 to 42011 in 8,007 ms. No application traffic was sent during that interval.

```sh
cargo rustc --locked --release --lib --crate-type cdylib
sudo python3 scripts/check_private_mesh.py --library target/release/libcorduit.so
```

The [15 Linux trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-private-mesh.txt) cover five runs each with port preservation, known port translation to 42001 and 42002, and routed IPv6. Both ends performed authenticated ICE and initiated service requests concurrently. Each trial checked 12 dual-stack UDP exchanges and six TCP streams via IPv4, IPv6 and `.mesh` names. Each stream sent 32 KiB and verified the responding device and every returned byte. An earlier run with an unannounced random port translation failed to establish ICE. These tests require known external endpoints. The same library also passed [official client interoperability tests](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-tunnel-peers.txt).

A [second Linux build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-roaming.txt) ran those three scenarios and a one-sided SNAT port change twice each, checking 96 UDP exchanges and 48 TCP streams. With no service traffic during the switch, the reachable peer verified the new endpoint at port 42011 in place of 42000. Detection took 7,232 and 7,257 ms from the start of observation, including the wait for the next probe and status sampling.

The [Linux build with socket wakeups](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-wake.txt) repeated all four scenarios three times, verifying 144 UDP exchanges and 72 TCP streams. The port changes were detected in 7,244, 7,225 and 7,245 ms.

After the dual-stack probe changes, a [Linux debug library](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-ice.txt) completed another three trials of each topology, checking 144 UDP exchanges and 72 TCP streams. The port changes were detected in 7,233, 7,247 and 7,247 ms. An optimized driver from the same source archive ran [three TUN workloads](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-ice.txt).

The [DERP tests](../src/engine/outbound/tailscale/relay.rs) and [private service tests](../src/engine/outbound/tailscale/tests/mesh_tests.rs) used two independent Tailscale `v1.104.4` `derpserver` instances. They cover cross-region delivery, single-sided home-region failure, same-key peer restart, two idle heartbeat intervals, ordered load and revocation. Set `CORDUIT_DERP_ENDPOINT`, `CORDUIT_DERP_PIN`, `CORDUIT_DERP_SECOND` and `CORDUIT_DERP_SECOND_PIN` to the two loopback endpoints and certificate digests. `CORDUIT_LOCAL_MESH_IP` selects a non-loopback address for the [three-device test](../src/engine/outbound/tailscale/tests/discovery_tests.rs). See the [combined Windows tests, Go repetitions and workspace results](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-regions.txt).

The official peers also exercised fixed addressing and regional failover. A local protocol fixture verified IPv6 authentication and packet delivery after a stalled IPv4 TLS handshake, and delivery to a peer-only region with no eligible local home.

The [Windows record](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derp.txt) includes failures and retests. A caller that rejected the primary certificate timed out until the publisher listened on alternate regions and confirmed the return path. Six scenarios then passed four times each. When the service sent FIN first, the last 12 bytes were lost over direct UDP, a single relay and an alternate relay. After the drain fix, each dual-stack test checked 131,081 bytes up, 131,101 bytes down and the 12-byte trailer after FIN on each TCP stream. Six repetitions and the subsequent 92-test combined run passed.

Disconnecting an established caller previously caused the first IPv6 UDP request after failover to time out. With connection tracking, six runs covering both same-region and alternate-region recovery checked the first request and subsequent dual-stack TCP transfers. Twelve repetitions also covered a wrapped TCP receive window after FIN, cancellation with and without a wakeup socket and the regional worker limit.

Six further runs of 18 tests covered disconnections at either end, identity persistence and concurrent relay traffic. Each run checked 2,048 ordered packets of 1,420 bytes in each direction with a window of 24. Each worker used one connection and recorded zero queue drops. The combined suite then passed 104 tests.

The [direct upgrade trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ice.txt) reproduced timeouts with two different key orders when one device had stale regional information. A third timeout occurred when IPv4 checks were blocked and neither side tried IPv6. After the fixes, nine targeted tests passed six times and the combined suite passed 109 tests. In three trials per scenario with the DLL, the median times to reciprocal ICE verification were 571 ms for returning a reply through the shared region, 6,605 ms for retrying an unanswered request in another region and 1,324 ms for switching to IPv6. Timing began after startup and included status sampling. The tests then checked 18 dual-stack service echoes over SOCKS5. These times describe the local fixture only.

Set the loopback DERP endpoints and certificate digests above. Use local non-loopback unicast addresses in `python -B scripts/check_mesh_upgrade.py --library "$LIBRARY" --ipv4 "$LOCAL_V4" --ipv6 "$LOCAL_V6"`. Omitting `--ipv6` runs just the two regional cases. The [script](../scripts/check_mesh_upgrade.py) supplies local STUN replies and drops IPv4 checks on two bound UDP ports without changing the host firewall.

The [standalone server check](../scripts/check_derper.py) starts two official `derper` processes on IPv4 loopback, each with its own temporary identity and certificate. Build the test executable with `cargo test --locked --all-features --lib --no-run` and supply the binary paths below. To test whole-region outages alone, pass just `--derper` and `--library`. The script supplies both endpoints and certificate pins.

```sh
python -B scripts/check_derper.py --derper "$DERPER" --library "$LIBRARY" --suite "$CORDUIT_TEST_BIN" --ipv4 "$LOCAL_V4" --ipv6 "$LOCAL_V6"
python -B scripts/check_derper.py --derper "$DERPER" --library "$LIBRARY" --in-flight
python -B scripts/check_derp_stream.py --derper "$DERPER" --library "$LIBRARY"
python -B scripts/check_derp_idle.py --derper "$DERPER" --library "$LIBRARY"
```

The [idle test](../scripts/check_derp_idle.py) uses a client with home region 1 and a publisher with home region 2. In [three Windows trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derp-idle.txt), the client released region 2 after 100.935 to 100.981 seconds without application traffic. The 90-second timer starts with the last relay activity, which can include a passive WireGuard keepalive. The client home and both publisher connections each sent three heartbeats. The next IPv4 request reopened region 2, followed by IPv6. All 12 echoes arrived across the initial and resumed exchanges without application retries.

On a disposable Linux host, run `sudo python3 -B scripts/check_derp_cancel.py --library "$LIBRARY"` with Python 3.12+, iproute2 and nftables. The script drops SYN packets to the fixture ports in a new network namespace and switches back to the invoking user. `--case stop` verifies `SYN_SENT` in `/proc/net/tcp` and `/proc/net/tcp6`, times proxy shutdown and checks for residual connections. `--case race` blocks one family at a time and checks the losing socket as soon as the other family receives its first TLS handshake byte. The default runs both cases three times.

#### Duplex TCP retransmission during regional failover

The `--in-flight` test enables `redundant-udp` at both ends. Each trial stops region 1 during an IPv4 transfer, restores it, then stops region 2 during an IPv6 transfer. Eight UDP requests are submitted just before each stop and eight just after exit. Every request must reach the service and return once. The original TCP connection must deliver 524,319 bytes each way and both FINs within 25 seconds. The times below include the remaining transfer. A failed link can discard a queued copy even when the other copy arrives.

| Run | Regional outages | UDP replies / requests | TCP completion, median (range), ms | Queue drops per trial |
| --- | ---: | ---: | ---: | ---: |
| [Linux, first complete series](../benches/records/2026-12-30-recovery/linux-derp-history.txt) | 24 | 384 / 384 | 1,207.5 (1,120–3,222) | 0–10 |
| [Linux, connection tracking](../benches/records/2026-12-30-recovery/linux-hot11-outages.txt) | 24 | 384 / 384 | 1,195.5 (176–3,151) | 0–11 |
| [Windows, connection tracking](../benches/records/2026-12-30-recovery/windows-hot11-outages.txt) | 16 | 256 / 256 | 1,152 (1,129–1,184) | 1–6 |
| [Windows, shared ciphertext](../benches/records/2026-12-30-recovery/windows-hot14-outages.txt) | 16 | 256 / 256 | 1,166 (1,145–1,214) | 0–7 |
| [Linux, shared ciphertext](../benches/records/2026-12-30-recovery/linux-hot15-outages.txt) | 24 | 384 / 384 | 1,227 (332–3,204) | 0–10 |
| [Windows, same DLL retested](../benches/records/2026-12-30-recovery/windows-hot15-outages.txt) | 16 | 256 / 256 | 1,172.5 (1,145–1,216) | 0–7 |
| [Windows, TCP half-close fix](../benches/records/2026-12-30-recovery/windows-hot24-outages.txt) | 16 | 256 / 256 | 1,164.5 (1,142–3,134) | 0–10 |

The first Linux record includes earlier failures. One reply went missing after all 16 requests arrived. In a subsequent build, 188 of 208 requests arrived across 13 recorded interruptions and one trial failed before shutdown. The IP stack now drains bursts within its existing socket buffers. When an outbound socket fills, the worker waits up to 100 ms for space and checks the mapping again. The packet loop never waits for capacity. The following measurements used a single relay path per packet.

In [three Linux trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-dual.txt), the two independent Tailscale `derper` processes ran on loopback. After both peers observed each regional change (1 → 2 → 1), all 18 UDP echoes arrived with zero regional queue drops in the ordinary shutdown test. Separate cases verified direct IPv6 after blocking both IPv4 probes in a median of 1,297 ms. The client retired its non-home region after 100.233 to 100.399 seconds without application traffic. The next two-family exchange took 18 to 20 ms including reconnection. All 12 initial and resumed echoes arrived.

| Linux outage scenario | Results without application retries |
| --- | --- |
| Two interruptions per TCP connection | All six original connections delivered 262,175 bytes each way per cut, 97 bytes after the service half-close and both FINs. |
| One interruption per TCP connection | Six more connections delivered 524,319 bytes each way. Median time from starting shutdown to full receipt was 1,167.5 ms, range 1,127 to 1,177 ms, including the remaining transfer. |
| UDP alongside the single interruptions | Just before termination, 2/48 requests reached the service and 1/48 returned an echo. Immediately after exit, 47/48 arrived and 47/48 returned an echo. The groups use SOCKS5 submission time. A relay process can exit before the peers have changed paths. |

Regional queue drop counters ended at 11, 5 and 2 in the three single-interruption trials. They include other traffic. The [test](../scripts/check_derper.py) matches each random 256-byte payload at the service and its echo at the client. Duplicate or corrupt packets fail the test.

[Before the fix](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-duplex-race.txt), TCP stalled in one of three in-flight trials and three of ten additional trials with status sampling. In the latter failures, both devices had selected the same connected region, had valid keys and received UDP replies. Dropping cumulative acknowledgements simultaneously on two isolated smoltcp sockets [reproduced the stalls](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack-reproduction.txt) at 4,528 bytes on IPv4 and 4,488 bytes on IPv6. After retransmission, ACK-only sequence numbers fell behind the peer's receive window.

The [tunnel TCP layer](../src/engine/outbound/ip_stack/tcp_recovery.rs) tracks the furthest sequence sent per connection. When the retransmission cursor moves back, it corrects only stale ACK-only sequence numbers and recomputes the checksum. Payloads, handshakes, resets and FINs stay intact. Run `cargo test --locked --lib mesh_tcp_` to check simultaneous loss, sequence wrap, tuple reuse, shutdown and half-close.

| December 30 retest | Observations |
| --- | --- |
| [Official derper 1.104.4](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-ack.txt) | 19 interoperability tests passed. Three cycles from 1 to 2 and back yielded 18/18 dual-stack UDP echoes after both devices observed each change, with zero regional queue drops. With IPv4 probes blocked, median time to direct IPv6 was 1,360 ms. |
| [16 in-flight trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-duplex-ack.txt) | All 32 original TCP connections delivered 524,319 bytes each way and both FINs. Median time from shutdown initiation to full receipt was 1,212.5 ms, range 1,152 to 1,815 ms, including the remaining transfer. |
| UDP during the same interruptions | Of 256 requests submitted to SOCKS5 just before termination, 30 reached the service and 30 echoes returned. Of 256 submitted immediately after exit, 238 arrived and 233 echoes returned. The two clients can still be switching regions at process exit. |
| Two outages on the same connection | Three trials kept six dual-stack streams open after closing the service listener. Each cut covered 262,175 bytes each way. The harness also verified 97 bytes after the service half-close and both FINs. Median times to full receipt were 3,197 and 1,199 ms. |

After the Courierust TLS and CA changes, [19 official derper tests](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-native.txt) passed. Three ordinary outage trials switched from region 1 to 2 and back. After both peers confirmed each change, 18/18 dual-stack UDP echoes arrived and regional queue drops were zero. With IPv4 probes blocked, the median time to direct IPv6 was 1,313 ms.

In [outage trials on this build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-duplex-native.txt), six original TCP connections survived two outages each, including 97 bytes after a half-close and both FINs. Six more in-flight connections delivered 524,319 bytes each way in 1,132 to 1,184 ms from shutdown, with a median of 1,170 ms. Of UDP requests submitted just before termination, 2/48 returned an echo. All 48 submitted immediately after exit returned an echo. Grouping follows submission time, with no application retries. The preceding build also lost datagrams after exit. Applications that require delivery confirmation should use acknowledgements.

#### Earlier builds

The [dial cancellation build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-cancel.txt) passed 19 interoperability tests and all 18 dual-stack echoes across three ordinary outage trials. With IPv4 checks blocked, the three upgrades to direct IPv6 took a median of 1,314 ms.

The [two-outage test](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-stream.txt) keeps an IPv4 and an IPv6 TCP stream open. It closes the service listener before interrupting the relays. Across four trials, all eight streams survived the switch from region 1 to 2 and back. Each interruption covered 262,175 verified bytes each way. After the service sent FIN, the client sent another 97 bytes and its FIN. Median times from shutdown initiation to full receipt were 3,197 and 1,201.5 ms, including the remaining transfers. Three separate `--in-flight` trials on this build received 8 of 48 UDP echoes submitted just before shutdown and all 48 submitted after exit. The harness did not retry any request.

The [standalone results](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper.txt) cover 18 Rust interoperability tests, three runs of the direct upgrades and six whole-region outage trials. In each outage trial, two relay-only devices used the primary, switched to the backup when the primary stopped, then returned to the restored primary when the backup stopped. After both devices observed each change, the harness sent one request per address family. All 36 echoes succeeded with zero drops on the regional workers. Datagrams already in flight at disconnect remain outside this test.

Add `--in-flight` to stop the selected relay during a duplex TCP transfer. The harness submits eight distinct UDP requests to SOCKS5 immediately before termination and another eight immediately after the process exits. It never reconnects or retries. In [four trials](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-derper-transfer.txt), all four IPv4 and four IPv6 streams delivered 524,319 bytes each way and closed cleanly. From initiating termination to receiving all TCP data took 1,160 to 1,198 ms with a median of 1,185 ms, including the remaining transfer time.

Only 6 of 64 UDP requests submitted just before shutdown returned an echo. All 64 submitted after exit succeeded. The regional workers on both devices counted 1, 2, 0 and 6 drops per trial across all traffic. Queue counters cannot capture all datagrams lost when a remote process exits. Applications requiring delivery should use TCP or implement acknowledgement and duplicate detection for their own UDP messages.

With Headscale 0.29.9, the [first build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale.txt), [connection tracking build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-link.txt), [identity persistence build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-state.txt) and [dual-stack discovery build](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-ice.txt) passed three trials each. Each isolated Linux network namespace used a fresh database, short-lived certificates and an embedded DERP server with client verification enabled. The firewall dropped UDP payloads longer than one byte, preserving local wakeups and forcing WireGuard over DERP. Tests covered registration, identity reload, peer map propagation and raw DERP delivery. Each device initiated IPv4 and IPv6 echoes of 1, 37 and 1,200 bytes, for 36 exchanges per build.

To reproduce on Linux with Python 3.12+, OpenSSL, iproute2 and nftables, run `cargo test --locked --lib --no-run`. Supply the printed test executable path and a verified Headscale binary to the [test script](../scripts/check_headscale.py). It drops privileges to the invoking user after setting up the network namespace.

```sh
sudo python3 -B scripts/check_headscale.py --headscale "$HEADSCALE" --suite "$CORDUIT_TEST_BIN"
```

An [independent Go peer](../tests/fixtures/mesh/main.go) and two Rust devices communicate over loopback UDP. The peer generates ephemeral keys, checks reciprocal ICE requests and responses, sends an encrypted `Find` and verifies the transaction, timestamp, key and endpoint in `Found`. The initial Windows trial and 12 repetitions passed. This covers the query exchange in Corduit's private signalling protocol. Reuse the existing `ssh-tun` fixture's pinned dependencies to reproduce it.

```powershell
go -C tests/fixtures/ssh-tun build -mod=readonly -o ../../../target/mesh-peer.exe ../mesh/main.go
$env:CORDUIT_MESH_PEER = (Resolve-Path target/mesh-peer.exe).Path
cargo test --locked --all-features --lib private_mesh_go_peer -- --ignored
```
