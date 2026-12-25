# Protocols and forwarding

[简体中文](Transports.zh-CN.md) · [Integration guide](Home.en.md) · [Verification](Verification.md)

## Choosing a UDP path

Check the listener, the selected outbound and the remote service separately. `Config::endpoint_capabilities()` reports local support without contacting a server. For a policy group, inspect the selected member. `udp_submit` accepts a reply sink that must stay alive for as long as the client can receive packets. The blocking `relay_udp_packet` API returns one reply.

`Router::route_with_outbounds` checks live UDP support and the original destination type. A TCP-only route, a group with `disable-udp: true` or a PacketAddr route for a domain lets matching continue. Snell listeners also skip routes that cannot return a source IP for the domain. An explicit denial stops forwarding. If no later action matches after a skip, the router rejects the datagram. A later explicit `MATCH,DIRECT` still permits direct access. Use `MATCH,REJECT` to forbid that fallback. `Router::route` alone has no live registry. A submitted datagram is never replayed through another member.

Manual selectors follow the user's choice. Automatic groups filter for UDP before comparing health. When every eligible candidate has failed its HTTP probes, the group can try those candidates again. Smart still respects destination backoff. UDP and TCP use independent round-robin counters and latency preferences.

| Outbound | Datagram transport and deployment constraints |
| --- | --- |
| SOCKS5 | Defaults to RFC 1928 UDP ASSOCIATE. Keep the TCP control connection open. The relay must use the control peer's address. Fragmented envelopes are discarded. A server that supports UoT can carry UDP through an authenticated SOCKS5 CONNECT. |
| Shadowsocks 2017 and 2022 | Native UDP by default. A TCP plugin needs a compatible UDP-over-TCP (UoT) peer. See [2022 keys](#shadowsocks-2022) for the required format. |
| ShadowsocksR | Native UDP with a fresh IV per datagram. `auth_aes128_md5` and `auth_aes128_sha1` authenticate datagrams. `origin` and `auth_sha1_v4` lack UDP authentication. TCP obfuscation does not protect UDP. |
| Snell | Versions 3–6 carry UDP records over TCP. The default version is 4. v6 peers use the same `mode`, one of `default`, `unshaped` or `unsafe-raw`. `unsafe-raw` carries plaintext. Each TCP tunnel opens a separate connection. |
| VMess | Plain UDP and PacketAddr use one chunk per datagram. Plain UDP rejects empty payloads because an empty chunk closes the stream. XUDP frames may span chunks or share a chunk. |
| VLESS | Plain UDP uses two-byte lengths. Vision selects XUDP automatically and requires raw TCP with TLS 1.3 or REALITY. `xtls-rprx-vision` blocks UDP port 443. `xtls-rprx-vision-udp443` permits it. |
| Trojan | A reusable TLS stream carries destination, length, CRLF and payload for each datagram. The reader retains partial frames across polls. |
| NaiveProxy | HTTP/2 CONNECT. UDP requires explicit UoT on a compatible peer. |
| AnyTLS | Authenticated TLS sessions can be reused on the same network. Network changes invalidate old sessions. UDP defaults to UoT v2, with per-packet addressing when a domain reply needs an IP. Set `udp-over-tcp-version: 1` for legacy framing. Omit the version when disabling UDP. |
| Mieru | v3 with `username` and `password`. TCP carries both TCP streams and UDP associations. Supports [low-entropy records](#mieru). |
| GOST Relay | `gost-relay` speaks Relay v1. Each UDP stream has one destination. Use `tls: true` to protect credentials. Corduit's `nodelay: true` waits for peer status during the dial and requires a server configured to send status immediately. The default permits status to arrive with the first reply, after the client may have written data. |
| TUIC | Enable `tuic`. Use `version: 4` and `token`, or `version: 5` and `uuid` plus `password`. The credentials select the version when omitted. `udp-relay-mode` accepts `native` for datagrams or `quic` for streams. NewReno only, no 0-RTT. |
| Hysteria | Enable `hysteria` for v1 TCP and UDP. Specify bandwidth in positive integer Mbps. FakeTCP and WeChat transports are unsupported. Both versions support multiple replies and fragment reassembly. |
| Hysteria2 | Enable `hysteria2`. A connection becomes available to TCP and UDP only after the HTTP/3 authentication response returns status 233. UDP also requires QUIC DATAGRAM and `Hysteria-UDP: true` in the final response. |
| ShadowTLS | TCP only. The `shadowtls` feature provides v1–v3, with v3 as the default. v2 and v3 require a `password`. Set `sni`, `server-name` or `tls-host` to up to 256 hostnames without ports, separated by commas or semicolons. `alpn` accepts a comma-separated string. Certificate verification is on by default. |
| ShadowQUIC | Enable `quic`. Requires `username`, `password` and a DNS server name in `sni` or `server-name`. Uses JLS v3, QUIC v1, `h3` and 1-RTT. UDP uses RFC 9221 datagrams with up to 1,150 payload bytes. |
| SSH | TCP uses `direct-tcpip`. With `ip-tunnel`, UDP uses an [OpenSSH point-to-point tunnel](#ssh-udp). Pin an Ed25519 host key with `host-key` as an OpenSSH public key or `SHA256:` fingerprint. Supply `username` and either `password` or an inline, unencrypted OpenSSH Ed25519 `private-key`. Requires Curve25519, Ed25519 and AES-128-GCM. |
| OpenVPN | Enable `ip-tunnel`. IPv4 or dual-stack userspace TUN, key method 2, AES-GCM and `P_DATA_V2` over `proto: tcp` or `udp`. The client verifies the server certificate. Supply a username/password pair, `client-cert` and `client-key`, or both pairs. `ca-cert` replaces system roots. [Control channel settings](#openvpn-control-channel) |

Set `udp-over-tcp: true` on SOCKS5, Shadowsocks or Naive nodes to enable UoT. The default wire version is 2. Set `udp-over-tcp-version: 1` for a peer that requires v1. Version 2 defaults to connected mode. For a domain destination from Snell, XUDP, Trojan or addressed UoT, Corduit selects unconnected v2 so each reply can carry its source. Version 1 always carries per-packet addresses. Packet loss on an ordered stream can delay later datagrams. `udp: false` disables UDP on nodes that expose that switch.

Each Shadowsocks 2017 outbound instance shares a 32,768-entry salt window across TCP, native UDP and UoT. Local salts are recorded before transmission. Peer salts enter the window after authentication. Replays do not extend their lifetime. Replacing an outbound starts a fresh window. The window is separate from listener state.

For single-destination relays that report a UDP source, Corduit checks the port and compares literal IP addresses after normalizing IPv4-mapped IPv6. Domain names compare without regard to ASCII case. A relay may return the IP it resolved for a domain. Corduit does not repeat that lookup locally, so it cannot verify the domain-to-IP mapping. UDP payload limits are 65,507 bytes for IPv4 and 65,527 for IPv6. Framing overhead, the path MTU and the transport can lower these limits.

Ordinary `UdpReplySink` callbacks receive the original target. XUDP, Trojan and addressed UoT listeners prefer a reported IP and can fall back to a name. Snell requires a numeric source. For a Snell domain request, automatic groups exclude plain VMess and VLESS, GOST Relay, CONNECT-UDP and ShadowQUIC before dispatch. PacketAddr requires an IP destination regardless of the listener. An incompatible manual selection fails without switching members. If an addressed peer returns only a name or omits the source, Snell drops the reply.

For a custom outbound, implement `udp_submit` and opt in with `accepts_udp_domain(true)` only if replies can carry a verified IP. The default adapter treats an empty return vector as no reply. Session implementations can deliver zero-length datagrams directly. Smart keeps separate UDP selections for the same domain with and without a numeric reply requirement.

The optional [`try_udp_submit`](../src/engine/outbound.rs) method may reuse an existing mapping without resolving a host, dialing or waiting for socket readiness. The default `Ok(false)` guarantees that no datagram was submitted, so a worker may call `udp_submit`. Both `Ok(true)` and `Err` end the attempt. A successful submission gives no guarantee of remote delivery.

Snell v4 and v5 TCP clients can send application data before the first response. A server may combine the tunnel status with its first downstream bytes. Corduit validates the status on the first read, discards any diagnostic text and closes a refused stream without replay. For UDP, v4 and v5 wait for acceptance before sending the first datagram.

## VMess and VLESS datagram encoding

Set `packet-encoding` on the outbound to `plain` (the default outside Vision), `packetaddr` or `xudp`. Vision requires `xudp`. All three modes reuse a stream for the same reply sink and destination. A blocking exchange opens its own stream and returns the first reply.

PacketAddr requires an IPv4 or IPv6 destination. For remote DNS resolution use plain UDP or XUDP. The handshake marker `sp.packet-addr.v2fly.arpa:0` never goes to DNS. Each datagram carries a nonzero port and an IP address. The header takes 7 bytes for IPv4 and 19 for IPv6. An encrypted VMess chunk with a 16-byte tag can carry at most 65,500 bytes of IPv6 PacketAddr payload.

## SSTP

Enable `sstp` and supply `server`, `port`, `username` and `password`. Use `sni` for the certificate name when dialing by address. `ca-cert` adds trust anchors to the system roots. The client rejects `skip-cert-verify: true`. The HTTP handshake requires a final status of 200.

`auth` defaults to `mschapv2`. Other supported values are `eap-mschapv2` and `pap`. The server must request the configured method. PAP transmits the password inside TLS and limits each credential to 255 bytes. The client uses IPCP for IPv4. `local-address` proposes an initial address and the server may suggest another one. Set `mtu` between 576 and 4087 bytes, default 1400. The peer's receive limit can further reduce the transmit size.

Set `ipv6-address: link-local` to enable IPv6CP and reach link-local IPv6 targets within the tunnel. Set `ipv6-address` to a static global or unique-local unicast address for routed IPv6. The server or network operator must route that address through the PPP link. IPv6CP negotiates the link-local interface identifier. Global address configuration uses the supplied address and requires an MTU and negotiated MRUs of at least 1280 bytes. SSTP requires IPCP and, when enabled, IPv6CP to complete before forwarding. The PPP control state machine also builds with `sstp-core` on `no_std` targets. [RFC 5072](https://www.rfc-editor.org/rfc/rfc5072.html)

## OpenVPN control channel

Client certificates require TLS 1.3. Password-only client authentication works over TLS 1.2 or 1.3. For an ECDSA client certificate, use P-256 with a SHA-256 TLS 1.3 suite or P-384 with `TLS_AES_256_GCM_SHA384`. These suites apply to the control connection. The OpenVPN data cipher is negotiated separately.

The server must assign IPv4. If it also pushes `ifconfig-ipv6`, Corduit carries TCP and UDP over both families on the same session. IPv6 requires an effective tunnel MTU of at least 1280 bytes. Only packets addressed to the assigned tunnel IPs enter the userspace stack.

Match the server's control protection settings. Both options accept a 2048-bit OpenVPN Static key V1 block. Local profiles can also name a file. Subscriptions must include the key inline. Treat the profile as a secret and never reuse a control key as a client private key.

| Server setting | Corduit fields |
| --- | --- |
| TLS only | Omit `tls-auth`, `tls-crypt`, `auth` and `key-direction`. |
| `tls-auth` | Supply `tls-auth`. Set `auth` to `SHA1` (OpenVPN compatibility default), `SHA256`, `SHA384` or `SHA512` to match the server. Set `key-direction` to `1` for server direction `0`, or `0` for server direction `1`. Omit it if neither side specifies a direction. |
| `tls-crypt` v1 | Supply `tls-crypt` alone. It uses AES-256-CTR and HMAC-SHA256 with fixed client and server key directions. |

The static key protects the outer control packets, including acknowledgments. It does not replace certificate validation or client authentication. A rekey closes the tunnel and the next flow reconnects. The client does not support `tls-crypt-v2`, mandatory TLS-EKM, compression or OpenVPN fragmentation. It does not install pushed routes on the host.

## Shadowsocks 2022

Set `cipher` to a method below. Put the standard Base64 encoding of a cryptographically random key in `password`. Padding is optional. Both ends must use the same method and key. Keep clocks within 30 seconds of one another.

| Method | Bytes before Base64 | Outbound SIP023 |
| --- | ---: | --- |
| `2022-blake3-aes-128-gcm` | 16 | Yes |
| `2022-blake3-aes-256-gcm` | 32 | Yes |
| `2022-blake3-chacha20-poly1305` | 32 | No |

For an AES server using SIP023, put the identity keys in hop order followed by the user key, separated by `:`. Corduit accepts up to eight identity keys. Each key must have the length shown above. A Corduit listener accepts a single user key. ChaCha8 is unsupported.

Each TCP response authenticates the request salt. A listener keeps up to 32,768 exact request salts for 61 seconds and rejects new handshakes if all slots are live. Native UDP uses an 8,192-packet receive window per session. A valid packet from a new client address updates the reply destination. A replay cannot move it. Up to 1,024 sessions share a method and key within one engine, with a 120-second idle limit. The client tracks two server sessions to allow a restart. A third can replace the older one after 61 seconds of silence.

## Listeners and isolation

A `shadowsocks` (`ss`) listener accepts one `password` and one `cipher`. Choose a [2022 method](#shadowsocks-2022) or a 2017 method from `aes-128-gcm`, `aes-256-gcm` and `chacha20-ietf-poly1305`. An optional `user` supplies the authenticated identity for `in-user` rules. TCP and native UDP bind the same port. Setting `udp: false` leaves the UDP port free and rejects UoT v1 and v2. SIP003 plugins are outbound only.

Native UDP uses four workers. Each worker queues up to 16 datagrams and tracks up to 128 client and destination pairs, with a 90-second idle timeout. The same client always uses the same worker. Within one engine, 2017 listeners using the same password share the last 32,768 accepted and generated salts across TCP, UDP and UoT. Both editions retain replay state across a reload that keeps the credentials. The state is local to the engine and ends when its last owner is removed or the process restarts.

A `snell` listener accepts native TCP records with one `psk`. Set `version` to 3 through 6, with 4 as the default. In v4–v6, setting `client-id` requires an exact match of up to 255 bytes. v6 also accepts `user-key` for that field. Version 3 requires an empty ID. The configured `user` supplies the `in-user` routing identity. The listener acknowledges CONNECT after the upstream connection succeeds.

Each Snell UDP record carries one destination and is routed independently. The record limit includes the address and framing and is 16,383 bytes in v3–v5 or 65,535 bytes in v6. Replies require a source IP and port. For domain targets, choose an outbound that reports the resolved IP. Set `udp: false` to refuse UDP associations. Snell listeners with the same PSK share a 32,768-salt replay window within one engine across reloads.

SOCKS5 and mixed listeners bind a UDP relay to each control session. A nonzero declared source port is enforced even with a wildcard IP. For an unknown port, the first valid datagram from the control peer fixes the endpoint. The queue retains at most 256 frames and 512 KiB of payload buffers per association. A full queue drops packets. Closing the control channel cancels delivery.

On Windows and Unix, a listener in direct mode can send to an existing IP mapping on the receive thread when no work is queued or in flight. The mapping must match the client, destination and current network generation. Setup, domain resolution and policy routing stay on workers. A nonblocking send that would block can be queued. An ambiguous send error ends the attempt to prevent duplicate delivery. Switching to rule mode restores per-packet rule evaluation even for an established mapping.

The same listeners accept UoT v1 and v2 over SOCKS5 CONNECT, including the SOCKS side of a mixed port. They perform the configured SOCKS authentication before accepting UoT. Connected v2 selects the route from the handshake destination. Version 1 and unconnected v2 route each datagram by its own destination. Routing can match the configured listener tag, bound port and authenticated user.

The `trojan`, `vless` and `gost-relay` listeners require TLS. Set `listen`, `port`, `tag`, `cert-file` and `key-file` in the local profile. Trojan requires a `password`, VLESS a `uuid` and GOST Relay a `username` and `password`. Alternatively, supply 1–256 `users` with unique names and credentials. Each entry uses `name` and either `uuid` or `password`. For GOST Relay, `name` is the login. Set `udp: false` to accept TCP only.

By default, VLESS accepts TCP, length-prefixed UDP, PacketAddr and XUDP. For PacketAddr the listener routes each datagram using its embedded IP and port. To require Vision, set `flow: xtls-rprx-vision` on the listener. All users on that port must negotiate TLS 1.3 and declare the matching flow. Use separate listeners for clients with different flow settings. REALITY is available to outbound clients only.

For TCP, Vision can switch each direction to the underlying socket after recognizing the inner TLS 1.3 handshake. Each direction drains its final encrypted block and padding before switching. Vision carries UDP exclusively over XUDP and keeps it inside the outer TLS connection. Set `udp: false` to reject XUDP as well.

A TLS connection admits up to 64 concurrent XUDP sessions and 64 active session and destination pairs in total. `NEW` opens a session. A `KEEP` frame can override its destination for one datagram. Omitting the address restores the original destination. `END` retires only the specified session. Reusing its ID starts a fresh mapping and discards late replies.

GOST Relay v1 accepts authenticated CONNECT for TCP or one UDP destination per stream. Each UDP payload carries a two-byte big-endian length. BIND, multiplexing and unauthenticated access are disabled.

Use a loopback bind unless the listener is intended for other machines. Grant the host read access only to its own identity files. Review externally supplied full profiles before loading them. Subscription nodes cannot declare tailnet listeners, select a local Tailscale state file or reference local certificate paths.

## Transparent UDP on Linux and Android

Declare `tproxy` or `redir` in a local profile. Portable imports reject transparent listeners. A `tproxy` inbound binds TCP by default. Set `udp: true` to bind UDP on the same address and port. The host must provide transparent socket privileges, policy routing and Netfilter rules that exclude the proxy’s own traffic. Reserve a dedicated port for a wildcard listener. REDIRECT remains TCP-only.

Corduit reads the original destination from IPv4 or IPv6 ancillary data. It drops truncated packets, missing or conflicting destinations, multicast, limited broadcast and IPv6 link-local traffic. Each client and destination pair has an independent reply path. Replies use the original destination as their source. No DSCP values are copied. The listener uses four queues of 16 datagrams and up to 128 active pairs per queue. Idle pairs expire after 90 seconds.

## Rootless tailnet services

Add `mesh-inbound` to a local `tailscale` control-plane node with its own enrolled identity. The native Rust node uses the userspace IP stack. It requires no Go `tsnet` library, OS tunnel device or route changes for these mappings.

```yaml
mesh-inbound:
  - network: tcp
    port: 443
    target: "127.0.0.1:8443"
  - network: udp
    port: 5353
    target: "[::1]:5353"
```

`port` is the port on the node's tailnet address. `target` is a numeric loopback endpoint on the host. Use 1–64 unique protocol/port pairs with nonzero ports. Static WireGuard peer mode cannot publish services. Prefer HTTPS control. HTTP control requires a pinned control key.

The supervisor waits for profile activation before joining. A successful engine start does not prove enrollment. Check the control map, peer identity, packet filter and local service. Both the authenticated peer and the active ACL must permit the flow. Each address family admits at most 128 sessions. Policy changes can close established flows. Fragmented IP traffic and IPv6 extension headers are excluded. Android device-wide capture still requires the host's VPN authorization.

## Mieru

`protocol: tcp` uses Mieru v3 encrypted records. `low-entropy-mode` selects 32, 40, 48, or 56 data bits per 64-bit chunk for outgoing records and defaults to 0. `low-entropy-rotation` takes −15 through 15, with negative values rotating left. The receiver reads the mode and rotation from each authenticated header. The `mieru-core` feature exposes TCP key derivation and low-entropy framing without `std`.

Mieru's outer UDP has its own reliable transport. The v3.41.0 UDP encryption format reuses AEAD nonces, so Corduit rejects `protocol: udp` during configuration validation. `udp: true` enables UDP associations over the TCP transport. [Upstream wire format](https://github.com/enfein/mieru/blob/v3.41.0/docs/protocol.md)

## SSH UDP

Set `udp: true` and at least one of `udp-tunnel-ipv4` and `udp-tunnel-ipv6` to the client IP assigned by the SSH server administrator. Set `udp-tunnel-unit` for a preconfigured device. Omitting it requests server-side allocation. `udp-tunnel-mtu` defaults to 1400, with a maximum of 9000 and a minimum of 576 for IPv4 or 1280 when IPv6 is enabled. Match the server device MTU.

The server must permit point-to-point forwarding with `PermitTunnel point-to-point`, bring the device up and route traffic to the assigned client addresses. On Linux, give the SSH user access to `/dev/net/tun` and the assigned TUN device. Enable forwarding and a return route for destinations beyond the SSH server. Corduit resolves UDP hostnames through its configured resolver and uses its user-space IP stack. The local host needs no TUN device. [OpenSSH tunnel extension](https://github.com/openssh/openssh-portable/blob/V_10_2_P1/PROTOCOL#L224-L280)

## Failover and ordered chains

`fallback`, `url-test` and `smart` can retry a transient TCP dial failure before handing over the client stream. Up to five attempts share a five-second window for starting another attempt, including nested groups. Each handshake retains its own deadline. Cancellation, explicit denials and authentication errors end selection. Manual and affinity choices remain pinned. Once a relay owns the stream, application data is never replayed.

Nested groups share the list of attempted node names. When an automatic child exhausts its eligible nodes after transient failures, its parent can continue with the untouched client stream. A manual choice pointing back to a failed node returns the previous dial error. TLS identity checks, authentication failures and explicit denials stop the attempt across the entire group hierarchy.

HTTP/1.x CONNECT accepts a final 2xx response. Informational responses and the final head share a 16 KiB limit and one deadline. Status 101 is reserved for a negotiated protocol upgrade. HTTP 401 and 407 indicate authentication failure. Other 4xx responses, SOCKS4 status 91, AnyTLS alerts and nonempty AnyTLS SYNACKs stop selection. HTTP 5xx can trigger another attempt within the remaining dial budget. OpenVPN and SSTP stop trying resolved endpoints after a credential rejection or certificate failure. These denials leave health scores unchanged.

A network change invalidates existing QUIC sockets and UDP associations. Pending exchanges can fail. Submit the next datagram on the new network. Corduit discards late replies and does not replay previously submitted data.

Subscription refreshes preserve nodes and probe results when their complete parsed settings are unchanged. A new endpoint or credentials under the same name resets that node’s health. Membership changes, including reordering, rebuild the dependent groups and their ancestors. Those groups reset their Smart samples, retry delays and UDP pins. Unaffected groups keep their state. A manual choice remains valid while the selected name is still a member.

Smart scores successful TCP setup and the delay between the initial TLS ClientHello and ServerHello headers separately. Each direction contributes at most six bytes for classification. A slow site affects future TCP connections to that destination. Two distinct hosts slow at the same stage within 60 seconds can also affect other destinations. The cache holds up to 2,048 observations for up to one hour. A network change invalidates them. Existing streams and UDP selection are unaffected.

`relay` negotiates 2–8 distinct static TCP hops in order. Corduit dials the entry locally and reaches each subsequent hop through the established path. A failed hop aborts the chain. Use `gost-relay` for a GOST server.

For datagrams, set `udp-over-tcp: true` on a SOCKS5 or plugin-free Shadowsocks exit that supports UoT. Use `udp-over-tcp-version: 1` for a v1 exit. The default is v2. The chain opens the UoT stream through all its hops and keeps associations separate from direct use of the exit and from other chains. Setting `disable-udp: true` on the group disables this path. Replacing any hop retires the affected associations.

| Position | Supported transports |
| --- | --- |
| Any hop | SOCKS5, SOCKS4a, plain HTTP CONNECT, GOST Relay without TLS, Mieru, Snell v3–v6, ShadowsocksR and plugin-free Shadowsocks 2017 or 2022 |
| Entry only | HTTPS proxies, NaiveProxy, AnyTLS, GOST Relay over TLS, SSH, VMess, VLESS, Trojan, ShadowQUIC, TUIC, Hysteria v1/v2, WireGuard, OpenVPN, SSTP, IKEv2 and CONNECT-IP |

SSH requires an ASCII host at hop two. IP tunnels require a compatible unicast address and nonzero port. OpenVPN accepts IPv4 or IPv6 and checks the negotiated address family before opening the inner TCP connection. SSTP accepts IPv4 and IPv6 endpoints allowed by `ipv6-address`. Corduit rejects a hostname at either tunnel's second hop before opening the VPN, so the second hop never reaches the local DNS resolver.
