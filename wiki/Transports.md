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
| HTTP CONNECT and SOCKS4a | UDP requires explicit UoT and a peer that recognizes the UoT destination. Plain SOCKS4 cannot send that domain name. |
| NaiveProxy | Ordinary CONNECT with certificate verification. Import `naive+https://` for HTTP/2 or `naive+quic://` for HTTP/3. The node type `naive+quic` exports as `naive` with `quic: true`. It requires `quic` and rejects conflicting ALPN or `quic: false`. Both transports carry UDP on an ordered stream with explicit UoT. `naive-core` handles padding negotiation and incremental record decoding. |
| [Sudoku](#sudoku) | UDP over a separate TCP tunnel with a destination in every record. One association can deliver multiple replies. |
| AnyTLS | Authenticated TLS sessions can be reused on the same network. Network changes invalidate old sessions. UDP defaults to UoT v2, with per-packet addressing when a domain reply needs an IP. Set `udp-over-tcp-version: 1` for legacy framing. Omit the version when disabling UDP. |
| Mieru | v3 with `username` and `password`. TCP carries both TCP streams and UDP associations. Supports [low-entropy records](#mieru). |
| GOST Relay | `gost-relay` speaks Relay v1. Each UDP stream has one destination. Use `tls: true` to protect credentials. Corduit's `nodelay: true` waits for peer status during the dial and requires a server configured to send status immediately. The default permits status to arrive with the first reply, after the client may have written data. |
| TUIC | Enable `tuic`. Use `version: 4` and `token`, or `version: 5` and `uuid` plus `password`. The credentials select the version when omitted. `udp-relay-mode` accepts `native` for datagrams or `quic` for streams. NewReno only, no 0-RTT. |
| Hysteria | Enable `hysteria` for v1 TCP and UDP. Specify bandwidth in positive integer Mbps. FakeTCP and WeChat transports are unsupported. Both versions support multiple replies and fragment reassembly. |
| Hysteria2 | Enable `hysteria2`. A connection becomes available to TCP and UDP only after the HTTP/3 authentication response returns status 233. UDP also requires QUIC DATAGRAM and `Hysteria-UDP: true` in the final response. |
| ShadowTLS | The `shadowtls` feature provides v1–v3, with v3 as the default. v2 and v3 require a `password`. Set `sni`, `server-name` or `tls-host` to up to 256 hostnames without ports, separated by commas or semicolons. `alpn` accepts a comma-separated string. Certificate verification is on by default. For UDP, configure a matching inner Shadowsocks peer with `ss-opts` and enable UoT. |
| ShadowQUIC | Enable `quic`. Requires `username`, `password` and a DNS server name in `sni` or `server-name`. Uses JLS v3, QUIC v1, `h3` and 1-RTT. UDP uses RFC 9221 datagrams with up to 1,150 payload bytes. |
| SSH | TCP uses `direct-tcpip`. With `ip-tunnel`, UDP uses an [OpenSSH point-to-point tunnel](#ssh-udp). Pin an Ed25519 host key with `host-key` as an OpenSSH public key or `SHA256:` fingerprint. Supply `username` and either `password` or an inline, unencrypted OpenSSH Ed25519 `private-key`. Requires Curve25519, Ed25519 and AES-128-GCM. |
| OpenVPN | Enable `ip-tunnel`. IPv4 or dual-stack userspace TUN, key method 2, AES-GCM and `P_DATA_V2` over `proto: tcp` or `udp`. The client verifies the server certificate. Supply a username/password pair, `client-cert` and `client-key`, or both pairs. `ca-cert` replaces system roots. [Control channel settings](#openvpn-control-channel) |

Set `udp-over-tcp: true` on HTTP CONNECT, SOCKS4a, SOCKS5, Shadowsocks or Naive nodes to enable UoT. The default wire version is 2. Set `udp-over-tcp-version: 1` for a peer that requires v1. Version 2 defaults to connected mode. For a domain destination from Snell, XUDP, Trojan or addressed UoT, Corduit selects unconnected v2 so each reply can carry its source. Version 1 always carries per-packet addresses. Packet loss on an ordered stream can delay later datagrams. `udp: false` disables UDP on nodes that expose that switch.

Naive nodes default to HTTP/2. Select HTTP/3 with `quic: true` or `alpn: [h3]`. If both are present they must agree. `extra-headers` accepts up to 32 unique fields within 8 KiB including 32 bytes of overhead per field. The client reserves authentication, framing and padding fields. The HTTP/3 transport uses a bidirectional stream for each CONNECT. A final refusal can arrive before the server acknowledges the request bytes.

With `naive-core`, `Padding::encode_into` returns payload bytes consumed and wire bytes written. A small window can hold only part of a header. Send the produced bytes and retry with the unconsumed payload. `finish_write` rejects an incomplete header. `Padding::receive_into` returns wire bytes consumed and payload bytes written. Keep the unconsumed suffix and call `finish_read` at FIN. When the complete final fragment is available, `validate_fin` checks its boundaries without advancing the decoder.

HTTP/2 checks the entire final DATA frame before delivering its first byte. A short read keeps the suffix in the frame until the reader consumes it or a blocked writer needs another frame. HTTP/3 decodes into the caller's buffer and checks record completion when the QUIC stream ends. Both transports stop on malformed framing. A read timeout permits another read, and closing the write half keeps the reverse direction open.

Use `certificate-public-key-sha256` to pin the proxy's leaf public key. Supply one string or an array of 1–8 distinct strings. Each string is the standard Base64 encoding of the SHA-256 digest of the DER SubjectPublicKeyInfo, with optional `=` padding. Include both old and new keys during rotation. A share link accepts a single digest in the query parameter of the same name. Percent-encode `+` as `%2B`.

NaiveProxy still verifies the chain and server name. A missing certificate or a mismatch against every configured pin stops the connection before CONNECT credentials are sent. Pinned HTTP/2 connections use separate TLS ticket caches. HTTP/3 checks the key before sending SETTINGS. These pins apply only to the leaf. The importer also accepts `server_port` and a `tls` object with `enabled: true`, optional `insecure: false`, `server_name`, `alpn` and `certificate_public_key_sha256`. Conflicting aliases and unknown TLS fields fail import.

Each Shadowsocks 2017 outbound instance shares a 32,768-entry salt window across TCP, native UDP and UoT. Local salts are recorded before transmission. Peer salts enter the window after authentication. Replays do not extend their lifetime. Replacing an outbound starts a fresh window. The window is separate from listener state.

For single-destination relays that report a UDP source, Corduit checks the port and compares literal IP addresses after normalizing IPv4-mapped IPv6. Domain names compare without regard to ASCII case. A relay may return the IP it resolved for a domain. Corduit does not repeat that lookup locally, so it cannot verify the domain-to-IP mapping. UDP payload limits are 65,507 bytes for IPv4 and 65,527 for IPv6. Framing overhead, the path MTU and the transport can lower these limits.

Ordinary `UdpReplySink` callbacks receive the original target. XUDP, Trojan and addressed UoT listeners prefer a reported IP and can fall back to a name. Snell requires a numeric source. For a Snell domain request, automatic groups exclude plain VMess and VLESS, GOST Relay, CONNECT-UDP and ShadowQUIC before dispatch. PacketAddr requires an IP destination regardless of the listener. An incompatible manual selection fails without switching members. If an addressed peer returns only a name or omits the source, Snell drops the reply.

For a custom outbound, implement `udp_submit` and opt in with `accepts_udp_domain(true)` only if replies can carry a verified IP. The default adapter treats an empty return vector as no reply. Session implementations can deliver zero-length datagrams directly. Smart keeps separate UDP selections for the same domain with and without a numeric reply requirement.

The optional [`try_udp_submit`](../src/engine/outbound.rs) method may reuse an existing mapping without resolving a host, dialing or waiting for socket readiness. The default `Ok(false)` guarantees that no datagram was submitted, so a worker may call `udp_submit`. Both `Ok(true)` and `Err` end the attempt. A successful submission gives no guarantee of remote delivery.

Snell v4 and v5 TCP clients can send application data before the first response. A server may combine the tunnel status with its first downstream bytes. Corduit validates the status on the first read, discards any diagnostic text and closes a refused stream without replay. For UDP, v4 and v5 wait for acceptance before sending the first datagram.

## Tsubasa and Nowhere

The `ip-tunnel` feature includes a native Tsubasa v2 outbound. Set `type: tsubasa`, `server`, `port`, `password` and at least one inner host address (`ip` for IPv4, `ipv6` for IPv6). Assign each client a unique address on the tunnel network. Use plain addresses without prefix lengths. The inner `mtu` defaults to 1280 bytes and accepts 576–1500 for IPv4 or 1280–1500 with IPv6. In a `relay` chain Tsubasa must be the first hop. The next hop must use a unicast IP in a configured family.

The native client uses X25519 for key exchange and protects IP packets over UDP with AES-256-GCM. The first connection derives its key with Argon2id, using at most one 64 MiB workspace across the process at a time. Assign each client a high-entropy password and keep clocks within 120 seconds.

| Option | Default | Behavior |
| --- | --- | --- |
| `post-quantum` | `false` | Requires ML-KEM-768 in the authenticated handshake when enabled. The client installs hybrid traffic keys before sending IP data. |
| `paths` | `1` | Accepts 1–16 UDP paths in one session, each with a separate source port and replay window. Authenticated feedback admits a path. A path without authenticated traffic for six seconds leaves the data scheduler. |
| `obfuscation` | Disabled | `random` adds a random prefix and `tls` adds a TLS record prefix. Both add 17 bytes. The inner packet remains authenticated by AES-GCM. Enable `-obfs` on `tsubasa-tun` and set `-obfs-prefix=tls` for TLS-prefixed replies. |
| `fec` | `false` | Sends one repair per group of up to eight IP source frames, after the group fills or 25 ms elapse. The receiver retains four groups with up to 128 sources each and can recover up to eight missing frames per group with enough independent repairs. Enable `-fec` on the official peer. |

The native client caps the outer UDP payload at 1,200 bytes and honors smaller peer limits. It fragments inner packets when needed, avoids the loss range announced by the peer and answers up to 32 authenticated size probes per second per session. Reassembly holds at most 16 partial packets for up to three seconds. A peer that stays silent for 90 seconds expires. The next dial starts a new session.

Use yamabiko for the Tsubasa stream layer and alternative carriers. For yamabiko or Nowhere, configure `type: socks5`, `server: 127.0.0.1`, the client's listener `port`, and `udp: true`. The official client handles authentication, negotiation, and reconnects.

- Tsubasa 313.05 uses yamabiko in `mode = "proxy"` with `socks-listen` on loopback. Enable `-streams` on `tsubasa-tun` for the TCP stream path. [yamabiko setup](https://github.com/AFK-in-RL/yamabiko/tree/v313.05) · [Tsubasa 313.05](https://github.com/AFK-in-RL/tsubasa/tree/v313.05)
- Nowhere 3.7.1 uses Vector with a loopback `in` endpoint. Choose TLS or QUIC to match Portal and verify the server certificate through the system roots or a verified certificate pin. [Nowhere configuration](https://github.com/NodePassProject/Nowhere/blob/v3.7.1/docs/configuration.md)

With Corduit TUN capture, add the official client's remote transport address to `tun.route-exclude-address` as an IPv4 `/32` or IPv6 `/128`. The Linux suite uses Nowhere with `morph=0`. [Interop verification](Verification.md#tsubasa-and-nowhere-interoperability)

## Sudoku

Use `type: sudoku` with `server`, `port` and the client's hexadecimal `key` (64 digits for a master private key or 128 for a split key). Set `aead` to `chacha20-poly1305` or `aes-128-gcm`. Match the peer's `ascii` setting and `enable-pure-downlink` flag. The default uses `prefer_entropy` and packed downlink. The alternatives are `prefer_ascii`, `up_ascii_down_entropy` and `up_entropy_down_ascii`.

`custom-table` sets one X/P/V layout. `custom-tables` lists 1–32 layouts from which the client chooses once per connection. They apply to the entropy direction. `padding-min` and `padding-max` are percentages from 0 to 100. Set `udp: false` to disable datagrams. The `sudoku-core` feature provides the table and codec with `alloc`. The network client requires `std`.

The default uplink uses four clues per byte. Set `packed-uplink: true` only for servers that detect packed uplinks during the handshake. The importer also accepts `packed_uplink`. This Corduit option is independent of `enable-pure-downlink`. The `x` field in a `sudoku://` link selects only the downlink. A failed handshake does not trigger a retry in another encoding.

Each connection chooses a padding probability within the configured interval. Classic encoding allows one padding byte before each puzzle and one before each clue. Packed encoding maps three bytes to four symbols. It always adds padding around the record prefix, even at 0%, and uses an alignment marker for a partial final group. With both directions packed, the client skips the per-node puzzle permutation.

`Table::new` uses a shared read-only inventory. `ClassicEncoder` and `PackedEncoder` expose `capacity` and `encode_into`. Supply a fresh random seed per write and send only the returned number of bytes. If the destination is shorter than `capacity`, it remains untouched. `Decoder::decode_into` accepts a caller-owned slice. Pass `Some(&table)` for classic clues or `None` for packed groups. Keep the returned wire offset separate from the output count. Feed the remaining suffix, including any alignment marker, before checking `incomplete()` at EOF.

YAML nodes default to raw TCP. `http-mask: true` or `http-mask: {mode: legacy, path-root: edge_1}` sends one HTTP/1.1 request header before KIP. The optional root is a single segment of up to 255 ASCII letters, digits, underscores or hyphens.

`http-mask: {mode: ws}` upgrades `/ws` to a binary WebSocket before KIP. For WSS, use `http-mask: {mode: ws, tls: true, host: edge.example.org, path-root: edge_1}`. This requests `/edge_1/ws` and uses `edge.example.org` for Host and TLS verification. The TCP address remains `server`. A port on `host` overrides `port`, and default ports 80 and 443 are omitted from the corresponding Host header. WSS verifies the chain and server name, offers HTTP/1.1 over TLS 1.2 or 1.3 and requires the first relay position. Both WebSocket modes send authentication in the Authorization header.

WebSocket Close ends both directions. Raw TCP, legacy and the HTTP modes below support a write half-close. The HTTP modes use the same `host`, `tls` and `path-root` options as WebSocket.

| `http-mask.mode` | Transport |
| --- | --- |
| `stream-one` | A single duplex HTTP/1.1 POST with chunked framing. Intermediaries must forward the response before the request ends. |
| `stream` | Separate requests for authorization, binary uploads and a streaming download. |
| `poll` | Separate requests with Base64 lines for the payload. |
| `auto` | Try `stream` for up to three seconds before KIP. If setup fails, try `poll` within the original deadline. TLS verification failures are final. |

Separate requests stay on the IP that issued the session token. The server must advertise `upload-seq`. Each batch gets up to three attempts with the same sequence and payload. An idle download can resume on a fresh GET. Only `X-Sudoku-Stream-EOF: 1` in a complete trailer ends the downlink. Fallback never replays a KIP command. Separate sessions and all modes with outer TLS require the first relay position.

`stream`, `poll` and `auto` use HTTP/1.1 in cleartext. With `tls: true`, ALPN offers `h2` and `http/1.1`. Each HTTP/2 session owns one verified TLS connection. The download GET and upload POSTs use separate streams, so the server must allow at least two concurrent streams. Sessions never share HTTP/2 connections. The client drives both directions without a download worker.

HTTP/1.1 uses a download worker and a separate upload connection. `multiplex: auto` and `on` allow idle connection reuse for the same node, peer and network generation. `off` disables pooling. Each node retains up to eight idle connections for 30 seconds. The process limits HTTP/1.1 downloads to 128 workers and asynchronous close requests to 32 workers. Both HTTP versions bound the download queue to 512 KiB per session.

On an egress change, the host can call `common::socket::transport::network_changed()`. Corduit also signals changes when it updates the VPN descriptor or egress interface. This wakes blocked reads and full queues in split sessions. Retired sessions stop delivering buffered bytes and cannot reuse their tokens for uploads, new downloads, half-closes or cleanup on the new path. A new session requires fresh authorization.

The importer accepts `sudoku://` links as a list or as individual `proxies` entries. Upstream links default to the legacy prelude when `hd` and `hm` are absent. `hd: true` selects raw TCP. `hm` selects the HTTP mode, `ht` controls TLS, `hh` sets Host, `hy` sets the path root and `hx` controls connection reuse. The publisher's local listener is ignored. The link contains a Base64URL-encoded private credential. Keep the entire link secret. When different downlink tables share an ASCII uplink, the client includes the upstream table hint in its KIP handshake.

## WireGuard and WARP

Import Warp2Clash YAML as a top-level node list or a `proxies` array. Each `type: wireguard` node needs a provisioned private key, peer public key, endpoint and port. Supply `ip` for IPv4 and `ipv6` for IPv6. Dual-stack nodes need an MTU of at least 1,280. If the peer requires `reserved`, use a three-byte array or its four-character Base64 encoding. The field overlaps AmneziaWG message types and cannot be combined with `amnezia-wg-option`. Import does not enroll a device with Cloudflare.

Pair `remote-dns-resolve: true` with `dns` containing 1–8 numeric resolver addresses reachable inside the tunnel. Corduit validates the transaction and question, retries other configured servers on failure and retries truncated replies over TCP. NXDOMAIN is final. Destination lookups stay inside WireGuard, including a domain at the next Relay hop. The outer endpoint still needs to be reachable before the tunnel starts.

## HTTP/2 and REALITY

For VMess, VLESS and Trojan, select `network: h2` or `http2` with `h2-opts`. Inline `transport` also accepts `type: http`. Set `host` to an authority or a list of up to 32 authorities, `method` to the server's method (default `PUT`), `path` to an absolute path and `headers` to additional fields. The stream carries protocol bytes in HTTP/2 DATA frames. Ordinary TLS requires `h2` ALPN. For an authenticated REALITY server that omits ALPN, the client waits for HTTP/2 SETTINGS before sending inner data. An explicit ALPN mismatch fails.

With no `host` or Host header, HTTP/2 uses `www.example.com` as the authority, matching sing-box. Set `host` explicitly if the server checks it. TLS SNI is configured separately.

VLESS defaults to TLS. Explicit `tls: false` is available for raw TCP, WebSocket and HTTPUpgrade without Vision. REALITY verifies both the ephemeral certificate proof and Ed25519 CertificateVerify. An ordinary certificate fails authentication even with `skip-cert-verify: true`.

## HTTPUpgrade

VMess, VLESS and Trojan clients accept `network: httpupgrade` with `httpupgrade-opts` containing `host`, `path` and `headers`. The handshake requires HTTP/1.1 and a valid `101` response. The stream carries raw protocol bytes after the switch, including bytes received with the response headers. Use `ws` for WebSocket framing. Vision requires raw TCP.

## VMess and VLESS datagram encoding

Set `packet-encoding` on the outbound to `plain` (the default outside Vision), `packetaddr` or `xudp`. Vision requires `xudp`. All three modes reuse a stream for the same reply sink and destination. A blocking exchange opens its own stream and returns the first reply.

PacketAddr requires an IPv4 or IPv6 destination. For remote DNS resolution use plain UDP or XUDP. The handshake marker `sp.packet-addr.v2fly.arpa:0` never goes to DNS. Each datagram carries a nonzero port and an IP address. The header takes 7 bytes for IPv4 and 19 for IPv6. An encrypted VMess chunk with a 16-byte tag can carry at most 65,500 bytes of IPv6 PacketAddr payload.

## AnyConnect CSTP

The `ip-tunnel` feature provides the `anyconnect` outbound, also accepted as `cstp`. The host completes gateway login, SSO and MFA and supplies the raw `webvpn` cookie value in `cookie`. Omit the `webvpn=` prefix. Keep the profile and any exported copies private. Serialization preserves this credential. Replace it after expiration.

Set `server` and `port` to the gateway. `sni` or `server-name` specifies the certificate name and HTTP authority when dialing an IP address. `ca-cert` accepts inline PEM trust anchors in addition to the system roots. Certificate verification is mandatory. The client sends the cookie only after TLS authentication and requires status 200 for `CONNECT /CSCOSSLC/tunnel`. It rejects redirects and compression.

The requested `mtu` defaults to 1400 bytes and accepts 1280 through 16376. The lower of the request and the gateway limit applies. IPv6 requires at least 1280 bytes. One CSTP v1 connection carries TCP and UDP for the assigned address families. Destination DNS queries use the gateway's numeric resolvers through the link, including TCP retry on truncation. Without a compatible resolver, an unmapped hostname fails. Relay accepts this node only at the first hop and requires a unicast IP for the next proxy.

The driver answers dead peer detection (DPD) requests, probes an idle gateway, and sends negotiated keepalives. Server termination, a missed probe, a network change or the earliest nonzero lease, session or rekey deadline closes the link. A later flow can establish another link using a still-valid cookie. DTLS, in-place rekey and installation of gateway routes in the host OS are unsupported. The framing codec builds separately with `cstp-core` on `no_std` targets.

## GlobalProtect GPST

Enable `ip-tunnel` and set `type: globalprotect`, `server`, `port`, `username` and `authcookie`. The aliases `gpst`, `global-protect` and `globalconnect` serialize as `globalprotect`. Supply the raw gateway session value without a field name or URL encoding. The host handles authentication, renewal and any required Host Information Profile (HIP). Exported profiles contain the credential.

Optional `portal`, `domain` and `computer` fields accompany `POST /ssl-vpn/getconfig.esp`. The client accepts up to 256 KiB of XML and rejects redirects, DTDs, invalid assignments and paths outside the gateway. A second TLS connection to the same IP and port sends only `user` and `authcookie` in the tunnel query. Both connections verify the certificate against `sni`, `server-name` or the gateway name. `ca-cert` accepts inline PEM. The default `mtu` is 1400 bytes, configurable from 1280 to 16368. A smaller nonzero gateway MTU takes precedence.

After `START_TUNNEL`, one GPST link carries TCP and UDP for assigned address families. The driver sends a probe after ten seconds without input and closes the connection after another ten seconds without a reply. The earliest nonzero `lifetime` or `timeout` closes the session. ESP and in-place rekey are unsupported. `gpst-core` exposes the frame codec for `no_std` builds. IPv6 assignment via `ip-address-v6` or `ipv6-address` has only been tested with local fixtures.

Both GPST and CSTP apply the gateway's numeric include and exclude routes to new flows and tunnel DNS. An exclusion takes precedence. When the include list is nonempty, every destination must match it. DNS lookup considers other answers and the other assigned address family before failing. The engine never installs these routes on the host or retries a denied destination directly. Both transports support the first Relay hop with a unicast IP as the next endpoint. TLS 1.2 offers ECDHE with AES-GCM. TLS 1.3 also offers ChaCha20-Poly1305.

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

For datagrams, set `udp-over-tcp: true` on a plain HTTP CONNECT, SOCKS4a, SOCKS5 or plugin-free Shadowsocks exit that supports UoT. Use `udp-over-tcp-version: 1` for a v1 exit. The default is v2. The chain opens the UoT stream through all its hops and keeps associations separate from direct use of the exit and from other chains. Setting `disable-udp: true` on the group disables this path. Replacing any hop retires the affected associations.

| Position | Supported transports |
| --- | --- |
| Any hop | SOCKS5, SOCKS4a, plain HTTP CONNECT, GOST Relay without TLS, Sudoku over raw TCP, legacy HTTP, WS or plaintext `stream-one`, Mieru, Snell v3–v6, ShadowsocksR and plugin-free Shadowsocks 2017 or 2022 |
| Entry only | HTTPS proxies, NaiveProxy, Sudoku with outer TLS or separate HTTP requests, AnyTLS, ShadowTLS with `ss-opts`, GOST Relay over TLS, SSH, VMess, VLESS, Trojan, ShadowQUIC, TUIC, Hysteria v1/v2, WireGuard, OpenVPN, AnyConnect, GlobalProtect, SSTP, IKEv2, Tsubasa and CONNECT-IP |

SSH requires an ASCII host at hop two. IP tunnels require a compatible unicast address and nonzero port. OpenVPN checks the negotiated address family before opening the inner TCP connection. SSTP accepts IPv4 and IPv6 endpoints allowed by `ipv6-address`. With Tsubasa, the address family must match a configured inner address and the peer address must differ from the client's. Corduit rejects a hostname at the second hop of these tunnels before opening the VPN or querying local DNS.
