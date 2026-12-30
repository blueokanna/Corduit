# 协议与转发

[English](Transports.md) · [文档首页](Home.md) · [集成验收](Verification.zh-CN.md)

## UDP 路径选择

分别核对入口、规则选中的出站和远端服务。`Config::endpoint_capabilities()` 离线报告本地能力，策略组还需检查实际选中的成员。调用 `udp_submit` 后，应在客户端接收期间持有回包接收器。阻塞接口 `relay_udp_packet` 每次只返回一份应答。

`Router::route_with_outbounds` 在发送前检查实际 UDP 能力和原始目标类型。仅支持 TCP 的出站、设有 `disable-udp: true` 的组、域名请求遇到的 PacketAddr 节点都会被跳过。Snell 入口还会跳过无法为域名请求返回源 IP 的路径。明确拒绝会终止匹配，跳过后没有其他匹配动作也会拒绝数据报。后续显式配置的 `MATCH,DIRECT` 仍允许直连。如需禁止这种回退，请使用 `MATCH,REJECT`。单独调用 `Router::route` 不查询实时出站。提交后不会通过其他成员重放数据报。

手动组保留用户选择。自动组先筛选 UDP 能力，再比较健康状态。若所有候选成员的 HTTP 探测都失败，组内仍可重新选择这些成员。Smart 继续遵守目标退避时间。UDP 与 TCP 的轮转计数和延迟偏好彼此独立。

| 出站 | 数据报格式与部署条件 |
| --- | --- |
| SOCKS5 | 默认使用 RFC 1928 UDP ASSOCIATE。TCP 控制连接须保持打开，中继地址须与控制连接对端一致。丢弃带分片标志的报文。支持 UoT 的服务端可以通过已认证的 SOCKS5 CONNECT 承载 UDP。 |
| Shadowsocks 2017 和 2022 | 默认使用原生 UDP。启用 TCP 插件后，服务端须支持 UDP-over-TCP（UoT）。2022 版需使用[固定长度密钥](#shadowsocks-2022)。 |
| ShadowsocksR | 每个原生 UDP 报文使用独立 IV。`auth_aes128_md5` 和 `auth_aes128_sha1` 校验数据报。`origin` 和 `auth_sha1_v4` 的 UDP 路径没有认证，TCP 混淆也不保护 UDP。 |
| Snell | v3–v6 均在 TCP 上承载 UDP 记录，默认 v4。v6 两端须使用相同的 `mode`，可选 `default`、`unshaped`、`unsafe-raw`。`unsafe-raw` 承载明文。每条 TCP 隧道使用独立连接。 |
| VMess | 普通 UDP 和 PacketAddr 每包占用一个分块。空分块表示流结束，因此普通 UDP 拒绝空载荷。XUDP 帧可以跨分块传输，同一分块也可包含多帧。 |
| VLESS | 普通 UDP 使用两字节长度前缀。Vision 自动选择 XUDP，要求原始 TCP 上的 TLS 1.3 或 REALITY。`xtls-rprx-vision` 拒绝 UDP 443，`xtls-rprx-vision-udp443` 允许该端口。 |
| Trojan | 复用 TLS 流，每帧携带目标地址、长度、CRLF 和负载。分次到达的帧会保留到下一次读取。 |
| HTTP CONNECT 与 SOCKS4a | 需显式启用 UoT，并确认对端识别 UoT 目标域名。纯 SOCKS4 无法传递该域名。 |
| NaiveProxy | 使用普通 CONNECT，强制校验证书。`naive+https://` 使用 HTTP/2，`naive+quic://` 使用 HTTP/3。节点类型 `naive+quic` 导出为 `naive` 和 `quic: true`，需 `quic` 特性，拒绝冲突的 ALPN 或 `quic: false`。两种传输的 UDP 均需显式启用 UoT，数据报走有序流。`naive-core` 负责填充协商和增量解码。 |
| [数独](#数独) | UDP 走独立 TCP 隧道，每个数据报携带地址。一个关联可接收多个回包。 |
| AnyTLS | 在同一网络上可复用已认证的 TLS 会话，网络切换后旧会话失效。UDP 默认使用 UoT v2，域名请求需返回源 IP 时逐包携带地址。使用旧版封装可设置 `udp-over-tcp-version: 1`。关闭 UDP 时需移除版本字段。 |
| Mieru | 使用 v3、`username` 和 `password`。TCP 连接和 UDP 关联均以 TCP 为外层传输，支持[低熵记录](#mieru)。 |
| GOST Relay | `gost-relay` 对接 Relay v1，每条 UDP 流绑定一个目标。携带凭据时应启用 `tls: true`。Corduit 设置 `nodelay: true` 时会在拨号阶段等待确认，需要服务端立即发送状态。默认允许状态与首份应答一起到达，此时客户端可能已经发送数据。 |
| TUIC | 需 `tuic` 特性。v4 使用 `version: 4` 和 `token`，v5 使用 `version: 5`、`uuid` 和 `password`。省略版本时按凭据推断。`udp-relay-mode` 的 `native` 使用数据报，`quic` 使用流。仅支持 NewReno，不发送 0-RTT 数据。 |
| Hysteria | v1 的 TCP 和 UDP 需 `hysteria` 特性，上下行带宽按正整数 Mbps 填写。不支持 FakeTCP 和 WeChat 封装。两个版本均支持多回包和分片重组。 |
| Hysteria2 | 需 `hysteria2` 特性。HTTP/3 认证返回状态码 233 后，TCP 和 UDP 才能使用该连接。UDP 还要求协商 QUIC DATAGRAM，且最终响应须携带 `Hysteria-UDP: true`。 |
| ShadowTLS | 需 `shadowtls` 特性，支持 v1–v3，默认 v3。v2、v3 需要 `password`。`sni`、`server-name`、`tls-host` 三选一，最多填写 256 个不含端口的主机名，以逗号或分号分隔。`alpn` 使用逗号分隔的字符串。默认开启证书校验。UDP 需配置与对端一致的内层 Shadowsocks `ss-opts` 并启用 UoT。 |
| ShadowQUIC | 需 `quic` 特性。填写 `username`、`password` 和域名形式的 `sni` 或 `server-name`。使用 JLS v3、QUIC v1、`h3` 和 1-RTT。UDP 走 RFC 9221 数据报，负载上限为 1,150 字节。 |
| SSH | TCP 使用 `direct-tcpip`。[UDP](#ssh-udp)使用 OpenSSH 点对点隧道，需 `ip-tunnel` 特性。用 `host-key` 固定 Ed25519 主机公钥，接受 OpenSSH 公钥或 `SHA256:` 指纹。填写 `username`，再提供 `password` 或内联、未加密的 OpenSSH Ed25519 `private-key`。对端需支持 Curve25519、Ed25519 和 AES-128-GCM。 |
| OpenVPN | 需 `ip-tunnel` 特性。支持用户态 IPv4 或双栈 TUN、密钥方法 2、AES-GCM 和 `P_DATA_V2`，外层为 `proto: tcp` 或 `udp`。强制校验服务端证书。用户名和密码、`client-cert` 和 `client-key` 两组凭据可提供任一组或同时提供。`ca-cert` 替换系统信任根。[控制通道配置](#openvpn-控制通道) |

HTTP CONNECT、SOCKS4a、SOCKS5、Shadowsocks 和 Naive 节点可设置 `udp-over-tcp: true` 启用 UoT，默认使用 v2。若对端要求 v1，设置 `udp-over-tcp-version: 1`。v2 默认采用连接模式。Snell、XUDP、Trojan 或逐包寻址的 UoT 入口请求域名目标时，内核选择 v2 非连接模式，使回包能携带源地址。v1 始终逐包携带地址。底层流丢包可能阻塞后续数据报。支持 `udp` 开关的节点可通过 `udp: false` 关闭 UDP。

Naive 节点默认使用 HTTP/2。设置 `quic: true` 或 `alpn: [h3]` 选择 HTTP/3，同时填写时须一致。`extra-headers` 最多接受 32 个不重复的字段，计入每项 32 字节开销后总计不超过 8 KiB。认证、分帧和填充字段由客户端管理。HTTP/3 的每个 CONNECT 使用一条双向流，服务端可以在确认请求字节前返回拒绝状态。

`naive-core` 的 `Padding::encode_into` 返回已消费的载荷字节数和写入的线缆字节数。窗口过小时可能只写入部分记录头，调用方应先发送这部分字节，再传入尚未消费的载荷。`finish_write` 拒绝未完成的记录头。`Padding::receive_into` 返回已消费的线缆字节数和写入的载荷字节数。调用方保留未消费的后缀，收到 FIN 时调用 `finish_read`。若已取得完整的最后一个片段，可先用 `validate_fin` 检查记录边界，解码位置保持不变。

HTTP/2 在交付最后一个 DATA 帧的首字节前检查整帧。短读后，未读部分留在原帧中，直到读端取完或受流控阻塞的写端需要读取下一帧。HTTP/3 直接解码到调用方缓冲区，在 QUIC 流结束时检查记录完整性。两种传输遇到分帧错误都会终止，读取超时后可继续读取，关闭写端后仍可接收反向数据。

`certificate-public-key-sha256` 可固定代理服务器的叶子证书公钥。值为单个字符串或含 1 至 8 个不同字符串的数组。对 DER 格式的 SubjectPublicKeyInfo 计算 SHA-256，再用标准 Base64 编码，末尾的 `=` 可省略。轮换期间可同时填写新旧公钥摘要。分享链接的同名查询参数只接受一个摘要，建议把 `+` 编码成 `%2B`。

NaiveProxy 仍会校验证书链和服务器名称。启用固定后，缺少证书或所有摘要均不匹配时，连接会在发送 CONNECT 凭据前终止。HTTP/2 为每条固定公钥的连接使用独立的 TLS 票据缓存，HTTP/3 在发送 SETTINGS 前检查公钥。固定范围仅限叶子证书。导入时也支持 `server_port` 和嵌套的 `tls` 对象。该对象须设置 `enabled: true`，可选字段为 `insecure: false`、`server_name`、`alpn` 和 `certificate_public_key_sha256`。别名冲突或含未知 TLS 字段时导入失败。

每个 Shadowsocks 2017 出站实例为 TCP、原生 UDP 和 UoT 共用一个包含 32,768 条记录的盐值窗口。发送前登记本地盐值，对端盐值通过认证后才登记。重放不会延长记录寿命。出站实例被替换时重新建立窗口，与入站监听器的窗口相互独立。

对会返回 UDP 来源的单目标中继，Corduit 检查端口，将 IPv4 映射地址还原后比较 IP，并按 ASCII 大小写无关方式比较域名。域名目标允许中继返回解析得到的 IP。内核不在本地重复解析，因此无法独立验证该域名与 IP 的对应关系。IPv4 和 IPv6 的 UDP 负载上限分别为 65,507 和 65,527 字节。封装开销、路径 MTU 和具体传输协议可能进一步降低上限。

普通 `UdpReplySink` 回调收到原目标。XUDP、Trojan 与逐包寻址的 UoT 入口优先使用对端返回的 IP，缺失时可以保留域名。Snell 回包必须使用 IP。因此，处理 Snell 的域名请求时，自动组在发送前排除普通 UDP 模式的 VMess 与 VLESS、GOST Relay、CONNECT-UDP 和 ShadowQUIC。PacketAddr 对所有入口都要求 IP 目标。手动选择的节点不兼容时直接失败，不替换成员。若逐包寻址的对端只返回域名或省略地址，Snell 会丢弃该回复。

自定义出站应实现 `udp_submit`，只有能够返回经校验的源 IP 时才让 `accepts_udp_domain(true)` 返回真。默认适配器将空向量视为无回复。会话实现可直接投递零长度数据报。对于同一域名，Smart 分别记录要求源 IP 和允许使用域名的 UDP 选路结果。

可选接口 [`try_udp_submit`](../src/engine/outbound.rs) 只能复用已有映射，不能解析域名、拨号或等待套接字就绪。默认返回 `Ok(false)`，表示确认尚未提交，工作线程可继续调用 `udp_submit`。返回 `Ok(true)` 或 `Err` 时均结束本次尝试。提交成功不能保证对端已经收到数据。

Snell v4、v5 的 TCP 客户端可以先发送业务数据。服务端可能将隧道状态与首段下行数据合并发送。Corduit 在首次读取时校验状态，丢弃诊断文本，收到拒绝后终止该流，不重放业务数据。v4、v5 的 UDP 会等待服务端确认后才发送首个数据报。

## Tsubasa 与 Nowhere

`ip-tunnel` 特性包含原生 Tsubasa v2 出站。配置 `type: tsubasa`、`server`、`port`、`password`，并通过 `ip` 或 `ipv6` 指定至少一个隧道内地址。每台客户端应使用独立的主机地址，不带前缀长度。内层 `mtu` 默认 1280 字节，仅使用 IPv4 时可设为 576–1500，启用 IPv6 后可设为 1280–1500。在 `relay` 链中，Tsubasa 仅限首跳，下一跳须使用已配置地址族的单播 IP。

原生客户端以 X25519 交换密钥，并通过 AES-256-GCM 保护 UDP 承载的 IP 包。首次连接通过 Argon2id 派生密钥，进程内同时最多使用一个 64 MiB 派生工作区。各客户端应使用独立的高熵密码，两端时钟偏差应控制在 120 秒以内。

| 选项 | 默认值 | 行为 |
| --- | --- | --- |
| `post-quantum` | `false` | 启用后握手须完成 ML-KEM-768 交换，切换到混合流量密钥后才传送 IP 数据。 |
| `paths` | `1` | 同一会话支持 1 至 16 条 UDP 路径，各有独立源端口和重放窗口。路径在收到认证反馈后纳入调度，连续六秒未收到认证流量时退出数据调度。 |
| `obfuscation` | 关闭 | `random` 使用随机前缀，`tls` 使用 TLS 记录前缀，两种模式均增加 17 字节。内层报文由 AES-GCM 认证。对端启用 `-obfs`，使用 TLS 前缀回复时另设 `-obfs-prefix=tls`。 |
| `fec` | `false` | 每组最多八个 IP 源帧，组满或等待 25 ms 后发送一个修复帧。接收端保留四组，每组最多 128 个源帧。独立修复帧足够时，每组最多恢复八个缺失帧。官方对端启用 `-fec`。 |

原生客户端将外层 UDP 载荷限制在 1,200 字节以内，对端声明更小的上限时以对端为准。客户端按需拆分内层 IP 包，避开对端报告的丢包长度区间。每个会话每秒最多响应 32 个已认证的尺寸探测。重组队列最多保留 16 个未收齐的包，每个包最多保留 3 秒。对端连续 90 秒无响应时会话失效，下次拨号重新建立会话。

Tsubasa 流模式和其他外层传输通过 yamabiko 接入。接入 yamabiko 或 Nowhere 时，出站设置 `type: socks5`、`server: 127.0.0.1`、客户端监听 `port` 和 `udp: true`。认证、协议协商和重连由官方客户端负责。

- Tsubasa 313.05 使用 yamabiko 的 `mode = "proxy"`，将 `socks-listen` 绑定在回环地址。服务端 `tsubasa-tun` 启用 `-streams` 后可使用 TCP 流模式。[yamabiko 配置](https://github.com/AFK-in-RL/yamabiko/tree/v313.05) · [Tsubasa 313.05](https://github.com/AFK-in-RL/tsubasa/tree/v313.05)
- Nowhere 3.7.1 使用 Vector，把 `in` 绑定在回环地址。TLS 或 QUIC 与 Portal 配置对应，同时使用系统信任根或核验过的证书指纹。[Nowhere 配置](https://github.com/NodePassProject/Nowhere/blob/v3.7.1/docs/configuration.md)

Corduit 开启 TUN 时，可将官方客户端的远端传输地址以 IPv4 `/32` 或 IPv6 `/128` 加入 `tun.route-exclude-address`，经物理出口连接。Linux 互通测试使用 `morph=0` 的 Nowhere。[互通验收](Verification.zh-CN.md#tsubasa-与-nowhere-互通)

## VMess 与 VLESS 数据报编码

出站的 `packet-encoding` 可设为 `plain`、`packetaddr` 或 `xudp`。普通节点默认使用 `plain`，Vision 只允许 `xudp`。三种模式都按回包接收端和目标复用流。阻塞调用独立建流，只返回第一份应答。

PacketAddr 只接受 IPv4 或 IPv6 目标。需要远端解析域名时使用普通 UDP 或 XUDP。握手标记 `sp.packet-addr.v2fly.arpa:0` 不参与 DNS 解析。每包携带独立的 IP 地址和非零端口，IPv4 头占 7 字节，IPv6 头占 19 字节。使用 16 字节认证标签的 VMess 加密分块最多承载 65,500 字节的 IPv6 PacketAddr 载荷。

## 数独

`type: sudoku` 需要 `server`、`port` 和十六进制客户端 `key`，主私钥为 64 位十六进制字符，拆分私钥为 128 位。`aead` 可选 `chacha20-poly1305` 或 `aes-128-gcm`。`ascii` 和 `enable-pure-downlink` 应与对端一致。默认使用 `prefer_entropy` 和压缩下行，另支持 `prefer_ascii`、`up_ascii_down_entropy` 和 `up_entropy_down_ascii`。

`custom-table` 指定单个 X/P/V 布局，`custom-tables` 可列出 1 至 32 个布局，每条连接从中选择一个。自定义布局作用于熵模式方向。`padding-min`、`padding-max` 均为 0 至 100 的整数百分比。`udp: false` 关闭数据报。`sudoku-core` 提供依赖 `alloc` 的题库和编解码，网络客户端需要 `std`。

默认上行每字节发送四条线索。确认服务端能在握手时识别压缩上行后，可设置 `packed-uplink: true`，导入时也接受 `packed_uplink`。这是 Corduit 的独立选项，与 `enable-pure-downlink` 互不影响。`sudoku://` 分享链接的 `x` 字段只选择下行编码。握手失败后不会更换编码重试。

每条连接在指定区间内选定填充概率。经典模式在每道题前及每条线索前各有一次填充机会。压缩模式每三个字节编码为四个符号，即使填充率为 0%，记录前缀仍有强制填充。末组不足三个字节时追加对齐标记。上下行均使用压缩模式时，客户端无需生成节点的棋盘排列。

各平台的 `Table::new` 共用编译期生成的只读题库。`ClassicEncoder` 和 `PackedEncoder` 均提供 `capacity` 与 `encode_into`。每次写入使用新的随机种子，只发送返回长度内的字节。目标缓冲区小于 `capacity` 时保持原状。`Decoder::decode_into` 可直接写入调用方切片，经典线索传 `Some(&table)`，压缩分组传 `None`。返回的输入消耗量与输出长度分别计数。收到 EOF 时先处理剩余输入，包括末尾对齐标记，再用 `incomplete()` 检查是否存在残缺数据。

YAML 节点默认使用原始 TCP。设置 `http-mask: true` 或 `http-mask: {mode: legacy, path-root: edge_1}` 后，客户端会在 KIP 前发送一次 HTTP/1.1 请求头。可选的路径前缀仅接受单段，最多 255 个 ASCII 字母、数字、下划线或连字符。

`http-mask: {mode: ws}` 先在 `/ws` 完成 WebSocket 升级，再通过二进制帧传输 KIP。使用 WSS 时可配置 `http-mask: {mode: ws, tls: true, host: edge.example.org, path-root: edge_1}`。此时请求路径为 `/edge_1/ws`，Host、SNI 和证书校验使用 `edge.example.org`，TCP 仍拨入 `server`。若 `host` 含端口，则覆盖节点的 `port`。Host 头省略 WS 的默认端口 80 和 WSS 的默认端口 443。WSS 校验证书链和主机名，使用 TLS 1.2 或 1.3，ALPN 仅提供 HTTP/1.1，在代理链中仅限首跳。两种模式都通过 Authorization 头认证。

WebSocket Close 会结束双向传输。原始 TCP、legacy 和下列 HTTP 模式支持半关闭写端。HTTP 模式沿用 WebSocket 的 `host`、`tls` 和 `path-root` 设置。

| `http-mask.mode` | 传输方式 |
| --- | --- |
| `stream-one` | 通过单个 HTTP/1.1 POST 双向分块传输。中间代理必须能在请求结束前转发响应。 |
| `stream` | 分别发起会话授权、二进制上传和流式下载请求。 |
| `poll` | 上下行分别发起请求，载荷按行使用 Base64 编码。 |
| `auto` | KIP 握手前先尝试 `stream`，最多三秒。建链失败时在原超时预算内尝试 `poll`。TLS 验证失败直接终止。 |

分离会话的后续请求固定使用签发令牌的 IP，服务端须声明 `upload-seq`。每批上传最多尝试三次，重试沿用原序号和载荷。下行空闲结束后可重新发起 GET，只有完整的尾部字段 `X-Sudoku-Stream-EOF: 1` 表示远端已结束下行。回退不会重发 KIP 命令。分离会话及开启外层 TLS 的模式在代理链中仅限首跳。

`stream`、`poll` 和 `auto` 在明文连接中使用 HTTP/1.1。启用 `tls: true` 后，ALPN 同时提供 `h2` 和 `http/1.1`。每个 HTTP/2 会话独占一条经验证的 TLS 连接。下载 GET 和上传 POST 使用不同的流，服务端须允许至少两个并发流。客户端在同一线程上驱动两个方向，无需单独的下载线程。

HTTP/1.1 使用独立下载线程和上传连接。`multiplex: auto` 和 `on` 仅允许在节点、对端和网络代际相同时复用空闲连接，`off` 关闭连接池。每个节点最多保留八条空闲连接，有效期 30 秒。每进程最多同时运行 128 个 HTTP/1.1 下载线程和 32 个异步关闭任务。两个 HTTP 版本的每会话下载队列上限均为 512 KiB。

出口切换时，宿主可调用 `common::socket::transport::network_changed()`。内核更新 VPN 描述符或出口接口时也会发出通知，唤醒分离会话中阻塞的套接字读取和已满队列。旧会话停止交付缓存数据，禁止在新出口沿用旧令牌上传、重开下行、半关闭或发送清理请求。新会话须重新授权。

可导入 `sudoku://` 链接列表，或将链接作为 `proxies` 中的单个节点。链接省略 `hd` 和 `hm` 时默认使用 legacy 前导头，`hd: true` 选择原始 TCP。`hm` 选择 HTTP 模式，`ht` 控制 TLS，`hh` 指定 Host，`hy` 指定路径前缀，`hx` 控制连接复用。导入时忽略发布者的本地监听端口。链接含 Base64URL 编码的私钥凭据，请妥善保管完整链接。多个下行表共用 ASCII 上行时，客户端通过 KIP 握手发送上游定义的表标识。

## WireGuard 与 WARP

Warp2Clash 的 YAML 可以直接导入顶层节点列表，也可放进 `proxies` 数组。每个 `type: wireguard` 节点需提供已分配的私钥、对端公钥、服务器和端口。`ip` 指定 IPv4，`ipv6` 指定 IPv6。双栈节点的 MTU 至少为 1,280。需要 `reserved` 时，填写三个字节组成的数组或四字符 Base64 编码。该字段与 AmneziaWG 消息类型共用字节，不能与 `amnezia-wg-option` 同时设置。导入过程不会向 Cloudflare 注册设备。

启用 `remote-dns-resolve: true` 时，`dns` 需填写 1 至 8 个隧道内可达的 DNS 服务器 IP。内核校验事务和问题，失败时重试其他已配置的服务器，响应截断时改用 TCP。收到 NXDOMAIN 后终止解析。目标域名和 Relay 下一跳域名仅在隧道内解析。外层对端仍须在建隧道前可达。

## HTTP/2 与 REALITY

VMess、VLESS 和 Trojan 可设置 `network: h2` 或 `http2`，配合 `h2-opts` 使用。内联 `transport` 也接受 `type: http`。`host` 支持单个主机名或最多 32 个主机名，可附端口。`method` 默认为 `PUT`，`path` 必须以 `/` 开头，`headers` 用于附加请求头。HTTP/2 DATA 帧直接承载协议字节。普通 TLS 必须协商 `h2`。已通过身份验证的 REALITY 对端省略 ALPN 时，客户端等待 HTTP/2 SETTINGS 后才发送内层数据。显式 ALPN 冲突会终止连接。

未设置 `host` 和 Host 请求头时，HTTP/2 使用与 sing-box 一致的默认 `:authority` 值 `www.example.com`。服务端校验该字段时应显式配置 `host`。TLS SNI 单独设置。

VLESS 默认启用 TLS。未使用 Vision 的原始 TCP、WebSocket 和 HTTPUpgrade 可以设置 `tls: false`。REALITY 同时验证临时证书证明与 Ed25519 CertificateVerify 签名，即使开启 `skip-cert-verify: true` 也拒绝普通证书回退。

## HTTPUpgrade

VMess、VLESS 和 Trojan 出站可设置 `network: httpupgrade`，在 `httpupgrade-opts` 下填写 `host`、`path`、`headers`。握手要求 HTTP/1.1 和有效的 `101` 响应。切换后直接传输原始字节，保留与响应头同批到达的数据。需要 WebSocket 分帧时使用 `ws`。Vision 仅支持原始 TCP。

## AnyConnect CSTP

`ip-tunnel` 提供 `anyconnect` 出站，接受别名 `cstp`。宿主完成网关登录、SSO 和多因素认证后，将 `webvpn` Cookie 的原始值写入 `cookie`，省略 `webvpn=` 前缀。配置及导出副本均包含凭据，需按敏感数据保管。会话过期后由宿主更新凭据。

`server` 和 `port` 指定网关。通过 IP 拨号时，`sni` 或 `server-name` 指定证书名称及 HTTP 主机名。`ca-cert` 接受内联 PEM，补充系统信任根。证书验证通过后才发送 Cookie。`CONNECT /CSCOSSLC/tunnel` 要求最终状态码为 200，拒绝重定向和压缩。

`mtu` 默认 1400 字节，可配置 1280 至 16376，实际采用请求值和网关上限中的较小值。启用 IPv6 要求至少 1280 字节。同一条 CSTP v1 连接承载已分配地址族的 TCP 与 UDP。目标域名通过隧道向网关提供的 DNS 地址查询，截断后仍在隧道内转用 TCP。没有可用解析器时，未配置映射的域名请求失败。Relay 中仅允许首跳，下一跳须为单播 IP。

驱动响应对端存活探测（DPD），在空闲时主动探测网关并按协商间隔保活。收到终止帧、探测超时、网络切换或租期、会话、换钥中的最早非零期限到达时，关闭隧道。后续流量可凭仍有效的 Cookie 重新建连。内核不支持 DTLS、原连接换钥及向宿主系统安装网关路由。`cstp-core` 可在 `no_std` 目标上独立构建帧编解码器。

## GlobalProtect GPST

启用 `ip-tunnel`，填写 `type: globalprotect`、`server`、`port`、`username` 和 `authcookie`。导入时接受 `gpst`、`global-protect` 和 `globalconnect`，导出时统一为 `globalprotect`。`authcookie` 使用网关会话原始值，省略字段名，避免预先进行 URL 编码。宿主负责认证、会话更新及网关要求的主机信息报告（HIP）。导出副本包含凭据。

`POST /ssl-vpn/getconfig.esp` 可附加 `portal`、`domain` 和 `computer`。XML 上限为 256 KiB，拒绝重定向、DTD、非法地址和指向其他网关的隧道路径。第二条 TLS 连接使用相同的网关 IP 和端口，隧道查询串只携带 `user` 和 `authcookie`。两次握手均按 `sni`、`server-name` 或网关名校验证书。`ca-cert` 接受内联 PEM。`mtu` 默认 1400 字节，可配置 1280 至 16368，网关下发的非零上限更小时取较小值。

收到 `START_TUNNEL` 后，同一条 GPST 链路承载已分配地址族的 TCP 与 UDP。连续 10 秒未收到数据时发送探测，再过 10 秒无回应则关闭连接。`lifetime` 或 `timeout` 中最早的非零期限决定会话上限。内核不支持 ESP 和原连接换钥。`gpst-core` 提供 `no_std` 帧编解码器。IPv6 地址字段 `ip-address-v6` 和 `ipv6-address` 仅有本地测试对端验证。

GPST 与 CSTP 均按网关下发的 IP 路由检查新连接和隧道 DNS。排除路由优先。包含列表非空时，目标必须命中其中一项。DNS 会继续检查同一应答中的其他地址和已分配的另一地址族。内核不向操作系统安装路由，拒绝的目标不会改走直连。两种隧道在 Relay 中均限首跳，下一跳须为单播 IP。TLS 1.2 使用 ECDHE 和 AES-GCM，TLS 1.3 还支持 ChaCha20-Poly1305。

## SSTP

启用 `sstp`，填写 `server`、`port`、`username` 和 `password`。使用 IP 拨号时，可用 `sni` 指定证书名称。`ca-cert` 在系统信任根的基础上增加证书。客户端拒绝 `skip-cert-verify: true`，HTTP 握手要求最终状态码为 200。

`auth` 默认为 `mschapv2`，还可选择 `eap-mschapv2` 或 `pap`。服务端请求的认证方式必须与配置一致。PAP 在 TLS 隧道内直接传输密码，用户名和密码各限 255 字节。客户端通过 IPCP 协商 IPv4 地址。`local-address` 指定初始申请地址，服务端可以建议其他地址。`mtu` 范围为 576 至 4087 字节，默认 1400。实际发送上限还受对端接收能力限制。

`ipv6-address: link-local` 启用 IPv6CP，可访问隧道内的 IPv6 链路本地目标。访问可路由的 IPv6 目标时，填写服务端已为该 PPP 链路配置路由的静态全局或唯一本地单播地址。IPv6CP 协商链路本地接口标识，静态地址由配置提供。启用 IPv6 后，隧道 MTU 和双向协商的 MRU 均须至少为 1280 字节，IPCP 和 IPv6CP 均完成后才开始转发。PPP 控制状态机可通过 `sstp-core` 在 `no_std` 目标上编译。[RFC 5072](https://www.rfc-editor.org/rfc/rfc5072.html)

## OpenVPN 控制通道

使用客户端证书时需启用 TLS 1.3。仅使用用户名和密码时支持 TLS 1.2 或 1.3。ECDSA 客户端证书使用 P-256 时，选择基于 SHA-256 的 TLS 1.3 套件。使用 P-384 时，选择 `TLS_AES_256_GCM_SHA384`。这些套件用于控制连接，OpenVPN 独立协商数据通道算法。

服务端须分配 IPv4 地址。若同时推送 `ifconfig-ipv6`，同一会话可转发双栈 TCP 和 UDP，生效的隧道 MTU 至少为 1280 字节。只有发往已分配隧道地址的报文才会进入用户态协议栈。

控制通道保护方式必须与服务端一致。两种模式均使用 2048 位 OpenVPN Static key V1。可在本地配置中填写密钥文件路径或完整密钥块。订阅只能内嵌密钥块。含密钥的配置应按凭据保管，控制通道密钥与客户端证书私钥分开管理。

| 服务端设置 | Corduit 配置 |
| --- | --- |
| 仅 TLS | 省略 `tls-auth`、`tls-crypt`、`auth` 和 `key-direction`。 |
| `tls-auth` | 填写 `tls-auth`。`auth` 按服务端选择 `SHA1`（兼容默认值）、`SHA256`、`SHA384` 或 `SHA512`。服务端方向为 `0` 时，客户端设 `key-direction: 1`，反之设为 `0`。两端均不指定方向时省略此项。 |
| `tls-crypt` v1 | 只填写 `tls-crypt`。使用 AES-256-CTR 和 HMAC-SHA256，客户端和服务端的密钥方向固定。 |

静态密钥保护外层控制报文及确认报文。服务端证书校验和客户端认证仍为必需。发生换钥时当前隧道关闭，下一条流重新连接。暂不支持 `tls-crypt-v2`、强制 TLS-EKM、压缩或 OpenVPN 分片。内核不会在宿主机上安装服务端推送的路由。

## Shadowsocks 2022

`cipher` 选择下表中的算法。使用密码学安全的随机数生成器生成密钥，按标准 Base64 编码后填入 `password`，可省略末尾的 `=`。两端使用相同的算法和密钥，时钟偏差应在 30 秒以内。

| 算法 | 编码前字节数 | 出站 SIP023 |
| --- | ---: | --- |
| `2022-blake3-aes-128-gcm` | 16 | 支持 |
| `2022-blake3-aes-256-gcm` | 32 | 支持 |
| `2022-blake3-chacha20-poly1305` | 32 | 不支持 |

连接启用 SIP023 的 AES 服务端时，在 `password` 中按转发顺序填写身份密钥，最后填写用户密钥，各项用 `:` 分隔。最多支持八个身份密钥，每个密钥均须符合上表长度。Corduit 监听器只接受单个用户密钥。暂不支持 ChaCha8。

TCP 响应须通过请求盐值校验。监听器精确保存 61 秒内的请求盐值，上限为 32,768 项。全部占用时拒绝新握手。每个原生 UDP 会话独立记录 8,192 个包号。来自新地址的报文通过验证后更新回包地址，重放报文无法改变它。同一实例内，相同算法和密钥最多保留 1,024 个会话，空闲期限为 120 秒。客户端同时保留两个服务端会话以适应重启，旧会话静默 61 秒后可被新会话替换。

## 监听器与隔离

`shadowsocks`（`ss`）监听器使用一组 `password` 和 `cipher`。可选用[2022 版算法](#shadowsocks-2022)，或 2017 版的 `aes-128-gcm`、`aes-256-gcm` 和 `chacha20-ietf-poly1305`。通过认证后，可选的 `user` 用于匹配 `in-user` 规则。TCP 和原生 UDP 绑定同一端口。设置 `udp: false` 后不占用 UDP 端口，同时拒绝 UoT v1 和 v2。SIP003 插件仅供出站使用。

原生 UDP 使用 4 个工作线程。同一客户端始终交给同一线程，每个线程最多排队 16 个报文、维护 128 个客户端与目标地址的组合，空闲 90 秒后回收。同一实例中使用相同密码的 2017 版监听器共享最近 32,768 个已认证或本地生成的盐值，覆盖 TCP、原生 UDP 和 UoT。两个版本在保留凭据的重载中均延续重放记录。记录仅在实例内共享，最后一个持有者释放或进程重启后失效。

`snell` 入口使用原生 TCP 记录，每个监听器配置一个 `psk`。`version` 可选 3 至 6，默认 4。v4–v6 可指定 `client-id`，按字节精确匹配，最长 255 字节。v6 也接受 `user-key`。v3 要求该字段为空。`in-user` 规则使用监听器配置的 `user`。上游连接建立后才确认 TCP CONNECT。

每条 Snell UDP 记录携带一个目标，按包独立选路。v3–v5 单条记录最多 16,383 字节，v6 最多 65,535 字节，均含地址和封装字段。回复必须包含源 IP 和端口。域名目标应选用能返回实际 IP 的出站。设置 `udp: false` 可拒绝 UDP 关联。同一实例中使用相同 PSK 的 Snell 监听器共享最近 32,768 个盐值，保留密钥重载时延续原窗口。

SOCKS5 和混合入口为每条控制连接分配独立的 UDP 中继端口。即使客户端使用通配 IP，声明的非零源端口仍生效。源端口未知时，控制连接对端发来的首份合法报文确定客户端端点。每条关联的等待队列最多保存 256 帧，负载缓冲区总容量上限为 512 KiB。队列满时丢包。控制连接关闭后取消回包。

在 Windows 和 Unix 的直连模式下，若关联没有排队或执行中的任务，接收线程可通过已有的 IP 映射直接发送。映射必须同时匹配客户端、目标地址和当前网络代次。新建映射、域名解析和策略选路仍交给工作线程。非阻塞发送返回 `WouldBlock` 时可转入队列，发送结果不确定时不重放。切回规则模式后，即使映射仍在，也要逐包匹配规则。

SOCKS5 入口及混合端口的 SOCKS 分支也可通过 CONNECT 接收 UoT v1 和 v2，并先执行已配置的 SOCKS 认证。v2 连接模式按握手中的目标选路。v1 和 v2 非连接模式按各数据报的目标选路。路由规则可匹配配置中的监听标签、绑定端口和已认证用户。

`trojan`、`vless` 和 `gost-relay` 入口强制使用 TLS。在本地配置中填写 `listen`、`port`、`tag`、`cert-file` 和 `key-file`。Trojan 使用 `password`，VLESS 使用 `uuid`，GOST Relay 使用 `username` 和 `password`。多用户模式改用 `users` 数组，包含 1 至 256 项。每项填写 `name` 和协议所需的 `uuid` 或 `password`。名称和凭据均不得重复。GOST Relay 使用 `name` 登录。设置 `udp: false` 后仅接受 TCP。

VLESS 入口默认接受 TCP、长度分帧 UDP、PacketAddr 和 XUDP。PacketAddr 按每个数据报内的 IP 和端口独立选路。在监听器上设置 `flow: xtls-rprx-vision` 后，该端口的所有用户必须协商 TLS 1.3，并在请求中声明相同的流控模式。普通 VLESS 与 Vision 客户端应分端口接入。REALITY 仅用于出站。

对于 TCP，Vision 识别内层 TLS 1.3 握手后，可按方向独立切换到底层套接字。每个方向都要先处理完最后一个加密块和填充字节。Vision 的 UDP 只走 XUDP，始终由外层 TLS 保护。设置 `udp: false` 后也会拒绝 XUDP。

每条 TLS 连接最多并发承载 64 个 XUDP 会话，活跃的会话与目标地址组合合计不超过 64 个。`NEW` 创建独立会话。`KEEP` 指定的地址只对当前报文生效，省略地址时恢复该会话的初始目标。`END` 只关闭指定会话。复用会话号时重新建立映射，丢弃旧会话的迟到回复。

GOST Relay v1 接受经认证的 TCP CONNECT 和单目标 UDP，每帧以两字节大端长度开头。入口不支持 BIND、多路复用或匿名访问。

仅供本机使用时绑定回环地址。宿主进程只应有权读取自身的身份文件。载入外部完整配置前应审查服务和路由。订阅节点不能声明 tailnet 服务、指定本地 Tailscale 状态文件或引用本地证书路径。

## Linux 和 Android 透明 UDP

在本地配置中声明 `tproxy` 或 `redir`，可移植配置导入会拒绝透明入口。`tproxy` 默认绑定 TCP。设置 `udp: true` 后，入口在同一地址和端口绑定 UDP。宿主需要授予透明套接字权限，配置策略路由和 Netfilter，并排除代理自身流量。使用通配地址时应为监听器保留独立端口。REDIRECT 仅支持 TCP。

内核从 IPv4 或 IPv6 控制消息中读取原始目标。报文截断、目标缺失或冲突、组播、受限广播和 IPv6 链路本地流量都会被丢弃。每个客户端与目标地址组合独立接收回复。回包以原始目标地址和端口为源，不复制 DSCP。每个监听器有 4 个队列，每队列最多保留 16 个报文和 128 个活跃组合，空闲 90 秒后回收。

## 免 root 的 tailnet 服务

在本地 `tailscale` 控制面节点中配置 `mesh-inbound`，并为节点准备独立的注册身份。原生 Rust 节点通过用户态 IP 栈完成映射，无需引入 Go `tsnet`、创建系统隧道设备或修改系统路由。

```yaml
mesh-inbound:
  - network: tcp
    port: 443
    target: "127.0.0.1:8443"
  - network: udp
    port: 5353
    target: "[::1]:5353"
```

`port` 是节点 tailnet 地址上的端口。`target` 必须是本机回环 IP 和非零端口。允许 1 至 64 条映射，协议和端口的组合必须唯一。静态 WireGuard 对端模式不能发布服务。控制面优先使用 HTTPS，HTTP 必须固定控制面公钥。

服务线程在配置生效后才开始连接控制面。内核启动成功后，仍需核对注册结果、网络映射、对端身份、访问策略和本地服务。只有通过身份校验且符合当前 ACL 的流量才能转发。每个地址族最多保留 128 个会话。策略变更可能关闭已有流。暂不接收 IP 分片或带扩展头的 IPv6 报文。Android 全设备流量接管仍需宿主取得 VPN 授权。

## Mieru

`protocol: tcp` 使用 Mieru v3 的独立会话和加密记录。`low-entropy-mode` 只控制发送，接收端根据已认证的记录头识别模式。对端可采用不同的位宽或旋转设置。`mieru-core` 提供 `no_std` 的 TCP 密钥派生和低熵编解码，桌面出站直接使用这套实现。

外层 UDP 使用 Mieru 自身的可靠传输。v3.41.0 的 UDP 加密格式复用 AEAD nonce，Corduit 在配置校验时拒绝 `protocol: udp`。`udp: true` 可通过 TCP 外层承载 UDP 关联。[官方线格式](https://github.com/enfein/mieru/blob/v3.41.0/docs/protocol.md)

## SSH UDP

设置 `udp: true`，并通过 `udp-tunnel-ipv4` 或 `udp-tunnel-ipv6` 填写服务端预分配的客户端 IP，也可同时配置双栈。固定服务端设备时填写 `udp-tunnel-unit`，省略则由服务端分配。`udp-tunnel-mtu` 默认为 1400，上限为 9000。仅 IPv4 时下限为 576，启用 IPv6 时为 1280。两端 MTU 应一致。

服务端须设置 `PermitTunnel point-to-point`、启用对应 TUN 设备并配置客户端地址的回程路由。在 Linux 上，SSH 用户须能打开 `/dev/net/tun` 并使用分配的 TUN 设备。访问服务端之外的目标时，还需配置服务端转发。Corduit 通过配置的解析器解析 UDP 目标，使用用户态 IP 栈，本机无需 TUN 设备。[OpenSSH 隧道扩展](https://github.com/openssh/openssh-portable/blob/V_10_2_P1/PROTOCOL#L224-L280)

## 故障切换与多跳代理

`fallback`、`url-test` 和 `smart` 可在移交客户端流之前，针对暂时性 TCP 拨号错误重选成员。嵌套组共享最多 5 次尝试和 5 秒的重试窗口，已发起的握手按各自的超时处理。取消、明确拒绝和认证失败会终止选择。手动选择和亲和策略保留选定成员。数据流移交中继后不重放业务数据。

嵌套组共享已尝试的节点名。自动子组因暂时性拨号错误耗尽可用节点时，父组可接回尚未读写的客户端流，继续尝试剩余成员。手动选择指向已失败的节点时，连接返回上一次拨号错误。TLS 身份校验失败、认证失败和明确拒绝会终止整条路径的重试。

HTTP/1.x CONNECT 接受最终的 2xx 响应。临时响应和最终响应头共用 16 KiB 上限和同一截止时间。101 仅用于协商过的协议升级。401 和 407 表示认证失败。其他 4xx、SOCKS4 状态码 91、AnyTLS 告警和带拒绝信息的 SYNACK 都会终止重选。HTTP 5xx 可在剩余拨号预算内触发重试。OpenVPN 和 SSTP 收到凭据拒绝或证书验证失败后会停止尝试其余解析地址。这些拒绝不影响健康评分。

切换网络后，原有的 QUIC 套接字和 UDP 关联失效，等待中的请求可能失败。下一次提交会使用新网络。内核丢弃迟到的回包，已提交的数据不会自动重发。

订阅刷新会复用解析后配置完全相同的节点及其探测结果。同名节点更换地址或凭据后，内核清除该节点的健康记录。成员增删、重排和同名替换都会重建受影响的组及其祖先组，重置这些组的 Smart 样本、退避时间和 UDP 绑定。无关的组保留状态。手动选择的名称仍在组内时，选择继续生效。

Smart 分别记录 TCP 拨号耗时和 TLS ClientHello 到 ServerHello 的首响应耗时。每个方向最多检查前 6 字节。单个站点变慢只影响该目标后续的 TCP 选路。60 秒内两个不同主机在同一阶段变慢，才会影响其他目标的评分。每组最多保留 2,048 条记录，最长保留一小时，切换网络后失效。已建立的连接和 UDP 选路不受影响。

`relay` 按顺序协商 2 至 8 个不同的静态 TCP 节点。内核仅在本地拨入首跳，后续握手均沿已建链路进行。任一跳失败即终止整条链。连接 GOST 服务端应使用 `gost-relay`。

转发 UDP 时，须在支持 UoT 的明文 HTTP CONNECT、SOCKS4a、SOCKS5 或无插件 Shadowsocks 末跳设置 `udp-over-tcp: true`。默认使用 v2，旧版末跳可设置 `udp-over-tcp-version: 1`。UoT 流经过整条链，关联与单独使用末跳及其他链路的关联隔离。组内 `disable-udp: true` 可关闭数据报转发。替换任意一跳都会使受影响的关联失效。

| 位置 | 支持的协议 |
| --- | --- |
| 任意跳 | SOCKS5、SOCKS4a、明文 HTTP CONNECT、未启用 TLS 的 GOST Relay、使用原始 TCP、legacy HTTP、WS 或明文 `stream-one` 的数独、Mieru、Snell v3 至 v6、ShadowsocksR、无插件的 Shadowsocks 2017 或 2022 |
| 仅首跳 | HTTPS 代理、NaiveProxy、使用外层 TLS 或分离会话的数独、AnyTLS、配置 `ss-opts` 的 ShadowTLS、启用 TLS 的 GOST Relay、SSH、VMess、VLESS、Trojan、ShadowQUIC、TUIC、Hysteria v1/v2、WireGuard、OpenVPN、AnyConnect、GlobalProtect、SSTP、IKEv2、Tsubasa 和 CONNECT-IP |

SSH 要求第二跳主机名使用 ASCII。IP 隧道要求兼容的单播地址和非零端口。OpenVPN 在拨号内层 TCP 前核对隧道已协商的地址族。SSTP 支持 IPv4 及 `ipv6-address` 配置允许的 IPv6 目标。Tsubasa 要求第二跳地址族与已配置的内层地址匹配，且对端地址不得与本机隧道地址相同。这些隧道均在建立 VPN 或查询本地 DNS 前拒绝第二跳域名。
