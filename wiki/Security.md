# 安全（Security）

Corduit 同时做**依赖图审计**与**源码加固**。

## 依赖面

- NextJson 0.1.6 原生解析 JSON、TOML 和 YAML。YAML 键在构树前按出现顺序隔离，解码后按原始语义判重，防止同名键被覆盖。RustBinary 0.1.10 用于 `.rbin` 配置、二进制 C ABI 和 RecurseX 快照。
- `cargo tree --locked --all-features --edges normal,build --target <目标三元组>` 列出指定平台的运行和构建依赖。锁文件还包含开发依赖与其他平台的包。RecurseX 的 DNSSEC 使用 `ring`，标准库构建需配备目标 C 工具链。`scripts/check_dependency_policy.py` 检查 Serde 系列包、本地依赖、源码属性和仓库内的第三方源码分发目录。
- 严格配置导入限制输入为 16 MiB。文件读取最多接收上限加一个字节。YAML 只允许单文档，最多 48 层和 524,288 个解析事件。保存锚点和展开别名共享额外的 524,288 个节点及 16 MiB 文本预算，展开后仍受深度限制。`<<` 只接受单个映射别名。递归引用、标签、非标量键和重复键会被拒绝。JSON 按解码后的键名判重。
- `ImportedConfig` 的调试输出仅包含计数。YAML 与 `.rbin` 导出均含明文凭据和订阅地址，应按敏感配置保管。离线校验不访问上游或本地数据库，资源可用性需在部署环境中验证。
- 节点订阅最多 16 MiB，规则文本最多 32 MiB。规则文件、下载响应与解压载荷分别受 64 MiB 上限约束。下载完成后先构造节点或编译规则，成功后才替换缓存。
- Linux、macOS 和 BSD 使用 `fastun` 创建和配置 TUN。Android 使用系统 VPN 描述符。[Apple Packet Tunnel](Apple-Packet-Tunnel.md) 通过公开的 `NEPacketTunnelFlow` 接口传递原始 IP 包，配置凭据通过共享 Keychain 的持久引用读取。
- RustSec 工作流检查内核、`fuzz` 和三个 WASM 工程（`profile-policy`、`response-filter`、`traffic-panel`）的 `Cargo.lock`，并启用 `--deny warnings`。结果取决于扫描时的公告库，不能排除未披露问题或应用逻辑缺陷。
- [WASM 与 WebDAV](Profile-Workflows.zh-CN.md) 的信任边界不同。配置转换模块能读取节点凭据和完整规则。仅为受控代码提供 `apply_trusted` 的宿主导入。WebDAV 备份包含明文配置，覆盖时须使用同一资源的强 ETag。

## DNS 信任边界

- `dns.dnssec` 启用本地签名链验证。自定义 DS 替换默认信任锚。上游 AD 位不构成有效证明。静态映射、Fake-IP 和 TUN 重建的地址应答均不声明 DNSSEC 验证状态。
- MASQUE 对代理执行 TLS 身份校验。代理可以读取 UDP 载荷，目标 DNS 可见查询内容。需要所有分域查询均经隧道时，应逐组配置 MASQUE，并检查引导解析和未拦截的 DNS 流量。
- 快照未加密。配置时使用进程独占的私有目录，并保护其父目录。Unix 下拒绝符号链接、硬链接数异常、归属错误或对组及其他用户开放的快照。Windows 下应通过 ACL 限制访问。缓存文件名中的 SHA-256 用于区分解析策略，不提供内容认证。
- `strict-route` 要求启用时存在双栈物理默认出口。网络切换后需重新建立出口与 DNS 快照。需要在隧道关闭时阻断流量的宿主应另行部署系统防火墙策略。

## 订阅与驱动下载

Courierust 1.1.4 处理 HTTP 下载、常规 TLS 和 gRPC 的 protobuf、元数据及状态码。需要指定 DNS 时，内核先通过当前出口拨号，再把套接字交给 Courierust 的 HTTP/1.1 连接，保留域名、Host 和 TLS 证书校验。重定向链共用截止时间，最多跟随 8 次跳转，拒绝 URL 凭据和 HTTPS 到 HTTP 的降级。常规 TLS 连接器按当前 Unix 秒刷新证书验证时间，系统时钟回拨也会刷新。TLS 入站由 Courierust 处理重试握手与 ClientHello 分片，Vision 在切换到直接转发前按记录限制读取范围。Xray 增量分帧、REALITY 和特定 ClientHello 扩展仍由协议实现处理。

Windows 自动下载仅接受固定的 Wintun 0.14.1 官方归档，上限为 8 MiB。内核在内存中核对整个 ZIP 的 SHA-256，再使用 Courierust 解压目标架构对应的固定 DEFLATE 字节段，复核 DLL 长度和 SHA-256，最后以不覆盖已有文件的方式发布。升级时须同时更新 URL、归档摘要和四种架构的字节范围、长度与摘要。可将 `CORDUIT_WINTUN_ARCHIVE` 指向官方 ZIP 后执行 `cargo test --locked --all-features --lib verified_wintun_members -- --ignored` 验证归档。

## 监听器和组网服务

[系统根证书](../src/common/roots.rs)按进程加载一次，系统更新信任列表后应重启相关进程。Windows 枚举 `ROOT`，Unix 读取系统 PEM 包。Android 优先读取 Conscrypt APEX，仅在目录不存在时才使用旧系统目录。HarmonyOS 采用 [OpenHarmony 网络栈的系统目录](https://github.com/openharmony/communication_netstack/blob/master/frameworks/native/tls_socket/include/tls_utils.h) `/etc/security/certificates`。移动端不扫描用户安装的 CA 目录。系统信任库不可读时，依赖该库的证书验证会失败。

将本地配置、可移植配置和远程节点订阅分开管理。外部节点不得指定本地 Tailscale 状态文件、证书路径、OpenVPN 控制密钥路径或 `mesh-inbound` 映射。OpenVPN 的 `tls-auth` 和 `tls-crypt` v1 保护外层控制报文。两者都不能替代服务端证书校验与客户端认证。内嵌密钥的订阅也需要按凭据保管。

Trojan、VLESS 和 GOST Relay 入口均要求 TLS 和协议认证。仅向服务运行账户授予必要的证书与私钥读取权限。GOST Relay 出站使用普通 TCP 时会明文传送用户名和密码，跨越不可信网络时应启用 `tls: true` 并校验对端身份。SSH 转发必须固定服务端 Ed25519 主机公钥。

Shadowsocks 2017 监听器应使用单独生成的高熵密码。同一实例内，相同密码对应的 TCP、UDP 和 UoT 路径共享 32,768 项盐值记录。接收端只登记通过认证的盐值，同时登记本地响应盐值以拒绝反射。连续保留凭据的重载和失败回滚会保留记录。窗口淘汰、全部持有者释放或进程重启后，较早报文可能再次通过检查。不同实例之间不共享记录。

[Shadowsocks 2022](Transports.zh-CN.md#shadowsocks-2022) 使用随机生成的固定长度密钥。请为不同访问权限的监听器分配不同密钥，并保持两端时钟同步。时间偏差超过 30 秒时拒绝新握手和 UDP 报文。同一实例内，同算法、同密钥的监听器共享 TCP 请求盐值和 UDP 会话，包括补齐或省略 Base64 末尾 `=` 的配置。TCP 盐值保留 61 秒，达到 32,768 项上限时拒绝新握手。UDP 每个会话单独校验包号，只有通过认证、地址和重放检查的报文才能更新回包地址。重放记录不写入磁盘，进程重启会清空记录。

Smart 仅用每个方向的前 6 字节识别 TLS 首响应，不解密连接。该信号用于后续选路，不能判定服务器身份或握手是否最终成功。

自带 TLS 1.3 和 QUIC 出站共用证书用途与名称校验。叶证书声明 EKU 时须允许服务端认证，声明 Key Usage 时须允许数字签名。校验使用签名覆盖的证书字段区分省略的扩展和空扩展，并拒绝重复的用途扩展。常规 TLS 连接器使用 Courierust 的服务端证书校验。

仓库中的 `client_auth_cert.der` 由测试 CA 签发，只允许客户端认证。OpenSSL 对同一张证书执行 `verify -purpose sslserver` 返回错误 26，`verify -purpose sslclient` 通过。`cargo test --locked --all-features rejects_a_trusted_client_auth_only_certificate` 验证 Corduit 的两条出站路径均拒绝该证书。

IKEv2 证书认证要求配置的网关身份、签名覆盖的 `IDr` 和叶证书 SAN 一致。配置 CA 后，网关身份取 `server-id`，缺省时取 `server`。DNS 名按不区分大小写的精确 SAN 匹配，IP 地址使用对应的 IP SAN。旧实现的风险前提是对方持有配置 CA 签发的证书及其对应私钥。

自带 QUIC 客户端在已认证的固定路径上响应 `PATH_CHALLENGE`，并将应答数据报填充到 1,200 字节。它接受对端连接 ID 轮换，核对近期使用的当前连接 ID 对应的无状态重置令牌。网络接口或代理路径变更后由上层重连。[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)

[端口映射](Transports.zh-CN.md)会将原本仅监听回环地址的服务提供给获授权的 tailnet 对端。本机服务看到的连接来自回环地址，不能据此推断远端身份。应同时限制 tailnet ACL 和应用权限，尤其要检查依赖本机来源免认证的管理端口。停用映射时，确认新连接被拒绝并核查原有会话是否已关闭。

## 远程控制面

| 面 | 边界 | 鉴权 |
|---|---|---|
| FFI（C ABI） | 仅同进程可调 | 进程身份 |
| HTTP RPC | 回环地址 | `Authorization: Bearer <token>`，`GET /health` 无需认证 |
| WebSocket RPC | 回环地址 | `?token=<token>`，禁止在日志中记录完整 URL |
| 外部 REST 控制器 | 按配置绑定 | 所有地址要求显式密钥。每次实际请求携带 `Authorization: Bearer <secret>` |
| 入站代理（HTTP/SOCKS5） | 按配置绑定 | 可选 `authentication`（覆盖 HTTP 请求/CONNECT、SOCKS5 TCP/UDP，以及 TUN 栈自己的 SOCKS5 客户端） |

`api::start_rpc_server` 使用 `127.0.0.1`。令牌缺失或为空时，服务生成 256 位随机值。底层 `RpcServer::bind` 接受 IPv4 或 IPv6 回环地址，拒绝空令牌。`get_rpc_server_status` 只返回 `running`、`addr` 和 `token_set`。需要让客户端连接时，由宿主生成随机令牌，通过私有通道传给客户端。

- 跨源策略允许浏览器访问本地服务。保护令牌，并限制对订阅日志、连接信息和配置内容的访问。
- Android、Apple 和 HarmonyOS 的原始 VPN 描述符及 socket 保护开关只接受进程内 C ABI 调用，HTTP 和 WebSocket 控制面会拒绝这些方法。文件描述符是进程本地能力，不能作为网页 RPC 参数传递。

## 边界加固（对照 CWE）

| 项 | 状态 |
|---|---|
| CWE-78 命令注入 | Windows 通过 IP Helper 按接口标识配置地址、路由、MTU、跃点数与 DNS。刷新缓存时直接调用系统目录下的 `ipconfig.exe`，参数固定。 |
| CWE-74 URL 注入 | `Url::parse` 统一拒绝全部原始控制字节（CR/LF/NUL 等）：`path()` 会被拼进多处探测请求行（`GET {path} HTTP/1.1`），此前任何一处都可能被 CRLF 注入头；现在一类问题在解析器一层关掉 |
| CWE-190 整数截断 | SOCKS5 凭据按 RFC 1929 校验长度；WebSocket 帧长与分片上限由 `courierust_ws` 会话强制（≤16 MiB） |
| CWE-345 伪装升级 | 出站 WebSocket 握手校验 `Sec-WebSocket-Accept`（`base64(SHA-1(key‖GUID))`），不匹配即硬失败，绝不“告警后继续” |
| CWE-93 头注入 | 所有"把名字拼进文本行"的边界共用同一条判定（`common::text::has_line_breaking_byte`）：出站 WS 握手头（token 名称、值中不得含 CR/LF 或 NUL，保留头不允许被配置覆盖）、Snell obfs 与 SIP003 simple-obfs 的伪造请求（host/uri/method 校验，host 长度上限保证 `ClientHello` 的 16 位长度字段不溢出）、SSR 的 `obfs-host`、SOCKS5 入站的域名（CR/LF/NUL/空白直接拒绝并回失败应答） |
| CWE-295 TLS 校验 | `skip_cert_verify` 默认关；只有显式配置才绕过；默认用系统根证书；QUIC 出站（TUIC/Hysteria/Hysteria2）在装 1-RTT 密钥前要求证书链**且**通过验证的 `CertificateVerify`，仓库内 TLS 1.3 客户端同样强制 |
| CWE-345 DNS 应答 | RecurseX 校验上游响应，物理 DNS 的 UDP 截断应答向同一端点重试 TCP。切换物理网络后丢弃旧快照的迟到结果。仅配置分域上游时，未命中策略的查询不会发往根服务器。 |
| CWE-532 DNS 上游日志 | 上游地址解析错误和引导解析告警按字段和下标定位，省略 DoH 路径、查询参数和原始地址。`Upstream` 的 `Debug` 仅显示协议和端口。`Display`、`render`、配置导出和 `get_dns_config` 仍包含完整地址，分享前须移除凭据。 |
| CWE-400 资源耗尽 | RecurseX 校验 DNS 压缩指针和报文边界。MMDB 读取检查偏移与长度。HTTP 响应体最大 64 MiB，RPC 请求体和 WebSocket 消息最大 16 MiB。重定向最多 8 次。DIRECT 和 Shadowsocks 的 UDP 会话并发上限为 1,024，QUIC 流表最多 1,024 条，datagram 队列最多 64 条。Hysteria2 和 TUIC 分片重组上限为 4 MiB、64 条。 |
| CWE-306 缺少鉴权 | RPC 和外部 REST 控制器要求凭据 |
| CWE-502 反序列化 | FFI 请求上限为 64 MiB。FFI、RPC 和外部控制器拒绝请求对象中的重复键，包括嵌套对象。JSON 解码限制为 128 层，RustBinary 另有限制集合大小和嵌套深度的检查，并拒绝尾随字节 |
| 开放代理 | SOCKS5 UDP ASSOCIATE 仅中继来自关联客户端 IP 和端口的数据报 |
| panic 安全 | FFI 调用在请求解码、分发与响应编码阶段捕获可展开的 panic |

## 原生边界

- Panic 与回滚。Windows 的证书引用、证书存储、进程句柄及 DNS 字符串由所有权守卫释放。路由管理器在系统调用前预留回滚记录，只登记确认成功的操作。C ABI 和 TCP 转发边界捕获可展开的 panic。释放自定义 panic 载荷时也在边界内捕获析构异常。
- 调用方契约。C ABI 验证空指针、长度上限、编码和命名字段。宿主负责缓冲区的有效性及回调的生存期，并用配对函数释放原始响应。轮询接口只把调用方返回的描述符作为系统调用的整数参数。硬件密码路径用固定数组和特性检测约束指令调用。[C ABI 约定](FFI-API.md)
- 系统边界。读取 Windows IP Helper 数据时检查对齐、记录长度、遍历上限和地址族。Unix VPN 通过系统复制描述符后接管其副本。Linux 报文接收先检查截断标记及返回长度，再读取控制消息。[FORGE Lab 审计参考](https://microsoft.github.io/forge-lab/posts/rust-std-memory-safety/)

## 加密实现

- AEAD 标签校验、GHASH、X25519 全部避免数据相关分支/索引；AES 轮函数在有 AES-NI（x86/x86_64）或 ARMv8 AES 指令（aarch64）的 CPU 上按运行时检测走硬件指令（不碰查表），软件回退是经典固定表实现（无数据相关分支；表按数据索引，属无可硬件支持的通用可移植 AES 的固有取舍）；GHASH 的域乘法同样按运行时检测走 PCLMULQDQ（x86/x86_64）/ PMULL（aarch64）（3 次 carry-less 乘法 + 移位约简），软件回退为无分支掩码实现，两条路径由逐位对拍的一致性测试钉死；
- MAC 比较用常数时间；
- 哈希/加密原语在仓库内实现（熵源 `getrandom` 除外）；文本编解码中的 base64 复用
  `courierust_crypto::base64`，全工作区只有一份实现，不做第二遍；
- MD5/SHA-1 仅用于协议兼容（SS/VMess 派生），不用于抗碰撞场景。

## 给使用者的提醒

1. RPC token 属于敏感信息，别写进前端仓库/日志；
2. `allow_lan` 或把入站 `bind_address` 设成 `0.0.0.0` 会暴露代理给局域网——按需开启；
3. `skip-cert-verify` 只在你信任的节点上开；
4. 规则文件/订阅走 HTTPS 拉取（`HttpClient` 默认校验证书）。

---

## 规则集投毒：能做什么、不能做什么

规则集的接口仅接受规则数据。解码、索引和匹配会消耗内存与 CPU，已加载的规则可以改变路由决策。

| 攻击面 | 现在被什么挡住 |
|---|---|
| 解压炸弹（几 KB 索取几百 MB） | 规则集解压后硬上限 **64 MiB**；zstd 解码器另加**放大比例上限**（输入长度 × 128，外加 1 MiB 的底），所以小文件拿不到与自身体量不符的输出 |
| 海量条目耗尽内存或索引时间 | 单份规则集条目上限 **2,097,152**；二进制解码器读到 `count` 就核对，不等分配；Geo 分类同受此限 |
| 正则表达式耗尽编译资源 | 单份规则集最多 **4096** 条表达式，每条编译后大小上限 **1 MiB**（`size_limit` 显式设定，不用默认值）；Geo 分类里的表达式同样受约束 |
| 关键词拖慢每条连接 | `DOMAIN-KEYWORD` 是逐条子串扫描，因此上限 **65,536** 条关键词，超出直接拒绝 |
| 结构不一致（截断、计数与剩余字节矛盾、位流未精确耗尽、FSE/Huffman 表不完整） | 一律硬错误；不存在「解出一半」的规则集，因为半份规则集比一份坏规则集更难发现 |
| 路由投毒（把流量导向错误出口或 REJECT） | 这本来就是规则集的职责，格式校验无法区分「恶意」与「正常」；边界因此在**信任**上，见下 |

规则来源属于部署的信任边界。`type: file` 应使用受部署方控制的路径，远程来源宜固定版本或校验内容指纹。严格配置导入要求 HTTP 类型的规则提供器使用 HTTPS。解码和匹配上限约束资源消耗，规则内容仍决定流量如何转发。
