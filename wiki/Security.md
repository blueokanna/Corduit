# 安全（Security）

Corduit 同时做**依赖图审计**与**源码级加固**。

## 依赖面

- NextJson 0.1.6 原生解析 JSON、TOML 和 YAML。YAML 键在构树前按出现顺序隔离，解码后按原始语义判重，防止同名键被覆盖。RustBinary 0.1.10 用于 `.rbin` 配置、二进制 C ABI 和 RecurseX 快照。
- `cargo tree --locked --all-features --edges normal,build` 按包名和版本去重，包含 Corduit，Windows x64 MSVC 为 81 个包，Linux x64 GNU 为 61 个。`Cargo.lock` 含开发依赖及其他平台，共 148 个包。RecurseX 的 DNSSEC 使用 `ring`，标准库构建需配备目标 C 工具链。`scripts/check_dependency_policy.py` 检查 Serde 系列包、本地依赖、源码属性和仓库内的第三方源码分发目录。
- 严格配置导入限制输入为 16 MiB。文件读取最多接收上限加一个字节。YAML 只允许单文档，最多 48 层和 524,288 个解析事件。保存锚点和展开别名共享额外的 524,288 个节点及 16 MiB 文本预算，展开后仍受深度限制。`<<` 只接受单个映射别名。递归引用、标签、非标量键和重复键会被拒绝。JSON 按解码后的键名判重。
- `ImportedConfig` 的调试输出仅包含计数。YAML 与 `.rbin` 导出均含明文凭据和订阅地址，应按敏感配置保管。离线校验不访问上游或本地数据库，资源可用性需在部署环境中验证。
- 节点订阅最多 16 MiB，规则文本最多 32 MiB。规则文件、下载响应与解压载荷分别受 64 MiB 上限约束。下载完成后先构造节点或编译规则，成功后才替换缓存。
- Linux、macOS 和 BSD 使用 `fastun` 创建和配置 TUN。Android 使用系统 VPN 描述符。[Apple Packet Tunnel](Apple-Packet-Tunnel.md) 通过公开的 `NEPacketTunnelFlow` 接口传递原始 IP 包，配置凭据通过共享 Keychain 的持久引用读取。
- RustSec 使用 `cargo audit --file Cargo.lock --deny warnings` 扫描全部锁定依赖。公告匹配或版本撤回会使安全工作流失败。

## DNS 信任边界

- `dns.dnssec` 启用本地签名链验证。自定义 DS 替换默认信任锚。上游 AD 位不构成有效证明。静态映射、Fake-IP 和 TUN 重建的地址应答均不声明 DNSSEC 验证状态。
- MASQUE 对代理执行 TLS 身份校验。代理可以读取 UDP 载荷，目标 DNS 可见查询内容。需要所有分域查询均经隧道时，应逐组配置 MASQUE，并检查引导解析和未拦截的 DNS 流量。
- 快照未加密。配置时使用进程独占的私有目录，并保护其父目录。Unix 下拒绝符号链接、硬链接数异常、归属错误或对组及其他用户开放的快照。Windows 下应通过 ACL 限制访问。缓存文件名中的 SHA-256 用于区分解析策略，不提供内容认证。
- `strict-route` 要求启用时存在双栈物理默认出口。网络切换后需重新建立出口与 DNS 快照。需要在隧道关闭时阻断流量的宿主应另行部署系统防火墙策略。

## 订阅与驱动下载

Courierust 1.1.3 处理 HTTP 下载、常规 TLS 和 gRPC 的 protobuf、元数据及状态码。需要指定 DNS 时，内核先通过当前出口拨号，再把套接字交给 Courierust 的 HTTP/1.1 连接，保留域名、Host 和 TLS 证书校验。重定向链共用截止时间，最多跟随 8 次跳转，拒绝 URL 凭据和 HTTPS 到 HTTP 的降级。常规 TLS 连接器按当前 Unix 秒刷新验证时间，系统时钟回拨也会刷新。Xray 增量分帧、REALITY 和特定 ClientHello 扩展仍由协议实现处理。

Windows 自动下载仅接受固定的 Wintun 0.14.1 官方归档，上限为 8 MiB。内核在内存中核对整个 ZIP 的 SHA-256，再使用 Courierust 解压目标架构对应的固定 DEFLATE 字节段，复核 DLL 长度和 SHA-256，最后以不覆盖已有文件的方式发布。升级时须同时更新 URL、归档摘要和四种架构的字节范围、长度与摘要。可将 `CORDUIT_WINTUN_ARCHIVE` 指向官方 ZIP 后执行 `cargo test --locked --all-features --lib verified_wintun_members -- --ignored` 验证归档。

## 远程控制面

| 面 | 边界 | 鉴权 |
|---|---|---|
| FFI（C ABI） | 仅同进程可调 | 进程身份 |
| HTTP JSON-RPC | `127.0.0.1` 独占 | `Authorization: Bearer <token>` |
| WebSocket JSON-RPC | `127.0.0.1` 独占 | `?token=<token>` |
| 入站代理（HTTP/SOCKS5） | 按配置绑定 | 可选 `authentication`（覆盖 HTTP 请求/CONNECT、SOCKS5 TCP/UDP，以及 TUN 栈自己的 SOCKS5 客户端） |

要点：
- RPC 服务**从不绑 `0.0.0.0`**，其它机器无法触达；
- token 比较用常数时间 `ct_eq`，抗时序侧信道；空 token 会被**拒绝**（视为未设置并生成随机 token），`?token=` 空串不可能通过校验；
- token 256 位随机（`getrandom`），自动生成时不落盘、不写日志；
- `get_rpc_server_status` 只返回 `{running, addr, token_set}`，**永远不返回 token**；
- Android、Apple 和 HarmonyOS 的原始 VPN 描述符及 socket 保护开关只接受进程内 C ABI 调用，HTTP 和 WebSocket 控制面会拒绝这些方法。文件描述符是进程本地能力，不能作为网页 RPC 参数传递。

## 边界加固（对照 CWE）

| 项 | 状态 |
|---|---|
| CWE-78 命令注入 | 接口名进 PowerShell/netsh 前经 `sanitize_interface_name` 校验 |
| CWE-74 URL 注入 | `Url::parse` 统一拒绝全部原始控制字节（CR/LF/NUL 等）：`path()` 会被拼进多处探测请求行（`GET {path} HTTP/1.1`），此前任何一处都可能被 CRLF 注入头；现在一类问题在解析器一层关掉 |
| CWE-190 整数截断 | SOCKS5 凭据按 RFC 1929 校验长度；WebSocket 帧长与分片上限由 `courierust_ws` 会话强制（≤16 MiB） |
| CWE-345 伪装升级 | 出站 WebSocket 握手校验 `Sec-WebSocket-Accept`（`base64(SHA-1(key‖GUID))`），不匹配即硬失败，绝不“告警后继续” |
| CWE-93 头注入 | 所有"把名字拼进文本行"的边界共用同一条判定（`common::text::has_line_breaking_byte`）：出站 WS 握手头（token 名称、值中不得含 CR/LF 或 NUL，保留头不允许被配置覆盖）、Snell obfs 与 SIP003 simple-obfs 的伪造请求（host/uri/method 校验，host 长度上限保证 `ClientHello` 的 16 位长度字段不溢出）、SSR 的 `obfs-host`、SOCKS5 入站的域名（CR/LF/NUL/空白直接拒绝并回失败应答） |
| CWE-295 TLS 校验 | `skip_cert_verify` 默认关；只有显式配置才绕过；默认用系统根证书；QUIC 出站（TUIC/Hysteria/Hysteria2）在装 1-RTT 密钥前要求证书链**且**通过验证的 `CertificateVerify`，仓库内 TLS 1.3 客户端同样强制 |
| CWE-345 DNS 应答 | RecurseX 校验上游响应，物理 DNS 的 UDP 截断应答向同一端点重试 TCP。切换物理网络后丢弃旧快照的迟到结果。仅配置分域上游时，未命中策略的查询不会发往根服务器。 |
| CWE-532 DNS 上游日志 | 上游地址解析错误和引导解析告警按字段和下标定位，省略 DoH 路径、查询参数和原始地址。`Upstream` 的 `Debug` 仅显示协议和端口。`Display`、`render`、配置导出和 `get_dns_config` 仍包含完整地址，分享前须移除凭据。 |
| CWE-400 资源耗尽 | RecurseX 校验 DNS 压缩指针和报文边界。MMDB 读取检查偏移与长度。HTTP 响应体最大 64 MiB，RPC 请求体和 WebSocket 消息最大 16 MiB。重定向最多 8 次。DIRECT 和 Shadowsocks 的 UDP 会话并发上限为 1,024，QUIC 流表最多 1,024 条，datagram 队列最多 64 条。Hysteria2 和 TUIC 分片重组上限为 4 MiB、64 条。 |
| CWE-306 缺少鉴权 | RPC 必须 token |
| CWE-502 反序列化 | FFI 请求上限为 64 MiB。FFI、RPC 和外部控制器拒绝请求对象中的重复键，包括嵌套对象。JSON 解码限制为 128 层，RustBinary 另有限制集合大小和嵌套深度的检查，并拒绝尾随字节 |
| 开放代理 | SOCKS5 UDP ASSOCIATE 仅中继来自关联客户端 IP 和端口的数据报 |
| panic 安全 | FFI 调用在请求解码、分发与响应编码阶段捕获可展开的 panic |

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
