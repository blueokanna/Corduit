# 排查（Troubleshooting）

## 编译 / 环境

**Q: `cargo build` 报 `error: the `no_std` attribute may only be used at the crate root`？**
不会——`no_std` 只出现在 crate 根（`lib.rs` 的 `#![cfg_attr(not(feature = "std"), no_std)]`），子模块里没有这个属性。若遇到，确认你在 `main` 最新代码上。

### Windows 无法加载 Wintun

Windows TUN 需要与进程架构匹配的 `wintun.dll`。`netstack::ensure_wintun` 会在缺失时尝试下载。离线部署请从 [Wintun 官网](https://www.wintun.net/) 获取驱动并放在可执行文件目录。仅使用代理入站时无需 Wintun。

### 交叉编译缺少编译器或头文件

先查看报错对应的构建脚本和目标三元组。Android 应检查 NDK 与目标链接器，iOS 和 macOS 应检查 Xcode SDK。Corduit 的 MRS 规则集使用内置 Rust Zstandard 解码器，标准库构建直接支持 MRS，没有单独的 `mrs` 特性。`cargo check --target` 成功后仍需验证目标平台链接和宿主权限。

## 启动

**Q: `start_corduit` 返回 `Invalid config ...`？**
先核对入口和配置结构。`test_config` 接收 `CorduitConfig` JSON，构建出站时可能访问订阅源。原生和 Clash 配置可用 `Config::import_file` 离线定位字段错误。

下面的命令用 `jq` 将本地 `corduit-config.json` 的内容编码为 `config_json` 字符串。该文件须采用 `CorduitConfig` 结构。

```bash
jq -Rs '{method:"test_config",params:{config_json:.}}' < corduit-config.json | \
  curl -sS http://127.0.0.1:8765/rpc -H "Authorization: Bearer $T" \
    -H "Content-Type: application/json" --data-binary @-
```

**Q: 端口被占用 / `Address already in use`？**
换端口，或先确认旧进程已退出。Windows 上 `netstat -ano | findstr :7890` 查占用。

**Q: 报 `At least one inbound must be configured`？**
`inbounds` 数组不能为空；至少要一个监听（如 `{"type":"mixed","tag":"in","listen":"127.0.0.1","port":7890}`）。

## RPC 服务

**Q: curl 返回 `401 unauthorized`？**
token 不对或没带。HTTP 用 `Authorization: Bearer <token>`；WebSocket 用 `?token=<token>`。token 不记得了？重启服务并让服务端生成新的（或自己在代码里固定一个）。

**Q: `POST /rpc` 返回 404？**
确认路径是 `/rpc`，且方法是 `POST`。`GET /health` 只探活。

**Q: WebSocket 连不上？**
- 检查 URL 是否带 `?token=`；
- 浏览器控制台看握手是否 101；401 说明 token 错；
- 服务器只绑 127.0.0.1，跨机器连不上是**预期行为**。

**Q: 请求体太大返回 413？**
RPC 请求体上限为 16 MiB。文件入口能省去 JSON 转义和封装开销，配置文件和每份节点订阅本身仍各限 16 MiB。

### 订阅有缓存却加载失败，或刷新后节点未变化

启动和重载时，先用待安装配置的 DNS 解析订阅地址。仅配置分域上游时，订阅主机名和每次重定向的目标都要能匹配策略或静态映射。检查 `query-budget-ms` 与物理 DNS 快照，避免把解析失败误判为订阅失效。

首次加载遇到网络错误或非 2xx 状态才尝试本地缓存。2xx 返回无效配置时会拒绝本次加载。运行中的刷新失败时保留原快照。检查重复节点名、静态出站或其他来源的同名节点，以及组内显式引用的节点是否被删除。需要跟随订阅增删的组应使用 `use`。默认规则缓存键包含名称、行为和完整 URL，旧的同名缓存不会自动复用。

## 代理行为

**Q: 流量不走代理（直连了）？**
检查规则：`match` 兜底规则有没有指向想要的出站；`mode` 是 `rule` 时规则优先，`global` 时全走选中节点，`direct` 全直连。

**Q: 某个节点 `alive=false` / 测速失败？**
- 服务器地址/端口/凭据是否正确；
- `skip-cert-verify` 是否必要（不要对不信任节点开）；
- 目标测速 URL 是否可达（`http://www.gstatic.com/generate_204`）。

**Q: DNS 走 fake-ip 后连不上？**
fake-ip 需要 TUN/透明代理配合映射回真实 IP；纯本地代理请用 `enhanced_mode: "normal"`。

### 日志出现 `No active Fake-IP lease` 或旧版的 `fake-IP address has no domain mapping`

先核对目标地址、端口和 `tun.dns-hijack`。地址池起点及后两个地址保留给 TUN。默认网段的 `198.18.0.2` 从不分配给域名。发往该地址的 DNS 流量需要匹配拦截策略，尤其要区分 UDP 与 TCP。未命中的保留地址会被拒绝，具体信息记在 debug 日志中。

普通合成地址缺少租约，常见于重启、显式重置或客户端缓存超时。启用对应协议和端口后，内核可用 HTTP 源站请求的唯一 Host 或 TLS SNI 恢复本次 TCP 连接。`Timeout` 表示等待首包数据超时，`NoHostname` 表示没有可用域名。恢复结果不会写入共享地址池。新 UDP 关联必须有有效租约，已有 UDP 关联只能在原四元组仍有效且地址未分给其他域名时沿用原域名。

`reset_fake_ip_pool` 立即清除反查映射，已通过 DNS 发出的地址在应答 TTL 到期前保留给旧缓存。此保护只在当前地址池内有效。TUN 每次新建地址池时随机选择分配起点，降低重启后与旧缓存冲突的概率。重启后仍需让客户端重新查询 DNS。地址池已满时，新的 A 查询返回 `SERVFAIL`。频繁重置小地址池会加剧这个问题。默认应答 TTL 为 10 秒。

### 出现 Network is unreachable 和 TUN connection budget exhausted

Android 的 `os error 101` 表示系统报告出站网络不可达。先核对故障时间点的物理网络、节点地址族、默认路由及 VPN 套接字保护结果。日志中的策略组名称只能说明所选路径。`198.18.0.x` 是常用 Fake-IP 地址，单凭地址无法判断映射是否异常。

`2048 live` 表示进程内 TUN 代理连接数已达上限。嗅探流程可能先确认本地 SOCKS5 连接再拨号。若此时出站失败，内核会复位对应的 TCP 流并释放名额，无需等客户端发送 FIN。观察 `suppressed` 和活动连接数能区分短时间重试与长期占用。网络恢复后若仍持续满额，按目标和连接时长检查真实并发及未关闭的流。

### 代理已建立 TCP 连接，随后收到 EOF

EOF 只表示对端关闭了流。按连接建立顺序检查，先确认节点域名、端口和系统时间，再核对 TLS 证书名称、ALPN、传输路径和代理凭据。分享日志时移除密码、UUID、订阅地址和私钥。

- WebSocket 使用 HTTP/1.1，启用 TLS 时只宣告 `http/1.1`。检查反向代理是否转发升级请求、Host 和路径。
- XHTTP 和 gRPC 要求 TLS 实际协商为 `h2`。`network` 选用 `xhttp` 或 `grpc`。单独写 `h2` 无法指定应用层传输。VMess 需要显式开启 TLS。
- XHTTP 要核对模式、路径、请求头和中间代理的流式上传支持。`packet-up` 逐个等待 POST 确认。独立下载设置、XMUX、HTTP/3 XHTTP 和非空 VLESS `flow` 会使配置校验失败。
- gRPC 要核对方法路径和 `Tun`、`TunMulti` 模式。服务名、路径与 ALPN 的约束见[传输配置](Configuration.md#vlessvmess-和-trojan-传输)。
- 检查 VMess 的 `alterId`、加密方式和 UDP 开关。需要稳定的源端口或多次回包时，使用 `udp_submit` 并为同一客户端复用 `UdpReplySink`。阻塞请求按目标串行，每次独立建流，只返回首份回复。
- `VMess UDP session limit reached` 表示 1,024 个阻塞请求目标槽位都在使用，需检查并发目标数和积压。`UDP session limit reached (1024)` 表示当前出站的持久关联已满。检查是否为每个报文新建接收端，并在客户端关闭时释放对应接收端。

可使用[本机 Xray 互通套件](Performance.md#vlessvmess-和-trojan-互通验证)分别检查三种协议的 TCP、UDP 和 HTTP 探测。

### 系统能解析节点域名，启用 TUN 后解析失败

1. 检查 `nameserver-policy` 的匹配范围。`example.org` 只匹配域名本身，`+.example.org` 还匹配子域。命中策略后只使用该组解析器。RecurseX 0.2.7 按 DNS 应答和缓存策略管理有效期，区分 NXDOMAIN、NODATA 与传输错误。AAAA 无记录时仍应检查 A 记录，反之亦然。
2. 检查上游自身的引导解析。若所有上游均为域名且没有独立可用的物理 DNS，应在 `default-nameserver` 中提供可达的 IP 地址。`dns.nameservers[0]` 指第一个上游。核对端口、IPv6 方括号和 TLS 身份，指定 IP 身份时该地址必须出现在引导结果中。分享配置前请移除 DoH 路径和查询参数中的令牌。`use-hosts: false` 会停用静态映射。
3. Linux 检查 `/etc/resolv.conf`，macOS 检查 `scutil --dns` 的首个解析器。只存在 `127.0.0.53` 等本地存根时，内核无法从中确定独立物理上游。Windows 检查 IPv6 链路本地 DNS 的接口索引是否与出口一致。接管期间没有物理 DNS 时，内核拒绝将引导查询送回系统解析器。
4. 若 UDP 应答被截断，确认同一 DNS 地址和端口也接受 TCP。切换网络后，重新建立物理出口和 DNS 快照。旧快照的缓存和迟到结果不会传入新网络。
5. 用 `get_dns_stats` 比较查询前后的计数。`configured` 表示引擎已有解析计划。尚未初始化、仅命中静态映射或正在初始化时，`primary` 可能为空。`fallback` 仅在引擎单独创建地区过滤用的回退解析器时有值。统计不包含独立 DNS 监听器、物理 DNS、加载新配置时的临时解析器和 TUN Fake-IP 分配。

`live_groups` 单独列出已初始化的动态缓存。`general` 和 `proxy-server` 各自按策略键排序，从 2 开始编号，同一键内的多个选择器共用一组统计。直连跟随普通策略时，命中计入 `general`。动态分组在调用 RecurseX 前就已选定，请看各组 `stats.queries` 和 `stats.cache_hits`，`policy_routed` 仅记录 RecurseX 内部的静态分流。

各组统计均包含 `queries`、`cache_hits`、`cache_misses`、`served_stale`、`prefetches`、`coalesced`、`policy_routed`、`fallback_triggered`、`failure_cache_hits` 和 `avg_resolve_us`。缓存未命中数不能换算为上游发包数。RecurseX 0.2.7 的转发路径没有完整记录上游查询和超时次数，因此接口省略这些计数。排查旧地址时同时核对 `max-ttl-cap` 和 `stale-window-secs`。TUN 返回的过期地址 TTL 为 0。

### MASQUE 代理出站

`masque` 和 `connect-udp` 只转发 UDP。显式配置 `alpn` 时只选一个值。`h3` 需要启用 `quic` 特性，`h2` 和 `h3` 都要求对端在首个 SETTINGS 中声明支持扩展 CONNECT。检查证书名称、信任链、响应状态和 `Capsule-Protocol`，不应跳过证书校验。未协商 HTTP/3 数据报时，客户端经请求流传送 Capsule。

`connect-ip` 支持 TCP 和 UDP，只接受 `h2` 或 `http/1.1`。若 TLS 成功后仍然超时，检查代理是否在 `/.well-known/masque/ip/*/*/` 返回了同族的地址分配与路由通告。若只有一个传输协议能用，检查通告的 IP 协议号。TCP 为 6，UDP 为 17，0 表示全部协议。代理收回当前地址时，该地址族的连接会断开。

CONNECT-IP 返回 401 时，确认服务端接受 `Authorization` 中的 Basic 凭据。作为 `relay` 首跳时，第二跳须填写单播 IP。出现 `outside advertised routes` 时，检查该 IP 所在区间是否允许 TCP。路由撤销后，已有 UDP 关联仍绑定原来的目标地址，内核会拒绝向已撤销的地址发送数据。

若短包成功但长包报错，先检查对端通告的上限。当前首条 HTTP/3 请求通过原生数据报最多承载 1,150 字节 UDP 载荷，超限包失败后可以继续复用原会话。可设置 `CORDUIT_MASQUE_GO` 指向 masque-go v0.7.0 的 `cmd/proxy` 可执行文件，运行 `cargo test --locked --features quic --lib reference_server_masque -- --ignored --test-threads=1`，复核证书拒绝、载荷边界和换钥后的连续收发。

### DNSSEC、MASQUE DNS 上游与缓存恢复

- 启用 DNSSEC 后收到 `SERVFAIL` 时，核对系统时间、信任锚及上游对 DO、CD、DNSKEY 和 DS 查询的支持。域名上游需有独立的 IP 引导地址。先通过独立监听器检查签名，TUN 合成地址应答会清除 AD。
- RecurseX 的 `masque://` DNS 上游要求代理和目标均使用 IP 字面量。核对 `#` 后的 TLS 身份、证书链、代理是否支持 HTTP/1.1 CONNECT-UDP Upgrade 及目标 UDP 端口。仅提供 HTTP/3 的代理无法完成这条路径。
- `persist_dns_cache` 返回 0 时，先确认是否只命中了静态映射或独立监听器。写入失败时检查目录所有者、权限和空间。重启后未命中时，核对 TTL、`frame-limit` 及上下两次的解析策略。损坏文件将按冷缓存处理。
- `strict-route` 启动失败时，分别检查指定接口的 IPv4 与 IPv6 默认路由。单栈网络应关闭严格路由。停用失败时保留进程并重试 `disable_tun_mode`，以便清理尚未撤销的路由。

**Q: 节点在别的客户端里能用（延迟测试正常），在引擎里却"秒连秒断"，日志同样没有任何错误？**

这是 **legacy（pre-AEAD）VMess 服务器**的典型特征。订阅里的 `alterId > 0` 不是历史包袱——它意味着服务器（多为老版本 v2ray 或兼容配置）只接受**旧版握手**：客户端发送 `HMAC-MD5` 鉴权块 + AES-128-CFB 封装的请求头，服务器才认；而纯 AEAD 握手（现代客户端默认）会被服务器**直接关闭连接**，不回任何错误——表现就是零点几秒的静默断开，连参考实现 Xray 的最新版（同样只发 AEAD）打不通这类节点，只有按 `alterId>0` 发 legacy 握手的客户端能连。

引擎的行为是：**`alterId > 0` 自动选择 legacy 握手**，`alterId = 0` 走 AEAD：

- 鉴权块 = `HMAC-MD5(选中的 alter UUID, u64be(时间戳))`；
- 请求头 = 版本/密钥/指令/目标/校验和整体用 **AES-128-CFB** 加密，key = `MD5(uuid ‖ "c48619fe-…")`（即 cmd_key），IV = `MD5(u64be(ts) × 4)`；
- alter 链 = `MD5(uuid ‖ "16167dc8-…")` 迭代 N 次、主 UUID 兜底，每个连接随机选一个（服务器按同样的链逐一验证）；
- 响应头 = 4 字节 CFB 解密块（key/IV 为请求密钥/IV 的 MD5），首字节回显请求、第三字节必须为 0；
- 数据帧两种模式共用（GCM 分块，nonce = 计数器 ‖ IV 切片），只有响应密钥派生由 SHA-256 改为 MD5。

日志里会看到 `alterId=N, using the pre-AEAD handshake (legacy mode)` 的启动提示。验证：NIST SP 800-38A 的 CFB 向量、独立钉死的 MD5 向量（时间戳 IV / alter 链首跳）、按服务端视角解码 legacy 头的回归测试、legacy 下行分帧测试，以及针对真实 legacy 订阅的端到端实测（curl 返回节点出口 IP）。

## FFI

**Q: `corduit_call` 返回 `code != 0`？**
`data` 里是错误消息，先打印它。常见：方法名拼错、参数类型不对（比如端口传了字符串）、引擎未初始化。

**Q: 忘记释放返回的指针？**
`corduit_call` 的 `data` 必须 `corduit_string_free`；`corduit_call_binary` 的响应必须 `corduit_binary_free`。不释放会泄漏。

## 日志

**Q: 怎么开 debug 日志？**
`set_log_level("debug")`，或环境变量 `RUST_LOG=debug,corduit=debug`。日志缓冲区最大 5000 条，`get_logs` 可取。

**Q: 日志时间戳时区？**
日志时间戳是 UTC（`common::clock`），不是本地时区——这是有意的，避免歧义。

## 还有问题？

带上这些信息开 issue：`get_version` / `get_build_info` 输出、`get_logs(Some(200))`、`test_config` 报错、复现步骤。
