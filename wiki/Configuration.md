# 配置（Configuration）

配置文件支持 JSON、单文档 YAML、TOML 和 RustBinary。四种格式共用一套离线校验逻辑，每份配置上限为 16 MiB。`.json`、`.toml` 和 `.rbin` 按扩展名选择解码器，其他文件按 JSON 或 YAML 文本识别。原生配置和 Clash 风格配置分别使用下列字段，同一份配置不能混用两套结构。

| 内容 | Corduit 原生配置 | Clash 风格配置 |
|---|---|---|
| 监听与全局参数 | `general`、`inbounds` | 顶层 `port`、`socks-port`、`mixed-port`、`mode` 等 |
| 节点与组 | `outbounds`，以 `tag` 标识 | `proxies`、`proxy-groups`，以 `name` 标识 |
| 订阅和规则集 | `proxy_providers`、`rule_providers` 数组 | `proxy-providers`、`rule-providers` 命名映射 |
| 自定义路由 | `rules` 对象数组 | `rules` 字符串数组，保留顺序、嵌套条件与 `no-resolve` |

Clash 配置未指定端口时，默认在 `127.0.0.1:7890` 启动混合监听。显式指定端口 `0` 可关闭相应监听。开放局域网访问需要明确指定监听端口。桌面进程 API 在启动阶段读取 [`tun.enable`](#tun)。离线导入不会打开设备、改动路由或创建缓存目录。

`Config::import_file`、`import_json`、`import_yaml`、`import_toml` 和 `import_binary` 返回 `ImportedConfig`，其中 `config`、`proxy_providers`、`rule_providers` 分别保存引擎配置与两类订阅声明。离线导入不启动监听器、不拉取订阅、不读取 Geo 文件。修改导入结果后可调用 `validate()` 重新检查。

`to_binary()` 和 `to_yaml()` 校验后导出完整原生配置。两者均含明文凭据。YAML 输出会通过重新解析检查语义，必要时改用带引号的流式写法。原文的注释、锚点和排版不会保留。

TOML 表路径、点分键和嵌套容器合计最多 48 层，结构计数上限为 524,288，赋值时累计复制的表头路径预算为 64 MiB。内联表中的点分路径请改写为普通表头。字面键名中的点需加引号，例如 `hosts = { "a.b" = "::1" }`。RustBinary 限制嵌套深度为 48，集合及值计数上限为 524,288，拒绝重复键、截断输入和尾随字节。

导入器校验节点选项、策略组成员、订阅声明、规则类型及目标引用。未知设置和不可用的协议会使整份配置失败，错误包含字段路径，例如 `proxy-groups[0].proxies[1]`。逻辑规则最多嵌套 8 层，策略组最多嵌套 32 层。`parse_clash_rule` 可以独立解析单条规则，目标和订阅引用需在完整配置中检查。自定义分类的资源要求见 [Geo 数据库](Rules.md#23-geo-数据库geosite--geoip--mmdb)。

NextJson 原生解码 JSON、TOML 和 YAML。JSON 与 YAML 均按转义还原后的键名判重，`"tag"` 和 `"t\u0061g"` 冲突。YAML 限制为 48 层和 524,288 个解析事件，拒绝多文档、非标量键、递归引用、标签和无法保真还原的折叠文本。数字形式的密码、短 ID 和 HTTP 头值应加引号。自动识别入口将首键带双引号的花括号映射按 JSON 解码。含 YAML 特有语法时可改用块式 YAML 或显式调用 `Config::import_yaml`。

可用 `&name` 定义锚点，并用 `*name` 引用已完成的值。`<<` 仅接受单个映射别名，按顶层键浅合并。显式字段无论写在合并键之前还是之后都优先，嵌套对象整体替换。保留锚点和展开别名共享额外的 524,288 个节点及 16 MiB 文本预算。展开后逐项执行相同的协议与引用校验。自定义域名分类见 [geosite-providers](Rules.md#geosite-providers)。

## 原生配置

下列配置引用 `GEOIP,CN`，启动前需要配置可用的 `geoip.dat` 或 `Country.mmdb`。

```json
{
  "general": {
    "mixed_port": 7890,
    "allow_lan": false,
    "bind_address": "127.0.0.1",
    "mode": "rule",
    "log_level": "info",
    "ipv6": false,
    "tcp_concurrent": true
  },
  "dns": {
    "enable": true,
    "listen": "127.0.0.1:53",
    "nameservers": ["https://dns.google/dns-query", "8.8.8.8"],
    "fallback": ["8.8.4.4"],
    "enhanced_mode": "fake-ip"
  },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "port": 7890 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "DIRECT" },
    {
      "type": "shadowsocks",
      "tag": "ss-jp",
      "server": "1.2.3.4",
      "port": 8388,
      "password": "secret",
      "cipher": "aes-256-gcm"
    },
    {
      "type": "selector",
      "tag": "PROXY",
      "outbounds": ["DIRECT", "ss-jp"]
    }
  ],
  "rules": [
    { "type": "domain-suffix", "payload": "google.com", "outbound": "ss-jp" },
    { "type": "geoip", "payload": "cn", "outbound": "DIRECT" },
    { "type": "match", "payload": "", "outbound": "ss-jp" }
  ],
  "rule_providers": [],
  "proxy_providers": []
}
```

> 原生策略组使用 `outbounds` 指定静态成员，用 `use` 引用节点订阅。至少一项须包含有效成员。两项均接受字符串数组，也兼容编码为 JSON 字符串的数组。Clash 风格组的 `proxies` 和 `use` 必须使用实际数组。订阅展开时保留显式成员的顺序，再追加尚未列出的订阅成员。

## general（通用）

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `socks_port` | u16? | — | SOCKS5 监听端口 |
| `mixed_port` | u16? | — | HTTP+SOCKS5 混合端口（也是 TUN 捕获流量交给本地入站时优先使用的端口） |
| `authentication` | 数组 | — | `[{username,password}]` 入站认证 |
| `allow_lan` | bool | `false` | 是否允许局域网访问 |
| `bind_address` | string | `127.0.0.1` | 入站绑定地址 |
| `mode` | string | `rule` | `rule` / `global` / `direct`，详见[三种路由模式](Rules.md#1-三种模式) |
| `log_level` | string | `info` | `silent`、`error`、`warning`（或 `warn`）、`info`、`debug`。运行中可通过 `set_log_level` 调整。以 `silent` 启动时不安装日志订阅器，动态调整会返回错误 |
| `ipv6` | bool | `false` | 启用 IPv6 |
| `tcp_concurrent` | bool | `false` | 并发拨号。沿用首选地址族，交错尝试 IPv4 和 IPv6，每次拨号最多 4 个工作线程。后续地址和 DNS 解析共用本次连接时限 |
| `external_controller` | string? | — | 外部控制器地址 |
| `external_ui` | string? | — | 当前构建不提供静态面板文件，严格导入拒绝此设置 |
| `secret` | string? | — | 控制器密钥 |

## tun

Clash 配置使用顶层 `tun`。原生配置可使用顶层 `tun` 或 `general.tun`，两者同时出现会使导入失败。字段接受连字符或下划线写法，同一字段只能出现一次。[完整桌面配置](../README.zh-CN.md#tun-数据通路)采用规则模式和双栈出口。

| 字段 | 默认值 | 行为 |
|---|---|---|
| `enable` | `false` | `start_proxy_from_*` 或 `start_corduit` 启动本地入站后启用桌面接管。修改此项需重启。单独调用 `engine::Corduit::start()` 只启动引擎服务 |
| `stack` | `solidtcp` | 当前仅实现 SolidTCP。`system`、`gvisor`、`mixed` 和 `mips` 会触发配置错误 |
| `device` | 平台默认 | Linux 默认 `corduit0`，Windows 默认 `Corduit`。macOS 由系统分配，也可指定 `utun` 或 `utun` 加十进制编号 |
| `mtu` | `1400` | 1280–65535 字节，平台还可进一步限制。宿主 VPN 的 MTU 需与内核一致 |
| `auto-route` | `true` | 关闭时仍保护出站套接字，路由由宿主管理。此时不能启用严格路由或配置排除前缀 |
| `strict-route` | `false` | 启动时要求 IPv4 和 IPv6 均有可用物理默认出口。该检查不提供断网时的系统级流量阻断 |
| `auto-detect-interface` | `true` | 自动选取物理出口。关闭后必须指定 `interface` |
| `interface` | 未指定 | 限定物理出口，不能与 `device` 相同 |
| `route-exclude-address` | `[]` | 最多 1024 个网络地址对齐的 IPv4 或 IPv6 CIDR。注册排除路由后再接管其他流量 |
| `dns-mode` | `auto` | 决定本地 DNS 应答策略，与独立监听器开关无关 |
| `dns-hijack` | `[]` | 最多 256 个目标。`any:53` 同时匹配 TCP 与 UDP，也可指定 `udp://192.0.2.53:53` 或 `tcp://[2001:db8::53]:5353` |

`auto` 默认拦截 UDP 53 的 IN 类 A 和 AAAA，其他查询走普通 UDP 出站。`disabled` 关闭拦截。`native` 和 `hijack` 默认拦截 TCP 与 UDP 53。显式选择器替换默认匹配范围。`native` 始终返回真实地址，有引擎解析器时将其他 IN 查询交给 RecurseX，沿用分域策略和 DNSSEC 校验。`hijack` 遵循 `dns.enhanced-mode`。显式拦截且无法处理的类型返回 `NOTIMP`，不会转发给原始目标。TUN 合成地址应答清除 AD 位。

拦截器每次接收一条问题，查询长度上限为 4096 字节。TCP 支持分段及流水线，最多 16 条连接，空闲超时为 15 秒。修改已生效的设备、路由、拦截策略或入站凭据前需停用 TUN。Android、HarmonyOS 和 [Apple Packet Tunnel](Apple-Packet-Tunnel.md) 由宿主安装系统路由，桌面设备名、排除路由和出口接口应从共享配置中移除。

## dns（DNS）

[RecurseX 0.2.7](https://crates.io/crates/recurse-x/0.2.7) 负责引擎解析、客户端监听、物理 DNS 快照和 TUN DNS 报文编解码。各解析器独立维护缓存。SolidTCP 管理 Fake-IP 租约、地址反查和客户端应答策略。`dns.enable` 控制独立监听器，关闭它仍可为引擎配置上游。

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enable` | bool | `false` | 启动面向客户端的 DNS 监听器（UDP + TCP 同一地址） |
| `listen` | string | `127.0.0.1:53` | 监听地址；`enable` 为真时解析失败就算配置错误 |
| `nameservers` | string[] | `8.8.8.8, 1.1.1.1` | 主上游。写法见下 |
| `fallback` | string[] | `[]` | 配置回退上游后，符合过滤条件的主上游应答才会触发复查 |
| `default_nameserver` | string[] | `[]` | 解析上游主机名，需要 IP 字面量。未设置时优先使用 `nameservers` 或 `fallback` 中的 IP。仍无可用地址时，桌面 TUN 接管期间使用物理 DNS 快照，未接管时使用系统解析器 |
| `nameserver_policy` | map | `{}` | 裸域名精确匹配。`+.example.com`、`*.example.com` 和 `.example.com` 匹配域名及子域。优先匹配更具体的规则 |
| `fallback_filter.geoip` | bool | `true` | 引擎拨号时按本地 GeoIP 数据库检查应答，需要配置回退上游和可用数据库。DNS 监听器使用特殊地址、`ipcidr` 与 `domain` 过滤条件 |
| `fallback_filter.geoip_code` | string | `CN` | 触发回退查询的国家或地区代码 |
| `fallback_filter.ipcidr` | string[] | `[]` | 命中这些网段即视为可疑（与内置 bogon 表叠加） |
| `fallback_filter.domain` | string[] | `[]` | 这些域名总是走 `fallback` |
| `enhanced_mode` | string | `normal` | `normal` / `fake-ip`。`fake-ip` 是 **netstack（TUN）** 的职责：只有它能反查合成地址；`dns.listen` 始终回真实地址 |
| `fake_ip_range` | string | `198.18.0.1/16` | fake-IP 池（必须 IPv4，/16–/24） |
| `fake_ip_filter` | string[] | `[]` | 返回真实地址的域名。裸域名沿用后缀匹配，`time.*.test` 中的星号匹配一层，`*.stun.*.*` 允许任意前缀，`*` 匹配全部 |
| `fake_ip_ttl` | u32 | `10` | 交给客户端的 fake 地址 TTL（秒），实际值不会超过 TUN Fake-IP 租约寿命 |
| `hosts` | map | `{}` | 静态映射先于缓存和上游。值须为 IP 地址，键支持精确域名和通配模式，禁止单独的 `*`。精确映射优先于通配映射 |
| `use_hosts` | bool | `true` | 是否启用 `hosts` |
| `dnssec` | bool | `false` | 使用 RecurseX 在本地验证 DNSSEC 签名链 |
| `dnssec-trust-anchors` | DS[] | RecurseX 默认值 | 可选的自定义信任锚。指定时必须启用 DNSSEC |
| `persist` | object | 关闭 | 指定缓存目录、保存周期与快照读取上限，见[持久化缓存](#持久化缓存) |
| `cache_size` | usize | `4096` | RecurseX 温缓存容量，1–65,536 条 |
| `query_budget_ms` | u64 | `5000` | 查询预算，1–60,000 毫秒 |
| `max_ttl_cap` | u32 | `604800` | 正应答 TTL 上限，0–604,800 秒 |
| `negative_ttl_cap` | u32 | `300` | 负应答 TTL 上限，0–300 秒 |
| `stale_window_secs` | u32 | `86400` | 过期应答可复用窗口，0–259,200 秒，设为 0 关闭 |

表中最后五项缓存与预算参数也接受连字符写法，例如 `query-budget-ms`。同一字段的两种写法不能并存。引导解析单独使用 3 秒预算，路由和拨号也可能更早超时。TUN 转发的真实上游地址取剩余 TTL、配置上限与 60 秒三者中的最小值，复用过期应答时返回 0。静态映射使用 RecurseX 默认的 60 秒 TTL，Fake-IP 按 `fake_ip_ttl` 和租约寿命中较短的一项应答。

### 上游写法

| 写法 | 传输 |
|---|---|
| `8.8.8.8`、`8.8.8.8:53`、`8.8.8.8@53` | UDP |
| `udp://…`、`tcp://…` | UDP / TCP |
| `tls://dns.google`、`tls://8.8.8.8:853#dns.google` | DoT |
| `https://dns.google/dns-query` | DoH |
| `h3://dns.google/dns-query` | DoH3 |
| `quic://dns.adguard.com` | DoQ |
| `masque://192.0.2.10:443/192.0.2.53:53#relay.example` | 经 TLS 验证的 CONNECT-UDP，示例地址需替换 |

端口取值为 1–65,535。裸 IPv6 地址不拆分端口，指定端口时使用 `[2001:db8::53]:5353`。MASQUE 在斜线后指定目标套接字。DoH 和 DoH3 的 HTTP 路径连同查询参数最多 8,192 字节，须以 `/` 开头，空格、反斜杠和非 ASCII 字符须进行百分号编码。省略 HTTP 路径或只写 `/` 时使用 `/dns-query`。

引导解析并发查询 A 和 AAAA，按 IPv4 在前的顺序为每个地址建立 RecurseX 转发条目。TLS 默认校验原主机名，显式 `#name` 可指定其他身份，例如 `https://8.8.8.8:443/dns-query#dns.google`。若 `#name` 为 IP，只有与它相同的地址可用。导入时会拒绝无效端口、错误的 IPv6 括号、非法 TLS 身份及不符合要求的 DoH 路径，错误信息按字段和下标定位。

`localhost` 在本地处理。`use-hosts: false` 同时禁用引擎与 TUN 的静态 hosts 映射。引擎区分 NXDOMAIN、NODATA 和传输错误。命中分域策略后，上游失败不会触发默认上游查询。仅配置分域上游时，未命中规则的请求不会转入根递归。常规回退使用 RecurseX 的缓存和过滤逻辑。按国家或地区筛选需要额外的 GeoIP 查询，由引擎单独管理回退解析器。

桌面 TUN 在安装路由前捕获物理 DNS。每次捕获独立创建 RecurseX 解析器，按应答 TTL 缓存，并行查询 A 和 AAAA。UDP 应答截断时向同一端点重试 TCP。快照更换后丢弃旧查询结果。Linux 从 `/etc/resolv.conf` 读取直接可用的上游，macOS 只读取 `scutil --dns` 的首个解析器。两者均跳过环回存根和缺少可用物理出口的地址族。Windows 带接口作用域的 IPv6 DNS 需要匹配的出口。没有可用物理服务器时，接管期间不会调用系统解析器。此时应提供 IP 上游或独立的引导地址。

要仅使用分域上游或静态映射，须显式设置 `nameservers: []`。省略该字段会加载默认上游。仅启用静态映射时，未命中的域名沿用物理 DNS 或系统解析路径。独立监听器、DNSSEC 和持久化均需要可用的上游或策略组。监听器在 UDP 和 TCP 均绑定成功后启动维护任务，停止时一并回收。

### DNSSEC 与 MASQUE

`dns.dnssec` 默认为 `false`。设为 `true` 后，RecurseX 根据本地信任锚验证签名链。上游的 AD 位无法替代验证。使用域名上游时，`default-nameserver` 或主、回退组必须包含 IP 字面量。分域策略需要覆盖验证链所需的 DNSKEY 和 DS 查询。独立监听器按本地验证状态、记录新鲜度和客户端 CD、DO、AD 位生成应答。

省略 `dns.dnssec-trust-anchors` 使用 RecurseX 的默认信任锚。自定义列表会替换默认值，只能在启用 DNSSEC 时配置，长度为 1–64。每条 DS 包含 `name`、`keyTag`、`algorithm`、`digestType` 和十六进制 `digest`。摘要类型 2 对应 32 字节，类型 4 对应 48 字节。部署前从域管理方核对 DS 并安排密钥轮换。

MASQUE 地址的代理和目标均为 IP 字面量。代理端口默认 443，目标端口和 `#` 后的代理 TLS 身份必填。IPv6 写作 `masque://[2001:db8::1]/[2001:db8::53]:53#relay.example`。斜线后是 UDP 目标。RecurseX 验证代理证书，通过 HTTP/1.1 Upgrade 建立 CONNECT-UDP 隧道，使用 RFC 9297 数据报胶囊转发 DNS。此配置只作用于 DNS 上游。代理可以看到目标和 DNS 数据。每个组内禁止混用 MASQUE 与直连上游。默认组使用 MASQUE 时，回退组也必须使用 MASQUE。显式分域组按各自配置转发。

### 持久化缓存

省略 `dns.persist` 只使用内存缓存。启用时 `path` 必填，指向可写目录。新建 Unix 目录权限为 `0700`，现有目录必须属于当前用户且不可由组或其他用户写入。快照包含未加密的域名和应答，应使用应用私有目录，并为每个同时运行的实例分配独立路径。

```toml
[dns.persist]
path = './corduit-cache/dns'
save-interval-ms = 60000
frame-limit = 33554432
```

`save-interval-ms` 默认 60000，非零范围为 1000–86400000。设为 0 时关闭周期保存，正常停机仍会写入。`frame-limit` 默认 32 MiB，允许 1024–134217728 字节，限制读取的快照帧大小。该值不限制磁盘总占用。损坏或超限的快照不会阻止冷启动。

引擎、监听器和独立回退解析器按角色及 DNS 策略隔离快照。引导解析、物理 DNS 和订阅预加载不写入该目录。恢复按原到期时间计算剩余 TTL，不继承已验证标记。`persist_dns_cache` 同步保存活动引擎缓存，未初始化时返回 0。监听器由自己的维护线程保存。更换策略后，旧文件可在引擎停机时清理。

## inbounds（入站）

```json
{ "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "port": 7890 }
```

严格导入接受 `http`、`socks5` 和 `mixed`，Linux/Android 还接受 TCP `redir` 与 `tproxy`。只允许 `type`、`tag`、`listen` 和 `port` 四个字段。原生配置的入站认证放在 `general.authentication` 中。`redir` 依赖 Netfilter REDIRECT 与 `SO_ORIGINAL_DST`，`tproxy` 依赖 `IP_TRANSPARENT`、策略路由和 TPROXY 规则。两者当前都只实现 TCP，UDP 透明拦截仍由宿主 TUN 或专用数据面负责。

`redir`、`tproxy` 以及 `tun` 也能被解析为类型，但**会在校验阶段被拒绝**并说明原因：三者都没有监听器实现（TUN 由平台入口启动，透明重定向未实现）。不会出现“启动成功但什么都不应答”的入站。

## outbounds（出站）

通用字段：`type`、`tag`、`server?`、`port?`，其余协议字段 flatten 进 `options`。

| 协议 | `type` 值 | 常用 options |
|---|---|---|
| 直连 | `direct` | — |
| 拒绝 | `reject` | — |
| Shadowsocks | `shadowsocks` / `ss` | `password`, `cipher`（如 `aes-256-gcm`、`chacha20-poly1305`）, `plugin` + `plugin-opts`（SIP003：`obfs` / `simple-obfs` / `obfs-local`、`v2ray-plugin`、`shadow-tls`，见下） |
| ShadowsocksR | `shadowsocksr` / `ssr` | `password`, `cipher`（SSR 方法名，如 `aes-256-cfb`、`chacha20-ietf`、`rc4-md5`）, `protocol`（`origin` / `auth_sha1_v4` / `auth_aes128_md5` / `auth_aes128_sha1`）, `obfs`（`plain` / `http_simple` / `http_post` / `tls1.2_ticket_auth`）, `obfs-host`（伪装域名；逗号分隔时每次连接随机取一个，末位是数字的域名会被丢弃——SNI 里出现 IP 本身就是特征；含空白/控制字节或超长的值在解析时直接报错）, `protocol-param`（`uid:key`） |
| ShadowTLS v3（需 `shadowtls` feature） | `shadowtls` / `shadow-tls` | `password`, `sni`（要伪装成哪个真实站点，`;`/`,` 分隔可随机取一个；必填）, `fingerprint`（`chrome`/`randomized`/`off`，默认 `chrome`）, `alpn`, `insecure`/`skip-cert-verify`, `version`（只接受 `3`） |
| NaiveProxy | `naive` / `naiveproxy` / `naive-proxy` / `naive+https` | `username`, `password`（两者要成对出现）, `sni`, `skip-cert-verify`/`insecure`, `alpn`（必须包含 `h2`）, `tls`（写 `false` 只对本地回环监听器有意义） |
| Snell | `snell` | `psk`, `version`（`4` 或 `5`，默认 4）, `obfs`（`http` / `tls`）, `obfs-host`（http 默认 `bing.com`，tls 默认 `cloudfront.net`）, `obfs-uri`（默认 `/`，必须以 `/` 开头）, `client-id`（默认空）, `reuse`（未实现，配了会警告） |
| VMess | `vmess` | `uuid`、`alter-id` 或 `alterId`、`cipher`、`tls`、`sni`、`udp`、`network` 或 `transport`。`alterId` 为零时使用 AEAD，大于零时使用旧版握手。XHTTP 和 gRPC 需要 `tls: true` |
| VLESS | `vless` | `uuid`、`server`、`port`、`sni`、`udp`、`security`、`network` 或 `transport`。省略 `flow` 或使用空字符串 |
| Trojan | `trojan` | `password`、`sni`、`udp`、`network` 或 `transport`。TLS 默认开启且不能关闭 |
| WireGuard | `wireguard` | `private-key`（或 `privateKey`）, `public-key`/`peer-public-key`（对端公钥）, `preshared-key?`, `local-address?`（默认 `10.0.0.2`）, `mtu?`（默认 1420）；`reserved` 不支持：出现即报错，不会被静默忽略 |
| TUIC（需 `tuic` feature） | `tuic` | `uuid`, `password`, `alpn`（默认 `["h3"]`）, `sni`, `skip-cert-verify`, `congestion-controller`（`cubic`/`new_reno`/`bbr`，均驱动 NewReno 控制器）, `udp-relay-mode`（`native`/`quic`）, `heartbeat-interval`（驱动 QUIC 传输保活，而非独立心跳流） |
| Hysteria2（需 `hysteria2` feature） | `hysteria2` / `hy2` | `password`/`auth`, `obfs`（`salamander` + `obfs-password`）, `sni`, `skip-cert-verify`, `alpn`, `up`/`down`（Mbps，仅用于 `hysteria-cc-rx` 速率提示）, `fingerprint`（解析但忽略）, `ports`/`hop-interval`（解析但忽略） |
| Hysteria v1（需 `hysteria` feature） | `hysteria` / `hysteria1` / `hy1` | `auth`（或 `auth-str`/`password`）, `obfs`（即 XPlus 预共享串，留空表示不混淆）, `sni`, `skip-cert-verify`, `alpn`（默认 `hysteria`）, `up`/`down`（BPS 提示，服务器侧计费用）, `disable-mtu-discovery`（无对应项，配了会警告）；`obfs` 写成 `faketcp`/`wechat` 会报错（未实现，且猜错会静默超时） |
| VLESS / Trojan / VMess + REALITY（需 `reality` feature） | `vless` / `trojan` / `vmess` | 在这些出站的 options 里加 `security: "reality"`, `public-key`（服务端 X25519 公钥，base64 或 64 位 hex）, `short-id`（hex，≤8 字节）, `server-name`（伪装 SNI）, `fingerprint`（`chrome`/`randomized`/`off`，默认 `chrome`） |
| SOCKS5 | `socks5` / `socks` | `username`, `password`, `udp` |
| SOCKS4 / SOCKS4a | `socks4` / `socks4a` / `socks4-a` | `version`（`4` 或 `4a`，默认 `4a`）, `user-id`（也接受 `username`）。“走 4 还是 4a”由目标决定：目标是域名时默认用 4a 让服务器解析；写 `version: 4` 则在本机解析域名（会把目标名字泄露给本机解析器，这是该选项的唯一存在理由），IPv6 目标在两种方言下都直接报错——请求格式里没有位置放它。 |
| HTTP / HTTPS | `http` | `username`, `password`, `tls`（`true` 即 HTTPS 代理；也接受 `security: tls`）, `sni`, `skip-cert-verify`, `alpn`（默认仅 `http/1.1`——宣告 `h2` 会让对端用 HTTP/2 回 `CONNECT`，而这个出站只会说 HTTP/1.1）, `fingerprint`（需 `tls13`） |
| 选择组 | `selector` / `select` | `outbounds: [tag,...]`，可选 `use: [provider]` |
| 测速组 | `url-test` / `urltest` | `outbounds`, `url`, `interval` |
| 回退组 | `fallback` | `outbounds`, `url` |
| 负载均衡 | `load-balance` | `outbounds`、`use`、`strategy`。`smart` 可使用 `url` 或 `urls` |

> `tuic`、`hysteria`（v1）与 `hysteria2`/`hy2` 是**默认关闭的可选 feature**：需在 Cargo.toml 中显式启用（三者都会启用 `quic`）。未启用时，这些类型在配置校验阶段就会被拒绝，并提示缺失的 feature——不会静默退回直连。
>
> **Hysteria v1 与 Hysteria2 是两个协议**，`hysteria` 不会被当成 `hysteria2` 的别名。差异不只在认证：v1 在控制流上发 struct 编码的 hello，每连接一条双向流，UDP 是 struct 编码的 QUIC 数据报；v2 在双向流上用 HTTP/3 `POST /auth`，TCP 请求帧带 `0x401` 前缀。两者的混淆器也不兼容（XPlus 是 SHA-256 + 16 字节盐，Salamander 是 BLAKE2b-256 + 8 字节盐）。

> **ShadowsocksR 的边界**：实现 `origin` / `auth_sha1_v4` / `auth_aes128_md5` / `auth_aes128_sha1` 四个协议层，以及 `plain` / `http_simple` / `http_post` / `tls1.2_ticket_auth` 四个混淆层，线格式逐字段对照 `shadowsocksr-live/shadowsocksr`。`auth_chain_a/b` 会报错：它们的每帧填充长度不传输，靠双方各自按运行中的 HMAC 和一张 xorshift128+ 生成的表推算，猜错不会报错而是握手之后整体错位。`random_head` 也会报错：首包规则已知（随机串 + 其 CRC-32 的反码），但它要求把客户端整条流压住直到服务端自己的随机包到达，而中继的写路径没有第二个缓冲区。`table`（无密钥无 IV）与 AEAD 方法同样报错并给出替代（AEAD 请用 `shadowsocks` 出站）；UDP 不支持——SSR 的 UDP 帧带每关联的连接 id 与重放窗口，引擎的一次性 UDP 路径无处保存这份状态。填充长度在两种 `auth_*` 里都自描述（`0xFF` 转义 + 半字），所以不同的填充策略是协议合法的；本实现用参考实现的抽取规则，AES 族的填充分布简化为均匀取值，这一点写在模块文档里而不是假装复刻它的 MSS 启发式。

> **ShadowTLS v3 的边界**：只实现 v3 的客户端（`version: 2` 报错——v1/v2 用另一种握手签名构造，规则不同）。它做一次**真实的 TLS 1.3 握手**取伪装，`ClientHello` 的 session id 由 `HMAC-SHA1(password, …)` 签名，握手完成后同一 socket 切换到 ShadowTLS 帧（两个方向各自的滚动 HMAC-SHA1）。服务器协商出非 `0` 的 padding 时会报错：`padding` 请求头的方向位掩码在 `naive_protocol.h` 里没有写明，猜错不会失败而是把隧道整体错位。握手期服务端帧里的 payload 是「整条 TLS 记录」，本实现把它原样交给 TLS 客户端；参考实现保留自己的 5 字节头再改长度，得到一条「内容又是记录」的记录，只有它 fork 过的 rustls 能读——线上字节完全相同，差的只是呈现方式。

> **NaiveProxy 的边界**：ALPN 必须包含 `h2`（服务端用 HTTP/1.1 应答时这个隧道根本没法跑），`CONNECT` 只带 `:method` 与 `:authority`（RFC 9113 §8.3.1 禁止 `CONNECT` 携带 `:scheme`/`:path`），凭据走 `Proxy-Authorization: Basic`，并显式发 `padding-type-request: 0`。隧道是**自研的单流 h2 驱动**（帧编解码复用 `courierust_h2::frame` 与 HPACK，双向流控与窗口归还自己管）：仓库用的 h2 会话编解码器把 `CONNECT` 流当作无 body——收到 `DATA` 会回 `PROTOCOL_ERROR`——而 RFC 9113 §8.3.1 里 `DATA` 就是隧道本身，单流隧道需要的也不是复用与优先级。UDP 不支持：一条 `CONNECT` 只承载一条 TCP 流。
>
> **Snell 的边界**：实现 v4/v5（二者线格式相同）；`version: 6` 会报错（v6 的 shaped 记录需要按 Profile 生成盐块与记录前缀，猜错会表现为认证失败）；`obfs: http` / `obfs: tls` 均按 `sing-snell` 的实现复刻（tls 的首包是伪造 `ClientHello`，首个记录的载荷藏在 session ticket 里），三个长度字段由单测对着参考常量钉死。padding 长度由发送方自描述，因此任何一致策略都是协议正确的——本实现只用参考实现的初始区间，不复制其后继自适应算法，否则等于凭空发明一个指纹。
>
> **Shadowsocks SIP003 `plugin` 的边界**：`obfs`（simple-obfs）以 `mode: http | tls` 塑形 TCP 流；`v2ray-plugin` 只实现 `websocket` 模式（`tls: true` 即 wss，`host`/`path`/`sni` 可配）；`shadow-tls` 要求 `host` + `password`，且只接受 `version: 3`（需 `shadowtls` feature）。host / uri / method 在配置解析时校验：含空白、CR/LF/NUL 或超长的值直接报错，不会拼进伪造请求（CWE-93）；未实现的插件名（如 `kcptun`）按名拒绝，不会当作裸 Shadowsocks 拨号。插件只塑形 TCP——启用后该节点的 UDP 自动禁用并给出警告（simple-obfs 本就只有 TCP；`v2ray-plugin` / `shadow-tls` 的 UDP 是另一套线格式）。Snell 的 `obfs: http` / `obfs: tls` 与 simple-obfs 共用同一份伪造流实现（`protocol::obfs`），两种协议只在伪造的请求形状上不同。
>
> 同样地，`fingerprint` 需要 `tls13` feature，`security: reality` 需要 `reality` feature（隐含 `tls13`）。REALITY 只实现客户端：session id 按参考格式密封（version/时间/short-id + AES-256-GCM，AAD 为 session-id 清零后的 ClientHello），服务端认证用临时证书证明（证书签名字段 = HMAC-SHA512）；`mldsa65-verify` 未实现，配置里出现会直接报错，收到真证书（回落/MITM）是硬错误。不宣告证书压缩（RFC 8879）与 ALPS。
>
> 三者跑在仓库内自研的 QUIC v1 客户端传输上（`protocol::quic`，RFC 9000/9001/9002，TLS 1.3-over-QUIC 握手，NewReno 拥塞控制）。TUIC 走 v5 线缆协议（uni 流认证 + bi 流 TCP + datagram UDP）；Hysteria2 按官方协议规范实现，认证是 HTTP/3 `POST /auth`；Hysteria v1 按 `apernet/hysteria` v1.3.5 的 `core/cs` 实现。
>
> 明确不支持的选项（配置里出现会报错或警告、不会静默假装）：TUIC 的 `reduce-rtt`/`zero-rtt-handshake`（无 0-RTT）、Hysteria2 的 `fingerprint`/`ports`/`hop-interval`、Hysteria v1 的 UDP（需要每关联一条长活会话流 + 按会话号过滤数据报，引擎的一次性 UDP 路径无处保存这份状态）。

### VLESS、VMess 和 Trojan 传输

三个协议共享下表的传输设置。VMess 的普通 TCP 和 WebSocket 可以关闭 TLS。其余组合要求 TLS，默认校验证书。REALITY 需要编译 `reality` 特性。`network` 与 `transport` 互斥。可使用 `network: xhttp` 配合 `xhttp-opts`，也可把选项放入 `transport` 映射并设置 `type: xhttp`。内联映射不能与同级传输选项混用。导入器接受 `wsSettings`、`grpcSettings`、`xhttpSettings` 作为对应 `*-opts` 的别名，拒绝重复声明。

| `network` | 选项 | 约束 |
|---|---|---|
| `tcp`、`raw` | 无额外传输选项 | 默认传输 |
| `ws`、`websocket` | `ws-opts` 中的 `host`、`path`、`headers` | ALPN 为 `http/1.1` |
| `xhttp`、`splithttp` | `xhttp-opts` 中的 `host`、`path`、`headers`、`mode`、`xPaddingBytes` | ALPN 必须协商为 `h2`，填充长度允许 1 至 2048 字节 |
| `grpc` | `grpc-opts` 中的 `grpc-service-name` 或 `serviceName`、`authority`、`grpc-mode` 或 `multiMode` | ALPN 必须协商为 `h2`。`gun` 使用 `Tun`，`multi` 使用 `TunMulti`。以 `/` 开头的名称须为完整方法路径 |

XHTTP 的 `stream-one` 使用双向 POST，`stream-up` 以 GET 下载、长连接 POST 上传。两种流式传输可设置 `noGRPCHeader`。`packet-up` 按序提交 POST 并逐个等待确认，吞吐受往返时延影响。单次 POST 的 `scMaxEachPostBytes` 取值为 1 至 1,000,000，实际单次写入最多 32 KiB。`scMinPostsIntervalMs` 取值为 1 至 1000，默认 30 毫秒。`auto` 在普通 TLS 下选择 `packet-up`，在 REALITY 下选择 `stream-one`。

XHTTP 的 `headers`、`noGRPCHeader`、`xPaddingBytes`、`scMaxEachPostBytes` 和 `scMinPostsIntervalMs` 也可写在 `extra` 映射中。内外层重复字段、未知字段和与当前模式不兼容的设置会使导入失败。HTTP/2 受发送窗口约束，确认失败后不会自动重放 POST。gRPC 只接受未压缩的消息，按字段增量解码，单条消息上限为 4 MiB。

VLESS UDP 仅在初始请求写入目标地址，后续每帧使用两字节大端长度。持久关联按客户端、目标和网络代次隔离。VMess 的同步 UDP 请求按目标串行收发，缓存上限为 1,024 个目标，空闲 60 秒后再使用时重新建立流。网络切换、读写失败和计数器耗尽都会中止复用。非空 VLESS `flow`、XUDP、XMUX、独立下载配置以及 HTTP/1.1 或 HTTP/3 版本的 XHTTP 均不支持。

### 策略组

原生组用 `outbounds` 引用节点，Clash 组用 `proxies`。`use` 引用节点订阅，可单独使用。严格导入拒绝 `relay` 链式转发。`load-balance` 的 `strategy: smart` 使用 1 至 8 个不同的 HTTP(S) 探测地址，选路与退避规则见[策略组](Rules.md#7-策略组选择健康检查与防抖)。

## rules（规则）

DNS 解析、匹配顺序和 `match` 兜底规则见[规则表](Rules.md#2-规则表rules)。

| `type` | `payload` 含义 | 示例 |
|---|---|---|
| `domain` | 精确域名 | `"example.com"` |
| `domain-suffix` | 域名后缀（自身+子域） | `"google.com"` |
| `domain-keyword` | 域名关键词 | `"youtube"` |
| `domain-regex` | 域名正则 | `"^\\w+\\.cn$"` |
| `geoip` | 国家/地区代码，或定制库里的提供商标签 | `"cn"` / `"GOOGLE"` |
| `ip-cidr` | 目标 IP 段 | `"10.0.0.0/8"` |
| `src-ip-cidr` | 源 IP 段 | `"192.168.0.0/16"` |
| `src-port` | 源端口/范围 | `"53,80-90"` |
| `dst-port` | 目标端口/范围 | `"443"` |
| `process-name` | 进程名 | `"chrome"` |
| `rule-set` | 规则集名（见 rule_providers） | `"proxy"` |
| `match` | 兜底（所有流量） | `""` |

每条规则都需要 `outbound` 指向已定义的出站 tag；`match` 放最后兜底。

## rule_providers / proxy_providers（外部数据源）

字段约束、第三方规则集兼容性与后台刷新机制见 [Provider 配置](Rules.md#4-provider把外部规则和节点拉进来)。

## 校验规则（边界处一次性执行）

- 端口必须在 `1..=65535`，`0` 报错；
- `bind_address` 非空；启用 IPv6 前不能绑裸 IPv6 地址；
- 至少一个 inbound；inbound/outbound 的 `tag` 非空且唯一；
- Linux/Android 上 `redir` 与 `tproxy` 启用 TCP 透明监听，其他平台拒绝这两类入站；`tun` 入站类型仍拒绝（TUN 通过平台 API 启动）；
- Shadowsocks 的 `2022-blake3-*` 密码套件在出站构建（引擎启动）时报错拒绝（SIP022 未实现，不会半实现互操作）；
- SIP003 `plugin` 按名解析，未实现的名字直接报错；`plugin-opts` 与 Snell obfs 的 host / uri / method 在解析时校验（空白、CR/LF/NUL、超长值一律拒绝，不会拼进伪造请求）；
- 代理节点必须有 `server` 和合法 `port`。静态组成员须能在导入时解析，动态成员通过 `use` 引用已声明的节点订阅。
- 所有规则的 `outbound` 必须通过交叉引用解析；`rule-set` 规则引用的名字必须存在于 `rule_providers`；
- provider 的 `interval ≥ 60`、`http` 必须 https、`file` 必须有 `path`。

## 加载方式

`api::start_proxy_from_yaml` 与 `api::reload_config_from_yaml` 接收 YAML 或 JSON 字符串。TOML 字符串使用 `api::start_proxy_from_toml` 与 `api::reload_config_from_toml`。文件入口为 `api::start_proxy_from_file` 和 `api::reload_config_from_file`，可直接读取 `.rbin`。所有入口均保留订阅声明。重载按完整配置处理，省略某一类订阅表示清空该类订阅。配置校验失败时保留原路由与策略组选择。

类型化入口 `Corduit::new(cfg)` 接收 `Config`，订阅需通过引擎的订阅配置接口单独传入。`initialize_corduit`、`reload_corduit` 与 `test_config` 沿用 `CorduitConfig` 数据结构，参见 [Rust API](Rust-API.md)。
