# 配置导入、WebAssembly 与 WebDAV

[English](Profile-Workflows.md) · [文档首页](Home.md)

启用 `std` 即可使用配置转换与 WebDAV。宿主负责审查导入策略并决定启用时机。[规则文件、代理链与决策树](Paths-and-Mesh.zh-CN.md)

## 导入与启用

```mermaid
flowchart LR
    Source["本地文件或订阅"] --> Import["导入并校验"]
    Import -->|校验通过| Review["审查路由、监听与提供器"]
    Review -->|确认启用| Apply["启动或热重载引擎"]
    Import -->|校验失败| Error["报告字段或策略错误"]
    Apply -->|启用成功| Save["保存当前配置"]
```

新配置成功启用前保留上一份可用配置。宿主可在校验替换配置前执行有资源限额的 WASM 转换。

代理订阅、WebDAV 传输和默认 WASM 转换会在解析凭据前拒绝端点引用本地证书文件、私钥文件、Tailscale 状态文件和入站服务。本地 VPN 配置在校验阶段就可能读取证书和密钥文件，此时尚未创建出站。支持 PEM 的隧道凭据可直接内联，需要本地文件的 TLS 监听器应在宿主配置中设置。启用前还需核对提供器路径、DNS 持久化、监听地址和路由。内联凭据会随配置一同传输。

`Config::import_json`、`import_yaml`、`import_toml`、`import_binary` 和 `import_file` 返回 `ImportedConfig`。含有规则集或节点提供器的配置需要完整保留这个值。仅取 `.config` 会丢失提供器声明。首次创建使用 `Corduit::from_profile`，更新使用 `reload_profile`。文档上限为 16 MiB。离线校验能发现字段和引用错误，远端可达性、账号有效性需要单独验证。

ArcadiaPlus 支持 Clash 配置、逐行分享链接和 Base64 列表。常见链接包括 `ss`、`vmess`、`vless`、`trojan`、`socks5`、`anytls`、`hy2`、`hysteria2` 和 `tuic`。TUIC v5 使用 UUID 和密码，当前内核支持 NewReno。链接列表会生成 `Proxy` 手动组和 `MATCH,Proxy` 兜底规则。单条节点链接在本地解析。定时刷新仅适用于 HTTP(S) 订阅。

首次导入时，如果某个 VLESS 节点无效，ArcadiaPlus 会提示节点序号和出错字段。其余节点和路由通过校验后，可以确认仅导入这些节点。若移除节点会使策略组为空、缩短代理链、破坏规则引用或使默认代理变成直连，导入会停止。刷新仍会检查完整订阅，失败时保留上一份配置。Corduit 的独立导入接口和代理提供器始终整份校验。

请从服务商后台复制完整订阅地址。若返回登录页，请检查地址是否完整以及令牌是否有效。订阅地址和节点链接都可能包含凭据。

### 自定义节点

在 ArcadiaPlus 的「配置」页点「＋」→「自定义节点」。选协议填写服务器、端口、凭据和传输参数，或粘贴分享链接、Clash 节点、YAML 列表或 JSON 数组。每行可放一条分享链接。`socks://` 和 `socks5://` 支持明文、Base64 用户信息和整段 Base64 地址。

导入后，在新配置的 `Proxy` 组中选择出口。配置菜单中的「编辑」可修改名称和节点内容，「删除」可移除这份本地配置。自定义节点独立保存，更新其他订阅时无需重复添加。

### OpenVPN 客户端配置

文件入口接受 `.ovpn` 和 `.conf`。也可粘贴配置正文或导入返回原始配置的 HTTP(S) 地址。每条 `remote` 生成一个节点，按文件顺序加入 `Proxy` 组。远端条目可单独指定端口和协议，缺省使用全局设置。两者都省略时使用 UDP 1194。

| 配置项 | 支持范围 |
| --- | --- |
| 隧道 | `client` 或 `tls-client`，TUN，UDP 或 TCP 客户端，AES-128-GCM 和 AES-256-GCM |
| 身份验证 | `<auth-user-pass>` 中的两行账号密码，或配对的 `<cert>` 和 `<key>`。可同时使用两种方式。 |
| 服务端证书 | 按服务端名称验证。`<ca>` 指定信任根，省略时使用系统信任根。 |
| 控制通道 | 内嵌 `<tls-auth>` 或 `<tls-crypt>` 二选一。`key-direction` 仅用于 `tls-auth`。 |

ArcadiaPlus 遇到单独的 `auth-user-pass` 时会列出目标服务器，确认后将输入的凭据随本地配置保存。手动更新可重新输入，后台更新缺少凭据时保留上一版。Corduit 的离线导入需要完整的内嵌身份材料。脚本、插件、外部文件、压缩以及无法执行的证书约束会使导入失败。应用按代理规则分流，`.ovpn` 中的系统路由和 DNS 脚本不适用。

### 分享链接和客户端指纹

`client-fingerprint: ios` 与链接参数 `fp=ios` 选择独立的 iOS 兼容 TLS 1.3 握手参数。内核只声明可协商的协议版本，保留 TLS 证书或 REALITY 服务端身份校验。该参数需要包含 `ios` 支持的内核。

Corduit 的 `Config::import_portable_text` 和代理提供方都能读取逐行分享链接，支持明文、标准 Base64 和 URL 安全 Base64。独立导入常用分享链接列表时，内核会生成 `Proxy` 选择组和 `MATCH,Proxy` 规则。代理提供方只加载节点。已有 Clash 配置沿用原策略组和规则。

VLESS REALITY Vision 使用 `security=reality`、`flow=xtls-rprx-vision` 和原始 TCP（`type=tcp` 或 `type=raw`）。`pbk` 为公钥，`sid` 为最多 16 位的偶数长度十六进制短 ID，允许留空。Clash 的 `reality-opts` 中建议给 `short-id` 加引号，例如 `short-id: '0012'`。`spx` 仅作元数据，认证失败时关闭连接。

VLESS 分享链接须显式填写 `security`。普通 TCP、WebSocket 和 HTTPUpgrade 允许显式指定 `security=none`，此时传输没有 TLS 保护。gRPC、HTTP/2 和 XHTTP 需要 TLS 或 REALITY。gRPC 的 `mode=multi` 决定请求方式。XBoard 在 TCP 等传输上附带的同名默认参数不改变传输方式。`sni` 和 `servername` 同时出现时必须指向同一主机。Clash 中 `network: ws` 配合 `ws-opts.v2ray-http-upgrade: true` 会转换为 HTTPUpgrade。

导入器接受布尔类型的可选能力标记 `reality-opts.support-x25519mlkem768`。当前 Corduit 使用 X25519 并验证 REALITY 服务端身份，尚不提供 X25519MLKEM768 混合密钥交换。

TCP DNS、DoT、DoH、DoQ 和 DoH3 主上游可通过同一个已声明的策略组连接。Clash 使用 `tcp://[2001:db8::53]:5353#出口`、`tls://1.1.1.1#出口` 或 `https://1.1.1.1/dns-query#出口`。原生配置使用 `#proxy=出口`，可在此前指定 TLS 校验名称，例如 `quic://192.0.2.53#resolver.example#proxy=出口`。目标必须是 IP 字面量。导入器可将 Google 和 Cloudflare 的常用 DoH 地址转换为 IP。

显式组最多配置 16 个端点，按顺序重试，节点域名需要独立的 `proxy-server-nameserver`。加密上游可以混用，明文 TCP 须单独使用。DoQ 和 DoH3 需要 `quic` 特性和支持 UDP 的出站，每条 QUIC 连接固定使用同一节点和 UDP 关联。禁止额外的 `fallback`、本地 DNSSEC 验证和未显式指定策略组的 `respect-rules: true`。代理失败时不回退直连。`nameserver-policy` 仍可单独指定分域上游，支持 `rule-set:ads,trackers` 这样的已声明规则集组合。`rcode://success` 在本地返回无记录的成功响应。

代理缓存按解析器、监听器、端点、实际节点和网络代际隔离。自动 TCP 策略组与 Relay 每次拨号重新选路，不复用缓存。缓存只保存最多含 8 条记录的正向 A 或 AAAA 结果，容量为 `cache_size` 与 1,024 中的较小值。DoH 和 DoH3 会扣除 `Age`，并按 `max-age` 缩短 TTL。`no-store` 应答的 TTL 为零。代理结果不写入持久化快照，也不在过期后复用。

`classical` 规则集支持 `IP-CIDR` 和 `IP-ASN` 的 `no-resolve` 修饰符。含 ASN 的规则集需要在程序旁放置 `ASN.mmdb`、`GeoLite2-ASN.mmdb` 或 `GeoIP2-ASN.mmdb`，也可通过 `CORDUIT_ASN_DB` 指定文件。仅有国家库时无法启用这些规则。

鸿蒙客户端获得文档临时授权后立即读取内容并关闭描述符，只保存本地副本。取消选择不会更改配置。地址导入失败时应分别核对 HTTP 状态、证书校验、正文长度和 UTF-8 编码。HTTP 200 返回的登录页无法导入。

ArcadiaPlus 在保存导入结果前，使用当前内核编译进程正则和 WASM 条件。检查使用独立规则表，不含节点凭据。0.4.8 支持原有的整数谓词。进程正则、通用 WASM 谓词和本地配置转换菜单需要新版集成。使用菜单转换后将生成本地副本，原订阅保持不变。

## 模块、规则与本地副本

鸿蒙、iOS 和 Android 宿主可用 `corduit_call` 或 `corduit_call_binary` 调用下列方法。远程 RPC 不开放这些方法。调用是同步的，在工作线程完成下载和校验。系统文件选择器提供临时 URI 时，宿主在授权期内读取 UTF-8 正文并传入 `text`，无需向内核开放其他目录。

| 方法 | 输入与结果 |
| --- | --- |
| `profile_presets` | 传入 `{}`，返回 `catalogs`、`dns`、`rules` 和 `applications`。DNS 项含名称和 DoT 地址，远程规则项含名称、HTTPS 地址和匹配类型，离线应用项依次给出名称、域名后缀列表和进程名列表。 |
| `profile_catalog` | 从 `url`、`text`、`file` 中选择一个输入。返回按 URL 去重的类别、名称、说明、地址和标签。列目录时不会下载模块。 |
| `profile_module_arguments` | 从 `text`、`file`、`url` 中选一个输入，按原文顺序列出最多 128 个参数。调用不会安装模块或运行脚本。 |
| `profile_copy` | `source` 为原配置的 JSON 或 YAML 正文。返回原生配置字符串 `json`、导入报告 `report` 和可选的 WASM 用量 `usage`。失败时不写入文件或切换内核。 |
| `profile_system_proxy` | 按 `prepend`、`base`、`append` 的顺序合并系统代理例外，返回 `entries`。提供 `host` 时，`bypass` 返回是否命中例外，否则为 `null`。 |
| `profile_http_module` | 启用 `tls-mitm` 后，可预览和安装静态动作、绑定已审查的 HTTP 模块，或移除指定站点的绑定。 |
| `profile_tasks` | 绑定任务清单与已审查的 WASM，计算下次触发时间，执行任务或读取面板。 |

`https://son.zhiaon.top/` 和 `https://son.zhiaon.top/rules` 分别读取模块与规则集索引。`https://0x0021.github.io/ClashModule/` 从页面读取 `SNAPSHOT.lists`、`SNAPSHOT.qx.modules` 和 `EXTRA_MODS`，不执行网页脚本。也可单独指定 `qingr.json` 读取较短的索引。若站点限制直接访问，宿主可使用自己的 HTTPS 客户端获取索引或选中项的正文。内置下载要求 HTTPS、有效证书和 HTTP 200，拒绝重定向。每份文档上限 16 MiB。

`profile_copy` 的规则来源可选 `text`、本地路径 `file` 或 `url`，一次只传一个。地址可使用直接链接、`surge:///install-module?url=…` 或 `loon://import?plugin=…`，嵌套 URL 应整体百分号编码。JSON/YAML 支持数组、`rules` 或 `payload`。TOML 可使用一个非空的 `rules` 或 `payload` 数组，也支持表数组。例如 `rules = ["DOMAIN,example.org,DIRECT"]` 与 YAML 的顺序一致。逐行列表可用 `target` 指定缺省出站，允许裸域名、`+.` 后缀、IP、CIDR 和无出站的条件。显式出站优先。

规则文件按扩展名识别 JSON、YAML、TOML、CSV、NDJSON、JSON5 和 HJSON。传正文、直接 HTTPS 链接或需要覆盖扩展名时可指定 `rule_format`。显式格式解析失败会拒绝整个文档。各格式的字段、限制与应用示例见[配置网站和应用分流](Paths-and-Mesh.zh-CN.md#配置网站和应用分流)。

```toml
[[rules]]
match = "DOMAIN-SUFFIX,example.org"
action = "reject"

[[rules]]
match = "IP-CIDR,192.0.2.0/24"
action = "direct"
no-resolve = true
```

若导入的策略名在原配置中缺失，可用 `"outbound_map": {"PROXY": "pool"}` 将其显式映射到已有出站 `pool`。名称区分大小写，最多 128 项，每项都必须用到。链式映射、目标不存在、覆盖已有名称或内置动作都会导致导入失败。子规则表名和原有路由保持不变。`report.mapped_rules` 统计受影响的顶层规则数。Rust 接口为 `ProfileEdits::apply_with_outbound_map`。

Surge 模块和 Loon 插件支持 `[Rule]`、`[Host]` 以及 HTTPS `RULE-SET` 和 `DOMAIN-SET`，另支持 `[filter_local]` 和只含一项 `filter_remote` 或 `rewrite_remote` 的 Quantumult X 安装链接。默认拒绝未支持的段、动作和未展开的变量。显式传入 `routes_only: true` 可只提取兼容路由。`skipped_sections`、`skipped_rules` 和 `adapted_rules` 分别列出跳过的段、跳过的规则与转换过的规则，行号从 1 开始。没有可用内容时返回错误。

Quantumult X 多资源合集可通过 `profile_catalog` 离线预览。将 `quantumult-x:///add-resource?remote-resource=…` 链接传给 `url` 或 `text`，也可用 UTF-8 文件 `file` 或 `text` 提供解码后的 JSON 对象或独立的 `[filter_remote]`、`[rewrite_remote]` 段。直接下载只接受单个资源。

资源含选项时传入 `qx_options: true`。把选中的完整条目作为 `qx_resource` 交给 `profile_copy`，并提供匹配的 `url` 或已下载的 `text`、`file`。`enabled: false` 禁止导入。设置了 `require_devices` 时，宿主须提供匹配的 `qx_device`，标识仅用于本地检查。`force_policy` 会替换扁平规则中的全部动作，包括直连和拒绝，不能与 `target` 或 `outbound_map` 同用。`update_interval` 默认 86,400 秒，负值表示关闭自动更新。刷新由宿主调度。

目录先列出 `filter_remote` 规则，再列出 `rewrite_remote` 重写，两组各自保留原顺序，去重前合计最多 1,024 项。可选的 `, tag=` 用作显示名称，最长 1,024 个 UTF-8 字节，省略时显示主机名。同一地址的类型或名称冲突、嵌套安装链接、不支持的选项或无效条目均会导致整批拒绝。只对外层链接进行一次百分号解码，保留内层地址的 `+` 和转义序列。

`HOST`、`DOMAIN` 及其后缀规则中的 `*` 和 `?` 只在一个 DNS 标签内匹配。`DOMAIN-SUFFIX,cas.*.example.org,REJECT` 可匹配 `cdn.cas.a.example.org.`，不会匹配 `cas.a.b.example.org`。允许一个表示 DNS 根的尾点。显式 `HOST-WILDCARD` 和 `DOMAIN-WILDCARD` 按完整主机名匹配，可跨标签。

ArcadiaPlus 将可用单一策略表示的 `classical` 条件保存为 `qx-filter`。每个提供器只能对应一条策略一致的顶层 `RULE-SET`。多策略、设备限制、负更新间隔、`USER-AGENT` 和 `GEOIP` 需要确认后按原序复制。刷新前复核动作、修饰符和本地策略。条件文件未保留原动作，校验版本失效后须重新获取原文。参见[固定语料回放](Verification.zh-CN.md#模块导入与-http-动作)。

`REJECT-DROP` 和 `REJECT-NO-DROP` 都使用 `REJECT` 出站，`reject_drop` 分别为 `true` 和 `false`。省略该字段时启用自动反馈限制。静默拒绝不发送应用层响应，显式反馈可绕过每个目标的频率限制。TUN 仍会限制 SYN 重置和 ICMP 错误的发送频率。`REJECT-TINYGIF` 是单独的 URL 动作，仅适用于可见的 HTTP 请求。

使用 `module: true` 时，[Surge 的 `skip-proxy`](https://manual.nssurge.com/profile/general.md) 增量列表会写入 `report.system_proxy`。把其中的 `prepend`、`append` 数组连同宿主原有的 `base` 列表传给 `profile_system_proxy`。首项命中生效，前导 `-` 表示仍交给系统代理处理。合并后最多 256 项，支持主机模式、IP、CIDR 和 `<ip-address>`、`<ipv4-address>`、`<ipv6-address>`、`<simple-hostname>`。查询时传入原始域名或 IP，省略端口，内核不会解析域名。Rust 宿主可通过 `SystemProxyEdits::compile` 编译后重复调用 `SystemProxyExceptions::bypass`。

例外列表由宿主应用到系统代理设置。命中例外的连接仍可能进入隧道并按规则选用代理。导入不会改动 TUN 路由或添加直连规则。未启用隧道接管的设备尤其需要在应用前审查例外范围。

`[Host]` 可用 `api.example.org = 192.0.2.1, 2001:db8::1` 指定静态地址，或用 `*.example.org = server:https://dns.example.net/dns-query` 指定解析器。通配符至少匹配一级子域名。每条静态映射最多填写 128 个 IP，重复地址保留首次出现的位置。`report.hosts` 统计静态映射，`report.dns_policies` 统计分组前的分域策略条数。

每个模块最多导入 256 条分域策略、128 组上游，每组最多 16 个端点。UDP 使用字面 IP，其他传输使用 `tcp://`、`tls://`、`https://`、`h3://`（DoH3）或 `quic://`（DoQ）。普通 TCP 不提供加密。同一模块为解析器域名提供精确 IP 映射时，副本将这些地址用于引导解析，并保留 TLS 校验名称、端口和路径。启用前请核对实际地址。

简单策略将 `*.example.org` 导出为 RecurseX 的 `*.*.example.org`。出现 `stun?.example.org` 等复杂通配符、超过 128 条策略，或宽泛策略需要优先于后面的子域策略时，整批使用带序号的 `host-glob:` 选择器。后续批次接在已有序号之后。多条策略共用同一组上游时仍按原文顺序取首项。重复选择器、后续静态映射覆盖已有解析策略等冲突会导致导入失败。

使用[增强模式 DNS](https://manual.nssurge.com/dns/local-dns-mapping.md) 时，在 `profile_copy` 中传入 `module: true`。`server:system`、`server:syslib` 和 `[dns]` 中的 `server=/lan.example/system` 需要宿主指定 `system_dns`。`report.system_dns_lines` 列出使用该选择的原文行号。缺少必要的选择、传入未使用的选择或声明 `force-syslib` 都会导致导入失败。

- `"system_dns":"physical"` 或 `ProfileEdits::parse_module_with_physical_dns` 将 `system://physical` 写入副本。宿主通过进程内 `notify_network_change` 更新实际地址。专用组没有可用地址时返回失败，禁止重试默认组。
- 数组或 `ProfileEdits::parse_module_with_system_dns` 固定 1 至 16 个不同的单播地址，UDP 端口默认 53。切网后需重新生成副本。两种用法都应排除隧道解析器和本机监听地址。

Quantumult X `[dns]` 的普通 `server` 默认组会合并物理 DNS。`no-system` 要求提供默认服务器，并禁止系统分域选择。`doh-server` 和 `doq-server` 优先于普通默认组，多个加密端点并发查询。`no-ipv6` 关闭 AAAA 地址查询，保留 IPv6 传输。

`alias=/entry.example/target.example` 生成精确的 `dns.aliases` 条目。目标使用自身解析策略，原域名仍用于代理连接和 TLS。别名来源不得与静态映射或分域策略重叠。监听器保留原问题并返回 CNAME 链。TUN 在 Fake-IP 模式下为别名返回真实地址，记录原域名。`report.dns_aliases` 记录导入数量。

`[General]` 的 `use-local-host-item-for-proxy = true` 对副本中全部启用的 `dns.hosts` 静态映射生效，包括原配置中的条目。启用前请核对合并后的映射。路由仍使用原始域名，只有发给代理的最终目标变为 IP。多地址时，每次 TCP 拨号随机选择一个地址。UDP 关联按域名和端口保留最近 256 个目标的选择。`server:` 分域策略和 `proxy-server-hosts` 不会改写业务目标。此选项默认关闭。

`encrypted-dns-follow-outbound-mode = true` 让主解析器和分域解析器的连接跟随当前出站模式。规则模式下可匹配解析器的域名、IP、端口和 `PROTOCOL`。TCP DNS、DoT、DoH 分别对应 `DNS`、`DOT`、`DOH`，启用 `quic` 后还可使用 `DOH3` 和 `DOQ`。普通 UDP 解析器仍然直连。解析器使用域名时需要静态地址或独立的引导解析器。路由拒绝时查询失败。设为 `false` 可关闭 DNS 跟随出站模式。`report.use_local_host_item_for_proxy` 和 `report.encrypted_dns_follow_outbound_mode` 返回模块明确声明的值，未声明时返回 `null`。

`[General] encrypted-dns-server` 设置主上游。`dns-server` 提供引导用的 UDP 地址，主上游使用普通 UDP 时也用于常规查询。域名端点优先使用 `[Host]` 静态映射。节点域名解析发生递归时，Corduit 终止该次连接，不采用 Surge 的隐式直连回退。可配置 `proxy-server-nameserver` 或静态节点地址解除循环依赖。

明文 UDP、明文 TCP 和加密上游须分组配置。参与路由的上游每组最多 16 个端点，合计最多 1,024 个。该模式与本地 DNSSEC 校验、回退列表及主解析器的显式 `#proxy=` 策略组冲突。启用前请核对副本中的既有 DNS 策略。

缓存未命中时并发查询同组端点，收到首个通过校验的 `NOERROR` 或 `NXDOMAIN` 后取消其余交换。先到的 `SERVFAIL` 或 `REFUSED` 不会中断其他查询。期限内所有端点均失败时，DNS 客户端收到首个有效的上游错误应答，缺少有效应答时返回 `SERVFAIL`。同一端点的剩余 IP 地址均分剩余时间。每个解析器最多并发执行 32 次交换，阻塞操作退出后才释放名额。清理引擎缓存会更换其引导解析器，独立监听器的缓存保持不变。

精确域名的解析策略排在通配规则之前时，该域名保留独立的解析器和缓存。`[General]` 支持用 `%APPEND%` 或 `%INSERT%` 添加 `always-real-ip` 正向主机列表。副本将其写为 `fake-ip-filter` 中的 `host-glob:` 项，`report.real_ip_hosts` 记录新增数量。匹配时检查整个主机名，`*` 可跨越点号，`?` 只匹配一个非点字符。命中后跳过 Fake-IP 分配，上游仍由原解析策略选择。

DNS 模式允许 `_msdcs` 等服务标签。这类标签不能用于授权 HTTP 检查或设置系统代理例外。

```json
{
  "source": "rules: ['MATCH,DIRECT']",
  "text": "[Rule]\nDOMAIN-SUFFIX,ads.example,REJECT",
  "dns": "Quad9",
  "rule_presets": [{"name": "private", "target": "DIRECT"}]
}
```

指定 `wasm_base64` 时，先以默认预算转换 `source`，再合并规则和预设。匹配顺序为新导入的规则、所选预设、原配置规则。`dns` 替换默认上游，保留分域策略和监听设置。`rule_presets` 可按名称选择两类预设。`applications` 中的 `airlane` 等应用在本地展开，`rules` 中的远程规则引用 jsDelivr 分发的 MetaCubeX MRS 文件，启用配置后才加载。保存前请复核优先级、提供器和跳过的内容。返回值含明文凭据，不应写入日志。Rust 宿主可直接使用 `Config::import_portable_text`、`ProfileEdits` 和 `engine::resources`。

`pre-matching` 拒绝规则先于普通规则判断。TUN 路径可在分配 Fake-IP 前拒绝 DNS 查询，也可在建立 TCP 连接前拒绝 SYN。DNS 阶段缺少端口时，依赖该字段的条件保持未定。`extended-matching` 可额外匹配已观察到的主机名或隧道内可见的 HTTP 请求 URL，原拨号目标保持不变。单凭 TLS SNI 无法获得加密路径。缺少协议识别结果时，同一传输上的协议否定条件也不会命中。

### 审查和启用 HTTP 动作

在 `profile_copy` 中传入 `module: true` 可编译混合模块。`arguments` 可用字符串覆盖 `#!arguments` 声明的参数，此时应省略 `routes_only` 与 `target`。返回值中的 `http` 单独保存待审查正文、域名范围、动作数、脚本标识和消息体需求。创建副本不会安装监听器、签发证书或下载代码。

宿主可先调用 `profile_module_arguments` 生成参数表单，再把同一份 `text` 传给 `profile_copy`，避免两次下载得到不同版本。Rust 接口为 `engine::http_module::module_arguments`。每项返回原名 `name`、从 1 开始的行号 `line`、类型 `kind`、是否必填 `required`、是否有默认值 `has_default` 和选项 `choices`。不传覆盖值即可沿用默认值，包括空字符串。自由文本默认值只保留在原文中。名称和选项应按不可信文本显示，不能仅凭字段名自动填入凭据。

Surge 声明的类型为 `text`，引用了且没有默认值的参数必填。Loon 返回 `input`、`switch` 和 `select`，其中 `select` 的默认选项排在 `choices` 首位。没有声明的任务参数按用途标为 `cron`、`interval` 或 `argument`，行号指向首次出现的任务字段。预览成功后仍需在导入时校验动作和脚本能力。

预览与展开均限制为 128 个字段，名称最多 128 字节，值最多 4,096 字节。宿主提供覆盖值时仍会校验原文默认值。普通整行注释中的占位符不会生成表单字段，也不会被替换。没有声明的任务参数最多出现 1,024 处，同一名称的用途必须一致。

Loon `[Argument]` 支持 `switch`、`input` 和 `select`，宿主通过 `arguments` 按名称覆盖。占位符须占据完整的 HTTP 脚本 `argument` 或位置列表中的完整一项，例如 `argument="[{kk},{jg}]"`。最多声明 128 项，每项最多 64 个候选值，展开后的每个脚本参数不超过 4,096 字节。未知参数、重复或未使用的声明、混用 Surge 和 Loon 参数声明都会导致导入失败。Loon `[Rewrite]` 中的 `mock-response-body` 可为未显式指定阶段的请求规则生成本地响应。

空的 `[General]` 段或只含注释的段可以直接导入。如需保留宿主的全局设置，可显式传入 `skip_general: true`。内核将各个 `[General]` 段的起始行记入 `report.skipped_sections`，其余段仍严格校验。对于 `twitter-3`，此选项跳过 `always-raw-tcp-hosts` 和 `tcp-fast-open`，原配置仍需提供名为 `國際互聯` 的出站。

严格导入拒绝空 jq 程序。使用 `module: true` 时可显式设置 `skip_empty_jq: true`，最多跳过 32 条 URL 模式有效、程序恰为 `''` 的指令。`report.skipped_rules` 记录从 1 开始的原始行号。引号内含空格、URL 模式无效或表达式不受支持时仍会报错。Rust 宿主可向 `ProfileEdits::parse_module_with_options` 传入 `ModuleImportOptions`。

Quantumult X 的请求头规则缺少结束捕获且用 `$Accept-Encoding:` 替换时，默认导入失败。显式设置 `repair_qx_encoding: true` 可在模块副本中补全这一种写法，最多 32 行。请核对 `report.repaired_encoding_lines` 中从 1 开始的原始行号和 `http.text` 中的完整字段替换。URL 模式保持不变。修订不适用于其他字段或响应头。

如需逐行修订，在 `profile_copy` 中同时传入 `module: true` 和 `syntax_repairs`。例如 `{"syntax_repairs":{"7":"qx-script-https"}}` 只指定原文第 7 行。每次可指定 1 至 32 行，行号从 1 开始，使用不含前导零的十进制字符串。展开参数后，段名和声明必须与指定类型吻合。任一项不匹配、未使用或未通过后续校验，整个副本都会被拒绝。绑定前请核对 `report.repaired_syntax_lines` 中按原文排列的行号及 `http.text` 或 `report.tasks.text`。Rust 宿主可调用 `ProfileEdits::parse_module_with_repairs` 并指定 `ModuleRepair`。

| 取值 | 对所选声明的操作 |
| --- | --- |
| `qx-script-https` | 将 QX 请求或响应脚本标识中的 `hhttps://` 改为 `https://`。 |
| `qx-redirect` | 仅对以 `-302$1$3` 结尾、含三组捕获的数字查询参数规则恢复 `url 302 $1$3`。主机列表保持不变。 |
| `cron-argument-quote` | 为具名定时任务末尾由查询键值对组成的 `argument` 补齐引号。 |
| `jq-prune-object-values` | 改写有语法错误的 `namesToRemove` 和 `removeParentIfNameMatches` 过滤器。此选项明确指定过滤行为。删除 `name` 命中所列 1 至 8 个字符串之一的子对象，再递归处理保留的对象。根节点和数组本身保留，不进入数组。 |

HTTP 脚本可用 `ability=""` 关闭可选能力。对声明了 `ability` 参数的 Sub-Store 归档，可传入 `arguments: {ability: ""}`。WASM 替代程序不能发起网络请求。非空的 `ability` 声明（包括 `http-client-policy`）会使导入失败。

静态规则使用 `profile_http_module`，传入精确的 `host`、可选的 `port`（默认 443）以及 `text`、`file`、`url` 三者之一。默认 `action: preview`。设置 `extract: true` 时，`accepted` 列出可编译的动作行，另列跳过的规则与段。支持同源 URL 改写与重定向、部分头字段编辑、拒绝响应，以及 Map Local 的文本、Base64 和微型 GIF。省略方向的头规则作用于请求。安装时使用 `action: install`，传入监听器 `tag` 和已审查的正文。移除时使用 `action: remove`，传入 `tag`、`host` 与 `port`。

混合模块使用 `action: bind`，传入 `tag`、精确域名数组 `hosts`、`port`，并将 `http.text` 原样传入 `text`。每个所选脚本标识须在 `wasm` 中提供经审查的 Base64 程序，或在 `wasm_aliases` 中指向已提供程序的标识。内核不执行远程 JavaScript。脚本读取消息体需要 `allow_body: true`。所有域名与替代模块通过校验后，一次性更新指定站点的绑定。安装失败时保留原策略。

在 `bind` 中传入 `script_arguments` 或调用 `HttpModule::with_script_argument()`，可按精确脚本 URL 覆盖本次绑定中同一标识的全部声明。值为不含控制字符、最多 4,096 字节的字符串。导出的 `http.text` 保持不变，重新绑定原文并省略覆盖项即可恢复默认值。同次安装中相同的 WASM 字节只编译一次，代码配额按 `wasm` 中实际提供的条目计算。别名独立传参，每次调用创建独立实例。

`bind` 和 `remove` 默认使用 `scheme: https` 和 443 端口。[Surge 的 `[MITM]` 列表](https://manual.nssurge.com/http/mitm.md)以首个匹配项为准，应将例外放在宽泛的通配项之前。裸主机名匹配 443，端口后缀指定单个端口，`:0` 匹配任意端口。独立的 Quantumult X 列表中，排除项优先，裸主机名匹配任意端口。绑定时仍须由宿主指定精确主机名和一个非零端口。

仅用于排除解密的文档支持 `hostname = %INSERT% -*.example.org`，也支持由 `%INSERT%` 或 `%APPEND%` 引入的 `hostname-disabled` 精确条目。清单中 `http.tunnel_only` 为真，`http.disabled_hosts` 列出禁用项。宿主审查 `http.text` 后，将其作为 `text` 传给 `profile_http_module`，同时指定 `action: tunnel`、`mitm` 监听器的 `tag`、精确的 `hosts` 和一个 `port`。每个站点都要命中排除项或禁用项。安装会替换所选站点的 HTTPS 绑定。新的 CONNECT 仍需通过认证、`allowed-hosts` 和路由检查，TLS 握手由客户端与源站完成。`remove` 对后续连接生效。Rust 接口为 `MitmScripts::install_tunnel`。

明文检查支持 `[General]` 中带 `%APPEND%` 或 `%INSERT%` 的 `force-http-engine-hosts`。`http.force_http_hosts` 按顺序返回 `pattern`、`port` 和 `exclude`，以首个匹配项为准，裸主机名使用 80 端口。绑定和移除时均需指定 `scheme: http`。Rust 接口为 `install_cleartext_module` 和 `remove_cleartext`。

| 监听器 | 启用 `tls-mitm` 后的明文处理方式 |
| --- | --- |
| `mitm` | 使用绝对 `http://` 请求目标。每个请求均需通过认证并命中绑定。仅此监听器支持 HTTPS 检查与 `action: tunnel`。 |
| `http`、`mixed` | HTTP/1.1、直接使用 HTTP/2 及 h2c 升级均逐请求认证。未绑定的目标按普通路由转发。CONNECT 在建立隧道时认证。 |
| `socks5`、`mixed` | SOCKS5 在建立连接时认证。受检查的隧道要求目的地址与 HTTP `Host` 一致。经内部 SOCKS 桥接入的 TUN 流量保留原始目的 IP、来源、DSCP 和进程身份。 |

绑定由监听器标签、协议、精确主机和端口共同确定。非回环检查要求同时配置 `general.authentication` 和 `allowed-hosts`。普通监听器的主机列表仅限定检查范围。重载配置时重新核对授权。一次请求和对应响应使用同一版策略，更换绑定后新请求可使用新策略。

对符合条件的 CONNECT 和 SOCKS5 隧道，内核最多探测 16 KiB、150 毫秒。仅当请求头完整且目标为 HTTP 源站形式时才进入明文处理。除内部 TUN 桥单独授权的 [TLS 检查](#授权范围内的-tls-检查)外，其余流量沿原隧道转发。HTTP/1.1 CONNECT 要求 `Host` 与目标一致，拒绝 `Content-Length` 和 `Transfer-Encoding`。普通 HTTP/1 代理转发源站 HEAD 时保留表示长度，无需分配对应正文，发送后关闭该连接。

独立的 Quantumult X 文件可混排 `host`、`host-suffix`、`host-keyword`、`host-wildcard`、IP 规则、`hostname` 与 URL 重写。空格分隔的 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD` 和 `IP-CIDR` 支持 `DIRECT`、`REJECT`。路由按原顺序写入配置副本，HTTP 动作单独返回。主机名支持 `*` 和 `?` 通配符，精确主机名可指定端口，排除项优先。每个绑定的站点都需要监听器单独授权，匹配 URL 不会扩大模块声明的主机范围。

`request-header` 和 `response-header` 可整体替换允许的字段，替换前后字段名必须一致。部分带起始锚点的表达式可在路径的固定位置排除字面量前缀或子串。HTTP 脚本可用 `debug=0` 或 `debug=false` 显式关闭调试。首条指令前的说明文字可用独占一行的 `/*` 和 `*/` 包围。

检查响应正文时默认向源站请求 `Accept-Encoding: identity`。`bind` 可将已有的请求字段改为 `gzip`、`deflate`、`br` 组成的无重复列表，要求改写后的 URL 命中必须解码正文的响应规则。HEAD、带 `Range` 的请求和允许超限透传的脚本仍使用 `identity`。未命中正文检查时保留客户端的编码协商，显式替换为 `identity` 的规则除外。静态 `install` 只接受 `identity`。不支持通配符和质量参数。

URL 改写始终保持同源。内核默认也只返回同源的 302 和 307。对于没有上传正文的 GET 和 HEAD，宿主可在 `action: bind` 时指定 `redirect_origins`，或调用 `HttpModule::with_redirect_origins`。最多允许 64 个不同的规范源，例如 `https://search.example.org` 或 `https://search.example.org:8443`，省略默认端口和末尾斜杠。展开捕获组后，路径之前的协议、主机和端口必须与授权项完全一致。未授权时返回 502。代理仅向客户端返回 `Location`，不会跟随重定向。授权前应检查查询串可能携带的数据，尤其要注意明文 `http://` 目标。导出模块正文不包含授权。

应用搜索需先审查 `http.app_searches`，再通过 `bind` 的 `allow_app_searches` 或 `HttpModule::with_app_searches` 逐项授权。`openapp.jdmobile` 对应京东商品搜索，`taobao` 对应淘宝搜索。只允许无上传正文的 HTTPS GET。查询串必须以 `q=` 开头，捕获组须完整覆盖去掉 `jd+`、`tb+` 前缀或 `+jd`、`+tb` 后缀后的搜索词。代理解码一次，拒绝控制字符和嵌套转义，再按固定模板编码参数。是否打开应用由客户端决定。重新绑定时省略授权列表即可撤销权限。

URL 条件另支持紧邻 `$` 的定长正向后顾，以及各分支均从 `.*` 开始的部分末尾负向前瞻。后者在前缀最晚能匹配到的位置检查剩余内容。例如 `/search\?(?!.*apps=)` 会排除含 `apps=` 的查询，而 `/search\?.*(?!.*apps=)` 可以先匹配整个查询串。这两种断言不能用于生成改写捕获值。

[Quantumult X 本地响应脚本](https://github.com/crossutility/Quantumult-X/blob/4da01f5ba55ff52693e4eeb7b192e3ca1f67c545/sample.conf) 使用宿主按 HTTPS 脚本标识绑定的 WASM。`script-echo-response` 只读取请求头，`script-analyze-echo-response` 需要 `allow_body: true` 并等待读取限额内的 UTF-8 正文。两者都必须返回 `respond`。脚本报错或返回 `forward` 时，本地返回 502，不连接源站。分析模式下声明的正文长度超限时，在 `100 Continue` 之前返回 413。

Quantumult X 的 `jsonjq-request-body`、`jsonjq-response-body` 与 Surge 的 `http-request-jq`、`http-response-jq` 共用受限解析器。用单引号包裹表达式，可串联字面量赋值、`del`、`delpaths`、部分条件更新和嵌套数组筛选。例如 `.groups[].rows |= map(select(.type!=42))` 会在每组中保留 `type` 不等于 42 的记录。条件支持标量比较、`and`、`or`、`has`、`IN`、字符串 `contains` 和受限的 `test` 正则。导入时拒绝未支持的表达式，不调用外部 jq 或命令行。

每个表达式最多 16 KiB、64 项编辑，每个模块最多 2,048 项编辑和 32 条 JSON 正则。相邻且 URL 表达式和方向相同的动作合批解析，保留原始顺序和清单计数。请求和响应各最多执行四个匹配批次，每批预算为 262,144 个操作单位。解码后的正文和输出各限 1 MiB。正文 JSON 无效、键名重复、类型不匹配或执行超限时返回 HTTP 502。

带括号的条件按原顺序短路求值。可先判断字段类型再读取，例如 `select((.name | type == "string") and (.name | contains("news")))`。`any` 找到首个匹配项后停止，按访问的子项计费。对类型不兼容的值进行可选访问时没有输出，读取不存在的对象键则得到 `null`。条件更新最多包含八个 `if` 和 `elif` 分支，省略 `else` 时保留原值。循环内每次复制字面量或合并对象都会消耗执行预算。

删除列表允许可选键。筛选条件支持 `select(.target?.kind? // "" | tostring | contains("paid") | not)`，无输出、`null` 或 `false` 均取默认值。仅在这种表达式中，内核将归档中的 `?//` 连写解析为 `? //`。标准 jq 为 `?//` 定义了其他含义，交叉核对时需保留空格。

`del(.. | select(.marker?))` 先检查父对象，再访问子项。根对象命中时输出 `null`。仅当标记缺失、为 `false` 或 `null` 时才保留对象。在 `map` 中连续使用两个 `select` 时，只有通过首个条件的记录会进入第二次筛选。`all(.items[]?.kind; . != "ad")` 遇到第一个反例即停止，迭代结果为空时返回真。

字面量数组进入管道后，`index(.)` 在该数组中查找数组自身。需要保留前一条记录的字段时，用 `as $name` 绑定变量。数组实参按连续子序列匹配。下标必须是整数，负下标从末尾计数，越界得到 `null`。

受限的 `walk` 先处理子项，再处理父对象。对象条件命中后，可移除该对象、删除字段、清空匹配字段或删除列表内各对象的指定字段。也可依次执行最多八步条件操作，修改已检查的布尔字段、清空已检查的数组或移除对象。后续步骤能读取前一步的结果。删除根值会使本次改写失败。

JSON 子集还支持保留同名字段、用 `with_entries(select(.key | test(...)))` 筛选键名和可选遍历。单个选择条件内可用 `as $name` 绑定字段，与标量比较或用 `index` 查询字面量列表。条件可读取数组下标，再向对象字段写入字面量。`fromjson | .field = false | tojson` 可更新 JSON 字符串内部的布尔值。

`map(select(.items[].kind != "ad"))` 每命中一个子项就输出一次父记录。每份额外副本都在分配前扣除执行预算。受限的 `def` 只接受一种用 `map` 筛选树的形式。先丢弃命中的父记录，再沿一个指定字段处理子集合。入口与递归调用的函数名和子集合字段名必须一致。其他递归函数和通用 jq 程序在导入时会被拒绝。

表达式中的对象常量允许标识符裸键和对象尾逗号。JSON 改写要求消息正文符合严格 JSON 语法。`startswith` 可判断字符串前缀。`to_entries | map(select(...)) | from_entries` 可按键或值中的字段筛选，保留原键名。受限的 `reduce` 最多处理八组常量路径和值，检查与写入必须使用同一路径。

Map Local 的 `data-type=text` 返回 UTF-8 文本。即使 `Content-Type` 声明为 `application/json`，原文中不完整的 JSON 也会原样返回。绑定前应检查实际正文。紧凑文本含未转义的内部引号时，导入器要求字段边界明确，不会自动补全括号。

部分接口将 JSON 标为 `text/html`。Map Local 仅对不含字节 `<` 的内联 JSON 对象或数组保留该类型，同时附加沙箱内容安全策略。HTML 模板和声明此类型的文件映射会被拒绝。

HTTPS 文件映射使用混合模块导入。Map Local 省略 `data-type` 时按 `file` 处理。`http.files` 按 URL 去重，`update_interval` 采用首条规则的秒数，默认 86,400，负数表示禁用自动刷新。宿主管理缓存与更新周期，导入阶段不会打开本地路径或下载依赖。

审查 URL 后，宿主可自行获取文件，也可调用 `profile_http_module`，传入 `action: fetch` 与单个 `url` 获取 Base64 字符串。调用 `bind` 时，`files` 将清单中的每个 URL 映射到对应的 Base64 内容。最多允许 64 个 URL，每个文件上限 1 MiB，合计上限 8 MiB。同一文件由多条规则共享。更新时重新绑定完整快照。缺少文件、包含多余键或正文无效时，保留原绑定。

### 任务与面板

设置 `module: true` 后，`profile_copy` 将 `[Script]` 的非 HTTP 任务和 `[Panel]` 单独列在 `report.tasks` 中。参数可能含有凭据，绑定前应先审查。宿主负责唤醒、时区变化、事件通知、网络访问和可选的 `context` 对象。内核不会自行轮询事件或从 `script-path` 下载代码。

缺少 `#!arguments` 声明的导出文件可通过 `arguments` 显式传入字符串，支持完整的 `cronexp={when}` 字段、该任务的 `argument="[{user},{password}]"` 列表和面板的 `update-interval={{{seconds}}}`。所有引用的值都要提供。此类替换不会改动 URL、正则和规则。列表值禁止包含分隔符、引号、反斜线、控制字符和首尾空白。展开后的任务清单应按敏感数据保护。

`generic` 脚本可带 `#!PROFILE-VERSION-REQUIRED` 前缀，最低配置版本可填 1 至 10，任务清单将该值保存在 `profile_version_required`。超出范围或给其他类型脚本加此前缀都会导致严格导入失败。

| `profile_tasks` 动作 | 输入与结果 |
| --- | --- |
| `bind` | 传入 `tag`，将 `report.tasks.text` 原样传给 `text`。`wasm` 将每个不同的脚本路径映射到 Base64 字节。静态面板无需代码。替换成功后重建缓存，失败时保留原绑定。 |
| `next` | 传入 `tag`、定时任务 `name`、`unix_seconds` 和本地 UTC 偏移 `offset_minutes`（−840 至 840）。返回下次触发的 Unix 秒数或 `null`。时区或夏令时变化后需重新计算。 |
| `run` | 传入 `tag`、`name`、`trigger` 和可选的 `context`。`cron` 还需要两个时钟字段。执行后返回 `output` 和用量 `usage`，未命中或重复的定时触发返回 `null`。 |
| `remove` | 传入 `tag`，返回该绑定此前是否存在。 |
| `interfaces` | 返回接口流量、当前速率和峰值。省略 `counters` 时读取系统接口，也可传入 `{"wlan0":{"in":1024,"out":512}}` 这样的累计收发字节数。 |
| `measure` | 传入 `kind` 和 1 至 30,000 的 `timeout_ms`，执行一次测量。宿主把返回值作为 `context` 传给 `run`。 |

`interfaces` 与 `measure` 仅由宿主显式发起，无需绑定标签。模块不能自行调用。系统采样与宿主计数分开保存，间隔短于 250 毫秒的采样合并计算速率。平台权限受限时可由宿主提供计数。

每实例同时只允许一次测量，单次测量中的请求共用截止时间。阻塞 DNS 查询超时后，测量槽保留至工作线程退出。HTTPS 校验对端身份，不跟随重定向。`flush: true` 同时替换普通、直连和代理拨号的易失性缓存，包含备用解析及动态策略。任一缓存忙时全部保持原状。持久化方案和仅含静态主机的配置拒绝清空。监听器缓存独立维护。

| 测量类型 | 输入与范围 |
| --- | --- |
| `dns` | 传入 `host` 和布尔值 `flush`。设为 `true` 时先清空本实例的内存 DNS 缓存，再解析域名。解析器另有 I/O 超时。 |
| `subscription` | 传入 HTTPS `url` 与 `offset_minutes`。读取 HEAD 成功响应中唯一的 `Subscription-Userinfo` 头。含访问令牌的 URL 应保密。 |
| `speed` | 传入 1 至 4 的 `mib` 和 `offset_minutes`。从 Cloudflare 下载指定 MiB 的数据，另测一次 204 请求延迟。 |
| `connectivity` | 并行访问 [measure.rs](../src/engine/module_tasks/measure.rs) 中的五个固定站点。收到 HTTP 错误响应时仍可记录延迟。 |
| `warp` | `proxy` 为带端口的回环 HTTP 代理地址。两次 Cloudflare trace 请求均通过该代理建立 CONNECT 隧道。任一地址族成功即可返回结果，两者均失败时返回错误，不回退直连。 |

手动调用使用 `manual`。事件触发使用清单声明的 `network-changed`、`notification`、`engine-started` 或 `profile-reloaded`。五字段 cron 允许宿主在命中的分钟内唤醒，六字段 cron 按秒判断。执行失败后可在同一时隙重试。

面板按面板名调用。`auto-interval` 在正数刷新间隔内复用缓存，间隔非正时关闭自动执行。`button` 主动刷新，`cached` 读取最近一次通过校验的结果或初始字段。命中缓存时 `usage` 为 `null`。脚本可返回最多 1,024 字节的私有字符串 `state`，供下次执行读取。失败时保留上次的输出与状态。

宿主依据 `wake_system` 安排唤醒，依据 `script_update_interval` 审查替代程序更新。声明中的 `timeout` 以秒计，供宿主调度参考。WASM 同步执行，采用 fuel 预算。网络测量使用独立的 `timeout_ms`。

使用 `cargo build --locked --manifest-path scripts/traffic-panel/Cargo.toml --target wasm32-unknown-unknown --release --jobs 1` 构建六个面板。将 `scripts/traffic-panel/target/wasm32-unknown-unknown/release/corduit_traffic_panel.wasm` 编码为 Base64，按任务清单中的精确脚本路径绑定。WASM 通过 `script_path` 选择实现，`input.initial` 提供面板原始字段。

| 面板 | `run.context` 字段 |
| --- | --- |
| 流量 | `interface` 最多包含 64 个接口。每项包含累计字节数 `in`、`out` 和以字节每秒计的 `inCurrentSpeed`、`outCurrentSpeed`、`inMaxSpeed`、`outMaxSpeed`。 |
| DNS | `latency_ms`、`flushed`。按钮刷新要求 `flushed: true`。除非设置 `server=false`，宿主还需补充最多 32 项的 `servers` 数组。 |
| 订阅 | `subscription_userinfo`、`unix_seconds`、`offset_minutes`。 |
| 下载 | `bytes`、`elapsed_ms`、`latency_ms`、`unix_seconds`、`offset_minutes`。 |
| 连通性 | `latency_ms` 包含 `Baidu`、`Bilibili`、`Github`、`Google` 和 `Youtube` 各自的毫秒数。 |
| WARP | 有效的 `ipv4` 或 `ipv6` 结果包含 `ip`、`loc`、`colo`、`warp`。可选 `account` 含 `account_type`。`free` 和 `limited` 还需提供以字节计的总量 `premium_data` 和余量 `quota`。 |

每个引擎最多保存 32 个绑定和 8 MiB 任务 WASM，最多同时执行四项。每份任务清单最多 256 KiB，包含至多 32 个脚本和 32 个面板。本地接口限制单个 WASM 为 4 MiB。每次运行可用 16 MiB 线性内存和 1,000 万执行预算，JSON 输入与输出各限 64 KiB。[面板 WASM](../scripts/traffic-panel/src/lib.rs) 按脚本路径展示流量、DNS、订阅用量、连通性、下载速度或 WARP 状态。WARP 账户信息可由宿主提供，面板无需注册令牌或私钥。

## 构建本地策略

在仓库根目录运行，使用 Cargo 默认产物目录。

```sh
rustup target add wasm32-unknown-unknown
cargo build --locked --manifest-path scripts/profile-policy/Cargo.toml --target wasm32-unknown-unknown --release
cargo build --locked --manifest-path scripts/profile-policy/Cargo.toml --target wasm32-unknown-unknown --release --example route
RUST_MIN_STACK=16777216 cargo test --locked --all-features --test profile_policy -- --ignored --test-threads=1
```

在 PowerShell 中，先执行 `$env:RUST_MIN_STACK = '16777216'`，再运行测试命令。

产物为 `scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm`。请先用已审查的源码编译模块，再运行上述集成测试。测试通过正式接口验证节点组、多跳链路、DNS、规则提供器和最终路由。默认执行路径逐一核对 512 个节点及其顺序。单独的 `TrustedProfileScript` 测试验证策略模块能保留 10,000 个节点并拒绝第 10,001 个。默认路径可能更早耗尽执行预算。需要验证本地规则快照时，将 `CORDUIT_POLICY_MRS_DIR` 指向包含 `geosite/` 和 `geoip/` 的目录。测试期间不会下载外部规则。

[策略文件](../scripts/profile-policy/policy.json)在编译时嵌入，修改后需要重新构建。模块读取输入的 `proxies`，重新生成仅监听回环地址的配置。它会清理不可见字符、合并连续空白、剔除流量提示，按地区、倍率和家宽标签生成非空分组。归一化后名称相同且内容一致的节点合并。内容冲突则转换失败。`custom-proxies` 用于增加本地节点，`exclude-groups` 可按分类排除节点。嵌入私人节点凭据后，模块文件本身也应按密钥管理。

节点名称归一化后再解析 `dialer-proxy`。出口名称保留给静态中继组。缺失中继、循环引用或超过八跳会使转换失败。内核检查各跳允许的传输协议。末跳符合条件并显式启用 UoT 时，生成的多跳组也可转发 UDP。[多跳传输约束](Transports.zh-CN.md#故障切换与多跳代理)

| 策略选项 | 作用 |
| --- | --- |
| `region-flags`、`regional-auto`、`regional-smart` | 控制地区旗帜前缀、区域自动选择和智能选择子组。 |
| `remote-rules` | 从经 jsDelivr 分发的 `appshubcc/bett-rules` 生成 MRS 声明。关闭后只保留 `profile` 中的本地规则。启用前应审查来源和缓存目录。 |
| `minimal`、`include-all-in-services` | 极简模式省略区域和服务组。生成服务组时，可以将单个节点也加入备选项。 |
| `block-foreign-quic` | 启用远程规则后，拒绝未命中 CN 域名及 IP 规则集的已识别 QUIC 流量，适用于任意端口。未识别的 UDP 流量继续匹配后续规则。 |
| `import-node-dns` | 默认关闭。仅对保留的订阅服务器名称展开 hosts 和分组 DNS 选择器。本地节点的 hosts 和 DNS 策略优先。IP 字面量上游可保留完整限定的 TLS 身份。 |

策略依据参考脚本用 Rust 编写，为生成配置中已声明的域名提供器添加 Fake-IP 排除项。导入节点 DNS 时使用域名模式。内核的两张上游策略表也支持 `rule-set:` 和 `geosite:`。[参考脚本](https://github.com/AIsouler/MyClash/blob/main/Script/concordScript.js)

导入使用参考脚本的域名标签语义。`+.example` 匹配域名本身及其子域，`.example` 匹配子域。`node.*.example` 和 `*.edge.test` 中的每个星号只匹配一级。导入结果只写入保留节点的精确名称，已匹配本地 Corduit 节点策略的名称继续使用本地设置。

## WebAssembly 接口

[Rust 路由示例](../scripts/profile-policy/examples/route.rs) 用 NextJson 读取请求元数据，匹配用户代理以 `Demo/` 开头、目标位于 `https://example.org/assets/` 下的 GET 和 HEAD 请求。构建后运行以下命令，将输出用引号包围，写入 `wasm-scripts` 下的 `asset`，再用 `SCRIPT,asset,DIRECT` 引用。

```sh
python -c "from pathlib import Path; print(Path('scripts/profile-policy/target/wasm32-unknown-unknown/release/examples/route.wasm').read_bytes().hex())"
```

| 项目 | 配置转换 | 路由条件 |
| --- | --- | --- |
| 执行时间 | 启用前由宿主调用 | 执行 `WASM,<十六进制模块>,<出站>` 或 `SCRIPT,<名称>,<出站>` 时 |
| 输入 | UTF-8 JSON 对象 | 14 个 `i32` 或最多 64 KiB 的 UTF-8 JSON，见[参数表](Rules.md#webassembly-路由条件) |
| 返回值 | 经导入器校验的配置 | `matches` 或 `matches_json` 返回 `i32`，零表示未命中 |
| 默认预算 | 模块 4 MiB，线性内存 64 MiB，基础执行预算 1 亿，每个输入 JSON 字节增加 4,096，总计最多 6 亿 | 主表和所有子表合计最多 64 个模块、4 MiB，每实例内存 4 MiB，每次决策共享 250,000 执行预算 |
| 失败行为 | 返回 `ScriptError`，不启用 | 编译失败阻止安装新表，运行异常直接拒绝连接，`NOT` 也不例外 |

`ProfileScript::compile` 接受无导入的二进制模块。每次执行都创建独立的 Store。宿主把 JSON 或 YAML 转成 JSON，调用 `alloc(len: i32) -> i32`，向导出的 `memory` 写入输入，再调用 `transform(ptr: i32, len: i32) -> i64`。高 32 位为无符号输出偏移，低 32 位为字节数，允许原地返回。空结果、越界、无效 UTF-8 或配置校验失败都会终止转换。`apply` 返回 `ImportedConfig`，`apply_json` 保留通过校验的原始 JSON 字段，便于宿主编辑。

Corduit 的 [wasm32 解释器](../src/engine/wasm_vm.rs)先校验再执行，使用显式调用栈。支持标量整数和浮点、结构化控制流、直接和间接调用、可变全局变量、一块线性内存和批量内存操作。运行时不使用 JIT。暂不支持 WASI、SIMD、线程、`externref` 和 memory64。遇到不支持的指令会拒绝编译。

模块可使用一张 `funcref` 表，支持主动、被动和声明式元素段、`ref.null`、`ref.func`、`ref.is_null`、带类型的 `select` 以及 `table.init`、`elem.drop`、`table.copy`、`table.fill`、`table.grow` 等表操作。函数表和元素段状态按实例隔离。间接调用遇到空引用或签名不匹配时会触发陷阱。宿主函数接口只接受标量。

`apply_with_limits(source, memory_bytes, fuel)` 可降低默认上限。初始化、函数调用、扩容和批量复制都会消耗预算。短整数路由条件只允许向前跳转，执行前按编译后的指令表长度从本次路由的共享预算中扣费。不同版本的执行预算不宜直接比较。

`apply_metered` 和 `apply_trusted_metered` 返回通过校验的配置和本次调用的 `ScriptUsage`。执行预算包括实例初始化、启动函数、`alloc` 和 `transform`。线性内存按执行结束时的字节数统计。统计不包括宿主内存、宿主函数和配置校验开销。

在策略测试命令中加入 `--nocapture` 即可查看 fuel 和内存用量。下表使用合成的 SOCKS5 节点、Windows x64 上的 0.4.9 解释器，以及 SHA-256 为 `c0ed6370ffad212e5479b4f1693e27bb417c286910044def1bedee69256529f0` 的策略模块。[测试源码](../tests/profile_policy.rs)

| 节点数 | 执行入口 | 输入 JSON 字节 | 输出 JSON 字节 | 消耗的 fuel | 线性内存字节 |
| ---: | --- | ---: | ---: | ---: | ---: |
| 512 | 默认 | 38,193 | 163,779 | 30,888,500 | 2,621,440 |
| 10,000 | 受信 | 767,793 | 3,023,787 | 667,382,429 | 25,493,504 |

一万个节点的测试输入超过默认 600,000,000 fuel 上限。实际消耗还取决于订阅内容和策略逻辑。对未经审核的模块应保留默认限制。

`ProfileScript::apply_trusted` 仅适用于经过审核且由运营方控制的代码。回调接收 `engine::script::Linker` 与 `Store`。通过 `Linker::define` 注册带类型的函数，回调可访问宿主状态、临时借用的内存与标量位模式。`Store::set_limits` 可限制内存、表项数和执行预算。未设置时关闭默认执行上限和模块字节数上限，保留解码器结构限制和配置校验。若需强制终止，请在设有操作系统资源限制的独立进程内运行。订阅无法开启该入口。

重复执行同一份受信脚本时，可调用一次 `engine::script::TrustedProfileScript::compile(&bytes)`，在线程间共享编译结果。每次调用 `apply` 或 `apply_metered` 时传入配置文本、宿主状态与配置回调，单独授权导入函数、设置可选限制。线性内存、全局变量和表均重新初始化。

`TrustedProfileScript::apply_json` 会校验可移植的端点配置，并返回保留 Clash 字段的原始 JSON。桌面示例 `profile_worker --reviewed-stdio-v1` 每次只运行一个经审查的模块，不提供宿主导入。向标准输入依次写入两个小端 `u32` 字节数、WASM 模块和 UTF-8 源文档，模块和文档分别限 16 MiB。读取标准输出并等待成功退出期间保持输入管道打开，关闭输入即可终止进程。这样无需向命令行参数或临时文件写入配置。进程没有设置指令和线性内存预算，脚本仍可能耗尽系统资源。

## WebDAV 版本控制

`WebDavProfile::new` 需要指向一个具体文件。Rust 客户端只允许对字面回环 IP 发起匿名 HTTP 请求。远程访问和带凭据的请求必须使用 HTTPS。使用 `.basic(user, password)` 或 `.bearer(token)` 单独传入凭据。请求不跟随重定向，默认超时 30 秒。

| 调用 | 条件 | 结果 |
| --- | --- | --- |
| `fetch(None)` | GET | 返回配置和可选的强版本标记 |
| `fetch(Some(&rev))` | `If-None-Match` | HTTP 304 返回 `None` |
| `store(&profile, None)` | `If-None-Match: *` | 仅创建，保存原生 JSON |
| `store(&profile, Some(&rev))` | `If-Match` | 仅更新指定版本 |

版本标记与资源地址绑定。缺失、重复或弱 ETag 都不能授权覆盖。收到 412 时应重新读取并比较远端变化，处理冲突后再提交。上传成功也可能没有新版本标记。服务端必须正确执行条件请求。

ArcadiaPlus 使用自己的 HTTPS 客户端，备份存储中的源配置，保留 Clash 格式。替换同名文件前需要确认，导入会新增本地副本，登录凭据仅在本次操作内使用。备份可能包含明文节点密码、密钥和订阅地址。TLS 只保护传输过程，远端文件和历史版本均应限制访问。

## 授权范围内的 TLS 检查

启用 `tls-mitm` 后可配置 `mitm` 入站。建议绑定回环地址并设置精确的 `allowed-hosts`。非回环监听同时要求主机列表和 `general.authentication`。可使用内联 PEM 对 `ca-cert`、`ca-key`，或持久化文件对 `ca-cert-file`、`ca-key-file`。全部省略时生成临时 CA。私钥目录应仅对宿主进程开放。授权测试设备只安装公开 CA 证书，测试结束后移除信任。

客户端通过 CONNECT 建立隧道。代理会核对 TLS 提供的 SNI、内层 `Host` 或 `:authority` 和绝对请求目标。上游使用独立信任根，私有根需通过 `upstream-ca-cert` 提供。签发 CA 不会自动获得上游信任。HTTP/1.1 流式转发会校验消息分帧、重新生成分块长度，每个消息体上限 4 GiB。检查范围不含协议升级和 HTTP/3。启用证书固定的客户端可能拒绝连接。

部分 Quantumult X 主机名的首个标签中间含下划线，如 `api_dq.example.test`。QX 的 `hostname`、`mitm` 监听器的 `allowed-hosts` 和 HTTPS 绑定都须列出该精确主机名，SNI 必须存在且匹配。通配符无法授予此权限。明文请求、TUN 检查、透明转发的 CONNECT 隧道和 DNS 服务标签不适用。客户端能否校验证书仍取决于平台对这类主机名的支持。

#### HTTP/2 协商

Surge `[MITM]` 含正向主机列表时可设置 `h2 = true`。模块未声明 `h2` 时，宿主可在审查后用 `allow_h2: true` 或 `HttpModule::with_http2()` 为本次 HTTPS 绑定启用 HTTP/2。该授权不会写入导出文本。模块显式指定 `h2 = false` 时禁止覆盖。与模块声明冲突的 `allow_h2: false`，以及同时启用 HTTP/2 和 `allow_state` 的请求，都会导致绑定失败。

客户端与源站独立协商 ALPN。每个 HTTP/2 流必须使用 HTTPS，并匹配授权主机与端口。撤销绑定后，同一连接上的新流返回 403。已开始处理的请求沿用原策略直至响应完成。

内核缓冲完整消息。每条接受检查的 HTTP/2 连接最多容纳 128 个流，共享 64 MiB 正文预算。每条连接可同时处理 4 个请求，全进程最多并行处理 128 个。重置单个流会取消对应的排队任务或正在进行的源站请求。每个请求新建一条校验证书的 HTTP/2 或 HTTP/1.1 源站连接，已发送的 POST 不会换协议重发。HTTP/2 响应可保留 `grpc-status`、`grpc-message` 和 `grpc-status-details-bin` 尾部字段。暂不支持双向流式 RPC。

接受检查的 HTTP/2 请求可携带一个最长 256 字节的 `Content-Digest` 尾部字段。按 [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) 字典格式填写 `sha-256`、`sha-512` 或两者，不带附加参数。所有摘要都须匹配解码前的正文。摘要错误或命中请求正文处理规则时，内核在连接源站前返回 HTTP 400。其他尾部字段、重复字段、同时在请求头和尾部声明摘要都会重置该流。转发到 HTTP/2 源站时保留尾部字段，转发到 HTTP/1.1 时在结束块后写入摘要。

客户端使用受检查的 HTTP/2 时，内核还会校验 HTTP/2 源站及 HTTP/1.1 分块响应的 `Content-Digest` 尾部字段。长度和算法限制与请求相同，校验在解压前进行。摘要错误、尾部字段重复或响应头与尾部同时声明摘要时返回 HTTP 502。原样转发正文时保留已验证的尾部摘要，执行正文处理后将其移除。仅在普通响应头中声明摘要不会触发这项校验。

#### TUN 连接

对声明了 [`tcp-connection = true`](https://manual.nssurge.com/book/understanding-surge/cn/) 的 Surge 模块，宿主可在本进程 TUN 使用的 `socks5` 或 `mixed` 入站设置 `tun-mitm`，指向同一配置的 `mitm` 监听器标签。审查后在该检查监听器上绑定精确的 HTTPS 主机与端口。两个监听器的 `allowed-hosts` 同时生效，模块不能选择桥接入口和签发 CA。

只有本进程登记的流量才可进入检查。内核要求完整的 ClientHello、匹配的 SNI，以及双方都支持的 `http/1.1` 或 `h2`。桥接目标为域名时还须与 SNI 一致。外部 SOCKS 客户端和不符合条件的流量保留原始 TLS 会话。路由保留 TUN 来源、DSCP 和进程信息，目标为 IP 时仍拨原地址。已建立的 TLS 连接也会逐请求复核当前绑定。

### HTTP 策略

Rust 宿主通过 `engine.proxy_manager().inbound_manager().mitm_scripts()` 取得策略表，调用 `install(tag, host, port, wasm)` 安装已审查的二进制模块。绑定键包括入站标签、规范化域名或不带方括号的 IP、目标端口，三者需精确匹配。监听器仍会检查主机白名单。每个引擎单独管理策略，重载配置时保留绑定。复用标签前可调用 `remove(tag, host, port)` 移除旧策略。编译失败保留原绑定。一次请求与对应的最终响应始终使用同一版模块。

[HTTP 策略接口](../src/engine/inbound/mitm/policy.rs)沿用配置转换的 `memory`、`alloc` 和 `transform` 导出。请求阶段在上游拨号前执行，响应阶段在发送最终响应头前执行。策略生效时，代理在本地处理 `100-continue`，不转发上游临时响应。每次调用接收独立 JSON 对象，包含 `phase`（`request` 或 `response`）、`method`、`host`、`port`、`path`、`user_agent`、`content_type`、`status`。请求的状态码为零，响应的用户代理为空。模块脚本还接收 `script_path`、`has_query` 和已声明的 `argument`。路径不含查询串，Cookie 和认证头仅由代理处理。路径、用户代理和脚本参数仍可能包含敏感信息。

| `action` | 输出字段与行为 |
| --- | --- |
| `forward` | 可选 `path` 替换请求路径，原查询串保持不变。路径须以单个斜杠开头，使用可见 ASCII 字符，禁止查询串、片段和反斜杠。可选 `headers` 使用小写字段名，值为最多 4,096 字节的可打印 ASCII 字符串，`null` 表示删除。 |
| `respond` | 必须提供数字 `status` 与 UTF-8 字符串 `body`。允许的状态码为 200、400、403、404、410、429、451、500、502 和 503。默认为纯文本。可选的 `content_type` 仅允许 `application/json`，此时正文须通过 JSON 校验。响应携带 `no-store` 和 `nosniff`，HEAD 请求省略消息体。 |
| `redirect` | 须在输入元数据中获得 `response_redirect: true`。输出仅另含 `location`，其值须为带路径的绝对 HTTPS URL，最多 8,192 个可见 ASCII 字节。宿主核对目标源后返回空正文 302，附带 `no-store` 和 `Referrer-Policy: no-referrer`。 |

可修改的请求头为 `user-agent`、`accept`、`accept-language`、`dnt`、`sec-gpc`。可修改的响应头为 `cache-control`、`referrer-policy`、`x-robots-tag`、`server`。模块无法修改方法、目标主机、凭据和分帧字段。返回 `{"action":"forward"}` 时保留原消息。返回 `{"action":"respond","status":403,"body":"Blocked"}` 时由本地直接应答。

模块上限为 4 MiB，仅处理消息头时结果上限为 64 KiB。每次执行最多使用 16 MiB 线性内存和 1,000 万执行预算，每个引擎最多并发执行四次。运行异常、无效输出及执行额度耗尽均返回 HTTP 502。

独立 `install` 策略按流转发消息体。`bind` 路径仅在命中正文转换规则时缓存消息体，编码和解码后的输入均限制为 1 MiB。支持 identity、gzip、使用 zlib 封装的 deflate 和 Brotli（`br`）。每条消息只允许一层编码。Brotli 和 deflate 要求完整数据流，拒绝尾随字节。文本替换要求 UTF-8。已授权的脚本声明 `requires-body=true` 后接收 `body`，启用 `binary-body-mode=true` 时接收 `body_base64`，可在 `forward` 结果中返回对应字段。内核在转换后重新生成消息分帧并清除失效的缓存校验字段。

[Surge 脚本](https://manual.nssurge.com/scripting/overview.md)在请求和响应方向各选首个匹配项，再决定是否缓存正文。`requires-body=1` 时，正数 `max-size` 可调低字节上限，零和 `-1` 沿用内核上限。`requires-body=0` 时可保留非负的 `max-size`，脚本仍无正文权限，该值也不限制上传。需要正文的脚本遇到上传超限时返回 413。响应超限时跳过选中的脚本，不尝试后续脚本。若仅该脚本需要正文，内核保留原始编码和缓存校验字段，继续执行响应头规则。其他必须执行的正文编辑仍受内核上限约束。Quantumult X 脚本可按顺序执行。

### 响应过滤器

对于已授权的 UTF-8 响应，模块可额外导出 `transform_http_text_v1(ptr: i32, metadata_len: i32, body_len: i32) -> i64`。内核调用一次 `alloc`，依次写入不含 `body` 的 JSON 元数据和未经转义的正文。返回值沿用 `transform` 的指针与长度编码。仅返回 JSON 决策时保留原正文。替换时，在 `forward` 决策后写入一个 NUL 字节，再附上允许为空的 UTF-8 正文。决策中重复指定正文会被拒绝。

`binary-body-mode=true` 的响应可使用同签名的 `transform_http_binary_v1`。元数据后为原始字节，省略 `body_base64`。单字节 `00` 表示保留原文，`01` 后的全部字节表示替换正文，允许为空。其他返回格式及超过声明上限的输出均无效。此接口只允许替换正文。请求及未导出相应函数的模块沿用 JSON 接口。

执行 `cargo build --locked --manifest-path scripts/response-filter/Cargo.toml --target wasm32-unknown-unknown --release` 构建 [Rust 过滤器](../scripts/response-filter/src/lib.rs)。使用 `module: true` 调用 `profile_copy`，审查返回的 HTTP 动作，随后在 `mitm` 监听器上绑定 `http.text` 并指定 `allow_body: true`。将 `scripts/response-filter/target/wasm32-unknown-unknown/release/corduit_response_filter.wasm` 编码为 Base64，按 `http.scripts` 中的精确标识传入 `wasm[script_path]`。该实现处理下列 443 端口 HTTPS 响应。

| 归档模块 | 脚本标识 | 响应处理 |
| --- | --- | --- |
| `amappure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Amap/AmapPure.v7.js` | `ai.amap.com` 的首页事件流，以及 `m5.amap.com`、`m5-zb.amap.com` 的打车卡片、个人页排序、地图图层与通知。 |
| `xiaohongshu-adblock` | `https://github.com/fmz200/wool_scripts/raw/main/Scripts/xiaohongshu/xiaohongshu.js` | `xiaohongshu.com` 下 `edith`、`rec`、`www` 的搜索、开屏、部件、信息流、评论和媒体响应。使用默认的 2160 图片设置，仅保留 HTTPS 媒体地址。 |
| `xiaocanpure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v13.js` | 处理 `gw.xiaocantech.com/rpc` 的部分资源位、主题、实验、弹窗和营销字段。`kk` 和 `jg` 控制首页图标的显示与排序。声明的正文上限为 512 KiB。 |
| `xiaocanpure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v14.js` | 增加 `ks` 开关。默认移除 `ExperimentService.CheckUserInGroup` 的分组 480 及 `ExperimentService.IndexTracking` 中实验 182 的分组。两版均使用 Gate v13。 |
| `xiaocanpure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.Gate.v13.js` | 对命中声明的广告 SDK 策略、聚合与请求接口返回本地 JSON。 |
| `xianyupure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xianyu/XianyuPure.v8.js` | 处理 `acs.m.goofish.com` 和 `g-acs.m.goofish.com` 的部分 MTOP 响应，涵盖首页标签、搜索、详情和个人页。模块声明上限为 2 MiB，内核实际限制为 1 MiB。 |
| `xianyupure` | `https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xianyu/XianyuPure.v9.js` | 沿用 v8 的 MTOP 过滤和正文上限。设置请求可携带时间戳查询参数，无需读取请求正文。 |
| `sg-212` | `https://raw.githubusercontent.com/app2smile/rules/master/js/adsense.js` | 处理穿山甲、优量汇及快手联盟接口，按请求方法和响应字段返回对应的无广告结果。 |
| `sg-230` | `https://raw.githubusercontent.com/Maasea/sgmodule/master/Script/WeRead/weread.js` | 处理微信读书 `i.weread.qq.com` 的七条路径，区分两种大小写的阅读统计接口。圈子入口用宿主时间生成 `synckey`。 |
| `sg-400` | `https://raw.githubusercontent.com/app2smile/rules/master/js/qq-news.js` | 移除腾讯新闻频道和专题的 `ad_list` 组件，在其余四个声明接口中清空 `adList`。 |
| `sg-437` | `https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-json.js` | 处理贴吧的开屏、批量广告、同步配置、看图、吧页、推荐、帖子详情和列表。保留业务错误响应。 |
| `sg-437` | `https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js` | 处理 HTTP 200 的 Protobuf 响应，移除直播、广告、商品及小说推荐。`per_filter_video=1` 额外过滤推荐页视频帖。 |
| `sg-438` | `https://raw.githubusercontent.com/app2smile/rules/master/js/qidian.js` | 处理起点开屏、跳转、每日导读、书架悬浮广告、iOS 标签及阅读器配置，保留 `CloudSetting.TeenShowFreq`。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/caixinads.js` | 在 `gg.caixin.com/s` 调整紧凑 JSON 的 `sday`、`eday` 和个位数 `intval`，要求授权 `c=3362`。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/coolapk.js` | 在 `api.coolapk.com` 过滤酷安首页、数据列表、评论和商品推荐字段，仅限归档声明中的四条 `/v6/` 路径。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/xiaohongshu.js` | 在 `edith.xiaohongshu.com` 调整开屏广告组与素材时间、过滤首页 `is_ads` 条目，从启动配置中移除 `store`、`splash`、`loading_img`。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/fly.js` | 在 `47.100.65.202` 的 `threadpost` 首屏清空 `Variables.data.threaddetail` 下六个广告字段，要求授权 `page=1`。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/startup.js` | 在 `api.m.jd.com/api` 调整 `data.materialList` 的展示时间，要求授权 `functionId=delivery_show`。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js` | 在 `api.m.jd.com/client.action` 根据 `functionId=hotWords` 或 `functionId=hotSearchTerms` 分别清空热词与标签、热门搜索建议。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/shunfeng_json.js` | 在 `ccsp-egmas.sf-express.com` 的顺丰 `queryInfoFlow` 响应中仅保留 `adverId` 为 2833 的条目。 |
| `qx-0` | `https://github.com/ddgksf2013/Scripts/raw/master/stay.js` | 在无查询串的 `api.shenyin.name/stay-fork/browse/featured` 移除 Stay 精选列表中的 `promoted` 条目。 |
| `qx-97` | `https://raw.githubusercontent.com/NobyDa/Script/master/QuantumultX/File/Wechat.js` | 在 `mp.weixin.qq.com/mp/getappmsgad` 清零 `advertisement_num`，清空 `advertisement_info`，删除顶层 `appid`。要求至少存在一个广告字段，保留微信错误响应。 |
| `qx-98` | `https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_main.js` | 按 v0515.1 默认设置，在 `api.weibo.cn` 和 `mapi.weibo.com` 处理部分 `/2/` 时间线、卡片、搜索频道、消息、评论、个人页、详情菜单、提醒、签到与直播入口。保留皮肤权限和打赏字段，未接入持久化偏好。 |
| `qx-98` | `https://raw.githubusercontent.com/zmqcherish/proxy-script/main/weibo_launch.js` | 在 `sdkapp.uve.weibo.com` 和 `wbapp.uve.weibo.com` 清空 Lua 的 `cached_ad.ads` 或 PHP 的 `ads`。PHP 响应中将非零后台延时设为 86,400,000，关闭已启用的开屏标志，并保留或补齐一个 `OK` 结束标记。 |
| `qx-151` | `https://raw.githubusercontent.com/irenemsIrenes/profiles/master/Quantumult/X/js/people-news.js` | 在 `app.peopleapp.com/Api/<数字>/HomeApi/getContentList` 过滤 `data` 中 `view_type` 以 `advert` 开头的条目，区分大小写。 |
| `qx-236` | `https://github.com/ddgksf2013/Scripts/raw/master/amap.js` | 在明确绑定的 `amap.com` 子域名处理开屏时间、首页卡片、消息、个人页卡片和搜索热词。 |
| `qx-266` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amap.js` | 在归档限定的五个主机上额外处理通知、推广资源、附近推荐和部分配置。明文 AMDC 规则单独绑定。 |
| `qx-267` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/zhangshanggongjiao.js` | 在掌上公交 `wx.mygolbs.com/WxBusServer/ApiData.do` 中，将键名以 `Ad` 或 `Ad_ab` 结尾且值为数字 `1` 的标志置零。 |
| `qx-267` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/applet.js` | 在归档声明且已绑定的主机上处理 WordPress 文章列表和数字 ID 详情页，清理广告标志、广告位 ID 以及 JSON 字符串中的 `adunit` 后缀。 |
| `qx-269` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bing.js` | 在 `sapphire.api.microsoftapp.net/config/api/v1/get` 中按类别和名称过滤 `data.apps`。 |
| `qx-270` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/caiyun_json.js` | 在彩云天气声明的三个内容主机上处理活动、发现页信息流、功能链接、横幅、专题、首页推广、消息及弹窗。归档主机列表未包含 `biz.cyapi.cn`，账户响应保留原文。 |
| `qx-271` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/cainiao_json.js` | 在已绑定的菜鸟子域名上处理个人页、首页、合并首页的 `@0` 至 `@3` 和广告热词。保留 MTOP 错误及未修改字段的原始字节。 |
| `qx-272` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/chelaile.js` | 在车来了声明的五个主机上，处理单个 `YGKJ` 帧内的 `jsonr.data.cityList`。保留“首页”“我的”和“路线规划”，删除这些项的 `picUrl` 及 `clickIconUrl`。 |
| `qx-276` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/keepStyle.js` | 在 `api.gotokeep.com` 处理 Keep 个人页、`/config/v3/basic` 和 `/twins/v4/feed/course`。标签和课程模块均可采用数组或键值对象。 |
| `qx-281` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/reddit.js` | 限定无查询串的 `https://gql-fed.reddit.com/`。在 `data.*.elements.edges` 中删除类型为 `AdPost`、`adPayload` 为真值或含 `AdMetadataCell` 的节点，并将 `data` 内的两项广告个性化标志置为 `false`。 |
| `qx-282` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/smzdm_json.js` | 处理什么值得买的开屏、首页组件、好价、文章推荐、搜索、标签、百科及横幅等十条路径。好价和百科列表对空值 `ad_banner_id` 分别处理。 |
| `qx-284` | `https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js` | 在 `tiebac.baidu.com` 处理吧页、列表、帖子详情和推荐页。须在绑定时指定二进制接口。 |
| `qx-288` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/ximalaya_json.js` | 仅在明确绑定的 `ximalaya.com` 子域名处理分类、两种轮播格式、发现页信息流及服务入口。含两个元素的 `header` 保留第二项的位置。 |
| `qx-286` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_json.js` | 过滤微博的部分时间线、视频、评论、卡片、搜索结果、个人页、超话、详情菜单、直播入口、开屏广告、提醒及国际版响应。保留错误响应和 SDK 的 `OK` 结束标记。 |
| `qx-286` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_info.json` | 在 `a=get_searching_info` 时返回归档搜索框模板。 |
| `qx-286` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weibo_search_topic.json` | 在信息流形式的 `a=search_topic` 请求中返回归档话题模板。 |
| `qx-290` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/bilibili_cc.js` | 在 `aisubtitle.hdslb.com` 和 `i0.hdslb.com` 的 `/bfs/subtitle/` 下，仅对 `.json` 文件中 `body[].content` 的字幕执行繁转简。 |
| `qx-294` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/weixin110.js` | 经 `response_redirect` 显式授权后，对指定微信确认页返回本地 302。 |
| `qx-296` | `https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/douban.js` | 处理 `m.douban.com` 下 `home_guide`、`movie`、`tv`、`book`、`group`、`music` 六类移动网页。搜片链接需显式设置 `search=1`。 |
| `qx-313` | `https://raw.githubusercontent.com/id77/QuantumultX/master/Script/zhihu.js` | 在 `www.zhihu.com/question/<id>`、其 `/answer/<id>` 回答页及 `zhuanlan.zhihu.com/p/<id>` 专栏页移除 iOS 应用横幅并添加本地阅读样式。标识仅接受十进制数字。 |

`sg-` 和 `qx-` 编号对应固定版本的 ClashModule 目录。宿主先匹配声明中的完整 URL 条件，包括 `?positions=iOS_tab`，随后调用过滤器。过滤器不发送原脚本的日志和系统通知。对于已获正文授权的模块脚本，2xx 文本响应的元数据在系统时钟可用时包含整数 `unix_seconds`。每次调用只采样一次，WASM 无需导入时钟函数。

默认要求为清单中的所有脚本提供 WASM。若只启用其中一部分，可在 `bind` 中传入 `qx_response_scripts`，或调用 `HttpModule::parse_qx_responses(text, scripts)`。源文档须包含 QX `hostname`，所有脚本均须为 QX 响应正文脚本，且不得包含强制 HTTP 主机。编译器先验证完整文档，再保留所选 1 至 64 个互异 URL 的全部声明。所有静态动作、请求头条件和排除主机仍然生效。绑定前须审查静态动作，指定精确 HTTPS 主机和 `allow_body: true`，并为每个所选标识指定唯一的程序来源。

多个标识使用同一份 WASM 时，可选其中一个已声明 URL 作为 `wasm` 的键，提供一次 Base64 程序。在 `wasm_aliases` 中将其余 URL 映射到该键，或调用 `HttpModule::with_wasm_alias(alias, source)`。两端都必须出现在所选清单中。链式引用、循环、缺失或多余的程序都会使整次绑定失败。实际提供的程序合计上限为 8 MiB。别名共享编译结果，各自保留原始 `script_path`、参数、正文模式、请求条件、授权及会话状态。导出清单不包含绑定选项。

同时启用 `qx-0` 的京东搜索与开屏时，在 `wasm` 中以 `jd_json.js` 完整 URL 为键提供程序，并在 `bind` 中加入以下字段。

```json
{
  "qx_response_scripts": ["https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js", "https://github.com/ddgksf2013/Scripts/raw/master/startup.js"],
  "wasm_aliases": {"https://github.com/ddgksf2013/Scripts/raw/master/startup.js": "https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js"},
  "query_conditions": [
    {"script":"https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js","name":"functionId","values":["hotWords","hotSearchTerms"]},
    {"script":"https://github.com/ddgksf2013/Scripts/raw/master/startup.js","name":"functionId","values":["delivery_show"]}
  ]
}
```

以下配置片段用于在 `api.m.jd.com` 启用 `qx-0` 的京东搜索脚本。归档 URL 表达式与 `query_conditions` 必须同时匹配。该选择不包含京东开屏和其余八个脚本。

```json
{
  "qx_response_scripts": ["https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js"],
  "query_conditions": [{"script":"https://github.com/ddgksf2013/Scripts/raw/master/jd_json.js","name":"functionId","values":["hotWords","hotSearchTerms"]}]
}
```

高德 QX 过滤器使用可读版本 V1.0.31 的字段名，并实现 V1.0.34 的部分行为。配置过滤限于 `gd_notch_logo`、`home_business_position_config`、`his_input_tip`、`operation_layer`、`aiNative`、`ai_` 六个前缀，未知配置保持原文。开屏仅修改每个广告位的首个素材，广告位结构异常时撤销整次改写。

`qx-0` 的小红书标识对应改名前的 V1.0.2，最后一次更新该路径的提交为 `adb0c712503bbb20a5579db6e5bc2c656a78c4b7`。该版使用字符串时间戳，保留 `ads_info`，与 Surge 版的媒体状态隔离。酷安依据可读版本 V1.0.11 和 2025 年 9 月版本中可核对的字段实现。归档声明不包含 `/v6/main/init`。这两个脚本可按各自的主机单独绑定，与京东等其他合集条目分开安装。

归档的 `12306.js` 声明位于响应阶段，无法读取请求正文，保留源站响应。要启用 V1.0.23 的请求处理逻辑，可单独审查并绑定下列规则到 `ad.12306.cn:443`，设置 `allow_body: true`，按下列精确标识提供 WASM，省略 `qx_response_scripts`。过滤器读取 POST JSON 中的 `placementNo`，分别对 `0007`、`G0054` 和其他广告位返回本地响应。JSON 无效或 `placementNo` 重复时在本地终止请求。

```ini
hostname = ad.12306.cn
^https://ad\.12306\.cn/ad/ser/getAdList(\?|$) ^POST /ad/ser/getAdList url-and-header script-analyze-echo-response https://github.com/ddgksf2013/Scripts/raw/master/12306.js
```

`qx-0` 和 `qx-294` 的微信链接脚本依赖 `html` 特性，仅绑定 `weixin110.qq.com` 和 `security.wechat.com` 的 443 端口。以下字段为 `qx-0` 授权一个目标站点，使用时将 `links.example` 换成已批准的域名。绑定 `qx-294` 时，两个字段及 WASM 标识均使用表中 `weixin110.js` 的完整 URL。

```json
{
  "qx_response_scripts": ["https://raw.githubusercontent.com/zZPiglet/Task/master/asset/UnblockURLinWeChat.js"],
  "response_redirect": {"script":"https://raw.githubusercontent.com/zZPiglet/Task/master/asset/UnblockURLinWeChat.js","origins":["https://links.example"]}
}
```

`response_redirect` 或 `HttpModule::with_response_redirect` 为一个文本响应脚本授权 1 至 16 个规范 HTTPS 源。请求须为目标未改写、无上传正文、无 Range 的 GET，响应须为 HTTP 200。过滤器仅收到布尔值，宿主保管目标清单，忽略清单外的目标。代理不跟随跳转。静态 `redirect_origins` 和脚本参数均不能授予该权限。

过滤器从最多 64 KiB 的 UTF-8 HTML 确认页读取唯一的内联 `var cgiData` 赋值。仅处理 `gray`、`newgray` 和 `empty`，支持实体解码、`url` 字段及 `desc` 中的链接。`spotify.link` 包装链接须包含唯一的 `$full_url`。`qx-294` 要求参数名按原文匹配，`qx-0` 还接受 `%24full_url`，两者都只解码一次参数值。目标仅限默认端口的 HTTPS 地址。`block` 和支付宝页面保持原样。过滤器不读取微信密钥、不访问外部快照、不启动其他应用，也不发送系统通知。关闭 `html` 特性后，微信确认页和豆瓣页面均保留原文。

哔哩哔哩 CC 字幕采用 [ddgksf2013 的原始字表](https://github.com/ddgksf2013/Scripts/blob/master/bilibili_cc.js)，按首次匹配位置执行单次转换，包含 2,591 组汉字和 4 组标点映射。原文中的“疊”转为“叠”，“叠”转为“迭”，应避免重复执行。字幕字段缺失、重复或类型错误时整份响应保持原样。时间戳、无关字段及未改写的字幕保留原始编码。

微博过滤器先匹配归档 URL，再按卡片、搜索频道、个人页、关注列表或超话的布局处理。`/2/page` 热搜要求存在查询串。`api.weibo.cn` 的直播请求优先执行静态拦截。归档中的 `0flowpage` 与参考脚本的 `/2/flowpage` 路径不同，均未计入回放结果。

微博国际版（`qx-286`）须明确绑定 `weibointl.api.weibo.cn` 或 `weibointl.api.weibo.com`。`/portal.php` 按脚本分别设置 `query_conditions`，`name` 为 `a`。`weibo_json.js` 接受 `get_coopen_ads`、`trends`，在 `.cn` 主机还接受 `open_app`、`user_center`、`search_topic`。两个 `.json` 标识各自只接受表中的单个值。归档 URL 表达式必须同时匹配，响应须包含值为零的 `retcode`。固定搜索模板与动态过滤分别验证。过滤器保留个人皮肤、账户权限及其他未移植操作的响应。

`qx-267` 的两个标识使用同一份 WASM。过滤器先校验完整的 JSON 对象或数组，再对紧凑格式 `"key":value` 执行替换，保留数值 `10`、`download` 等无关标志、异常 JSON 和 HTTP 错误响应。原脚本的通用 `Ad` 表达式经 JavaScript 字符串解析后匹配字面量 `d`，仅 `excitationAd` 匹配带引号的单个数字。两条本地 200 响应和 `mp.weixin.qq.com` 正文改写独立执行。

车来了匹配以 `/goocity/city!` 开头的路径。过滤器将外层标记规范化为 `**YGKJ…YGKJ**`，保留未改写的 JSON 字节，遇到异常帧或多帧拼接时保留原文。`124.70.194.16` 仅出现在 URL 规则中，不在归档的 HTTPS 授权主机列表内。

Reddit 保留 GraphQL 错误、账户角色、会员状态及内容警告。若要将独立广告操作的成功响应替换为 `{}`，在 `bind` 的 `apollo_ad_operations` 对象中指定准确的 `script` URL 和 `names` 数组，或调用 `HttpModule::with_apollo_ad_operations()`。原脚本的子串判断也会命中 `Threads` 等操作，宿主应逐项审核。每次绑定允许 1 至 32 个互异的 GraphQL 操作名，每个最多 128 字节 ASCII，包含任意大小写的 `ads`。唯一的 `X-Apollo-Operation-Name` 必须在请求改写前后区分大小写地匹配同一项。仅在授权 `allow_body: true` 时向指定的 HTTPS 文本响应脚本传递 `apollo_ad_operation: true`，不传递请求头原文。未授权时仍执行常规信息流过滤。

豆瓣仅处理 HTTP 200 的 `text/html` 页面，要求显式包含完整的 `html`、`head` 和 `body` 标签。若指定字符集，则必须为 UTF-8。过滤器插入本地 CSS，将图片、脚本及内联框架中指向 `at3.doubanio.com` 的带引号 `src` 替换为 `data:,`，保留内联 JavaScript 和注释。默认保留原有观影入口。启用 `search=1` 后，可将唯一的 `div.sub-vendor` 替换为指向 `soupian.icu` 的链接。点击时会向该站点发送经过 URL 编码的 `sub-title` 文本。过滤器不添加外部图片。构建时传入 `--no-default-features` 可移除 `html` 特性及其分词器。

知乎过滤器依赖 `html`，仅处理 GET 请求的 HTTP 200 UTF-8 HTML 响应。`body` 起始标签须位于前 64 KiB，文末须显式关闭 `body` 和 `html`。页头须包含唯一的 `apple-itunes-app` 元数据，或通过 `og:site_name` 标明“知乎”。过滤器移除应用横幅，添加控制应用提示、文本行数和滚动的 CSS，保留正文、脚本与内容安全策略。新增样式仅可沿用已有 `style` 元素中一致的 nonce。浏览器仍可能阻止内联样式。过滤器不执行延迟 DOM 操作。关闭 `html` 后保留响应原文。归档中的 User-Agent 改写与推荐接口本地响应独立生效。

下列两个配置片段分别用于 Reddit 和豆瓣的独立 `bind` 调用，均需指定 `allow_body: true` 和对应的 WASM。

```json
{"apollo_ad_operations":{"script":"https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/reddit.js","names":["TreeAds"]}}
```

```json
{"script_arguments":{"https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/douban.js":"search=1"}}
```

`sg-437` 的两个标识绑定同一份 WASM，范围为 `tiebac.baidu.com:443`。`bind` 的可选 `query_conditions` 数组可授权批量广告和两种帖子详情格式。未授权时保留这些响应。二进制过滤器按已知字段逐层压缩，保留未知字段的原始字节。遇到无法解析的分帧或组类型时保留整包。

```json
[
  {"script":"https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-json.js","name":"adcmd"},
  {"script":"https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js","name":"cmd","values":["302001","309751"]}
]
```

每个绑定最多 32 项，每个正文响应脚本最多一项。Rust 接口为 `HttpModule::with_query_condition()`。名称和候选值仅允许 1 至 64 个 ASCII 字母、数字、点、下划线或连字符。宿主按 `&` 分隔字段，对唯一、非空的参数进行区分大小写的字面匹配，不做 URL 解码。省略 `values` 时只传入配置中的 `query_key`。指定 1 至 16 个不同常量时，命中后另传匹配的配置常量 `query_value`。仅已授权的 2xx HTTPS 正文响应可获得结果。请求改写改变查询串时不传入结果。导入和重建清单均不授予此权限。

彩云天气活动接口绑定 `wrapper.cyapi.cn` 和 `api.caiyunapp.com`，发现页与配置接口绑定 `starplucker.cyapi.cn`。活动请求无查询串时使用默认响应。带查询串时，在 `query_conditions` 中加入 `{"script":"https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/caiyun_json.js","name":"type_id","values":["A03","A05"]}`。`A03` 选择聊天标签响应，其他已审核常量选择默认响应，未命中或重复参数保留原文。横幅和专题的替换内容包含参考脚本指定的固定链接，过滤器不发起网络请求。

`qx-284` 只声明 Protobuf 脚本。使用上面数组中的第二项，并在 `bind` 中设置 `qx_binary_scripts: ["https://raw.githubusercontent.com/app2smile/rules/master/js/tieba-proto.js"]`。Rust 宿主可调用 `HttpModule::with_qx_binary_response()`。该选项限定于允许正文的 HTTPS 绑定，接受 1 至 32 个不同的脚本标识。每个标识只能用于 QX 响应正文，且对应 WASM 必须导出 `transform_http_binary_v1`。导出的清单文本不保存绑定授权。

`qx-271` 的 HTTPS 绑定要求 `wasm` 同时提供 `amdc.js` 和 `cainiao_json.js`，两个标识可使用同一份过滤器。AMDC 只在独立的明文 HTTP 绑定中执行。`qx-266`、`qx-275` 和 `qx-283` 也使用此规则。明文绑定指定 `scheme: http`、`allow_body: true`、一个经监听器授权的精确主机和端口，`text` 使用审查过的 `http.text`，`wasm` 仅提供 `amdc.js` 对应的过滤器。将以下对象传入 `qx_http_response`，Rust 宿主使用 `HttpModule::qx_http_response()`。

```json
{
  "script": "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amdc.js",
  "user_agent_contains": ["AMap", "Cainiao", "%E9%97%B2%E9%B1%BC", "%E9%A3%9E%E7%8C%AA%E6%97%85%E8%A1%8C", "%E5%96%B5%E8%A1%97", "%E5%A4%A9%E7%8C%AB", "Alibaba", "MovieApp", "Hema4iPhone", "Moon", "DMPortal"]
}
```

该绑定只编译一条以 `^http://` 或等价转义形式开头的 `url script-response-body` 声明，不安装相邻动作。`qx-275` 使用 `/amdc/mobileDispatch`，其余三份使用 `amdc.m.taobao.com`。`user_agent_contains` 接受 1 至 16 个不同的可见 ASCII 字符串，每项 1 至 64 字节。唯一的 `User-Agent` 包含任一字面量时命中，区分大小写。未命中时跳过正文检查。命中且响应为完整的 2xx 正文时，二进制接口收到 `qx_user_agent_match: true`，将正文替换为 `ddgksf2013`。错误响应、206 和携带 `Content-Range` 的响应保留原有内容和校验字段。原请求头不传入 WASM。该绑定不授权 HTTPS。`qx-266` 另含的 `amap.js` 尚未移植。

闲鱼可在 `script_arguments` 中为实际使用的 v8 或 v9 标识指定 `home_tabs=新发/数码&clean_search=1&show_market=1`。过滤器接受最多 2,048 字节的参数，自定义标签最多 32 项，含固定保留的关注和推荐。`home_tabs=all` 选用内置完整列表。同一绑定为 `h5.m.goofish.com/hey-xianyu-settings` 返回只读 JSON，访问 `/hey-xianyu-settings/api/save` 返回 403。偏好无效时，设置页返回 400，业务响应保留原文。修改偏好需由宿主重新绑定。

高德 Loon 插件使用 v7 标识为 `m5.amap.com/ws/valueadded/alimama/splash_screen` 返回本地 JSON。小蚕 Loon 插件以开关和斜杠分隔的名称列表传入图标偏好，`[false,淘宝红包/京东红包]` 选择两个图标并指定顺序。v14 的 `[false,淘宝红包/京东红包,false]` 同时关闭开屏实验处理，等价于 Surge 的 `kk=0&jg=淘宝红包/京东红包&ks=0`。

小蚕的两个标识绑定同一份 WASM。绑定时指定 `allow_body: true` 和 `allow_rpc_method: true`，Rust 宿主可在授权正文后调用 `HttpModule::with_rpc_method()`。仅 2xx HTTPS 文本响应脚本可接收 `rpc_method`。请求中须有且仅有一个 `methodname` 字段，格式为 `Service.Method`，最多 128 字节。两段均以 ASCII 字母开头，只允许 ASCII 字母、数字和下划线。此授权不开放任意请求头。方法名缺失、格式错误、未识别或登录失败时保留原响应。

宿主可在 `bind` 中另行提供 `rpc_conditions` 数组，最多 32 项，每个方法只能指定一个文本响应脚本和一个条件。以下为小蚕 v14 的可选设置。使用 v13 时替换两项的脚本地址。

```json
[
  {"script":"https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v14.js","method":"SilkwormFreeOrderClient.UserBeenInvited","user_agent_prefix":"XC;"},
  {"script":"https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v14.js","method":"VipRightsService.UserSignInDays","empty_env":true}
]
```

`user_agent_prefix` 按 ASCII 忽略大小写匹配唯一的 `User-Agent` 值。`empty_env` 要求 `env` 缺失或仅有一个空值。请求改写前后均须满足条件。宿主仅向指定脚本传入配置常量 `rpc_user_agent_prefix` 或标记 `rpc_env_empty: true`。前者关闭邀请提示，后者将响应中为 `false` 的 `is_today_signed` 改为 `true`，只改变本地显示，不提交签到。未授权时两项均保留原文。

小蚕过滤器立即返回 SDK 应答，不跨域共享冷启动时间，不读取登录令牌，不隐藏风险提示。图标筛选最多支持 64 个关键词，每个响应最多展开四个主题项。模块内置的顶部图片需绑定 `web.xinyifm.cn`。

高德首页错误 `60001` 回退和小红书跨响应媒体查询需要绑定时指定 `allow_state: true`，Rust 宿主可在安装前调用 `HttpModule::with_response_state()`。此权限依赖显式正文授权。只有状态码为 2xx 的 HTTPS 文本响应才能接收 `state`，初值为 `null`。`forward` 可返回最多 128 KiB 的字符串，省略时保留原值，空字符串表示清除。内核在全部响应规则成功且向客户端写入并刷新响应后提交状态。每个脚本在同一条 TLS 连接中独立保存状态。`Cookie`、`Authorization` 或绑定变化时清空，12 小时后过期。每个引擎的全部连接共享 8 MiB 配额，无法容纳新值时清除对应旧值。

连接关闭或内核重启后状态失效。客户端并用多条连接时，后续请求可能读不到之前的结果。WASM 执行预算与正文大小限制分别生效，部署前需要使用具有代表性的正文进行验证。
