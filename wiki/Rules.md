# 规则引擎（Rules）

引擎按运行模式、目标地址及规则顺序选择出站。规则集提供匹配条件，节点订阅向策略组提供成员。原生配置和 Clash 风格配置的字段映射及离线校验见[配置参考](Configuration.md)。

### 结构化路由动作

Clash `rules` 列表可混用字符串和结构化动作。`match` 只写条件，`action` 选择终止动作。`route` 要求 `outbound` 指向已声明的节点或策略组，`direct` 和 `reject` 分别指向 `DIRECT` 和 `REJECT`，禁止另填目标。逻辑条件最多嵌套 8 层，所有层级都会检查规则集引用。`no-resolve` 为布尔值，适用于 `IP-CIDR`、`IP-SUFFIX`、`IP-ASN`、`GEOIP` 和 `RULE-SET`。编译后保留原有顺序和首次匹配语义。

```yaml
rules:
  - {match: 'AND,((NETWORK,tcp),(DST-PORT,443))', action: route, outbound: edge}
  - {match: 'IP-CIDR,192.0.2.0/24', action: reject, no-resolve: true}
  - MATCH,DIRECT
```

上例要求声明 `edge`。未知动作、重复目标、未声明的引用及多余字段均使导入失败。

### WebAssembly 路由条件

自 0.4.8 起，`WASM,<模块十六进制>,<出站>` 可直接用于规则表，也可作为 `AND`、`OR`、`NOT` 或结构化动作的条件。原生 JSON 的规则类型为 `wasm`，`payload` 是完整 WebAssembly v1 二进制模块的十六进制编码。模块只判断当前连接是否匹配。出站、优先级和后续处理由规则表决定。

模块可导出 `matches` 或 `matches_json`，两者同时存在时优先使用符合签名的 `matches`。返回值为 `i32`，零表示未命中，非零表示命中。`matches` 接受 14 个 `i32`，参数索引从 0 开始。

| 索引 | 值 |
| --- | --- |
| 0 | IP 协议号，TCP 为 6，UDP 为 17 |
| 1、2、3 | 目标端口、源端口、入站监听端口 |
| 4、5 | 目标、源地址族。IPv4 为 4，IPv6 为 6 |
| 6–9 | 目标地址，按网络字节序分成四个 32 位字 |
| 10–13 | 源地址，编码与目标地址相同 |

缺失字段填零。IPv4 只使用第一个字，其他三个字为零。条件只读取已有地址，不触发 DNS 查询。以下模块等价于 `local.get 1`、`i32.const 443`、`i32.eq`，只匹配目标端口 443。

```yaml
rules:
  - WASM,0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f03020100070b01076d61746368657300000a0a010800200141bb03460b,DIRECT
  - MATCH,REJECT
```

短整数条件可走固定栈解释器。其他模块由[内核 wasm32 解释器](Profile-Workflows.zh-CN.md#webassembly-接口)校验和执行。每次调用都创建独立实例，路由条件没有宿主导入。

`wasm-scripts` 用名称关联十六进制模块。`SCRIPT,名称,出站` 可以在主表、子表和逻辑条件中复用同一份编译结果。脚本名区分大小写。未引用的定义也会校验。JavaScript 源码需要移植到 Wasm。

```yaml
wasm-scripts:
  secure: '0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f03020100070b01076d61746368657300000a0a010800200141bb03460b'
rules:
  - 'AND,((SCRIPT,secure),(NETWORK,tcp)),DIRECT'
  - MATCH,REJECT
```

文本接口须导出 `memory`、`alloc(i32) -> i32` 和 `matches_json(i32, i32) -> i32`。宿主申请内存并写入 UTF-8 JSON，再传入偏移量和字节数。对象包含 `version`（当前为 1）、`network`、`mode`、`domain`、`dst_ip`、`src_ip`、`dst_port`、`src_port`、`inbound_name`、`inbound_type`、`inbound_user`、`inbound_port`、`process_name`、`process_path`、`rematch_name`、`uid`、`dscp`、`method`、`url` 和 `user_agent`。缺失值为 `null`。URL 可含敏感查询参数，请审核脚本来源。文档上限为 64 KiB，每个输入字节扣除一单位预算，超限拒绝连接。

主表和全部子表合计最多 64 个模块、4 MiB 二进制。每条内联 `WASM` 单独计数，每个命名定义只计一次。一次路由判定共用 250,000 单位执行预算。单个通用实例限一块 4 MiB 线性内存、一张最多 4,096 项的表。模块校验失败会阻止加载新表。运行时陷阱和预算耗尽直接拒绝连接，即使条件位于 `NOT` 内部也一样。

导入时需要调整节点、策略组或 DNS 的应用，可使用[配置转换接口](Profile-Workflows.zh-CN.md)。它与逐连接路由条件使用不同的导出函数。

---

## 1. 三种模式

模式有两个来源，**运行时模式优先**：

| 优先级 | 来源 | 取值 |
|---|---|---|
| 高 | 运行时模式（RPC `set_proxy_mode` / FFI 同名字段） | `0`=跟随配置，`1`=global，`2`=direct，`3`=rule |
| 低 | 配置文件 `general.mode` | `rule` / `global` / `direct` |

运行时模式为 `0`（跟随配置）时，才去看 `general.mode`。RPC 把模式切成 `1/2/3` 会立刻生效，直到切回 `0` 或重载配置。

三种模式的实际行为（`routing.rs::match_outbound`）：

| 模式 | 行为 |
|---|---|
| `global` | 本地目标直连。其他目标优先使用 `GLOBAL`，其次为首个选择、测速、回退或负载均衡组，再查找首个普通代理节点。无可用全局出站时拒绝连接 |
| `direct` | 使用配置中第一个 `direct` 出站 |
| `rule` | 按顺序选择首个命中的规则，未命中时使用默认出站。本地目标保留命中的直连或拒绝动作，其他动作改为直连 |

**默认出站**（`resolve_default_outbounds`，每次配置解析时算好，请求时不扫描）：
- `default`：配置里第一个出站；
- `direct`：第一个 `direct` 类型出站，否则字符串 `DIRECT`；
- `global` 按上表中的优先级选择。

`rule` 模式仅在规则表为空时启用第 2.4 节的自动直连策略。本地目标依据原始 IP 或本地主机名判定，嗅探到的域名不会覆盖 IP 目标的本地属性。

---

## 2. 规则表（rules）

`rules` 按声明顺序匹配。普通规则的 `outbound` 必须引用已定义的出站，`SUB-RULE` 引用命名表。UDP 实际转发前会跳过仅支持 TCP 或设置了 `disable-udp: true` 的目标。显式拒绝会终止匹配。跳过目标后若没有其他匹配动作，连接被拒绝。发送后不会换节点重放数据报。

### 2.1 规则类型与精确语义

| `type` | payload 含义 | 匹配语义（对照实现） |
|---|---|---|
| `domain` | 完整域名 | 大小写不敏感**精确**相等 |
| `domain-suffix` | 域名后缀 | 匹配**自身 + 所有子域**，且带点边界：`example.com` 命中 `example.com` 和 `a.example.com`，但**不**命中 `notexample.com` |
| `domain-keyword` | 域名子串 | 域名包含该子串即命中（大小写不敏感） |
| `domain-wildcard` | 通配符模式 | `*` 匹配零个或多个字符，`?` 匹配一个字符 |
| `domain-regex` | 正则 | 对整个域名跑正则；**大小写不敏感**（DNS 名字本就不区分大小写，RFC 1035 §2.3.3）——需要区分时用内联 `(?-i)`。编译期校验，非法正则直接报配置错误 |
| `geoip` | 国家/地区码，或定制库里的提供商标签 | 目标 IP 属于该国家/地区即命中（GeoIP 库）；大小写不敏感，`A-Z{2,16}` |
| `ip-cidr` | 目标 IP 段 | 目标 IP 在 CIDR 内（支持 IPv4/IPv6） |
| `src-ip-cidr` | 源 IP 段 | 连接发起方 IP 在 CIDR 内 |
| `ip-suffix`、`src-ip-suffix` | 地址及低位数 | `8.8.8.8/24` 比较 IPv4 地址的低 24 位，IPv6 支持 0 至 128 位。地址族必须一致 |
| `ip-asn`、`src-ip-asn` | 非零 ASN | 分别查询目的或源地址。需要单独的 ASN MMDB，可用 `CORDUIT_ASN_DB` 指定 |
| `src-geoip` | 国家或地区标签 | 查询来源地址 |
| `uid`、`dscp` | 十进制数或范围 | 例如 `1000-1099/2000`。DSCP 仅接受 0 至 63，缺失值不命中 |
| `rematch-name` | 名称 | 精确匹配当前名称。初值来自 `RouteRequest.rematch_name`，`rematch` 出站可在本次判定中更新它 |
| `process-name-wildcard`、`process-path-wildcard` | 通配符模式 | 匹配进程名或完整路径 |
| `src-port` | 源端口 | 端口或端口范围，见下 |
| `dst-port` | 目标端口 | 同上 |
| `process-name` | 进程名 | 匹配进程的**全路径**、**文件名**或**去掉 `.exe` 的名字**（大小写不敏感） |
| `process-name-regex`、`process-path-regex` | Rust 正则表达式 | 分别匹配宿主提供的进程名、路径。缺失字段不命中。默认忽略大小写，可用 `(?-i)` 区分大小写 |
| `rule-set` | 规则集名 | 交给同名 `rule-provider` 判断（见 4.1 / 4.4） |
| `geosite` | 分类名，如 `netflix`、`category-ads-all` | 域名属于该 geosite 分类即命中（Geo 数据库，见 2.3 节）。与 `rule-set` **不是同一个命名空间** |
| `process-path` | 进程全路径 | 全路径（大小写不敏感）精确相等；`process-name` 只认文件名，这个是钉死可执行文件本身 |
| `network` | `tcp` / `udp` | 连接使用的传输层 |
| `protocol` | `HTTP`、`HTTPS`、`QUIC`、`STUN`、`TCP`、`UDP` | 按可见协议元数据或传输层匹配 |
| `http-method` | HTTP 方法，用 `/` 分隔 | 逐个精确比较，如 `GET/HEAD` |
| `url-regex` | 正则表达式 | 匹配可见的完整 URL，默认区分大小写 |
| `user-agent` | 通配符模式 | 匹配整个可见字段，区分大小写 |
| `script` | `wasm-scripts` 中的名称 | 调用已编译的命名 WebAssembly 条件 |
| `wasm` | 模块十六进制 | [WebAssembly 路由条件](#webassembly-路由条件)返回非零值时命中 |
| `in-port` | 入站监听端口 | 端口语法同 `src-port` |
| `in-type` | 如 `HTTP/SOCKS`、`TUN` | 按 `/` 分隔可选类型，`SOCKS` 可匹配 `SOCKS5` |
| `in-name` | 入站 tag | 连接落在哪个入站上 |
| `in-user` | 入站认证用户名 | 该入站认证通过的用户名 |
| `proxy-mode` | `rule` / `global` / `direct` | 命中当前生效模式。注意 `global` / `direct` 模式下规则表根本不参与匹配（模式短路），所以真正可达的只有 `rule`：有些 profile 方言用它表达模式，本引擎的模式是原生的，两者殊途同归 |
| `and` / `or` / `not` | 子规则数组 | 逻辑组合，见下 |
| `sub-rule` | 一个守卫条件与命名表 | 守卫命中后进入子表，子表未命中则回到调用处继续 |
| `match` | 忽略 | 永远命中，一般放最后做兜底 |

逻辑组合规则把条件写在 `rules` 数组里（`payload` 留空）：`and` 要求**全部**子规则命中，`or` 要求**任一**命中，`not` 取反且**恰好**一个子规则。没有子规则的 `and`/`or`、子规则数不为 1 的 `not`、嵌套超过 **8 层**，都在加载时报配置错误——这几种组合要么恒真要么恒假，没有一种能猜出作者本意。

> `geosite` 和 `rule-set` 也容易混淆：前者查的是 `geosite.dat` 里的分类，后者查的是你在 `rule_providers` 里定义并命名的规则集。名字撞车不会互相兜底——引擎在 `Router::new` 时就检查每个 `rule-set` 引用的名字必须存在。

Clash 端口条件可写 `53`、`80-90` 或 `53/80-90/443`。`IN-USER` 也可用 `/` 分隔多个用户名。

HTTP 转发和 CONNECT 都使用配置中的入站标签与套接字对端地址。混合监听的 HTTP 分支沿用混合监听的标签，协议为 `HTTP`。`SRC-IP-CIDR` 与 `SRC-PORT` 根据内核获得的对端信息判定。

`URL-REGEX` 匹配实际目标的完整 URL，保留路径和查询串，省略默认端口，IPv6 地址加方括号。默认区分大小写，可用 `(?i)` 忽略大小写。`USER-AGENT` 对整个字段做区分大小写的通配匹配，`*` 匹配任意数量的字节，`?` 匹配一个字节。表达式含逗号时使用双引号。`HTTP-METHOD` 支持以 `/` 分隔的精确方法名。

普通 HTTP、混合监听的 HTTP 分支和已解密的 HTTPS 逐请求匹配。HTTPS 使用请求策略改写后的路径和请求头。普通 CONNECT 仅能匹配外层方法和 User-Agent。缺失的字段不会命中对应条件。

访问 HTTPS 请使用 CONNECT。明文代理收到绝对形式的 `https://` 请求目标时返回 400，避免明文转发。重复的 `Host`、`User-Agent` 和 `Proxy-Authorization` 也会在路由前被拒绝。

```yaml
rules:
  - 'AND,((HTTP-METHOD,GET/HEAD),(URL-REGEX,"^https?://example\.org/(a|b),x"),(USER-AGENT,Demo*)),REJECT'
  - MATCH,DIRECT
```

```yaml
sub-rules:
  web:
    - 'AND,((DST-PORT,443),(IP-CIDR,10.0.0.0/8,src)),DIRECT'
    - 'DOMAIN-WILDCARD,ads.*.example,REJECT'
rules:
  - 'SUB-RULE,(NETWORK,tcp),web'
  - 'MATCH,REJECT'
```

子表可继续调用其他子表，最多经过 8 张命名表。空表、循环和未知引用会阻止加载。命中计入主表的调用规则。`src` 将目标 IP 条件改为来源条件，也可用于 `behavior: ipcidr` 的 `RULE-SET`。逻辑条件内将修饰符放在对应叶子的括号内。

`src,no-resolve` 和 `no-resolve,src` 均按来源地址匹配。来源地址不触发 DNS。重复修饰符会使导入失败。

#### 使用 rematch 重新匹配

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

访问 `example.org` 时，`mark` 写入 `checked` 并从当前表首条规则重新匹配。`inspect` 保留名称并进入 `web`，仅允许 443 端口。两个字段至少填写一个。省略字段保留原值，空名称清除标记，空表名或未知表名回到主表。

`rematch` 只能作为规则目标，不可放进策略组、代理订阅或转发链。它不建立套接字。每次判定最多重新匹配 8 次，共用已解析的地址和 WASM 预算。重复进入同一匹配状态、超出次数上限或跳转后未命中任何终止动作时拒绝连接。成功时只给最初命中的主表规则计数。

### 进程归属与缓存

规则模式下，Windows 通过 IP Helper 查询本机套接字，Linux 和 Android 读取 `/proc`。只有 Linux 和 Android 可以提供 UID。权限不足、绑定不明确或系统不支持查询时，相应字段缺失。进程名可由应用改变，不能用作身份认证。依赖应用选线时，请为归属未知的流量设置明确的后续规则。

- SolidTCP 桥接按原始流量的地址和端口查询。普通 HTTP、SOCKS5、mixed 和显式 MITM 代理只查询两端都在回环上的套接字。IPv4 映射的 IPv6 地址会先转为 IPv4。不会根据局域网客户端的源端口推断本机进程。
- TCP 查询使用源和目标四元组。SOCKS5 UDP 要求具体的本地地址和端口。未预先声明端口时，首个合法数据报确定发送端。畸形报文不能占用关联，控制连接的进程也不能代替发送进程。
- 每条 HTTP 连接或 UDP 关联独立缓存查询结果，包括查不到的情况。HTTP/1.1 的后续请求、HTTP/2 的新流和 UDP 再次选路时，会按当前规则和已引用的规则集决定是否使用缓存。UID 和映像信息分开缓存，改为只匹配 UID 后不再提供旧的进程路径。
- 单独启用 JSON Wasm 谓词会沿用 TUN 的进程查询。普通显式代理只在进程条件、相关规则集或 UID 条件需要时才查询。`explain_route` 只使用调用方提供的进程信息。可用[分流验收脚本](../scripts/check_profile_paths.py)检查实际代理连接。

### 协议识别与模块规则

```yaml
rules:
  - 'DOMAIN-SUFFIX,ads.example,REJECT,pre-matching'
  - 'AND,((DOMAIN,cdn.example,extended-matching),(DEST-PORT,443)),DIRECT'
  - 'PROTOCOL,QUIC,REJECT'
  - 'MATCH,DIRECT'
```

`HOSTNAME-TYPE` 按客户端提交的原始目标分类。`IPv4` 和 `IPv6` 匹配地址字面量，IPv4 映射的 IPv6 地址归入 `IPv6`。`SIMPLE` 匹配单标签名称，`DOMAIN` 匹配多标签名称，末尾根点不计入标签数。域名和解析地址同时存在时按域名分类。该条件不触发探测或解析，SNI、HTTP Host 和后续解析结果均不改变分类。

`HOSTNAME-TYPE` 和 `PROTOCOL` 的参数区分大小写，均不适用于 `pre-matching`。`PROTOCOL,TCP` 和 `PROTOCOL,UDP` 覆盖对应传输层。QUIC 根据 v1/v2 长头识别，短头须关联到同一流的近期记录。每个关联最多保留 128 项，空闲 90 秒后失效。STUN 检查头部标志、Magic Cookie 和长度。仅凭端口无法判定应用协议。无法确认协议时，同一传输上的否定条件也保持未定。

主表、子规则和 Classical 提供器共用上述分类。目标或协议证据不足时，`NOT` 仍返回未定，`AND` 中确定为假的条件或 `OR` 中确定为真的条件可以决定结果。`RULE-SET` 在扩展匹配时使用同一版本的规则集检查原始名称和观测名称。提供器刷新失败时保留旧版本及其探测需求。

启用 `encrypted-dns-follow-outbound-mode = true` 后，内核发起的 TCP DNS、DoT 和 DoH 查询可分别匹配 `PROTOCOL,DNS`、`PROTOCOL,DOT` 和 `PROTOCOL,DOH`。启用 `quic` 后，DoH3 和 DoQ 还可匹配 `PROTOCOL,DOH3`、`PROTOCOL,DOQ`。这些名称区分大小写。域名、地址和端口条件匹配解析器端点。普通 UDP 解析器仍直连，客户端发往 DNS 端口的普通连接不会被归为内核查询。主解析器也可单独[指定策略组](Configuration.md#节点和直连分流)，两种模式互斥。

HTTP 和 HTTPS 可根据可见 URL 判断。SOCKS5 与 HTTP CONNECT 隧道按需检查最多 16 KiB 的初始数据，等待预算为 150 毫秒。HTTP 请求头和 TLS ClientHello 中的 HTTP ALPN 可用于协议识别。`URL-REGEX` 启用 `extended-matching` 后可匹配隧道内明文 HTTP 请求的 Host、路径和查询字符串组成的 URL。单凭 CONNECT 目标或 TLS SNI 无法获得加密路径。启用探测时，入站先确认隧道，随后若命中拒绝规则则关闭连接。

TUN 经本进程回环 SOCKS 关联转发 UDP 时，按每个数据报的 DSCP 匹配策略。允许反馈的拒绝会向原发送方返回通信被禁止的 ICMP 错误。IPv4 使用类型 3、代码 13，IPv6 使用类型 1、代码 1。引用保留原始 IP 头、扩展头和 UDP 校验和，整个错误报文分别限于 576 和 1,280 字节。每个关联每秒最多反馈一次，关联失效后丢弃迟到的反馈。

普通 `REJECT` 在 30 秒内对同一目标最多反馈 50 次，超过后静默丢弃。按规范化域名或目标 IP 维护最多 1,024 个滑动窗口。`REJECT-DROP` 总是静默拒绝，`REJECT-NO-DROP` 跳过目标频率限制。两者对应原生 `reject_drop: true` 和 `reject_drop: false`，也可使用结构化动作 `reject-drop` 和 `reject-no-drop`。两者均不可与 `reject_tinygif` 组合。

已接受的 TCP 连接静默拒绝时，每个监听器最多保留 32 个等待连接，每个连接最多等待 30 秒或读取 64 KiB。明文 HTTP/2 支持直接连接和 h2c Upgrade，每个连接最多保留 32 个静默流。到期或超限时仅重置对应的流，其他流仍可获得响应。HTTP/2 每个连接最多并发 128 个流，缓冲的请求和响应正文合计限 64 MiB。

`URL-REGEX` 的 `REJECT-TINYGIF` 动作在本地返回 HTTP 200 和 1×1 透明 GIF，HEAD 仅返回响应头。该动作适用于普通 HTTP 代理和授权解密的 HTTPS 请求。匹配 SOCKS5 或 CONNECT 隧道中的首个明文 HTTP 请求时需加 `extended-matching`。加密流量不会收到明文 HTTP 响应。

`extended-matching` 允许域名条件和 `RULE-SET` 额外检查可见的 SNI 或 HTTP Host，保留原拨号目标。`pre-matching` 仅用于主表内的拒绝规则，同类规则保持配置顺序，优先于普通规则。支持域名、目标 CIDR、GEOIP、IP-ASN、来源地址、来源端口、目标端口及这些条件的逻辑组合。可直接或在逻辑条件中引用 `RULE-SET`。初次加载和刷新都会检查提供器内容。混合规则集含进程、网络类型、域名正则或无效条目时拒绝更新，继续使用已生效的版本。

TUN 提前匹配时不发起 DNS 请求、不执行 WASM，也不给拒绝的域名分配 Fake-IP。缺少端口等必要字段时，依赖该字段的条件保持未定，取反也不会误拒 DNS 查询。原生配置对应字段为 `extended_matching` 和 `pre_matching`。

| 提前匹配动作 | DNS 查询 | TCP SYN |
|---|---|---|
| `REJECT` | 返回空的 `NOERROR` 应答 | 回复 RST |
| `REJECT-DROP` | 不应答 | 丢弃 |
| `REJECT-NO-DROP` | A 查询返回 `198.18.0.244`，TTL 为 0，其他查询返回空应答 | 回复 RST |

启用提前显式反馈后，针对 `198.18.0.244` 的 TCP SYN 和 UDP 数据报在本地处理。所有提前匹配的 SYN 重置共用 3 秒 100 次的上限，达到上限后丢弃。

### 2.2 域名规则的 DNS 行为（重要）

有字面 IP 时直接比较。只有域名时，主表和子表共用一次按需查询。逻辑运算短路跳过的 IP 叶子不会触发查询。`no-resolve` 跳过新查询，但可使用本次决策中较早规则已取得的地址。不会回头重新判断早先未命中的规则。

路由为地址查询预留 **3 秒**。超时后该地址条件不命中，后续规则仍按顺序执行。A 和 AAAA 使用同一份引擎解析器快照，任一地址族都可命中 IP 规则。

RecurseX 管理正负缓存和过期应答。路由层不再另存固定时长的结果。命中 `nameserver-policy` 后，上游失败、NXDOMAIN 或 NODATA 都不会触发系统解析。仅配置分域上游时，未命中策略的查询在本地失败。没有上游或策略组时，先查启用的静态映射，再按 TUN 状态选择物理 DNS 或系统解析器。参数范围见[配置参考](Configuration.md)。

### 2.3 Geo 数据库：`geosite` / `geoip` / `mmdb`

`GEOSITE` 和 `GEOIP` 直接查询数据库。引擎依据文件内容识别以下三种格式。

| 文件 | 格式 | 提供什么 | 实现 |
|---|---|---|---|
| `Country.mmdb` | MaxMind DB v2 | 按 IP 查国家/地区/提供商 | `engine/mmdb.rs`（自解析，不依赖 libmaxminddb） |
| `geoip.dat` | v2ray `GeoIPList` protobuf | 国家码 → CIDR | `engine/geo/geoip.rs` |
| `geosite.dat` | v2ray `GeoSiteList` protobuf | 分类名 → 域名 | `engine/geo/geosite.rs` |

内核先在末尾 128 KiB 中查找 `\xab\xcd\xefMaxMind.com`，从最后一个标记之后读取 MMDB 元数据。找不到标记时，内核检查 protobuf 条目中的域名和地址字段来区分两种 `.dat` 格式。无法识别或解码的输入会返回错误。

[文件读取器](../src/geodata/geo/file.rs)接受最大 512 MiB 的普通文件。路由器与 DNS 解析器可共享同一路径的原始字节，各自持有独立索引。重新打开同样长度的文件时，读取器以 32 KiB 为单位逐字节比较内容。遇到差异就创建新副本，读取过程中检测到长度变化则报错。进程只记录三个路径的弱引用，最后一个读者退出后即可释放对应的文件内容。

默认发现按以下顺序独立检查每个候选文件。同种格式后加载成功的文件会替换前一个。

1. 依次检查 `set_default_database_path()` 注册的路径、`CORDUIT_GEOIP_DB` 和可执行文件同目录的 `Country.mmdb`、`geoip.dat`。
2. 再检查 `set_default_geosite_path()` 注册的路径、`CORDUIT_GEOSITE_DB` 和可执行文件同目录的 `geosite.dat`。

离线导入只校验规则语法与引用。使用内置 Geo 管理器时，启动与重载会递归检查 `AND`、`OR`、`NOT` 内的 `GEOSITE` 和 `GEOIP` 规则。引用的 `GEOSITE` 分类缺失、为空、无法解码或存在被拒绝的条目，都会导致配置校验失败。重载失败时保留原路由表。同名 `rule-provider` 不能满足 `GEOSITE` 依赖，引用自定义规则集应使用 `RULE-SET`。

`GEOIP,LAN` 和 `GEOIP,PRIVATE` 使用内置特殊用途地址表。其他标签需要完整可用的 `geoip.dat` 分类，或已加载的 MMDB 与可解析的国家或地区代码。MMDB 可用性检查无法证明特定代码一定存在对应记录。运行期可使用 `Router::load_geoip_database(path)` 加载上述三种格式，`Router::load_geosite_database(path)` 仅接受域名分类库。

`GEOIP` 的判定顺序（`GeoIpDatabase::matches_country`）：

1. `LAN` / `PRIVATE` —— 查 IANA 特殊用途表（与 DNS 反污染闸门共用一张表），任何数据库都不参与；
2. `Country.mmdb` 里**有**该地址的记录 —— 以它为准；
3. 否则查 `geoip.dat` 的对应国家码。

配置可以只使用其中一种地址数据库。启用备用 DNS 和 `fallback-filter.geoip` 后，内核会先检查指定国家代码是否有可用的地址数据源。只有 `geosite.dat`，或只有不含该分类的 `geoip.dat` 时，内核会记录警告并停用这项国家过滤。特殊地址、显式 CIDR 和域名过滤仍然有效。

### geosite-providers

需要沿用自定义分类名时，可在 Clash 风格配置中使用 Corduit 扩展 `geosite-providers`。以下片段将 `GEOSITE,work` 显式绑定到本地 `domain` 规则集。宿主须提供该文件。

```yaml
rule-providers:
  corporate:
    type: file
    behavior: domain
    path: corporate.mrs
geosite-providers:
  work: corporate
rules:
  - 'AND,((GEOSITE,work),(NETWORK,tcp)),DIRECT'
  - MATCH,REJECT
```

导入器按分类名精确匹配，将命中的条件编译为 `RULE-SET,corporate`，保留逻辑层级、规则顺序与目标。未声明的规则集、非 `domain` 类型以及带 `@` 或 `!` 的映射分类会使导入失败。未映射的分类继续使用 GeoSite 数据库。导出原生配置时保留编译后的条件，编辑器应另存原始订阅以便修改映射。

`DOMAIN-REGEX` 支持 `{1,3}` 等含逗号的量词。逻辑规则内的转义括号和字符类中的括号不改变嵌套层级。YAML 中建议使用单引号保留反斜杠。

### GeoSite 条目

Corduit 对 `GEOSITE` 条目的匹配方式如下。

| `Domain.Type` | 语义 |
|---|---|
| `Plain`(0) / `RootDomain`(2) | 后缀：`example.com` 命中自身与所有子域，**不**命中 `notexample.com` |
| `Full`(3) | 精确 |
| `Regex`(1) | 整域名正则，大小写不敏感 |

数据库加载时建立分类名称和字节区间索引。路由表生效前编译并缓存规则引用的分类，未引用的分类保留索引。域名使用倒序压缩前缀树，多个域名可共享后缀路径。IP 集合在构建时合并重叠区间，匹配时通过二分查找定位目标地址。

### 2.4 大陆自动直连兜底

`rule` 模式下，规则表为空时，满足以下任一条件的请求走 `direct`。

- 目标为本地地址或本地主机名。
- 域名为 `cn` 或以 `.cn` 结尾，忽略大小写和末尾的点。
- 目标地址中至少有一个不可全球路由，或 GeoIP 将其判定为 CN。地址分类与 DNS 防污染检查共用[特殊用途地址表](../src/common/bogon.rs)。

**规则表非空时跳过此逻辑。** 如需国内直连、其余走代理，请按第 5 节配置 `cncidr` 等规则集和最终出口。

---

## 3. 模式怎么切（运行时）

RPC / FFI 提供 `set_proxy_mode(mode)`，参数是整数：`0`=CONFIG、`1`=GLOBAL、`2`=DIRECT、`3`=RULE。非法值会被归一化回 `0`（跟随配置），不会进入未定义状态。查询用 `get_proxy_mode()`，返回当前生效的运行时模式。

---

## 4. Provider：把外部规则和节点拉进来

### 4.1 rule-provider（规则集）

纯文本、YAML `payload` 和 JSON `payload` 共用相同的规则校验和索引构建流程。精确域名与后缀直接写入压缩构建器，IP 范围排序合并后用于匹配。更新在构建和校验完成后替换整个索引。加载和匹配的基准分别记录。 [文本规则集加载](Performance.md#文本规则集加载)

配置 JSON 顶层的 `rule_providers` 数组（与 `rules`/`outbounds` 平级，引擎启动或重载时读取）：

```json
{
  "rule_providers": [
    {
      "name": "proxy",
      "type": "http",
      "behavior": "domain",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/proxy.txt",
      "interval": 86400
    }
  ]
}
```

导入时检查以下字段。

| 字段 | 说明 |
|---|---|
| `name` | 规则集名，`rule-set` 规则用它引用；必须唯一 |
| `type` | `http` 或 `file`；`http` 必须配 `url` 且 **必须 https**（明文 http 拒绝），`file` 必须配 `path` |
| `behavior` | `domain` / `ip-cidr` / `classical`，决定怎么解析文件内容，见下 |
| `interval` | 自动更新间隔（秒），**最小 60**，小于 60 拒绝 |
| `url` / `path` | 数据来源 |

`behavior` 决定 Mihomo 文本及 YAML/JSON `payload` 列表的解析方式。

| behavior | 支持的条目 |
|---|---|
| `domain` | `example.com` 精确匹配，`.example.com` 匹配子域，`+.example.com` 匹配根域及子域，`*` 匹配单个标签。Corduit 还支持 `full:`、`keyword:`、`regexp:` / `regex:`。 |
| `ip-cidr` | IPv4 和 IPv6 CIDR。 |
| `classical` | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`PROCESS-NAME`、`PROCESS-NAME-REGEX`、`PROCESS-NAME-WILDCARD`、`PROCESS-PATH`、`PROCESS-PATH-REGEX`、`PROCESS-PATH-WILDCARD`、`SRC-PORT`、`DST-PORT`、`DEST-PORT`、`NETWORK`、`PROTOCOL`、`HOSTNAME-TYPE`，以及嵌套 `AND`、`OR`、`NOT`。IP CIDR 支持 `src` 和 `no-resolve` 参数。 |

Classical 逻辑使用 `AND,((DOMAIN,example.com),(NOT,((NETWORK,udp))))` 这样的格式。每个子规则带括号，`NOT` 只接受一个子规则。载入时会拒绝空组、非法分隔符及超过 100 层或 4096 个节点的逻辑规则。`DOMAIN-WILDCARD` 匹配整个域名，模式限 4096 字节，`*` 匹配零个或多个字节，`?` 匹配一个字节。`PROCESS-NAME-REGEX` 默认忽略大小写，使用 Rust `regex` 语法，Mihomo 的 .NET 正则扩展（例如环视、反向引用）不受支持。

`PROCESS-NAME-WILDCARD` 与 `PROCESS-PATH-WILDCARD` 分别匹配整个进程名和完整路径，沿用上述字节通配符语义。缺少对应元数据时，正向条件不匹配。

Classical 仍不支持 `GEOSITE`、`GEOIP`、`SRC-GEOIP`、`IP-ASN`、`SRC-IP-ASN`、`IP-SUFFIX`、`SRC-IP-SUFFIX`、`IN-PORT`、`IN-TYPE`、`IN-NAME`、`IN-USER`、`REMATCH-NAME`、`DSCP`、`UID`、`MATCH`、`RULE-SET` 或 `SUB-RULE`。逻辑子规则中的括号须按 Mihomo 的原始字符规则成对出现。含可解析目标 CIDR 的规则集仍由 Corduit 路由器在匹配前统一解析，逻辑分支的顺序不控制 DNS 请求。

裸域名现在按 Mihomo 语义精确匹配。需要原来的后缀匹配时，将 `example.com` 改成 `+.example.com`。

省略 `format` 时按内容识别 sing-box 源格式 JSON、SRS 二进制（均支持版本 1–5）及 Mihomo MRS v1。显式 `format` 固定解码器，接受 `srs`、`binary`（SRS 别名）、`mrs`、`text` 和 `txt`。显式 SRS 未指定 `behavior` 时按 `classical` 处理。

自动识别同样检查 `behavior`。对 SRS、MRS 和 sing-box 源格式 JSON，`ipcidr` 要求每条规则只有目标地址范围，`domain` 要求每条规则只有域名表。混合条件、取反或逻辑组合应使用 `classical`。更新不符合声明时保留上一次有效的索引和缓存。

sing-box 规则支持域名、源/目标 CIDR、源/目标端口及范围、TCP/UDP、进程名称、进程路径及路径正则，以及 `and`、`or` 和 `invert`。DNS 查询类型、Android 软件包、Wi-Fi、网络接口及 AdGuard 条件会被拒绝。Mihomo classical 支持表中列出的规则类型。MRS 会验证帧中声明的 Zstandard 校验和，携带非零字典 ID 的帧会被拒绝。两种格式均通过 Corduit 的 `file` / `http` provider 加载。

`payload` 数组中每项均须为非空字符串，例如 `{"payload":["example.com","+.example.org"]}`。JSON 和 YAML 均拒绝重复键及 `payload` 之外的字段。sing-box 源格式使用独立的 `version` 和 `rules` 解析路径。规则文本最多 32 MiB，二进制输入和解压结果各限 64 MiB。

HTTP 规则集按名称、`behavior` 和完整 URL 计算 SHA-256，字段间用零字节分隔。缓存位于系统临时目录下的 `corduit/rule-providers/<摘要>.rules`，旧版按名称保存的缓存不再复用。启动时加载规则，后续由 `ProviderUpdater` 按 `interval` 刷新。

例如，`{ "type": "rule-set", "payload": "proxy", "outbound": "PROXY" }` 引用名为 `proxy` 的规则集。启动和重载时，内核会检查所有 `rule-set` 引用，包括 `and`、`or`、`not` 嵌套的子规则。如果名称未在 `rule_providers` 中声明，内核会返回 `Rule references missing provider`。`geosite` 分类由 Geo 数据库提供，无需声明同名规则集。

### 4.2 proxy-provider（代理订阅）

配置 JSON 顶层的 `proxy_providers` 数组：

```json
{
  "proxy_providers": [
    {
      "name": "subscription",
      "type": "http",
      "url": "https://example.com/sub?token=...",
      "interval": 3600,
      "health_check": { "enable": true, "url": "http://www.gstatic.com/generate_204", "interval": 300, "timeout": 5000 }
    }
  ]
}
```

节点订阅的配置约束如下。

- `type` `http`/`file`；`http` 必须 https，`file` 必须配 `path`；
- `interval` ≥ 60 秒；
- `health_check`：可选，`enable`/`url`/`interval`/`timeout`（毫秒）/`lazy`。

节点订阅最多 16 MiB。JSON 支持 `proxies` 对象或顶层数组，YAML 支持锚点和浅合并，TOML 可使用 `[[proxies]]` 或 `proxies = [...]`。JSON 对象的结构如下。

```json
{ "proxies": [ { "type": "ss", "name": "jp-01", "server": "edge.example.org", "port": 8388, "password": "replace-before-use", "cipher": "aes-256-gcm" } ] }
```

内核逐项校验并构建节点。空订阅、无效节点、未知选项、重复名称、保留名称和策略组条目都会使本次更新失败。订阅不能覆盖静态出站、策略组或其他订阅的节点。

严格导入时，`outbounds` 引用静态成员，`use` 引用订阅。展开时先保留显式成员，再按订阅和节点的声明顺序追加成员。定时刷新和强制刷新均同步更新注册表与组成员。

```json
{
  "type": "selector",
  "tag": "PROXY",
  "outbounds": ["DIRECT"],
  "use": ["subscription"]
}
```

`use` 里的名字必须在 `proxy_providers` 里声明过，否则校验器报「references unknown proxy provider」。

### 4.3 两者的热重载语义

重载配置时，内核先解析代理订阅并加载新增或变更的规则集。如果这些数据解码失败，正在使用的配置、规则集、出站和监听器保持不变。加载成功后，内核按以下方式更新。

- **规则集**会复用配置未变的已加载实例，后台仍按 `interval` 刷新。内核在新规则集加载成功后整体替换集合，移除已删除的来源。
- **代理订阅**会先构建完整的出站注册表，再替换旧表。
- **下载与缓存**按订阅独立处理。启动或重载使用待安装配置的 DNS，定时刷新使用活动解析器。每次先联网，只有尚无运行快照且请求失败或返回非 2xx 状态时，才尝试读取并验证缓存。成功响应中的无效配置会直接报错。刷新失败时保留旧快照。节点全部构造成功或规则集编译通过后才替换对应缓存。其他订阅随后加载失败时，已写入的缓存不会回滚。
- **监听器**仅在运行时重新绑定。若新端口启动失败，内核会关闭本次已启动的监听器并尝试恢复旧监听器。若旧端口也无法重新绑定，错误信息会同时说明两次失败。重载已停止的内核不会启动监听器。

### 4.4 二进制与数据库载荷（`.srs` / `.mrs` / `.dat` / `.mmdb`）

`ruleset::detect` 根据文件内容选择解码器，随后由解码器校验结构。显式声明的格式必须与检测结果相符。

| 载荷内容 | 结果 |
|---|---|
| 逐行文本、含 `payload` 数组的 YAML 或 JSON 对象 | 按 `behavior` 解析（见 4.1 节） |
| sing-box 二进制规则集（文件以 `SRS` 开头） | 加载下列受支持的条件，遇到未知条件则拒绝整份文件 |
| Mihomo 二进制规则集（zstd 帧内含 `MRS` 和版本） | 读取域名集或地址集 |
| `geosite.dat` / `geoip.dat` | 提示改用 Geo 数据库和 `GEOSITE,<分类>` / `GEOIP,<国家>` |
| `Country.mmdb` | 在末尾 128 KiB 内识别元数据标记，提示改用 Geo 数据库 |

#### `.srs`（版本 1–5）

解码后使用与 sing-box JSON 相同的 `ruleset::HeadlessRule`。复合条件使用 `behavior: classical`。

- 精确域名与后缀共用压缩索引。`domain_keyword` 和 `domain_regex` 分别匹配子串与正则表达式。目标域名条件和 `ip_cidr` 命中任意一个即可。`domain_suffix` 的 `example.org` 包含根域，`.example.org` 只匹配子域。
- `network`、`source_ip_cidr`、源端口、目标端口及进程条件按组同时满足。同一方向的单个端口和区间可任选其一。进程支持 `process_name`、`process_path`、`process_path_regex`。顶层规则之间取并集，逻辑规则支持 `and`、`or` 及 `invert`。
- 缺少运行时数据的条件会使整份文件加载失败。错误会标出 `query_type`、`package_name`、`package_name_regex`、`wifi_ssid`、`wifi_bssid`、`adguard_domain`、`network_type`、`network_is_expensive`、`network_is_constrained`、`network_interface_address` 或 `default_interface_address`。
- zlib 解压结果最多 64 MiB，逻辑嵌套最多 100 层。条目总预算为 2,097,152，正则表达式最多 4,096 个，域名关键词最多 65,536 个。解码器在读取列表元素前检查数量，每个展开的端口区间单独计数。空条件列表、重复条件、截断和尾随数据均会报错。

2026-12-20 用 sing-box 1.14.10 的 `rule-set compile` 生成二进制文件，按实际文件头核对版本。v1、v2 各 16 个域名与双栈地址样本中，显式 SRS、自动检测、JSON 源文件与 `rule-set match -f binary` 的结果一致。另用 v3 的 `network_type`、v4 的 `default_interface_address` 和 v5 的 `package_name_regex` 验证更新失败后保留旧索引，新文件中的其他规则也不会生效。

将 `CORDUIT_SING_BOX` 指向 sing-box 可执行文件，运行 `cargo test --locked --test srs_interop -- --ignored` 可复测。[对照测试](../tests/srs_interop.rs)仅在显式执行时启动外部工具。

#### `.mrs`（容器版本 1）

整个文件是**一个 zstd 帧**，容器 magic 在压缩流**内部**——所以识别这个格式只能靠帧头的 zstd magic（`28 B5 2F FD`），解压之后才是：

```text
"MRS" 0x01      4 字节：magic + 容器版本
behavior        1 字节：0 = 域集，1 = 地址集
count           i64 大端：载荷条目数
extra length    i64 大端：保留字段长度，随后跳过该字节数
payload         域集 / 地址集
```

两种载荷的布局（均以大端定长整数，不是变长整数）：

- **域集**：`0x01` + `i64`(leaves 个数) + `u64`×N + `i64`(labelBitmap 个数) + `u64`×N + `i64`(labels 字节数) + 原始字节。这就是本引擎与 sing-box 共用的那棵压缩树的另一种序列化，读取时复用同一套 rank/select 索引；
- **地址集**：`0x01` + `i64`(区间数) + 每区间 `(16 字节起, 16 字节止)`，IPv4 以映射形态存放，读取时反映射回 IPv4 再与目标比较。

域集的键用的是另一套标记：`+` 表示「该域名之下任意深度」（后缀），`*` 表示「任意一个标签」（并带回溯）。因此 `.mrs` 的域集走 `SuccinctSet::has_wildcards`，单标签通配、后缀通配与精确匹配都在同一次遍历里判定，语义与写它的工具一致（包括它的回溯栈）。

边界与拒绝：容器版本不是 1、behavior 不是 0/1、inner magic 缺失、count 为 0、计数与实际字节矛盾、zstd 解压超过 64 MiB —— 一律报错并点名，不会退化成「空规则集」。behavior 的 `classical` 在该格式里没有二进制编码，报错会直接说「behavior 2」。

> 自动检测时以二进制文件中的条件为准。显式指定二进制格式时，`domain` 或 `ipcidr` 仅接受对应的单一条件，拒绝反选、逻辑组合和类型不符的规则。复合 SRS 使用 `classical`。刷新失败保留上次成功加载的索引。SRS 与 MRS 的域名集合各自按原编码求值。

> **无 C 依赖**：`.mrs` 的 zstd 解压在仓库内实现（`ruleset::zstd`，纯 Rust、无 `unsafe`），因此两种二进制规则集都不需要 C 工具链。解码器的正确性由 `tests/data/zstd` 下参考编码器产出的固定向量逐字节验证：空帧、单字节、短文本、RLE、不可压缩数据、规则集形态文档、以及跨 128 KiB 块边界的多块输入。

---

## 5. 对照第三方规则集

公开的规则集大多以「一行一条（可带 `payload:` 前缀）」的形式分发。Corduit 的 rule-provider 三种 behavior 正好一一对应：

| 文件内容 | Corduit `behavior` |
|---|---|
| 域名后缀 / 关键词 / 正则（`proxy.txt`、`direct.txt`、`apple.txt`、`google.txt`、`gfw.txt` 等） | `domain` |
| CIDR 列表（`telegramcidr.txt`、`cncidr.txt`、`lancidr.txt`、`private.txt` 等） | `ip-cidr` |
| 逐行写全类型的混合文件（`DOMAIN,...`） | `classical` |

**典型配置**（rules 顺序即优先级：直连 → 广告/私网 → 需要代理的 → 兜底）：

```json
{
  "rule_providers": [
    { "name": "direct", "type": "http", "behavior": "domain",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/direct.txt", "interval": 86400 },
    { "name": "private", "type": "http", "behavior": "ip-cidr",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/private.txt", "interval": 86400 },
    { "name": "cncidr", "type": "http", "behavior": "ip-cidr",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/cncidr.txt", "interval": 86400 },
    { "name": "proxy", "type": "http", "behavior": "domain",
      "url": "https://cdn.jsdelivr.net/gh/example/rulesets@release/proxy.txt", "interval": 86400 }
  ],
  "rules": [
    { "type": "rule-set", "payload": "direct", "outbound": "DIRECT" },
    { "type": "rule-set", "payload": "private", "outbound": "DIRECT" },
    { "type": "rule-set", "payload": "cncidr", "outbound": "DIRECT" },
    { "type": "rule-set", "payload": "proxy", "outbound": "PROXY" },
    { "type": "match", "payload": "", "outbound": "PROXY" }
  ]
}
```

两个注意点：

- 这类文件的域名条目是「后缀」语义（`example.com` 匹配自身与子域），正好是 Corduit `domain` behavior 的默认处理，**不需要改文件**；
- 想彻底复刻「国内直连、其余走代理」的顺序，就按上面这样把 `cncidr`/`private` 挂在最前面（直连）、`proxy` 挂在代理组前面（走代理）、最后 `MATCH` 兜底。规则表非空后，内置的「大陆直连」兜底自动让位。

> 上面的 URL 是占位地址。任何按这三种格式之一分发、且能通过 **HTTPS** 拉取的规则集都可以直接换进去（明文 http 会被拒绝加载）。

---

## 6. 后台 ProviderUpdater

引擎启动（`Corduit::start`）时启动一条专用线程（`provider-updater`），默认每 **60 秒** tick 一次，做三件事：

1. 代理订阅：按各自的 `interval` 刷新（`update_if_needed`）；
2. 规则集：按各自的 `interval` 刷新；
3. 健康检查：对启用了 `health_check` 的代理订阅跑延迟探测。

每次启动更新线程时创建独立的取消令牌。`stop` 唤醒等待中的线程，已开始的读写可继续完成。重启后旧线程的退出不会清除新线程的运行状态。刷新成功后，订阅节点和规则集直接应用到运行中的引擎。类型化配置若在组内显式列出某个订阅节点，移除该节点的刷新会被拒绝。允许成员随订阅变化时应使用 `use`。

---

## 7. 策略组：选择、健康检查与防抖

严格配置导入支持以下五类策略组。`selector` 保存用户选择，`relay` 固定使用全部成员。

| 组类型 | 每次选谁 | 关键选项 |
|---|---|---|
| `relay` | 按列表顺序逐跳完成 TCP 握手，测速覆盖整条链 | 2 至 8 个不同的静态节点。任意跳可用 SOCKS5、SOCKS4a、明文 HTTP CONNECT、未启用 TLS 的 GOST Relay、Mieru、Snell v3 至 v6、ShadowsocksR、无插件的 Shadowsocks 2017 或 2022。其他首跳及地址约束见[链式代理配置](Configuration.md#策略组) |
| `selector` | 用户手选的那个（没有则第一个成员）；健康状态只上报不干预 | — |
| `url-test` | 实测延迟最低的可用成员，带 **tolerance 防抖** | `url`（默认 `http://www.gstatic.com/generate_204`）、`interval`（秒）、`timeout`（毫秒）、`tolerance`（毫秒，默认 **50**） |
| `fallback` | 按配置顺序第一个可用成员 | `url`、`interval`、`timeout` |
| `load-balance` | 由 `strategy` 决定 | `round-robin`（默认）、`consistent-hashing`、`sticky-sessions`、`smart` |

`url-test` 默认保留 50 ms 切换容差，以减少延迟接近时的反复切换。设置 `tolerance: 0` 可关闭该容差。

`load-balance` 默认按连接轮转。`consistent-hashing` 对目标主机名做 FNV-1a 哈希，`sticky-sessions` 还将目标端口计入哈希键。可用成员变化时，命中结果可能改变。严格导入拒绝未知的 `strategy` 值。

### TCP 故障切换

`fallback`、`url-test` 和 `smart` 可在上游拨号发生暂时性错误时改选组内其他成员。每次连接最多尝试 5 次，嵌套组共享剩余次数。自首次尝试起超过 5 秒后不再发起下一次拨号。已经发起的握手仍受各协议的超时限制。

手动选择、轮转和哈希策略保留当前选择。策略拒绝、认证失败、取消以及已交给中继的连接均终止本次尝试。内核不会重放应用数据。`relay` 中任一跳失败都会中止整条链，`gost-relay` 则是独立的代理协议。

### Smart 自适应选择

原生配置使用 `load-balance` 和 `strategy: smart`。Clash 风格配置还可使用 `type: smart`，此时不能再指定 `strategy`。`url` 或 `urls` 可配置 1 至 8 个不同的 HTTP(S) 探测目标。同一成员的探测按顺序执行。选路优先使用主机和端口均匹配的样本，随后使用同一地址族的样本，缺少对应数据时使用全部探测结果。IPv4 映射 IPv6 地址按 IPv4 归类。远端 DNS 解析的最终地址族可能不可见。

最近一轮探测超过三个探测周期且超过 30 秒时，该成员按无样本处理，下一轮重新计算平滑延迟和抖动。同一传输在 30 秒内对同族多个不同 IP 失败时，该地址族暂时降级。复用 UDP 路径前重新检查成员健康、样本时效、地址族和目标退避。异步提交只更新路径选择，不消除失败记录。

候选成员先按可用性、近期失败和服务质量排序，再比较平滑延迟、抖动与活跃 TCP 负载。特定目标失败后，该成员对该目标退避 5 秒，重复失败最长退避 60 秒。失败历史最多保留 2,048 项。UDP 仅选支持 UDP 的成员，最多缓存 1,024 项目标选择，60 秒内可复用。异步提交成功只能说明出站已接收数据，无法确认目标已应答。

对能独立完成拨号的 TCP 成员，Smart 分别记录成功建连耗时和 TLS 客户端、服务端首个握手头之间的时间。每个方向只检查开头 6 字节，可识别分段到达的记录头。该信号用于估算首响应延迟，无法验证完整 TLS 握手或证书。

每阶段超过 250 毫秒的部分计入选路代价，单阶段最多增加 5 秒。精确目标记录最多 2,048 项，有效期一小时。同一成员在 60 秒内访问两个不同主机时，如果同一阶段都较慢，其他目标也会计入两次超额时长中较小值的一半。每阶段取精确目标与跨主机代价中的较大值。恢复到阈值以内会清除对应记录，切换网络后旧样本失效。写锁繁忙时跳过采样。结果只影响后续 TCP 选路，现有连接和 UDP 路径保持不变。

### 健康检查

- 组内最多同时探测 8 个成员。成员连续两次探测失败后标记为不可用，探测成功后恢复。手动选择组不启动探测线程。
- 全组探测失败时，仍可在组内按策略选择。Smart 继续排除处于目标退避期的路径和不支持当前传输的成员。没有可选成员时返回错误，不会隐式直连。

---

## 8. 兼容性与限制

| 能力 | 现状 | 后果 | 替代 |
|---|---|---|---|
| sing-box `.srs` 里的客户端条件 | 识别并**拒绝整份规则集**（见 4.4） | 带 `wifi_ssid`、`package_name` 等的 `.srs` 不能加载 | 换一份不含这些条件的导出 |
| `SUB-RULE` | 最多经过 8 张命名表 | 子表未命中时继续调用方的下一条规则 | 需要跳转并重新匹配时使用 `rematch` |
| TCP 域名探测 | 在 150 毫秒内检查最多 16 KiB 的 TLS ClientHello 或 HTTP 请求头 | 真实 IP 保留拨号地址。可分配 Fake-IP 缺少映射时，提取非本地域名并保留原端口，失败则重置连接 | 加密的内层名称及 UDP 依赖 DNS 映射或 IP 规则 |
| `DOMAIN-KEYWORD` 规模 | 逐条子串扫描，O(关键词数) | 上千条关键词的集合会拖慢每条连接 | 先用精确/后缀表达，关键词只留少量；或用 `domain-regex` 合成一条（正则内部是自动机） |
| `relay` 组 | 检查顺序、成员和协议 | TCP 链式转发，任一跳失败即终止 | 禁止嵌套组、重复成员、动态订阅和手动选跳 |
| `UID` / `DSCP` | 依赖入口提供的流量元数据 | 缺少字段时正向条件不命中 | 使用明确的后续规则处理归属不明的流量 |
