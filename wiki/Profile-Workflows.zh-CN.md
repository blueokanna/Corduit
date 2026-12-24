# 配置导入、WebAssembly 与 WebDAV

[English](Profile-Workflows.md) · [文档首页](Home.md)

本页对应 0.4.9 源码。`std` 包含配置转换和 WebDAV。读取文件、接受策略、启动监听是三个独立步骤。新配置通过校验并完成切换前，应保留上一份可用配置。

## 导入与启用

代理订阅、WebDAV 传输和默认 WASM 转换会在解析凭据前拒绝端点引用本地证书文件、私钥文件、Tailscale 状态文件和入站服务。本地 VPN 配置在校验阶段就可能读取证书和密钥文件，此时尚未创建出站。支持 PEM 的隧道凭据可直接内联，需要本地文件的 TLS 监听器应在宿主配置中设置。启用前还需核对提供器路径、DNS 持久化、监听地址和路由。内联凭据会随配置一同传输。

`Config::import_json`、`import_yaml`、`import_toml`、`import_binary` 和 `import_file` 返回 `ImportedConfig`。含有规则集或节点提供器的配置需要完整保留这个值。仅取 `.config` 会丢失提供器声明。首次创建使用 `Corduit::from_profile`，更新使用 `reload_profile`。文档上限为 16 MiB。离线校验能发现字段和引用错误，远端可达性、账号有效性需要单独验证。

ArcadiaPlus 支持 Clash 配置、按行排列的分享链接及其 Base64 编码。解析器识别 `ss`、`vmess`、`vless`、`trojan`、`socks5`、`hy2` 和 `hysteria2`。各协议仅支持部分分享参数。列表中存在不支持的链接时，整次替换失败。转换结果包含 `Proxy` 手动组和 `MATCH,Proxy` 兜底规则。单条节点链接在本地解析。定时刷新仅适用于 HTTP(S) 订阅。

鸿蒙客户端获得文档临时授权后立即读取内容并关闭描述符，只保存本地副本。取消选择不会更改配置。地址导入失败时应分别核对 HTTP 状态、证书校验、正文长度和 UTF-8 编码。HTTP 200 返回的登录页无法导入。

ArcadiaPlus 在保存导入结果前，使用当前内核编译进程正则和 WASM 条件。检查使用独立规则表，不含节点凭据。0.4.8 支持原有的整数谓词。进程正则、通用 WASM 谓词和本地配置转换菜单需要新版集成。使用菜单转换后将生成本地副本，原订阅保持不变。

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
| `block-foreign-quic` | 启用远程规则时，根据 CN 域名及 IP 规则集增加 UDP 443 拒绝规则。使用相同端口的其他 UDP 协议也受影响。 |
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

客户端通过 CONNECT 建立隧道。代理会核对 TLS 提供的 SNI、内层 `Host` 和绝对请求目标。上游使用独立信任根，私有根需通过 `upstream-ca-cert` 提供。签发 CA 不会自动获得上游信任。检查路径支持 HTTP/1.1，校验消息分帧、重新生成分块长度，每个消息体上限 4 GiB。不支持协议升级及 HTTP/2、HTTP/3 解密。启用证书固定的客户端可能拒绝连接。

### HTTP 策略

Rust 宿主通过 `engine.proxy_manager().inbound_manager().mitm_scripts()` 取得策略表，调用 `install(tag, host, port, wasm)` 安装已审查的二进制模块。绑定键包括入站标签、规范化域名或不带方括号的 IP、目标端口，三者需精确匹配。监听器仍会检查主机白名单。每个引擎单独管理策略，重载配置时保留绑定。复用标签前可调用 `remove(tag, host, port)` 移除旧策略。编译失败保留原绑定。一次请求与对应的最终响应始终使用同一版模块。

[HTTP 策略接口](../src/engine/inbound/mitm/policy.rs)沿用配置转换的 `memory`、`alloc` 和 `transform` 导出。请求阶段在上游拨号前执行，响应阶段在发送最终响应头前执行。策略生效时，代理在本地处理 `100-continue`，不转发上游临时响应。每次调用接收独立 JSON 对象，包含 `phase`（`request` 或 `response`）、`method`、`host`、`port`、`path`、`user_agent`、`content_type`、`status`。请求的状态码为零，响应的用户代理为空。模块无法读取查询串、Cookie、认证字段和消息体。路径和用户代理仍可能包含敏感信息。

| `action` | 输出字段与行为 |
| --- | --- |
| `forward` | 可选 `path` 替换请求路径，原查询串保持不变。路径须以单个斜杠开头，使用可见 ASCII 字符，禁止查询串、片段和反斜杠。可选 `headers` 使用小写字段名，值为最多 4,096 字节的可打印 ASCII 字符串，`null` 表示删除。 |
| `respond` | 必须提供数字 `status` 与 UTF-8 字符串 `body`。允许的状态码为 200、400、403、404、410、429、451、500、502 和 503。代理返回带 `no-store` 的纯文本响应并关闭连接，HEAD 请求省略消息体。 |

可修改的请求头为 `user-agent`、`accept`、`accept-language`、`dnt`、`sec-gpc`。可修改的响应头为 `cache-control`、`referrer-policy`、`x-robots-tag`、`server`。模块无法修改方法、目标主机、凭据和分帧字段。返回 `{"action":"forward"}` 时保留原消息。返回 `{"action":"respond","status":403,"body":"Blocked"}` 时由本地直接应答。

模块上限为 4 MiB，结果上限为 64 KiB。每次执行最多使用 16 MiB 线性内存和 1,000 万执行预算，每个引擎最多并发执行四次。运行异常、无效输出及并发额度耗尽均返回 HTTP 502。代理按流转发消息体，无需为脚本缓存完整响应。
