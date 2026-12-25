# 集成验收

[English](Verification.md) · [文档首页](Home.md) · [配置工作流](Profile-Workflows.zh-CN.md)

每轮测试记录内核修订号、编译特性、客户端锁文件和目标平台。离线导入校验配置结构与本地能力。网络可用性还取决于对端、DNS 策略和系统权限。

## 内核回归

在 Corduit 根目录执行以下命令。测试使用本地监听和临时目录。依赖外部二进制或系统权限的项目单独运行。

```sh
cargo test --locked --no-default-features --test module_layers
cargo test --locked --no-default-features --features std --lib engine::config::validator
cargo test --locked --all-features --lib engine::config::
cargo test --locked --no-default-features --features quic --lib outbound::quic_session::
cargo test --locked --all-features --test connection_dns
cargo test --locked --all-features --test udp_network_generation --test dns_socket_factory
cargo test --locked --all-features --test http_forwarding
cargo test --locked --all-features --lib -- shared_direct_reader udp_reply_uses_the_pinned_datagram_port
cargo test --locked --all-features --lib -- live_listener_ live_refresh_ shared_trusted_code_ named_scripts_ wasm_rewrites_request_
cargo test --locked --all-features --lib native_dial_and_selection_keep_their_instance_across_reload
cargo test --locked --all-features --lib ordinary_connect_returns_one_reply_after_dial_or_rejection
cargo test --locked --all-features --lib authenticated_udp_association_reuses_control_and_delivers_multiple_replies
cargo test --locked --all-features --lib -- nonblocking_submission_only_uses_the_live_mapping_of_its_owner udp_reply_uses_the_pinned_datagram_port_and_rejects_another_sender
cargo test --locked --all-features --lib outbound::group::
cargo test --locked --all-features --lib terminates_client_tls_decrypts_and_reencrypts_upstream
cargo test --locked --all-features --lib wasm_rewrites_request_and_response_inside_verified_tls
cargo test --locked --all-features --lib inbound::mitm::policy::tests
```

[模块测试](../tests/module_layers.rs)扫描平台与特性分支中的导入、重导出和限定路径，禁止 `engine::config` 反向引用 `inbound`、`outbound`、`routing` 或 `script`。扫描不展开过程宏。仅启用 `std` 时，同一组合法的服务器参数应通过 CONNECT-UDP 校验，切换成 CONNECT-IP 后应明确提示缺少 `ip-tunnel`。全特性测试还检查 ShadowTLS 版本、证书校验开关的别名和每个候选握手域名。

`connection_dns` 让两个解析器为 `shared.test` 返回不同地址。重载或停止一个引擎后，另一个引擎的连接和 DNS 策略应保持有效。选择器测试给两个实例创建同名组，切换其中一个实例的选择后检查实际 UDP 能力。

自定义 Courierust 套接字工厂应在首次启动解析器或出站会话前安装。Corduit 会保留[已有工厂](../tests/dns_socket_factory.rs)。[独立进程测试](../tests/udp_network_generation.rs)先建立 UDP 映射，再初始化 DNS，确认原端口仍可用。随后模拟网络切换，验证旧映射失效并丢弃迟到回复。

动态 DNS 测试在同一条 TCP 连接和 UDP 上切换上游，检查刷新失败后是否保留原索引，以及规则变化前后尚未完成的查询是否隔离。订阅下载使用待启用配置的域名提供器。TLS 路由测试核对请求方法、源地址、改写后的 URL 与 User-Agent，并检查实际命中次数。

TLS 测试创建两套独立 CA。代理用上游 CA 校验源站证书，客户端用检查 CA 校验代理签发的证书。WASM 模块改写请求路径和用户代理，保留原查询串，删除响应中的服务器名称并设置 `Cache-Control`。测试还核对无效决策和执行槽位耗尽时的 HTTP 502 响应，并验证 HEAD 响应不包含消息体。

普通 SOCKS5 CONNECT 等待上游握手完成。测试覆盖回复码 0 至 8，未知值按一般失败处理。按 IP 嗅探域名需要客户端首包时，代理可能提前确认 CONNECT。UDP 测试保持控制连接，两次发送并逐次检查多条回复。其他协议请按当前构建的 `Config::endpoint_capabilities()` 核对回包方式，策略组的能力取决于实际选中成员。

在 Git 工作区运行 `python3 scripts/source_sizes.py` 可对照 `HEAD` 检查 `src/` 下 Rust 源文件的规模变化。Linux CI 在任务摘要中与受测提交的第一个父提交比较。统计包含测试、注释和空行，改名后的文件按新增处理。依赖方向由 `module_layers` 单独验证。

[策略组测试](../src/engine/outbound/group/failover_tests.rs)在 SOCKS5 握手等待期间更新文件订阅，覆盖迟到失败、迟到成功以及首批业务数据的实际接收方。旧节点不得更新新组的健康记录、拨号时间和 TLS 首响应时间。嵌套策略合计最多尝试五次。HTTP CONNECT 对端在不同连接中分别返回 401、403、407 和 502，只有 502 允许重试。拒绝连接的对端不得收到业务数据。

Fake-IP 回归测试涵盖提供器引用校验、GeoSite 匹配与规则集热更新，并检查 SolidTCP 对拦截的 UDP 和 TCP 查询应用排除规则。Material Symbols 测试验证字形参数经 YAML 和 RustBinary 往返后保留，并拒绝超出范围的值。[配置测试](../src/engine/config/import/tests.rs) · [路由测试](../src/engine/routing.rs) · [SolidTCP 测试](../src/netstack/solidtcp/dns.rs)

## 规则集与 WebAssembly

先[编译策略模块](Profile-Workflows.zh-CN.md#构建本地策略)，再运行 `profile_policy`。测试会在独立目录编译启用极简分组、UDP 443 规则和节点 DNS 合并的策略。默认策略声明 44 份 MRS 文件，启用 UDP 规则后增加 `geosite/cn.mrs`。设置 `CORDUIT_POLICY_MRS_DIR` 指向快照根目录，可核对每份文件与声明的域名或地址类型。上游分支内容可能变化，复测时应保留版本或文件摘要。

将 `CORDUIT_SING_BOX` 指向已校验且包含 WireGuard 和 gVisor 的 sing-box 1.14.11 可执行文件。[SRS 互通测试](../tests/srs_interop.rs)用 sing-box 编译规则，逐项比对精确域名、后缀、地址段和逻辑条件，随后检查遇到不支持的更新时能否保留上一份有效规则。

[传输测试](../tests/transport_interop.rs)分别启动鉴权 SOCKS5、Shadowsocks 和 VMess 对端。每组都检查单跳 HTTP 探测、HTTP CONNECT 第二跳，以及连续两次 UDP 提交是否复用同一映射且每次收到两份回复。VMess 还检查两个客户端访问同一目标时的交错回包，以及阻塞请求之间的迟到回复隔离。其他测试覆盖三跳 Shadowsocks、Naive HTTP/2 认证与转发，以及用户态 WireGuard 端点的单跳和多跳连接。对端只将指定的测试目标转发至本机服务。

```sh
python3 scripts/check_sing_box.py
```

验收脚本按名称核对三个测试程序中的 22 项测试。Linux 和 Windows CI 均先校验发行包再启动对端。Snell v4、Trojan、VLESS 和 Shadowsocks 入站测试使用 18 组 sing-box 客户端配置，覆盖 VLESS 普通 UDP、PacketAddr、XUDP、Vision 搭配 XUDP，以及 Shadowsocks 2017 和 2022。每组均校验 TCP 双向数据、连续两次 UDP 提交、首个请求的两份应答，以及目标端看到的源地址与端口是否稳定。Vision 还会在隧道内建立 TLS 1.3 连接，逐字节核验三轮 12,000 字节的往返传输。其他测试交换 VLESS 客户端与服务端的角色，并覆盖 TUIC v5 和两个版本的 Hysteria。[验收脚本](../scripts/check_sing_box.py)

SOCKS5 测试双向验证 UoT v1/v2。`authenticated_socks5_uot_versions` 连接带认证的 sing-box 服务端，核对 IPv4、IPv6、远端 DNS、多次回复及客户端隔离。`socks5_ingress_uot_with_sing_box` 由 sing-box 接入 Corduit 的 SOCKS5 和混合监听。只有同时匹配入站标签、认证用户和回环目标的 UDP 请求才能到达目标端。测试核对 IPv4、IPv6 应答、映射稳定性和双客户端隔离。省略 `udp-over-tcp` 时使用标准 UDP ASSOCIATE。[测试源码](../tests/transport_interop.rs)

`relay_uot_with_sing_box` 分别验证 SOCKS5、Shadowsocks 2017 和 Shadowsocks 2022 AES-128 末跳的两版 UoT，末跳域名只由首跳解析器识别。用例覆盖 TCP、IPv4 和 IPv6 UDP、对端解析域名、多次回复与双客户端隔离。库测试另行核对替换任一跳后的关联回收。`http_forwarding` 验证 HTTP 和混合监听的普通请求与 CONNECT 均按配置标签、协议和实际源端口选路。[多跳互通用例](../tests/transport_interop.rs) · [HTTP 路由用例](../tests/http_forwarding.rs)

[Shadowsocks 2022 入站测试](../src/engine/inbound/protocol/tests/sip022.rs)对 AES-128、AES-256、ChaCha20 分别验证原生 UDP、UoT v1 和 v2。反向的七组出站配置覆盖三种算法的原生 UDP、两种 AES 算法各使用一个 SIP023 身份密钥、AES-128 搭配 UoT v1 和 ChaCha20 搭配 UoT v2。每组检查 IPv4、IPv6、远端域名解析和双客户端隔离。三跳链分别使用 2017 和 2022，检查写入 65,535 和 65,536 字节及半关闭后的回包。本地测试另行验证 UDP 源端口迁移和监听器重启后拒绝重放。更长的身份密钥链尚未用独立对端验证。

VMess 在 IPv4 和 IPv6 上分别验证普通 UDP、PacketAddr 和 XUDP。普通 UDP 与 XUDP 还验证对端解析域名后，默认回调仍收到原始域名。PacketAddr 在发送前拒绝域名。PacketAddr 与 UoT v1 在连接选路时尚无实际目标。[测试对端](../src/engine/outbound/test_peer.rs)通过已认证的回环 UDP 中继，将转发范围限制在测试地址和端口。

AnyTLS 的 UoT v1/v2 和 Snell v4/v5 出站均验证域名回包，其中 Snell 使用 sing-box v5 监听器。仅对端将 `v4.test` 和 `v6.test` 映射到回环地址，并开启 `udp_disable_domain_unmapping` 保留回包源 IP。测试核对源 IP、端口、映射复用和每次提交的两份回复。AnyTLS 用例还检查网络变化通知能否使空闲 TLS 会话失效。

将 `CORDUIT_SING_BOX` 指向 sing-box 1.14.11，运行 `cargo test --locked --all-features --lib sing_box_snell_v6 -- --ignored`，可复测三个 v6 模式的双向 TCP 与 UDP 互通。`reference_server_shadowtls_legacy` 覆盖 v1 的 TLS 1.2、v2 的 TLS 1.2 和 1.3、会话票据、跨记录回显和半关闭。[Snell 测试](../src/engine/outbound/snell.rs) · [ShadowTLS 测试](../src/engine/outbound/shadowtls/legacy.rs)

AmneziaWG 对端使用官方 Go 实现 `v3.1.20261221`。执行 `go -C tests/fixtures/amneziawg build -trimpath -o ../../../target/amneziawg-peer.exe .`，将 `CORDUIT_AMNEZIAWG_PEER` 指向生成的程序，再运行 `cargo test --locked --lib amneziawg_interop_with_official_device -- --ignored`。两组配置覆盖固定及区间报头、PSK 认证、TCP 和 UDP 多回复。[对端](../tests/fixtures/amneziawg/main.go) · [测试](../src/engine/outbound/ip_stack/wireguard_tests.rs)

`snell-core` 提供 v6 记录整形，`shadowtls-core` 提供 v2 记录头和握手 HMAC，`wireguard-core` 包含 AmneziaWG 数据报封装。三个特性已用 Rust 1.95.0 在禁用默认特性的 `thumbv6m-none-eabi` 构建中一起检查。

[Hysteria2 测试](../src/engine/outbound/quic_interop.rs)在 UDP 请求等待应答期间改变进程级网络代次，检查旧映射的迟到回复是否被丢弃，以及下一次提交能否收到新回复。请串行运行互通测试。该用例模拟宿主发出网络变化通知，未切换物理网卡。

执行 `cargo test --locked --all-features --lib sstp`，验证 PPP 状态机与本地 TLS 对端。用例覆盖取消、端点重试、认证拒绝、IPCP 和 IPv6CP 接口标识冲突与确认。双栈用例核对 SSTP 绑定顺序、合并到达的回显请求、IPv4 UDP、两种源地址范围的 IPv6 UDP，以及 IPv6 TCP 收发。[测试](../src/engine/outbound/sstp.rs)

使用独立 SSTP 服务端时，先准备可通过 PPP 访问的 IPv4 UDP 回显服务和 HTTP 服务。设置 `CORDUIT_SSTP_PORT` 与 `CORDUIT_SSTP_CA_CERT`（PEM 文件路径），通过测试环境提供 `CORDUIT_SSTP_USER` 和 `CORDUIT_SSTP_PASS`。可用 `CORDUIT_SSTP_SERVER`、`CORDUIT_SSTP_SNI`、`CORDUIT_SSTP_UDP_TARGET` 和 `CORDUIT_SSTP_HTTP_URL` 覆盖下文的地址。每次执行前将服务端切换到对应认证方式。

检查 IPv6 时，设置 `CORDUIT_SSTP_IPV6_ADDRESS` 为服务端已为该 PPP 链路配置路由的静态地址，或填写 `link-local`。将 `CORDUIT_SSTP_UDP_TARGET` 和 `CORDUIT_SSTP_HTTP_URL` 指向隧道内可达的 IPv6 服务。两个值中的 IPv6 地址均使用方括号。

```sh
CORDUIT_SSTP_AUTH=pap cargo test --locked --all-features --lib sstp_interop_with_external_server -- --ignored
CORDUIT_SSTP_AUTH=mschapv2 cargo test --locked --all-features --lib sstp_interop_with_external_server -- --ignored
```

本次使用无外部网卡的 Alpine Linux 虚拟机。accel-ppp 1.13.0-r1 监听 `127.0.0.1:443`，SNI 为 `vpn.example.com`，采用 SHA-256 绑定。PAP 与 MS-CHAPv2 均完成 IPCP，从 `10.126.126.1:9998` 收到 `ping` 回显，并通过 `http://10.126.126.1:8081/` 的 HTTP 探测。EAP-MSCHAPv2 仅完成本地状态机测试。

[关联隔离测试](../src/engine/outbound/uot/interop.rs)分别使用 `127.0.0.1` 和 `::1` 作为 UDP 目标，覆盖 AnyTLS、Naive、Shadowsocks 2017 的 UoT v1/v2 及 Trojan 原生封装。两个客户端各发送两次请求。目标端检查两个源端口保持稳定且互不相同，再按客户端逆序为每次请求发送两份应答。每份应答都必须交付给原客户端，并携带原目标地址。

Windows CI 校验 Concord `v0.1.0+3` 和 `v0.1.1+3`、mihomo `v1.19.36` 和 GOST `v3.3.3` 的发布文件后运行对端测试。两版 Concord 与 mihomo 通过回环 SOCKS5 接入 Corduit 的 Shadowsocks 监听器，验证 TCP 与原生 UDP，mihomo 另测两版 UoT。Corduit 通过 IPv4 和 IPv6 连接 GOST 服务端，验证立即与延迟应答、认证拒绝、双栈 TCP 和 UDP、映射复用与双客户端隔离。复测时，将 `CORDUIT_CONCORD`、`CORDUIT_MIHOMO` 和 `CORDUIT_GOST` 指向校验后的可执行文件。[测试源码](../tests/transport_interop.rs)

```sh
cargo test --locked --all-features --test transport_interop -- --ignored --exact --test-threads=1 concord_shadowsocks mihomo_shadowsocks_and_uot gost_v1_external_peer
```

固定版本的 sing-box 测试对 Hysteria v1、Hysteria2 和 TUIC v5 分别验证 IPv4 和 IPv6 的 QUIC 外层、TCP 和 UDP 目标，以及 HTTP CONNECT 第二跳。Hysteria2 另行检查网络切换后的旧关联回收。测试 TUIC v4 时，将 `CORDUIT_TUIC_V4` 指向 tuic-server 0.8.5，选择 `reference_server_tuic_v4_roundtrip`。该服务端在 Windows 上使用 IPv6 回环 UDP 目标。两个版本的 TUIC 均测试 `native` 和 `quic`。凭据错误时，目标端不得收到连接。[QUIC 测试](../src/engine/outbound/quic_interop.rs)

Windows CI 校验发行文件摘要，在回环上分别运行 [TUIC v4](https://github.com/tuic-protocol/tuic/releases/tag/0.8.5)、[TUIC v5](https://github.com/tuic-protocol/tuic/releases/tag/tuic-server-1.0.0)、Hysteria v1、Hysteria2 和 ShadowQUIC 独立服务端。每项用例使用新测试进程，ShadowQUIC 先建立 UDP 关联再测试 TCP。复测 TUIC v5 时，将 `CORDUIT_TUIC_V5` 指向 tuic-server 1.0.0，选择 `reference_server_tuic_roundtrip`。[CI](../.github/workflows/ci.yml) 检查六项用例是否全部执行并通过，过滤器未命中也会失败。

[Hysteria v1.3.5](https://github.com/HyNetworks/hysteria/releases/tag/v1.3.5) 按客户端通告的 QUIC DATAGRAM 帧上限切分回包。UDP 载荷上限为 1,200 字节时，Corduit 通告的帧上限为 1,171 字节，给短包头首字节、8 字节连接 ID、4 字节包号和认证标签预留 29 字节。帧类型和可选长度字段计入帧上限。将 `CORDUIT_HYSTERIA_V1` 指向校验后的程序，运行 `cargo test --locked --all-features --lib reference_server_v1_ -- --ignored --test-threads=1`。两项用例均须通过，覆盖 2,400 字节 UDP 回显和服务端禁用 UDP 时的拒绝行为。

核对 [ShadowQUIC 0.4.16](https://github.com/spongebob888/shadowquic/releases/tag/v0.4.16) 对应平台的发布文件摘要，将 `CORDUIT_SHADOWQUIC` 指向可执行文件。执行 `cargo test --locked --all-features --lib -- --ignored --exact engine::outbound::shadowquic::tests::reference_server_tcp_udp_and_authentication`，确认实际运行一项测试。[该用例](../src/engine/outbound/shadowquic/tests.rs)检查 TCP 双向收发、访问同一目标的两条独立 UDP 映射、每次请求的两份应答及错误口令拒绝。认证失败后缓存应为空。

在 `f13b8e2` 上，Hysteria2 `v2.9.0` 和 ShadowQUIC `v0.4.16` 的 Windows x64 独立服务端均通过各自的精确测试用例。复测 Hysteria2 时，将 `CORDUIT_HYSTERIA_V2` 指向服务端，并选择 `engine::outbound::quic_interop::tcp::reference_server_v2_roundtrip`。Concord `v0.1.1+3` 也通过了 `concord_shadowsocks`。[Hysteria2 发行版](https://github.com/HyNetworks/hysteria/releases/tag/app%2Fv2.9.0) · [ShadowQUIC 发行版](https://github.com/spongebob888/shadowquic/releases/tag/v0.4.16)

[本地入站测试](../src/engine/inbound/protocol/tests.rs)在一条 TLS 连接上打开两个访问同一目标的 XUDP 会话，检查独立源端口、交错回包、单个会话关闭和会话号复用。Shadowsocks 测试在启动前同时预留每个端口的 TCP 和 UDP 套接字，使用单字符域名收发空报文，核对跨监听器、跨重载的重放拒绝及不同实例间的隔离。回滚测试只释放 TCP，确认失败来自 UDP 端口冲突。另有 IPv4 和 IPv6 用例检查 TCP 监听器与单播 UDP 套接字拒绝重复绑定，关闭后可重新绑定。

Windows 上，TCP 刚选中的端口可能已被通配地址上的 UDP 套接字独占。`exclusive_udp_wildcard_only_retries_ephemeral_pairs` 使用 `SO_EXCLUSIVEADDRUSE` 复现 Winsock 错误 10013。Shadowsocks 监听器请求端口零时会释放 TCP 并重新选址，总共最多尝试 16 次。指定固定端口时立即返回原始错误。

DIRECT 和 ShadowsocksR 的断开测试保留客户端接收端，核对旧映射的迟到报文不会进入新关联。Xray 独立互通覆盖 [28 组传输](Performance.md#vlessvmess-和-trojan-互通验证)。

在 Linux 上执行 `cargo test --locked --all-features --lib transparent::udp::tests`，检查 IPv4、IPv6 的原始目标和异常控制消息。默认忽略的 `replies_use_the_original_source_and_release_the_socket` 需要设置 `IP_TRANSPARENT` 的权限。

[Linux CI](../.github/workflows/ci.yml) 运行[双栈 Netfilter 截获测试](../tests/linux_tun/tproxy.rs)，需要 `ip`、`nft`、`veth`、`nft_tproxy`、`CAP_SYS_ADMIN` 和 `CAP_NET_ADMIN`。先检查回环路径，再用两对虚拟网卡连接客户端、网关、目标主机三个独立网络命名空间。网关为截获的报文打标，按策略路由送至本地入口。目标主机没有返回客户端的路由。两个客户端分别访问两个目标，验证映射稳定性、回包来源、延迟回复、空报文及停止后的端口释放。部署时仍需单独验收实际防火墙和路由策略。

[Snell 监听器测试](../src/engine/inbound/protocol/tests/snell.rs)使用 Corduit 双端回环，逐一验证 v3、v4、v5 的 PING、跨记录 TCP、IPv4 与 IPv6 交错转发、空数据报、多回复、映射复用及停机回收。负向测试覆盖错误的客户端标识、禁用 UDP、畸形记录和同密钥重载后的重放。[嵌套代理链测试](../src/engine/outbound/ssr.rs)在 SOCKS5 后分别按两个顺序接入 SSR 和 Snell，核对每跳域名、首段响应和 17,000 字节上行数据。

[三跳回环测试](../src/engine/outbound/mieru/wire.rs)在同一条连接上依次完成 SOCKS5、GOST Relay CONNECT 和 Mieru v3 握手。测试覆盖 GOST 立即应答和延迟应答，核对后续域名、随 Mieru 应答到达的首段业务数据及反向写入。对端运行在测试进程内。

本地代理链测试验证 Snell v3 至 v5、ShadowsocksR AES-256-CFB 和用户态 OpenVPN 转发第二跳的 HTTP CONNECT，并核对紧随成功响应的业务字节。Snell v4、v5 对端在收到 CONNECT 后合并发送隧道状态和 HTTP 响应。另行检查 Snell v3 等待应答时取消，以及 OpenVPN 在拨号前拒绝不兼容的第二跳。独立 OpenVPN 服务端用例在每个已协商的地址族上验证 HTTP CONNECT 第二跳。Smart 测试将 TLS 头拆分到多次读取中，检查后续选路。[代理链用例](../src/engine/outbound/group/chain.rs) · [OpenVPN 对端测试](../src/engine/outbound/openvpn/tests.rs)

执行 `cargo test --locked --all-features --lib -- socks5_udp_across mesh_tests service_tests failed_publication` 可在本地完成无需额外程序的测试。双引擎用例检查源端口绑定、远端解析、多次回包、字节计数和两端控制连接的回收。组网测试使用隔离的控制服务和 WireGuard 对端。部署[端口映射](Transports.zh-CN.md)前，应在获授权的 tailnet 上复核注册结果和 ACL。

### SSH 与 Mieru 独立回环对端

SSH 测试连接 `127.0.0.1`，固定服务端的 Ed25519 主机公钥。设置 `CORDUIT_SSH_TEST_PORT`、`CORDUIT_SSH_TEST_USER`、`CORDUIT_SSH_TEST_HOST_KEY`，再从 `CORDUIT_SSH_TEST_PASSWORD` 和 `CORDUIT_SSH_TEST_PRIVATE_KEY` 中选择一项。服务端需允许 `direct-tcpip` 访问回环目标。执行 `cargo test --locked --all-features --lib -- --ignored --exact engine::outbound::ssh::tests::sshd_loopback`。目标端等到 EOF 后回传全部 3,145,741 字节。Alpine 虚拟机中的 OpenSSH 10.2p1 已通过两种认证测试。Linux CI 在独立网络命名空间运行公钥用例。[测试](../src/engine/outbound/ssh/tests.rs) · [验收脚本](../scripts/check_native_peers.sh)

Linux UDP 用例使用 `PermitTunnel point-to-point` 和预配置的 `tun75`。OpenSSH 10.2p1 通过了达到内层 MTU 的 IPv6 数据报、双地址族多回复、跨 SSH 流控窗口及 256 KiB 阈值换钥传输。用例沿用 TCP 测试的主机公钥固定与认证配置。[验收脚本](../scripts/check_native_peers.sh)

Mieru v3 测试读取 `CORDUIT_MIERU_PORT`、`CORDUIT_MIERU_USER` 和 `CORDUIT_MIERU_PASSWORD`。对端在 `127.0.0.1` 上监听 TCP，并为测试用户启用 `allowLoopbackIP`。执行 `cargo test --locked --all-features --test transport_interop -- --ignored --exact mieru_v3_loopback`。官方 `mita` v3.41.0 Linux amd64 发行版已在仅开放回环网络的虚拟机中通过，覆盖 TCP CONNECT、HTTP CONNECT 第二跳、UDP 映射复用、双客户端回包和单次交换，外层均为 TCP。[测试](../tests/transport_interop.rs) · [Mieru 发行版](https://github.com/enfein/mieru/releases/tag/v3.41.0)

设置 `CORDUIT_MIERU_LOW_ENTROPY` 为 32、40、48 或 56，在 `mita` 配置 `trafficPattern.lowEntropy`，即可复测低熵记录。常规模式及客户端/服务端 32/56、40/48、48/40、56/32 四种组合均已通过。每组核对了 33,013 字节的双向 TCP 传输和内层 UDP 关联。[官方流量配置](https://github.com/enfein/mieru/blob/v3.41.0/docs/traffic-pattern.md#low-entropy-pattern)

### 数独客户端桥接

在仅启用回环的 Linux 网络命名空间中，将 `CORDUIT_SUDOKU` 指向官方 v0.5.2-2 程序，执行 `cargo test --locked --all-features --test transport_interop -- --ignored --exact sudoku_official_socks5_bridge`。用例使用临时密钥启动官方客户端与服务端，强制流量经过数独隧道，并校验 33,013 字节的 TCP 双向传输与半关闭、IPv4/IPv6 UDP、映射复用、关联隔离、多回复和上游断开。[测试](../tests/transport_interop.rs) · [数独发行版](https://github.com/SUDOKU-ASCII/sudoku/releases/tag/v0.5.2-2)

### OpenVPN 控制通道保护

执行 `cargo test --locked --features ip-tunnel --lib openvpn::`，检查本地 TLS 连接和用户态隧道。五组[控制报文向量](../src/engine/outbound/openvpn/protection.rs)的预期字节由 Node 的 HMAC 与 AES-CTR 接口独立计算。回环对端与客户端共用控制通道保护实现，覆盖篡改、重放、乱序和首份 UDP 重置报文丢失。重传必须使用新的外层报文序号。

Linux 验收脚本在同一隔离网络命名空间启动 OpenVPN 2.6。OpenVPN 2.6.23 已通过三组采用 TLS 1.3 和 `tls-crypt` 的双栈用例，覆盖 P-256 搭配 TCP 和 UDP 外层，以及 P-384 搭配 UDP 外层。内层按地址族核对 HTTP、单次 UDP 交换和异步 UDP 的两份回包。第四组验证使用 TLS 1.2 和密码认证的 IPv4 隧道。[验收脚本](../scripts/check_native_peers.sh)

使用其他独立服务端时，设置 `CORDUIT_OPENVPN_SERVER`、`CORDUIT_OPENVPN_PORT`、`CORDUIT_OPENVPN_UDP_ECHO` 和 `CORDUIT_OPENVPN_HTTP_URL`。其余节点字段采用相同前缀，字段名转为大写，连字符换成下划线，例如 `CORDUIT_OPENVPN_TLS_CRYPT`。执行 `cargo test --locked --features ip-tunnel --lib openvpn_26_external_peer -- --ignored`。[节点配置](Transports.zh-CN.md#openvpn-控制通道)

### 转发路径的复制边界

Linux [明文 TCP](../src/common/stream/tcp.rs) 单向累计转发达到 256 KiB、最近一次完整写入至少 16 KiB，且前缀检查完成后，才尝试使用 [splice](../src/common/stream/tcp/splice.rs)。每个轮询循环最多缓存一条空管道，全进程上限为 32 条。短写时只有未发送的尾部进入有界缓冲区。内核不支持或调用方的信号掩码不允许时，继续使用普通套接字读写。符合条件的数据无需经过用户态，内核内部仍可能复制页面。

Linux 6.12.123 虚拟机运行调试版转发程序，覆盖 DIRECT、原生规则和 Wasm 规则。独立套接字客户端每轮核验 24 条流的 100,686,120 字节及双向半关闭。预先屏蔽 `SIGPIPE` 时，`tracefs` 记录的 `splice` 调用为零。正常掩码下，`splice` 将 23,817,124 字节读入管道，其中 23,141,056 字节直接写入套接字。54 次短写或阻塞后，缓冲路径补齐了剩余的 676,068 字节。该测试只验证回压下的回退行为和数据完整性，未测吞吐量。

[SOCKS5 UDP](../src/engine/socks5_udp.rs) 在支持分散写入的平台上将包头与借用的载荷一次发出。排队载荷达到 32 KiB 时移交原接收缓冲区，按实际容量计费。小包采用紧凑存储。

[SolidTCP](../src/netstack/solidtcp/send.rs) 将代理响应直接读入重传队列。空闲区跨越环形缓冲区末端时，一次分散读取填入两段。初始读取上限为 256 字节，读满才扩容，最高 16 KiB。正常传输时只移除已确认的字节。

[Windows 八轮对照](Performance.md#直接读入重传队列)中，128 条空闲连接和传输结束时的工作集配对差中位数分别为 −46 和 −36 KiB。两版耗时中位数均为 174 ms，进程 CPU 时间中位数从 187.5 增至 204 ms。用 `python scripts/compare_solidtcp.py benches/relay/windows-x64-2026-12-25-solidtcp.jsonl` 复核记录。复测时改用新日志路径，加上 `--record BASE CANDIDATE` 指定两份 relay 可执行文件。

使用相同程序[另测 16 轮](../benches/relay/windows-x64-2026-12-25-solidtcp-repeat.jsonl)，空闲工作集和私有提交量每轮都下降，配对差中位数分别为 −40 和 −44 KiB。CPU 时间中位数为 211.5 和 218.5 ms，逐轮比较有 8 轮下降、3 轮持平、5 轮上升，配对差中位数为 −0.5 ms。两批 CPU 结果方向不一致。

[QUIC](../src/protocol/quic/transport.rs) 在接收缓冲区原地解除头保护，复用解码后的 ACK 区间。使用两字节包号时，发送端只为头保护复制密文开头的 18 字节。支持分散写入的平台一次提交受保护的包头和原密文。Salamander 和 XPlus 原地处理这两段数据。载荷认证、加密和流重组仍需要存储空间。

1-RTT 包中只有[一个 DATAGRAM 帧](../src/protocol/quic/datagram.rs)时，容量为 64 的接收队列保留通过认证的明文缓冲区，用切片交付载荷。混合包仍走通用解码器。公开的 `Vec<u8>` 接口在释放连接锁后原地移除前缀。

[受保护报文基准](../benches/relay/quic_protected.rs)在 Windows x64 上用 Rust 1.97.0 对照 `eaed7cc` 和 `1c7e152`。每项预热 32 次，正式测量 4,096 个不同包号的报文。计数从解除头保护开始，包含解密、帧处理、ACK 记录和出队。1,024 字节载荷、两字节长度字段的单帧平均分配次数从 6.16 降至 5.16，请求字节从 2,773.98 降至 1,749.98。五种非空单帧均减少一次分配，节省的字节数等于载荷长度。空帧和前后带 PING 的两种混合包没有变化。该测量不含套接字读写和代理分发。[原始计数](../benches/relay/windows-x64-2026-12-25-quic-protected.txt) · `python scripts/compare_quic_datagrams.py --protected --record new-run.txt`

TUIC v4/v5 和 Hysteria v1/v2 的 [UDP 接收线程](../src/engine/outbound/quic_relay/associations.rs)直接借用已解码帧中的完整回包，释放关联表锁后再调用同步回调。经通道交付的单次请求仍需要独立的载荷存储。[分片重组](../src/engine/outbound/quic_relay/fragments.rs)只保存通过校验且仍需等待其他分片的数据，补齐最后一个缺口的分片直接写入结果。测试核对切片地址，并让 255 个分片依次作为最后到达的分片，逐字节检查 65,535 字节的重组缓冲区。交付时仍按目标地址执行更小的 UDP 载荷上限。

[ShadowQUIC](../src/engine/outbound/shadowquic/udp.rs) 保留已解码的原始报文，回调直接借用两字节服务端 ID 后的载荷。单次请求原地移除 ID，再把缓冲区交给通道。启用 panic 栈展开时，TUIC、Hysteria 和 ShadowQUIC 的共享接收线程会在回调 panic 后关闭受影响的关联。测试检查另一个客户端仍能收到回包。回调同步执行，应及时返回。

Hysteria v1 直接借用域名，在栈上格式化 IP。v2 发送 UDP 时用 261 字节的栈缓冲区格式化一次目标地址，同一报文的分片共用该地址。[编码基准](../benches/relay/hysteria_addresses.rs)在 Windows x64 上用 Rust 1.97.0 对照 `1c7e152` 和 `f130576`。两个协议版本各用 IPv4、IPv6、`example.com` 和 255 字节域名编码 800 字节载荷。每项预热 32 次，正式逐字节校验 4,096 个报文。八项均从 2 至 4 次堆分配降为 1 次，申请大小等于编码后的报文长度。其中 v2 的 IPv6 用例从 4 次降至 1 次，请求字节从 889 降至 826。测量不含 QUIC 加密与发送。[原始计数](../benches/relay/windows-x64-2026-12-25-hysteria-addresses.txt) · `python scripts/compare_quic_datagrams.py --addresses --record new-run.txt`

[代理分配基准](../benches/relay/quic_datagrams.rs)在 Windows x64 上用 Rust 1.97.0 测试构建对照 `b5ea29b` 和 `8210140`。每项预热 32 次，再逐字节校验 4,096 个 IPv4 数据报。下表列出每个数据报的平均堆分配请求，包含重新分配。

| 操作 | 分配次数，前 → 后 | 请求字节数，前 → 后 |
| --- | ---: | ---: |
| TUIC v4/v5、Hysteria v1/v2，1,024 字节完整回包 | 1 → 0 | 1,024 → 0 |
| TUIC v5、Hysteria v1/v2，三个 800 字节分片按 2、0、1 顺序到达 | 5 → 4 | 5,088 → 4,200 |
| TUIC v5，编码地址和 1,024 字节载荷 | 4 → 1 | 2,103 → 1,041 |

回包测量从已解码的 QUIC 载荷开始，到同步回调结束，不含套接字、QUIC 解密、帧解码和关联注册。分配次数不能推算吞吐。运行 `python scripts/compare_quic_datagrams.py benches/relay/windows-x64-2026-12-25-quic-datagrams.txt` 核对[原始记录](../benches/relay/windows-x64-2026-12-25-quic-datagrams.txt)。本地具备两个提交和锁定依赖的缓存时，运行 `python scripts/compare_quic_datagrams.py --record new-run.txt` 复测。[脚本](../scripts/compare_quic_datagrams.py)只在临时 Git 快照中加入计数器。

[接收队列](../src/protocol/quic/transport/receive.rs)直接接管解码后按序到达的 STREAM 载荷，合并相邻小块以限制队列元数据。每条流及每个握手加密级别最多保留 1,024 个不连续的乱序区间。达到上限后，重复帧和填补缺口的帧仍可处理。解码、去除重叠、压缩存储和读入应用缓冲区时仍可能复制数据。

[Windows 队列微基准](Performance.md#quic-流接收队列)对照 `0a7faa9` 和 `4a4aeb9`，每项交替顺序测 12 对。每帧 1,152 字节时，每批 32 帧顺序插入的耗时中位数下降 85.56%，每批 512 帧逆序插入下降 95.60%。单字节帧耗时增加 9.04%。读前载荷与描述符的预留容量多 96 至 1,248 字节，读空后释放载荷。计时不含解密、套接字和线程唤醒。

队列现在跳过空的乱序表，合并单字节帧时直接追加一个字节。以 `4a4aeb9` 为基线[复测两批](Performance.md#单字节帧复测)，单字节帧耗时中位数分别下降 3.40% 和 4.04%，各 12 对中分别赢 10 对和 6 对。第二批的配对差中位数为 +0.04715 ms。两批容量样本均无变化。用 `python scripts/compare_quic_receive.py benches/relay/windows-x64-2026-12-25-quic-tiny-1.txt` 复核第一批，将文件名尾部改为 `quic-tiny-2.txt` 复核第二批。

每个包号空间最多跟踪 8,192 个未确认包，另预留 16 个超时探测名额。[STREAM 重传记录](../src/protocol/quic/transport/transmit.rs)只保存发送队列中的字节范围。超时探测只补发每个 STREAM 帧的第一个缺口，仅在原始流末尾设置 FIN。已发送的 DATAGRAM 仍计入拥塞控制，丢包恢复队列不保留其载荷。

[QUIC 链式代理和 ShadowQUIC 测试](../src/engine/outbound/quic_interop.rs)在同一条流上连续交换四个 65,537 字节的数据块。目标端逐字节变换后回传，客户端跨报文核对完整响应。

独立的[回环中继](../src/engine/outbound/quic_interop/tcp/loss.rs)在 IPv4 和 IPv6 下分别测试 TUIC v5、Hysteria 和 Hysteria2。每个方向对至少 1,000 字节的短头数据报单独计数，丢弃第 12 和第 48 至 50 个，将第 24 个延迟到下一份数据报之后发送，重复发送第 36 个。六条连接均须核对故障次数和完整的变换结果。

各平台运行 `cargo test --locked --all-features --lib -- common::stream::tcp:: engine::socks5_udp:: common::datagram:: protocol::quic::transport:: protocol::quic::obfs:: netstack::solidtcp::send::`。Linux 专项覆盖切换阈值、字节计费、管道复用、回压、取消和前缀检查。独立子进程会恢复 `SIGPIPE` 默认行为，再测试写端断开。

### SOCKS5 回环测量

`b0fa3a8` 与 Concord `v0.1.1+3` 在 Windows x64 上完成了 [64 次测量](../benches/relay/windows-x64-2026-12-25-owned.txt)。Corduit 的 TCP 下载和全双工吞吐中位数分别高 28.55% 和 16.21%，上传低 3.41%，八路下载低 1.62%，其中八路下载各赢四轮。TCP 代理 CPU 八轮均较低，中位数为 687.60 对 912.80 ms/GiB。UDP 吞吐中位数为每秒 31,065.50 对 29,898.80 次请求。脚本建连回显 P50 中位数为 474.50 对 1,142.90 µs。默认特性的 IPv4 回环测试不经过 QUIC、Linux `splice` 或系统 TUN。[配对差范围](Performance.md#转发缓冲区调整后的回环对照)

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-owned.txt --rounds 8 --require-routes
```

两项 [Windows TCP 实验](Performance.md#两项未采用的-windows-tcp-调整)各完成 12 轮对照。缩短转发批次后，八路下载只赢了五轮。回环接收缓冲区增至 1 MiB 后，单路下载中位数提高 66.61%，但八路下载只赢了一轮，且每轮代理 CPU 时间均增加。两项调整均已移除。

套接字初始化修复后，`18ac269` 与 Concord `v0.1.1+3` 在 Windows x64 的 IPv4 回环上完成了 [64 次测量](../benches/relay/windows-x64-2026-12-25-network.txt)。UDP 吞吐中位数为每秒 30,716.70 对 29,340.25 次请求。TCP 全双工八轮均较快，八路下载有六轮较慢，中位数为 4,316.70 对 6,098.05 MiB/s。脚本建连回显 P50 中位数为 457.05 对 1,092.40 µs。第六轮 Corduit 原生规则 P99 达到 14,767.0 µs，原始计时无法定位延迟来源。[中位数与配对差范围](Performance.md#网络初始化修复后的回环对照)

另行诊断时，给[对照脚本](../scripts/compare-relay.ps1)传入 `-RouteRules -TraceStages`，可查看总耗时位于 P99 和最大值的两条连接各自的 TCP 建连、SOCKS5 方法协商、CONNECT 请求至应答、回显与关闭耗时。`-ConcordOnly -TraceStages` 记录八路下载从同一起点到各路完成的时间。单位均为纳秒。额外计时会影响测量，脚本将诊断与 `-Record` 分开执行。

[UDP 复测](../benches/relay/windows-x64-2026-12-25-grouped-udp.txt)使用同一份驱动对照 `d46d1f6`、`dce417a` 和 Concord `v0.1.1+3`，六种顺序各运行两次。吞吐中位数分别为每秒 31,467.70、27,812.60 和 29,921.50 次请求。共享读取线程版 12 轮均快于原版，11 轮快于 Concord。批次 P99 中位数分别为 334.45、379.80 和 363.95 µs。代理 CPU 时间中位数从每轮 204 增至 218.5 ms，低于 Concord 的 328.5 ms。结果仅覆盖 Windows x64 的 IPv4 回环直连。

复测时，给[对照脚本](../scripts/compare-relay.ps1)指定 `-Driver` 和 `-Assets`，再传入 `-Socks5Udp -UdpBaseline <previous.exe> -ConcordVersion 0.1.1+3 -Rounds 12`。将输出保存为 ASCII 文本，用 `python scripts/summarize_relay.py <log> --udp-baseline` 校验。[中位数与配对差](Performance.md#direct-udp-共享读取线程复测)

`dce417a` 分别对照 Concord `v0.1.1+3` 和 `v0.1.0+3`，每版各测八轮 TCP、UDP 和四种路由组合。[Windows x64 原始记录](../benches/relay/windows-x64-2026-12-25-policies.txt)包含程序摘要和 128 次测量。复测时给[对照脚本](../scripts/compare-relay.ps1)传入 `-ConcordVersion 0.1.1+3 -Rounds 8 -Record -RouteRules`，将结果保存为 ASCII 文本。用 `python scripts/summarize_relay.py <log> --require-routes` 核验每轮数据并计算中位数和配对差。

对照 `v0.1.1+3` 时，Corduit 和 Concord 使用原生 `IP-CIDR` 的建连回显 P50 中位数分别为 440.75 和 439.55 µs。改用等价的[整数 Wasm 与 QuickJS 规则](../benches/relay/rules.rs)后，分别为 436.70 和 1,054.60 µs。每次先验证拒绝 `127.0.0.2`，再向 `127.0.0.1` 预热 32 次、计时 256 次。结果包含 TCP 建连、SOCKS5 协商和单字节回显，只适用于这条地址规则，无法推断 JSON 条件、配置转换或解释器本身的性能。

Corduit 单路 TCP 下载八轮均较快，中位数为 1,358.15 对 1,126.50 MiB/s。八路下载中位数较低，为 5,364.25 对 6,165.80 MiB/s。UDP 吞吐八轮均较低，中位数为每秒 26,993.45 对 30,179.25 次请求。每轮代理 CPU 为 196 对 336 ms，工作集为 11.29 对 19.08 MiB。[完整对照表](Performance.md#http-规则和动态-dns-构建与-concord-对照)

对照 `v0.1.0+3` 时，脚本建连回显 P50 中位数为 448.40 对 1,059.25 µs。记录保留了 Corduit 原生规则的两次高延迟。对照 `v0.1.1+3` 第四轮的 P99 为 1,838.6 µs，对照 `v0.1.0+3` 第五轮为 16,090.1 µs。现有数据无法确定原因。

执行 `cargo bench --locked --bench relay -- --socks5-udp` 运行 [UDP 基准](../benches/relay/udp.rs)。每批 8 份请求、16 份应答，按批交替访问两个目标，逐份校验回复。[最初五轮测量](../benches/relay/windows-x64-2026-12-24-socks5-udp.txt)使用较早的构建。

[配对记录](../benches/relay/windows-x64-2026-12-24-socks5-udp-paired.txt)覆盖 Corduit 0.4.9 的两个构建，各与 Concord v0.1.0+3 对测 12 轮。每轮交替启动顺序，每个进程预热 32 批、计时 512 批。第二组中，Corduit 与 Concord 的整批 P99 中位数分别为 320.35 和 370.55 µs，计时结束工作集分别为 11.21 和 18.71 MiB。吞吐配对差区间跨零。测试仅覆盖 IPv4 回环直连。批次耗时包含校验，内存样本无法反映峰值。[统计方法和结果](Performance.md#socks5-udp-配对测量)

在 Windows 上复测时，向[对照脚本](../scripts/compare-relay.ps1)传入 `-Rounds 12 -Socks5Udp`，将 `-Driver` 指向 Release 基准程序，`-Assets` 指向存放指定版本 Concord 可执行文件的目录。实际测量保留了宿主机的脚本执行策略，通过独立进程直接调用驱动。

[TCP 记录](../benches/relay/windows-x64-2026-12-24-socks5-tcp-paired.txt)覆盖 Corduit 0.4.9、Concord v0.1.0+3、mihomo v1.19.35 和 sing-box 1.14.10 各 12 轮，每个内核在各顺位出现三次。每次建立 128 条隧道，校验 1.25 GiB 数据，再在另一条已建隧道上计时 512 次单字节回显。Corduit 与 Concord 的代理 CPU 时间分别为 618.80 和 824.80 ms/GiB。Corduit 四项吞吐中位数均较低，吞吐和 RTT 配对差区间均跨零。复测 TCP 时去掉 `-Socks5Udp`，备齐三个发布文件。[完整对照表](Performance.md#049-的十二轮-tcp-对照)

`f13b8e2` 与 Concord `v0.1.0+3`、`v0.1.1+3` 交替运行的 64 次 TCP 和 UDP 测量全部完成。对照 `v0.1.1+3`，两者的 TCP 下载中位数为 1,099.65 和 880.65 MiB/s，代理 CPU 为 687.60 和 912.40 ms/GiB。UDP 吞吐为每秒 27,071.75 和 29,028.80 次请求，工作集为 11.23 和 19.15 MiB。这四项差异在与新版配对的八轮中方向一致。结果覆盖 IPv4 回环直连。复测时传入 `-ConcordVersion 0.1.1+3 -Rounds 8`，加 `-ConcordOnly` 测 TCP，加 `-Socks5Udp` 测 UDP。[原始数据](../benches/relay/windows-x64-2026-12-25-concord-paired.txt) · [脚本](../scripts/compare-relay.ps1)

[四内核 TCP 复测](../benches/relay/windows-x64-2026-12-25-four-tcp.txt)沿用 `b0fa3a8` 驱动，在 Windows IPv4 回环完成 32 次测量，校验 40 GiB。Corduit 代理 CPU 八轮均低于 Concord `v0.1.1+3`，中位数分别为 694.00 和 874.80 ms/GiB。八路下载各赢四轮，Corduit 中位数低 10.85%。mihomo 的全双工吞吐八轮均高于 Corduit，sing-box 的代理 CPU 中位数最低。用 `python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-four-tcp.txt --four-tcp` 核对顺位并复算[中位数和胜场](Performance.md#四内核八轮-tcp-复测)。

[新一批 32 次测量](../benches/relay/windows-x64-2026-12-25-four-tcp-c306efd.txt)使用 Corduit `c306efd`、同版 Concord、mihomo `v1.19.36` 和 sing-box `1.14.11`。相对 Concord，代理 CPU 中位数低 23.81%，上传吞吐低 24.02%，RTT P99 高 6.06%。八路下载中位数高 19.78%，第八轮降到 1,395.60 MiB/s。两批测量的上传和八路下载结果方向相反。该 TCP 负载不经过 QUIC。[十项指标和复测命令](Performance.md#c306efd-与新版对端的-tcp-对照)

[配对复测](Performance.md#c306efd-与-concord-的配对复测)沿用相同的两个程序，交替运行八轮。八路下载中位数比 Concord 低 5.74%，TCP 代理 CPU 每轮都较低。UDP 每秒完成 30,908.30 对 29,961.40 次请求，每轮代理 CPU 为 187.50 对 320.50 ms。脚本规则下的 P50 为 473.80 对 1,161.65 µs，包含整个 SOCKS5 建连和回显过程。[原始测量](../benches/relay/windows-x64-2026-12-25-paired-c306efd.txt)

### 资源回归

定时器测试保留一项更早到期的任务，同时取消 10,000 项待执行任务。取消后队列中应只剩一项任务和一条截止时间索引。另有一项测试在周期定时器重新排程后取消它，检查回调捕获的状态是否释放。[定时器测试](../src/common/timer.rs)

HTTP 测试按单字节交付固定长度、分块和以连接关闭定界的响应，并分别检查恰好达到响应体上限和超出一字节时的结果。Geo 数据库测试核对同一分类的并发首次匹配，并检查未知标签告警缓存的条数及字节上限。[HTTP 测试](../src/engine/inbound/forward.rs) · [Geo 数据库测试](../src/geodata/geo/mod.rs)

执行 `cargo bench --locked --bench rule_provider -- --inline-domains`，可测量分别有 1、8 和 100,000 条内联规则命中时的路由耗时。每次查询都核对规则位置和出站。基准使用单线程合成查询，计时从规则编译完成后开始。Windows 上每组 8 轮，单条命中下执行 100,000 次查询，耗时中位数从 `d720763` 的 27.091 ms 降至 22.298 ms。[基准源码](../benches/rule_provider.rs) · [完整性能记录](Performance.md#内联域名路由)

## 覆盖率引导的模糊测试

```sh
python3 scripts/fuzz_profiles.py --runs 512
python3 scripts/fuzz_profiles.py --target wasm_transform --runs 4096
python3 scripts/fuzz_profiles.py --target wire_packets --runs 32768
```

Linux CI 使用 Clang 和 compiler-rt 分别执行三个目标。每周任务更换并记录随机种子，执行 50,000 次配置测试、100,000 次 WebAssembly 测试和 1,000,000 次报文测试。发生崩溃、超时或内存耗尽时，CI 保留生成的失败输入。使用 `--seed` 可复现变异序列。

配置生成器覆盖带引号的 HTTP 条件、命名脚本和动态 DNS 策略。Wasm 测试将命名 JSON 条件的执行结果与原始 URL 或 User-Agent 字节对照，覆盖无效 UTF-8 和需要 JSON 转义的字符。报文测试用接收位图核对 [QUIC ACK 区间](../src/protocol/quic/transport/ack.rs)，并通过有符号运算排查无效间隔和长度。

报文测试还用逐字节位图核对 QUIC 流重组，在零偏移和接近 62 位上限处变换帧顺序、重叠范围和读取长度。Windows x64 使用种子 `20261227` 和 `20261228` 各执行 1,000,000 次，每次新建语料库。单字节帧调整后，最终 `cov` 分别为 1,909 和 1,812，计数器和 PC 表各有 4,728 项。

- [配置](../fuzz/fuzz_targets/profile_roundtrip.rs)检查 YAML 与 RustBinary 往返后的 `rematch`、`src` 与 `no-resolve` 的两种顺序、嵌套规则、分角色 DNS、Fake-IP 规则引用、组策略、`disable-udp`、Material Symbols 字形参数及传输选项。
- [WebAssembly](../fuzz/fuzz_targets/wasm_transform.rs)将原始模块和变异函数体交给内核解码器。用独立的 Rust 模型核对整数表达式、内存填充、重叠复制与非对齐读取。另用 16 个槽位的函数表模型核对初始化、增长、空引用和修改后的间接调用。执行期间限制内存和指令预算，禁止宿主导入。
- [报文](../fuzz/fuzz_targets/wire_packets.rs)比对 SOCKS 与 UoT 地址的流式和切片解码结果，检查 STUN 规范化及双栈 TCP、UDP 报文。SIP022 明文头与独立流式解析结果比对，重放窗口与包号列表逐项核对。另行比对 SSTP 流式和整帧解码结果，核对控制属性和 PPP 编解码往返。生成的报文覆盖 IPv6 原子分片、截断和负载篡改。普通 IPv6 UDP 报文必须携带非零校验和。
- 独立数组模型核对 TUIC 和 Hysteria 的分片顺序与重组内容。两条关联各使用两个包号，输入覆盖重复序号、空分片、源地址冲突、分片总数变化和关联注销。

[SolidTCP 发送队列测试](../fuzz/fuzz_targets/solidtcp_sender.rs)按绝对偏移逐段核对发送内容与原始输入。操作序列覆盖序号回绕、累积确认、重复确认、无效确认、超时、窗口重开和 FIN。每步都会核对剩余队列容量。

[执行脚本](../scripts/fuzz_profiles.py)要求 LLVM 计数器与 PC 表项数一致、最终覆盖计数非零，且实际完成次数达到目标。语料和失败输入分别存放在 `target/profile-fuzz`、`target/wasm-fuzz` 与 `target/wire-fuzz`。用 `--work` 设置独立目录，用 `--runs` 增加次数。`CLANG` 指定编译器，`CORDUIT_LIBFUZZER` 指定运行库归档路径。Windows x64 的 MSVC 构建会自动查找 `clang_rt.asan_dynamic_runtime_thunk-x86_64.lib` 来链接计数器边界，可用 `--runtime` 覆盖路径。AddressSanitizer 需要另行插桩。语料库不得包含生产凭据。

Windows x64 复测使用 `b9678d5` 的测试目标和种子 `20261226`，每次新建语料库。两次报文测试都覆盖 QUIC ACK 和 SolidTCP 发送队列。下表列出 libFuzzer 最终的 `cov` 以及两张 LLVM 表各自的项数。相同种子的覆盖计数也可能不同。本轮仅启用覆盖率插桩。

| 目标 | 执行次数 | `cov` | 计数器与 PC 表项数 |
| --- | ---: | ---: | ---: |
| `profile_roundtrip` | 50,000 | 11,723 | 88,601 |
| `wasm_transform` | 100,000 | 4,921 | 184,635 |
| `wire_packets` | 1,000,000 × 2 | 1,517 / 1,514 | 3,729 |

## 兼容范围与设备验收

Corduit 支持 Snell v3–v6、带 AmneziaWG 1.x 和 2.x 报文选项的 WireGuard，以及 ShadowTLS v1–v3。Corduit 支持对可见的 HTTP 请求使用 `URL-REGEX` 和 `USER-AGENT`。命名 `SCRIPT` 规则引用 `wasm-scripts`，原有 JavaScript 条件需要移植到 Wasm。SOCKS5 和 Shadowsocks 回环用例验证流量转发，配置兼容性需单独核对。[Concord v0.1.1+3 功能列表](https://github.com/concord-net/concord/tree/v0.1.1%2B3) · [Corduit 规则](Rules.md)

Mieru 使用 TCP 作为外层传输。SSH 支持 TCP 转发和可选的 OpenSSH 点对点 UDP 隧道。SSTP 支持 IPCP 和可选的 IPv6CP。SolidTCP 在 TUN 入口重组 IPv4 和 IPv6 报文，之后再校验传输层并分发 DNS。每个协议栈同时保留最多 64 组分片，每组从首个收到的分片起保留 60 秒。存在重叠的报文整组丢弃，其标识保留到超时。`rule-set:` 和 `geosite:` 已支持实时选择 DNS 上游和排除 Fake-IP。[重组实现](../src/netstack/solidtcp/fragment.rs) · [传输协议](Transports.zh-CN.md) · [DNS 配置](Configuration.md)

五项隔离 tailnet 用例均在 Windows 上通过，覆盖 TCP 半关闭、UDP 来源身份、多回包和撤销现有流量的权限。真实入网及 ACL 验证需要获授权的 tailnet。Windows 验收环境中，Tailscale 返回 `NoState`，`adb devices -l` 未列出设备。Apple Packet Tunnel 的实际运行及按应用分流仍需在符合条件的设备上使用签名构建验证。[Tailnet 用例](../src/engine/outbound/tailscale/tests/mesh_tests.rs) · [Packet Tunnel](Apple-Packet-Tunnel.zh-CN.md)

## 系统流量策略

**Apple** 使用 [Packet Tunnel](Apple-Packet-Tunnel.zh-CN.md) 接管全系统或指定应用流量。iOS CI 包含 Swift 选流测试和两套 SDK 的类型检查。签名设备上还需验证选中应用、未选中应用和 MDM 映射缺失或过期的情况。范围不一致时应在读取内核配置前停止启动。

**Linux 与已取得 root 权限的 Android** 需要 cgroup v2 BPF link、初始用户命名空间、BPF 和网络管理权限。使用专用 cgroup 子树并预留一个空闲标记位。`UidSelection::Only(&uids)` 要求列表非空，`Except` 排除所列 UID。两者均支持最多 256 个真实 UID。挂载进程的真实 UID 始终豁免，运行期间应保持不变。仅标记新建的 TCP、UDP 套接字，保留其他标记位。Android 安全策略可能限制挂载，`netd` 也可能改写标记，需在目标设备上验证。

托管路径先确认描述符指向 cgroup v2 目录，并交由内核验证 BPF 程序。双栈路由均验证成功后才挂载程序。

| 路由管理方式 | 启动和停止 |
| --- | --- |
| Corduit Linux 运行时 | 设置 `auto-route: false`，启动原生 TUN。在同一网络命名空间调用 `api::attach_tun_uid_policy(&directory, table, priority, bit, users)`。`api::detach_tun_uid_policy()` 停止给新套接字打标，保留路由直至 TUN 停止。重新挂载策略前需先停止 TUN。 |
| Corduit Android root 运行时 | 以真实和有效 UID 0 启动进程级内核，设置 `tun.enable: false` 与 `tun.auto-route: false`。确认未注册 Android VPN 描述符和套接字保护回调后，向 `api::start_rooted_android_tun(mode, ipv6)` 传入专用 IPv6 接口地址和前缀。使用上一行的接口挂载 UID 策略，经 `api::disable_tun_mode()` 关闭。 |
| Rust 宿主已有双栈 TUN | 保留 [`SocketMarkRoutes::attach(&directory, tun, table, priority, bit, users)`](../src/netstack/ebpf/routes.rs) 返回的句柄。内核通过 netlink 安装双栈路由和带掩码的规则，校验两个地址族后再挂载 eBPF。`detach()` 停止打标。关闭 TUN 前调用 `stop()`，清理失败可重试。 |
| 宿主管理策略路由 | 先配置双栈路由及带掩码的 `fwmark` 规则，保持本地路由表优先，再调用 [`SocketMarkLink::attach(&directory, bit, users)`](../src/netstack/ebpf/native.rs)。删除宿主规则前先释放 link。 |

托管路由需预留空表和空闲优先级。表号不能为 0 或 253 至 255，优先级范围为 1 至 32,765。已有套接字保留标记，复用标记位前需等待旧连接关闭。进程异常退出会关闭 BPF link，但可能残留路由和规则，重启前应检查两个地址族。[Linux 特权测试](../tests/linux_tun/ebpf.rs)在独立网络命名空间和临时 cgroup 中检查冲突、回滚、UID 筛选、双栈 TCP SYN、UDP 负载、DNS 回包与重复启停。隔离调用见 [CI](../.github/workflows/ci.yml)。

x86_64 Alpine 隔离虚拟机在 Linux 6.12.123 上通过了 1,874 项全特性库测试、六项 DNS 联调、两项 HTTP 转发测试和 TUN、eBPF、透明 UDP 特权测试。Android 验收需使用对应 ABI 的 NDK 编译器链接 `linux_tun` 测试。在提供可写 cgroup v2 和 `/dev/net/tun` 的专用设备上，以 root 在 `unshare -n` 内运行 `--ignored --exact ebpf::runtime_uid_policy_forwards_dns_and_cleans_up_on_stop`。测试核对有标记与无标记的路由查询、双栈 DNS 回复、卸载，以及单独关闭 TUN 或停止内核后的清理结果。[测试源码](../tests/linux_tun/ebpf.rs)

Android 全特性交叉检查覆盖 arm64、armv7、x86_64 和 i686。独立运行时测试使用内核为 6.6.50 的 x86_64 Android 15 模拟器，通过了 `ebpf::rooted_tun_forwards_host_routed_dns_and_stops`。该测试用宿主添加的路由验证了 fastun 双栈 DNS 转发，并确认停止内核后接口已移除。同一内核加载了 BPF 程序并通过策略路由校验，随后以 `EPERM` 拒绝 `BPF_LINK_CREATE`。Android 的 UID 接管仍需在允许挂载的设备上验证。[Android CI 矩阵](../.github/workflows/ci.yml)

**Windows** 启动 Wintun 后，通过 `api::get_windows_route_manager()` 获取当前路由管理器并调用 `guard_applications(&paths)`。立即释放管理器的读锁，保留返回的 [WFP 句柄](../src/netstack/wfp.rs)。宿主可传入 1 至 256 个可执行文件的绝对路径，不能包含内核进程本身。WFP 阻止指定程序通过其他下一跳接口建立非回环连接，也会阻止走物理接口的排除路由。下一跳仍由路由表决定。系统 DNS 等独立服务代发的连接需要单独配置策略。

如需在撤销路由时继续拦截，应保留句柄至清理结束。释放句柄、进程退出或基础筛选引擎重启都会清除动态策略。服务重启或更换适配器后需重新安装。

Wintun 通过 IP Helper 配置，需要 Windows 10 内部版本 18362 起提供的接口 DNS API。运行时按接口 LUID、目标前缀和下一跳记录路由。正常停止时只移除自行添加的地址，并逐项核对 MTU、接口跃点数和静态 IPv4 DNS，保留外部修改。清理失败时先重试停止。Windows 不支持对属性完全相同的重建路由进行原子比较和删除，应协调其他路由管理器，进程崩溃后复查适配器。

特权测试覆盖 [BFE 会话隔离](../src/netstack/wfp/tests.rs)和[临时 Wintun 流量](../src/netstack/windows_route/adapter/integration.rs)。后者创建临时适配器，只为两个文档保留地址添加主机路由，用独立程序检查回环、双栈收发与拦截，再核对清理结果。仅在可丢弃的管理员测试环境执行。

Windows 当前入口使用系统 WFP 与 Wintun。签名原生 BPF 驱动属于独立部署路径，需要专用构建、签名和设备验收。[eBPF for Windows 原生编译说明](https://github.com/microsoft/ebpf-for-windows/blob/main/docs/NativeCodeGeneration.md)

## ArcadiaPlus 联调

以下 Windows 命令假设 ArcadiaPlus 和 Corduit 位于同一父目录，Flutter 工作区已初始化，策略模块已编译。在 ArcadiaPlus 根目录执行。第一次检查使用发行锁文件，第二次检查使用本地内核与独立锁文件。

```powershell
python scripts/check_engine_dependencies.py
$lock = '.build/sibling-corduit/Cargo.lock'
if (!(Test-Path $lock)) {
    New-Item -ItemType Directory -Force (Split-Path $lock) | Out-Null
    Copy-Item rust/Cargo.lock $lock
}
cargo +stable --config .cargo/sibling-corduit.toml update --manifest-path rust/Cargo.toml -p corduit --precise 0.4.9
python scripts/check_engine_dependencies.py --sibling-corduit
cargo +stable --config .cargo/sibling-corduit.toml build --locked --manifest-path rust/Cargo.toml
$lib = (Resolve-Path rust/target/debug/rust_lib_arcadiaplus.dll).Path
$wasm = (Resolve-Path ../Corduit/scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm).Path
flutter test --no-pub -j 1 "--dart-define=RULESET_NATIVE_LIBRARY=$lib" "--dart-define=PROFILE_POLICY_WASM=$wasm" test/ordered_routes_test.dart test/profile_import_test.dart test/profile_download_test.dart
```

附加 `--dart-define=PROFILE_POLICY_MRS_DIR=PATH` 并指定快照根目录，可通过测试 HTTP 客户端向缓存服务提供真实文件，再由原生库校验完整配置。加上 `--dart-define=EXPECT_EXTENDED_TRANSPORTS=true` 时，本地内核必须接受两种 Vision 流控、XUDP、AnyTLS、GOST Relay、SSH、Mieru、OpenVPN 和 ShadowQUIC。每一项都对比脱敏节点与实际转换结果。核对发行版 0.4.8 时，构建命令去掉 `--config .cargo/sibling-corduit.toml`，Flutter 命令只保留原生库参数与测试文件。发行版应拒绝上述九项扩展。

节点样本覆盖 SS、VMess WebSocket、VLESS gRPC、Trojan WebSocket、带认证的 IPv6 SOCKS5 和 Hysteria2。各链接单独导入后，再组合为明文和 Base64 列表。测试核对必需节点、组成员顺序、最终路由和原生校验结果。这八份样本只代表所列参数组合，无法据此推算线上订阅成功率。

## 设备验收

| 项目 | 需保留的证据 |
| --- | --- |
| 鸿蒙文件授权 | 签名包标识、系统版本、选择器取消、UTF-8 导入、超限文件拒绝、重启后读取本地副本。 |
| 订阅刷新 | HTTP 状态、内容类型、字节数、更新失败后原配置是否保留。移除凭据、查询参数和配置正文。 |
| WebDAV 冲突 | 创建私有测试资源，第二个客户端修改后，第一个客户端以旧版本提交应收到 HTTP 412。 |
| 系统流量接管 | 比对启动前和退出后的路由表。切网时检查双栈、DNS 和长连接，并检查启动失败后的清理。 |
| 性能 | 在同一设备记录 MTU、传输协议、并发数、包长、丢包、吞吐、延迟分位数及 CPU 开销。分别报告回环和真实 TUN 结果。 |
