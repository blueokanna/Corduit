# 集成验收

[English](Verification.md) · [文档首页](Home.md) · [配置工作流](Profile-Workflows.zh-CN.md)

每轮测试记录内核修订号、编译特性、客户端锁文件和目标平台。离线导入校验配置结构与本地能力。网络可用性还取决于对端、DNS 策略和系统权限。

## 内核回归

### 0.5.2 双栈与协议互通

修复 Windows TCP 半关闭后，[Windows x64 工作区](../benches/records/2026-12-30-recovery/windows-hot23-workspace.txt)在 Rust 1.97.0 上默认特性通过 2,452 项、忽略 171 项，全特性通过 2,598 项、忽略 193 项。Rust 1.95.0 全特性同样通过 2,598 项。仅启用 `std` 时通过 2,120 项。单独启用 `tailscale-core` 时，旧版 `DerpRegion` 与 `Netmap` 字面量编译通过，并验证了仅供对端使用的区域替换逻辑。工作区和三个辅助项目均通过 Clippy 警告检查。

[此前的 Windows 构建](../benches/records/2026-12-30-recovery/windows-hot15-workspace.txt)默认特性通过 2,451 项，全特性通过 2,597 项。两组全目标 Clippy、格式检查和 11 项文档测试均通过。Rust 1.95.0 验证了全特性、关闭默认特性及 Android ARM64 配置。交叉编译覆盖 macOS 双架构、iOS ARM64 设备与模拟器、Android ARM64、ARMv7、x86_64 及鸿蒙 ARM64。

[跨目标复测](../benches/records/2026-12-30-recovery/windows-hot21-portable.txt)通过 30 组 Rust 编译检查，覆盖 Android API 21 的四种 ABI、七组裸机配置和 19 个单独启用的特性。Cortex-M0 使用 Rust 1.95.0。Swift 6.4.3 在 Windows 上运行了分批收包、背压重试及应用范围校验。macOS 专属的 `NetworkExtension` 分支仍需在 Apple 平台运行。

在 Windows 上使用 Rust 1.97.0 时，[两项故障转移测试](../benches/records/2026-12-30-recovery/windows-hot18-initial.txt)在目标端等待 EOF 时超时。插桩复测确认请求已完整到达。[独立 socket2 探针](../benches/records/2026-12-30-recovery/windows-hot22-shutdown.txt)复现了同一现象。限时连接后立即复制的套接字可以写入数据，`shutdown(Write)` 却返回 `WSAENOTCONN`，12 次失败中持续重试 80 ms 均无效。复制前先在原套接字上确认对端，三种时序下共 768 次均收到 EOF。回归测试逐项检查原始关写结果、请求、回包及双向 FIN。

[Ubuntu 工作区首轮构建](../benches/records/2026-12-30-recovery/linux-hot17-initial.txt)完成全目标检查。来宾缺少 Git，链接器收到 `SIGBUS`，随后根分区耗尽。两组工作区测试均未进入执行阶段，ABI 与 Clippy 步骤未运行。[首次加挂独立构建盘](../benches/records/2026-12-30-recovery/linux-hot20-boot.txt)时串口无输出，等待 SSH 就绪超时。

[Ubuntu 24.04.5 复测](../benches/records/2026-12-30-recovery/linux-hot25-workspace.txt)从系统盘启动，将独立的 12 GiB 临时盘挂载到 `target`。719 份源码、测试和构建输入与工作区逐字节一致。Rust 1.97.0 默认特性通过 2,422 项、忽略 177 项，全特性通过 2,568 项、忽略 199 项。全目标检查、拒绝警告的 Clippy、C11 与 C++17 ABI 合约均通过。虚拟机使用临时快照，关机后基础磁盘修改时间未变。

[Windows 故障恢复复测](../benches/records/2026-12-30-recovery/windows-hot11-network.txt)通过 156 项联合测试和 33 项 sing-box 互通。[Linux 复测](../benches/records/2026-12-30-recovery/linux-hot11-network.txt)覆盖五种 Mesh 直连拓扑、原生 Tsubasa v2 IP 传输、Headscale 和四次 LocalSend 文件传输。两端均通过了同一组 19 项 Tailscale `derper` 互通测试。[分区停机记录](Paths-and-Mesh.zh-CN.md#双向-tcp-重传与区域切换)分别统计 UDP 交付、TCP 完成时间及区域队列丢弃。

[Darwin 会丢弃](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/netinet/tcp_input.c#L3195-L3199)命中 `TCPS_CLOSED` 套接字的 SYN。拒绝连接测试保持四条回环客户端连接，从新源端口拨入各客户端占用的本地端口。[套接字查找](https://github.com/apple-oss-distributions/xnu/blob/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea/bsd/netinet/in_pcb.c#L2587-L2629)能区分已建立的连接和新探测。测试核对 `ConnectionRefused`，并在第五个候选补位后再次验证原连接的双向传输。

[CI 固定的 Rust 1.97.0](../benches/records/2026-12-30-recovery/windows-hot27-darwin.txt) 分别检查了 macOS ARM64、x86_64 的默认与全特性工作区，覆盖全部构建目标。[另一轮复测](../benches/records/2026-12-30-recovery/windows-hot26-darwin.txt)完成双架构全特性库及测试检查，并通过 11 项文档测试。两轮均在 Windows 宿主执行，内核实际返回值仍须在 macOS 上验证。

修复半关闭后，[三个 Windows 测试程序](../benches/records/2026-12-30-recovery/windows-hot23-fin.txt)分别在八个独立进程中运行。Rust 1.97.0 的默认与全特性构建、Rust 1.95.0 的全特性构建合计通过 96 项。每个进程核对四个并发拒绝、两项故障转移及 64 次句柄复制后的双向收发，共验证 1,536 次半关闭，普通拨号和可取消拨号各半。[stable 另测八轮](../benches/records/2026-12-30-recovery/windows-hot24-fin.txt)也通过了相同检查。

使用相同的 Rust 1.97.0 测试程序，以[三个和四个测试线程分别复跑完整库测试](../benches/records/2026-12-30-recovery/windows-hot28-repeat.txt)。默认特性两轮各通过 2,350 项、忽略 130 项，全特性两轮各通过 2,496 项、忽略 152 项。四轮均运行了拒绝连接、半关闭和故障转移回归用例。

[新版 Windows 动态库和测试程序](../benches/records/2026-12-30-recovery/windows-hot24-network.txt)通过 C11 与 C++17 ABI 检查、157 项联合测试、33 项 sing-box 互通和 19 项 DERP 测试。独立竞争拨号测试用时 349 ms，完成 24 次传输，无残留 `SYN_SENT` 套接字。

启用 DERP 共享密文后，Windows [首轮](../benches/records/2026-12-30-recovery/windows-hot14-network.txt)和[复测](../benches/records/2026-12-30-recovery/windows-hot15-network.txt)使用同一动态库，各通过 157 项联合测试、33 项 sing-box 互通和 19 项 DERP 测试。非主区域分别在空闲 100.985 秒和 100.972 秒后释放。恢复时两次交换首轮用时 64 和 34 ms，复测用时 45 和 50 ms。每轮 24 次竞争拨号完成后均无残留的 `SYN_SENT` 套接字。

[覆盖六种 Mesh 拓扑的 Linux 复测](../benches/records/2026-12-30-recovery/linux-hot15-network.txt)在来宾网络和 CI 网络命名空间各通过 19 项 DERP 测试。普通和严格 TUN 模式下，LocalSend CLI 1.19.1 均通过别名发现对端，每个方向各传输 1,048,579 字节。四个文件逐字节一致。IPv6 组播、ULA TCP、A 与 AAAA 查询及路由恢复均通过。

#### 早期工作区与协议互通记录

ARM64 和移动端证书调整后的 [Windows 工作区复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-checks-final.txt)中，默认特性通过 2,425 项，全特性通过 2,570 项，分别另有 171 和 193 项忽略。四组关闭默认特性的检查、两组 Clippy 和格式检查均通过。鸿蒙 ARM64 全特性库及测试代码通过了 `-D warnings` 交叉编译，尚未在鸿蒙设备上运行。

[Ubuntu 24.04 复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-dual.txt)用 Rust 1.97.0 构建默认特性动态库，三轮使用同一个库。中英文 Mesh 示例共验证 36 条双向 TCP 连接。官方 sing-box 1.14.11 的 HTTP、SOCKS5 和 Shadowsocks 监听器仅绑定 IPv6，共完成 108 条 TCP 流和 72 次 UDP 交换。每轮还核对七种规则格式、十组应用预设、实际进程归属及九个逐跳目标。主入口停止后，备用入口仍经过原中间节点和出口。

首轮与另一次单独执行的 [Linux CI 网络命名空间步骤](../.github/workflows/ci.yml)各通过 19 项 DERP 互通。后者用管理员权限创建网络命名空间并配置本地双栈地址，两个独立的 Tailscale `derper` 及测试程序均以普通用户运行。[停机记录](Paths-and-Mesh.zh-CN.md#双向-tcp-重传与区域切换)分别统计了中继退出前后、双方确认恢复后的 UDP 回显。这些测试使用本地对端，公网 IPv6 连通性需另测。

`native` 版将 TLS 入站握手交给 Courierust 1.1.4，并调整移动端系统证书加载。[Windows 联合测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-joint-native.txt)保留 `ack` 的 132 项，新增分片重试、系统证书目录及校验时间三项，合计 135 项全部通过。[三轮并发拨号](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-tcp-native.txt)使用仅监听 IPv6 的 sing-box。每轮确认两条阻塞的 IPv4 对照连接，24 次双向传输后均无残留 SYN。三轮结束时进程均有 14 个线程。

[首次并行构建](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native-initial.txt)耗尽 Windows 可用提交内存。关闭 Linux 来宾并分批构建后，[`native` 工作区](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-checks-native.txt)两种配置各完成 24 个套件。默认特性通过 2,425 项、忽略 171 项，全特性通过 2,570 项、忽略 193 项。59 项定向测试连续三轮通过。四组 `--no-default-features` 检查、格式检查和两组全目标 Clippy 均通过。`thumbv6m-none-eabi` 只检查协议核心。

[同版 Windows 验收](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-interop-native.txt)通过默认 DLL 的 C11 和 C++17 接口合约，以及三个程序共 33 项官方 sing-box 互通。另有 [IPv6 代理](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ipv6-native.txt)、[规则导入和代理链](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-profile-native.txt)及[六轮慢 DoH](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-dns-native.txt)记录。[Linux 来宾](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-dial-native.txt)通过 106 项、忽略 23 项，另测拨号取消、强制经 DERP 的 Headscale 和真实 TUN 上的 LocalSend。

[较早的 `ack` 工作区](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-checks-ack.txt)默认特性通过 2,424 项、忽略 171 项，全特性通过 2,569 项、忽略 193 项。该版首次全特性运行出现 Winsock 10048 端口冲突。[HTTP 转发测试](../tests/http_forwarding.rs)已改为初始化期间保留端口，确认端口已被占用后才重新分配。[连续 12 轮双线程测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-http-ack.txt)和后续工作区复测均通过。

[12 月 30 日联合测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-joint-ack.txt)用单个测试线程和 `--include-ignored --exact` 运行 132 项，全部通过。对端包括两个独立的 Tailscale `derper` 进程、Pion TURN、Go DNS 与 Mesh 对端和 sing-box 1.14.11。覆盖[此前的 123 项](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts.txt)，另验收双向 TCP 恢复、Hysteria、TUIC 和并发拨号。[十一项能力、配置及限制](Paths-and-Mesh.zh-CN.md) · [DERP 在途停机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-duplex-ack.txt) · [早期工作区与慢 DoH](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-checks-hosts.txt)

在 Windows 执行 `python -B scripts/check_tcp_race.py --library "$env:LIBRARY" --sing-box "$env:SING_BOX"`，使用两条阻塞的 IPv4 路径和仅监听 IPv6 的代理。脚本先确认两条对照 SYN，24 次双向传输结束后立即读取一次 TCP 表。[六轮交替对照](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-tcp-race.txt)中，线程拨号版每轮残留 48 条 SYN，调用线程统一管理套接字后每轮均为零。加入 TCP ACK 修订后另测三轮，残留也均为零。首次没能观察到两条对照 SYN 的预检失败已保留。[同版 IPv6 代理测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ipv6-ack.txt)

`courierust 1.1.4` 的 `ThreadPool` 仍从 `courierust_pool` 导出。HTTP/2 连接级接收预算需主动启用。Corduit 的 [HTTP 入站](../src/engine/inbound/http/h2.rs)和 MITM 共享连接内存预算，[XHTTP](../src/engine/outbound/transport/h2.rs) 和 [Sudoku](../src/engine/outbound/sudoku/session/h2.rs) 按消费量归还流窗口。h2c 重载测试在收到 101 后继续读取流 1 的完整响应并核对规则计数，再热重载并发送下一条流。[此前的时序失败](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-h2-before.txt) · [Linux 复测与 Headscale 三轮注册](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-headscale-lan.txt)

在 Windows 设置 `LIBRARY` 与 `SING_BOX` 为实际文件路径后，执行 `python -B scripts/check_ipv6_proxies.py --library "$env:LIBRARY" --sing-box "$env:SING_BOX"`。官方 sing-box 1.14.11 仅监听 `::1`。本地 DNS 为双栈名称返回两个无监听的 IPv4 地址及一个可用的 IPv6 地址。三轮共 54 个组合，校验 108 条双向 TCP 流和 72 次 UDP 交换。固定代理地址时不应向 DNS 对端发包。[首次 UDP 超时与复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ipv6.txt)

#### Android 原生运行时

[API 35 x86_64 模拟器扩展复测](../benches/records/2026-12-30-recovery/android-hot15-runtime.txt)通过首次切网、87 项主测试和 19 项 DERP 互通，后两组用时 25.34 秒和 95.83 秒。主套件新增两项 TCP 拨号和八项 Tsubasa 检查。三设备发现另测五次，用时依次为 0.92、1.40、0.92、0.91、0.91 秒。结束时已核对 ADB 反向映射恢复。

[故障恢复记录](../benches/records/2026-12-30-recovery/android-runtime.txt)保留两次未通过的运行。一次跨区测试在发布端向区域 2 注册期间收到了区域 1 的回包，另一次主套件中途 ADB 离线。跨区用例现等待发布端在指定区域完成认证注册，再核对双端回程。注册尚未完成时的交付由独立用例覆盖。

`hot12` 在全新 API 35 x86_64 模拟器上通过首次切网、77 项主测试及 19 项 DERP 互通，后两组分别用时 29.56 秒和 98.94 秒。三设备发现另跑五次，每次用时 0.91 至 1.41 秒，单种发现方式的时限保持 6 秒。模拟器覆盖双栈、超长 UDP 回包和队列背压。真机及运营商 NAT 仍需单独验收。

#### 早期 Android 记录

[0.5.2 原生验收与失败记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/android-052-runtime.txt)来自 API 35 x86_64 模拟器。Rust 1.97.0 和 NDK 28.2.13676358 构建的测试程序以 UID 2000 运行。独立进程的首次切网测试通过，主套件 66 项用时 30.62 秒，两个官方 Tailscale `derper` 1.104.4 的 19 项互通用时 96.00 秒，均无失败或忽略。主套件检查了系统 CA、双路径 HTTPS 测速与取消、DNS 快照、Fake-IP、Mesh 漫游和双栈 TCP 在双向 ACK 丢失后的恢复。19 项用例名称与 Windows、Linux 一致，结束时 ADB 反向映射已恢复。

前两次运行分别遇到硬链接权限和测试目录权限问题。使用[模拟器硬链接夹具](../scripts/check_android_runtime.py)，由快照存储创建 `0700` 子目录后，权限测试通过。第三次运行中，三设备发现的 Gossip 阶段曾超时一次。保持每种发现方式 6 秒的时限和同一份二进制，随后三个主套件和五次单独复测均通过，单独复测每次共用 3.65 至 4.16 秒。超时原因未确认。两次使用 `tcp:0` 注册两条映射时，ADB 在第三项 DERP 用例中断开，其中一次记录了 `disallowed connect`。改用不同的显式端口后完成了整套测试。

#### ARM64 与 `no_std`

[交叉编译记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arm-checks.txt)保留了最初的 `pmull` 配置警告和软浮点 ABI 编译错误。Rust 的 AArch64 `aes` 编译特性包含 PMULL，运行时仍可分别检测。只有目标 ABI 允许 NEON 时才编译相应的硬件实现。`aarch64-unknown-none-softfloat` 使用软件路径。

启用 `-D warnings` 后，关闭默认特性的六个 ARM64 目标及额外的 `+aes` 构建均通过，软浮点汇编中未发现 `aese`、`aesd` 或 `pmull`。鸿蒙还通过 Rust 1.97.0 的四个协议核心组合检查，以及 Rust 1.100.1 的全特性库和测试代码检查。这些结果仅覆盖编译与指令选择。

#### Courierust 1.1.4 调用核对

主锁与模糊测试锁使用同一份 crates.io 包，SHA-256 为 `433818930985eca7a3cbe6a5dee8e9292720f743fe0565c990f2573acb20ae41`。`src` 中有 160 份 Rust 文件直接引用 20 个 Courierust 模块，`tests` 中有 9 份，`benches` 中有 1 份。Tsubasa 驱动通过 `courierust_net::outbound::generation` 识别切网并结束旧会话。ArcadiaPlus 通过 Corduit 引用该库。对比 1.1.3 和 1.1.4 两个发行包的 `src` 目录，131 份 Rust 文件中 67 份有变化，含 11 份新增文件。

| 调用位置 | 兼容性和资源限制 |
| --- | --- |
| [TLS 入站](../src/engine/inbound/protocol/tls.rs) | ServerHello 和 HelloRetryRequest 的记录版本、ClientHello 分片与重试时的兼容 ChangeCipherSpec 由 Courierust 处理。Vision 仍按记录读取，避免提前消费同一 TCP 报文中的直传内容。|
| [证书与时间](../src/common/roots.rs) | 系统根证书按进程缓存，连接器按当前 Unix 秒更新 `ClientConfig::now`。HarmonyOS 读取系统目录 `/etc/security/certificates`。Android 优先使用 Conscrypt APEX，仅在目录不存在时读取旧目录。移动端只选择一处系统信任源。|
| HTTP/1 与 VPN | HEAD 响应单独保留上游声明的内容长度。OpenVPN 按 ECDSA 证书曲线选择兼容的 TLS 1.3 套件。GPST 和 CSTP 的 TLS 1.2 继续使用 ECDHE 与 AES-GCM。|
| [HTTP/2 入站](../src/engine/inbound/http/h2.rs)与[预算测试](../src/engine/inbound/http/h2/tests.rs) | 每连接最多 128 个并发流，初始流窗口 256 KiB，头部列表上限 64 KiB。应用层保留 64 MiB 共享正文预算。没有额外开启需逐次调用 `release_buffered` 的连接窗口预算，避免积攒到完整正文才消费的流停滞。|
| XHTTP 与 Sudoku | `auto_release_credit: false` 配合 `release_data`。消费或丢弃数据后归还流窗口。连接窗口和流窗口独立。|
| [代理 DNS](../src/dns/proxied/stream.rs)、[RPC](../src/rpc/server.rs) 与 [HTTP 头部](../src/engine/inbound/http.rs) | `HeaderName` 内部存储变化不影响 `get_all` 的重复字段校验。已缓冲的正文通过 `as_bytes` 读取。测速按块读取，下载不保留整份正文。|
| [执行器](../src/common/exec.rs)与[网络切换](../src/common/socket/transport.rs) | `ThreadPool` 的实现移到 `threaded`，构造、提交及查询工作线程数量的公开接口不变。长时间阻塞的连接单独运行。首次安装套接字工厂会推进网络代次，拨号先安装再取代次。Windows TCP 转发使用自身的套接字通知和 WSAPoll。|

#### 复现 TLS 1.3 重试握手

`cargo test --locked --lib fragmented_tls_retry` 把两次 ClientHello 的握手头分别拆到两个记录中，覆盖没有兼容记录、合法兼容记录和错误的 ChangeCipherSpec 载荷。测试在 Finished 之前关闭写端，核对返回的明文握手记录版本、重试随机数及是否发出 ServerHello。

另用 CPython 3.15 和 OpenSSL 3.5 执行 `python -B scripts/check_tls_retry.py --library "$env:LIBRARY"`，其中 `LIBRARY` 指向本地动态库。脚本验证 `localhost` 证书，在普通 VLESS 与 Vision 监听器上分别直发 X25519 或首轮仅发送 P-256 密钥共享。通过 OpenSSL 消息回调确认实际的 HelloRetryRequest，完成 TLS 1.3 握手、VLESS 身份认证和双向各 4,099 字节的数据核对。所有端点位于 IPv4 回环。

[Windows 上的 OpenSSL 3.5.9 实测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-tls-native.txt)交替运行三轮。保留 `HelloIo` 的 `ack` 版和移除该兼容层的 `native` 版各完成 12 次连接，其中各 6 次收到重试请求。24 次均完成证书验证和双向数据校验。

### 局域网发现与文件传输

[更换 TLS 读取逻辑和系统证书加载方式后](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-dial-native.txt)，Linux 通过 106 项定向测试、忽略 23 项。三轮 Headscale 各验证三台设备，九次阻断拨号后停机用时 92 至 97 ms，六次单侧阻断均无残留 SYN。LocalSend 在普通和严格路由下均能通过设备别名发现对端。四份双向传输的文件逐字节一致，双栈 DNS、IPv6 组播、ULA TCP 和路由恢复均通过。证书测试使用临时目录，移动端系统目录的读取权限仍需真机验证。

[12 月 30 日 Linux 来宾](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-dial-ack.txt)通过 103 项定向测试、忽略 23 项。三轮 Headscale 测试均阻断 WireGuard 直连，每轮验证三台设备注册。阻断 DERP 的 SYN 后，九次停机耗时 94 至 97 ms，无残留连接。六次双栈拨号在收到首个 TLS 字节时和停止后都未发现落选的 SYN。[第一次打包](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-ack-initial.txt)漏掉 `check_profile_paths.py`，LocalSend 用例未启动。重新打包后动态库摘要一致，四次文件传输全部通过。[Mesh 与 SNAT 漫游](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-ack.txt) · [应用分流](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-profile-ack.txt)

在一次性 Linux 系统中安装 Python 3.12+、iproute2、nftables 和 util-linux，确认 `/dev/net/tun` 可用。将 `LOCALSEND` 指向核对过摘要的 [LocalSend CLI 1.19.1](https://github.com/localsend/localsend/releases/tag/v1.19.1)。

```sh
cargo rustc --locked --lib --crate-type cdylib
sudo python3 -B scripts/check_localsend.py --library target/debug/libcorduit.so --localsend "$LOCALSEND"
```

[脚本](../scripts/check_localsend.py)在两个独立网络命名空间中运行低权限官方客户端，仅一侧启用真实 TUN，使用 `MATCH,REJECT`。两端通过 veth 连接，按设备别名查找，统计接收接口的 `224.0.0.167:53317` 报文。普通路由与严格路由各做双向传输。三轮的 12 份随机文件每份 1,048,579 字节，逐字节一致。每次还检查 TUN 双栈接管、传输前后本地 A 和 AAAA 应答及停止后路由恢复。IPv6 `ff02::fb` 组播、单播回包和 ULA TCP 独立测试，不代表 LocalSend 使用了 IPv6 组播。[原始验收记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-localsend.txt)

[Windows Server 2025 来宾](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-lan.txt)独立验证 WinINet 默认客户端直连私有 IPv4 与 ULA，WFP 过滤器随会话移除，Wintun 下的 LocalSend、mDNS、LLMNR 和 SSDP 组播接收及单播回复正常。该项使用同机 Winsock 回环，尚未覆盖真实无线接入点和两台实体设备。

#### Android LocalSend

两台 API 35 x86_64 模拟器分别通过虚拟 Wi-Fi 运行[官方 LocalSend 1.19.1](https://github.com/localsend/localsend/releases/tag/v1.19.1)。每次由发送端在 Android 文件选择器中选择新生成的 1,048,579 字节文件，再从附近设备列表点选对端别名。接收端在「选项」中核对文件名后接收。ADB 仅向发送端写入原件。两端各自计算 SHA-256，宿主回读接收件并与原件逐字节比较。传输期间两端均无 ADB 反向映射。

六次传输均通过。两轮 VPN 测试在第一台模拟器上运行 ArcadiaPlus，使用 `MATCH,DIRECT`，第二台未启用 VPN。每轮传输期间 VPN 网络编号保持不变。下表统计 `wlan0` 上发往对端 53317 端口的 IPv4 TCP 字节数，包含协议开销及设备发现流量。每组数据依次为发送端出站量和接收端入站量。

| 模式 | VPN 编号 | 第一台 → 对端 | 对端 → 第一台 |
| --- | ---: | ---: | ---: |
| [无 VPN](../benches/records/2026-12-30-recovery/android-twin7-control.txt) | — | 1,070,300 / 1,103,632 | 1,070,682 / 1,103,286 |
| [普通 VPN](../benches/records/2026-12-30-recovery/android-twin8-normal.txt) | 102 | 1,074,748 / 1,107,820 | 1,071,064 / 1,103,200 |
| [严格 DNS](../benches/records/2026-12-30-recovery/android-twin10-strict.txt) | 103 | 1,073,542 / 1,107,830 | 1,070,944 / 1,103,288 |

每个方向均在两端计到发往 `224.0.0.167:53317` 的组播报文。[停机后复核](../benches/records/2026-12-30-recovery/android-localsend-cleanup.txt)确认两端六份文件的摘要仍然一致，均无残留 VPN、测试计数规则或 ADB 反向映射。该组实测覆盖虚拟 Wi-Fi 和 IPv4 文件传输，未覆盖 IPv6 文件传输、实体无线接入点及客户端隔离。

### 历史回归记录

在 Corduit 根目录执行以下命令。测试使用本地监听和临时目录。依赖外部二进制或系统权限的项目单独运行。

接收缓冲区候选在 Windows x86-64 通过 2,427 项全特性工作区测试，另有 167 项标记为忽略。45 项转发定向回归全部通过，覆盖 Windows 接收缓冲区预算和已有大缓冲区的保留。单独执行的 32 项 sing-box、3 项 Concord、mihomo 和 GOST 互通测试及 6 项 QUIC 对端测试均通过。此前加固构建在 Ubuntu 通过 2,421 项全特性工作区测试。两端均实际链接并运行了 C11 和 C++17 ABI 合约。[C ABI 测试](../tests/ffi_contract.c) · [转发实测](Performance.md#共享转发线程的配对复测)

撤销接收缓冲区实验及其两项 Windows 专用测试后，Windows 全特性工作区复测通过 2,425 项，失败 0 项，忽略 167 项。全目标 Clippy 将警告视为错误，检查通过。[撤销调整的依据](Performance.md#windows-八路下载十轮复核)

有一次分段诊断复用了共享 Cargo 构建目录中的实验程序。核对程序摘要发现不匹配后，已单独归档该批次，重新编译库和驱动，并核验全部八条新样本。第二轮 Corduit 有七路在 35.03 ms 内完成，最后一路到 90.36 ms 才写完，90.84 ms 完成校验。四轮诊断中位数为 Corduit 3,248.60 MiB/s、Concord 4,203.55 MiB/s。[最终逐路计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-reviewed-trace.txt)

八路复核期间，Linux 描述符耗尽测试出现过一次提前接入。原测试靠打开文件填满描述符表，其他线程释放临时描述符时可能提前腾出名额。新版在独立子进程中预先打开套接字，把 `RLIMIT_NOFILE` 软上限降到 3，等待 `accept` 实际返回 `EMFILE`，再恢复额度、验证排队连接并在低上限下停机。Ubuntu 的 40 项定向测试、额外 30 次耗尽复测及三项特权 TUN 验收均通过。[监听器回归用例](../src/common/listener.rs)

Corduit 自带 TLS 1.3 和 QUIC 均拒绝由测试 CA 签发且仅允许客户端认证的叶证书。同一证书用 OpenSSL 按 `sslserver` 校验返回错误 26，按 `sslclient` 校验通过。IKEv2 用例核对配置的网关身份、签名覆盖的 `IDr` 与证书 SAN。QUIC 固定路径用例核对应答携带已认证的探测值，并将数据报填充到 1,200 字节。[证书与路径校验](Security.md)

控制器用例在已建立的 HTTP 连接上确认密钥轮换后下一次请求拒绝旧密钥。它还覆盖绑定失败、配置更新失败后的回滚，以及成功换址和停机。[控制器回归](../tests/controller_reload.rs)

```sh
cargo test --locked --all-features --lib -- rejects_a_trusted_client_auth_only_certificate gateway_identity_uses_the_certificate_san path_response_uses_the_authenticated_challenge_and_minimum_datagram_size
cargo test --locked --all-features --test controller_reload
```

在 Windows 或 Linux 上运行 `python scripts/ci_local.py --list` 可列出本地 CI 检查。用 `python scripts/ci_local.py --filter module_layers` 单独检查模块依赖边界，省略筛选则串行执行当前平台列出的项目。运行结束会显示完整日志的路径。[本地 CI 工具](../scripts/ci_local.py)

```sh
cargo test --locked --no-default-features --test module_layers
cargo test --locked --no-default-features --features std --lib engine::config::validator
cargo test --locked --all-features --lib engine::config::
cargo test --locked --all-features --lib engine::wasm_vm::tests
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

在已授权的 ARM64 Android 设备上执行 `python scripts/check_android_runtime.py --ndk <NDK目录> --serial <设备序列号>`。[脚本](../scripts/check_android_runtime.py)默认只在临时目录运行回环测试并清理文件。较早的 PLK110 实测通过 45 项串行测试，另用新进程验证首次启用持久化前发生切网时会丢弃来源不明的快照。测试未安装 APK，也未切换手机的 Wi-Fi 或蜂窝网络。

复测 0.5.2 时应先安装相应的 Rust 目标，确保 `PATH` 中有 `adb`。默认 ABI 为 `arm64-v8a`。脚本核对上传程序的 SHA-256，以 ADB shell 身份检查系统信任库。直连与代理 HTTPS 测速使用私有测试 CA 和本地服务，不计入公网速率。

需要验收 Mesh 时，指定设备的非回环 IPv4 地址和宿主机可执行的官方 Tailscale `derper` 路径。x86_64 模拟器的命令如下。

```sh
python3 -B scripts/check_android_runtime.py --ndk "$ANDROID_NDK_HOME" --serial "$ANDROID_SERIAL" \
  --abi x86_64 --derper "$DERPER" --ipv4 "$DEVICE_IPV4"
```

两个中继在宿主机回环接口运行，身份和证书分别生成。脚本用 `adb reverse --no-rebind` 将两个临时宿主端口映射到设备上的同号端口，用 `--list` 核对两条映射，退出时清理自己创建的映射。若端口已占用，本次测试失败并保留原映射。发现流程使用设备的 UDP 接口。此环境覆盖 Android 客户端、TLS、区域选择和升级至 UDP 直连，未模拟运营商 NAT 或 VPN 服务的套接字保护。

部分 API 35 镜像不允许 ADB shell 创建硬链接。在隔离的 `userdebug` 模拟器上，可追加 `--emulator-snapshot-link`。脚本核对模拟器序列号、构建类型、QEMU 属性和 shell UID，只有为临时文件创建第二个名称时使用 `su 0 ln`。测试程序以 UID 2000 运行，检查 inode 和链接数，确认快照存储拒绝双链接文件、移除别名后接受同一文件，并拒绝符号链接。该选项不适用于手机。

- 连续模拟 2,050 次 Fake-IP 出站不可达。SOCKS5 已提前确认连接，客户端不发 FIN。每次复位后连接表都应为空，同一四元组可立即重试。另一项测试强制复用单地址池，核对旧 UDP 关联不会向重新分配后的地址转发数据。
- 让两个回环 DNS 依次回答同一域名，再撤销物理 DNS。引擎和已有监听器应停止使用旧应答，分域查询不得进入默认组。测试还覆盖本地别名的 AAAA、否定应答和上游 CNAME 回环。复测可执行 `cargo test --locked --all-features --lib -- --include-ignored network_change_ imported_dns_qx_alias_ --test-threads=1`。

验证 age 密钥时，在 `tests/age_peer` 运行 `go build -o ../../target/age-peer .`，将 `CORDUIT_AGE_PEER` 设为可执行文件的绝对路径。在仓库根目录执行 `cargo test --locked --all-features --lib age_keys_with_go_peer -- --ignored`。Corduit 为 X25519、MLKEM768-X25519 和 OpenSSH Ed25519 各生成 16 对一次性密钥。[Go 对端](../tests/age_peer/main.go)使用 `filippo.io/age` 1.4.0 读取这 48 对密钥并逐一加密、解密和核对明文。文件加解密由 Go 对端完成，测试范围限于密钥互通。

TLS 测试创建两套独立 CA。代理用上游 CA 校验源站证书，客户端用检查 CA 校验代理签发的证书。WASM 模块改写请求路径和用户代理，保留原查询串，删除响应中的服务器名称并设置 `Cache-Control`。测试还核对无效决策和执行槽位耗尽时的 HTTP 502 响应，并验证 HEAD 响应不包含消息体。

运行 `cargo test --locked --all-features --lib tun_mitm_` 可复测 [TUN 桥](../src/engine/inbound/mitm/tun_tests.rs)。两套独立的信任根用于区分解密检查和源站 TLS 透传。测试核对两个监听器的白名单、SNI、ALPN、原始目标 IP、来源端口、DSCP 和已建立连接上的权限撤销。回环测试经过进程内 TUN 登记路径，无需系统隧道设备。

执行 `go build -o target/inspection-h2 tests/fixtures/inspection-h2/main.go` 构建 [Go 客户端和源站](../tests/fixtures/inspection-h2/main.go)。将 `CORDUIT_INSPECTION_H2_PEER` 设为程序的绝对路径，再运行 `cargo test --locked --all-features --test inspection_h2 -- --ignored --nocapture`。客户端在同一个已认证的 CONNECT 隧道中保留一个未完成的请求，待其他流完成 POST 改写、本地响应和撤销后的拒绝检查后才放行，随后核对延迟响应仍按原策略处理。HTTP/2 与 HTTP/1.1 两种 TLS 源站都执行该流程。HTTP/2 源站还验证单流取消以及带状态尾部字段的 320 KiB gRPC 载荷。

两种源站均验证 Brotli 请求和响应改写、失效编码头清理、默认的 `identity` 和显式指定的 `gzip, deflate, br`。截断的 Brotli 请求返回 HTTP 400。独立策略测试覆盖 HEAD、Range、原请求缺少编码头、可选脚本超限，以及 URL 改写后进入或离开正文检查范围。

Go 客户端核对两种源站的 HEAD 表示长度为 4,000,000,000 字节，本地响应为 2 字节。HEAD、204、205 和 304 均不发送正文。测试源站的 204 和 304 省略长度，205 的长度为零。[缓冲区测试](../src/engine/inbound/http/h2/tests.rs)让另一条流占满连接预算，核对这些响应无需预留 DATA 空间。HTTP/1.1 独立用例还验证了 304 显式声明的表示长度能保留。

Go 在上传和响应两个方向分别计算空正文及 320 KiB 正文的 SHA-256、SHA-512。两种源站均核对上传尾部摘要。上传摘要错误或与请求正文改写冲突时返回 400，源站不会收到请求。尾部字段重复、超长、包含其他字段或凭据，以及请求头与尾部重复声明摘要，均触发该流的 `PROTOCOL_ERROR`。Go 客户端收到这种重置后会停用该连接，因此异常用例使用独立连接池。源站摘要错误或重复时返回 502。Brotli 正文改写后移除原摘要，原样转发的 gRPC 载荷同时保留摘要和状态尾部字段。

执行 `go -C tests/fixtures/dns build -mod=readonly -o ../../../target/dns-peer .` 构建 [Go DNS 对端](../tests/fixtures/dns/main.go)，将 `CORDUIT_DNS_PEER` 设为程序的绝对路径，再运行 `cargo test --locked --all-features --lib -- --include-ignored --test-threads=1 with_go_resolvers proxy_dns_ explicit_doh_groups_`。三条 `[Host]` 策略经 RustBinary 导出和重载后，分别通过 TCP、DoQ 和 DoH3 发送不同域名的查询。对端检查分帧、TLS 服务器名称和 HTTP/3 自定义路径。默认 UDP 解析器不得收到查询。

[SOCKS5 对端](../tests/fixtures/dns/proxy.go)验证嵌套策略组下的 TCP DNS、DoT 和 DoH，覆盖节点引导、证书和名称拒绝、重定向、错误 DNS ID、截断帧、重试及重载。`Age: 13` 与 `max-age=30` 对应剩余 TTL 17 秒，`no-store` 对应零秒。[缓存测试](../src/dns/proxied/tests.rs)另测淘汰、迟到应答、工作线程异常、超时后保留许可及网络切换取消。网络切换会改变进程级网络代际，须串行执行。

DoH 竞速测试为 8450 和 8451 端口的每对请求创建独立同步通道。两条请求均到达后，8451 才返回错误 DNS ID。Corduit 关闭该连接后，8450 才返回 `192.0.2.23`。该顺序可验证并发派发、应答校验和重载后的查询恢复，避免依赖两条链路的时延差。

[UDP ASSOCIATE 对端](../tests/fixtures/dns/udp.go)在 SOCKS5 关联内终止 QUIC，逐包检查来源和目标。DoQ 测试覆盖缺少 FIN、额外字节、截断及错误事务编号。DoH3 测试核对 POST 请求的主机和路径、分段 DATA 帧、媒体类型、重定向拒绝及缓存期限。独立实例测试切换出站模式，确认被拒绝的路由无法复用已有应答。并发查询测试验证首个有效响应能取消另一条阻塞的查询。

`imported_host_ordered_patterns_and_system_snapshot_route_engine_and_client_queries` 验证上游顺序、宿主提供的 DNS 快照，以及 TCP 查询使用新事务编号命中 UDP 查询的缓存。[代理目标测试](../tests/profile_edits/proxy_hosts.rs)核对最终地址、中间跳及 UoT 控制域名。两版 UoT 的双跳 Relay 分别合计单次与持续交换的载荷，均为上传 9 字节、下载 6 字节。

普通 SOCKS5 CONNECT 等待上游握手完成。测试覆盖回复码 0 至 8，未知值按一般失败处理。按 IP 嗅探域名需要客户端首包时，代理可能提前确认 CONNECT。UDP 测试保持控制连接，两次发送并逐次检查多条回复。其他协议请按当前构建的 `Config::endpoint_capabilities()` 核对回包方式，策略组的能力取决于实际选中成员。

在 Git 工作区运行 `python3 scripts/source_sizes.py` 可对照 `HEAD` 检查 `src/` 下 Rust 源文件的规模变化。Linux CI 在任务摘要中与受测提交的第一个父提交比较。统计包含测试、注释和空行，改名后的文件按新增处理。依赖方向由 `module_layers` 单独验证。

[策略组测试](../src/engine/outbound/group/failover_tests.rs)在 SOCKS5 握手等待期间更新文件订阅，覆盖迟到失败、迟到成功以及首批业务数据的实际接收方。旧节点不得更新新组的健康记录、拨号时间和 TLS 首响应时间。嵌套策略合计最多尝试五次。HTTP CONNECT 对端在不同连接中分别返回 401、403、407 和 502，只有 502 允许重试。拒绝连接的对端不得收到业务数据。

Fake-IP 回归测试涵盖提供器引用校验、GeoSite 匹配与规则集热更新，并检查 SolidTCP 对拦截的 UDP 和 TCP 查询应用排除规则。Material Symbols 测试验证字形参数经 YAML 和 RustBinary 往返后保留，并拒绝超出范围的值。[配置测试](../src/engine/config/import/tests.rs) · [路由测试](../src/engine/routing.rs) · [SolidTCP 测试](../src/netstack/solidtcp/dns.rs)

## 规则集与 WebAssembly

先[编译策略模块](Profile-Workflows.zh-CN.md#构建本地策略)，再运行 `profile_policy`。测试会在独立目录编译启用极简分组、`PROTOCOL,QUIC` 和节点 DNS 合并的策略。默认策略声明 44 份 MRS 文件，启用 QUIC 规则后增加 `geosite/cn.mrs`。设置 `CORDUIT_POLICY_MRS_DIR` 指向快照根目录，可核对每份文件与声明的域名或地址类型。上游分支内容可能变化，复测时应保留版本或文件摘要。

将 `CORDUIT_SING_BOX` 指向已校验且包含 WireGuard 和 gVisor 的 sing-box 1.14.11 可执行文件。[SRS 互通测试](../tests/srs_interop.rs)用 sing-box 编译规则，逐项比对精确域名、后缀、地址段和逻辑条件，随后检查遇到不支持的更新时能否保留上一份有效规则。

[传输测试](../tests/transport_interop.rs)分别启动鉴权 SOCKS5、Shadowsocks 和 VMess 对端。每组都检查单跳 HTTP 探测、HTTP CONNECT 第二跳，以及连续两次 UDP 提交是否复用同一映射且每次收到两份回复。VMess 还检查两个客户端访问同一目标时的交错回包，以及阻塞请求之间的迟到回复隔离。其他测试覆盖三跳 Shadowsocks、Naive HTTP/2 认证与转发，以及用户态 WireGuard 端点的单跳和多跳连接。对端只将指定的测试目标转发至本机服务。

```sh
python3 scripts/check_sing_box.py
```

[验收脚本](../scripts/check_sing_box.py)按名称核对三个测试程序中的 33 项测试。12 月 27 日，原有 32 项在 Ubuntu 24.04.5 x86_64 和 Windows x64 上使用 sing-box 1.14.11 全部通过。[12 月 30 日 Windows 复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-interop-ack.txt)的 33 项全部通过，新增 Hysteria2 从无应答的 IPv4 回退到 IPv6 的测试。CI 先校验发行包，再启动对端。Snell v4、Trojan、VLESS 和 Shadowsocks 入站测试使用 18 组 sing-box 客户端配置，覆盖 VLESS 普通 UDP、PacketAddr、XUDP、Vision 搭配 XUDP，以及 Shadowsocks 2017 和 2022。每组均校验 TCP 双向数据、连续两次 UDP 提交、首个请求的两份应答，以及目标端看到的源地址与端口是否稳定。其他用例覆盖 Snell v6 双向互通、TUIC v5 和两个版本的 Hysteria。

同一份 Windows 记录还包括链接默认 DLL 的 C11 和 C++17 客户端、65 项通过和 18 项忽略的隧道回归，以及 11 项策略测试。重建的 Wasm 模块与 [ArcadiaPlus 原生联调](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bridge-ack.txt)使用的摘要一致。测试覆盖 512 个端点的订阅、可信输入上限及 FFI 编辑后保留提供方。

[VLESS 测试](../src/engine/outbound/vless/interop.rs)使用独立的本地 TLS 1.3 服务作为 REALITY 握手目标，覆盖 TCP、Vision、gRPC、HTTP/2、WebSocket 和 HTTPUpgrade 搭配 XUDP。TCP 和 Vision 还会分别验证错误公钥及错误 short ID 被拒绝。Vision 在隧道内建立 TLS 连接，逐字节核验三轮 12,000 字节的往返传输。其余用例覆盖显式关闭 TLS 的 VLESS 以及 VMess、Trojan 共用的 HTTP/2 传输。

[Warp2Clash 测试](../src/engine/outbound/ip_stack/wireguard_tests/warp.rs)使用 sing-box 用户态 WireGuard 对端，由本地适配器处理三个保留字节。用例验证双栈 TCP 和 UDP、CNAME 解析、截断后 TCP 重试、DNS 事务不匹配、备用服务器切换、NXDOMAIN 和取消查询。测试不访问 Cloudflare。

SOCKS5 测试双向验证 UoT v1/v2。`authenticated_socks5_uot_versions` 连接带认证的 sing-box 服务端，核对 IPv4、IPv6、远端 DNS、多次回复及客户端隔离。`socks5_ingress_uot_with_sing_box` 由 sing-box 接入 Corduit 的 SOCKS5 和混合监听。只有同时匹配入站标签、认证用户和回环目标的 UDP 请求才能到达目标端。测试核对 IPv4、IPv6 应答、映射稳定性和双客户端隔离。省略 `udp-over-tcp` 时使用标准 UDP ASSOCIATE。[测试源码](../tests/transport_interop.rs)

`relay_uot_with_sing_box` 分别验证 SOCKS5、Shadowsocks 2017 和 Shadowsocks 2022 AES-128 末跳的两版 UoT，末跳域名只由首跳解析器识别。用例覆盖 TCP、IPv4 和 IPv6 UDP、对端解析域名、多次回复与双客户端隔离。库测试另行核对替换任一跳后的关联回收。`http_forwarding` 验证 HTTP 和混合监听的普通请求与 CONNECT 均按配置标签、协议和实际源端口选路。[多跳互通用例](../tests/transport_interop.rs) · [HTTP 路由用例](../tests/http_forwarding.rs)

[Shadowsocks 2022 入站测试](../src/engine/inbound/protocol/tests/sip022.rs)对 AES-128、AES-256、ChaCha20 分别验证原生 UDP、UoT v1 和 v2。反向的七组出站配置覆盖三种算法的原生 UDP、两种 AES 算法各使用一个 SIP023 身份密钥、AES-128 搭配 UoT v1 和 ChaCha20 搭配 UoT v2。每组检查 IPv4、IPv6、远端域名解析和双客户端隔离。三跳链分别使用 2017 和 2022，检查写入 65,535 和 65,536 字节及半关闭后的回包。本地测试另行验证 UDP 源端口迁移和监听器重启后拒绝重放。更长的身份密钥链尚未用独立对端验证。

VMess 在 IPv4 和 IPv6 上分别验证普通 UDP、PacketAddr 和 XUDP。普通 UDP 与 XUDP 还验证对端解析域名后，默认回调仍收到原始域名。PacketAddr 在发送前拒绝域名。PacketAddr 与 UoT v1 在连接选路时尚无实际目标。[测试对端](../src/engine/outbound/test_peer.rs)通过已认证的回环 UDP 中继，将转发范围限制在测试地址和端口。

AnyTLS 的 UoT v1/v2 和 Snell v4/v5 出站均验证域名回包，其中 Snell 使用 sing-box v5 监听器。仅对端将 `v4.test` 和 `v6.test` 映射到回环地址，并开启 `udp_disable_domain_unmapping` 保留回包源 IP。测试核对源 IP、端口、映射复用和每次提交的两份回复。AnyTLS 用例还检查网络变化通知能否使空闲 TLS 会话失效。

将 `CORDUIT_SING_BOX` 指向 sing-box 1.14.11，运行 `cargo test --locked --all-features --lib sing_box_snell_v6 -- --ignored`，可复测三个 v6 模式的双向 TCP 与 UDP 互通。`reference_server_shadowtls_legacy` 覆盖 v1 的 TLS 1.2、v2 的 TLS 1.2 和 1.3、会话票据、跨记录回显和半关闭。[Snell 测试](../src/engine/outbound/snell.rs) · [ShadowTLS 测试](../src/engine/outbound/shadowtls/legacy.rs)

AmneziaWG 对端使用官方 Go 实现 `v3.1.20261221`。执行 `go -C tests/fixtures/amneziawg build -trimpath -o ../../../target/amneziawg-peer.exe .`，将 `CORDUIT_AMNEZIAWG_PEER` 指向生成的程序，再运行 `cargo test --locked --lib amneziawg_interop_with_official_device -- --ignored`。两组配置覆盖固定及区间报头、PSK 认证、TCP 和 UDP 多回复。[对端](../tests/fixtures/amneziawg/main.go) · [测试](../src/engine/outbound/ip_stack/wireguard_tests.rs)

`snell-core` 提供 v6 记录整形，`shadowtls-core` 提供 v2 记录头和握手 HMAC，`wireguard-core` 包含 AmneziaWG 数据报封装。三个特性已用 Rust 1.95.0 在禁用默认特性的 `thumbv6m-none-eabi` 构建中一起检查。

[Hysteria2 测试](../src/engine/outbound/quic_interop.rs)在 UDP 请求等待应答期间改变进程级网络代次，检查旧映射的迟到回复是否被丢弃，以及下一次提交能否收到新回复。请串行运行互通测试。该用例模拟宿主发出网络变化通知，未切换物理网卡。

执行 `go -C tests/fixtures/cstp build -mod=readonly -o ../../../target/ssl-vpn-peer .` 构建 [CSTP](../tests/fixtures/cstp/main.go) 和 [GPST](../tests/fixtures/cstp/gpst.go) 对端。将 `CORDUIT_CSTP_PEER` 指向程序的绝对路径，运行 `cargo test --locked --no-default-features --features ip-tunnel --lib -- --include-ignored --test-threads=1 ssl_vpn:: cstp:: gpst::`。[测试](../src/engine/outbound/ssl_vpn/tests.rs)使用 Go TLS 1.2、1.3 和独立的 gVisor 网络，覆盖双栈 TCP 传输 65,537 字节及半关闭、零长度至协商上限的 UDP 一发两回、分流路由、含排除地址的 DNS 应答、存活探测及网关关闭。GPST 另核对表单编码、定长及分块 XML、分段到达的 `START_TUNNEL`。使用临时证书和本地会话值，尚未验证 Cisco 或 Palo Alto 生产网关。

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

更新依赖后的 Windows 构建通过了 sing-box、Concord、mihomo、GOST、TUIC v4 和 v5、Hysteria v1 和 v2 的独立对端检查。ShadowQUIC 首次因 `WSAEADDRINUSE` 退出，旧就绪探针可能在启动期间短暂占用服务端 UDP 端口。改用认证握手确认就绪后，TCP、UDP 和错误口令拒绝用例连续通过四次。[ShadowQUIC 用例](../src/engine/outbound/shadowquic/tests.rs)

[本地入站测试](../src/engine/inbound/protocol/tests.rs)在一条 TLS 连接上打开两个访问同一目标的 XUDP 会话，检查独立源端口、交错回包、单个会话关闭和会话号复用。Shadowsocks 测试在启动前同时预留每个端口的 TCP 和 UDP 套接字，使用单字符域名收发空报文，核对跨监听器、跨重载的重放拒绝及不同实例间的隔离。回滚测试只释放 TCP，确认失败来自 UDP 端口冲突。另有 IPv4 和 IPv6 用例检查 TCP 监听器与单播 UDP 套接字拒绝重复绑定，关闭后可重新绑定。

Windows 上，TCP 刚选中的端口可能已被通配地址上的 UDP 套接字独占。`exclusive_udp_wildcard_only_retries_ephemeral_pairs` 使用 `SO_EXCLUSIVEADDRUSE` 复现 Winsock 错误 10013。Shadowsocks 监听器请求端口零时会释放 TCP 并重新选址，总共最多尝试 16 次。指定固定端口时立即返回原始错误。

DIRECT 和 ShadowsocksR 的断开测试保留客户端接收端，核对旧映射的迟到报文不会进入新关联。[此前的 Xray 记录](Performance.md#vlessvmess-和-trojan-互通验证)覆盖 28 组传输。当前[互通测试](../src/engine/outbound/vless/interop.rs)为 VLESS、VMess、VMess XUDP 和 Trojan 各增加一组 HTTPUpgrade。将已校验的 Xray 程序、临时 localhost 证书 `cert.pem` 和 `key.pem` 放在 `CORDUIT_XRAY_DIR` 指向的目录，执行 `cargo test --locked --all-features --lib xray_loopback -- --ignored --test-threads=1` 可运行全部 32 组。

`reference_server_stream_udp` 验证 HTTP CONNECT、SOCKS4a、NaiveProxy 和 Shadowsocks 上的 UoT v1/v2，以及 Trojan 自有分帧。[NaiveProxy 测试](../src/engine/outbound/naive.rs)核对 HTTP/2 和 HTTP/3 的不可信证书拒绝、HTTP 407 和 SOCKS4a 第二跳。两种隧道在空闲读取超时 50 ms 后均可继续双向收发。连续两次关闭写端成功，随后写入被拒绝，客户端仍可收到对端的最后一段数据。HTTP/3 另测取消阻塞读取。`reference_server_naive_h3_uot` 验证两版 UoT 在 QUIC 上的传输。

`public_key_pins_match_der_spki_for_ec_and_rsa` 对照 Node.js 独立计算的 EC 与 RSA 叶子公钥摘要。`naive_public_key_pins_survive_profile_and_subscription_import` 覆盖 RustBinary、订阅字段、别名冲突、非法 Base64 及 8 个摘要的上限。设置 `CORDUIT_SING_BOX` 后运行 `cargo test --locked --all-features --lib reference_server_naive_ -- --ignored --test-threads=1`，核对两种传输的公钥不匹配、密钥轮换和并发隧道。独立 TLS 对端验证证书不受信、主机名错误或公钥不匹配时均收不到 HTTP 请求。

执行 `go -C tests/fixtures/naive-h3 build -mod=readonly -o ../../../target/naive-h3-peer .` 构建 [quic-go 对端](../tests/fixtures/naive-h3/main.go)，将 `CORDUIT_NAIVE_H3_PEER` 指向其绝对路径，再运行 `cargo test --locked --all-features --lib -- --ignored --test-threads=1 naive_h3_pending_connect naive_h3_fixed_output`。对端核对 CONNECT 目标、认证和填充头，在取消和超时用例中发送 103 后保持等待。对端不会连接请求中的目标。

同一对端还会拒绝带有错误公钥用例专用标记的 CONNECT。该用例要求客户端报告公钥不匹配，对端未收到对应请求。公钥错误、主动取消和超时三种情况均核对取消回调已释放。

分帧用例核对双向各八条记录及随后的裸数据切换。客户端轮换使用 1、2、17、3 和 257 字节的接收缓冲区，覆盖跨帧记录头、空记录、255 字节填充及 65,535 字节载荷。记录头、载荷或填充中途收到 FIN 时均须报告 `InvalidData`。

设置 `CORDUIT_SING_BOX` 后执行 `python scripts/measure_naive.py --loopback`。[脚本](../scripts/measure_naive.py)构建临时 release 副本并打印源码摘要。四次测量使用同一份 Windows x64 可执行文件，编译器为 Rust 1.100.1，源码摘要为 `2589666360e8ffbc9cb507ca80c86e38c1905ce4d3baf450233ae49bdd40ef2f`。首轮测量期间另有构建任务运行。

[HTTP/2 内存接收测试](../benches/relay/Code/naive_receive.rs)每组预热一次，测量九轮取中位数。前六组各交付 8 MiB。`padded-fin` 交付 1,024 字节，含 255 字节 Naive 填充及 HTTP/2 外层填充，输入每次最多 1,200 字节，应用每次读取一个字节。分配统计包含接收区扩容和流控，排除隧道创建、目标缓冲区、TLS 和套接字。七组的应用数据待取队列容量均为零。

| 输入 | 分配次数 | 申请字节数 | 首轮（µs） | 三次复测（µs） |
| --- | ---: | ---: | ---: | ---: |
| `tiny` | 2 | 4,122 | 58,577 | 37,280 / 43,581 / 36,325 |
| `coalesced` | 3 | 36,899 | 3,026 | 2,988 / 2,752 / 2,667 |
| `full` | 3 | 36,899 | 1,211 | 920 / 1,229 / 1,180 |
| `fragmented` | 3 | 36,899 | 1,563 | 972 / 1,530 / 1,063 |
| `short` | 3 | 36,899 | 2,077 | 1,397 / 2,213 / 1,524 |
| `padded` | 3 | 36,899 | 2,091 | 1,315 / 1,894 / 2,677 |
| `padded-fin` | 1 | 4,096 | 14 | 7 / 8 / 8 |

在已建立的 sing-box 1.14.11 回环隧道上，每次预热 16 次后测量 128 次 64 字节往返。下载预热一次后测量五轮，每轮 8 MiB，逐字节校验。各轮之间的下载速率波动较大。未计入建链耗时，未测量功耗或其他客户端的性能。

| 轮次 | HTTP/2 p50/p95（µs） | HTTP/2 中位速率（MiB/s） | HTTP/3 p50/p95（µs） | HTTP/3 中位速率（MiB/s） |
| --- | ---: | ---: | ---: | ---: |
| 首轮 | 114/175 | 97.0 | 171/249 | 41.1 |
| 复测 1 | 76/97 | 282.2 | 108/155 | 55.6 |
| 复测 2 | 80/106 | 161.4 | 120/152 | 51.7 |
| 复测 3 | 86/129 | 178.5 | 118/163 | 52.5 |

[ShadowTLS 测试](../src/engine/outbound/shadowtls/interop.rs)为 v1、v2 和 v3 配置内层 Shadowsocks AES-128-GCM。每个版本分别验证默认证书策略、错误内层密码、TCP 回环、HTTP 探测，以及每个地址族和 UoT 版本的两条独立 UDP 关联。

### 模块导入与 HTTP 动作

执行 `cargo test --locked --all-features --test profile_edits` 验证离线导入。复测 Surge 两个索引与六份公开模块时，将 `CORDUIT_SURGE_SNAPSHOT` 指向本地 JSON 文件，每项为 `[路径, 200, 正文]`，具体路径见[测试](../tests/profile_edits.rs)。执行 `cargo test --locked --all-features --lib --test profile_edits -- host_supplied_surge --ignored --nocapture`。一项测试调用本地 C ABI，另一项安装静态规则，核对响应、路径与头字段，测试期间不访问目标站点。清单中的脚本标识仅用于匹配宿主实现。

将 `CORDUIT_CLASH_PAGE` 指向保存的 ClashModule 页面可运行 `full_static_catalog`。固定快照按 URL 去重后有 508 个模块、304 项重写和 17 项规则资源，在线目录会随站点更新而变化。

将 `CORDUIT_CLASH_CORPUS` 指向由 `[URL, 编号, 正文]` 组成的 JSON 数组，执行 `cargo test --locked --all-features --test profile_edits host_supplied_clash_qx_forced_filter_policies -- --ignored`。显式指定 `force-policy=REJECT` 后，17 份规则共 100,052 条，含 41 条带隐式通配符的后缀规则。ArcadiaPlus 的 `test/qx_corpus_test.dart` 用同一语料和本地 0.5.0 内核校验了 13 份可刷新的规则集和 4 份一次性副本。此结果只覆盖规则资源。

在 ArcadiaPlus 根目录执行 `dart compile exe scripts/benchmark_qx.dart -o qx-preview.exe`，再运行 `./qx-preview.exe <catalog-corpus.json 路径>`。脚本核对语料 SHA-256 `ab6d93ca956019de26847be0d9616ba880e00bcb6fa8b6a8999a8e0fc6cc824d`。Windows x64、i7-11850H、Dart 3.14.4 AOT 上按新版、旧版、旧版、新版顺序运行。每轮启动三个独立子进程，每进程预热 3 次、采样 20 次。下表取每版六个进程各项指标的中位数。

| 预载 17 份正文的 `QxFilter.preview` | P50 | P95 | 进程峰值 RSS |
| --- | ---: | ---: | ---: |
| 旧版 | 368.24 ms | 423.51 ms | 75.69 MiB |
| 新版 | 89.80 ms | 100.65 ms | 74.89 MiB |

计时排除下载、文件缓存和内核加载。RSS 包含运行时、输入及 JSON 解码。测试未测量移动端功耗或代理吞吐量。

构建[响应过滤器](Profile-Workflows.zh-CN.md#响应过滤器)后，执行 `cargo test --locked --all-features --lib compiled_response_guest_ -- --ignored --nocapture`，对比两种文本接口，分别验证 1 MiB 正文上限和 1,000 万 fuel 的执行预算。`cargo test --locked --all-features --test http_inspection response_guest_binding_ -- --ignored` 验证本地绑定授权。

通过 `CORDUIT_SURGE_SNAPSHOT` 提供高德、小红书、闲鱼 v8 和小蚕 v13 的 Surge 归档。执行 `python scripts/prepare_loon_corpus.py target/loon --fetch` 获取五份 Loon 插件及闲鱼 v9、小蚕 v14 两份 Surge 声明。[校验脚本](../scripts/prepare_loon_corpus.py)固定提交和 SHA-256 摘要，去掉 `--fetch` 可离线核验。将 `CORDUIT_LOON_DIR` 指向 `target/loon` 的绝对路径，运行 `cargo test --locked --all-features --lib -- --ignored --test-threads=1 archived_loon_ archived_surge_modules_run_compiled_http_guests archived_xianyu_ archived_xiaocan_`。测试按归档声明安装规则并处理本地请求和响应，不使用真实账户或执行远程脚本。

将 `CORDUIT_CLASH_CORPUS` 指向固定版本的目录正文文件，执行 `cargo test --locked --all-features --lib host_supplied_clash_reader_news_and_ad_modules_run_compiled_responses -- --ignored`。测试重建 `sg-212`、`sg-230`、`sg-400`、`sg-438` 四份清单，安装编译后的 WASM，核对 URL 匹配、403 原文保留及微信读书的同步时间戳。行为对照使用的 Git blob 分别为 `5cf932685a5a73fe2df0ef96f4aa67c9ff1ce288`（广告联盟）、`30dd48682172a28f665b27aa093e8383d3eb6d1c`（微信读书）、`9b7c03e1cf08401da24f7eed33699e68a46d30d3`（腾讯新闻）、`e5c2707ba66005405c0c55611360ab02b64b7879`（起点）。

执行 `cargo test --locked --all-features --lib --test http_inspection -- --include-ignored --test-threads=1 host_supplied_clash_tieba_ host_supplied_clash_qx_ host_supplied_clash_amdc_ qx_amdc_ qx_binary_opt_in_ binary_response_abi_`。`sg-437` 与 `qx-284` 回放覆盖 Protobuf 未知字段保留、异常长度、重复参数和查询改写。QX 用例另测 Bing（`qx-269`）、菜鸟（`qx-271`）和 `qx-266`、`qx-271`、`qx-275`、`qx-283` 共用的 AMDC 声明。回环 HTTP 源站验证二进制替换及错误和分段响应的校验字段保留。测试使用本地响应样本，不访问真实账户。

执行 `python scripts/verify_response_sources.py target/references --fetch` 获取 36 份[固定版本的参考源码](../scripts/verify_response_sources.py)，去掉 `--fetch` 即可离线校验 Git blob 标识和 SHA-256 摘要。校验程序按参考源码中每个字符首次出现的位置核对[哔哩哔哩字幕字表](../scripts/response-filter/src/qx/subtitle-pairs.txt)，可通过 `--write-subtitle-pairs` 重新生成。清单还包含两个微信脚本、高德和酷安的历史版本及小红书脚本改名前的最后一个版本。运行时仅加载宿主提供的 WASM。

执行 `cargo test --locked --manifest-path scripts/response-filter/Cargo.toml` 验证微信小程序（`qx-267`）、彩云天气（`qx-270`）、车来了（`qx-272`）、Keep（`qx-276`）、Reddit（`qx-281`）、什么值得买（`qx-282`）及喜马拉雅（`qx-288`）的两种文本接口。用例覆盖 Unicode 转义、重复键、末尾错误、数字精度、数组位置、对象枚举顺序、改写过程中的临时扩展和 1 MiB 边界。上述 `host_supplied_clash_qx_` 用例通过归档声明调用编译后的 WASM。

准备好固定版本的页面及正文后，执行 `python -X utf8 scripts/check_response_replays.py target`。[报告程序](../scripts/check_response_replays.py)检查归档摘要，构建 WASM，核对测试全名，并将每次实际动作与严格导入清单关联。本地回放覆盖 454 个 HTTP 脚本标识中的 32 个、555 个文档与标识组合中的 36 个、439 份含 HTTP 脚本文档中的 24 份。其中 34 个组合改写正文，2 个组合返回经授权的 302（`qx-0` 和 `qx-294`）。每份文档只要有一项操作成功就计入一次。`qx-0` 的 10 个标识中有 9 个计入。独立的 12306 请求规则和 `qx-286` 的两个固定搜索模板均未计入。执行 `python scripts/test_response_replays.py` 检查程序对结果缺失、重复、动作类型或归属错误的拒绝行为。

响应过滤器 release 产物为 1,176,407 字节，SHA-256 为 `2ac7550a399299d067a4b5d83d652dbec867cb49aa8156ffa02948435c0611d3`。使用 `--no-default-features` 构建后为 865,951 字节，SHA-256 为 `d970c7ab3896e662d8050f1c5ad72006eb8daaa01a38fcfc8d32431e0ba9d309`。将 `CORDUIT_RESPONSE_NO_HTML` 指向第二份 WASM，执行 `cargo test --locked --all-features --lib response_filter_without_html_preserves_html_pages -- --ignored` 验证豆瓣和两个微信脚本保留原文。另有 `wasm_aliases` 测试验证 `qx-0` 的 10 个标识共用一份程序。小红书混合样本在两种接口下均返回相同的 40 条记录。fuel 反映解释器执行量，线性内存不含宿主分配及网络开销。

| 输入 | 接口 | fuel | 线性内存（字节） |
| --- | --- | ---: | ---: |
| 80 条混合记录 | JSON | 2,277,376 | 1,376,256 |
| 80 条混合记录 | `transform_http_text_v1` | 790,482 | 1,310,720 |
| 1 MiB 长字段 | 文本 | 9,012,402 | 2,359,296 |
| 60,000 条相同记录，960,012 字节 | 文本 | 2,358,503 | 2,228,224 |
| 30,000 对重复记录，720,012 字节 | 文本 | 3,904,075 | 2,293,760 |
| 30,000 对不同数字 ID 的记录，937,792 字节 | 文本 | 5,641,816 | 2,883,584 |
| 30,000 条字符串数字 ID 和排名，817,808 字节 | 文本 | 3,320,493 | 2,097,152 |
| 30,000 条固定前缀 ID，847,808 字节 | 文本 | 3,321,911 | 2,097,152 |
| 30,000 条固定后缀 ID，847,808 字节 | 文本 | 3,321,866 | 2,097,152 |
| 优量汇，1,048,571 字节扩展到 1 MiB | 文本 | 9,019,619 | 2,359,296 |
| 贴吧 Protobuf，含不透明字段的 1 MiB 正文 | 二进制 | 113,676 | 2,359,296 |
| 彩云天气信息流，1 MiB | 文本 | 9,026,115 | 2,359,296 |
| 微信小程序，含连续中文的 1,048,568 字节正文 | 文本 | 2,951,872 | 2,359,296 |
| 微信确认页，65,536 字节（`qx-0`） | 文本 | 4,334,821 | 1,507,328 |
| 微信确认页，65,536 字节（`qx-294`） | 文本 | 4,335,059 | 1,507,328 |
| 哔哩哔哩 CC，2,048 条不同字幕，170,763 字节 | 文本 | 7,555,006 | 1,638,400 |

1 MiB 嵌套搜索页和关注页分别消耗 9,018,599 和 9,019,120 fuel。ID 与字幕用例逐字节核对完整输出，覆盖十进制位数变化。另一个交替使用两种 ID 后缀的 847,808 字节样本、1 MiB 高密度 Protobuf 样本和 8,192 条字幕样本均耗尽 1,000 万 fuel，每次超限后的独立调用均成功。优量汇输入为 1,048,572 字节时，替换结果会超出上限，因此保留原文。两个微信过滤器均保留了 65,537 字节页面的原文，随后的小页面均返回预期跳转。

五份固定版本的仓库归档提供了 829 个地址中的 827 份正文，另外两项 `hongguo-lite` 资源未能取得。以 `MATCH,DIRECT` 为基础配置，未指定动作的列表使用 `DIRECT`，不覆盖模块参数，共 797 份通过严格导入、30 份失败。通过项包括 484 个模块、299 项重写、14 项规则，其中 455 份声明了脚本或外部文件，342 份没有这两类依赖。共导入 102,130 条路由，编译 7,577 项 HTTP 动作。任务清单包含 16 个通用脚本、9 个定时任务、1 个事件和 15 个面板。统计范围为导入及清单重建，不能据此推断 JavaScript 兼容性或线上服务行为。

`qx-168` 保留 3 项动作和 2 个脚本标识。固定输出的 WASM 用于核对 `apiios_dq.xiangha.com` 与 `apiios.xiangha.com` 的脚本分派。仅出现在 URL 规则中的 `appweb_dq.xiangha.com` 不获得授权。Go 客户端按 CONNECT 目标 `api_dq.example.test` 独立校验证书。SNI 缺失或不匹配时收不到 HTTP 响应，匹配时可取得 HTTP/1.1 本地响应并完成 HTTP/2 改写。移除绑定后，新流和新 CONNECT 请求都被拒绝。`qx_legacy_name_requires_both_listener_and_https_binding_after_reload` 另行核对重载后的监听器授权。

[响应测试](../src/engine/inbound/mitm/policy/response_tests.rs)逐字节核对 `sg-365` 和 `sg-366` 的 Map Local 文本，包括第 40 行不完整的 JSON，并分别验证五条 JSON 改写。`sg-501` 和 `sg-503` 覆盖 DualSubs 主机选择与 TCP 授权范围。`sg-159`、`sg-160` 和 `sg-496` 覆盖哔哩哔哩二进制响应分派。测试使用固定输出的 WASM 验证脚本选择和正文替换，未运行第三方字幕翻译或二进制过滤代码。

`sg-321` 至 `sg-324` 的第 27 行都是空 jq 程序，原文均未通过严格导入。显式启用 `skip_empty_jq` 后，报告会列出该行，每份保留 6 条路由和 25 项 HTTP 动作。独立用例重建清单，并对每份模块验证五条响应路径，涵盖递归删除、嵌套菜单筛选及保留的评论过滤规则。

以下用例使用[显式导入选项](Profile-Workflows.zh-CN.md)，单独统计。`sg-500` 只需提供 `system_dns`，C ABI 用例核对 29 条静态映射、196 条解析策略、11 组上游和 32 处快照引用，无跳过项。阿里 DoQ 的四个引导地址来自同一模块的静态映射。`sg-103` 传入 `arguments: {ability: ""}` 后保留两项 HTTP 声明与一个定时任务。`qx-291` 修订第 29 行后，使用已审查的 WASM 替代程序回放六项 HTTP 动作。

`host_supplied_clash_syntax_repairs_replay_with_no_omitted_actions` 核对 `qx-192` 的脚本标识、`qx-99` 的 26 条有效动作，以及 `sg-164` 的调度表达式和参数。`qx-99` 的重定向无法把未声明的主机加入检查范围。对 `sg-455` 和 `sg-456` 第 24 行指定 `jq-prune-object-values` 后，每份保留 9 条路由与 16 项 HTTP 动作。响应测试在两个网关域名下验证嵌套对象过滤和本地响应。原始 jq 无法编译，仅在 `end` 前补空格仍会保留样本中的目标条目。

`profile_module_arguments` 在严格导入的归档中识别出 40 份带可选参数的文档。`host_supplied_task_parameters_compile_and_replay_archived_declarations` 另行核对 `sg-29`、`sg-125`、`sg-126`、`sg-305`、`sg-403` 和 `sg-404` 的必填字段名、类型和行号，再通过 C ABI 提供测试参数并重建任务清单，不执行账户操作。`cargo test --locked --all-features --test http_forwarding --test http_inspection` 通过回环验证代理认证、授权范围变化、源站 TLS 透传、HEAD 元数据、压缩和正文限额。

复测时把原页面保存为 `target/clash-module-index.html`，按 [prepare_clash_corpus.py](../scripts/prepare_clash_corpus.py) 的 `REVISIONS` 选择五个 GitHub 提交，将对应归档以 `<仓库名>.zip` 放入 `target/`。运行 `python -X utf8 scripts/prepare_clash_corpus.py`。脚本校验页面与语料摘要以及各归档版本，仅读取所需条目，不解压整个归档。新版页面需要单独建立基线。

将 `CORDUIT_CLASH_PAGE`、`CORDUIT_CLASH_CORPUS`、`CORDUIT_CLASH_SAMPLES` 分别设为原页面、`target/catalog-corpus.json` 和 `target/` 的绝对路径。运行 `cargo test --locked --all-features --lib --test profile_edits -- --ignored --nocapture full_static_catalog strict_clash_catalog_imports host_supplied_clash`。定向用例检查 C ABI 导入、DNS 映射和部分 MITM 策略的响应正文，使用保存的模块和本地构造的请求、响应，不运行第三方脚本。

复测[六个面板](Profile-Workflows.zh-CN.md#任务与面板)时，先构建面板 WASM 并按上文设置 `CORDUIT_CLASH_CORPUS`。执行 `cargo test --locked --all-features --lib --test module_tasks -- --include-ignored --test-threads=1 module_tasks:: dns_panel_ traffic_panel_ network_panels_ clock_events_`。C ABI 用例使用归档模块和显式输入。UDP 对端验证 A 与 AAAA 缓存刷新及重启隔离。使用独立测试根证书的 HTTPS 回环对端验证订阅 HEAD、下载字节数与编码、独立的 204 响应、五站并行 POST 和经 CONNECT 的双栈 WARP trace。上述用例不访问公网。`live_panel_download_renders_the_measured_bytes` 需单独启用公网下载。

在 Linux 上执行 `cargo test --locked --all-features --lib transparent::udp::tests`，检查 IPv4、IPv6 的原始目标和异常控制消息。默认忽略的 `replies_use_the_original_source_and_release_the_socket` 需要设置 `IP_TRANSPARENT` 的权限。

[Linux CI](../.github/workflows/ci.yml) 运行[双栈 Netfilter 截获测试](../tests/linux_tun/tproxy.rs)，需要 `ip`、`nft`、`veth`、`nft_tproxy`、`CAP_SYS_ADMIN` 和 `CAP_NET_ADMIN`。先检查回环路径，再用两对虚拟网卡连接客户端、网关、目标主机三个独立网络命名空间。网关为截获的报文打标，按策略路由送至本地入口。目标主机没有返回客户端的路由。两个客户端分别访问两个目标，验证映射稳定性、回包来源、延迟回复、空报文及停止后的端口释放。部署时仍需单独验收实际防火墙和路由策略。

[Snell 监听器测试](../src/engine/inbound/protocol/tests/snell.rs)使用 Corduit 双端回环，逐一验证 v3、v4、v5 的 PING、跨记录 TCP、IPv4 与 IPv6 交错转发、空数据报、多回复、映射复用及停机回收。负向测试覆盖错误的客户端标识、禁用 UDP、畸形记录和同密钥重载后的重放。[嵌套代理链测试](../src/engine/outbound/ssr.rs)在 SOCKS5 后分别按两个顺序接入 SSR 和 Snell，核对每跳域名、首段响应和 17,000 字节上行数据。

[三跳回环测试](../src/engine/outbound/mieru/wire.rs)在同一条连接上依次完成 SOCKS5、GOST Relay CONNECT 和 Mieru v3 握手。测试覆盖 GOST 立即应答和延迟应答，核对后续域名、随 Mieru 应答到达的首段业务数据及反向写入。对端运行在测试进程内。

本地代理链测试验证 Snell v3 至 v5、ShadowsocksR AES-256-CFB 和用户态 OpenVPN 转发第二跳的 HTTP CONNECT，并核对紧随成功响应的业务字节。Snell v4、v5 对端在收到 CONNECT 后合并发送隧道状态和 HTTP 响应。另行检查 Snell v3 等待应答时取消，以及 OpenVPN 在拨号前拒绝不兼容的第二跳。独立 OpenVPN 服务端用例在每个已协商的地址族上验证 HTTP CONNECT 第二跳。Smart 测试将 TLS 头拆分到多次读取中，检查后续选路。[代理链用例](../src/engine/outbound/group/chain.rs) · [OpenVPN 对端测试](../src/engine/outbound/openvpn/tests.rs)

执行 `cargo test --locked --all-features --lib -- socks5_udp_across mesh_tests service_tests failed_publication` 可在本地完成无需额外程序的测试。双引擎用例检查源端口绑定、远端解析、多次回包、字节计数和两端控制连接的回收。组网测试使用隔离的控制服务和 WireGuard 对端。部署[端口映射](Transports.zh-CN.md)前，应在获授权的 tailnet 上复核注册结果和 ACL。

### SSH 与 Mieru 独立回环对端

无需管理员权限即可执行双栈回环测试。运行 `go -C tests/fixtures/ssh-tun build -mod=readonly -o ../../../target/ssh-tun-peer .` 构建 [Go SSH 对端](../tests/fixtures/ssh-tun/main.go)，将 `CORDUIT_SSH_TUN_PEER` 指向该程序，再执行 `cargo test --locked --all-features --lib ssh_udp_independent_dual_stack_peer -- --ignored`。对端核对 OpenSSH 隧道请求、地址族、IP 报文长度与校验和。单条 SSH 连接承载 IPv4 和 IPv6 各 820 个数据报，每包收到两份回复。该测试使用 `x/crypto/ssh`，无需系统 TUN 设备。

SSH 测试连接 `127.0.0.1`，固定服务端的 Ed25519 主机公钥。设置 `CORDUIT_SSH_TEST_PORT`、`CORDUIT_SSH_TEST_USER`、`CORDUIT_SSH_TEST_HOST_KEY`，再从 `CORDUIT_SSH_TEST_PASSWORD` 和 `CORDUIT_SSH_TEST_PRIVATE_KEY` 中选择一项。服务端需允许 `direct-tcpip` 访问回环目标。执行 `cargo test --locked --all-features --lib -- --ignored --exact engine::outbound::ssh::tests::sshd_loopback`。目标端等到 EOF 后回传全部 3,145,741 字节。Alpine 虚拟机中的 OpenSSH 10.2p1 已通过两种认证测试。Linux CI 在独立网络命名空间运行公钥用例。[测试](../src/engine/outbound/ssh/tests.rs) · [验收脚本](../scripts/check_native_peers.sh)

Linux UDP 用例使用 `PermitTunnel point-to-point` 和预配置的 `tun75`。单条经认证的 SSH 会话在每个地址族上传输 553 个数据报，覆盖奇数长度载荷和达到内层 MTU 的 IPv6 报文。用例逐包校验两份回复，覆盖客户端接收窗口更新及 256 KiB 阈值换钥。Alpine 虚拟机中的 OpenSSH 10.2p1 亦通过了双栈 UDP、流控与换钥验证。[验收脚本](../scripts/check_native_peers.sh)

Mieru v3 测试读取 `CORDUIT_MIERU_PORT`、`CORDUIT_MIERU_USER` 和 `CORDUIT_MIERU_PASSWORD`。对端在 `127.0.0.1` 上监听 TCP，并为测试用户启用 `allowLoopbackIP`。执行 `cargo test --locked --all-features --test transport_interop -- --ignored --exact mieru_v3_loopback`。官方 `mita` v3.41.0 Linux amd64 发行版已在仅开放回环网络的虚拟机中通过，覆盖 TCP CONNECT、HTTP CONNECT 第二跳、UDP 映射复用、双客户端回包和单次交换，外层均为 TCP。[测试](../tests/transport_interop.rs) · [Mieru 发行版](https://github.com/enfein/mieru/releases/tag/v3.41.0)

设置 `CORDUIT_MIERU_LOW_ENTROPY` 为 32、40、48 或 56，在 `mita` 配置 `trafficPattern.lowEntropy`，即可复测低熵记录。常规模式及客户端/服务端 32/56、40/48、48/40、56/32 四种组合均已通过。每组核对了 33,013 字节的双向 TCP 传输和内层 UDP 关联。[官方流量配置](https://github.com/enfein/mieru/blob/v3.41.0/docs/traffic-pattern.md#low-entropy-pattern)

一次复测上述五组配置，可用 `go -C tests/fixtures/mieru build -mod=readonly -o ../../../target/mieru-peer .` 构建 [mita 测试对端](../tests/fixtures/mieru/main.go)。将 `CORDUIT_MIERU_PEER` 指向该程序，运行 `cargo test --locked --all-features --test transport_interop -- --ignored --exact mieru_v3_upstream_record_modes`。每组单独启动上游 v3.41.0 服务端，使用临时口令和回环 TCP 监听器。UDP 目标覆盖 IPv4 与 IPv6，测试范围不含外层 UDP。

### 原生数独客户端

对端使用上游编码器生成分享链接。legacy 模式下，对端检查 HTTP 方法、路径前缀及 Host，再将完整字节流移交上游握手函数。WS 和 WSS 检查路径、Host 覆盖和错误凭据拒绝，WSS 另验 SNI 及 HTTP/1.1 ALPN。两种 WebSocket 模式均覆盖 HTTP CONNECT 第二跳、握手期间取消、应答同包携带的首批数据和建链后的双向收发。

执行 `go -C tests/fixtures/sudoku build -mod=readonly -o ../../../target/sudoku-peer .` 构建[回环对端](../tests/fixtures/sudoku/main.go)，将 `CORDUIT_SUDOKU_PEER` 指向该程序，再执行 `cargo test --locked --all-features --lib native_sudoku_tcp_and_datagrams -- --ignored --nocapture`。对端调用上游 v0.5.2-2 的 Go 服务端握手和数据报编解码，逐连接核对 `UplinkPacked`。32 种配置中 24 种使用经典上行，8 种使用压缩上行。经典模式另在 0% 和 100% 填充率下检查握手记录的五个填充位置。布局测试覆盖相同 ASCII 上行配合不同下行表的情况。

每组均核对 65,534 字节 TCP 回显和 60,000 字节域名数据报。IPv6 载荷分别为 0、1、255、16,360、16,361、16,362、16,384、60,000 和 65,527 字节，每包验证两次回复及来源。首条认证记录扣除 23 字节的长度和地址头后可容纳 16,361 字节载荷。65,528 字节的 IPv6 载荷在本地被拒绝。原始 TCP、legacy 和 HTTP 请求模式验证半关闭写端，WS 和 WSS 双向关闭。

双向 POST 用例将上游链接的 `stream` 显式改为 `stream-one`。[分离会话对端](../tests/fixtures/sudoku/session.go)处理首次上传后丢弃确认，并在首个 GET 结束时省略 EOF 尾部字段。用例检查上传重试、下行续接、FIN 和关闭请求。`auto` 回退覆盖仅接受 `poll` 的 TLS 对端及签发令牌后首次下载失败的场景。HTTP/2 的 `stream` 和 `poll` 通过 Go 反向代理终止 TLS，核对 GET 和 POST 共用客户端连接，后端仍由上游 HTTPMask 服务端通过 HTTP/1.1 处理会话。上述模式还覆盖 HTTP CONNECT 第二跳。

`relabeled_clues_match_exhaustive_enumeration` 对照 288 个棋盘，核对 25,728 组唯一解线索的内容和顺序。只读题库占 10,464 字节，每张经典排列表占 1,152 字节。`every_four_cell_assignment_has_the_expected_solution_count` 独立统计全部 465,920 种四格赋值，区分无解、多解和唯一解。`sudoku-core` 测试还核对 ASCII 别名及 420 种自定义布局的反向映射。

执行 `cargo bench --locked --no-default-features --features sudoku-core --bench sudoku_codec` 复测[固定缓冲编解码](../benches/sudoku_codec.rs)。每轮处理 64 条 16,414 字节的记录，解码端连续读取整个字节流并逐字节校验。预热一次，测量 11 轮取中位数。下表为 Windows x64、Rust 1.100.1 上与旧版交错运行三次后，新版三次中位数的中位数。12 组均在预分配后零堆分配。同期有其他构建，结果仅覆盖内存编解码，未计入 AEAD、网络或功耗。

| 编码 | 可选填充率 | 线缆字节数 | ASCII 解码 MiB/s | Entropy 解码 MiB/s | `xpxvvpvv` 解码 MiB/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| 经典 | 0% | 4,201,984 | 36.3 | 34.1 | 31.4 |
| 经典 | 10% | 4,727,307 | 31.7 | 33.2 | 31.4 |
| 压缩 | 0% | 1,401,448 | 340.6 | 314.0 | 335.2 |
| 压缩 | 10% | 1,541,019 | 210.8 | 210.3 | 225.0 |

### 数独客户端桥接

在仅启用回环的 Linux 网络命名空间中，将 `CORDUIT_SUDOKU` 指向官方 v0.5.2-2 程序，执行 `cargo test --locked --all-features --test transport_interop -- --ignored --exact sudoku_official_socks5_bridge`。用例使用临时密钥启动官方客户端与服务端，强制流量经过数独隧道，并校验 33,013 字节的 TCP 双向传输与半关闭、IPv4/IPv6 UDP、映射复用、关联隔离、多回复和上游断开。[测试](../tests/transport_interop.rs) · [数独发行版](https://github.com/SUDOKU-ASCII/sudoku/releases/tag/v0.5.2-2)

### OpenVPN 控制通道保护

执行 `cargo test --locked --features ip-tunnel --lib openvpn::`，检查本地 TLS 连接和用户态隧道。五组[控制报文向量](../src/engine/outbound/openvpn/protection.rs)的预期字节由 Node 的 HMAC 与 AES-CTR 接口独立计算。回环对端与客户端共用控制通道保护实现，覆盖篡改、重放、乱序和首份 UDP 重置报文丢失。重传必须使用新的外层报文序号。

Linux 验收脚本在同一隔离网络命名空间启动 OpenVPN 2.6。OpenVPN 2.6.23 已通过三组采用 TLS 1.3 和 `tls-crypt` 的双栈用例，覆盖 P-256 搭配 TCP 和 UDP 外层，以及 P-384 搭配 UDP 外层。内层按地址族核对 HTTP、单次 UDP 交换和异步 UDP 的两份回包。第四组验证使用 TLS 1.2 和密码认证的 IPv4 隧道。[验收脚本](../scripts/check_native_peers.sh)

使用其他独立服务端时，设置 `CORDUIT_OPENVPN_SERVER`、`CORDUIT_OPENVPN_PORT`、`CORDUIT_OPENVPN_UDP_ECHO` 和 `CORDUIT_OPENVPN_HTTP_URL`。其余节点字段采用相同前缀，字段名转为大写，连字符换成下划线，例如 `CORDUIT_OPENVPN_TLS_CRYPT`。执行 `cargo test --locked --features ip-tunnel --lib openvpn_26_external_peer -- --ignored`。[节点配置](Transports.zh-CN.md#openvpn-控制通道)

### Linux 原生对端验收

在具备 `/dev/net/tun` 的 Ubuntu 24.04 测试主机上，以具有 `sudo` 权限的普通用户执行以下命令。脚本使用临时密钥，在新建的网络命名空间内配置点对点 TUN，依次运行两项 OpenSSH 用例和四项 OpenVPN 2.6 用例。每个 Rust 测试的时限为 45 秒，失败时输出用例名称、退出码或超时信息，以及对应的服务端日志。[CI 工作流](../.github/workflows/ci.yml) · [验收脚本](../scripts/check_native_peers.sh)

```bash
set -euo pipefail
sudo apt-get update
sudo apt-get install --no-install-recommends openssh-server openvpn openssl iproute2 jq
sudo install -d -m 0755 /run/sshd
binary=$(cargo test --locked --all-features --lib --no-run --message-format=json |
    jq -ser 'map(select(.reason == "compiler-artifact" and .target.name == "corduit" and .executable != null)) | select(length == 1) | .[0].executable')
sudo env CORDUIT_TEST_SSH_PAM=yes unshare --net -- \
    sh scripts/check_native_peers.sh "$binary" "$(id -un)"
```

### Tsubasa 与 Nowhere 互通

[Linux 双栈复测](../benches/records/2026-12-30-recovery/linux-hot16-tunnel.txt)通过内外层地址族的全部四种组合。目标端收到来自 `10.9.1.2` 或 `fd09:1::2` 的 16 条全双工 TCP 连接和 12 次 UDP 传输。四份 1,220 字节的 UDP 载荷及逆序回包均校验一致。外层 UDP 对端位于隔离网络命名空间的回环接口。

在具备 `/dev/net/tun`、Python 3.11 或更新版本、OpenSSL 和 `iproute2` 的 Ubuntu 24.04 x64 测试主机上，构建 C ABI 并校验固定版本的发行包。[验收脚本](../scripts/check_tunnel_peers.py)分别通过 IPv4 和 IPv6 连接 `tsubasa-tun v313.05` 的多客户端 IP 模式。每个原生出站依次访问 IPv4 和 IPv6 目标。四种组合各核对四条全双工 TCP 连接和三个 UDP 目标所见的隧道内源地址，其中 1,220 字节的 UDP 载荷需要隧道分片。后续分别通过官方客户端的 SOCKS5 监听验证 yamabiko v313.05 流模式和 Nowhere v3.7.1 的 TLS、QUIC 传输。

```bash
cargo rustc --locked --lib --crate-type cdylib
assets="$PWD/target/tunnel-peers"
python3 scripts/check_tunnel_peers.py --prepare --assets "$assets"
sudo -n unshare --net -- sh -ec '
    ip link set lo up
    ip addr add 192.0.2.91/32 dev lo
    ip -6 addr add 2001:db8::91/128 dev lo nodad
    exec python3 scripts/check_tunnel_peers.py --assets "$1" --library "$2"
' sh "$assets" "$PWD/target/debug/libcorduit.so"
```

### 转发路径的复制边界

Linux [明文 TCP](../src/common/stream/tcp.rs) 单向累计转发达到 256 KiB、最近一次完整写入至少 16 KiB，且前缀检查完成后，才尝试使用 [splice](../src/common/stream/tcp/splice.rs)。每个轮询循环最多缓存一条空管道，全进程上限为 32 条。短写时只有未发送的尾部进入有界缓冲区。内核不支持或调用方的信号掩码不允许时，继续使用普通套接字读写。符合条件的数据无需经过用户态，内核内部仍可能复制页面。

Linux 6.12.123 虚拟机运行调试版转发程序，覆盖 DIRECT、原生规则和 Wasm 规则。独立套接字客户端每轮核验 24 条流的 100,686,120 字节及双向半关闭。预先屏蔽 `SIGPIPE` 时，`tracefs` 记录的 `splice` 调用为零。正常掩码下，`splice` 将 23,817,124 字节读入管道，其中 23,141,056 字节直接写入套接字。54 次短写或阻塞后，缓冲路径补齐了剩余的 676,068 字节。该测试只验证回压下的回退行为和数据完整性，未测吞吐量。

[SOCKS5 UDP](../src/engine/socks5_udp.rs) 在支持分散写入的平台上将包头与借用的载荷一次发出。排队载荷达到 32 KiB 时移交原接收缓冲区，按实际容量计费。小包采用紧凑存储。

[SolidTCP](../src/netstack/solidtcp/send.rs) 将代理响应直接读入重传队列。空闲区跨越环形缓冲区末端时，一次分散读取填入两段。初始读取上限为 256 字节，读满才扩容，最高 16 KiB。正常传输时只移除已确认的字节。

[Windows 八轮对照](Performance.md#直接读入重传队列)中，128 条空闲连接和传输结束时的工作集配对差中位数分别为 −46 和 −36 KiB。两版耗时中位数均为 174 ms，进程 CPU 时间中位数从 187.5 增至 204 ms。用 `python scripts/compare_solidtcp.py benches/relay/windows-x64-2026-12-25-solidtcp.jsonl` 复核记录。复测时改用新日志路径，加上 `--record BASE CANDIDATE` 指定两份 relay 可执行文件。

使用相同程序[另测 16 轮](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-solidtcp-repeat.jsonl)，空闲工作集和私有提交量每轮都下降，配对差中位数分别为 −40 和 −44 KiB。CPU 时间中位数为 211.5 和 218.5 ms，逐轮比较有 8 轮下降、3 轮持平、5 轮上升，配对差中位数为 −0.5 ms。两批 CPU 结果方向不一致。

[QUIC](../src/protocol/quic/transport.rs) 在接收缓冲区原地解除头保护，复用解码后的 ACK 区间。使用两字节包号时，发送端只为头保护复制密文开头的 18 字节。支持分散写入的平台一次提交受保护的包头和原密文。Salamander 和 XPlus 原地处理这两段数据。载荷认证、加密和流重组仍需要存储空间。

1-RTT 包中只有[一个 DATAGRAM 帧](../src/protocol/quic/datagram.rs)时，容量为 64 的接收队列保留通过认证的明文缓冲区，用切片交付载荷。混合包仍走通用解码器。公开的 `Vec<u8>` 接口在释放连接锁后原地移除前缀。

[受保护报文基准](../benches/relay/Code/quic_protected.rs)在 Windows x64 上用 Rust 1.97.0 对照 `eaed7cc` 和 `1c7e152`。每项预热 32 次，正式测量 4,096 个不同包号的报文。计数从解除头保护开始，包含解密、帧处理、ACK 记录和出队。1,024 字节载荷、两字节长度字段的单帧平均分配次数从 6.16 降至 5.16，请求字节从 2,773.98 降至 1,749.98。五种非空单帧均减少一次分配，节省的字节数等于载荷长度。空帧和前后带 PING 的两种混合包没有变化。该测量不含套接字读写和代理分发。[原始计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-quic-protected.txt) · `python scripts/compare_quic_datagrams.py --protected --record new-run.txt`

TUIC v4/v5 和 Hysteria v1/v2 的 [UDP 接收线程](../src/engine/outbound/quic_relay/associations.rs)直接借用已解码帧中的完整回包，释放关联表锁后再调用同步回调。经通道交付的单次请求仍需要独立的载荷存储。[分片重组](../src/engine/outbound/quic_relay/fragments.rs)只保存通过校验且仍需等待其他分片的数据，补齐最后一个缺口的分片直接写入结果。测试核对切片地址，并让 255 个分片依次作为最后到达的分片，逐字节检查 65,535 字节的重组缓冲区。交付时仍按目标地址执行更小的 UDP 载荷上限。

[ShadowQUIC](../src/engine/outbound/shadowquic/udp.rs) 保留已解码的原始报文，回调直接借用两字节服务端 ID 后的载荷。单次请求原地移除 ID，再把缓冲区交给通道。启用 panic 栈展开时，TUIC、Hysteria 和 ShadowQUIC 的共享接收线程会在回调 panic 后关闭受影响的关联。测试检查另一个客户端仍能收到回包。回调同步执行，应及时返回。

Hysteria v1 直接借用域名，在栈上格式化 IP。v2 发送 UDP 时用 261 字节的栈缓冲区格式化一次目标地址，同一报文的分片共用该地址。[编码基准](../benches/relay/Code/hysteria_addresses.rs)在 Windows x64 上用 Rust 1.97.0 对照 `1c7e152` 和 `f130576`。两个协议版本各用 IPv4、IPv6、`example.com` 和 255 字节域名编码 800 字节载荷。每项预热 32 次，正式逐字节校验 4,096 个报文。八项均从 2 至 4 次堆分配降为 1 次，申请大小等于编码后的报文长度。其中 v2 的 IPv6 用例从 4 次降至 1 次，请求字节从 889 降至 826。测量不含 QUIC 加密与发送。[原始计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-hysteria-addresses.txt) · `python scripts/compare_quic_datagrams.py --addresses --record new-run.txt`

[代理分配基准](../benches/relay/Code/quic_datagrams.rs)在 Windows x64 上用 Rust 1.97.0 测试构建对照 `b5ea29b` 和 `8210140`。每项预热 32 次，再逐字节校验 4,096 个 IPv4 数据报。下表列出每个数据报的平均堆分配请求，包含重新分配。

| 操作 | 分配次数，前 → 后 | 请求字节数，前 → 后 |
| --- | ---: | ---: |
| TUIC v4/v5、Hysteria v1/v2，1,024 字节完整回包 | 1 → 0 | 1,024 → 0 |
| TUIC v5、Hysteria v1/v2，三个 800 字节分片按 2、0、1 顺序到达 | 5 → 4 | 5,088 → 4,200 |
| TUIC v5，编码地址和 1,024 字节载荷 | 4 → 1 | 2,103 → 1,041 |

回包测量从已解码的 QUIC 载荷开始，到同步回调结束，不含套接字、QUIC 解密、帧解码和关联注册。分配次数不能推算吞吐。运行 `python scripts/compare_quic_datagrams.py benches/relay/windows-x64-2026-12-25-quic-datagrams.txt` 核对[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-quic-datagrams.txt)。本地具备两个提交和锁定依赖的缓存时，运行 `python scripts/compare_quic_datagrams.py --record new-run.txt` 复测。[脚本](../scripts/compare_quic_datagrams.py)只在临时 Git 快照中加入计数器。

[接收队列](../src/protocol/quic/transport/receive.rs)直接接管解码后按序到达的 STREAM 载荷，合并相邻小块以限制队列元数据。每条流及每个握手加密级别最多保留 1,024 个不连续的乱序区间。达到上限后，重复帧和填补缺口的帧仍可处理。解码、去除重叠、压缩存储和读入应用缓冲区时仍可能复制数据。

[Windows 队列微基准](Performance.md#quic-流接收队列)对照 `0a7faa9` 和 `4a4aeb9`，每项交替顺序测 12 对。每帧 1,152 字节时，每批 32 帧顺序插入的耗时中位数下降 85.56%，每批 512 帧逆序插入下降 95.60%。单字节帧耗时增加 9.04%。读前载荷与描述符的预留容量多 96 至 1,248 字节，读空后释放载荷。计时不含解密、套接字和线程唤醒。

队列现在跳过空的乱序表，合并单字节帧时直接追加一个字节。以 `4a4aeb9` 为基线[复测两批](Performance.md#单字节帧复测)，单字节帧耗时中位数分别下降 3.40% 和 4.04%，各 12 对中分别赢 10 对和 6 对。第二批的配对差中位数为 +0.04715 ms。两批容量样本均无变化。用 `python scripts/compare_quic_receive.py benches/relay/windows-x64-2026-12-25-quic-tiny-1.txt` 复核第一批，将文件名尾部改为 `quic-tiny-2.txt` 复核第二批。

每个包号空间最多跟踪 8,192 个未确认包，另预留 16 个超时探测名额。[STREAM 重传记录](../src/protocol/quic/transport/transmit.rs)只保存发送队列中的字节范围。超时探测只补发每个 STREAM 帧的第一个缺口，仅在原始流末尾设置 FIN。已发送的 DATAGRAM 仍计入拥塞控制，丢包恢复队列不保留其载荷。

[QUIC 链式代理和 ShadowQUIC 测试](../src/engine/outbound/quic_interop.rs)在同一条流上连续交换四个 65,537 字节的数据块。目标端逐字节变换后回传，客户端跨报文核对完整响应。

独立的[回环中继](../src/engine/outbound/quic_interop/tcp/loss.rs)在 IPv4 和 IPv6 下分别测试 TUIC v5、Hysteria 和 Hysteria2。每个方向对至少 1,000 字节的短头数据报单独计数，丢弃第 12 和第 48 至 50 个，将第 24 个延迟到下一份数据报之后发送，重复发送第 36 个。六条连接均须核对故障次数和完整的变换结果。

各平台运行 `cargo test --locked --all-features --lib -- common::stream::tcp:: engine::socks5_udp:: common::datagram:: protocol::quic::transport:: protocol::quic::obfs:: netstack::solidtcp::send::`。Linux 专项覆盖切换阈值、字节计费、管道复用、回压、取消和前缀检查。独立子进程会恢复 `SIGPIPE` 默认行为，再测试写端断开。

### SOCKS5 回环测量

2026-12-27 在同一台 Windows x64 主机上，调优版和加固基线与 Concord 0.1.1+3、mihomo 1.19.36、sing-box 1.14.11 共用驱动，每项负载均完成五轮均衡顺位对照。128 条 DIRECT 隧道空闲时，Corduit 的私有提交中位数为 2.73 MiB，三个对端分别为 5.63、64.04 和 60.30 MiB。代理 CPU 中位数为 550.40 ms/GiB，低于三个对端。上传和 RTT P95 落后 Concord 与 mihomo，下载及双向吞吐落后 mihomo。八路下载为 1,951.60 MiB/s，RTT P99 为 162.20 µs，均落后三个对端。[DIRECT 原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-relay-followup-tcp.txt)

与 Concord 单独执行四轮分段复测。第四轮 Corduit 有六路在 42.15 ms 内完成，余下两路分别耗时 96.13 和 100.33 ms。Corduit 在该批次赢三轮。[逐路完成时间](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-relay-followup-parallel-trace.txt)

原五轮速率依次为 1,951.6、3,110.6、1,542.8、1,367.6 和 5,597.1 MiB/s。16 个收发线程共用一个计时起点，每路接收并校验 32 MiB。按中位速率反推，最后一路约在 131.17 ms 后完成。原驱动复用了一条已传输 1 GiB 的隧道。新版默认选取八条仅做过连通校验的隧道。加 `-ReuseFirstTunnel` 可复现原来的选择，两种负载分开记录。[计时和复核方法](Performance.md#windows-八路下载分段复测)

新版驱动十轮均衡复测中，同一原版程序的八路中位数为 3,581.60 MiB/s，Concord、mihomo 和 sing-box 分别为 5,035.45、5,233.90 和 3,064.50 MiB/s。Windows 512 KiB 接收缓冲区候选的中位数为 5,040.70 MiB/s，对原版只赢五轮。每个代理共传输 2,560 MiB，候选合计速率为 2,949.98 MiB/s，低于原版的 3,111.64 MiB/s。CPU 从每 GiB 593.60 增至 756.00 ms，RTT P99 从 130.55 增至 156.50 µs。已撤销该调整。日志中的 `corduit` 为实验候选，`baseline` 为原版。[十轮原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-tcp.txt) · [逐路诊断](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-trace.txt) · [原连接选择](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-reuse-trace.txt)

400 条 Shadowsocks AES-128-GCM 隧道空闲时，Corduit 相对加固基线的线程数从 20 降至 11，私有提交中位数从 4.29 降至 3.82 MiB。空闲 RSS、私有提交和线程数在五轮中均低于三个对端。恢复后 RTT P99 中位数为 279.10 µs，低于加固基线的 324.60 µs，高于 Concord 的 243.40 µs 和 mihomo 的 254.50 µs。恢复后 P95 中位数高于三个对端。[Shadowsocks 原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-relay-followup-shadowsocks.txt) · [实测条件与复测命令](Performance.md#共享转发线程的配对复测)

在 Ubuntu 虚拟机中用同一 Shadowsocks 负载配对四轮。Corduit 相对加固基线的空闲线程数从 16 降至 7，空闲 RSS 中位数从 13.43 降至 13.21 MiB。两版每个 8 秒空闲窗口的 CPU 增量、上下文切换和调度唤醒均为零。恢复后 RTT P99 中位数从 302.60 升至 479.55 µs。[Ubuntu 原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/linux-x64-2026-12-27-relay-followup-shadowsocks.txt) · [Linux 复测命令](Performance.md#ubuntu-空闲线程复测)

更新依赖后的构建、Winsock 复核前的基线和三个对端共用驱动，在 Windows 完成十轮均衡 TCP 测量。Corduit 八路下载中位数为 2,860.60 MiB/s，基线、Concord 和 mihomo 分别为 1,595.50、5,505.70 和 4,219.50 MiB/s。Corduit 十轮合计速率为 2,330.81 MiB/s，最慢一轮耗时 315.18 ms。代理 CPU 和空闲私有提交中位数分别为 606.40 ms/GiB 和 2.74 MiB，均低于 Concord 和 mihomo。四项吞吐及 RTT P99 的中位数落后于这两个对端。表格保留单路结果和同轮胜场。[TCP 测量记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-tcp.txt) · [中位数与合计速率](Performance.md#windows-更新后构建的十轮-tcp-对照)

同组五份构建还完成 25 次 AES-128-GCM 测量，每次核对 400 条空闲 Shadowsocks 隧道。Corduit 的线程数和私有提交量每轮均低于三个对端。私有提交中位数为 3.82 MiB，恢复后 RTT P99 中位数为 283.70 µs。三个对端的 P50、P95 和 P99 中位数均较低。[Shadowsocks 测量记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-shadowsocks.txt)

用 `2022-blake3-aes-128-gcm` 运行相同负载，25 次测量共验证 10,000 条隧道。Corduit 的空闲私有提交中位数为 3.79 MiB，恢复后 P99 中位数为 320.80 µs。Concord、mihomo、sing-box 和 Corduit 基线的对应 P99 分别为 253.80、243.90、231.70 和 284.90 µs。该组测量使用无插件连接。[Shadowsocks 2022 测量记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-shadowsocks-2022.txt)

Windows 完成入队候选的八轮配对将八路合计速率从 3,021.76 提到 3,842.02 MiB/s，空闲内存增加且单路下载下降。每方向预挂下一次读的候选分别配对八轮，合计速率从 4,588.67 降到 3,571.47 MiB/s，CPU 和最慢一轮耗时均上升。两项实验均未采纳。[完成入队配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue-full.txt) · [预挂读取配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue-pipeline-full.txt)

零字节接收通知搭配背压时的重叠发送，短测合计速率从 4,110.20 降到 3,528.48 MiB/s。只限制上传方向读取长度的完整复测中，上传中位数从 803.70 升到 1,005.60 MiB/s，单路下载下降，CPU 增加。[零字节接收实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue-hybrid.txt) · [上传读取上限实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-upload-32-full.txt)

Windows 恢复诊断在 25 次试验中验证了 800 次上游重置后重连和 200 次客户端半关闭后回包。Corduit 两份构建都在标准输入关闭后五轮正常退出。Corduit 重连回显中位数为 567.25 µs，最慢为 15.437 ms，Concord 和 mihomo 各自的最慢值为 1.218 和 2.171 ms。首批因 PowerShell 变量同名导致采集失败，修正后完成全部 25 次对照。[恢复试验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-recovery.txt) · [首次采集失败记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-recovery-runner-failed.txt)

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-relay-followup-tcp.txt --tcp-baseline --rounds 5
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-relay-followup-parallel-trace.txt --parallel-trace --rounds 4
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-parallel-tcp.txt --tcp-baseline --rounds 10
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-parallel-trace.txt --parallel-trace --rounds 4
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-parallel-reuse-trace.txt --parallel-trace --rounds 4
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-relay-followup-shadowsocks.txt --shadowsocks-idle --rounds 5
```

### Windows TCP 接收队列和就绪通知

在提供 `ProcessSocketNotifications` 的 Windows 版本上，整组隧道两端都只等待读取时，工作线程使用单次、水平触发的通知。连续处理单个读端的通知最多 32 次，随后检查整组。存在待写数据、半关闭或已缓冲的明文，或接口不可用、通知失败时，使用 `WSAPoll`。测试覆盖过期事件键、取消唤醒、处理 32 次后的重新注册和收到 FIN 后的回包。[线程测试](../src/common/stream/tcp/pool/notifications.rs) · [队列额度](../src/common/stream/tcp/pool/window.rs)

按需增大回环接收队列的首版 `F7449116` 在十轮 Windows 测量中，四项吞吐中位数均高于 Concord。八路下载中位数为 5,508.40 MiB/s，Concord 为 4,620.95，mihomo 为 5,692.90。Corduit 十轮合计速率为 5,622.84 MiB/s。50 次测量中有两次在结束时发现编译进程。报告保留全部记录，另列剔除这两整轮后的对照。最慢重连耗时 22.780 ms。[TCP 测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-tcp.txt) · [进程采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-tcp-processes.txt) · [恢复测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-recovery.txt)

独立诊断用六组不同的八条隧道依次下载，前面各组保持连接。首版的空闲连接可能占满队列额度。双向都没有写入进展 32 ms 后，工作线程尝试恢复没有待写数据的方向的原始接收缓冲区。恢复成功或关闭套接字后才归还额度。四轮配对的后四批中，2 MiB 回收版出现 6 段超过 3.5 ms 的停顿，对照为 43 段。另一次四轮配对中，1.5 MiB 回收版为 2 段，对照为 54 段。计时包含采样开销。[诊断数据](Performance.md#持续使用和更换八条连接)

双端分段计时中，195 次超过 5 ms 的重连都在记录目标地址时出现延迟。DIRECT 现将成功拨号的地址与套接字一起传递，域名并发拨号时保留实际胜出的地址。目标地址未指定时仍向系统查询对端。关闭代理计时后，首版 1,920 次重连中有 107 次超过 5 ms，`2AC28B4E` 的 1,920 次均低于 5 ms，重连 P99 从 16.171 降至 0.728 ms。[分段计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-firstbyte-1536-4-96-8-stages.txt) · [重连配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-stages.txt)

同一构建 `2AC28B4E` 与三个对端及 Corduit 旧版完成十轮 TCP 和五轮恢复对照。上传、下载和 RTT P99 中位数均优于 Concord 和 mihomo。八路下载为 5,395.65 MiB/s，低于 Concord 的 6,460.80 和 mihomo 的 6,095.65。双向吞吐比 mihomo 低 7.59%。重连最慢为 891.70 µs，中位数仍比 Concord 高 21.90 µs。75 次测量结束时的进程采样均未发现编译工具或测试虚拟机。[TCP 对照](Performance.md#windows-空闲回收与地址复用的十轮对照) · [恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-recovery.txt)

当前工作线程根据 `accept` 返回的对端地址和实际拨通的地址，分别判断两个方向能否扩容。测试覆盖 IPv4、IPv6、IPv4 映射地址、未指定地址、非回环流量，以及写入受阻时推迟回收。通知注册失败后，工作线程会先重建轮询集合并重算期限，再使用 `WSAPoll`。[队列测试](../src/common/stream/tcp/pool/window.rs) · [通知测试](../src/common/stream/tcp/pool/notifications.rs)

两端均为回环时，转发线程在接收队列成功扩容后查询写入端的 `TCP_MAXSEG`。返回值在 32,769 至 65,535 字节之间时，大块读取上限取 128 KiB 内可容纳的最大整数段。进程中至少三个方向占用扩容额度时，单次最多读一个段。查询失败时以缓冲区容量为限。每个方向每轮最多四次操作。[读取上限](../src/common/stream/tcp/pool/window.rs) · [早期实验记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-crowded.txt)

Windows 按需分配两块 128 KiB 和四块 64 KiB 大缓冲，借出与缓存合计最多 512 KiB。两档可互借，用尽后回退到 32 KiB。[前两批配对测试](Performance.md#12-月-30-日-windows-tcp-配对复测)早于 Windows 半关闭修复。

[重新构建的代理和驱动](../benches/records/2026-12-30-recovery/windows-hot23-benchmark.txt)分别按[独立连接优先](../benches/records/2026-12-30-recovery/windows-tcp-confirmed.txt)和[复用连接优先](../benches/records/2026-12-30-recovery/windows-tcp-reverse.txt)的顺序测量，64 个代理进程均正常退出。复用和独立组的全双工合计吞吐分别提高 11.73% 和 14.29%。复用下载合计提高 1.45%，每次省去一对后的变化范围为 −7.05% 至 +5.49%。复用组 RTT P99 中位数从 89.65 升至 99.70 µs。独立组的单路及八路下载分别下降 4.36% 和 8.48%，省去任一对后仍低于基线。两组每 GiB 的 CPU 时间中位数均下降，负载后私有提交中位数略有上升。[吞吐、延迟和内存对照](Performance.md#修复-windows-tcp-半关闭后的复测)

[单方向读取实验](../benches/records/2026-12-30-recovery/windows-tcp-solo.txt)允许唯一的扩容队列读满 128 KiB，取消整数段限制。复用全双工八轮均快于基线，八路下载在复用组和独立组分别下降 10.23% 和 23.29%，省去任一对后仍低于基线。转发线程保留整数段对齐。

`A154603C` 的两组十轮对照各有 50 次测量，结束采样分别有 25 次和 31 次发现编译工具。第二组八路对 Concord、mihomo 各赢 8 轮。只看五份代理均未检测到编译工具的两轮，mihomo 的双向吞吐更高，RTT P99 更低。两组均保留全部原始数据、进程采样和停机记录。[首组对照](Performance.md#windows-分段读取首轮测量与编译干扰) · [第二组对照](Performance.md#同一份分段读取程序的第二组十轮)

转发器在使用缓冲区下标或累计流量前检查自定义流返回的读写长度。封装层可能先改写整个切片，再返回短读、错误或触发 panic。调用前先记录交给封装层的切片范围，归还缓冲区时清零这部分内容。原生 TCP 路径只记录套接字实际写入的最大前缀。测试重新借用同一块内存检查清理结果，并验证超出传入切片的长度会触发 `InvalidData`。[缓冲池](../src/common/stream.rs) · [读写测试](../src/common/stream/tcp.rs)

### Fastun 0.2.0

主工程和 fuzz 已锁定 Fastun 0.2.0。其他依赖按 Rust 1.95 和现有特性约束更新。Rust 1.95 在 Windows 通过全目标全特性及无默认特性检查，在 Android arm64 通过全目标全特性交叉检查。Rust 1.95 使用 NDK 的 Android API 24 工具链实际链接了全特性的 AArch64 ELF 动态库。对五份锁文件中的 158 个不同仓库依赖版本执行 OSV 查询，未返回已知安全公告。

Fastun 用于支持的 Unix TUN 后端，Windows TUN 使用 Wintun。首次更新依赖后，Ubuntu 定向测试通过 72 项，忽略 1 项，Windows 工作区测试通过 2,429 项，忽略 167 项。[依赖清单](../Cargo.toml) · [OSV](https://osv.dev/) · [TUN 后端](../src/netstack/tun.rs)

### `A693DAE2` 对应源码的全量回归

两端对 Windows 基准程序对应的源码执行 `cargo test --locked --workspace --all-features`。[公开 API 测试](../tests/public_api.rs)通过混合入口建立十条回环 SOCKS5 隧道，每个方向传输 37 个 65,543 字节的数据块，逐块核对连接、方向、序号和内容。空闲后，各客户端关闭写端，接收最后一个反向回包并确认 EOF。工作区测试还覆盖两个 README 的配置导入、热重载时的控制器鉴权和自定义流出错后的缓冲区清理。

| 平台 | Rust | 通过 | 失败 | 忽略 |
|---|---|---:|---:|---:|
| Windows x64，系统构建 26300 | 1.100.1 | 2,446 | 0 | 167 |
| Ubuntu 24.04.5 虚拟机，Linux 6.8.0-155 | 1.97.0 | 2,428 | 0 | 174 |

Windows 全目标全特性 Clippy 以警告为错误运行并通过。两端均实际链接并运行 [C11 和 C++17 合约](../tests/ffi_contract.c)，另行通过 32 项 [sing-box 互通](../scripts/check_sing_box.py)。Windows 还通过 3 项 Concord、mihomo、GOST 互通及 6 项 TUIC v4/v5、Hysteria v1/v2、ShadowQUIC 互通。三项 [Linux 特权测试](../tests/linux_tun.rs)通过，覆盖跨命名空间的 LocalSend、已有 Tailnet 路由保留和按 UID 路由的清理。eBPF 用例另启动的 14 次套接字辅助进程不计入三项验收。Windows 主机的系统 Tailscale 服务正在运行，测试进程没有管理员权限，Wintun 与该服务并用仍缺实机验收。

Windows 上配置策略和流量面板分别通过 5 项和 1 项单元测试。响应过滤器在默认特性下通过 91 项，关闭默认特性后通过 84 项。两个 `wasm32-unknown-unknown` 优化构建的摘要均与已记录的响应过滤器摘要一致。Corduit 实际加载编译后的模块，另行通过 12 项响应处理、1 项绑定授权、2 项面板、5 项配置策略和 1 项 FFI 保留订阅提供者的测试。这 21 项宿主测试单独计数。

### `A693DAE2` 的 Windows 回环实测

首次运行完成 44 次测量后中断。用同一程序重新开始十轮对照，保留第 4 轮耗时 3.797 秒的双向传输。按上传、下载、双向、八路的顺序，Corduit 对 Concord 分别赢 8、9、8、9 轮，对 mihomo 分别赢 9、10、7、8 轮。Corduit、Concord、mihomo 的八路中位数为 4,424.45、2,234.40、1,852.80 MiB/s。按十轮总字节数和总耗时计算，Corduit 双向速率为 493.36 MiB/s，低于 Concord 的 558.07 MiB/s。各轮 RTT P99 的中位数为 146.20 µs，Concord、mihomo 和 Corduit 基线分别为 158.10、6,563.10 和 140.35 µs。

五轮恢复测试共验证 800 次重连和 200 次半关闭后的 400 MiB 回包。Corduit、Concord、mihomo 的重连回显中位数为 909.50、825.80 和 2,397.95 µs。TCP 和恢复共 75 次测量，每次在启动或结束时都观察到编译工具，无法据此判定空闲主机上的稳定排名。仅两份 Corduit 构建接收驱动的正常停机信号。[结果、进程采样与停机记录](Performance.md#缓冲区清理版的五方复测) · [中断记录](Performance.md#缓冲区清理版的首次运行中断)

两种 Shadowsocks 负载在五份代理上各校验 10,000 条隧道。每次空闲后先逐条检查 400 条隧道，再在第一条隧道预热 32 次，测量 512 次单字节往返。Corduit 在 AES-128-GCM 和 2022-blake3-aes-128-gcm 下的 P99 中位数分别为 500.20 和 1,698.80 µs。两种方法对 mihomo 均只赢 2/5 轮。2022 的最高单轮 P99 为 11,690.30 µs，高于 Concord 的 8,747.40 µs。全部 50 次测量都观察到编译工具。[AES-128-GCM 记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss.txt) · [2022 记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss22.txt)

### 短消息读取候选 `2208A8EB` 的 Windows 对照

125 次测量全部完成。候选对 Concord 的上传和下载各赢 9/10 轮，双向和八路各赢 4/10 轮，双向对 mihomo 赢 3/10 轮。八路中位数为 3,648.55 MiB/s，低于 Concord 的 4,075.40 和上一版的 4,469.20。重连回显中位数从 648.70 增至 712.50 µs。两份 Corduit 构建各正常退出 25 次。

预热后的单条 Shadowsocks 隧道在 AES-128-GCM 和 2022-blake3-aes-128-gcm 下的 P99 中位数为 268.00 和 212.30 µs，同轮上一版分别为 262.40 和 205.10 µs。每次测量至少有一次采样观察到编译工具，另有 17 次观察到 QEMU。只保留未观察到 QEMU 的八轮完整 TCP 对照，候选双向和八路中位数均低于 Concord。[全部记录和干扰复算](Performance.md#合并短消息读取的五方对照)

### 转发回调异常隔离与依赖更新

6 项公开 API 回归在修复前全部失败，修复后全部通过。测试覆盖设置超时、查询就绪源、拒绝设置超时、关闭异常、读取 panic 载荷、延迟握手和取消回调。一侧关闭异常时，转发器继续释放另一侧。Windows 隔离构建另通过 65 项定向单元测试、9 项公开 API 和模块层级检查，以及全目标全特性 Clippy。[故障回归](../tests/relay_faults.rs) · [转发关闭](../src/common/stream.rs) · [取消回调](../src/signal/cancel.rs)

主工程和 fuzz 保留 Fastun 0.2.0，更新 flate2 至 1.2.0、proc-macro2 至 1.0.113、syn 至 3.0.11。Cargo 1.95 检查五份锁文件时没有其他兼容更新。OSV 对其中 158 个不同的仓库依赖版本未返回已知安全公告。[主锁文件](../Cargo.lock) · [fuzz 锁文件](../fuzz/Cargo.lock)

Windows Release 驱动 `30458159` 使用 Rust 1.100.1 和默认特性构建。620 份构建输入均与通过定向验收的隔离副本一致，输入清单 SHA-256 为 `685ca87ca81cdb2cb7ca98e9b90bd42d1e10910a0bf5986333cf3f55dc7c6fec`。

五方 TCP 对照完成十轮，校验 62.5 GiB。单路下载中位数为 932.75 MiB/s，双向为 769.10 MiB/s，低于 Concord 的 871.30 和 mihomo 的 970.25。八路合计为 3,925.20 MiB/s，旧 Corduit 为 4,768.32 MiB/s，逐一去除任一配对轮后仍然落后。RTT P99 中位数为 133.25 µs，最慢正常停机用时 292.323 ms。50 次测量均观察到编译工具，26 次观察到 QEMU。[十轮记录和逐轮复算](Performance.md#回调隔离与依赖更新后的五方复测)

五轮恢复测试校验了 800 次重连和 200 次半关闭回包。Corduit 的重连回显中位数为 528.95 µs，Concord 和 mihomo 分别为 584.65 和 1,895.20 µs。Corduit 最慢重置为 495.00 µs，高于 Concord 的 179.30 和 mihomo 的 220.80 µs。Shadowsocks 2017 首批完成六次测量，随后 mihomo 启动时遇到 UDP 端口占用。脚本选取端口时已加入 TCP 与 UDP 的可用性检查。[恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-recovery.txt) · [中断批次](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-ss-interrupted.txt)

### Windows 集成版 `3C28D67D`

五份代理在十轮 TCP 测量中共传输并校验 62.5 GiB。Corduit 四项吞吐对 Concord 各赢八轮。八路中位数为 4,863.50 MiB/s，Concord 和 mihomo 分别为 4,666.70 和 3,287.20 MiB/s。双向中位数比 mihomo 低 1.79%。计入第 10 轮耗时 1.070 秒的双向传输，双向合计速率比 Concord 低 0.28%。RTT P99 中位数为 139.20 µs，对 Concord 只赢四轮。50 次测量均观察到 QEMU 和编译工具。[完整记录及逐轮复算](Performance.md#短消息与套接字通知集成版的五方复测)

五轮恢复测试中，800 次重连和 200 次半关闭后的回包均通过校验。Corduit 的重连回显中位数为 612.00 µs，最慢重置为 688.50 µs，Concord 最慢重置为 678.70 µs。所有边界采样均观察到 QEMU。[恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-recovery.txt)

### Windows 上的历史转发测量

`b0fa3a8` 与 Concord `v0.1.1+3` 在 Windows x64 上完成了 [64 次测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-owned.txt)。Corduit 的 TCP 下载和全双工吞吐中位数分别高 28.55% 和 16.21%，上传低 3.41%，八路下载低 1.62%，其中八路下载各赢四轮。TCP 代理 CPU 八轮均较低，中位数为 687.60 对 912.80 ms/GiB。UDP 吞吐中位数为每秒 31,065.50 对 29,898.80 次请求。脚本建连回显 P50 中位数为 474.50 对 1,142.90 µs。默认特性的 IPv4 回环测试不经过 QUIC、Linux `splice` 或系统 TUN。[配对差范围](Performance.md#转发缓冲区调整后的回环对照)

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-owned.txt --rounds 8 --require-routes
```

两项 [Windows TCP 实验](Performance.md#两项未采用的-windows-tcp-调整)各完成 12 轮对照。缩短转发批次后，八路下载只赢了五轮。回环接收缓冲区增至 1 MiB 后，单路下载中位数提高 66.61%，但八路下载只赢了一轮，且每轮代理 CPU 时间均增加。两项调整均已移除。

套接字初始化修复后，`18ac269` 与 Concord `v0.1.1+3` 在 Windows x64 的 IPv4 回环上完成了 [64 次测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-network.txt)。UDP 吞吐中位数为每秒 30,716.70 对 29,340.25 次请求。TCP 全双工八轮均较快，八路下载有六轮较慢，中位数为 4,316.70 对 6,098.05 MiB/s。脚本建连回显 P50 中位数为 457.05 对 1,092.40 µs。第六轮 Corduit 原生规则 P99 达到 14,767.0 µs，原始计时无法定位延迟来源。[中位数与配对差范围](Performance.md#网络初始化修复后的回环对照)

另行诊断时，给[对照脚本](../scripts/compare-relay.ps1)传入 `-RouteRules -TraceStages`，可查看总耗时位于 P99 和最大值的两条连接各自的 TCP 建连、SOCKS5 方法协商、CONNECT 请求至应答、回显与关闭耗时。`-ConcordOnly -TraceStages` 记录八路下载从同一起点到各路完成的时间。单位均为纳秒。额外计时会影响测量，脚本将诊断与 `-Record` 分开执行。

[UDP 复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-grouped-udp.txt)使用同一份驱动对照 `d46d1f6`、`dce417a` 和 Concord `v0.1.1+3`，六种顺序各运行两次。吞吐中位数分别为每秒 31,467.70、27,812.60 和 29,921.50 次请求。共享读取线程版 12 轮均快于原版，11 轮快于 Concord。批次 P99 中位数分别为 334.45、379.80 和 363.95 µs。代理 CPU 时间中位数从每轮 204 增至 218.5 ms，低于 Concord 的 328.5 ms。结果仅覆盖 Windows x64 的 IPv4 回环直连。

复测时，给[对照脚本](../scripts/compare-relay.ps1)指定 `-Driver` 和 `-Assets`，再传入 `-Socks5Udp -UdpBaseline <previous.exe> -ConcordVersion 0.1.1+3 -Rounds 12`。将输出保存为 ASCII 文本，用 `python scripts/summarize_relay.py <log> --udp-baseline` 校验。[中位数与配对差](Performance.md#direct-udp-共享读取线程复测)

`dce417a` 分别对照 Concord `v0.1.1+3` 和 `v0.1.0+3`，每版各测八轮 TCP、UDP 和四种路由组合。[Windows x64 原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-policies.txt)包含程序摘要和 128 次测量。复测时给[对照脚本](../scripts/compare-relay.ps1)传入 `-ConcordVersion 0.1.1+3 -Rounds 8 -Record -RouteRules`，将结果保存为 ASCII 文本。用 `python scripts/summarize_relay.py <log> --require-routes` 核验每轮数据并计算中位数和配对差。

对照 `v0.1.1+3` 时，Corduit 和 Concord 使用原生 `IP-CIDR` 的建连回显 P50 中位数分别为 440.75 和 439.55 µs。改用等价的[整数 Wasm 与 QuickJS 规则](../benches/relay/Code/rules.rs)后，分别为 436.70 和 1,054.60 µs。每次先验证拒绝 `127.0.0.2`，再向 `127.0.0.1` 预热 32 次、计时 256 次。结果包含 TCP 建连、SOCKS5 协商和单字节回显，只适用于这条地址规则，无法推断 JSON 条件、配置转换或解释器本身的性能。

Corduit 单路 TCP 下载八轮均较快，中位数为 1,358.15 对 1,126.50 MiB/s。八路下载中位数较低，为 5,364.25 对 6,165.80 MiB/s。UDP 吞吐八轮均较低，中位数为每秒 26,993.45 对 30,179.25 次请求。每轮代理 CPU 为 196 对 336 ms，工作集为 11.29 对 19.08 MiB。[完整对照表](Performance.md#http-规则和动态-dns-构建与-concord-对照)

对照 `v0.1.0+3` 时，脚本建连回显 P50 中位数为 448.40 对 1,059.25 µs。记录保留了 Corduit 原生规则的两次高延迟。对照 `v0.1.1+3` 第四轮的 P99 为 1,838.6 µs，对照 `v0.1.0+3` 第五轮为 16,090.1 µs。现有数据无法确定原因。

执行 `cargo bench --locked --bench relay -- --socks5-udp` 运行 [UDP 基准](../benches/relay/Code/udp.rs)。每批 8 份请求、16 份应答，按批交替访问两个目标，逐份校验回复。[最初五轮测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-24-socks5-udp.txt)使用较早的构建。

[配对记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-24-socks5-udp-paired.txt)覆盖 Corduit 0.4.9 的两个构建，各与 Concord v0.1.0+3 对测 12 轮。每轮交替启动顺序，每个进程预热 32 批、计时 512 批。第二组中，Corduit 与 Concord 的整批 P99 中位数分别为 320.35 和 370.55 µs，计时结束工作集分别为 11.21 和 18.71 MiB。吞吐配对差区间跨零。测试仅覆盖 IPv4 回环直连。批次耗时包含校验，内存样本无法反映峰值。[统计方法和结果](Performance.md#socks5-udp-配对测量)

在 Windows 上复测时，向[对照脚本](../scripts/compare-relay.ps1)传入 `-Rounds 12 -Socks5Udp`，将 `-Driver` 指向 Release 基准程序，`-Assets` 指向存放指定版本 Concord 可执行文件的目录。实际测量保留了宿主机的脚本执行策略，通过独立进程直接调用驱动。

[TCP 记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-24-socks5-tcp-paired.txt)覆盖 Corduit 0.4.9、Concord v0.1.0+3、mihomo v1.19.35 和 sing-box 1.14.10 各 12 轮，每个内核在各顺位出现三次。每次建立 128 条隧道，校验 1.25 GiB 数据，再在另一条已建隧道上计时 512 次单字节回显。Corduit 与 Concord 的代理 CPU 时间分别为 618.80 和 824.80 ms/GiB。Corduit 四项吞吐中位数均较低，吞吐和 RTT 配对差区间均跨零。复测 TCP 时去掉 `-Socks5Udp`，备齐三个发布文件。[完整对照表](Performance.md#049-的十二轮-tcp-对照)

`f13b8e2` 与 Concord `v0.1.0+3`、`v0.1.1+3` 交替运行的 64 次 TCP 和 UDP 测量全部完成。对照 `v0.1.1+3`，两者的 TCP 下载中位数为 1,099.65 和 880.65 MiB/s，代理 CPU 为 687.60 和 912.40 ms/GiB。UDP 吞吐为每秒 27,071.75 和 29,028.80 次请求，工作集为 11.23 和 19.15 MiB。这四项差异在与新版配对的八轮中方向一致。结果覆盖 IPv4 回环直连。复测时传入 `-ConcordVersion 0.1.1+3 -Rounds 8`，加 `-ConcordOnly` 测 TCP，加 `-Socks5Udp` 测 UDP。[原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-concord-paired.txt) · [脚本](../scripts/compare-relay.ps1)

[四内核 TCP 复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-four-tcp.txt)沿用 `b0fa3a8` 驱动，在 Windows IPv4 回环完成 32 次测量，校验 40 GiB。Corduit 代理 CPU 八轮均低于 Concord `v0.1.1+3`，中位数分别为 694.00 和 874.80 ms/GiB。八路下载各赢四轮，Corduit 中位数低 10.85%。mihomo 的全双工吞吐八轮均高于 Corduit，sing-box 的代理 CPU 中位数最低。用 `python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-four-tcp.txt --four-tcp` 核对顺位并复算[中位数和胜场](Performance.md#四内核八轮-tcp-复测)。

[新一批 32 次测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-four-tcp-c306efd.txt)使用 Corduit `c306efd`、同版 Concord、mihomo `v1.19.36` 和 sing-box `1.14.11`。相对 Concord，代理 CPU 中位数低 23.81%，上传吞吐低 24.02%，RTT P99 高 6.06%。八路下载中位数高 19.78%，第八轮降到 1,395.60 MiB/s。两批测量的上传和八路下载结果方向相反。该 TCP 负载不经过 QUIC。[十项指标和复测命令](Performance.md#c306efd-与新版对端的-tcp-对照)

[配对复测](Performance.md#c306efd-与-concord-的配对复测)沿用相同的两个程序，交替运行八轮。八路下载中位数比 Concord 低 5.74%，TCP 代理 CPU 每轮都较低。UDP 每秒完成 30,908.30 对 29,961.40 次请求，每轮代理 CPU 为 187.50 对 320.50 ms。脚本规则下的 P50 为 473.80 对 1,161.65 µs，包含整个 SOCKS5 建连和回显过程。[原始测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-paired-c306efd.txt)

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

五项[隔离 Tailnet 用例](../src/engine/outbound/tailscale/tests/mesh_tests.rs)均在 Windows 上通过，覆盖 TCP 半关闭、UDP 来源身份、多回包和撤销现有流量的权限。12 月 28 日检查时，Windows 的 Tailscale 服务正在运行，网卡已启用。后端报告 `NoState`，没有分配 Tailnet 地址，网卡上的三条 IPv4 路由均在链路本地范围 `169.254.0.0/16` 内。Wintun 与系统 Tailscale 并用的实测仍需管理员权限、已连接的后端和获授权的 Tailnet 对端。[Apple Packet Tunnel](Apple-Packet-Tunnel.zh-CN.md) 的实际运行及按应用分流仍需在符合条件的设备上使用签名构建验证。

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

在 Ubuntu 24.04.5 x86_64、Linux 6.8.0-155 上，`global_capture_and_teardown` 在 TUN 运行期间通过 veth 向另一个网络命名空间发送 LocalSend 发现报文，并验证 TCP 53317 的双向传输。测试核对表 52 的双栈 Tailnet 路由在启动、启动失败回滚及停止后仍在。普通 TCP、DNS 和默认 Fake-IP 地址池仍进入 TUN。两项 UID 标记特权测试同样通过。[Linux 测试](../tests/linux_tun.rs) · [CI 调用](../.github/workflows/ci.yml)

Android 全特性交叉检查覆盖 arm64、armv7、x86_64 和 i686。独立运行时测试使用内核为 6.6.50 的 x86_64 Android 15 模拟器，通过了 `ebpf::rooted_tun_forwards_host_routed_dns_and_stops`。该测试用宿主添加的路由验证了 fastun 双栈 DNS 转发，并确认停止内核后接口已移除。同一内核加载了 BPF 程序并通过策略路由校验，随后以 `EPERM` 拒绝 `BPF_LINK_CREATE`。Android 的 UID 接管仍需在允许挂载的设备上验证。[Android CI 矩阵](../.github/workflows/ci.yml)

**Windows** 启动 Wintun 后，通过 `api::get_windows_route_manager()` 获取当前路由管理器并调用 `guard_applications(&paths)`。立即释放管理器的读锁，保留返回的 [WFP 句柄](../src/netstack/wfp.rs)。宿主可传入 1 至 256 个可执行文件的绝对路径，不能包含内核进程本身。WFP 阻止指定程序通过其他下一跳接口建立非回环连接，也会阻止走物理接口的排除路由。下一跳仍由路由表决定。系统 DNS 等独立服务代发的连接需要单独配置策略。

如需在撤销路由时继续拦截，应保留句柄至清理结束。释放句柄、进程退出或基础筛选引擎重启都会清除动态策略。服务重启或更换适配器后需重新安装。

Wintun 通过 IP Helper 配置，需要 Windows 10 内部版本 18362 起提供的接口 DNS API。运行时按接口 LUID、目标前缀和下一跳记录路由。正常停止时只移除自行添加的地址，并逐项核对 MTU、接口跃点数和静态 IPv4 DNS，保留外部修改。清理失败时先重试停止。Windows 不支持对属性完全相同的重建路由进行原子比较和删除，应协调其他路由管理器，进程崩溃后复查适配器。

特权测试覆盖 BFE 会话隔离和临时 Wintun 流量。宿主有可用局域网路由时，Wintun 用例先用 Winsock 建立 LocalSend 的缓存路径，再验证配置路由后的实际组播出口。回环与双栈流量由独立程序验证。用例也核对 DNS、接口设置和自建路由的恢复。两项测试已在提权的 Windows Server 2025（内部版本 26100）来宾机通过。[BFE 测试](../src/netstack/wfp/tests.rs) · [Wintun 测试](../src/netstack/windows_route/adapter/integration.rs)

Windows 当前入口使用系统 WFP 与 Wintun。签名原生 BPF 驱动属于独立部署路径，需要专用构建、签名和设备验收。[eBPF for Windows 原生编译说明](https://github.com/microsoft/ebpf-for-windows/blob/main/docs/NativeCodeGeneration.md)

## ArcadiaPlus 联调

当前 ArcadiaPlus 的 `rust/Cargo.toml` 通过 `../../Corduit` 使用 0.5.2 源码。以下 Windows 命令在 ArcadiaPlus 根目录执行，要求相邻的两个仓库和已初始化的 Flutter 工作区。设置 `SING_BOX` 为已验证的官方可执行文件路径。公网测速合计传输 20 MiB 测速载荷。

```powershell
python scripts/check_engine_dependencies.py
cargo build --locked --manifest-path rust/Cargo.toml
$lib = (Resolve-Path rust/target/debug/rust_lib_arcadiaplus.dll).Path
flutter test --no-pub "--dart-define=ARCADIA_SPEED_LIBRARY=$lib" "--dart-define=ARCADIA_SING_BOX=$env:SING_BOX" test/core_speed_live_test.dart
```

首页通过 Flutter Rust Bridge 调用两条测速路径。测试只启用 SOCKS 入站，兜底规则为 `REJECT`。先在 TLS 握手期间取消，再分别核对直连和指定代理的结果，HTTP 代理分别收到 0 和 1 次 CONNECT。两次均核对出口 IP、运营商、用户城市和测速节点城市，公开记录省略出口身份。[早期公网低速样本、复测和产物摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-hosts.txt)

[接入原生 Tsubasa](../benches/records/2026-12-30-recovery/windows-hot15-arcadia.txt)和[修复 TCP 半关闭](../benches/records/2026-12-30-recovery/windows-hot24-arcadia.txt)后的两轮 Windows 测试中，默认及全特性 DLL 各通过 65 项 Rust 测试、忽略 5 项，各通过 57 项 Flutter 原生联调和 1 项独立的打包 Wasm 校验。两版均通过了合成订阅探针与 Tsubasa 多跳配置的原生校验。Flutter 全套测试通过 768 项、跳过 14 项，静态分析通过。另行串行复测全部八种版本和布局组合。协议目录在 320、360、412 和 960 逻辑像素宽度下均按内核版本控制 Tsubasa 的可见性，0.5.2 显示，0.5.1 隐藏。

[首次公网测速](../benches/records/2026-12-30-recovery/windows-hot15-speed.txt)和[修复后复测](../benches/records/2026-12-30-recovery/windows-hot24-speed.txt)在使用系统 DNS 时均失败。直连建连超时，代理在 CONNECT 后的 TLS 阶段失败。临时使用 AliDNS DoH 和 IPv4 后，RPC 与两版 DLL 均完成两路测速，每路下载 8 MiB、上传 2 MiB。复测时 RPC 直连命中伦敦，代理命中香港，Flutter 默认版顺序相反，全特性版两路均命中伦敦。每对直连和代理请求分别产生 0 次和 1 次 CONNECT。机房与出口可能随测试变化。

[Android Debug APK](../benches/records/2026-12-30-recovery/android-hot19-packaging.txt) 通过 v2 验签和 ARMv7、ARM64、x86_64 的导出检查。两种 64 位 ABI 的 19 个原生库均满足 16 KiB 对齐。使用 `zipalign -P 16 4` 重排增量构建产物并以同一调试证书重签后，移除 97,876,944 字节的空隙，APK 为 389,547,869 字节。1,302 个条目的名称、压缩方式、解压长度和 SHA-256 全部一致。该差值只反映文件大小。

[API 35 首轮测试](../benches/records/2026-12-30-recovery/android-hot15-initial.txt)保留了 Fake-IP 租约，15 次 CONNECT 均收到回显。关闭 Wi-Fi 后，首个未绑定接口的 UDP 套接字连接 `224.0.0.167:53317` 时返回 `ENETUNREACH`，五个发现目标的计数均为零。VPN 表已排除组播，当轮未采集底层默认路由，无法确定失败原因。

[增量包复测](../benches/records/2026-12-30-recovery/android-hot15-no-underlay.txt)和[重新对齐的 APK](../benches/records/2026-12-30-recovery/android-hot19-no-underlay.txt) 各完成了 15 次本地 CONNECT。关闭 Wi-Fi 后，Android 报告无默认网络，只有 `lo` 和 `tun0` 持有 IPv4 地址。等待 45 秒后，`eth0` 仍无默认路由。两轮均未继续验证发现报文和 VPN 释放。本地测试代理使用 ADB 反向映射，移动数据不可用时仍可连接。

[随后两次冷启动](../benches/records/2026-12-30-recovery/android-radio-initial.txt)均在安装 VPN 应用前预检移动网络。一台模拟器在安装前就缺少移动 IPv4 路由。另一台切换到移动网络 101，VPN 网络编号保持为 102，但 ADB 在发现探测期间离线。两轮均未完成移动接口的组播发送及停机检查。

[后续冷启动](../benches/records/2026-12-30-recovery/android-radio-retry.txt)中，Android 报告启动完成时电话服务尚未就绪，该轮在安装 APK 前中止。另一台模拟器上的[增量包](../benches/records/2026-12-30-recovery/android-hot15-arcadia.txt)在切网前后保持 VPN 网络 103 和同一 Fake-IP 租约。15 次 CONNECT 均收到完整回显，`wlan0` 和 `eth0` 各发出 10 个发现标记。VPN 释放后单独演练 LocalSend，1,048,579 字节源文件从 MediaStore 仅回读 36 字节，未开始传输。

[重新对齐的 APK 复测](../benches/records/2026-12-30-recovery/android-hot19-arcadia.txt)在安装前等待电话服务、SIM 和两个底层网络就绪。[路由快照](../benches/records/2026-12-30-recovery/android-hot19-routes.txt)确认默认网络从 Wi-Fi 102 切到移动网络 101，VPN 保持 103，租约仍为 `198.18.221.92`。15 次 CONNECT 全部回显，两个接口各发出 10 个发现标记。停机后确认 VPN 释放、探针卸载、计数链和 ADB 映射清理完成。[停机后的独立演练](../benches/records/2026-12-30-recovery/android-hot19-rehearsal.txt)从 MediaStore 完整回读了源文件，界面探针等待 Edit 超时，未开始传输。

开启严格 DNS 后，[增量包](../benches/records/2026-12-30-recovery/android-hot15-strict.txt)和[重新对齐的 APK](../benches/records/2026-12-30-recovery/android-hot19-strict.txt) 在 DoT 上游不可用时各返回 8 次静态记录和 8 次 `SERVFAIL`。VPN 外未检测到发往 53 端口的 TCP 或 UDP 流量。宿主收到全部 4 个 IPv4 对照标记，853 端口零命中。每轮分别从 `wlan0` 和 `eth0` 发出 10 个 IPv4 发现标记，停机后确认 VPN 释放、计数链和 ADB 反向映射清理完成。

[双模拟器 LocalSend 首轮测试](../benches/records/2026-12-30-recovery/android-twin1-initial.txt)在读取设备别名时中断。Windows 报告可用提交内存不足，模拟器分配 Vulkan 颜色缓冲区失败。[第二轮](../benches/records/2026-12-30-recovery/android-twin2-initial.txt)两端均显示接收页，但 `uiautomator dump` 未能读取界面树。两轮均未进入对端选择和文件传输阶段。

[第三轮](../benches/records/2026-12-30-recovery/android-twin3-initial.txt)在一端使用重新对齐的 APK 和普通 VPN 配置。[两端 LocalSend 日志](../benches/records/2026-12-30-recovery/android-twin3-discovery.txt)均记录对端别名、IPv4 和链路本地 IPv6 地址，以及 53317 端口的 HTTPS 注册请求。发送端收到 Android 分享请求后仍停留在接收页。此轮计数包含设备发现流量，未完成文件选择。

随后两轮对照均关闭 VPN。[第一轮](../benches/records/2026-12-30-recovery/android-twin5-initial.txt)在读取 Android 文件选择器时超时。[第二轮](../benches/records/2026-12-30-recovery/android-twin6-initial.txt)通过了正向传输校验，回读反向文件时 ADB 断开。重连后，[每份文件分 65 块回读](../benches/records/2026-12-30-recovery/android-twin6-readback.txt)，每块最多 16 KiB，均与原件逐字节一致。该轮缺少完整的回程流量计数，未计入成功样本。

[严格 DNS 首轮](../benches/records/2026-12-30-recovery/android-twin9-initial.txt)在 VPN 启动前中止。在 480 × 1040 屏幕上，[开关所在行的中心点](../benches/records/2026-12-30-recovery/android-twin9-settings.txt)与底部导航栏的「配置」按钮重叠。驱动现会先滚动页面避开导航栏，连接前再核对保存的设置。

[HarmonyOS ARM64 未签名 HAP](../benches/records/2026-12-30-recovery/ohos-hot15-arm64.txt) 包含两个原生库和 339 个 Flutter 资源。Windows 宿主上的 Flutter-OHOS 静态分析通过，专项测试通过 189 项、跳过 1 项。产物检查覆盖 VPN 扩展、测速指令、桥接导出和 QuickJS Wasm 许可。使用同一 SDK 剥离符号后，[待打包与包内桥接库](../benches/records/2026-12-30-recovery/ohos-hot15-bridge.txt)的完整 ELF 摘要一致。验证程序识别出副本中 `.rodata` 的单字节改动。HarmonyOS 设备授权、系统证书访问和 VPN 实际转发仍待真机验收。

### 早期联调构建

12 月 30 日使用 Rust 1.97.0 分别构建 [Windows 默认和全特性 DLL](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bridge-native.txt)。两版各通过 65 项 Rust 测试、忽略 5 项，并各通过 56 项加载实际 DLL 和策略 Wasm 的 Flutter 原生联调。全特性 Clippy、[依赖校验、格式与 111 项脚本测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia-native.txt)均通过。

[实际路径复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia-routes.txt)将协议测试的版本条件改为 0.5.1 及以上。每版 DLL 各通过 56 项联调和 1 项独立的打包 Wasm 校验。三个源站分别占用不同端口，在回复前读取实时连接。使用静态映射的域名先经过 Shadowsocks 2022，热重载后经过 Snell 6。数字回环地址只产生 `front/DIRECT`，单凭该地址的 HTTP 成功响应无法证明请求经过代理。独立 Flutter 全套测试通过 761 项、跳过 14 项，静态分析未发现问题。

[Android Debug APK](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/android-052-arcadia.txt) 的签名以及 ARMv7、ARM64、x86_64 三种 ABI 的导出校验通过，两种 64 位 ABI 的 19 个库均满足 16 KiB 对齐。API 35 x86_64 模拟器上的独立应用 UID 验证了 15 次 CONNECT 回显。关闭 Wi-Fi 后，首次重新解析前即可使用原有 Fake-IP。VPN 网络编号保持不变，停机后释放。20 个 IPv4 发现标记全部从 `wlan0` 或 `eth0` 发出，`tun+` 零命中。IPv6 mDNS 只检查排除路由，未验证物理设备收到报文。

在全新模拟器上，使用同一 APK 从设置页[开启严格 DNS](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/android-052-strict.txt)，唯一的 DoT 上游故意不可用。通过 TCP 和 UDP 向 `10.0.2.2` 与 `fd00::53` 各查询两轮，共收到 8 次静态记录和 8 次 `SERVFAIL`。探测期间，`tun+` 外的 IPv4 和 IPv6 发往 53 端口的报文均为零。宿主收到全部 4 个 IPv4 对照标记，TCP 和 UDP 853 均为零。关闭 Wi-Fi 前后，VPN 保留双栈默认路由，仅排除组播与受限广播。20 个 IPv4 发现标记全部走 VPN 外接口。脚本确认停机释放了 VPN，并清理了计数链和 ADB 反向映射。

[公网复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-native.txt)在两版 DLL 和 Corduit RPC 上各保留了两组结果。系统 DNS 下直连 TCP 超时，代理在 CONNECT 后的 TLS 阶段失败。给上面的 Flutter 命令增加 `--dart-define=ARCADIA_SPEED_ALIDNS_IPV4=true`，仅在临时配置使用 AliDNS 加密解析和 IPv4 出口。两版 DLL 均通过两路 HTTPS 测速，代理仅监听 IPv6 `::1`。默认版的直连和代理分别命中伦敦和香港，全特性版顺序相反。机房不同，速率差不能代表代理开销。此前的 [`ack` 桥接测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bridge-ack.txt)和[公网记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-speed-ack.txt)单独保留。

在[较早的 ARM64 构建](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia-ack-ohos.txt)之后，[加入鸿蒙系统证书的首版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia-native-ohos.txt)暴露了 `pmull` 编译条件警告。[修订后的未签名 HAP](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia-arm-ohos.txt)使用 Rust 1.97.0 和 Flutter `3.41.10-ohos-1.0.0`，Rust 构建无警告，静态分析、151 项测试和两项产物校验通过。包大小为 159,751,241 字节，SHA-256 为 `8a1fd5c3c33985efcc9c8b44a8340f4d6fd4fcee4906e45c73493790a52c5cd7`。两个包内原生库均包含 `/etc/security/certificates`。`hdc` 未检测到设备，签名安装、系统证书实际读取、VPN 授权、套接字保护与网络切换仍需真机验证。

[ArcadiaPlus 验收记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-arcadia.txt)包含 Flutter 全量测试 761 项通过、14 项跳过，Rust 默认特性 65 项通过、5 项忽略，56 项原生联调用例全部通过。公网直连在一次联合运行中约 45 秒后失败，同一 DLL 单独复测两条路径均成功。HarmonyOS 分支的 Flutter 3.41.10 与 Dart 3.11.5 通过静态分析和 151 项定向测试，生成了 ARM64 未签名 HAP。校验覆盖 339 项 Flutter 资源、VPN 扩展、两端测速命令、Rust 导出和 QuickJS Wasm 许可。`hdc` 未检测到设备。

构建策略模块后可另行验证规则导入、路由持久化、IPv4 和固定到 `::1` 的 IPv6 代理。环境变量让需要真实动态库的 Windows 用例参与运行。

```powershell
$wasm = (Resolve-Path ../Corduit/scripts/profile-policy/target/wasm32-unknown-unknown/release/corduit_profile_policy.wasm).Path
$env:FRB_DART_LOAD_EXTERNAL_LIBRARY_NATIVE_LIB_DIR = Split-Path $lib
flutter test --no-pub -j 1 "--dart-define=RULESET_NATIVE_LIBRARY=$lib" "--dart-define=PROFILE_POLICY_WASM=$wasm" test/configured_proxy_engine_test.dart test/routing_mode_persistence_test.dart test/ordered_routes_test.dart test/profile_import_test.dart test/profile_download_test.dart
flutter test --no-pub -j 1 "--dart-define=RULESET_NATIVE_LIBRARY=$lib" "--dart-define=PROFILE_POLICY_WASM=$wasm" --plain-name 'packaged WASM policy and native transport validation' test/profile_resources_test.dart
```

附加 `--dart-define=PROFILE_POLICY_MRS_DIR=PATH` 并指定快照根目录，可通过测试 HTTP 客户端向缓存服务提供真实文件，再由原生库校验完整配置。

节点样本覆盖 SS、VMess WebSocket、VLESS gRPC、Trojan WebSocket、带认证的 IPv6 SOCKS5 和 Hysteria2。各链接单独导入后，再组合为明文和 Base64 列表。测试核对必需节点、组成员顺序、最终路由和原生校验结果。这八份样本只代表所列参数组合，无法据此推算线上订阅成功率。

## 设备验收

| 项目 | 需保留的证据 |
| --- | --- |
| 鸿蒙文件授权 | 签名包标识、系统版本、选择器取消、UTF-8 导入、超限文件拒绝、重启后读取本地副本。 |
| 订阅刷新 | HTTP 状态、内容类型、字节数、更新失败后原配置是否保留。移除凭据、查询参数和配置正文。 |
| WebDAV 冲突 | 创建私有测试资源，第二个客户端修改后，第一个客户端以旧版本提交应收到 HTTP 412。 |
| 系统流量接管 | 比对启动前和退出后的路由表。切网时检查双栈、DNS 和长连接，并检查启动失败后的清理。 |
| 性能 | 在同一设备记录 MTU、传输协议、并发数、包长、丢包、吞吐、延迟分位数及 CPU 开销。分别报告回环和真实 TUN 结果。 |
