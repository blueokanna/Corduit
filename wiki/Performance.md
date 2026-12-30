# 性能与空闲开销

下列测试分别测量规则集加载、MMDB 共享读取、MASQUE HTTP/3 数据报往返延迟、WireGuard UDP 往返延迟与 TCP 吞吐量、SOCKS5 直连转发、用户态 TCP/IP 协议栈和 TUN DNS 处理。比较结果时应使用相同的驱动、负载、计时区间与进程边界。

Windows 的 SOCKS5 DIRECT 测量在 IPv4 回环上运行，经过 Winsock。表中的私有提交和工作集统计代理进程。[12 月 29 日五方对照](#12-月-29-日-windows-五方对照) · [后续构建复测](#windows-五方第二次复测) · [Linux TUN](#12-月-29-日-linux-真-tun-复测) · [Windows Wintun](#windows-server-2025-来宾) · [恢复与半关闭](#windows-direct-连接恢复和半关闭) · [当前转发结构](#当前转发与调度结构)

## 持续负载下的 TUN 与 DIRECT

用 `cargo bench --locked --bench relay --no-run` 构建驱动。使用 Cargo 输出的同一个可执行文件分别运行 `--mixed-direct raw 15`、`--mixed-direct socks 15` 和 `--mixed-direct tun 15`。每组同时进行四路完整性校验的持续下载、在已建立连接上的单字节 TCP 回显，以及周期 DNS 查询。输出包括 P99、失败数、起始连接与首字节耗时和 CPU。源端 TCP 重传用 Linux `TCP_INFO` 的段数或 Windows `SIO_TCP_INFO` 的字节数。`harness_cpu_ms` 覆盖驱动与源端，`proxy_cpu_ms` 覆盖独立代理进程。TUN 模式使用独立适配器和 `198.19.91.0/24`，要求测试主机上该前缀空闲，并具备 Windows 管理员权限或 Linux `CAP_NET_ADMIN`。

Windows 的 `get_windows_tun_io_stats` 约每秒发布一次入口队列满、出口容量拒绝、Wintun 发送环满、驱动提交包数和两端队列峰值。`sample` 标识区间，`elapsed_ms` 是实际采样间隔。`totals` 从会话启动累计，`interval` 记录本次增量，深度和峰值以包为单位。`driver_sent` 在 `WintunSendPacket` 完成后计数，栈侧 `packets_sent` 统计提交给设备队列的包。TUN 压测还输出 SolidTCP 重传、TCP DNS 槽耗尽、UDP 会话接纳以及回环建连和 SOCKS5 协商的累计耗时。[混合负载驱动](../benches/relay/Code/mixed.rs)

用 `compare-relay.ps1 -FreshTransfers` 在独立连接上测上传、下载和全双工。默认负载复用同一条连接。两组均在其他连接上测八路下载，吞吐计时从建连后开始。`--tcp-backpressure` 检查慢接收端积压时的反向数据与半关闭。Windows 诊断程序另用 `cargo bench --locked --bench relay --features relay-diagnostics --no-run` 构建。`-TcpPair -TraceStages` 只给候选代理设置 `CORDUIT_RELAY_IO_STATS=1`，代理退出时报告待写数据排空耗时、读写调用、成功写入字节和大缓冲借用失败数。就绪延迟从用户态观察到套接字就绪开始，记录到对应方向开始转发的时间。默认编译省去诊断代码及每个方向的积压起始时间字段。[对照脚本](../scripts/compare-relay.ps1)

`--udp-rule-churn` 在原生 `IP-CIDR` 规则下轮换八个目的端和客户端会话，校验回包地址、载荷及源端会话隔离。SOCKS5 控制连接关闭时，取消信号会唤醒对应的 DIRECT UDP 读线程，使旧映射尽快释放该出站的会话槽。`cargo test --locked --test tun_dns_pressure -- --nocapture` 占满四个代理 DoH 槽、64 个队列项和 16 个 TCP DNS 流槽，分别记录 Fake-IP A 和静态 AAAA 的空闲及满载 P99，并检查超额请求、SERVFAIL 响应唯一性、ECS 清理和无直连回退。[DNS 压测](../tests/tun_dns_pressure.rs)

### 0.5.2 双栈与应用分流复测

以下数据保留中位数、合计吞吐以及低值。`routing` 是应用分流与 DERP 注册修订版，`hosts` 另含局域网和 IPv6 节点拨号修订。两版均使用 Courierust 1.1.4，基线为 `6a6464f`。这两个构建的诊断开关在运行时关闭，早于将诊断移至独立编译特性的改动。两次均在 Windows 11 x64、i7-11850H 上运行，代理和驱动的处理器掩码为 255、65280。每版 TCP 独立及复用各八对，交替启动，全部正常退出。TCP、UDP 与本地 DNS 的启动及结束采样均未观察到脚本列出的编译工具或 QEMU。采样无法排除中途或其他进程的影响。[routing 全部记录](https://github.com/blueokanna/Corduit/tree/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing) · [hosts 全部记录](https://github.com/blueokanna/Corduit/tree/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts)

第三次用[默认特性构建](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-default/environment.txt)重复相同对照。`default` 已从转发循环移除诊断计时，早于非 QUIC 分支的 Clippy 修订及测速和 DERP 的拨号取消改动。32 个 TCP 代理进程均正常退出。独立连接第 3 轮[基线退出采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-default/tcp-fresh-processes.csv)出现 Cargo 和两个 rustc，其余 TCP、UDP 和本地 DNS 边界未发现编译工具或 QEMU。

第四次使用[并发拨号构建 race](https://github.com/blueokanna/Corduit/tree/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-race)。独立连接 16 次中有 14 次在起止采样发现编译工具。复用连接 16 次均发现编译工具，其中 11 次同时有 QEMU。UDP 的 18 次均有 QEMU，其中 15 次有编译工具。DNS 的 36 次边界采样均有两类进程。32 个 TCP 代理进程正常退出。独立连接上传、下载、全双工、八路下载合计吞吐相对基线变化为 +110.99%、+2.03%、+41.99%、+23.06%，复用为 +18.80%、+30.80%、+4.78%、−20.46%。并发负载严重影响测量，这组数据单列，无法据此判断优化幅度。

第五次使用[修正双向丢包恢复的 ack 构建](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack/environment.txt)，早于 TLS 入站和移动端系统证书目录调整。32 个 TCP 进程正常退出。独立连接、复用连接和 UDP 分别有 8/16、13/16 和 5/18 次运行在起止采样发现编译工具。本地 DNS 的 36 次边界采样中 25 次发现编译工具。上述采样均未发现 QEMU。

第六次使用[更新 TLS 入站与系统证书目录的 native 构建](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native/environment.txt)，沿用默认特性。32 个 TCP 进程正常退出。独立连接前四对的八次运行中，七次在起止采样发现编译工具。复用连接的 16 次、UDP 的 18 次和本地 DNS 的 36 次边界采样均未发现编译工具，全部采样均未发现 QEMU。

#### TCP 单流和八路下载

每格为候选 / 同轮基线的中位数。吞吐单位为 MiB/s。128 条连接中，上传和下载各传输 256 MiB，全双工合计 512 MiB，八路下载合计 256 MiB。RTT 栏取各轮 P99 的中位数。

| 构建与连接 | 上传 | 下载 | 全双工 | 八路下载 | RTT P99（µs） |
| --- | ---: | ---: | ---: | ---: | ---: |
| [routing 独立](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/tcp-fresh.txt) | 2,335.75 / 2,146.95 | 1,991.50 / 2,152.20 | 2,184.30 / 2,072.80 | 5,794.00 / 5,532.30 | 111.30 / 106.70 |
| [routing 复用](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/tcp-reused.txt) | 1,710.35 / 2,231.55 | 2,517.15 / 2,307.65 | 2,131.25 / 2,198.85 | 5,627.90 / 5,550.55 | 116.75 / 127.55 |
| [hosts 独立](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts/tcp-fresh.txt) | 1,829.75 / 1,886.40 | 1,594.85 / 1,818.55 | 2,205.70 / 2,106.25 | 5,674.30 / 5,432.25 | 126.95 / 122.50 |
| [hosts 复用](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts/tcp-reused.txt) | 1,695.45 / 2,060.70 | 1,800.60 / 2,014.65 | 1,924.35 / 2,044.80 | 5,347.65 / 5,895.35 | 106.45 / 120.70 |
| [default 独立](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-default/tcp-fresh.txt) | 2,210.40 / 2,147.00 | 1,944.85 / 1,925.40 | 2,200.40 / 2,098.75 | 5,655.55 / 5,661.20 | 117.15 / 123.55 |
| [default 复用](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-default/tcp-reused.txt) | 1,851.15 / 1,550.30 | 2,218.75 / 2,383.95 | 2,067.10 / 2,034.70 | 5,915.70 / 6,295.60 | 121.95 / 124.65 |
| [ack 独立](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack/tcp-fresh.txt) | 2,159.70 / 1,867.95 | 2,124.45 / 1,705.05 | 1,832.10 / 1,627.75 | 5,992.75 / 6,224.60 | 134.60 / 129.50 |
| [ack 复用](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack/tcp-reused.txt) | 2,081.90 / 1,957.50 | 2,211.55 / 2,370.90 | 1,723.85 / 1,653.55 | 5,317.55 / 5,126.60 | 135.70 / 129.80 |
| [native 独立](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native/tcp-fresh.txt) | 2,087.60 / 1,859.05 | 2,075.30 / 2,155.80 | 1,748.90 / 1,985.20 | 5,610.05 / 5,468.90 | 128.30 / 119.75 |
| [native 复用](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native/tcp-reused.txt) | 1,774.40 / 1,658.10 | 2,092.35 / 2,458.40 | 1,940.70 / 2,028.90 | 5,242.30 / 5,587.35 | 131.10 / 125.80 |

用每阶段全部字节除以全部耗时，会放大长停顿的影响。下表的百分比为候选相对同轮基线的合计吞吐变化。最后两栏按配对轮次检查上传，正式结果始终保留八轮。

| 构建与连接 | 上传 | 下载 | 全双工 | 八路下载 | 每次省一对后的上传范围 | 候选先启动 / 后启动的上传胜数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| routing 独立 | −14.50% | −1.01% | +2.20% | +12.22% | −19.63% 至 +4.44% | 2/4，2/4 |
| routing 复用 | −23.94% | +5.15% | −5.21% | +5.45% | −30.14% 至 −17.91% | 1/4，0/4 |
| hosts 独立 | +18.84% | −13.92% | −0.71% | +1.39% | +9.03% 至 +30.97% | 2/4，3/4 |
| hosts 复用 | −22.99% | −27.94% | −11.66% | −9.90% | −27.46% 至 −8.82% | 0/4，3/4 |
| default 独立 | +2.31% | +4.63% | +10.15% | +5.51% | −13.03% 至 +15.84% | 1/4，3/4 |
| default 复用 | +15.84% | −15.10% | −4.77% | −3.02% | +3.41% 至 +21.06% | 2/4，2/4 |
| ack 独立 | +6.35% | +18.08% | −4.96% | −0.38% | −2.91% 至 +19.53% | 1/4，4/4 |
| ack 复用 | +24.28% | −4.08% | +4.08% | +3.78% | +14.10% 至 +34.43% | 2/4，2/4 |
| native 独立 | +7.41% | −5.64% | −0.03% | +6.68% | −0.38% 至 +15.35% | 3/4，1/4 |
| native 复用 | +14.78% | −15.70% | −4.89% | −5.32% | +6.77% 至 +22.90% | 2/4，3/4 |

`hosts` 复用上传第 4 轮只有 755.9 MiB/s，下载第 6 轮只有 501.2 MiB/s。即使分别去掉最不利的一对，上传和下载的合计速率仍低于基线。复用连接负载后私有提交中位数为 3,606,528 / 3,612,672 字节，CPU 为 625.2 / 581.2 ms/GiB。两个构建都有复用上传回退，启动顺序不足以解释全部差异。

`default` 独立连接仅去掉第 3 对后，四项变化依次为 −6.62%、+3.10%、+2.51%、+0.71%。复用上传本次只赢四轮，基线的合计速率也从 `hosts` 的 1,980.99 降到 1,586.29 MiB/s，无法把变化单独归因于移除计时。复用下载合计为 1,855.93 / 2,186.06 MiB/s，逐一省去一对后仍低 1.92% 至 20.64%。独立与复用的 CPU 分别为 544.0 / 550.0 和 575.2 / 537.6 ms/GiB，负载后私有提交分别为 3,614,720 / 3,612,672 和 3,606,528 / 3,612,672 字节。

`ack` 独立连接第 7 轮下载仅 779.87 MiB/s，第 8 轮全双工仅 885.04 MiB/s。复用下载合计为 1,997.47 / 2,082.53 MiB/s，逐一省去一对仍低 1.89% 至 6.22%。独立与复用的 CPU 分别为 581.2 / 606.4 和 637.6 / 650.0 ms/GiB，负载后私有提交分别为 3,592,192 / 3,604,480 和 3,596,288 / 3,592,192 字节。两种连接的 RTT P99 中位数均高于基线。

若仅取 `ack` 双方起止都没观察到编译工具的样本，独立连接剩前四对，四项变化依次为 −6.92%、+120.02%、+13.46%、+3.50%。复用仅剩第 5 对，变化为 −20.53%、−3.27%、+1.72%、+33.92%。筛选后样本很少，上传变化还反向，不足以推断空闲环境下的性能收益。

`native` 复用下载合计为 2,035.01 / 2,413.88 MiB/s，逐一省去一对后仍低 9.81% 至 20.03%。全双工只赢一轮，逐一省去一对仍低 3.03% 至 6.07%。八路下载的同一范围为 −12.28% 至 +0.40%。独立连接只取起止未见编译工具的后四对时，四项变化为 +33.06%、+6.29%、−1.57%、+21.87%，下载变化反向。独立与复用的 CPU 分别为 599.6 / 600.4 和 575.2 / 587.6 ms/GiB，负载后私有提交分别为 3,622,912 / 3,598,336 和 3,608,576 / 3,592,192 字节。两种连接的 RTT P99 均高于基线。

`routing` 单独做了三组各八轮的分段诊断。下表为每次传输中最慢分块读写的中位数，单位为 ms。计时包含阻塞等待和线程调度。候选的积压和通知计数覆盖整次运行，不能归到特定一条连接。

| 诊断组 | 基线上传读 / 写 | 候选上传读 / 写 | 候选下载读 / 写 | 候选阻塞写次数 | 候选最长积压（ms） |
| --- | ---: | ---: | ---: | ---: | ---: |
| [独立，边界均未见构建或虚拟机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/diagnostics/tcp-trace.txt) | 16.042 / 16.151 | 17.299 / 18.019 | 14.719 / 15.451 | 55.5 | 17.519 |
| [复用，第三轮基线退出时有 Cargo](https://github.com/blueokanna/Corduit/tree/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/diagnostics/reused-busy) | 17.812 / 18.334 | 13.913 / 14.802 | 11.184 / 11.929 | 45 | 14.305 |
| [复用，16 次边界均未见构建或虚拟机](https://github.com/blueokanna/Corduit/tree/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/diagnostics/reused-clean) | 13.165 / 13.958 | 19.214 / 20.046 | 3.085 / 3.965 | 50.5 | 11.794 |

最后一组复用诊断中，候选的通知等待和轮询等待次数中位数为 4,150 和 180，就绪至开始转发的最大延迟中位数约 0.880 ms。各组短写和大缓冲借用失败次数中位数均为零。这些数据无法定位单一原因，也不足以支持增加每个连接的缓冲或延长独占转发时间。

#### 12 月 30 日 Windows TCP 配对复测

Windows 11 x64，Core i7-11850H，Rust 1.100.1。每个构建与 `6a6464f` 交替启动八轮，保留 128 条 SOCKS5 DIRECT 隧道。复用组在同一连接上依次测上传、下载、双向传输，独立组为这三个阶段分别选取连接。每轮另测八路下载。代理与驱动的处理器掩码分别为 255、65280。每批由候选驱动同时测量双方，原始记录含程序摘要、纳秒计时、进程采样及退出状态。

下表按各阶段总字节数除以八轮总耗时计算相对基线的变化。进程一栏表示 16 次测量中，开始或结束时检测到编译工具或虚拟机的次数。边界采样无法排除测量期间的其他负载。

| 构建与连接 | 上传 | 下载 | 全双工 | 八路下载 | 进程 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [aligned 复用](../benches/records/2026-12-30-recovery/windows-tcp-aligned.txt) | +38.48% | +23.64% | +13.02% | +15.93% | 9/16 |
| aligned 独立 | −47.52% | −15.56% | −5.51% | −23.66% | 7/16 |
| [quiet 复用](../benches/records/2026-12-30-recovery/windows-tcp-quiet.txt) | +57.10% | −7.75% | +6.12% | +6.07% | 1/16 |
| quiet 独立 | +50.37% | +94.78% | +1.71% | −14.13% | 1/16 |
| [compact 复用](../benches/records/2026-12-30-recovery/windows-tcp-compact.txt) | −31.30% | +2.42% | −4.02% | +6.86% | 0/16 |
| compact 独立 | +27.55% | −29.41% | −3.48% | +2.51% | 0/16 |
| [split 复用](../benches/records/2026-12-30-recovery/windows-tcp-split.txt) | −18.47% | +14.80% | +9.36% | +4.42% | 0/16 |
| split 独立 | −10.23% | −16.20% | +8.92% | −1.79% | 0/16 |
| [repeat 复用](../benches/records/2026-12-30-recovery/windows-tcp-repeat.txt) | +33.29% | −8.55% | +11.34% | −1.42% | 0/16 |
| repeat 独立 | −10.94% | +2.23% | +8.47% | −10.42% | 0/16 |
| [solo 复用](../benches/records/2026-12-30-recovery/windows-tcp-solo.txt) | −14.95% | −4.03% | +20.04% | −10.23% | 0/16 |
| solo 独立 | +5.72% | −3.86% | +3.91% | −23.29% | 0/16 |
| [confirmed 复用](../benches/records/2026-12-30-recovery/windows-tcp-confirmed.txt) | +3.72% | −11.31% | +8.85% | +4.29% | 0/16 |
| confirmed 独立 | +7.85% | −13.75% | +12.11% | −4.81% | 0/16 |
| [reverse 复用](../benches/records/2026-12-30-recovery/windows-tcp-reverse.txt) | +6.37% | +17.05% | +15.05% | +2.01% | 0/16 |
| reverse 独立 | +4.48% | +5.32% | +16.38% | −12.00% | 0/16 |

各项中位数按候选 / 基线列出。下载单位为 MiB/s，CPU 为代理每 GiB 消耗的毫秒数，P99 为每轮往返时间的第 99 百分位，私有提交单位为 MiB。

| 构建与连接 | 下载 | CPU | RTT P99（µs） | 空闲私有提交 | 负载后私有提交 |
| --- | ---: | ---: | ---: | ---: | ---: |
| aligned 复用 | 2,331.95 / 2,025.05 | 656.4 / 687.2 | 125.55 / 120.45 | 2.682 / 2.680 | 3.414 / 3.426 |
| aligned 独立 | 2,042.90 / 2,015.70 | 656.4 / 543.6 | 138.25 / 149.20 | 2.693 / 2.680 | 3.449 / 3.436 |
| quiet 复用 | 2,079.30 / 2,263.25 | 537.6 / 594.0 | 114.75 / 109.05 | 2.701 / 2.703 | 3.447 / 3.451 |
| quiet 独立 | 2,359.60 / 1,492.00 | 600.0 / 556.4 | 95.85 / 112.60 | 2.691 / 2.678 | 3.441 / 3.447 |
| compact 复用 | 2,071.65 / 2,031.75 | 550.4 / 463.2 | 98.30 / 70.30 | 2.686 / 2.684 | 3.461 / 3.438 |
| compact 独立 | 1,765.00 / 2,313.25 | 537.6 / 519.2 | 80.05 / 63.20 | 2.684 / 2.691 | 3.484 / 3.443 |
| split 复用 | 2,051.90 / 1,875.95 | 506.0 / 543.6 | 98.45 / 100.25 | 2.689 / 2.695 | 3.461 / 3.436 |
| split 独立 | 1,937.35 / 2,186.45 | 500.0 / 499.6 | 69.35 / 84.60 | 2.684 / 2.682 | 3.477 / 3.441 |
| repeat 复用 | 2,307.20 / 1,999.80 | 475.2 / 512.4 | 101.55 / 102.00 | 2.689 / 2.695 | 3.463 / 3.455 |
| repeat 独立 | 2,258.65 / 2,191.15 | 487.6 / 518.8 | 74.80 / 75.75 | 2.691 / 2.697 | 3.463 / 3.453 |
| solo 复用 | 2,336.10 / 2,268.10 | 462.4 / 481.6 | 72.25 / 69.50 | 2.701 / 2.684 | 3.484 / 3.438 |
| solo 独立 | 2,073.20 / 2,022.30 | 512.4 / 512.8 | 84.70 / 82.35 | 2.693 / 2.684 | 3.494 / 3.441 |
| confirmed 复用 | 2,239.70 / 2,206.35 | 512.4 / 543.6 | 89.75 / 89.65 | 2.691 / 2.693 | 3.465 / 3.459 |
| confirmed 独立 | 1,905.05 / 2,310.40 | 468.4 / 487.2 | 74.45 / 85.60 | 2.680 / 2.695 | 3.459 / 3.457 |
| reverse 复用 | 2,332.95 / 2,264.80 | 493.6 / 512.8 | 107.05 / 88.90 | 2.695 / 2.680 | 3.453 / 3.438 |
| reverse 独立 | 1,981.50 / 1,880.25 | 475.2 / 550.0 | 92.10 / 111.00 | 2.689 / 2.691 | 3.486 / 3.459 |

`aligned` 和 `quiet` 使用同一份程序。单条回环连接持续传输时，在 128 KiB 内取整数个发送段。两批的复用下载变化方向相反。`quiet` 每次省去一对后，复用下载变化介于 −13.87% 和 +17.18% 之间，独立八路下载仍低 9.99% 至 19.90%。原始统计保留所有慢样本。

`compact` 为八个大块缓冲各分配至多 64 KiB。八路下载合计有所提高，但每次省去一对后，复用上传仍低 23.14% 至 35.37%，独立下载仍低 13.73% 至 38.25%。两组 CPU 和 P99 均上升，负载后的私有提交也未减少。该方案已撤回。[数据复算与原始日志校验](../scripts/test_recovery_logs.py)

`split` 在相同的 512 KiB 预算中分配两块 128 KiB 和四块 64 KiB。两种连接的全双工各赢 7/8 轮。复用下载合计为 2,034.63 / 1,772.32 MiB/s，逐对剔除后相对变化为 −1.71% 至 +23.24%。复用上传在同样的检查中仍低 9.77% 至 24.37%，独立下载仍低 8.02% 至 20.73%。负载后私有提交的中位数均略高于基线。缓冲区上限只约束大块借用，无法代表整个进程的内存变化。

`repeat` 复用了 `split` 的驱动、候选和基线程序，三份 SHA-256 均与首批一致。两批 64 个代理进程均正常退出。下表将每个阶段的 16 对原始计时相加，速率以 MiB/s 计。最后一栏每次省去一对，仅用于检查单轮对结论的影响。

| 连接和阶段 | 候选 / 基线 | 合计变化 | 候选胜数 | 每次省去一对后的变化范围 |
| --- | ---: | ---: | ---: | ---: |
| 复用上传 | 2,077.88 / 2,026.82 | +2.52% | 9/16 | −5.93% 至 +10.38% |
| 复用下载 | 1,934.18 / 1,886.09 | +2.55% | 9/16 | −5.43% 至 +11.73% |
| 复用全双工 | 2,146.29 / 1,945.22 | +10.34% | 14/16 | +8.50% 至 +13.27% |
| 复用组八路下载 | 7,876.15 / 7,752.60 | +1.59% | 9/16 | −1.29% 至 +3.46% |
| 独立上传 | 1,716.16 / 1,919.09 | −10.57% | 7/16 | −16.77% 至 −6.07% |
| 独立下载 | 1,952.71 / 2,115.63 | −7.70% | 8/16 | −12.19% 至 −2.72% |
| 独立全双工 | 2,138.06 / 1,967.04 | +8.69% | 13/16 | +6.50% 至 +11.84% |
| 独立组八路下载 | 7,496.64 / 8,024.12 | −6.57% | 4/16 | −10.28% 至 −4.79% |

复用上传和下载在两批中变化方向相反。两组全双工的优势和独立组的三项回退在省去任一对后仍然存在。按候选 / 基线列出，复用组 CPU 中位数为 481.2 / 518.8 ms/GiB，P99 中位数为 98.45 / 102.00 µs，负载后私有提交为 3.461 / 3.445 MiB。独立组分别为 500.0 / 512.4 ms/GiB、70.15 / 75.75 µs 和 3.467 / 3.445 MiB。

`solo` 仅在一个方向占用扩容额度时取消整数段限制，允许读满 128 KiB。复用全双工八轮均快于基线。八路下载逐对剔除后，复用组仍低 3.21% 至 15.41%，独立组仍低 8.88% 至 26.70%。两组 P99 和负载后私有提交中位数均上升。保留 `split`，`solo` 单独归档，未计入上述 16 对结果。

##### 修复 Windows TCP 半关闭后的复测

[重新构建的程序](../benches/records/2026-12-30-recovery/windows-hot23-benchmark.txt)沿用 `split` 的缓冲区和读取上限，限时拨号成功后在复制套接字前确认对端。`confirmed` 先测独立连接，`reverse` 先测复用连接。两批候选、驱动及基线的摘要分别一致。64 个代理进程均正常退出。下表只合并这两批，每种连接各 16 对，速率单位为 MiB/s。

| 连接和阶段 | 候选 / 基线 | 合计变化 | 候选胜数 | 每次省去一对后的变化范围 |
| --- | ---: | ---: | ---: | ---: |
| 复用上传 | 2,059.22 / 1,960.51 | +5.03% | 9/16 | +0.03% 至 +10.33% |
| 复用下载 | 2,117.73 / 2,087.50 | +1.45% | 8/16 | −7.05% 至 +5.49% |
| 复用全双工 | 2,087.04 / 1,867.91 | +11.73% | 11/16 | +9.58% 至 +13.13% |
| 复用组八路下载 | 8,087.77 / 7,844.13 | +3.11% | 11/16 | −0.57% 至 +7.74% |
| 独立上传 | 1,906.31 / 1,792.76 | +6.33% | 10/16 | +0.82% 至 +15.37% |
| 独立下载 | 1,880.90 / 1,966.57 | −4.36% | 8/16 | −8.45% 至 −1.23% |
| 独立全双工 | 2,241.24 / 1,960.96 | +14.29% | 13/16 | +11.52% 至 +18.32% |
| 独立组八路下载 | 7,511.14 / 8,206.82 | −8.48% | 8/16 | −10.65% 至 −5.24% |

复用下载的两批结果分别为 −11.31% 和 +17.05%，最快一方各赢八轮。候选和基线的最慢一轮分别用时 208.89 和 259.42 ms。合计增幅对单轮停顿敏感。独立组的单路和八路下载各赢八轮，但省去任一对后合计速率仍低于基线。两组全双工合计均提高，最慢的独立全双工传输用时 368.87 / 323.98 ms。

| 16 对中位数，候选 / 基线 | CPU (ms/GiB) | RTT P99 (µs) | 空闲私有提交 (MiB) | 负载后私有提交 (MiB) | 关闭连接后私有提交 (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 复用 | 512.4 / 518.8 | 99.70 / 89.65 | 2.693 / 2.688 | 3.459 / 3.447 | 2.928 / 2.945 |
| 独立 | 474.8 / 524.8 | 87.15 / 98.25 | 2.684 / 2.695 | 3.465 / 3.459 | 2.906 / 2.955 |

复用组的 RTT P99 中位数上升 10.05 µs，独立组下降 11.10 µs。两组的负载后私有提交中位数略增，关闭连接后均低于基线。上述比较涵盖 `6a6464f` 以来的全部改动，无法单独归因于对端确认或缓冲区分档。[启动顺序、原始计时与逐对复算](../scripts/test_recovery_logs.py)

#### UDP、规则、混合负载与 DNS

UDP 六轮覆盖三种程序的全部排列。规则四轮使用相同连接驱动，校验 256 次回显和一次拒绝。下表单位为请求/秒和 µs。规则数字为建立连接耗时，包含本机网络、代理和规则执行。

| 构建 | UDP 速率，候选 / 基线 / Concord | UDP 批次 P99，同顺序 | Corduit 原生 / Wasm P50 | Corduit 原生 / Wasm P99 | Concord 原生 / QuickJS P99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [routing](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/rules.txt) | 41,334.65 / 39,867.15 / 37,388.10 | 332.75 / 335.05 / 381.65 | 496.25 / 493.65 | 756.35 / 699.85 | 736.70 / 1,517.90 |
| [hosts](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts/rules.txt) | 41,013.65 / 40,935.40 / 38,109.10 | 338.85 / 334.10 / 391.90 | 498.50 / 499.45 | 729.20 / 841.70 | 737.20 / 1,518.95 |
| [default](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-default/rules.txt) | 39,003.40 / 40,197.15 / 37,472.55 | 342.90 / 317.45 / 394.25 | 494.15 / 502.85 | 754.20 / 733.90 | 700.00 / 1,392.85 |
| [ack](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack/rules.txt) | 36,798.80 / 36,212.35 / 32,205.60 | 385.15 / 348.40 / 439.75 | 515.65 / 521.85 | 768.10 / 878.65 | 760.50 / 1,432.45 |
| [native](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native/rules.txt) | 36,630.00 / 36,348.60 / 31,563.95 | 395.65 / 349.35 / 409.85 | 580.75 / 580.60 | 983.65 / 866.20 | 842.20 / 1,784.20 |

[`native` UDP 六轮](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native/udp.txt)中候选速率中位数略高，逐轮配对差的中位数为 −416.90 请求/秒，批次 P99 高于基线。[混合负载](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native/runtime.txt)通过三轮 UDP 关联轮换、32 次重置、8 次半关闭、4 MiB 回压和 8 次 SolidTCP 丢包恢复。raw / SOCKS 分别校验 77,790,314,496 / 62,642,520,064 字节，源端重传 130,990 / 0 字节。两组短 TCP 和 DNS 均无失败，SOCKS 完成 2,698 次短 TCP 和 2,666 次 DNS，P99 为 388 和 615 µs。[本地 DNS 六种排列](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-native/dns-rotation.txt)中基线、堆缓冲、栈缓冲每秒查询中位数为 1,226,737.5、1,199,091.5、1,532,429，CPU 为 235、47、47 ms，负载后私有提交为 6,449,152、5,675,008、6,379,520 字节。

[`ack` 混合负载](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack/runtime.txt)三轮 UDP 分流各完成 512 个关联和 4,096 次请求，32 次重置、8 次半关闭、4 MiB 回压及 8 次 SolidTCP 丢包恢复均通过。raw / SOCKS 各校验 83,798,458,368 / 60,353,871,872 字节，源端重传为零。SOCKS 期间的 2,682 次短 TCP 和 2,658 次 DNS 全部成功，P99 为 830 和 978 µs。[本地 DNS 六种排列](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-ack/dns-rotation.txt)基线、堆缓冲、栈缓冲每秒查询中位数为 1,350,489.5、1,165,635、1,566,362.5，CPU 为 226.5、47、47 ms，负载后私有提交为 6,692,864、5,664,768、6,367,232 字节。

[默认构建混合负载](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-default/runtime.txt)同样通过三轮 UDP 规则轮换、TCP 重置和半关闭、回压及 SolidTCP 丢包恢复。raw / SOCKS 分别校验 90,604,765,184 / 74,935,173,120 字节，源端重传均为零。SOCKS 期间的 2,705 次短 TCP 和 2,685 次 DNS 全部成功，P99 为 303 和 407 µs。[本地 DNS 六种排列](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-default/dns-rotation.txt)中基线、堆缓冲、栈缓冲每秒查询中位数为 1,429,807、1,360,745.5、1,607,435.5，CPU 为 234.5、46.5、38.5 ms，负载后私有提交为 6,346,752、6,371,328、6,019,072 字节。

[routing](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/runtime.txt) 和 [hosts](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts/runtime.txt) 各通过三轮 UDP 规则轮换，每轮 512 个关联、4,096 次请求。两者均通过 32 次重置、8 次半关闭、4 MiB 回压和 8 次 SolidTCP 丢包恢复。四路持续 15 秒的 raw / SOCKS 下载分别校验 92,699,820,032 / 74,686,726,144 字节和 89,171,165,184 / 74,340,302,848 字节。两组短 TCP 和 DNS 失败均为零，源端重传字节均为零。`hosts` 的 SOCKS 侧完成 2,708 次 TCP 和 2,683 次 DNS，P99 为 300 和 445 µs。

每组本地 DNS 对照包含六种排列。每个进程校验 65,536 次查询，取各程序六次的中位数。基线、堆缓冲、栈缓冲在 [routing](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-routing/dns-rotation.txt) 分别为 1,343,423、1,416,136、1,734,026.5 查询/秒，CPU 为 234.5、46、31 ms。在 [hosts](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-hosts/dns-rotation.txt) 分别为 1,434,509.5、1,409,965.5、1,712,297.5 查询/秒，CPU 为 180、47、39 ms。后一组栈缓冲的负载后私有提交为 6,375,424 字节，高于堆缓冲的 6,021,120 字节。

[慢 DoH 独立运行六次](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-dns-standalone.txt)均收齐 69 份错误应答，队列拒绝 1 次，上游截止超时 68 次，另有 TCP DNS 流超限 1 次。1,500 ms 预算下总耗时为 1,502 至 1,515 ms。满载 A、AAAA 各轮 P99 范围为 41 至 77 和 38 至 55 µs。空闲 A 的最高一轮为 458 µs。每个边界均检测到 Java，后三轮同时记录的 CPU 计数没有变化。[有 Flutter 分析任务时的样本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-checks-hosts.txt)也保留在案。

`race` 同批 UDP 速率为 27,446.25 / 28,427.00 / 22,018.15 请求/秒，本地 DNS 基线、堆缓冲、栈缓冲为 607,723 / 604,565 / 528,848.5 查询/秒。[混合负载](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-race/runtime.txt)中 SOCKS 校验了 45,885,227,008 字节，短 TCP 和 DNS 的 P99 分别为 1,067 和 1,291 µs。

[ACK 修订后慢 DoH 六轮](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-dns-ack.txt)满载 A 与 AAAA 的 P99 分别为 53 至 68 和 41 至 61 µs，1,500 ms 预算下收齐耗时 1,502 至 1,515 ms。每轮队列拒绝 1 次，上游超时 68 次，TCP DNS 流超限 1 次。12 次边界采样只发现两个 Java 进程，其 CPU 计数未变。更早一次 PowerShell 把标准错误上的指标当作命令异常，保留了部分输出，未计入这六轮。

改用 Courierust 原生 TLS 重试并修订系统证书加载后，[同一慢 DoH 负载另测六轮](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-dns-native.txt)。本地 A 与 AAAA 空闲 P99 为 45 至 137 和 37 至 63 µs，满载 P99 为 42 至 70 和 38 至 73 µs。每轮仍有 1 次拒绝、68 次上游超时和 1 次 TCP DNS 流超限。1,500 ms 预算下，收齐应答用时 1,501 至 1,512 ms。12 次边界采样中，两个 Java 进程的 CPU 计数未变。两版各轮区间有重叠，不能据此判定 TLS 调整改善了 DNS 尾延迟。下文的 TCP、UDP、Wasm 和混合负载保留各自的构建版本。

#### 真实 TUN 和局域网发现

Linux 来宾三轮 15 秒负载的下载按实际耗时折算为 MiB/s。TCP 与 DNS 栏为成功总次数，P99 和 RSS 取三轮中位数。各组的短 TCP 和 DNS 失败、UDP/53 入口丢弃、栈内丢弃、出口丢弃和系统网卡丢弃都为零。

| 构建 | 下载 | TCP / DNS | P99（ms） | RSS（字节） | 普通入口拒收（包） | 源端重传（段） |
| --- | --- | ---: | ---: | ---: | --- | ---: |
| [routing](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-routing.txt) | 392.27，420.02，421.48 | 7,432 / 7,790 | 2.338 / 1.941 | 16,433,152 | 763，410，646 | 2,313 |
| [lan](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-lan.txt) | 393.34，340.63，372.59 | 7,322 / 7,652 | 2.745 / 2.320 | 15,835,136 | 191，88，482 | 2,431 |
| [ack](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-ack.txt) | 242.36，261.01，270.07 | 6,511 / 6,974 | 7.314 / 4.405 | 16,211,968 | 263，280，486 | 1,395 |
| [ack 同一驱动复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-clean.txt) | 424.80，385.31，397.68 | 7,448 / 7,768 | 2.317 / 2.021 | 16,199,680 | 964，467，1,043 | 2,462 |

`routing` 和 `lan` 分别校验 19,529,007,104 和 17,506,107,392 字节。后一组普通入口拒收较少，但源端重传更多，吞吐中位数也较低。`ack` 校验 12,320,636,928 字节，普通入口合计拒收 1,029 包。首轮短 TCP 和 DNS 的 P99 为 21.762 和 15.462 ms。该批来宾运行期间宿主也有构建和负载测试，组间没有交替调度，不能单独归因于代码改动。[LocalSend 真实文件传输](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-dial-ack.txt)另行验证发现与路由共存。

复测使用相同的源码包、Rust 1.97.0 与四核 WHPX 来宾，重新构建的优化驱动 SHA-256 与上一批相同。三轮校验 19,144,638,464 字节，吞吐与尾延迟改善的同时普通入口拒收升至 2,474 包，重传升至 2,462 段。起止采样仅发现来宾的 QEMU 和两个 Java 进程，Java 各增加约 16 ms CPU 时间。期间宿主执行过短时 OpenSSL 回环与日志检查。相同程序的结果波动很大，两批都保留。

[Windows Server 2025 的 Wintun 交替负载](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-wintun-lan.txt)中，加入局域网发现路由的版本四次下载为 109.29、107.64、105.44、107.06 MiB/s。7,754 次 TCP 与 7,885 次 DNS 全部成功，私有提交中位数 13,553,664 字节，RSS 中位数 26,591,232 字节。源端重传字节为零，栈内丢弃数与非单播过滤数一致。同次启动中 WinINet 例外写入失败，修正 IPv6 格式后的[独立来宾验证](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-lan.txt)覆盖默认客户端、组播和还原。Wintun 负载早于最后的 IPv6 代理拨号修改。

### 12 月 29 日 Linux 真 TUN 复测

Ubuntu 24.04.5 LTS 的四 vCPU QEMU 来宾使用 Linux 6.8.0-155 和 Rust 1.97.0。在独立网络命名空间中用同一个发布驱动顺序运行三条路径，每条路径发包 15 秒。吞吐用校验字节数除以包含排空的实测时间，P99 取成功请求。[三路径原始结果与 SHA-256](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-mixed.txt)

| 路径 | 校验数据（GiB） | 下载（MiB/s） | TCP 回显 P99（ms） | DNS P99（ms） | DNS 失败/总数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 裸 TCP | 61.822 | 4,207.46 | 1.001 | 1.811 | 0/2,805 |
| SOCKS5 DIRECT | 48.688 | 3,313.38 | 3.991 | 3.188 | 0/2,624 |
| TUN DIRECT | 3.622 | 243.98 | 3.491 | 2.790 | 1/2,360 |

三轮真 TUN 共校验 11,972,116,480 字节。6,894 次 TCP 回显全部成功，7,151 次 DNS 探测中有 2 次失败。后两轮的 Linux 网卡 `rx_dropped` 和 `tx_dropped` 采样为零，三轮的 SolidTCP 和设备出口队列均未计到丢弃。首轮五条 TUN TCP 连接累计等待调度 0.352 ms、连接回环 0.360 ms、协商 SOCKS5 2.109 ms。这些是建连阶段的计时，下载吞吐量取建连后的持续传输。[TUN 逐秒网卡计数与建连分段](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-mixed.txt)

另用一个诊断构建按 128、256、256、128 槽复测。128 槽两轮的用户态入口队列分别拒收 438 和 172 包，DNS P99 为 2.918–3.007 ms。256 槽两轮的拒收计数均为零，DNS P99 为 3.145–3.269 ms。四轮记录的入口拒收包中均未见 DNS，早先两次探测失败的位置仍未定位。本轮生产配置使用 128 槽。诊断脚本在 `$HOME/corduit-tun-load` 的源码副本中构建，退出时恢复受测源码。[四轮诊断原始结果](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-ingress-diagnostic.txt) · [复测脚本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-ingress-diagnostic.sh)

#### 0.5.2 入口预留复测

加入 UDP/53 拒收计数后，前两轮各记录一次入口 DNS 拒收和一次查询超时。计数器没有逐包记录 DNS 事务 ID，无法把这两类事件一一对应。随后保持单个 128 槽 FIFO，普通流量在第 124 槽后停止入队，余下四槽接受可解析的 UDP/53。只有达到阈值时才为接纳判断解析包头。fastun 和 Wintun 共用[入口实现](../src/netstack/tun.rs)。

| 真 TUN，各三轮 | [仅加计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-counters.txt) | [预留四槽](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-reserve.txt) |
| --- | ---: | ---: |
| TCP 回显成功 / 总数 | 6,974 / 6,974 | 6,860 / 6,860 |
| DNS 成功 / 总数 | 7,226 / 7,228 | 7,355 / 7,355 |
| 逐轮入口拒收（含 DNS） | 916、278、430 | 707、162、546 |
| 其中 UDP/53 拒收 | 1、1、0 | 0、0、0 |
| 下载中位数（MiB/s） | 264.91 | 269.44 |
| TCP 回显 P99 中位数（ms） | 3.149 | 3.694 |
| DNS P99 中位数（ms） | 2.712 | 2.890 |
| 代理 CPU 中位数（ms/轮） | 32,620 | 30,980 |
| 代理 RSS 中位数（字节） | 16,052,224 | 16,056,320 |

六轮的协议栈、设备出口和 Linux 网卡丢弃计数均为零。预留后仍有普通流量入口拒收，两个 P99 中位数也较高。两次构建分批测量，来宾与宿主负载有差异。保留预留策略的依据是满载下给 DNS 留出接纳空间，现有样本无法证明总体延迟降低。

加入非单播过滤后，在同一台来宾的另一份临时快照上完成[三轮真 TUN 复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-roaming.txt)。共校验 15,653,863,424 字节，7,225 次 TCP 回显与 7,544 次 DNS 探测全部成功。各轮下载为 264.96、348.34、373.93 MiB/s，TCP 回显与 DNS 的 P99 中位数分别为 2.861 和 2.387 ms。普通入口依次拒收 184、80、217 包，UDP/53 拒收、非单播过滤、缺失租约、UDP 关联接纳失败和栈内丢弃均为零。该负载没有触发非单播过滤，不能用这组吞吐差异推断过滤的收益。

采用与[双栈发现验收](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-mesh-ice.txt)相同的源码包，重新编译优化版 `b63157d7` 并在隔离网络命名空间跑了[三轮真 TUN](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-052-tun-ice.txt)。共校验 18,687,328,256 字节，7,442 次 TCP 回显和 7,755 次 DNS 探测全部成功。下载依次为 371.67、400.64、406.62 MiB/s，TCP 回显与 DNS 的 P99 中位数分别为 2.435 和 2.060 ms，代理 RSS 中位数为 16,039,936 字节。普通入口仍拒收 204、476、98 包，源端 TCP 共重传 2,592 段。UDP/53 入口拒收、栈内丢弃、设备出口及网卡丢弃均为零。各组在不同快照和宿主负载下运行，不能将速率差异归因于发现层改动。

同一来宾中的 C ABI 构建通过了 Tsubasa 与 yamabiko v313.05 互通。Corduit 经 yamabiko 的 SOCKS5 端口连续建立四条 TCP 流，每条校验双向各 32 KiB，并通过同一个 UDP 关联校验两个目的端的地址和载荷。Nowhere v3.7.1 的 TLS 和 QUIC 试验也通过。[互通复测](Verification.zh-CN.md#tsubasa-与-nowhere-互通) · [测试脚本](../scripts/check_tunnel_peers.py) · [0.5.2 动态库与官方客户端摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/linux-tunnel-peers.txt)

### Windows Server 2025 来宾

Windows 宿主以普通用户运行，`WintunCreateAdapter` [创建失败](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-wintun.txt)。真实适配器验收在 Windows Server 2025 来宾的临时快照内运行，使用 4 个 vCPU、4 GiB 内存、WHPX 和 Wintun 0.14.1 x64。测试先检查 WinINet 代理的写入与恢复、动态 WFP 过滤器及路由恢复，再运行 `--mixed-direct tun 15`。来宾的 CPU、虚拟网卡和调度环境与 Linux 来宾和 Windows 宿主不同。

首次三轮共完成 5,259 次 TCP 回显和 5,429 次 DNS 探测，全部成功。下载依次为 76.02、92.70、81.85 MiB/s。每轮都创建了 1,024 个 UDP 关联，接纳拒绝依次为 8、9、9 次。栈内累计丢弃 62 包，当时的日志包含目标 `198.19.91.255:137`。三轮的代理私有提交为 144,023,552–147,726,336 字节。[初次 Wintun 记录与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-guest.txt)

后续版本在 DNS 和 SOCKS5 代理处理前检查 UDP 源、目的地址。`tun_udp_non_unicast_drops` 单独统计对组播、广播和未指定地址的过滤，`tun_udp_lease_drops` 统计找不到 Fake-IP 租约或活动关联的包，`tun_udp_admission_drops` 统计关联或队列接纳失败。这些计数已经包含在 `tun_stack_drops` 中。[检查位置](../src/netstack/solidtcp/stack.rs) · [关联接纳](../src/netstack/solidtcp/stack/relay.rs)

在另一份来宾快照内用 `relay.exe`（`adcf129f`）和 `updated.exe`（`aff91959`）交替先后顺序，各运行四次。两版之间还包含 Mesh 与 DERP 变更，本负载只经过 TUN DIRECT。每次独立启动和关闭代理。下载包含排空耗时，内存为负载后的代理进程采样。[八次 Wintun 负载、秒级计数、系统代理与路由恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-unicast.txt)

| 四轮对照 | 过滤前 | 过滤后 |
| --- | ---: | ---: |
| 每轮新建 UDP 关联 | 1,024 | 0 |
| 每轮 UDP 接纳拒绝 | 8 | 0 |
| 每轮栈内丢弃 | 20 | 20 |
| 私有提交中位数（字节） | 147,812,352 | 13,576,192 |
| 工作集中位数（字节） | 100,956,160 | 26,632,192 |
| 下载逐轮（MiB/s） | 82.24、51.38、34.12、37.35 | 88.54、84.83、56.54、39.03 |
| TCP 回显成功 / 总数 | 5,294 / 5,294 | 6,007 / 6,007 |
| DNS 成功 / 总数 | 5,714 / 5,714 | 6,303 / 6,303 |
| TCP 回显 P99 中位数（ms） | 23.236 | 10.971 |
| DNS P99 中位数（ms） | 18.944 | 8.950 |
| SolidTCP 重传逐轮（次） | 0、1、0、1 | 0、0、1、8 |

过滤后每轮的 20 包均归入非单播过滤，缺失租约为零。其余 UDP 包数与拦截的 DNS 查询数相同。四轮都消除了该负载下的关联耗尽，私有提交中位数减少约 128 MiB。两版合计 118 次设备采样均未见入口或出口队列满、发送环满或发送错误。第四轮过滤后的 TCP 和 DNS P99 分别为 32.031 和 24.485 ms，均高于同轮过滤前的 28.726 和 23.541 ms。各轮吞吐差异很大，这组数据无法预测其他机器上的提速比例，也未覆盖需要持续转发普通单播 UDP 的应用。

### 12 月 29 日隔离的 DNS 压测

Windows 的测试直接向 `TunPacketProcessor` 注入携带 EDNS 和 ECS 的 DNS 请求，并在内存管道接收应答。DoH 端点停在 TLS 握手阶段，先占满四个执行槽，再占满 64 个排队项。TCP DNS 的 16 条连接同时占用各自的槽，第 17 条收到重置。以下各项包含 128 次本地查询。[压力记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-dns-pressure.txt)

| 本地 DNS P99 | 空闲 | DoH 与 TCP DNS 满载 |
| --- | ---: | ---: |
| Fake-IP A | 136 µs | 57 µs |
| 静态 AAAA | 76 µs | 53 µs |

上游单次查询配置 1,500 ms 总预算。第 69 个请求因队列满返回 SERVFAIL，其余 68 个因预算到期各返回一份 SERVFAIL，从开始填充队列到收齐耗时 1,501 ms。应答均不含客户端 ECS，直连目标和引导 DNS 套接字均未收到请求。[验收断言](../tests/tun_dns_pressure.rs)

另用 `--tun-dns` 对三个构建做六轮轮换，每次校验 65,536 个无 EDNS 的 Fake-IP A 查询。`6a6464f` 由四个 DNS 线程并行处理。同步本地应答版和单 A 编码版均在入口处理本地应答，单 A 编码复用已解析的问句。两轮的四次边界采样观测到了编译进程，表格保留全部试验。[批量 DNS 原始记录和构建摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-dns-encoding.txt)

| 六轮中位数 | 查询/秒 | 代理 CPU（ms/轮） |
| --- | ---: | ---: |
| `6a6464f` | 1,147,560.0 | 235.0 |
| 同步本地应答 | 399,233.5 | 156.5 |
| 同步本地应答与单 A 编码 | 586,309.5 | 102.0 |

单 A 编码五轮快于通用编码，逐轮速率差中位数为 +157,649 次/秒。该阶段的批量吞吐仍低于原并行构建，代理 CPU 中位数降至 102.0 ms。[编码实现](../src/netstack/solidtcp/dns/wire.rs)

#### 普通问句的栈缓冲区

无扩展、单问句的标准 IN A 和 AAAA 请求可使用 253 字节的名称缓冲和 287 字节的应答缓冲。无法使用快速路径时仍完整解析。三个程序按所有六种排列各跑一次，负载仍为每次 65,536 个 Fake-IP A 查询。[六轮查询、CPU、内存与进程采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/dns-rotation.txt)

| 六轮中位数 | 查询/秒 | 代理 CPU（ms/轮） | 负载后私有提交（字节） |
| --- | ---: | ---: | ---: |
| `6a6464f` | 1,168,874.5 | 242.5 | 5,986,304 |
| 普通问句使用堆缓冲 | 1,016,721.5 | 63.0 | 6,014,976 |
| 普通问句使用栈缓冲 | 1,340,087.0 | 55.0 | 6,383,616 |

栈缓冲版分别有四轮快于另外两个程序，负载后私有提交中位数比堆缓冲版多 360 KiB。36 次启动和结束采样均观测到虚拟机，其中 21 次还观测到编译进程。测试只持续几十毫秒，CPU 计时精度、调度和进程内存分配都可能影响读数。此组记录不能证明栈缓冲降低了进程内存。另一次慢 DoH 试验中，满载 A 和 AAAA 的 P99 分别为 96 和 95 µs，1,514 ms 收齐全部上游错误应答。该次试验也有虚拟机在运行。[压力记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-dns-pressure.txt)

加入非单播过滤与 DERP 缓冲复用后，慢 DoH 满载下 A 和 AAAA 的 P99 分别为 92 和 80 µs，1,507 ms 收齐应答。队列拒绝 1 次，上游截止超时 68 次，TCP DNS 流超限 1 次。该次 Windows 调试构建与 Linux 来宾同时运行。

更新 DERP 跨区信令与双栈直连探测后，[同一压力测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-checks.txt)测得空闲 A、AAAA 的 P99 为 96、99 µs，满载为 83、85 µs。上游预算 1,500 ms，1,502 ms 收齐应答，三个拒绝和超时计数依次为 1、68、1。期间还在运行 Linux 来宾和编译 Windows 压测程序。每种查询的单组样本为 128 次，不能据此认定满载会降低延迟。

### 12 月 29 日 Windows 五方对照

Windows 11 x64 10.0.26300，Core i7-11850H。两份 Corduit 程序使用 Rust 1.100.1 和默认特性构建，基线为 `6a6464f`。两份 Corduit 程序与 Concord 0.1.1+3、mihomo 1.19.36、sing-box 1.14.11 共用摘要以 `f50b0f23` 开头的发布驱动。代理处理器掩码为 `255`，客户端与源端驱动掩码为 `65280`。每种连接用法安排五轮，每款代理在每种运行顺位各出现一次。每个样本校验 1.25 GiB，其中全双工双向各 256 MiB，八路下载各 32 MiB。[环境和构建摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-environment.txt) · [复测脚本](../scripts/compare-relay.ps1)

以 `-TcpBaseline $baselineExe -ConcordVersion 0.1.1+3 -MihomoVersion 1.19.36 -SingBoxVersion 1.14.11 -Rounds 5 -ProcessorMask 255 -DriverProcessorMask 65280` 复跑。分别启用和省略 `-FreshTransfers`，用不同的 `-StartProcessLog`、`-ProcessLog` 和 `-ShutdownLog` 保存两批记录。用 `python scripts/summarize_relay.py <日志> --tcp-baseline --rounds 5` 核对各轮的数据量与执行顺位，附加对应的 `--start-process-log`、`--process-log` 和 `--shutdown-log` 可核对进程记录。[校验脚本](../scripts/summarize_relay.py)

#### 独立连接

| 五轮中位数 | Corduit | `6a6464f` | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 1,999.70 | 993.40 | 1,303.90 | 1,304.70 | 161.80 |
| 单路下载（MiB/s） | 864.40 | 1,911.90 | 1,362.80 | 1,382.70 | 108.20 |
| 全双工合计（MiB/s） | 1,754.10 | 1,432.30 | 1,178.80 | 1,561.60 | 229.30 |
| 八路下载（MiB/s） | 8,372.00 | 8,205.90 | 6,088.50 | 5,674.60 | 1,691.70 |
| 已建连接 RTT P99（µs） | 145.10 | 123.30 | 122.40 | 102.50 | 128.70 |
| 代理 CPU（ms/GiB） | 562.40 | 687.20 | 862.40 | 975.20 | 437.60 |

Corduit 的上传与八路下载五轮均快于三款对端。全双工五轮均快于基线和 Concord，对 mihomo 快两轮。与基线相比，单路下载有两轮更快，已建连接 RTT P99 有两轮更低。前两轮共有八次试验在结束时发现编译进程，均计入表格。第三至第五轮的启动与结束采样未发现编译或虚拟机进程。取这三轮复算，Corduit 和基线的单路下载中位数分别为 864.40 和 2,070.00 MiB/s，全双工中位数分别为 1,943.60 和 1,683.40 MiB/s。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-fresh.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-fresh-starts.csv) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-fresh-processes.csv) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-fresh-shutdown.csv)

#### 复用连接

| 五轮中位数 | Corduit | `6a6464f` | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 2,033.80 | 606.40 | 1,664.80 | 1,377.30 | 193.50 |
| 单路下载（MiB/s） | 2,357.30 | 1,758.00 | 999.10 | 1,285.60 | 107.50 |
| 全双工合计（MiB/s） | 1,872.30 | 1,825.10 | 1,563.30 | 1,802.00 | 233.10 |
| 八路下载（MiB/s） | 7,426.50 | 7,471.70 | 6,508.90 | 6,059.10 | 1,827.70 |
| 已建连接 RTT P99（µs） | 91.70 | 104.10 | 98.40 | 109.90 | 119.10 |
| 代理 CPU（ms/GiB） | 562.40 | 537.60 | 724.80 | 837.60 | 412.00 |

25 次试验的两端采样均未观测到编译或虚拟机进程。Corduit 的单路下载与八路下载五轮均快于三款对端。全双工五轮均快于 Concord，对 mihomo 快三轮，逐轮差值中位数为 +19.30 MiB/s，范围为 −117.40 至 +316.30 MiB/s。与 `6a6464f` 相比，复用连接单路下载中位数较高，独立连接中位数较低。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-reused.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-reused-starts.csv) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-reused-processes.csv) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-reused-shutdown.csv)

五方另完成 25 次恢复试验，全部通过每次 32 次复位重连和 8 次半关闭。Corduit 的重连耗时中位数取各轮中位数后为 476.95 µs。用同一组参数加 `-TcpRecovery` 复测，并以 `--tcp-recovery --rounds 5` 校验。[恢复原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-tcp-recovery.txt)

#### UDP 和路由规则

三方 UDP 对照各完成六轮，每轮校验 4,096 个请求和 8,192 份回复。Corduit、`6a6464f` 和 Concord 的请求速率中位数分别为 39,542.60、39,791.65 和 35,134.65 次/秒，批次 P99 分别为 266.20、267.80 和 299.00 µs。复测使用 `-Socks5Udp -UdpBaseline $baselineExe -Rounds 6`，校验时使用 `--udp-baseline --rounds 6`。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-udp.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-udp-starts.csv) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-udp-processes.csv)

按四轮轮换顺序分别验证原生规则、Corduit 的整数 Wasm 条件和 Concord 的 QuickJS 条件，每次校验一次拒绝和 256 次计时回显。两款代理的原生规则 P99 中位数分别为 689.45 和 644.90 µs，脚本规则分别为 679.90 和 1,400.25 µs。计时包含 SOCKS5 建连和回显。用 `-RouteRules -Rounds 4` 重新采样，或用 `--route-only --rounds 4` 校验这组独立记录。[路由原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-rules.txt)

#### 持续负载与回压

Windows 的 15 秒裸 TCP 和 SOCKS5 DIRECT 混合负载分别校验 73.883 和 54.133 GiB。TCP 回显 P99 分别为 143 和 933 µs，DNS P99 分别为 206 和 992 µs。两组的回显和 DNS 探测全部成功。[混合负载记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-runtime.txt)

三轮 `--udp-rule-churn` 共校验 1,536 个关联、12,288 个请求和 24,576 份回包。每轮首批 P99 含八个客户端的控制连接和第一次收发，范围为 5.970–30.298 ms。内存管道里的 `--solidtcp-loss` 注入八次数据段丢失并校验了每次恢复。[功能复测记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-runtime.txt)

`--tcp-backpressure` 在慢接收端积压时校验了 4 MiB 下载。反向半关闭耗时 173 µs，代理记录 23 次写阻塞，最长一次积压排空耗时 50.334 ms。另开诊断的独立连接负载记录 14,263 次写调用、40 次写阻塞和零次大缓冲借用失败。用户态观察到就绪后最长 0.971 ms 开始执行对应方向的转发。这些数据覆盖了回压和缓冲池的行为，未单独测量其他转发调度或缓冲方案。[I/O 计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-runtime.txt)

单 A 编码版的发布程序再次通过 512 个规则模式 UDP 关联、32 次复位重连、8 次半关闭及回压下的 4 MiB 完整性校验。[最终构建功能复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-final-functional.txt)

### Windows 五方第二次复测

使用包含普通 DNS 栈缓冲的 `adcf129f` 构建，早于后续 Mesh 漫游、DERP 地址切换和 TUN 非单播过滤变更。对端版本、基线、负载、处理器掩码和顺位轮换与上组相同。共完成 50 个吞吐样本和 25 个恢复样本。下表各栏取五轮中位数，私有提交和 RTT 在同一代理进程上测量。[环境和摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/environment.txt) · [全部原始记录及顺位](https://github.com/blueokanna/Corduit/tree/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded)

| 连接与指标 | Corduit | `6a6464f` | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: | ---: |
| 独立上传（MiB/s） | 2,078.8 | 2,753.2 | 1,313.7 | 1,300.0 | 283.2 |
| 独立下载（MiB/s） | 1,777.3 | 2,467.8 | 1,146.4 | 1,104.8 | 336.2 |
| 独立全双工（MiB/s） | 1,738.2 | 1,609.1 | 1,536.3 | 1,673.2 | 346.0 |
| 独立组八路下载（MiB/s） | 5,614.3 | 6,910.1 | 6,242.5 | 5,642.4 | 2,373.9 |
| 独立组 RTT P99（µs） | 137.7 | 123.5 | 162.1 | 97.4 | 156.2 |
| 独立组代理 CPU（ms/GiB） | 612.0 | 600.0 | 749.6 | 925.6 | 337.6 |
| 独立组负载后私有提交（字节） | 3,616,768 | 3,616,768 | 6,365,184 | 69,664,768 | 69,279,744 |
| 复用上传（MiB/s） | 2,109.6 | 2,151.8 | 1,216.0 | 1,013.1 | 158.8 |
| 复用下载（MiB/s） | 2,048.9 | 1,885.6 | 1,000.9 | 1,115.5 | 216.6 |
| 复用全双工（MiB/s） | 1,693.9 | 1,611.3 | 1,348.0 | 1,325.0 | 227.7 |
| 复用组八路下载（MiB/s） | 5,981.4 | 6,343.1 | 4,428.9 | 5,033.4 | 2,769.9 |
| 复用组 RTT P99（µs） | 107.4 | 170.3 | 131.0 | 119.4 | 174.1 |
| 复用组代理 CPU（ms/GiB） | 587.2 | 562.4 | 775.2 | 1,024.8 | 636.8 |
| 复用组负载后私有提交（字节） | 3,608,576 | 3,616,768 | 6,189,056 | 69,836,800 | 69,525,504 |

[独立连接](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/tcp-fresh.txt)单路下载五轮均低于基线，第四轮只有 386.2 MiB/s。编译进程仅出现在第一轮 mihomo 和第五轮 sing-box 的结束采样，无法解释这个低值。[复用连接](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/tcp-reused.txt)全双工五轮均高于其他四个程序，八路下载三轮高于基线，但中位数较低。两组八路负载都使用单独保留的八条连接。复用和恢复试验的启动及结束采样均未见编译或虚拟机进程。

[恢复试验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/tcp-recovery.txt)共完成 800 次复位重连和 200 次半关闭。Corduit 的复位和重连中位数分别为 47.15 和 591.65 µs，基线为 48.50 和 589.20 µs。[UDP 对照](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/udp.txt)的 18 个样本在至少一个边界观测到虚拟机。Corduit、基线、Concord 的请求速率中位数分别为 26,526.70、25,930.85、25,776.40 次/秒，批次 P99 为 443.75、450.75、455.65 µs。

[规则对照](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/rules.txt)中 Corduit 和 Concord 的原生规则 P99 中位数分别为 1,151.20 和 1,078.45 µs，Wasm 和 QuickJS 为 1,162.35 和 2,923.25 µs。随后 15 秒的裸 TCP 和 SOCKS5 DIRECT 混合负载分别达到 3,865.94 和 2,622.23 MiB/s，回显和 DNS 全部成功。三轮规则模式 UDP 共校验 1,536 个关联、12,288 个请求，首批 P99 为 6.388–6.951 ms。另完成八次 SolidTCP 丢包恢复及 4 MiB 慢接收端测试，反向半关闭耗时 223 µs。[持续负载、回压与丢包记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/runtime.txt)

启用 `CORDUIT_RELAY_IO_STATS=1` 后，4 MiB 回压试验的两次积压排空累计 50.392 ms。另一次 1.25 GiB 吞吐诊断有 35 次写阻塞，积压排空最长 19.947 ms，未记录到大缓冲区借用失败。这两个样本的诊断统计来自[独立的标准错误输出](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-bounded/relay-io.txt)，不参与五方中位数计算。

### Windows 官方 DERP 双向回环

Windows 11 x64 上用 Tailscale `v1.104.4` 的 `derpserver` 验证区域线程。每轮重新建连，预热一批后计时 128 批。每批 8 个 1,420 字节包，从入队开始，经过两条 TLS 连接、官方服务器转发、对端逐包原样发回，至区域线程交付全部回包。逐包检查来源、顺序和内容，断言只建连一次、双向丢弃计数均为零。两版交替先后顺序，各六轮，合并每版的 768 批，P99 取升序第 761 项。24 次起止采样都观察到构建进程。[全部纳秒样本、程序摘要和进程采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/derp-batches.jsonl)

| 区域线程读等待方式 | 批次中位数（ms） | P99（ms） | 最慢批（ms） | 累计耗时（s） |
| --- | ---: | ---: | ---: | ---: |
| `5ab4c7a1` 套接字超时轮询 | 15.554 | 17.031 | 17.672 | 11.962 |
| `cf951768` 发送队列和网络共同唤醒 | 1.898 | 3.335 | 6.034 | 1.578 |

另用 `cf951768` 连接两个私有 Mesh 设备，交替访问 IPv4 和 IPv6 服务。每次新建 UDP 交换，校验 1,200 字节请求及逐字节取反的回包，覆盖两端 WireGuard 驱动、DERP 和本机服务。三轮共 384 次，往返中位数 1.433 ms，P99 为 2.256 ms，最大 2.628 ms，两端均使用一个区域连接且未切换直连。[逐次计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/derp-echo.jsonl) · [测试代码](../src/engine/outbound/tailscale/tests/mesh_tests.rs)

两项测量都使用未优化的 Rust 测试程序，早于后续私有区域容错改动。批次计时不含 WireGuard 和 IP 栈，单次 UDP 交换包含两者。它们只刻画本机调度和回环路径，公网中继另受距离、带宽和拥塞影响。

### Windows 两版交替复测

使用 `aff91959` 驱动同时测量该版本和 `6a6464f`，包含 TUN 非单播过滤，早于 DERP 队列所有权和唤醒变更。`-TcpPair -FreshTransfers -Rounds 8` 每轮交换两版的启动顺序，代理和驱动的处理器掩码为 255 和 65280。每个进程在 128 条连接上分别计量独立传输、预留的八路下载和回显。`scripts/summarize_relay.py --tcp-pair` 同时检查顺位、计时、进程采样和正常退出记录。

[首组 16 个样本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-fresh.txt)均在启动或退出时观察到虚拟机，全部正常退出。候选和基线的下载中位数为 1,240.60 和 1,282.65 MiB/s，候选在八对中快五次。全双工中位数为 983.40 和 1,112.05 MiB/s。第一轮候选上传仅 271.5 MiB/s，全双工为 364.7 MiB/s。该组无法区分并行构建、虚拟机和转发实现各自造成的影响。[启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-fresh-starts.csv) · [结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-fresh-processes.csv) · [退出](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-fresh-shutdown.csv)

[第二组 16 个样本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-second.txt)全部正常退出，10 个样本在边界观察到编译工具，没有观察到虚拟机。只有第 6、8 轮双方的边界采样都未见这些进程，且这两轮均为候选先启动。[启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-second-starts.csv) · [结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-second-processes.csv) · [退出](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/tcp-second-shutdown.csv)

| 第二组指标 | 候选中位数 | 基线中位数 | 候选较优轮数 |
| --- | ---: | ---: | ---: |
| 上传（MiB/s） | 1,713.20 | 1,680.90 | 4/8 |
| 下载（MiB/s） | 1,967.45 | 2,002.25 | 4/8 |
| 全双工（MiB/s） | 1,791.70 | 1,775.15 | 5/8 |
| 八路下载（MiB/s） | 5,531.70 | 5,580.30 | 4/8 |
| RTT P99（µs） | 113.15 | 114.70 | 3/8 |

第二组每版共下载 2,048 MiB，按总字节除以总耗时，候选和基线分别为 1,918.32 和 1,836.99 MiB/s，排序与逐轮中位数相反。负载后私有提交中位数为 3,612,672 和 3,602,432 字节。两次配对都未复现五方对照中每轮单路下载都较慢的现象，仍保留前述低值。现有数据不足以把差异归因于转发调度。

[DNS 对照脚本](../scripts/compare-tun-dns.ps1)对同一组基线、堆缓冲和栈缓冲程序执行六种排列。每次独立校验 65,536 个应答，每组共 1,179,648 次查询。下表为每个构建六次的中位数。第二组全部 36 次边界采样仍有编译进程，未能取得空闲宿主数据。

| 进程采样和原始记录 | 指标 | `6a6464f` | 堆缓冲 | 栈缓冲 |
| --- | --- | ---: | ---: | ---: |
| [编译和虚拟机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/dns-rotation.txt) | 查询/秒 | 876,802 | 820,650.5 | 838,617 |
| 同组 | CPU（ms） | 328.5 | 86 | 78 |
| 同组 | 负载后私有提交（字节） | 6,363,136 | 6,354,944 | 5,660,672 |
| [只观察到编译进程](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-29-direct/windows-052-paired/dns-second.txt) | 查询/秒 | 1,125,498.5 | 1,151,360 | 1,421,398 |
| 同组 | CPU（ms） | 305 | 63 | 47 |
| 同组 | 负载后私有提交（字节） | 6,348,800 | 5,664,768 | 6,012,928 |

## 八路 TCP 下载的计时口径

八路下载在 16 个收发线程完成准备后，由同一个起点开始计时，以最后一路校验完毕为结束。每路校验 32 MiB，总计 256 MiB。启用 `--trace-stages` 可以查看各路完成时间。早期记录的八路吞吐包含启动收发线程的时间，跨批比较时请用同一驱动重跑两份代理。[基准源码](../benches/relay.rs) · [对照脚本](../scripts/compare-relay.ps1)

### 与 `a853642` 的配对复测

两个代理在同一台 Windows x64 主机上交替先后顺序，共用同步起跑的驱动。每个负载各完成八轮。表中差值是先按轮相减，再取中位数。[64 次原始测量和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-synchronized-relay-ab.txt)

| 指标 | `a853642` | 本次构建 | 逐轮差值中位数 |
| --- | ---: | ---: | ---: |
| TCP 上传（MiB/s） | 1,300.25 | 1,159.10 | −100.40 |
| TCP 单路下载（MiB/s） | 1,332.10 | 1,424.70 | −8.80 |
| TCP 全双工（MiB/s） | 1,578.05 | 1,293.80 | −226.55 |
| TCP 八路下载（MiB/s） | 5,637.20 | 6,456.75 | +1,548.50 |
| TCP 代理 CPU（ms/GiB） | 668.40 | 712.80 | +18.80 |
| UDP 吞吐（请求/秒） | 39,975.25 | 39,634.80 | −368.05 |
| UDP 代理 CPU（ms/轮） | 125.00 | 148.50 | +8.50 |
| 原生规则建连回显 P50（µs） | 416.45 | 408.30 | −5.50 |
| 原生规则建连回显 P99（µs） | 666.50 | 668.60 | +2.10 |

八路下载有六轮更快，吞吐中位数提高 14.54%，配对差范围为 −1,995.30 至 +3,582.90 MiB/s。全双工有六轮更慢，TCP 代理 CPU 有六轮更高。UDP 吞吐和脚本、原生规则的 P99 配对差均跨零。短时回环测量适用于这组负载和主机。

### 12 月 25 日的四内核对照

沿用上述构建和驱动，在 Windows IPv4 回环完成四轮均衡对照。每款内核在各顺位出现一次，共校验 20 GiB 数据。表中为四轮中位数。[16 次测量、复测命令和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-four-tcp-retained.txt)

| 指标 | Corduit | Concord 0.1.1+3 | mihomo 1.19.36 | sing-box 1.14.11 |
| --- | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 1,356.05 | 1,301.90 | 1,263.90 | 236.20 |
| 单路下载（MiB/s） | 1,189.65 | 982.65 | 1,038.20 | 203.00 |
| 全双工（MiB/s） | 1,516.60 | 1,233.00 | 1,772.20 | 356.35 |
| 八路下载（MiB/s） | 7,260.20 | 6,151.20 | 6,012.90 | 2,451.85 |
| 已建隧道 RTT P99（µs） | 103.20 | 98.75 | 104.60 | 119.75 |
| 代理 CPU（ms/GiB） | 694.00 | 906.00 | 1,000.00 | 568.80 |
| 128 条空闲隧道私有提交量（MiB） | 2.73 | 6.12 | 64.42 | 60.82 |

Corduit 的单路和八路下载四轮均快于三个对端。八路下载对 Concord 的逐轮差值中位数为 +1,348.75 MiB/s，范围为 +827.30 至 +1,477.60 MiB/s。全双工四轮均慢于 mihomo，RTT P99 有三轮高于 Concord，代理 CPU 有三轮高于 sing-box。用 `python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-four-tcp-retained.txt --four-tcp --rounds 4` 核对顺位和负载并重算表格。

### Windows 套接字交接候选

在 Windows x64 的 IPv4 回环上，用 Rust 1.100.1 和默认特性构建 Corduit。此候选包含套接字模式设置、保活和 TUN 桥接查询的调整。四款代理共用同一驱动，每款在各顺位运行两次，共 32 次测量，校验 40 GiB。表中为八轮中位数。[原始测量和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-four-tcp-synchronized.txt)

| 指标 | Corduit | Concord 0.1.1+3 | mihomo 1.19.36 | sing-box 1.14.11 |
| --- | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 738.30 | 1,557.35 | 1,248.75 | 275.10 |
| 单路下载（MiB/s） | 629.25 | 844.45 | 943.20 | 231.90 |
| 全双工（MiB/s） | 1,529.55 | 1,521.20 | 1,687.20 | 251.40 |
| 八路下载（MiB/s） | 5,965.70 | 6,566.60 | 6,263.90 | 3,345.80 |
| 已建隧道 RTT P99（µs） | 112.75 | 108.10 | 110.65 | 120.65 |
| 代理 CPU（ms/GiB） | 581.20 | 775.20 | 881.20 | 525.20 |
| 128 条空闲隧道私有提交量（MiB） | 2.71 | 6.09 | 64.21 | 60.74 |

Corduit 的八路下载与 Concord、mihomo 各胜四轮。相比 Concord，吞吐中位数低 9.15%，逐轮差值中位数为 −238.15 MiB/s，范围为 −5,539.80 至 +1,498.20 MiB/s。单路上传八轮均慢于 Concord。代理 CPU 八轮均低于 Concord 和 mihomo，四轮低于 sing-box。空闲私有提交量八轮均为四款中最低。这组结果涵盖回环 SOCKS5 DIRECT。[校验脚本](../scripts/summarize_relay.py)

与 `a853642` 另做八轮配对时，候选的单路下载中位数从 892.90 降至 583.15 MiB/s，UDP 代理 CPU 从 133 升至 164 ms/轮。同期 TCP 代理 CPU 从 618.80 降至 538.00 ms/GiB。这组对照同时覆盖多处改动，无法把差异归因于某个套接字选项。套接字交接和桥接查询调整已撤回。[配对记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-tcp-handoff-ab.jsonl)

单独运行的八轮原生规则诊断里，基线最慢的两条请求分别耗时 16.15 和 19.79 ms，其中回显阶段占 15.64 和 19.44 ms。该阶段从 CONNECT 应答后开始，覆盖到目标服务和客户端之间的单字节往返。这两次尖峰出现在代理完成建连应答之后。[分段记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-native-connection-stages.jsonl)

### CONNECT 回显分段复测

新版 `--trace-stages` 记录每轮端到端 P99 和最大值对应的同一条请求。回显阶段细分为目标套接字准备、目标读取首字节、目标应用处理和响应返回。目标套接字在 CONNECT 应答前准备完毕时，准备耗时记为零。目标与客户端在同一驱动进程内计时，`-Record` 单独采集正式延迟结果。[驱动源码](../benches/relay/Code/rules.rs)

在 Windows x64 上，改动前的工作树和协议更新构建共用同一驱动，按轮交替先后顺序。两份代理各校验 2,048 次计时回显。记录中五条超过 15 ms 的连接，其目标套接字在 CONNECT 应答前均已准备好。从应答完成到目标读到单字节请求耗时 14.65 至 25.03 ms，目标开始写回复到客户端收到数据耗时 75.10 至 113.20 µs。前一段包含客户端发送、代理转发和目标线程调度。带分段计时的 P99 中位数分别为 888.20 和 912.20 µs。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-native-echo-breakdown.jsonl)

另一次八轮配对测试评估了 TCP worker 内缓冲区复用。全双工中位数从 1,449.40 降至 1,181.90 MiB/s，八路下载从 4,580.15 降至 2,654.30 MiB/s，TCP 代理 CPU 从 543.60 升至 568.80 ms/GiB。该候选已撤回。[配对记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-tcp-buffer-reuse-ab.jsonl)

将 SOCKS5 成功应答移交给 DIRECT worker 的候选，原生规则端到端 P99 八轮均升高，中位数从 809.20 µs 变为 16.12 ms。同期全双工中位数从 1,066.85 升至 1,252.30 MiB/s，代理 CPU 从 618.80 升至 668.80 ms/GiB。独立分段复测在该候选中观察到最高 25.48 ms 的 CONNECT 应答等待，对应的回显仅占 225.50 µs。这一调度改动已撤回。[配对记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-worker-connect-reply-ab.jsonl) · [分段记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-worker-connect-reply-trace.jsonl)

首次回显分段复测中的协议更新构建另做四轮 Windows IPv4 回环对照。Corduit、Concord 0.1.1+3、mihomo 1.19.36、sing-box 1.14.11 共校验 20 GiB TCP 数据，每款内核在四种顺位各运行一次。[原始记录与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-four-tcp-echo-diagnostic-build.txt)

| 四轮中位数 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 全双工（MiB/s） | 1,349.50 | 1,417.60 | 1,632.65 | 227.50 |
| 八路下载（MiB/s） | 4,933.20 | 6,379.05 | 6,117.10 | 3,104.90 |
| TCP 代理 CPU（ms/GiB） | 625.20 | 812.40 | 844.00 | 550.00 |
| 128 条空闲隧道私有提交量（MiB） | 2.70 | 6.02 | 65.69 | 60.83 |

## 内联 CIDR 路由

2026-12-28 在 Windows 11 x64、Core i7-11850H 上，用 Rust 1.100.1 构建 `fed9520` 和按地址族及掩码分组的索引。两份程序使用同一负载，绑定到同一逻辑处理器，交替先后顺序运行八轮。每次校验 20 万次查询，IPv4 与 IPv6 各占一半，命中与未命中各占一半。计时从配置加载完成后开始，包含路由调用和结果校验。[基准源码](../benches/rule_provider.rs) · [逐轮记录与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/inline-cidrs-windows-x64-2026-12-28.txt)

| CIDR 数 | 基线中位数（范围），ms | 更新后中位数（范围），ms | 更新后较快的轮次 |
| ---: | ---: | ---: | ---: |
| 2 | 104.282（55.644–167.706） | 90.875（52.579–194.314） | 5/8 |
| 100,000 | 1,291.181（809.683–1,776.586） | 812.691（474.192–1,517.997） | 7/8 |

10 万条规则的耗时中位数下降 37.1%。这批测量期间主机有并行编译任务，逐轮结果保留了候选较慢的第二轮。两条规则的结果波动较大。复测时在 `fed9520` 的工作树中使用当前的 `benches/rule_provider.rs`，然后在两个工作树中分别运行 `cargo bench --locked --bench rule_provider -- --inline-cidrs`。

## 12 月 28 日 Windows 回环复测

### TCP

同一主机上，更新前后的 Corduit、Concord 0.1.1+3、mihomo 1.19.36 和 sing-box 1.14.11 共用同一个 Release 驱动。五轮按顺位均衡，共校验 31.25 GiB TCP 数据。代理与驱动的处理器掩码分别为 `255` 和 `65280`，监听端点在计时前由 `netstat` 核验。以下为五轮中位数。[原始记录和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-prefix-index-tcp.txt)

| SOCKS5 DIRECT 指标 | 更新后 | `fed9520` | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 891.80 | 875.90 | 1,018.90 | 786.90 | 87.10 |
| 单路下载（MiB/s） | 564.50 | 884.40 | 841.30 | 632.60 | 88.80 |
| 全双工（MiB/s） | 751.60 | 831.20 | 833.70 | 810.60 | 185.40 |
| 八路下载（MiB/s） | 4,707.10 | 3,490.30 | 3,425.70 | 2,780.30 | 1,343.30 |
| 已建连接 RTT P99（µs） | 164.10 | 134.90 | 154.30 | 991.30 | 172.00 |
| 代理 CPU（ms/GiB） | 1,062.40 | 1,049.60 | 1,137.60 | 1,337.60 | 912.00 |
| 128 条空闲隧道私有提交量（MiB） | 2.68 | 2.68 | 5.54 | 63.83 | 60.09 |

八路下载有四轮快于 Concord、mihomo 和 `fed9520`。单路下载和全双工的中位数均低于这三者。两版 Corduit 共完成十次正常退出，更新前后的退出耗时中位数分别为 5.707 和 18.478 ms。25 次测量的启动或结束时都观测到编译进程，其中 14 次也观测到虚拟机进程。[启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-prefix-index-tcp-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-prefix-index-tcp-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-prefix-index-tcp-shutdown.txt)

### UDP

沿用 TCP 测量的 Corduit 和 Concord 构建与处理器掩码，按六种启动顺序各跑一轮。每次由八个客户端向两个回环目的端发送 4,096 份 256 字节请求并校验 8,192 份回复。以下为六轮中位数。[18 次原始样本和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-prefix-index-udp.txt)

| SOCKS5 UDP 指标 | 更新后 | `fed9520` | Concord |
| --- | ---: | ---: | ---: |
| 请求（次/秒） | 24,866.15 | 24,896.40 | 21,373.45 |
| 批次 P50（µs） | 318.65 | 315.00 | 365.05 |
| 批次 P95（µs） | 403.45 | 392.90 | 454.75 |
| 批次 P99（µs） | 526.40 | 499.20 | 552.90 |
| 代理 CPU（ms） | 265.00 | 242.50 | 367.00 |
| 负载结束工作集（MiB） | 11.27 | 11.22 | 18.85 |
| 负载结束私有提交量（MiB） | 3.23 | 3.23 | 5.69 |

更新后的请求速率有四轮快于 Concord，有一轮快于 `fed9520`。与 `fed9520` 相比，批次 P99 和代理 CPU 中位数均上升。这批 UDP 测量覆盖两个 Corduit 构建和 Concord。

复测时在 `fed9520` 和当前源码上分别执行 `cargo bench --locked --bench relay --no-run`。将当前程序、基线程序和对端发行包目录传给对照脚本，分别使用 `-Driver`、`-TcpBaseline` 或 `-UdpBaseline`、`-Assets`。两项都使用 `-ConcordVersion 0.1.1+3 -ProcessorMask 255 -DriverProcessorMask 65280`。TCP 使用 `-Rounds 5 -MihomoVersion 1.19.36 -SingBoxVersion 1.14.11`，并通过 `-StartProcessLog`、`-ProcessLog` 和 `-ShutdownLog` 记录进程与停机。UDP 使用 `-Socks5Udp -Rounds 6`。[对照脚本](../scripts/compare-relay.ps1) · [结果校验](../scripts/summarize_relay.py)

### Fake-IP 更新后的 TCP

哈希索引构建与 `e955f22`、Concord 0.1.1+3、mihomo 1.19.36、sing-box 1.14.11 在同一台 Windows 主机上完成五轮回环校验，共传输 31.25 GiB。沿用前述处理器掩码，两个 Corduit 程序均以 Rust 1.100.1 的默认特性构建。以下为各轮中位数。[TCP 原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp-processes.txt) · [正常停机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp-shutdown.txt)

| SOCKS5 DIRECT 指标 | Corduit | `e955f22` | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 1,510.80 | 2,235.30 | 1,140.70 | 1,336.20 | 215.80 |
| 单路下载（MiB/s） | 1,824.40 | 1,726.10 | 636.70 | 746.30 | 212.60 |
| 全双工（MiB/s） | 1,363.20 | 1,424.60 | 1,581.20 | 1,815.80 | 291.00 |
| 八路下载（MiB/s） | 7,556.90 | 8,533.80 | 6,056.70 | 5,018.70 | 2,356.80 |
| 已建连接 RTT P99（µs） | 155.40 | 152.00 | 142.50 | 172.90 | 163.10 |
| 代理 CPU（ms/GiB） | 650.40 | 600.00 | 800.00 | 962.40 | 549.60 |

25 次测量的边界均观察到另一虚拟机，其中 11 次观察到编译进程。仅看边界未发现编译的前两轮，Corduit、Concord、mihomo 的八路中位数分别为 5,626.65、6,090.20、5,406.30 MiB/s。Corduit 的单路下载两轮均快于两者，全双工的中位数低于两者。复测时沿用 TCP 命令，以 `e955f22` 的程序作为 `-TcpBaseline`，可用 `-BuildWaitSeconds` 在每次启动前等待编译进程退出。

五轮复测使用相同程序、处理器掩码和轮换顺序。25 次测量的启动与结束采样均观察到一台虚拟机，均未发现编译进程。八路下载五轮均快于 Concord 和 mihomo，配对差值中位数分别为 +1,574.40 和 +1,908.70 MiB/s。单路下载对两者各赢四轮，全双工对 Concord 赢四轮，五轮均慢于 mihomo。[TCP 复测原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp-repeat.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp-repeat-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp-repeat-processes.txt) · [正常停机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-tcp-repeat-shutdown.txt)

| TCP 复测中位数 | Corduit | `e955f22` | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 1,302.10 | 974.50 | 1,382.40 | 1,433.50 | 144.20 |
| 单路下载（MiB/s） | 2,044.20 | 1,806.40 | 1,062.30 | 1,125.40 | 139.50 |
| 全双工（MiB/s） | 1,772.40 | 1,673.50 | 1,324.00 | 1,849.90 | 253.00 |
| 八路下载（MiB/s） | 7,564.30 | 5,540.80 | 5,643.20 | 5,655.60 | 1,855.90 |
| 已建连接 RTT P99（µs） | 122.50 | 131.70 | 89.40 | 129.70 | 133.20 |
| 代理 CPU（ms/GiB） | 562.40 | 612.00 | 874.40 | 924.80 | 788.00 |

### Fake-IP 更新后的 UDP

同一驱动与 `e955f22`、Concord 0.1.1+3 各跑六轮，每轮校验 4,096 次请求和 8,192 份回包。18 次测量的边界均未发现编译进程，另一虚拟机持续运行。Corduit 六轮请求速率均高于 Concord，五轮高于 `e955f22`。复测使用 `-Socks5Udp -UdpBaseline $baseline -Rounds 6`，并通过 `-StartProcessLog`、`-ProcessLog` 保留每轮的两次采样。[UDP 原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-udp.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-udp-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-udp-processes.txt)

| SOCKS5 UDP 中位数 | Corduit | `e955f22` | Concord |
| --- | ---: | ---: | ---: |
| 请求数/秒 | 42,006.65 | 39,950.45 | 37,669.95 |
| 批次 P99（µs） | 336.50 | 387.10 | 396.85 |
| 代理 CPU 时间（ms） | 117.50 | 117.00 | 227.00 |

## 内联域名路由

2026-12-25 在 Windows 11 x64 10.0.26300、Intel Core i7-11850H 上，用 Rust 1.100.1 和 Cargo 默认特性分别编译 `d720763` 与本轮审计后的代码。两份构建均运行 `cargo bench --locked --bench rule_provider -- --inline-domains` 对应的驱动，每组 8 个独立进程，按 `ABBAABBA` 顺序重复两次。合成规则交替使用精确域名与域名后缀，每次都验证第一条命中规则和 `DIRECT` 出站。[基准源码](../benches/rule_provider.rs)

| 命中的内联规则 | 查询次数 | 基线耗时 ms，中位数（范围） | 优化后耗时 ms，中位数（范围） |
| ---: | ---: | ---: | ---: |
| 1 | 100,000 | 27.091（26.074–29.233） | 22.298（21.766–23.099） |
| 8 | 100,000 | 56.460（54.113–61.823） | 49.413（47.326–50.307） |
| 100,000 | 1,000 | 1,506.369（1,480.024–1,533.018） | 0.298（0.280–0.342） |

新实现沿用已经按配置顺序排列的索引切片，按需取下一条候选规则。大量重复规则的负载用于观察候选列表扩张。计时范围涵盖路由调用与结果校验，规则加载、DNS、真实流量和移动端功耗需要各自测量。[路由实现](../src/engine/routing.rs)

### 文本规则、DNS 与 UDP 复测

使用同一对构建，按 `ABBAABBA` 顺序各测 4 轮。下表为中位数。文本规则集通过 `CORDUIT_BENCH_RULES=300000` 选择规模。DNS 使用 `cargo bench --locked --bench relay -- --tun-dns`，每轮校验 65,536 次内存队列查询。UDP 使用 `--socks5-udp`，每轮校验 4,096 份请求和 8,192 份回复。[文本规则基准](../benches/rule_provider.rs) · [DNS 基准](../benches/relay/Code/dns.rs) · [UDP 基准](../benches/relay/Code/udp.rs)

| 指标 | `d720763` | 审计后 |
| --- | ---: | ---: |
| 文本规则加载峰值工作集（MiB） | 43.41 | 43.51 |
| TUN DNS 查询（次/秒） | 1,279,008 | 1,279,910 |
| SOCKS5 UDP 请求（次/秒） | 35,858 | 36,113 |
| SOCKS5 UDP 批次 P99（µs） | 291.75 | 275.25 |
| SOCKS5 UDP 负载结束工作集（MiB） | 11.27 | 11.30 |

两组 DNS 和 UDP 吞吐的取值范围重叠。DNS 负载使用合成 Fake-IP 查询，UDP 负载使用本机 IPv4 回环直连。UDP 工作集为定时采样，文本规则集使用进程峰值工作集。

### SOCKS5 TCP 回环复测

同机对照先运行 4 轮，再补测 8 轮。两份构建交替占据首位，每轮每个构建校验 1.25 GiB 双向及并发流量。表中末列按轮计算差值，列出差值中位数与第 3、10 个顺序统计量。[TCP 基准](../benches/relay.rs)

| 指标 | `d720763` 中位数 | 审计后中位数 | 配对差中位数与区间 |
| --- | ---: | ---: | ---: |
| 代理 CPU（ms/GiB） | 568.40 | 600.40 | +25.20 [−24.80, +100.00] |
| 128 条空闲连接私有提交量（MiB） | 2.777 | 2.771 | +0.010 [−0.027, +0.020] |
| 上传（MiB/s） | 492.60 | 531.50 | +146.80 [−476.70, +500.70] |
| 下载（MiB/s） | 864.55 | 564.80 | −372.80 [−775.00, +263.60] |
| 全双工合计（MiB/s） | 1,416.25 | 1,615.50 | −18.45 [−430.60, +630.60] |
| 八路下载合计（MiB/s） | 4,768.30 | 4,305.25 | −802.60 [−2,498.30, +2,484.60] |

所有配对区间均跨零。该负载只经过回环 SOCKS5 DIRECT 路径。记录的 CPU 时间覆盖代理子进程的整段批量传输，失效定时器的排程记录数量由独立回归测试验证。

另起 6 轮固定驱动复测。基线驱动通过 `CORDUIT_BENCH_PROXY` 和 `CORDUIT_BENCH_PID` 先后连接两个版本的独立代理进程，轮流调整先后顺序。代理 CPU 时间的中位数从 600.00 降至 562.40 ms/GiB，单路下载吞吐的中位数从 1,300.90 降至 815.30 MiB/s。这组 CPU 时间与前 12 轮的变化方向相反，两组的单路下载中位数均下降。配对差波动较大，当前样本不足以确定下载吞吐变化的原因。[驱动的外部代理入口](../benches/relay.rs)

### c306efd 与 Concord 的配对复测

2026-12-25 在同一台 Windows x64 主机上，沿用[四内核对照](#c306efd-与新版对端的-tcp-对照)中的 Corduit `c306efd` 和 Concord `v0.1.1+3` 两个程序，交替运行八轮。[64 次原始测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-paired-c306efd.txt)共校验 20 GiB TCP、65,536 份 UDP 请求、131,072 份回复、8,192 次路由回显和 32 次拒绝。表中列出各自的中位数和同轮胜场。

| IPv4 回环指标 | Corduit | Concord | Corduit 胜场 |
| --- | ---: | ---: | ---: |
| TCP 上传（MiB/s） | 1,137.60 | 1,304.95 | 3/8 |
| TCP 下载（MiB/s） | 875.40 | 695.55 | 6/8 |
| TCP 全双工（MiB/s） | 1,290.20 | 1,235.65 | 6/8 |
| TCP 八路下载（MiB/s） | 5,686.20 | 6,032.75 | 2/8 |
| TCP RTT P99（µs） | 124.35 | 125.15 | 4/8 |
| TCP 代理 CPU（ms/GiB） | 662.40 | 875.20 | 8/8 |
| UDP 请求（次/秒） | 30,908.30 | 29,961.40 | 6/8 |
| UDP 批次 P99（µs） | 343.10 | 366.70 | 8/8 |
| UDP 代理 CPU（ms/轮） | 187.50 | 320.50 | 8/8 |
| 原生建连回显 P50（µs） | 475.65 | 482.60 | 5/8 |
| 脚本建连回显 P50（µs） | 473.80 | 1,161.65 | 8/8 |
| 脚本建连回显 P99（µs） | 746.40 | 1,485.20 | 8/8 |

两批程序的 SHA-256 相同，八路下载从四内核对照的高 19.78% 变为本批低 5.74%。两批上传均较慢，TCP 代理 CPU 和空闲私有提交量则在全部 16 轮中较低。UDP 吞吐中位数高 3.16%，代理 CPU 低 41.50%。脚本与原生规则的同轮 P50 差值中位数分别为 4.50 和 670.55 µs。计时覆盖完整 SOCKS5 建连和回显，无法单独衡量 Wasm 和 QuickJS 的执行时间。此处均为回环直连，未经过 QUIC。

```powershell
.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -ConcordVersion 0.1.1+3 -Record -RouteRules -Rounds 8
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-paired-c306efd.txt --rounds 8 --require-routes
```

### 转发缓冲区调整后的回环对照

2026-12-25，Windows 11 x64，Intel Core i7-11850H，Rust 1.100.1 默认特性。`b0fa3a8` 与 Concord `v0.1.1+3` 共用同一客户端驱动，分别启动独立代理进程。八轮共校验 20 GiB TCP 数据、65,536 份 UDP 请求、131,072 份回复、8,192 次路由回显和 32 次拒绝。所有样本均保留。[64 次原始测量与命令](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-owned.txt) · [负载定义](#http-规则和动态-dns-构建与-concord-对照)

下表前两列取各自中位数。配对差按同轮 Corduit 减 Concord 计算。吞吐越高越好，其他指标越低越好。

| IPv4 回环指标 | Corduit | Concord | 配对差中位数 | 配对差范围 |
| --- | ---: | ---: | ---: | ---: |
| TCP 上传（MiB/s） | 1,142.35 | 1,182.70 | −88.35 | −868.60 至 +152.10 |
| TCP 下载（MiB/s） | 1,001.90 | 779.40 | +251.60 | −189.80 至 +785.60 |
| TCP 全双工（MiB/s） | 1,383.55 | 1,190.60 | +145.85 | −233.70 至 +398.10 |
| TCP 八路下载（MiB/s） | 6,009.70 | 6,108.50 | −8.75 | −4,164.80 至 +2,509.90 |
| TCP RTT P99（µs） | 123.95 | 130.20 | −11.35 | −35.60 至 +29.20 |
| TCP 代理 CPU（ms/GiB） | 687.60 | 912.80 | −225.20 | −349.60 至 −100.00 |
| TCP 128 条空闲连接私有提交量（MiB） | 2.72 | 6.11 | −3.40 | −3.52 至 −3.28 |
| UDP 请求（次/秒） | 31,065.50 | 29,898.80 | +1,206.35 | −5,543.90 至 +2,771.60 |
| UDP 批次 P99（µs） | 341.80 | 365.25 | −17.15 | −44.50 至 +35.60 |
| UDP 代理 CPU（ms/轮） | 187.50 | 297.00 | −109.00 | −250.00 至 +32.00 |
| UDP 计时结束工作集（MiB） | 11.03 | 19.28 | −8.20 | −8.43 至 −7.98 |
| UDP 计时结束私有提交量（MiB） | 3.22 | 6.47 | −3.24 | −3.41 至 −2.96 |
| 原生建连回显 P50（µs） | 473.70 | 473.40 | −1.30 | −90.20 至 +26.20 |
| 原生建连回显 P95（µs） | 590.30 | 604.50 | −21.90 | −100.80 至 +36.70 |
| 原生建连回显 P99（µs） | 721.00 | 763.65 | −74.10 | −218.20 至 +55.30 |
| 脚本建连回显 P50（µs） | 474.50 | 1,142.90 | −678.00 | −863.50 至 −589.50 |
| 脚本建连回显 P95（µs） | 585.10 | 1,356.85 | −783.35 | −1,092.40 至 −703.70 |
| 脚本建连回显 P99（µs） | 714.70 | 1,508.20 | −799.25 | −1,112.10 至 −654.00 |

TCP 下载和全双工各有六轮更快，中位数分别高 28.55% 和 16.21%。上传中位数低 3.41%，八路下载低 1.62%。八路下载各赢四轮，配对差跨度很大。TCP 代理 CPU 八轮均较低，中位数低 24.67%。UDP 吞吐七轮较高，中位数高 3.90%，首轮仅为每秒 25,622.4 次请求。

整数 Wasm 条件和 QuickJS 条件分别与各自的原生规则配对，建连回显 P50 增量中位数为 7.90 和 657.90 µs。该测量包含整个 SOCKS5 建连和回显过程。原生规则 P99 最高为 778.80 µs，上次的长延迟没有复现，原因仍未确定。

此处仅测 Windows IPv4 回环 SOCKS5 DIRECT。测试没有启用 Linux `splice`、可选 QUIC、系统 TUN 或远程网络。各批次的调度条件有差异，不能据此将吞吐变化归因于减少复制。

原始记录中的 SHA-256 对应实测程序。再次链接后，PE 文件有九个字节不同，均位于 COFF 和调试目录的时间戳及 CodeView 的 PDB Age 字段。两次构建的 `.text` 节 SHA-256 均为 `239f87b66d6f747860101d0b685d8e493da9c195e1d0a62e4a3e7b8fed6b8e28`。上述元数据以外的字节全部一致。

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-owned.txt --rounds 8 --require-routes
```

### 两项未采用的 Windows TCP 调整

在同一台 Windows 11 x64 主机上，以没有额外计时的 `18ac269` 客户端驱动分别比较两对代理程序。每项实验交替先后顺序跑 12 轮，核对 30 GiB 数据。以下是两版代理各自的中位数。配对胜场按同一轮的八路下载速度统计。

| 实验 | 基线八路下载 MiB/s | 候选八路下载 MiB/s | 候选胜场 | 基线 CPU ms/GiB | 候选 CPU ms/GiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| [缩短单轮转发](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-tcp-burst.jsonl) | 5,672.40 | 6,157.70 | 5/12 | 681.60 | 712.40 |
| [增大回环接收窗口](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-tcp-window.jsonl) | 6,438.90 | 5,053.55 | 1/12 | 687.20 | 818.80 |

第一项将每轮最多八次操作减为三次，并在转发 64 KiB 后让出执行机会。八路下载配对差中位数为 −182.55 MiB/s。第二项在单向传输 16 KiB 后尝试把回环接收缓冲区增至 1 MiB，最多同时调整 16 个方向。单路下载中位数提高 66.61%，八路下载下降 21.52%，12 轮代理 CPU 时间均增加。两项调整均已移除。该实验比较完整构建，不能单独归因于某个系统调用。

### 网络初始化修复后的回环对照

2026-12-25 在 Windows 11 x64、Intel Core i7-11850H 上，用 Rust 1.100.1 默认特性构建 `18ac269`。与 Concord `v0.1.1+3` 共用同一客户端驱动，按下文的[路由与传输负载](#http-规则和动态-dns-构建与-concord-对照)测量八轮。两列结果取各自中位数，差值按同轮 Corduit 减 Concord 计算。所有样本均保留。[64 次测量、命令和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-network.txt)

| IPv4 回环指标 | Corduit | Concord | 配对差中位数 | 配对差范围 |
| --- | ---: | ---: | ---: | ---: |
| 脚本建连回显 P50（µs） | 457.05 | 1,092.40 | −637.10 | −678.10 至 −613.50 |
| 脚本建连回显 P95（µs） | 542.95 | 1,269.65 | −717.15 | −777.80 至 −685.70 |
| 脚本建连回显 P99（µs） | 669.20 | 1,389.95 | −699.50 | −795.70 至 −624.50 |
| 原生建连回显 P50（µs） | 451.80 | 453.35 | −1.90 | −25.90 至 +40.60 |
| 原生建连回显 P95（µs） | 572.35 | 552.95 | +9.70 | −53.30 至 +64.00 |
| 原生建连回显 P99（µs） | 682.20 | 646.35 | +20.85 | −46.40 至 +14,018.70 |
| TCP 上传（MiB/s） | 1,271.85 | 1,205.95 | −11.95 | −650.10 至 +527.10 |
| TCP 下载（MiB/s） | 1,114.15 | 940.10 | +130.40 | −272.30 至 +540.60 |
| TCP 全双工（MiB/s） | 1,410.75 | 1,173.25 | +195.85 | +89.70 至 +428.60 |
| TCP 八路下载（MiB/s） | 4,316.70 | 6,098.05 | −1,997.90 | −3,752.20 至 +3,327.30 |
| TCP RTT P99（µs） | 107.00 | 123.45 | −12.65 | −47.60 至 +22.90 |
| TCP 代理 CPU（ms/GiB） | 693.60 | 912.40 | −212.40 | −263.20 至 −162.40 |
| TCP 128 条空闲连接私有提交量（MiB） | 2.72 | 6.07 | −3.36 | −3.43 至 −3.29 |
| UDP 请求（次/秒） | 30,716.70 | 29,340.25 | +1,663.80 | −180.50 至 +2,862.10 |
| UDP 批次 P99（µs） | 335.50 | 370.90 | −19.50 | −77.90 至 +16.50 |
| UDP 代理 CPU（ms/轮） | 187.50 | 336.50 | −117.50 | −265.00 至 −31.00 |
| UDP 计时结束工作集（MiB） | 10.99 | 19.18 | −8.19 | −8.26 至 −7.86 |
| UDP 计时结束私有提交量（MiB） | 3.27 | 6.30 | −3.05 | −3.17 至 −2.53 |

整数 Wasm 规则的建连回显 P50 八轮均低于 QuickJS 规则。相对各自原生规则，逐轮 P50 增量的中位数为 9.65 和 642.45 µs。第六轮 Corduit 原生规则 P99 达到 14,767.0 µs。该轮只记录了端到端延迟，无法定位延迟来源。

TCP 全双工八轮均更快，上传只有四轮更快，八路下载有六轮较慢，中位数低 29.21%。UDP 吞吐六轮较高，中位数高 4.69%。两项传输的代理 CPU 时间八轮均较低。跨批次的差异还受主机调度和负载影响。

在[对照脚本](../scripts/compare-relay.ps1)中单独使用 `-RouteRules -TraceStages`，可查看按总耗时排序后位于 P99 和最大值的两条连接。每条记录依次报告 TCP 建连及选项设置、SOCKS5 方法协商、CONNECT 请求至应答、单字节回显和客户端关闭耗时。`-ConcordOnly -TraceStages` 报告八路下载从共同起点到各路完成校验的时间。单位均为纳秒。额外计时会影响测量，诊断结果与 `-Record` 分开采集。

### DIRECT UDP 共享读取线程复测

2026-12-25 在 Windows 11 x64、Intel Core i7-11850H 上，用 Rust 1.100.1 默认特性构建 `d46d1f6` 和 `dce417a`。两版 Corduit 和 Concord `v0.1.1+3` 均使用同一份新版[客户端驱动](../benches/relay/Code/udp.rs)。三款程序的六种顺序各运行两次，每次启动新的代理和驱动。下表列出 12 轮中位数，最后两列为逐轮相减后的中位数。[36 次测量与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-grouped-udp.txt)

| IPv4 回环指标 | 共享读取线程 | 原版 | Concord | 新版减原版 | 新版减 Concord |
| --- | ---: | ---: | ---: | ---: | ---: |
| 吞吐（次/秒） | 31,467.70 | 27,812.60 | 29,921.50 | +3,253.15 | +1,047.20 |
| 批次 P50（µs） | 250.25 | 284.25 | 262.20 | −29.70 | −8.55 |
| 批次 P95（µs） | 297.50 | 338.35 | 321.80 | −38.80 | −18.95 |
| 批次 P99（µs） | 334.45 | 379.80 | 363.95 | −31.00 | −30.05 |
| 代理 CPU（ms/轮） | 218.50 | 204.00 | 328.50 | +7.00 | −117.00 |
| 计时结束工作集（MiB） | 11.02 | 11.29 | 19.16 | −0.24 | −8.14 |
| 计时结束私有提交量（MiB） | 3.25 | 3.83 | 6.29 | −0.56 | −3.06 |

新版吞吐比原版高 13.14%，12 轮均领先。相比 Concord，中位数高 5.17%，11 轮领先，第二轮少 1,255.00 次/秒。新版代理 CPU 时间中位数比原版高 7.11%，比 Concord 低 33.49%。工作集为时点采样。

测量使用 SOCKS5 DIRECT。8 个客户端在两个目标间交替发送，每批校验 16 份应答。每次预热 32 批、计时 512 批，核对 4,096 次请求、8,192 份应答及每个映射的源端口。结果仅覆盖此回环负载。按[构建和校验](#构建和校验)分别保存两版驱动，在新版目录执行以下命令。

```powershell
.\scripts\compare-relay.ps1 -Driver $relayExe -UdpBaseline $previousExe -Assets $releaseDirectory -ConcordVersion 0.1.1+3 -Rounds 12 -Socks5Udp | Set-Content -Encoding ascii target\grouped-udp.txt
python scripts/summarize_relay.py target\grouped-udp.txt --rounds 12 --udp-baseline
```

### HTTP 规则和动态 DNS 构建与 Concord 对照

2026-12-25 在 Windows 11 x64、Intel Core i7-11850H 上，用 Rust 1.100.1 默认特性编译 `dce417a`。每次单独启动代理和同一份 Release 驱动。下表列出对照 Concord `v0.1.1+3` 的八轮中位数。差值先按轮计算 Corduit 减 Concord，再取中位数和最小、最大值。范围表示实测波动。[原始记录与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-policies.txt)

| IPv4 回环指标 | Corduit | Concord | 配对差中位数 | 配对差范围 |
| --- | ---: | ---: | ---: | ---: |
| 原生规则建连回显 P50（µs） | 440.75 | 439.55 | +7.90 | −24.80 至 +40.90 |
| 原生规则建连回显 P99（µs） | 664.15 | 654.30 | −22.05 | −177.30 至 +1,193.80 |
| 脚本规则建连回显 P50（µs） | 436.70 | 1,054.60 | −620.00 | −637.80 至 −572.40 |
| 脚本规则建连回显 P95（µs） | 536.85 | 1,227.85 | −681.40 | −731.10 至 −621.80 |
| 脚本规则建连回显 P99（µs） | 660.35 | 1,357.45 | −708.15 | −855.10 至 −533.30 |
| TCP 上传（MiB/s） | 1,608.75 | 1,334.05 | +273.65 | −462.80 至 +517.70 |
| TCP 下载（MiB/s） | 1,358.15 | 1,126.50 | +220.60 | +71.50 至 +562.60 |
| TCP 全双工（MiB/s） | 1,509.70 | 1,212.95 | +315.70 | −84.30 至 +382.10 |
| TCP 八路下载（MiB/s） | 5,364.25 | 6,165.80 | −900.55 | −3,533.30 至 +1,063.40 |
| TCP RTT P99（µs） | 101.20 | 96.45 | −3.80 | −16.90 至 +21.10 |
| TCP 代理 CPU（ms/GiB） | 674.80 | 880.80 | −218.80 | −337.60 至 −88.00 |
| TCP 128 条空闲连接私有提交量（MiB） | 2.71 | 6.08 | −3.33 | −3.47 至 −3.11 |
| UDP 请求（次/秒） | 26,993.45 | 30,179.25 | −2,153.20 | −4,915.30 至 −1,222.10 |
| UDP 批次 P99（µs） | 344.25 | 358.00 | −14.00 | −112.80 至 +13.70 |
| UDP 代理 CPU（ms/轮） | 196.00 | 336.00 | −117.50 | −235.00 至 −47.00 |
| UDP 计时结束工作集（MiB） | 11.29 | 19.08 | −7.81 | −20.71 至 −7.65 |

[脚本测试](../benches/relay/Code/rules.rs)以 `IP-CIDR` 为各自基线。Corduit 的短整数 Wasm 条件和 Concord 的 QuickJS 规则均只放行 `127.0.0.1`。每轮先在 `127.0.0.2` 检查拒绝是否生效，再预热 32 次，测量 256 次 TCP 建连、SOCKS5 协商、单字节回显和客户端关闭。四种组合每四轮均衡轮换顺序。按轮计算脚本相对原生规则的 P50 增量，中位数分别为 −2.85 和 +616.95 µs。Corduit 的小幅负值落在测量波动内。测试包含网络栈与代理开销，无法推断独立虚拟机、JSON 条件或配置转换的速度。

TCP 和 UDP 使用 DIRECT，两款代理轮流先运行。Corduit 八轮单路下载均更快，代理 CPU 和工作集均更低。八路下载中位数低 13.0%，UDP 吞吐八轮均较低。内存为时点采样。公网、加密链路和移动设备需另外验证。

对照 `v0.1.0+3` 时，脚本建连回显 P50 中位数为 448.40 对 1,059.25 µs，UDP 吞吐为每秒 29,007.25 对 30,245.70 次请求。两组均保留了原生规则的长尾样本。Corduit 对照 `v0.1.1+3` 第四轮的 P99 为 1,838.6 µs，对照 `v0.1.0+3` 第五轮为 16,090.1 µs。现有记录无法确定延迟升高的原因。

按[构建和校验](#构建和校验)取得 `$relayExe`，将两版发行程序放入 `$releaseDirectory`。[对照脚本](../scripts/compare-relay.ps1)核验程序摘要和监听地址，[汇总工具](../scripts/summarize_relay.py)检查顺序、样本数、负载和测量值。

```powershell
$results = foreach ($version in '0.1.1+3', '0.1.0+3') {
    .\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -ConcordVersion $version -Rounds 8 -Record -RouteRules
}
$results | Set-Content -Encoding ascii target\policies.txt
python scripts/summarize_relay.py target\policies.txt --require-routes
```

### 早期传输构建与 Concord 配对复测

2026-12-25 在同一台 Windows 11 x64 主机上，用 Rust 1.100.1、Cargo 默认特性和 `f13b8e2` 编译 Release 驱动。两款代理都使用同一驱动，在 IPv4 回环上运行 SOCKS5 DIRECT。Concord `v0.1.0+3` 和 `v0.1.1+3` 分开测试，每个版本对 TCP 和 UDP 各配对八轮，代理轮流先启动。每次 TCP 测量校验 1.25 GiB 数据，每次 UDP 测量校验 4,096 次请求和 8,192 次应答。[逐轮数据及程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-concord-paired.txt)

64 次测量全部完成。以下为对照 `v0.1.1+3` 的中位数和逐轮配对差范围，差值为 Corduit 减 Concord。

| 指标 | Corduit | Concord | 配对差范围 |
| --- | ---: | ---: | ---: |
| TCP 上传（MiB/s） | 1,235.30 | 1,259.00 | −603.40 至 +428.80 |
| TCP 下载（MiB/s） | 1,099.65 | 880.65 | +29.40 至 +650.30 |
| TCP 全双工（MiB/s） | 1,430.10 | 1,230.85 | −228.50 至 +402.80 |
| TCP 八路下载（MiB/s） | 6,109.05 | 6,060.70 | −2,918.50 至 +1,052.00 |
| TCP RTT P99（µs） | 113.75 | 125.25 | −24.40 至 +3.10 |
| TCP 代理 CPU（ms/GiB） | 687.60 | 912.40 | −299.20 至 −75.20 |
| TCP 128 条空闲连接私有提交量（MiB） | 2.72 | 6.04 | −3.43 至 −2.98 |
| UDP 请求（次/秒） | 27,071.75 | 29,028.80 | −4,030.60 至 −1,016.70 |
| UDP 批次 P99（µs） | 344.35 | 369.05 | −42.70 至 +22.50 |
| UDP 代理 CPU（ms/轮） | 187.50 | 312.00 | −172.00 至 0.00 |
| UDP 计时结束工作集（MiB） | 11.23 | 19.15 | −8.94 至 −7.67 |

对照 `v0.1.0+3` 时，Corduit 的 TCP 代理 CPU 中位数为 662.40 ms/GiB，Concord 为 894.00 ms/GiB。两组均观察到 Corduit 的 TCP 代理 CPU 和内存更低、UDP 吞吐较低。UDP 吞吐对旧版的配对差为 −2,196 至 −796 次请求每秒，TCP 下载对旧版的配对差跨零。共享主机上的测量范围无法代表公网、加密链路或长期负载。

复测 `v0.1.1+3` 时，按下方的[构建和校验](#构建和校验)获取 `$relayExe`，并将 `$releaseDirectory` 指向存放 `concord-v0.1.1.3-x86_64-pc-windows-msvc.exe` 的目录。省略 `-ConcordVersion` 可复测 `v0.1.0+3`。上述记录由继承宿主环境的独立进程采集。对照脚本使用精简的子进程环境，两个模式各完成了一轮复验。[对照脚本](../scripts/compare-relay.ps1) · [Concord v0.1.1+3 发行版](https://github.com/concord-net/concord/releases/tag/v0.1.1%2B3)

```powershell
.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -ConcordVersion 0.1.1+3 -Rounds 8 -ConcordOnly
.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -ConcordVersion 0.1.1+3 -Rounds 8 -Socks5Udp
```

## 文本规则集加载

### 按层构建域名索引

2026-12-20 在 Windows 11 x64 10.0.26300、Intel Core i7-11850H 和 Rust 1.97.0 上，使用默认特性编译两份[规则集基准](../benches/rule_provider.rs)。两份源码都逐条读取文本，仅 `src/engine/ruleset/succinct.rs` 不同。A 保存已遍历的所有节点。B 只将待处理的键区间放进队列，直接计算每个节点的位图终止位，生成 rank/select 索引前释放队列与键。[逐轮记录、源码与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/rule-index-windows-x64-2026-12-20.txt)

| 后缀数 | 四轮中位数 | A 保留全部节点 | B 按层处理 |
| ---: | --- | ---: | ---: |
| 300,000 | 进程峰值工作集 | 129.43 MiB | 43.42 MiB |
| 300,000 | 加载 | 604.390 ms | 572.609 ms |
| 300,000 | 100,000 次匹配 | 48.220 ms | 45.337 ms |
| 1,000,000 | 进程峰值工作集 | 291.18 MiB | 119.59 MiB |
| 1,000,000 | 加载 | 2,013.160 ms | 2,094.283 ms |
| 1,000,000 | 100,000 次匹配 | 47.527 ms | 45.333 ms |

设置 `CORDUIT_BENCH_RULES` 为 `300000` 或 `1000000`，运行 `cargo bench --locked --bench rule_provider`。每个规模下两组各预热一次，再按 `ABBAABBA` 顺序启动独立进程。16 轮各命中 50,000 次。两个规模的峰值工作集中位数分别下降 66.5% 和 58.9%。主机同时在编译，未清空系统缓存，加载与匹配耗时范围均重叠。该批次与下方早期对照的宿主负载不同，耗时仅在各批次内比较。

### 逐条读取文本

2026-12-20 在 Windows 11 x64 10.0.26300、Intel Core i7-11850H 和 Rust 1.97.0 上运行 `cargo bench --locked --bench rule_provider`。基线为 `2faf13d` 加入同一基准程序后的构建，两组使用相同的 Cargo 默认特性。每轮交替启动两个独立进程，加载 300,000 条合成域名后缀，然后执行 100,000 次交替命中与未命中的匹配。六个进程均命中 50,000 次。峰值工作集为 Windows 记录的进程驻留峰值。 [逐轮记录与可执行文件校验值](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/rule-provider-windows-x64-2026-12-20.txt)

| 指标，中位数 | 基线 | 逐条构建索引 |
| --- | ---: | ---: |
| 规则集加载 | 372.945 ms | 284.783 ms |
| 进程峰值工作集 | 162.13 MiB | 129.31 MiB |
| 100,000 次匹配 | 29.521 ms | 31.500 ms |

加载耗时下降 23.6%，峰值工作集下降 20.2%。纯文本解析逐条填充压缩索引，加载过程中减少了规则条目数组和域名字符串副本。匹配耗时两组范围重叠，当前样本无法确认匹配延迟变化。该基准覆盖独立内核进程，应用冷启动与多提供者并发的内存峰值需要分别测量。

## MMDB 共享读取

2026-12-20 在 Windows 11 x64 10.0.26300、Intel Core i7-11850H 上，使用 Rust 1.97.0 和 Cargo 默认特性编译同一个[基准程序](../benches/geo_database.rs)。每个进程依次打开两次 ArcadiaPlus 的 `Country.mmdb`（7,903,639 字节），直到记录进程峰值工作集后才释放两个读者。A 分别通过 `std::fs::read` 和 `load_from_bytes` 加载两份独立缓冲区。B 两次调用 `load_from_file`，第二次以 32 KiB 为单位核对同一路径的文件内容。[数据库、程序与源码摘要及原始样本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/geo-database-windows-x64-2026-12-20.txt)

| 四轮中位数（最小值至最大值） | A 独立分配 | B 共享原始字节 |
| --- | ---: | ---: |
| 两次加载耗时 | 12.231 ms（11.424–13.552） | 11.807 ms（9.654–14.302） |
| 进程峰值工作集 | 20.08 MiB（20.07–20.09） | 12.58 MiB（12.58–12.61） |

每种模式先各运行一次预热，再按 `ABBAABBA` 启动八个独立进程。两次加载计时结束后，两个读者均查询三个 IPv4 地址和一个 IPv6 地址。八轮结果依次为 `CN`、`CLOUDFLARE`、`GOOGLE`、`CLOUDFLARE`。峰值工作集中位数减少 7.50 MiB（37.3%）。主机有并行编译任务，未清空系统文件缓存，耗时范围重叠，无法确认加载加速。该测试没有启动 Flutter、VPN 或 DNS 服务，不能用于推算整应用 RSS。

复测时将 `CORDUIT_MMDB_FILE` 指向同一份文件。分别设置 `CORDUIT_GEO_BENCH=independent` 和 `CORDUIT_GEO_BENCH=shared`，每轮运行 `cargo bench --locked --bench geo_database`。Windows 输出进程峰值工作集字节数，各平台均输出加载耗时和查询结果。

## MASQUE HTTP/3 数据报回环

2026-12-20 在 Windows x64 上使用 Rust 1.97.0 构建两份 Corduit 0.4.8 全特性 Release 测试程序。两份源码只在 QUIC 发送通知的初始化处不同。A 使用 `DriverWake::default()`，靠 10 ms 接收超时回退处理写入。B 使用 `DriverWake::new()`，等待网络输入、回环通知或协议定时器。两组使用相同的 QUIC 换钥实现，均通过 13 项定向测试。[程序摘要、逐轮结果与 1,600 个原始样本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/masque-http3-udp-windows-x64-2026-12-20.txt)

| 四轮分位数的中位数 | A 接收超时 | B 事件唤醒 |
| --- | ---: | ---: |
| P50 | 19.16345 ms | 1.34950 ms |
| P95 | 40.73985 ms | 13.33245 ms |
| P99 | 65.38820 ms | 39.18475 ms |

按 `ABBAABBA` 交替启动独立测试进程和 masque-go v0.7.0 对端。每轮经同一个 CONNECT-UDP 请求串行回显 220 个含序号的 256 字节 UDP 数据报，检查双向内容和目标端看到的 UDP 映射。前 20 次用于预热。计时从 `udp_submit` 调用前到收到回包，包含两端协议处理、进程调度和 IPv4 回环传输，排除建连与最后一次内容比对。每轮将 200 个样本按升序排列，取第 100、190、198 位，分别计算四轮中位数。

独立的互通用例还验证了证书拒绝、零长度报文、一次请求两次回复、1,150 字节送达、1,151 与 2,400 字节拒绝，以及同一 UDP 映射在 quic-go v0.67.0 首次换钥前后连续完成 220 次往返。早期构建在换钥时中断，未纳入对照。当前主机有并行编译任务，B 的单轮 P99 为 7.1170–57.3388 ms。这组数据只描述本机已建立的单关联，未测公网延迟、并发吞吐、CPU 或功耗。

复测当前构建时将 `CORDUIT_MASQUE_GO` 指向 masque-go v0.7.0 的 `cmd/proxy` 可执行文件。[测试程序](../src/engine/outbound/quic_interop.rs)自行创建本地测试证书和回环目标。

```sh
cargo test --release --locked --all-features --lib -- reference_server_masque_http3_datagrams measure_masque_http3_datagrams --ignored --nocapture --test-threads=1
```

## V2Ray SOCKS5 DIRECT 回环对照

Windows 11 x64 IPv4 回环上，Corduit 与官方 V2Ray v5.53.0 的 SOCKS5/Freedom 出站分别进行四轮 TCP 和四轮 UDP 配对测量。每轮交替先启动的代理，复用同一个驱动校验流量，并按代理进程统计 CPU 和内存。每次 TCP 测量校验 1.25 GiB。每次 UDP 测量由 8 个客户端向两个目标发送 4,096 次请求，共校验 8,192 次回包。[程序摘要与逐轮记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-v2ray-paired.txt) · [V2Ray 发行版](https://github.com/v2fly/v2ray-core/releases/tag/v5.53.0)

| 指标 | Corduit 中位数 | V2Ray 中位数 | 逐轮配对差范围（Corduit 减 V2Ray） |
| --- | ---: | ---: | ---: |
| TCP 上传（MiB/s） | 976.05 | 202.05 | +469.10 至 +1,065.40 |
| TCP 下载（MiB/s） | 953.60 | 196.25 | +428.30 至 +948.90 |
| TCP 全双工（MiB/s） | 1,041.40 | 491.90 | +504.60 至 +850.50 |
| TCP 八路下载（MiB/s） | 6,783.45 | 3,514.20 | +2,361.00 至 +3,748.70 |
| 已建立 TCP 的回显 RTT P99（µs） | 131.25 | 177.25 | −73.10 至 +11.90 |
| TCP 代理 CPU（ms/GiB） | 737.20 | 1,337.20 | −675.20 至 −424.80 |
| TCP 128 条空闲连接的私有提交量（MiB） | 2.75 | 69.55 | −67.23 至 −66.52 |
| UDP 请求（次/秒） | 30,271.55 | 24,369.95 | +5,582.70 至 +7,802.60 |
| UDP 批次 P99（µs） | 380.40 | 482.85 | −246.30 至 −84.50 |
| UDP 代理 CPU（ms/轮） | 180.00 | 398.50 | −328.00 至 −62.00 |

另做八轮原生路由规则的 CONNECT 对照。每次预热 32 条连接，再校验 256 次建连及单字节回显，以及一次对 `127.0.0.2` 的拒绝。端到端 P50 中位数为 414.20 和 473.80 µs，P99 中位数为 580.85 和 676.25 µs，代理 CPU 为每轮 78.00 和 140.50 ms，数值依次为 Corduit 与 V2Ray。P99 的逐轮配对差为 −385.10 至 +5.10 µs。另四轮带分段计时的最大样本均低于 2 ms。这次测量没有重现之前高于 15 ms 的回显尖峰。[CONNECT 正式与分段记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-v2ray-paired.txt)

复测时把 Windows x64 发行包放入 `-Assets` 指定的目录，使用 `-V2RayVersion 5.53.0 -Rounds 4`，再追加 `-Socks5Udp` 重跑 UDP。使用 `-RouteRules -Rounds 8` 采集 CONNECT 样本，另加 `-TraceStages` 可诊断各阶段。脚本核验 ZIP 的 SHA-256 和代理监听地址。[对照脚本](../scripts/compare-relay.ps1)

### 五内核 TCP 对照

同一 Windows x64 主机和驱动运行 Corduit、Concord 0.1.1+3、mihomo 1.19.36、sing-box 1.14.11 与 V2Ray 5.53.0。十轮合计校验 62.5 GiB。各内核在每个顺位出现两次，每种相邻顺序也出现两次。下表为十轮中位数。[复测命令、程序摘要与逐轮数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-five-tcp.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | V2Ray |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 1,355.95 | 1,484.35 | 1,385.00 | 169.10 | 241.05 |
| 下载（MiB/s） | 1,105.85 | 923.40 | 889.05 | 137.95 | 248.45 |
| 全双工（MiB/s） | 1,252.50 | 1,535.90 | 1,781.00 | 175.60 | 461.35 |
| 八路下载（MiB/s） | 4,066.05 | 6,205.35 | 6,045.55 | 2,760.45 | 3,965.75 |
| 已建立 TCP 的回显 RTT P99（µs） | 92.95 | 104.70 | 107.55 | 107.70 | 112.15 |
| 代理 CPU（ms/GiB） | 587.60 | 787.20 | 887.20 | 506.40 | 1,168.80 |
| 128 条空闲连接的私有提交量（MiB） | 2.72 | 6.11 | 64.60 | 60.66 | 69.01 |

Corduit 的 P99 中位数最低，十轮均低于 V2Ray。mihomo 的全双工吞吐中位数最高，sing-box 的 CPU 时间中位数最低。用 `-AllTcpPeers -V2RayVersion 5.53.0` 运行五内核对照，再用 `python scripts/summarize_relay.py <log> --five-tcp` 核对轮次顺序和工作负载。[对照脚本](../scripts/compare-relay.ps1) · [汇总工具](../scripts/summarize_relay.py)

## Surge 同机对照

在已激活 Surge 的 macOS 主机上使用同一架构的 Corduit Release 构建和 `relay` 驱动。Surge 配置 `socks5-listen = 127.0.0.1:6153`，等价直连规则使用 `FINAL,DIRECT`。TCP 和 UDP 分别运行驱动默认负载和 `--socks5-udp`，Corduit 使用驱动启动的代理。测量 Surge 时，设置 `CORDUIT_BENCH_PROXY=127.0.0.1:6153`，将 `CORDUIT_BENCH_PID` 指向该监听器的实际代理进程。CONNECT 对照用 `--route-rules`，两端均仅允许 `127.0.0.1/32` 并拒绝其他目标。Corduit 可用驱动的 `--serve <port> native` 启动相同规则。记录 macOS、Surge 及 Corduit 版本和逐轮顺序，TCP 与 UDP 均记录代理进程 CPU 用量。[驱动](../benches/relay.rs) · [Surge SOCKS5 与 UDP ASSOCIATE](https://manual.nssurge.com/policies/udp.html)

## WireGuard UDP 加密回环

2026-12-20 在 Windows x64、Rust 1.97.0 上对比 Corduit 0.4.8 的两次默认特性 Release 构建。两组均启用批量接收。A 使用 5 ms 套接字接收超时。B 同时等待隧道报文、应用写入通知和 IP 栈定时器。两组按 `ABBAABBA` 顺序各运行四次，每次启动独立测试进程。[逐轮数据及测试程序 SHA-256](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/wireguard-udp-windows-x64-2026-12-20.txt)

| 每轮分位数的中位数 | A 接收超时 | B 事件唤醒 |
| --- | ---: | ---: |
| P50 | 15,559.10 µs | 90.35 µs |
| P95 | 16,708.95 µs | 186.90 µs |
| P99 | 18,296.60 µs | 456.45 µs |

复测当前构建可运行 `cargo test --release --locked --lib wireguard_udp_round_trip_benchmark -- --ignored --nocapture --test-threads=1`。[测试程序](../src/engine/outbound/ip_stack/wireguard_tests.rs)在同一进程中创建两个用户态 IP 栈和 IPv4 回环套接字，内层 MTU 为 1420。单个 UDP 关联预热 32 次，随后逐次发送并校验 512 个含序号的 256 字节报文。往返时间从调用 `udp_submit` 前算到验证回包后，包含加解密、两端协议栈、线程调度和回显，排除握手与 DNS。

Windows 上的接收超时受定时器粒度和调度影响。B 的单轮 P99 在 213.2–1,236.6 µs 之间。测试期间宿主机另有 Android 构建任务。本批只测量本机串行往返，未测公网延迟、并发吞吐、CPU 占用或功耗。

## WireGuard TCP 加密回环

2026-12-20 在 Windows x64 使用 Rust 1.97.0、Corduit 0.4.8 默认特性 Release 构建和独立的 sing-box 1.14.10 对端。每轮重新启动两个进程并建立带预共享密钥的 IPv4 隧道。对端只将测试目标转发至本机回环监听器。[五轮原始数据及两个程序的 SHA-256](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/wireguard-tcp-windows-x64-2026-12-20.txt)

| 方向 | 应用载荷速率中位数 | 五轮范围 | 测试进程 CPU 时间中位数 |
| --- | ---: | ---: | ---: |
| 上传 | 69.68 MiB/s | 58.61–70.46 MiB/s | 328.125 ms |
| 下载 | 98.49 MiB/s | 94.95–101.48 MiB/s | 218.750 ms |

[测试程序](../src/engine/outbound/ip_stack/wireguard_tests.rs)在同一条内层 TCP 连接上双向各预热 8 个 32 KiB 块，再依次上传和下载各 512 块（16 MiB）。每个方向从启动传输线程前计时至接收端验证全部序号和内容、发送线程退出。Windows `GetProcessTimes` 统计测试进程所有线程的用户态和内核态时间，包含 Corduit、目标套接字和数据校验，不含独立对端。多线程 CPU 时间可以高于实际耗时。测试期间宿主机还有其他构建任务。这组数据只反映单条本机连接，未测公网带宽、并发容量或功耗。

复测时将 `CORDUIT_SING_BOX` 设为启用 WireGuard 和 gVisor 的 sing-box 可执行文件路径，运行 `cargo test --release --locked --lib wireguard_tcp_bulk_benchmark -- --ignored --nocapture --test-threads=1`。每轮两项速率分别按 16 MiB 除以实际秒数计算，再按方向取中位数。

## SOCKS5 UDP 多客户端回环

2026-12-24 在 Windows 11 x64 10.0.26300、Intel Core i7-11850H、Rust 1.100.1 上，使用 Corduit 0.4.9 工作树的默认特性 Release 构建。该次构建早于 OpenVPN 控制通道保护改动。[逐轮记录和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-24-socks5-udp.txt)可用于核对测量版本。

执行 `cargo bench --locked --bench relay -- --socks5-udp`。[驱动](../benches/relay/Code/udp.rs)在独立子进程中启动 SOCKS5 入口并直连 IPv4 回环目标。8 个客户端分别保持控制连接，每批各发送一份 256 字节报文，按批交替访问两个目标。目标端核对源端口互相隔离且保持稳定，再按客户端逆序发送两轮应答。驱动逐份核对来源、批次、客户端、应答编号和完整负载。

每轮预热 32 批，再计时 512 批。五轮均完整收到每轮 4,096 次请求对应的 8,192 份回复。下表列出五轮测量的中位数。整批计时从第一份请求发送前开始，到第 16 份回复校验完毕为止，包含驱动开销。内存仅对代理进程采样。

| 指标 | 中位数 |
| --- | ---: |
| 完成请求数 | 23,733.9 次/秒 |
| 每批完成时间 P50 / P95 / P99 | 333.0 / 383.5 / 427.6 µs |
| 每轮代理进程 CPU 时间 | 391 ms |
| 计时结束时工作集 | 11.69 MiB |
| 计时结束时私有提交量 | 4.22 MiB |
| 关闭客户端 4 秒后私有提交量 | 2.82 MiB |

共享主机上的这组数据只覆盖指定负载。批次耗时不能换算为单包 RTT，离散采样无法反映峰值内存，也未测量跨主机丢包和其他内核的相对性能。

## SOCKS5 UDP 配对测量

2026-12-24 在上述 Windows 主机上，用 Corduit 0.4.9 默认特性 Release 构建和 Concord **v0.1.0+3** 做了两组独立测量。每组 12 轮，奇数轮先运行 Corduit，偶数轮先运行 Concord。每次启动新的代理进程，使用同一组内相同的 Rust 驱动和上述 256 字节负载。两组共 48 次测量，全部完成。每组每个内核校验了 49,152 次计时请求和 98,304 份回复。[逐轮数据、程序摘要和启动记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-24-socks5-udp-paired.txt)

第一组中，Corduit 每个请求均交给工作线程，吞吐中位数为 29,625.40 次/秒，Concord 为 31,153.25 次/秒。配对差中位数为 −1,810.50 次/秒，区间为 [−2,933.00, −1,450.30]。第二组中，Corduit 在直连模式下对空闲关联的已有 IP 映射尝试非阻塞发送，省去一次负载复制和工作线程唤醒。以下是第二组结果。

| 指标 | Corduit 中位数 | Concord 中位数 | 配对差中位数 | 配对差区间 |
| --- | ---: | ---: | ---: | ---: |
| 完成请求数（次/秒） | 35,105.50 | 34,321.50 | +427.80 | [−1,067.70, +2,549.10] |
| 整批 P50（µs） | 220.75 | 223.70 | −2.00 | [−10.20, +5.20] |
| 整批 P95（µs） | 267.45 | 294.30 | −25.40 | [−57.10, +1.50] |
| 整批 P99（µs） | 320.35 | 370.55 | −42.85 | [−88.30, −23.50] |
| 代理 CPU 时间（ms/轮） | 156.00 | 257.50 | −109.00 | [−171.00, −32.00] |
| 计时结束工作集（MiB） | 11.21 | 18.71 | −7.49 | [−7.58, −7.39] |
| 计时结束私有提交量（MiB） | 3.83 | 6.20 | −2.35 | [−2.43, −2.25] |
| 关闭 4 秒后私有提交量（MiB） | 2.42 | 6.20 | −3.76 | [−3.85, −3.68] |

每轮的 P50、P95、P99 分别取 512 批耗时升序排列后的第 256、487、507 项。表中先按轮计算 Corduit 减 Concord，再将 12 个差值排序，取第 6、7 项的均值为配对差中位数，取第 3、10 项为区间端点。在各轮独立且差值来自连续分布的假设下，双侧符号检验给出的中位数置信区间覆盖率约为 96.14%。共享主机的调度、CPU 计时精度和轮间相关性都可能影响结果，区间仅供判断本次波动范围。

第二组中，Corduit 的整批 P99、进程 CPU 时间和内存样本较低。吞吐、P50 和 P95 的配对差区间均跨零。两组测量时段不同，Concord 的吞吐也有变化，不能把两组中位数之差全部归因于代码改动。本次只测试 IPv4 回环直连，未经过加密代理、规则选路或系统 TUN。

复测时按下节准备驱动和 Concord 发布文件，运行 `.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -Rounds 12 -Socks5Udp`。该模式只需 Concord 和本地驱动。测量主机的脚本执行策略为 `Restricted`，本次通过独立进程直接调用驱动，未运行脚本文件。

## 四个内核的 SOCKS5 DIRECT 环回对照

各批次按驱动 SHA-256 区分，同一版本号下的构建单独统计。基准按代理进程采集 CPU 时间和内存。运行时接口的系统 CPU 统计使用 `GetSystemTimes`，在超过 64 个逻辑处理器的机器上仅覆盖调用线程所属的主处理器组。

2026-12-19 至 2026-12-25 的测量使用同一台 Windows x64 主机，系统版本为 `10.0.26300`，处理器为 Intel Core i7-11850H，16 个逻辑处理器。每个批次的四个内核使用同一个 [Rust 驱动](../benches/relay.rs)，按下表的符号依次运行 `ABDC`、`BCAD`、`CDBA`、`DACB`。每轮每个内核各启动一次，四轮中每个内核在各顺位出现一次。

### 构建和校验

| 符号 | 来源 | 文件 | SHA256 |
|---|---|---|---|
| A | Corduit `0.4.9`，本机 `rustc 1.100.1`，默认特性，Release 构建 | 12 月 24 日 `relay.exe` | `64a4eb4da1bc2fb646ed071ae3033b48b04a7debd00e951f9409e9df8f0ba070` |
| A | Corduit `0.4.6`，本机 `rustc 1.100.1`，默认特性，bench 优化构建 | 12 月 19 日 `relay.exe` | `f573cf295ea569373022d7bbc6c058c9e4c4d05f386b42f7d176ad45e904b7a4` |
| B | [Concord v0.1.0+3](https://github.com/concord-net/concord/releases/tag/v0.1.0%2B3) | `concord-v0.1.0.3-x86_64-pc-windows-msvc.exe` | `6ddccdbb94b4fb5de537ea2f649142a4fca306826711729fd099ef42cbb94d42` |
| C | [mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) | `mihomo-windows-amd64-v1.19.35.zip` | `802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18` |
| D | [sing-box v1.14.10](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) | `sing-box-1.14.10-windows-amd64.zip` | `d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77` |

12 月 24 日的 0.4.9 构建基于 `77c343d2e75adcaf1d7392b63d5ec19dc3c48d72`，与 UDP 配对测量第二组使用同一可执行文件。12 月 19 日的 RecurseX 与 TUN 集成构建及后续的停机快照修复构建都基于 `5003fbc0f62bc04f63fc2607adecf4846fec961a`。各次测量均包含构建时的工作区改动。基准流量只经过 SOCKS5 DIRECT，衡量本机 TCP 转发成本。加密出站、上游 DNS、系统 TUN 和 Smart 选路均未参与。

Concord 可执行文件及 mihomo、sing-box 发布包的 SHA-256 均已与官方 GitHub Releases API 返回的 `digest` 核对。脚本还校验从两个 ZIP 中提取的可执行文件，任一哈希不匹配即终止。复测时保留表中的文件名，将三个发布文件放在同一目录。将 `$releaseDirectory` 设为该目录路径，在项目根目录运行以下命令。

```powershell
$relayExe = cargo bench --locked --bench relay --no-run --message-format=json-render-diagnostics |
    ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.target.name -eq 'relay' -and $_.executable } |
    Select-Object -ExpandProperty executable
if ($LASTEXITCODE -ne 0 -or !$relayExe) { throw 'relay build failed' }
.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -Rounds 4
```

### 工作负载和采样

[Windows 对照脚本](../scripts/compare-relay.ps1) 每次为代理和驱动建立独立工作目录与子进程环境，使用动态分配的 `127.0.0.1` 端口，启动后按 PID 检查监听地址。目标由驱动在本地创建。仅发送数字 IPv4 地址与合成字节，不加载用户配置，不启用 DNS 服务、TUN、系统路由接管或系统代理。测试按顺序运行，每次结束后回收子进程。

- 一条隧道完成双向标记交换后等待 1 秒采预热值，扩至 128 条并再等 1 秒采空闲值。增量相对首条隧道，连接关闭后再等 4 秒取样。工作集包含共享页，私有提交量不等于常驻物理内存。
- 单路上传和下载各 256 MiB，全双工两个方向各 256 MiB，八路并发下载每路 32 MiB。每次共校验 1.25 GiB。吞吐计时包含驱动生成和校验数据的时间，全双工和八路均按合计字节计算。CPU 仅统计代理 PID 从空闲采样到传输结束的累计 CPU 时间差，除以 1.25 GiB。
- 传输采样后，驱动用一条未参与批量传输的隧道串行回显单字节。按从零开始的下标，当前驱动取 `9`，复用首条隧道的历史负载取 `8`。驱动两端开启 `TCP_NODELAY`，预热 32 次，再逐次计时并校验 512 次，按向上取整的秩取 P50、P95、P99。RTT 包含本机套接字、调度与回显开销，排除 SOCKS5 握手。

### c306efd 与新版对端的 TCP 对照

2026-12-25 用 Rust 1.100.1 和默认特性重新构建 `c306efd` 的 `relay` 基准。Concord 沿用 `v0.1.1+3`，另两个对端升级至 [mihomo v1.19.36](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) 和 [sing-box v1.14.11](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11)。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-four-tcp-c306efd.txt)含命令、四个文件的 SHA-256 和全部样本。32 次测量共建立 4,096 条隧道，校验 40 GiB。表中为八轮中位数，最后一列按 Concord、mihomo、sing-box 的顺序统计同轮胜场。

| 指标 | Corduit 0.4.9 | Concord v0.1.1+3 | mihomo v1.19.36 | sing-box 1.14.11 | Corduit 胜场（各 8 轮） |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 909.60 | 1,197.15 | 1,148.05 | 154.25 | 3 / 3 / 8 |
| 下载（MiB/s） | 990.65 | 871.40 | 758.40 | 167.55 | 3 / 5 / 8 |
| 全双工合计（MiB/s） | 1,344.80 | 1,149.35 | 1,814.20 | 267.10 | 7 / 0 / 8 |
| 八路下载合计（MiB/s） | 7,183.70 | 5,997.65 | 4,888.95 | 2,083.65 | 7 / 7 / 7 |
| RTT P50（µs） | 50.50 | 56.05 | 62.60 | 60.40 | 5 / 7 / 7 |
| RTT P95（µs） | 89.45 | 91.80 | 96.15 | 100.50 | 4 / 7 / 7 |
| RTT P99（µs） | 123.30 | 116.25 | 127.40 | 138.60 | 2 / 6 / 5 |
| 代理 CPU（ms/GiB） | 700.00 | 918.80 | 1,000.00 | 712.40 | 8 / 8 / 4 |
| 128 条空闲连接私有提交量（MiB） | 2.71 | 6.05 | 66.28 | 60.90 | 8 / 8 / 8 |
| 传输结束工作集（MiB） | 11.39 | 19.26 | 32.21 | 42.30 | 8 / 8 / 8 |

对照 Concord，代理 CPU 中位数低 23.81%，上传低 24.02%，RTT P99 高 6.06%。下载中位数高 13.68%，但同轮只赢三次，配对差中位数为 −58.65 MiB/s。八路下载中位数高 19.78%，第八轮只有 1,395.60 MiB/s。与下方上一批相比，上传和八路下载的方向都变了。两批共 16 轮，Corduit 的代理 CPU 和两项内存样本每轮都低于 Concord，mihomo 的全双工吞吐每轮都高于 Corduit。这项回环测试不经过 QUIC，不能用来判断 UDP 分配优化的收益。

复测时按上方命令构建驱动，将 `$releaseDirectory` 指向本批三个发布文件所在的目录。第二条命令可直接复算已归档的结果。

```powershell
.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -ConcordVersion 0.1.1+3 -MihomoVersion 1.19.36 -SingBoxVersion 1.14.11 -Rounds 8
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-four-tcp-c306efd.txt --four-tcp
```

### 四内核八轮 TCP 复测

2026-12-25，Windows 11 x64，Intel Core i7-11850H。沿用[双内核对照](#转发缓冲区调整后的回环对照)的 `b0fa3a8` 默认特性 Release 驱动和 Concord `v0.1.1+3`，加入上表的 mihomo 和 sing-box。两个完整周期中，每个内核在每个顺位运行两次，32 次测量共校验 40 GiB。下表列出各项中位数，胜场按同一轮比较，顺序为 Concord、mihomo、sing-box。吞吐越高越好，其余指标越低越好。[运行命令、SHA-256 和逐轮记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-four-tcp.txt)

| 指标 | Corduit 0.4.9 | Concord v0.1.1+3 | mihomo v1.19.35 | sing-box 1.14.10 | Corduit 胜场（各 8 轮） |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 1,293.80 | 1,220.00 | 1,186.65 | 163.15 | 2 / 5 / 8 |
| 下载（MiB/s） | 1,007.45 | 877.85 | 841.15 | 174.90 | 6 / 6 / 8 |
| 全双工合计（MiB/s） | 1,313.15 | 1,208.20 | 1,705.40 | 262.95 | 7 / 0 / 8 |
| 八路下载合计（MiB/s） | 5,283.15 | 5,925.90 | 4,978.55 | 2,214.55 | 4 / 3 / 6 |
| RTT P50（µs） | 53.20 | 62.00 | 64.05 | 64.45 | 6 / 8 / 8 |
| RTT P95（µs） | 87.95 | 86.60 | 96.85 | 97.35 | 4 / 7 / 8 |
| RTT P99（µs） | 122.00 | 130.75 | 122.25 | 128.90 | 5 / 5 / 4 |
| 代理 CPU（ms/GiB） | 694.00 | 874.80 | 1,025.20 | 594.00 | 8 / 8 / 2 |
| 128 条空闲连接私有提交量（MiB） | 2.72 | 6.10 | 63.71 | 60.84 | 8 / 8 / 8 |
| 传输结束工作集（MiB） | 11.36 | 19.22 | 31.07 | 42.20 | 8 / 8 / 8 |

对照 Concord，Corduit 上传中位数高 6.05%，但八轮仅两轮更快，逐轮差值的中位数为 −72.55 MiB/s。八路下载范围为 2,156.80 至 6,978.60 MiB/s，中位数低 10.85%。mihomo 的全双工吞吐八轮均高于 Corduit，sing-box 的代理 CPU 中位数最低。Corduit 的两项内存样本各轮均最低。每个采样点只覆盖代理进程，无法反映峰值或整机功耗。

复测时在上方命令中指定 `-ConcordVersion 0.1.1+3 -Rounds 8`，将输出保存为 UTF-8。下列命令核对顺位、轮次、负载和采样值，再计算中位数及胜场。

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-25-four-tcp.txt --four-tcp
```

### 0.4.9 的十二轮 TCP 对照

2026-12-24 按上述顺序连续运行三个四轮周期。四个内核分别在各顺位出现三次，共 48 次测量，校验 60 GiB 数据。宿主机拒绝执行脚本文件，测量通过独立进程直接启动各代理和驱动，未改变执行策略。所有正式测量均完成。[逐轮记录和可执行文件摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-24-socks5-tcp-paired.txt)

下表前四列数值为各内核的 12 轮中位数。末列给出同轮 Corduit 减 Concord 的配对差中位数和双侧 96.14% 符号检验区间，计算方法与 [UDP 测量](#socks5-udp-配对测量)相同。每轮 RTT 分位数取自 512 次单字节回显。

| 指标 | Corduit 0.4.9 | Concord v0.1.0+3 | mihomo v1.19.35 | sing-box 1.14.10 | 配对差及区间 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | 1,152.90 | 1,323.95 | 1,447.50 | 161.70 | −54.75 [−404.50, +462.00] |
| 下载（MiB/s） | 834.80 | 889.25 | 999.05 | 161.95 | −61.30 [−401.00, +516.30] |
| 全双工合计（MiB/s） | 1,359.70 | 1,434.80 | 1,547.40 | 191.75 | −88.45 [−245.20, +104.40] |
| 八路下载合计（MiB/s） | 4,705.05 | 5,842.05 | 4,885.20 | 1,518.75 | −1,298.65 [−3,875.60, +1,080.20] |
| RTT P50（µs） | 47.20 | 50.70 | 52.55 | 50.75 | −4.30 [−9.40, +1.10] |
| RTT P95（µs） | 90.35 | 84.25 | 82.75 | 80.65 | +0.25 [−17.60, +18.00] |
| RTT P99（µs） | 126.60 | 121.00 | 109.90 | 115.25 | +4.05 [−33.80, +31.00] |
| 代理 CPU（ms/GiB） | 618.80 | 824.80 | 887.60 | 600.00 | −212.00 [−287.20, −162.40] |
| 128 条空闲连接工作集（MiB） | 10.58 | 18.43 | 28.19 | 36.30 | −7.83 [−7.86, −7.81] |
| 128 条空闲连接私有提交量（MiB） | 2.70 | 6.03 | 63.72 | 60.99 | −3.34 [−3.38, −3.32] |
| 传输结束工作集（MiB） | 11.27 | 18.80 | 31.11 | 42.19 | −7.54 [−7.60, −7.50] |
| 传输结束私有提交量（MiB） | 3.42 | 6.44 | 67.27 | 67.72 | −3.02 [−3.07, −2.96] |
| 关闭 4 秒后私有提交量（MiB） | 2.88 | 5.78 | 67.49 | 68.02 | −2.91 [−2.95, −2.75] |

在本次负载下，Corduit 的代理 CPU 时间和工作集低于 Concord，四项吞吐中位数也均低于 Concord。吞吐与 RTT 的配对差区间均跨零，轮间波动较大。进程 CPU 时间不包含驱动，也无法代表整机功耗。共享主机上的回环吞吐不能外推到真实网卡、移动设备或加密链路。

### 引擎停机快照修复构建

驱动 SHA-256 为 `f573cf295ea569373022d7bbc6c058c9e4c4d05f386b42f7d176ad45e904b7a4`。首次测量在第四轮启动 sing-box 时中断。原脚本未区分进程提前退出与监听超时。[前三轮的 12 条记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-shutdown-interrupted.txt)单独保留，SHA-256 为 `8ffcf5e050a923e217621ade73071a0e66153accbc9477b1c896901a62774ef7`。该批缺少第四轮，未纳入四轮统计。脚本随后将启动错误分开报告，保留原有的 10 秒启动时限。

第二次测量在第二轮测试 mihomo 时中断。驱动收到 SOCKS5 成功应答后，目标监听器在 10 秒内未接受到连接，Windows 返回错误 10035。[已完成的 5 条记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-shutdown-interrupted-2.txt)的 SHA-256 为 `35326dfe7de795f11c3cf7e930f25c7cfb1863c3494b49178b91b400aaf7aeae`。中断后读到的整机 CPU 占用率为 96%，单次采样不足以确定原因。

第三次测量前，间隔约 5 秒采集整机 CPU 占用率，连续两次低于 65% 后从第一轮重新开始。启动前两次读数分别为 60% 和 43%。测量期间未限制其他进程或剔除慢样本。[四轮完整记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-shutdown.txt) 的 SHA-256 为 `6685ccd5c8f0076ceb907769383f75ceca37fbc9bc1b3d6b19d394f116084ddd`。16 个独立代理进程共校验 20 GiB，每格列出中位数及最小至最大值。RTT 先按轮计算分位数。

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 预热私有提交 MiB | 1.867 (1.863–1.910) | 4.877 (4.859–5.125) | 59.873 (59.516–60.102) | 56.725 (56.602–56.980) |
| 空闲私有提交 MiB | 2.684 (2.648–2.711) | 6.080 (5.988–6.313) | 63.635 (63.504–63.809) | 60.732 (60.648–60.992) |
| 私有提交增量 MiB | 0.799 (0.777–0.844) | 1.197 (1.105–1.223) | 3.801 (3.629–3.988) | 4.049 (3.828–4.148) |
| 传输后私有提交 MiB | 3.297 (2.957–3.355) | 6.420 (6.355–6.781) | 67.055 (66.582–67.969) | 67.430 (67.129–67.949) |
| 关闭后私有提交 MiB | 2.820 (2.598–2.859) | 5.723 (5.398–5.922) | 67.773 (66.770–68.727) | 68.453 (67.711–69.746) |
| 空闲工作集 MiB | 10.330 (10.309–11.145) | 18.557 (18.438–32.656) | 28.408 (28.082–28.855) | 36.547 (36.391–36.680) |
| 工作集增量 MiB | 0.637 (0.625–0.664) | 1.180 (1.156–1.203) | 3.723 (3.648–4.000) | 4.197 (4.020–4.281) |
| CPU ms/GiB | 1062.80 (812.80–1162.40) | 1293.60 (1137.60–1387.20) | 1456.00 (1400.00–1536.80) | 994.00 (837.60–1263.20) |
| 上传 MiB/s | 770.10 (331.30–1144.10) | 781.45 (681.30–943.90) | 564.35 (372.70–657.40) | 91.35 (82.20–160.10) |
| 下载 MiB/s | 816.15 (536.10–1080.40) | 674.25 (412.90–740.00) | 481.85 (401.80–832.20) | 88.90 (80.80–137.40) |
| 全双工 MiB/s | 686.50 (492.40–852.70) | 678.65 (611.90–823.20) | 796.15 (645.90–1056.80) | 180.90 (162.30–237.50) |
| 八路下载 MiB/s | 5070.65 (1594.80–6820.00) | 3688.15 (2551.50–4859.70) | 2024.45 (1176.60–2959.30) | 1808.45 (1022.20–2394.90) |
| RTT P50 µs | 74.35 (65.70–74.80) | 72.90 (71.70–89.90) | 90.40 (83.40–135.40) | 108.70 (87.70–121.70) |
| RTT P95 µs | 118.15 (103.20–138.60) | 125.85 (114.80–133.60) | 300.95 (129.60–2585.30) | 428.55 (127.80–5586.00) |
| RTT P99 µs | 174.55 (151.20–849.20) | 179.00 (132.60–215.40) | 683.15 (177.70–9239.60) | 692.90 (153.20–10512.30) |

相对 Concord，Corduit 空闲私有提交量中位数低 55.86%，每 GiB 的 CPU 时间少 17.84%，单路和八路下载吞吐分别高 21.05% 和 37.48%，上传吞吐低 1.45%。Concord 的 P50 最低，Corduit 的 P95 和 P99 最低，mihomo 的全双工吞吐最高，sing-box 的每 GiB CPU 时间最少。Corduit 八路下载最低值为 1,594.80 MiB/s，低于 Concord 的最低值。两者吞吐和延迟区间重叠，四轮数据不足以确定长期排名。

### RecurseX 与 TUN 集成构建

本批驱动 SHA-256 为 `47ee73d6b565cfac5cd6418ef09da2b4ea8bde70cb5e939eaff2308438d16099`，早于直接嵌入引擎的停机快照修复。[逐轮记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-recursex-tun.txt) 的 SHA-256 为 `4678c08ecea86be082f8eeef42eec832ddbde570c0822037ac3c33f74936ed1d`。四轮共 16 个进程，校验 20 GiB。表中为中位数和最小至最大值。

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 预热私有提交 MiB | 1.889 (1.867–1.895) | 4.844 (4.813–5.059) | 59.662 (59.320–59.887) | 56.795 (56.707–57.430) |
| 空闲私有提交 MiB | 2.689 (2.648–2.695) | 6.092 (6.055–6.273) | 63.770 (63.656–63.879) | 61.094 (60.789–61.281) |
| 私有提交增量 MiB | 0.797 (0.781–0.809) | 1.240 (1.215–1.258) | 4.189 (3.828–4.336) | 4.129 (3.770–4.504) |
| 传输后私有提交 MiB | 3.375 (3.270–3.453) | 6.488 (6.445–6.738) | 67.330 (67.063–67.836) | 67.693 (67.000–68.539) |
| 关闭后私有提交 MiB | 2.852 (2.801–2.914) | 5.719 (5.605–5.895) | 67.762 (67.332–68.035) | 67.869 (67.723–68.816) |
| 空闲工作集 MiB | 10.342 (10.320–11.133) | 18.482 (18.453–32.766) | 28.283 (28.156–28.656) | 36.451 (36.316–36.688) |
| 工作集增量 MiB | 0.631 (0.625–0.641) | 1.213 (1.199–1.230) | 3.869 (3.664–3.883) | 4.291 (4.102–4.328) |
| CPU ms/GiB | 843.60 (774.40–937.60) | 1056.40 (975.20–1075.20) | 1174.80 (1024.80–1312.80) | 874.80 (524.80–975.20) |
| 上传 MiB/s | 1012.75 (787.70–1392.10) | 1018.20 (792.40–1141.10) | 974.55 (713.10–995.00) | 97.00 (92.20–120.00) |
| 下载 MiB/s | 1194.75 (1072.20–1354.70) | 891.90 (745.40–1118.90) | 880.70 (872.10–994.50) | 96.05 (88.50–99.40) |
| 全双工 MiB/s | 922.90 (763.20–1118.50) | 956.90 (755.80–1003.70) | 1119.00 (669.80–1286.90) | 193.35 (182.20–211.20) |
| 八路下载 MiB/s | 5815.40 (5542.40–6775.70) | 4465.10 (4144.20–4868.20) | 3977.10 (3760.80–4443.10) | 2932.80 (2038.30–4012.90) |
| RTT P50 µs | 74.50 (58.60–78.40) | 74.80 (66.30–81.10) | 81.00 (78.80–81.90) | 79.35 (74.20–94.40) |
| RTT P95 µs | 116.05 (102.40–128.40) | 113.40 (98.00–122.90) | 118.35 (114.00–124.80) | 112.90 (108.00–139.90) |
| RTT P99 µs | 182.15 (130.20–243.50) | 172.15 (118.20–208.30) | 153.20 (139.30–178.30) | 148.40 (120.80–195.10) |

与 Concord 相比，Corduit 的空闲私有提交量中位数低 55.85%，每 GiB 消耗的 CPU 时间少 20.14%，单路和八路下载分别高 33.96% 和 30.24%。Concord 上传中位数最高，mihomo 全双工中位数最高，sing-box 的 P95 和 P99 最低。共享主机的单路上传和延迟区间重叠，四轮数据无法确定长期排名。

### 依赖裁剪前的历史构建

该构建基于 `ac337192bd44f0030a30425480fa410b9921c769` 及当时的工作区，驱动 SHA-256 为 `46095a3fc8d03b98a4c71f9cf1ba92565365205b33749dea8772848877c2d5dd`。

[逐轮数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-bounded.txt) 的 SHA-256 为 `61220e930f5a36202060c1a05960b5ec74a1c4c92feca0df12a8b7f2bf2998ed`。共 16 次测量，校验 20 GiB 数据。内存字段从字节换算为 MiB。每格列出四轮中位数和最小至最大值，RTT 先按轮计算分位数。所有轮次均计入结果。

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 预热私有提交 MiB | 1.889 (1.871–1.922) | 4.813 (4.789–4.906) | 59.584 (59.328–59.934) | 57.270 (56.848–57.527) |
| 空闲私有提交 MiB | 2.668 (2.664–2.754) | 6.047 (6.035–6.152) | 63.826 (63.320–64.027) | 61.230 (61.137–61.320) |
| 私有提交增量 MiB | 0.789 (0.773–0.832) | 1.238 (1.227–1.258) | 4.098 (3.992–4.383) | 3.955 (3.793–4.301) |
| 传输后私有提交 MiB | 3.391 (3.359–3.430) | 6.479 (6.387–6.578) | 67.209 (67.059–67.836) | 67.408 (67.301–67.832) |
| 关闭后私有提交 MiB | 2.850 (2.836–2.926) | 5.707 (5.594–5.770) | 67.523 (67.367–67.992) | 68.199 (67.566–68.539) |
| 空闲工作集 MiB | 10.197 (10.195–20.297) | 18.510 (18.367–32.691) | 28.299 (28.133–28.809) | 36.580 (36.484–36.973) |
| 工作集增量 MiB | 0.631 (0.617–0.664) | 1.215 (1.195–1.234) | 3.906 (3.828–3.922) | 4.117 (3.871–4.211) |
| CPU ms/GiB | 731.20 (575.20–936.80) | 1024.80 (800.00–1250.40) | 1018.80 (949.60–1150.40) | 756.40 (450.40–1012.00) |
| 上传 MiB/s | 855.65 (495.70–1142.50) | 1077.50 (634.80–1177.80) | 1125.05 (1062.00–1308.40) | 108.75 (105.80–111.50) |
| 下载 MiB/s | 640.95 (457.00–1469.30) | 877.75 (452.70–1133.60) | 895.65 (893.90–1012.70) | 105.30 (93.30–112.90) |
| 全双工 MiB/s | 965.55 (765.70–1141.40) | 956.55 (669.60–1375.40) | 1178.35 (1047.50–1559.30) | 177.80 (173.20–236.30) |
| 八路下载 MiB/s | 5448.05 (5059.70–5929.40) | 4408.30 (4018.00–4686.20) | 3925.95 (3741.10–5431.20) | 2323.75 (1381.20–3777.70) |
| RTT P50 µs | 63.30 (47.00–88.40) | 58.95 (45.10–79.70) | 68.90 (53.60–87.30) | 53.30 (50.90–75.10) |
| RTT P95 µs | 110.75 (81.90–146.00) | 100.75 (95.70–119.20) | 111.80 (102.80–119.90) | 97.10 (84.30–117.30) |
| RTT P99 µs | 137.15 (106.20–293.50) | 146.60 (133.70–177.80) | 142.15 (134.20–165.30) | 121.40 (118.20–162.40) |

Corduit 的空闲私有提交量在四轮内均低于其余三个内核。其 CPU 时间中位数最低，但与 sing-box 的取值范围明显重叠。八路下载中位数最高，单路上传和下载则低于 Concord 与 mihomo。mihomo 的全双工吞吐中位数最高，sing-box 的三个 RTT 分位数中位数均最低。共享主机上各轮波动较大，四轮数据不足以推断长期排名。

### 开发阶段的构建记录

[共享传输接入后的测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-transports.txt) 使用驱动 `7901cc5056bce7feafaee9a2e661c9b7dfa86fb01c13a70be5681e31152a6f7d`，数据 SHA-256 为 `18e9b61ae5b9830ab843ad6dac796e1c1cbb3df9f4c450fc052702232f5d608d`。此时尚未加入 VMess 满载时的活动流保护、Windows DNS 接口筛选和正则量词字段检查。四轮中 Corduit 的空闲私有提交量中位数为 2.668 MiB，CPU 时间为 794.00 ms/GiB，单路上传和下载为 1,188.80 和 687.00 MiB/s，全双工为 858.75 MiB/s，八路下载为 5,686.15 MiB/s，RTT P95 为 137.00 µs。

#### VLESS gRPC 与 UDP 共享调度构建

下表使用驱动 `84948a2e1b0684686576f43c83130a9be5777df769083db8ba51409049287fd9`，早于 VMess 和 Trojan 接入共享传输。

[原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-final.txt) 包含四轮共 16 次独立测量，总计校验 20 GiB 载荷。文件 SHA-256 为 `1292d657a24954ff89495d4c50083dd68d29d6245cc65b907969331e9bb40af7`。内存原始字段以字节计。表中为各内核四轮的中位数，括号内为最小值和最大值。RTT 按轮计算分位数后再取中位数。慢轮次和延迟尖峰均保留。

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 预热私有提交 MiB | 1.889 (1.855–1.938) | 4.738 (4.648–4.891) | 59.703 (59.352–59.949) | 57.146 (56.313–57.273) |
| 空闲私有提交 MiB | 2.680 (2.633–2.719) | 5.986 (5.941–6.031) | 63.848 (63.492–63.938) | 61.076 (60.051–61.508) |
| 私有提交增量 MiB | 0.779 (0.773–0.809) | 1.248 (1.141–1.293) | 4.084 (3.930–4.320) | 3.869 (3.738–4.355) |
| 传输后私有提交 MiB | 3.328 (2.910–3.461) | 6.371 (6.262–6.383) | 67.146 (66.867–67.441) | 67.189 (67.059–67.547) |
| 关闭后私有提交 MiB | 2.850 (2.512–2.949) | 5.619 (5.457–5.863) | 67.570 (67.168–68.473) | 67.787 (67.555–68.746) |
| 空闲工作集 MiB | 10.217 (10.199–20.250) | 18.453 (18.391–32.688) | 28.373 (28.281–28.602) | 36.402 (36.152–36.809) |
| 工作集增量 MiB | 0.619 (0.613–0.641) | 1.240 (1.117–1.266) | 3.898 (3.688–4.016) | 4.135 (4.012–4.332) |
| CPU ms/GiB | 881.20 (787.20–1088.00) | 1112.40 (937.60–1287.20) | 1031.60 (975.20–1400.00) | 818.80 (475.20–1212.80) |
| 上传 MiB/s | 672.35 (444.70–1132.90) | 995.40 (765.60–1322.80) | 1089.15 (385.90–1209.10) | 130.85 (111.80–146.20) |
| 下载 MiB/s | 632.45 (497.00–899.30) | 686.30 (548.80–907.50) | 632.55 (266.40–751.40) | 112.65 (80.40–120.30) |
| 全双工 MiB/s | 820.60 (383.00–1005.80) | 890.40 (472.60–1167.30) | 1535.35 (554.50–1875.80) | 219.10 (106.20–226.00) |
| 八路下载 MiB/s | 4616.60 (1028.50–6642.70) | 4308.35 (1003.30–5670.80) | 4252.65 (1315.70–4811.90) | 2196.95 (396.10–2370.90) |
| RTT P50 µs | 66.25 (52.60–69.30) | 68.50 (59.30–84.70) | 68.55 (64.20–82.70) | 74.75 (71.20–77.20) |
| RTT P95 µs | 114.40 (95.60–125.70) | 118.00 (106.10–128.00) | 118.10 (111.80–13192.40) | 123.60 (117.20–1711.50) |
| RTT P99 µs | 169.95 (121.90–273.40) | 175.75 (170.60–180.00) | 164.75 (146.50–19454.70) | 177.05 (152.00–4481.50) |

本组测量中，Corduit 的空闲私有提交量和工作集最低，八路下载中位数最高。其八路吞吐在 1,028.50 至 6,642.70 MiB/s 之间波动，与其他内核的区间重叠。mihomo 的上传和全双工吞吐中位数最高，Concord 单路下载最高，sing-box 每 GiB 消耗的 CPU 时间最少。共享主机上的四轮测量不足以确定稳定的吞吐或延迟排名。

#### 最早两次独立测量

两次测量均使用同一工作负载、相同轮次顺序和相同版本的三个对照内核。下表保留初次测量的中位数与极差。不同构建的样本单独报告，不能用跨批次的差值估算某一项代码改动的收益。

- [首次快照](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19.txt) 在导入模块尚未完成时使用基线提交中的 `src/engine/config.rs`，其余源文件和依赖来自当时的工作区。驱动 SHA-256 为 `2c1ae717da885c703c6ab59eec19e7deccf5bc3f9418704098fad526ec91143d`。
- [配置导入完成后的工作区](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-integrated.txt) 已包含完整的导入模块，早于后续 gRPC、GEOIP 校验和 VLESS UDP 共享调度改动。驱动 SHA-256 为 `48a63de61015d309c44f5bf73842dae6273333a80ced307ce1ea72e7161b037c`。该批次 Corduit 的空闲私有提交中位数为 2.688 MiB，CPU 时间为 762.40 ms/GiB，单路上传和下载分别为 496.75 和 918.55 MiB/s。

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 预热私有提交 MiB | 1.877 (1.836–1.914) | 4.875 (4.805–4.926) | 59.469 (58.953–59.859) | 56.990 (56.590–57.148) |
| 空闲私有提交 MiB | 2.658 (2.613–2.695) | 6.035 (5.949–6.113) | 63.693 (63.672–63.777) | 60.791 (60.457–61.609) |
| 私有提交增量 MiB | 0.779 (0.770–0.793) | 1.162 (1.090–1.238) | 4.256 (3.828–4.746) | 3.873 (3.719–4.465) |
| 传输后私有提交 MiB | 3.328 (3.203–3.406) | 6.443 (6.379–6.535) | 66.936 (66.746–67.918) | 67.803 (66.855–68.461) |
| 关闭后私有提交 MiB | 2.832 (2.719–2.867) | 5.707 (5.410–5.844) | 67.943 (67.160–68.520) | 68.891 (67.840–69.438) |
| 空闲工作集 MiB | 10.252 (10.227–11.059) | 18.467 (18.320–32.602) | 28.277 (28.195–28.516) | 36.205 (36.188–36.844) |
| 工作集增量 MiB | 0.619 (0.605–0.629) | 1.146 (1.125–1.215) | 3.928 (3.766–4.125) | 3.984 (3.840–4.078) |
| CPU ms/GiB | 881.20 (800.00–987.20) | 1094.00 (1062.40–1449.60) | 1444.00 (1287.20–1524.80) | 881.20 (562.40–1074.40) |
| 上传 MiB/s | 944.40 (732.60–1325.60) | 811.30 (288.30–1033.80) | 510.30 (364.60–945.40) | 91.45 (84.90–103.60) |
| 下载 MiB/s | 895.30 (716.90–1030.90) | 813.00 (295.00–985.60) | 394.30 (211.00–541.80) | 85.20 (55.40–100.70) |
| 全双工 MiB/s | 870.80 (629.20–960.40) | 835.10 (326.70–1031.50) | 610.10 (499.60–1225.80) | 209.80 (184.90–240.80) |
| 八路下载 MiB/s | 3235.20 (2599.50–6526.30) | 4347.25 (855.40–4556.00) | 1558.80 (695.60–4249.90) | 1630.10 (801.40–2108.20) |
| RTT P50 µs | 71.10 (66.60–81.40) | 69.55 (61.10–94.00) | 105.40 (68.10–169.80) | 100.05 (90.60–132.20) |
| RTT P95 µs | 127.10 (112.80–250.40) | 128.35 (101.70–142.10) | 1733.10 (107.40–7111.50) | 408.15 (138.00–3490.30) |
| RTT P99 µs | 201.20 (144.50–637.70) | 173.00 (144.10–344.80) | 4399.20 (128.10–14757.80) | 821.45 (177.20–18421.90) |

首次快照中，Corduit 的空闲私有提交最低，单路上传、下载和全双工吞吐中位数最高。Concord 的八路下载中位数最高，RTT P50 和 P99 最低。Corduit 与 sing-box 的每 GiB CPU 时间中位数相同。

这是一台共享主机上的短时测量。未更改主机设置、绑定 CPU 或控制其他任务的调度。单次吞吐及尾延迟会受调度、内存回收和驱动本身影响，四轮数据不足以稳定估计长尾。不同程序带有各自的运行时和构建选项，进程总量包含这些固定开销。结果仅适用于本机 IPv4 SOCKS5 DIRECT 的合成 TCP 流量，不能外推到真实网络、TUN、UDP、DNS、加密出站或移动设备。

## VLESS、VMess 和 Trojan 互通验证

[互通测试](../src/engine/outbound/vless/interop.rs) 使用独立的 Xray 进程和临时 UUID，仅监听 IPv4 环回地址，目标限制为 `127.0.0.1` 与 `::1`。本次验证使用 [Xray v26.11.9](https://github.com/XTLS/Xray-core/releases/tag/v26.11.9) 的 Windows x64 版本，发布包 SHA-256 为 `1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d`，可执行文件 SHA-256 为 `1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185`。

复测时将已核验的 Xray 可执行文件与专用于本次测试的 `localhost` 自签名证书 `cert.pem` 和私钥 `key.pem` 放在同一个临时目录。将 `CORDUIT_XRAY_DIR` 指向该目录后，在项目根目录执行下列命令。

```powershell
cargo test --locked --all-features --lib xray_loopback -- --ignored --test-threads=1 --nocapture
```

三个协议各覆盖原生 TLS、WebSocket、XHTTP `stream-one`、`stream-up`、`packet-up` 和 gRPC `Tun`、`TunMulti`，共 21 组。XHTTP 通过 `extra.xPaddingBytes` 指定 128 字节填充。

- VLESS 每组均验证 HTTP 204 探测、双栈目标 TCP 双向各 131,079 字节、单次 UDP 请求和持久关联。每个持久关联连续发送两个请求，每次接收两个回包，检查源端口稳定性与释放后的注册数。
- VLESS `Tun` 另建 40 条同时存活的关联，按逆序向各客户端发送 3 个有序回包，校验 120 个回包的目标和内容。仅测试配置允许临时证书，原生 TLS 另验证了开启证书校验时拒绝该证书。
- VMess 和 Trojan 每组分别向 IPv4 和 IPv6 目标验证 HTTP 204 探测、TCP 双向各 32,779 字节和两次连续 UDP 往返。VMess 另检查第二个请求沿用首个请求的源端口。
- 该测试验证本机协议互通，未测量公网吞吐、REALITY 或各平台 TUN。Xray 在该版本中已将 WebSocket 和 gRPC 标记为弃用。
- 一次与编译并行的运行中，Trojan `packet-up` 的本地监听端等待连接超过 10 秒，Windows 返回错误 10035。保持原超时单独复测后 21 组均通过，尚不能确定首次超时的原因。

2026 年 12 月 24 日用相同摘要的 Xray 26.11.9 复测，两个测试共 21 组传输全部通过。更新后的 VMess 和 Trojan 用例先执行一次独立阻塞交换，再用同一个接收端连续提交两次。每次提交均收到两份回复，目标端看到的源端口保持不变。

同日加入 VMess XUDP 后，Xray 26.11.9 的互通矩阵扩展到 **28 组**。VLESS、VMess 普通 UDP、VMess XUDP 和 Trojan 各运行上述 7 种传输，每组覆盖 IPv4 和 IPv6 目标。两项测试均通过。新增的 7 组沿用 HTTP 204、双向 TCP、独立 UDP 交换和持久关联多回复校验。该结果只说明本机互通情况。

## 早期双内核环回对照结果

普通 SOCKS5 DIRECT 路径在 Windows 上进行了六轮独立进程对照。每轮包含 128 条空闲隧道、256 MiB 上传、256 MiB 下载、512 MiB 全双工传输和 256 MiB 八路下载，共校验 1.25 GiB。Corduit 与官方 Concord `v0.1.0+3` 的中位数如下。

| 指标 | Corduit | Concord |
|---|---:|---:|
| 128 条空闲隧道私有提交内存 | 2.709 MiB | 6.102 MiB |
| 私有提交增量 | 0.803 MiB | 1.211 MiB |
| 工作集增量 | 0.637 MiB | 1.184 MiB |
| CPU 时间 | 750.0 ms/GiB | 1,018.8 ms/GiB |
| 上传 | 722.45 MiB/s | 1,004.15 MiB/s |
| 下载 | 878.15 MiB/s | 819.90 MiB/s |
| 全双工 | 1,077.25 MiB/s | 1,017.45 MiB/s |
| 八路并发下载 | 5,959.90 MiB/s | 4,650.95 MiB/s |

Corduit 的私有提交内存低 55.6%，CPU 时间低 26.4%。单路上传比 Concord 慢 28.1%，下载、全双工和八路下载在本工作负载中分别高 7.1%、5.9% 和 28.1%。吞吐量在轮次之间波动明显，因此这些数字不代表所有网络条件下的结果。测量只覆盖 Windows 环回 SOCKS5 DIRECT 路径，未覆盖 TUN、UDP、DNS、加密出站、广域网或移动设备。

## QUIC 流接收队列

2026-12-25，Windows 11 x64，Intel Core i7-11850H，Rust 1.100.1 `-O`。[驱动](../benches/relay/Code/quic_receive.rs)在同一进程中比较 `4a4aeb9` 和 `0a7faa9` 的[接收队列](../src/protocol/quic/transport/receive.rs)。每项预热一对，再交替顺序测 12 对。每批先插入全部帧，再按最多 16 KiB 读取，逐字节核对。计时含帧分配和校验，未经过套接字、解密、帧解析或线程唤醒。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-quic-receive.txt)

| 帧大小 × 每批帧数 | 批数 | 基线中位数 ms | 分块中位数 ms | 时间变化 | 分块更快 | 读空后容量 B（基线 → 分块） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,152 B × 1 | 65,536 | 54.51895 | 7.28490 | −86.64% | 12/12 | 1,152 → 96 |
| 1,152 B × 32 | 2,048 | 51.21435 | 7.39680 | −85.56% | 12/12 | 36,864 → 768 |
| 1,152 B × 512，逆序 | 8 | 32.16785 | 1.41660 | −95.60% | 12/12 | 589,824 → 96 |
| 64 B × 64 | 4,096 | 20.50590 | 17.71005 | −13.63% | 12/12 | 4,096 → 192 |
| 1 B × 512 | 512 | 9.52835 | 10.38990 | +9.04% | 2/12 | 512 → 96 |

逆序合并时，队列将短块追加到环形缓冲区，再旋转到前端。按序接收的常规帧复用原分配，单字节帧需要合并，耗时上升。容量另取一批测量，统计载荷与描述符的预留字节，不含分配器开销。读前五种负载的容量分别比基线多 96、768、1,248、192 和 96 字节。读空后释放了载荷。表中数据不能推算端到端 QUIC 吞吐量或进程工作集。

### 单字节帧复测

没有乱序数据时跳过查找，合并单字节帧时直接调用 `Vec::push`。同一份程序连续跑两批，各自与 `4a4aeb9` 交替测 12 对。五项读前和读空后的容量均与上表一致。表中变化按各自耗时中位数之比计算。[第一批](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-quic-tiny-1.txt) · [第二批](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-quic-tiny-2.txt)

| 帧大小 × 每批帧数 | 第一批变化 | 更快 | 第二批变化 | 更快 |
| --- | ---: | ---: | ---: | ---: |
| 1,152 B × 1 | −86.02% | 12/12 | −86.32% | 12/12 |
| 1,152 B × 32 | −84.58% | 12/12 | −84.24% | 12/12 |
| 1,152 B × 512，逆序 | −95.10% | 12/12 | −95.50% | 12/12 |
| 64 B × 64 | −12.90% | 11/12 | −11.70% | 10/12 |
| 1 B × 512 | −3.40% | 10/12 | −4.04% | 6/12 |

单字节帧每次核对 262,144 字节。两批耗时中位数分别从 10.54545 降至 10.18710 ms、从 14.48015 降至 13.89545 ms。逐轮相减的中位数分别为 −0.33025 和 +0.04715 ms。第二批只赢一半，单字节负载的收益仍有波动。

[复测脚本](../scripts/compare_quic_receive.py)从本地 Git 历史读取基线，校验源文件摘要后编译。原始记录首行依次为基线源文件、驱动、接收队列和可执行文件的 SHA-256。第 0 对为预热。

```powershell
python scripts/compare_quic_receive.py benches/relay/windows-x64-2026-12-25-quic-receive.txt
python scripts/compare_quic_receive.py benches/relay/windows-x64-2026-12-25-quic-tiny-1.txt
python scripts/compare_quic_receive.py benches/relay/windows-x64-2026-12-25-quic-tiny-2.txt
python scripts/compare_quic_receive.py target/quic-receive-new.txt --record
```

## SolidTCP 合成调度测量

命令 `cargo bench --locked --bench relay -- --solidtcp` 在独立子进程中运行用户态 TCP 协议栈。测试验证 128 条 TCP 连接，每条连接完成一字节双向标记交换，再通过其中一条连接双向各传输 16 MiB。报文由合成客户端生成和校验，SOCKS5 对端位于本机，未启用系统 TUN 驱动或远程网络。

### 直接读入重传队列

Windows 11 x64、Intel Core i7-11850H、Rust 1.100.1 默认特性。每组使用两份 [relay](../benches/relay/Code/solidtcp.rs) 程序，交替先后顺序，八轮共启动 16 个独立协议栈子进程。计时覆盖 1,024 次串行往返及报文校验，CPU 和内存采样只覆盖协议栈子进程。预热和空闲采样前各等待四秒。

[最初的 2 KiB 版本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-solidtcp-2k.jsonl)在 128 条空闲连接下，每轮工作集都高于基线，配对差中位数为 +232 KiB。传输耗时中位数从 181 增至 185 ms。`b0fa3a8` 从 256 字节起读，读满才将下次上限乘四，最高 16 KiB。回收空闲队列时同时重置读取上限。

[自适应版本的八轮对照](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-solidtcp.jsonl)使用同一份基线程序重新测量。表中配对差按同轮自适应版本减基线计算。两次实验分开统计。

| 指标 | 基线中位数 | `b0fa3a8` 中位数 | 配对差中位数 | 配对差范围 |
| --- | ---: | ---: | ---: | ---: |
| 传输耗时（ms） | 174 | 174 | +2 | −14 至 +61 |
| 进程 CPU（ms） | 187.5 | 204 | +16.5 | −31 至 +94 |
| 空闲工作集（KiB） | 9,842 | 9,798 | −46 | −64 至 −20 |
| 传输结束工作集（KiB） | 9,978 | 9,936 | −36 | −84 至 −4 |
| 空闲私有提交量（KiB） | 2,472 | 2,418 | −54 | −80 至 −24 |
| 传输结束私有提交量（KiB） | 2,598 | 2,546 | −46 | −116 至 −20 |

自适应版本在八轮的空闲和传输结束采样中都占用更少内存。传输耗时中位数持平，CPU 时间中位数上升 8.80%，第六轮耗时为 243 ms。保留这项改动的依据是减少队列间复制和内存占用。这里没有测出吞吐提升。

用相同的两份程序另做 [16 轮复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-25-solidtcp-repeat.jsonl)，共核对 1 GiB 双向载荷。空闲工作集和私有提交量 16 轮均下降，配对差中位数为 −40 和 −44 KiB。传输结束时相应差值为 −32 和 −52 KiB，工作集有一轮上升，私有提交量有一轮持平。耗时中位数为 176.5 和 175 ms，CPU 时间中位数为 211.5 和 218.5 ms。逐轮比较 CPU 时间，8 轮下降、3 轮持平、5 轮上升，配对差中位数为 −0.5 ms，范围为 −46 至 +93 ms。两批测量的 CPU 配对差方向不一致。

用[对照脚本](../scripts/compare_solidtcp.py)复核原始记录，或提供两个可执行文件创建新记录。脚本检查程序摘要、轮次顺序、连接数、字节数、内存增量和计时。`--solidtcp-loss` 单独注入八次丢包，每隔 128 个数据块丢弃首段。从丢弃到收到重传的耗时依次为 67、21、22、40、23、26、20、23 µs。该次合成测试不计入上表。

```powershell
python scripts/compare_solidtcp.py benches/relay/windows-x64-2026-12-25-solidtcp.jsonl
python scripts/compare_solidtcp.py benches/relay/windows-x64-2026-12-25-solidtcp-repeat.jsonl --rounds 16
python scripts/compare_solidtcp.py target/solidtcp-new.jsonl --record $baseExe $relayExe
& $relayExe --solidtcp-loss
```

### 早期调度测试

2026-12-19 的测试每轮先运行 [SolidTCP](../benches/relay/Code/solidtcp.rs)，再运行 [TUN DNS](../benches/relay/Code/dns.rs)，每次启动独立子进程。[六轮原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-stack.txt) 的 SHA-256 为 `d810f0c31315e1f2c0d457836d1682cf184b73be98869987be2118aafb55a0de`。两项负载均包含子进程生成和校验报文的开销，仅测量 Corduit。

| SolidTCP 指标 | 中位数 | 范围 |
|---|---:|---:|
| 预热私有提交量 | 1.711 MiB | 1.668–1.723 MiB |
| 128 条空闲连接私有提交量 | 2.377 MiB | 2.328–2.383 MiB |
| 私有提交增量 | 0.664 MiB | 0.652–0.676 MiB |
| 传输后私有提交量 | 2.488 MiB | 2.418–2.504 MiB |
| 关闭后私有提交量 | 1.949 MiB | 1.871–2.008 MiB |
| 预热工作集 | 8.838 MiB | 8.820–8.852 MiB |
| 空闲工作集 | 9.375 MiB | 9.352–9.379 MiB |
| 传输耗时 | 1,070.5 ms | 172–65,589 ms |
| 进程 CPU 时间 | 406 ms | 156–969 ms |

第 3 轮传输耗时 65,589 ms，子进程 CPU 时间为 969 ms。所有轮次均完成逐块校验，保留全部数据。传输计时覆盖 1,024 次串行回显，不含预热和空闲采样各自的 4 秒等待。10 秒的读取超时按单次操作生效，整轮没有 10 秒的总时限。

随后使用同一驱动[单独复测 SolidTCP 六轮](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-solidtcp-repeat.txt)，记录 SHA-256 为 `d0a1ca3f97cb81028d8c08394e852ea20fcd17e07f6d989fdb695b235df90afe`。传输耗时中位数为 251.5 ms，范围为 235–293 ms。`process_wall_ms` 另计完整进程运行时间，包含两个采样等待。复测未重现首次测量中的长延迟，现有采样无法确定原因。两批独立报告，未合并计算。

## TUN DNS 合成测量

`cargo bench --locked --bench relay -- --tun-dns` 在内存队列中分四遍处理 16,384 个域名，每批 32 个 IPv4 UDP 报文，每轮共 65,536 个 A 查询。驱动校验事务 ID、问题段、应答地址、Fake-IP 唯一分配和重复查询复用，并检查处理器与输出队列的丢包计数。测量包含报文生成和应答校验，只使用本地地址池。吞吐按高精度计时计算，`elapsed_ms` 截断至整数毫秒，空闲采样的 4 秒等待不参与计时。

使用本页构建命令生成的 `$relayExe`，可将每轮的指标输出单独保存。每次执行均创建独立的处理器进程。

```powershell
$records = foreach ($round in 1..6) {
    $lines = @(& $relayExe --tun-dns)
    $status = $LASTEXITCODE
    $metrics = @($lines | Where-Object { $_ -match '\bqueries_per_s=\d+\s*$' })
    if ($status -ne 0 -or $metrics.Count -ne 1) { throw "DNS trial $round failed" }
    "round=$round $($metrics[0])"
}
$records
```

### Fake-IP 域名索引

2026-12-28 在 Windows 11 x64、Core i7-11850H 上，以 Rust 1.100.1 和默认特性对照 `BTreeMap` 与 `HashMap`。八组配对交替先后顺序，进程掩码为 `255`。两版各校验 524,288 次查询。每次启动前和退出后均未观察到编译进程，主机同时运行另一个虚拟机。[逐轮记录和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-tun-dns-index.txt)

| 八轮中位数 | `BTreeMap` | `HashMap` |
| --- | ---: | ---: |
| 查询数/秒 | 1,080,873 | 1,227,949 |
| 进程 CPU 时间（ms） | 312 | 171 |
| 负载结束私有提交量（MiB） | 5.93 | 5.74 |
| 清空地址池后私有提交量（MiB） | 5.07 | 5.45 |

哈希索引八轮均提高吞吐，配对提高幅度的中位数为 13.73%。复测时在独立源码副本中将 `Leases.names` 恢复为 `BTreeMap<Arc<str>, Ipv4Addr>`，用 `BTreeMap::new()` 初始化，用 `self.names.clear()` 清空。两份源码均执行 `cargo +1.100.1 bench --locked --bench relay --no-run`，交替运行生成程序的 `--tun-dns`。[域名索引源码](../src/netstack/solidtcp/dns.rs)

### 初始构建

[六轮交替测试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-stack.txt)均通过校验，处理器和输出队列均未丢包。

| TUN DNS 指标 | 中位数 | 范围 |
|---|---:|---:|
| 预热私有提交量 | 1.729 MiB | 1.684–1.738 MiB |
| 处理后私有提交量 | 5.898 MiB | 5.445–6.242 MiB |
| 空闲 4 秒后私有提交量 | 5.711 MiB | 5.258–6.055 MiB |
| 清空地址池后私有提交量 | 1.834 MiB | 1.785–1.863 MiB |
| 处理耗时 | 79.5 ms | 56–915 ms |
| 进程 CPU 时间 | 258 ms | 94–328 ms |
| 每秒查询数 | 822,227 | 71,602–1,169,440 |

### RecurseX 报文编解码构建

接入 RecurseX 0.2.7 报文编解码后，使用独立的 Windows x64 驱动执行六轮 `--tun-dns`。每轮对 16,384 个域名提交 65,536 次 A 查询，每批 32 条。驱动 SHA-256 为 `df2af994a5e80ada47ad5229a27e9cefe7f84c0c2f54cf3fc91ceb46a49a8542`，[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-recursex-dns.txt) 的 SHA-256 为 `ef66a646f1e47b87448c12da17401f786a157a621eeaebb72c59b80891591a2d`。

| 轮次 | 耗时（ms） | CPU 时间（ms） | 每秒查询数 |
|---:|---:|---:|---:|
| 1 | 62 | 297 | 1,054,093 |
| 2 | 1,421 | 469 | 46,097 |
| 3 | 68 | 250 | 958,618 |
| 4 | 61 | 266 | 1,067,209 |
| 5 | 66 | 266 | 985,600 |
| 6 | 65 | 313 | 995,180 |
| 中位数 | 65.5 | 281.5 | 990,390 |

第 2 轮耗时异常，原因未确定，统计保留全部样本。该构建早于后续通配符匹配和订阅生命周期调整。负载只覆盖内存队列、本地 Fake-IP 分配及应答校验，未访问上游或启用系统 TUN。两批构建独立测量，无法据此确定实际网络中的性能增幅。

### 静态映射与域名过滤改造后复测

在引擎和 TUN 共用 RecurseX 主机名匹配规则后，重新编译 release 驱动并执行相同的六轮负载。驱动 SHA-256 为 `65beb52d64da714daaa7a75a75025fa2e07f84235c97890659c589c67aa8b719`，[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-dns-policies.txt) 的 SHA-256 为 `4344d6c8348b8506ff5db4f3c9e78771f51f2f4ab253d098e318e56681fe7534`。

| 轮次 | 耗时（ms） | CPU 时间（ms） | 每秒查询数 |
|---:|---:|---:|---:|
| 1 | 55 | 156 | 1,187,786 |
| 2 | 55 | 265 | 1,171,020 |
| 3 | 55 | 94 | 1,172,994 |
| 4 | 55 | 188 | 1,176,864 |
| 5 | 57 | 313 | 1,133,400 |
| 6 | 59 | 296 | 1,108,276 |
| 中位数 | 55 | 226.5 | 1,172,007 |

各轮均校验了 65,536 个应答、地址租约的唯一性和重复查询的稳定性，队列丢包数为 0。基准使用默认配置，没有加载自定义静态映射或复杂过滤列表。结果反映本地 Fake-IP 常用路径，不能据此判断大型通配符列表的开销。

### TUN DNS 模式集成构建

使用四内核对照中的 `47ee73d6…` 驱动。首次采集脚本将进程号和检查点也作为指标行匹配，未生成样本。修正采集条件后，重新启动六个独立子进程，逐次检查退出码并记录唯一的吞吐指标行。[六轮记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-tun-dns-modes.txt) 的 SHA-256 为 `e28a0809287d08b2f4979019aad5f9c3e87fe570eb7d9bf4d0358a7687e9b665`。

| 轮次 | 耗时（ms） | CPU 时间（ms） | 每秒查询数 |
|---:|---:|---:|---:|
| 1 | 200 | 500 | 327,417 |
| 2 | 300 | 438 | 218,334 |
| 3 | 70 | 313 | 929,064 |
| 4 | 116 | 344 | 564,307 |
| 5 | 64 | 312 | 1,020,381 |
| 6 | 143 | 484 | 457,621 |
| 中位数 | 129.5 | 391 | 510,964 |

六轮均通过 65,536 次应答校验，队列丢包数为 0。处理后私有提交量中位数为 5.760 MiB，清空地址池后为 2.232 MiB。本批次吞吐低于前一构建，单轮耗时从 64 ms 到 300 ms。各批次未交替执行，无法单独归因于代码或主机负载。查询走默认 `auto` 与本地 Fake-IP 路径，未触发上游访问、DNSSEC 验证、MASQUE 转发或快照读写。

### 停机快照修复后的 Fake-IP 测量

四轮代理对照结束后，使用同一 `f573cf29…` 驱动启动六个独立子进程。[原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-19-dns-shutdown.txt) 的 SHA-256 为 `75ae32c1beb72b10d5c2a1f21cf3a1bddcb181eed67cb87aba52cd98c9f909a9`。

| 轮次 | 耗时（ms） | CPU 时间（ms） | 每秒查询数 |
|---:|---:|---:|---:|
| 1 | 62 | 235 | 1,043,941 |
| 2 | 66 | 313 | 992,427 |
| 3 | 57 | 313 | 1,139,953 |
| 4 | 68 | 313 | 953,592 |
| 5 | 59 | 313 | 1,107,474 |
| 6 | 64 | 235 | 1,021,536 |
| 中位数 | 63 | 313 | 1,032,738.5 |

六轮合计校验 393,216 个应答，队列丢包数为 0。处理后私有提交量中位数为 5.570 MiB，空闲 4 秒后为 5.383 MiB，清空地址池后为 2.209 MiB。仅测量默认 `auto` 模式下的本地 Fake-IP 处理，未访问上游或触发 DNSSEC、MASQUE、快照读写。两批构建在不同时间运行，无法将吞吐差异归因于停机逻辑的修改。

## 空闲连接的调度成本

空闲连接应等待套接字就绪或状态通知，避免无数据时反复唤醒。

- 在 Unix 和 Windows 上，普通 TCP 和可恢复部分写入的 Shadowsocks 流按套接字就绪推进。SOCKS5、HTTP CONNECT 和透明 TCP 入站可把符合条件的直连及无插件 Shadowsocks 出站交给共享工作线程。普通 TCP 先按可用逻辑处理器数分配最多八个线程，带帧连接先分配最多四个。每线程有 128 个名额，普通 TCP 占四个，带帧连接占一个。现有线程满载时按需扩展。策略组可以在调用线程推进支持就绪通知的流。
- 可并发使用的其他流在两个方向分别阻塞等待。仅支持串行访问且无法按套接字就绪推进的流使用有界读等待。
- 部分写入保留待发送记录和偏移。反压消除后从该位置继续，完成写入后更新流量统计。连接关闭前保留追踪条目与入站许可。

### Windows SOCKS5 DIRECT 四内核对照

2026-12-27 在 Core i7-11850H、Windows x64 10.0.26300 上完成四轮。各内核分别用独立进程运行，代理与驱动的逻辑处理器掩码分别为 `255` 和 `65280`。驱动以 Rust 1.100.1 和默认特性构建 Release，验证 128 条连接、单向和双向传输及八路并行下载。对端为 Concord 0.1.1+3、mihomo 1.19.36 和 sing-box 1.14.11。下表取四轮中位数。程序 SHA-256 随原始数据保存。[原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-hardening-tcp.txt)

| 指标 | Corduit | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|
| 上传 MiB/s | 897.80 | 1,126.35 | 947.65 | 112.10 |
| 下载 MiB/s | 1,117.75 | 862.05 | 884.25 | 124.70 |
| 双向 MiB/s | 1,200.00 | 1,178.80 | 1,343.20 | 218.50 |
| 八路下载 MiB/s | 5,571.60 | 4,125.95 | 4,163.80 | 2,221.30 |
| 回环 RTT P99 µs | 162.65 | 161.20 | 189.60 | 200.05 |
| CPU ms/GiB | 694.00 | 974.80 | 1,112.80 | 706.00 |
| 空闲私有提交 MiB | 2.73 | 5.58 | 63.61 | 60.19 |
| 负载后 RSS MiB | 11.66 | 19.01 | 31.38 | 41.41 |

Corduit 四轮下载和空闲私有提交量均领先三款对端。上传中位数低于 Concord 和 mihomo，双向吞吐中位数低于 mihomo，P99 与 Concord 相差 1.45 µs。主机是共享的 Windows 工作站，这些数字对应本批回环负载。

```powershell
.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -ConcordVersion 0.1.1+3 -MihomoVersion 1.19.36 -SingBoxVersion 1.14.11 -Rounds 4 -ProcessorMask 255 -DriverProcessorMask 65280
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-hardening-tcp.txt --four-tcp --rounds 4
```

### Windows Shadowsocks 空闲对照

代理用 AES-128-GCM 接入独立的 sing-box 1.14.11 服务端。每个内核使用相同的 SOCKS5 请求、目标域名和测试数据。`corduit-relay-bench.invalid` 只在该 Shadowsocks 服务端映射到回环回显端。驱动验证 400 条隧道建立及每条的双向流量，静置 4 秒后采样 8 秒，再逐条验证双向恢复。CPU 百分比以一个逻辑处理器为分母，`0 ms` 表示进程累计 CPU 时间在窗口中没有可测增量。采样只包含前端代理进程。

使用上文的主机、处理器掩码、三个发布版本和 Release 构建条件。基线为 `6bb2511`，只移植 `benches/relay.rs`、`benches/relay/shadowsocks_idle.rs` 和 Windows 的 `Win32_System_Diagnostics_ToolHelp` 构建特性。分别在当前工作树和基线工作树生成默认特性的 Release `relay`，将前者的可执行文件路径设为 `$relayExe`，后者设为 `$baselineRelayExe`。[驱动构建命令](#构建和校验)

五轮共验证 10,000 条隧道。下表取各内核五轮中位数。首批执行达到工具时限，第 4 和第 5 轮以相同设置重新完整测量。逐轮数据附有驱动、基线和对端的 SHA-256。[原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-hardening-shadowsocks.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | `6bb2511` |
|---|---:|---:|---:|---:|---:|
| 空闲线程数 | 20 | 13 | 14 | 17 | 808 |
| 8 秒空闲 CPU ms | 0 | 0 | 15 | 0 | 1,906 |
| 单核 CPU 占比 | 0.00% | 0.00% | 0.19% | 0.00% | 23.78% |
| 空闲 RSS MiB | 12.98 | 23.80 | 38.90 | 47.69 | 47.70 |
| 空闲私有提交 MiB | 4.27 | 10.14 | 73.78 | 71.71 | 58.73 |
| 关闭后线程数 | 7 | 13 | 14 | 17 | 5 |
| 恢复后 RTT P99 µs | 185.60 | 215.60 | 198.80 | 210.60 | 33,076.80 |

相对基线，空闲线程减少 97.5%，私有提交减少 92.7%。当前版五轮的 RSS 和私有提交量均低于三款对端，空闲线程数仍高于三款对端。恢复后 RTT P99 中位数较低，同轮分别领先 Concord、mihomo、sing-box 2、2、1 次。SIP003 插件、Shadowsocks 2022 和策略组内的连接需要各自测量。

```powershell
.\scripts\compare-relay.ps1 -Driver $relayExe -Assets $releaseDirectory -ConcordVersion 0.1.1+3 -MihomoVersion 1.19.36 -SingBoxVersion 1.14.11 -Rounds 5 -ProcessorMask 255 -DriverProcessorMask 65280 -ShadowsocksIdle -ShadowsocksBaseline $baselineRelayExe
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-hardening-shadowsocks.txt --shadowsocks-idle --rounds 5
```

### Ubuntu Shadowsocks 空闲对照

2026-12-27 在同一台 i7-11850H 主机的 Ubuntu 24.04.5 x86_64 虚拟机中复测。客户机使用 QEMU WHPX、4 个 vCPU、4 GiB 内存和 Linux 6.8.0-155。代理固定在 vCPU 0，驱动和 sing-box 1.14.11 服务端固定在 vCPU 1。Rust 1.97.0 使用默认特性构建 Release。四轮交替先后顺序，共验证 3,200 条隧道。表中为四轮中位数。[原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/linux-x64-2026-12-27-hardening-shadowsocks.txt)

| 指标 | `6bb2511` | Corduit |
|---|---:|---:|
| 400 条空闲连接的线程数 | 804 | 16 |
| 8 秒空闲 CPU ms | 1,490 | 0 |
| 空闲 RSS MiB | 33.79 | 13.49 |
| 代理上下文切换次数/秒 | 28,911.0 | 0 |
| 代理调度唤醒次数/秒 | 28,709.0 | 0 |
| 恢复后 RTT P99 µs | 29,197.35 | 645.90 |

驱动汇总稳定线程集合的 `/proc/<pid>/task/*/status` 与 `sched` 计数。客户机开启 `kernel.sched_schedstats=1`，结果表示客户机代理进程的调度计数。首次尝试达到 1,024 个描述符的软上限。两版都提高到 8,192 后重新测完四轮，表格只使用完整记录。

在当前源码和 `6bb2511` 分别构建默认特性的 Release `relay`。基线仅复制当前的 `benches/relay.rs` 与 `benches/relay/shadowsocks_idle.rs`。将生成的程序以及 sing-box 1.14.11 的路径传给脚本。启用调度统计的内核会同时输出每秒唤醒和上下文切换。[构建命令](#构建和校验) · [对照脚本](../scripts/compare_relay_linux.py)

```sh
(ulimit -Sn 8192 && taskset -c 0,1 python3 scripts/compare_relay_linux.py ./current-relay ./baseline-relay ./sing-box --rounds 4)
```

### 共享转发线程的配对复测

用同一 Rust 工具链和默认特性分别构建本轮的 `relay` 与上一轮加固版本。Windows 驱动及独立 Shadowsocks 服务端使用掩码 `65280`，代理使用 `255`。进程在启动时继承掩码，使运行时也按相同 CPU 范围初始化。两个负载每五轮让五个版本各占一个顺位。DIRECT 跑十轮时，第二组的执行顺序反转。两个负载均由当前 `relay` 驱动校验实际收发的字节。[驱动构建](#构建和校验) · [对照脚本](../scripts/compare-relay.ps1)

历史版本在独立源码副本中逐层还原。先应用[接收窗口和通知改动的逆向补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-before-flow-control.patch)，再应用[前一轮 Winsock 复核的逆向补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-before-winsock-review.patch)。需要共享转发调优前的版本时，再应用[加固基线补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-pre-relay-tuning.patch)。每步先用 `git apply --check` 检查同一份补丁。按相同命令构建 `$baselineRelayExe`，不同副本分别设置 `CARGO_TARGET_DIR`。比较历史可执行文件时使用日志中记录的摘要及当时的依赖锁文件。

```powershell
$common = @{
    Driver = $relayExe
    Assets = $releaseDirectory
    ConcordVersion = '0.1.1+3'
    MihomoVersion = '1.19.36'
    SingBoxVersion = '1.14.11'
    ProcessorMask = 255
    DriverProcessorMask = 65280
}
.\scripts\compare-relay.ps1 @common -TcpBaseline $baselineRelayExe -Rounds 5 | Set-Content direct.txt -Encoding utf8
.\scripts\compare-relay.ps1 @common -ShadowsocksIdle -ShadowsocksBaseline $baselineRelayExe -Rounds 5 | Set-Content shadowsocks.txt -Encoding utf8
python scripts/summarize_relay.py direct.txt --tcp-baseline --rounds 5
python scripts/summarize_relay.py shadowsocks.txt --shadowsocks-idle --rounds 5
```

第一轮候选把 Windows 明文 TCP 的初始工作线程数降到四个，并把持续传输的缓冲区增至 128 KiB。在十轮对照中，空闲私有提交中位数从 2.74 降到 2.50 MiB，代理 CPU 从每 GiB 818.80 降到 681.20 ms。上传从 1,125.25 降到 752.50 MiB/s，八路下载从 3,896.00 降到 3,132.50 MiB/s。该实验测量两项调整的合成效果。Windows 明文 TCP 已恢复最多八个初始工作线程与 64 KiB 大缓冲区。[十轮原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-four-relay-workers-tcp.txt)

恢复八个线程和 64 KiB 缓冲区后，五轮对照的明文 TCP 八路下载配对差仍全部为负，中位数为 −1,067.80 MiB/s。最终实现按连接类型计入名额，恢复明文 TCP 每线程 32 条的容量和短写后的缓冲策略，带帧连接仍能集中到共享线程。混合组也使用同一套名额计算。[五轮容量实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-relay-density-tcp.txt)

#### Windows DIRECT 五轮结果

2026-12-27 在 Core i7-11850H、Windows x64 10.0.26300 和 Rust 1.100.1 上，每次测量建立 128 条隧道并校验 1.25 GiB 的批量数据。RTT 取另一条隧道上的 512 次单字节往返。Corduit 基线为转发调优前的加固版本，三个对端为 Concord 0.1.1+3、mihomo 1.19.36 和 sing-box 1.14.11。表中取各版本五轮中位数。最后一列按同轮比较统计胜场，平局不计入。[DIRECT 原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-relay-followup-tcp.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | 加固基线 | 胜场（Concord / mihomo / sing-box / 基线） |
|---|---:|---:|---:|---:|---:|---:|
| 上传 MiB/s | 1,146.10 | 1,344.70 | 1,222.70 | 318.20 | 714.60 | 2 / 2 / 4 / 5 |
| 下载 MiB/s | 991.00 | 853.00 | 1,301.00 | 276.10 | 782.80 | 3 / 2 / 4 / 3 |
| 双向 MiB/s | 1,866.90 | 1,491.00 | 1,873.80 | 326.20 | 1,714.20 | 4 / 1 / 5 / 3 |
| 八路下载 MiB/s | 1,951.60 | 5,970.50 | 5,679.90 | 2,401.50 | 1,571.80 | 1 / 1 / 3 / 2 |
| RTT P50 µs | 38.00 | 51.30 | 49.40 | 47.00 | 39.90 | 5 / 5 / 4 / 3 |
| RTT P95 µs | 79.90 | 79.80 | 79.00 | 94.20 | 75.50 | 2 / 2 / 3 / 2 |
| RTT P99 µs | 162.20 | 138.00 | 116.60 | 144.00 | 145.40 | 0 / 0 / 1 / 1 |
| 代理 CPU ms/GiB | 550.40 | 762.40 | 875.20 | 624.80 | 612.00 | 5 / 5 / 3 / 4 |
| 空闲私有提交 MiB | 2.73 | 5.63 | 64.04 | 60.30 | 2.74 | 5 / 5 / 5 / 3 |
| 负载后 RSS MiB | 11.64 | 18.97 | 31.78 | 41.85 | 11.66 | 5 / 5 / 5 / 4 |

相对加固基线，上传五轮均提高，配对差中位数为 +617.10 MiB/s。八路下载的配对差中位数为 −29.00 MiB/s，范围为 −3,463.60 至 +4,045.30 MiB/s。RTT P99 的配对差中位数为 +25.20 µs。Corduit 的代理 CPU 和空闲私有提交中位数低于三个对端。上传和 RTT P95 落后 Concord 与 mihomo，下载及双向吞吐落后 mihomo，八路下载和 RTT P99 落后三个对端。

#### Windows 八路下载分段复测

原五轮 Corduit 的八路下载依次为 1,951.6、3,110.6、1,542.8、1,367.6 和 5,597.1 MiB/s。按速率排序后，第三个值是 1,951.6 MiB/s。每路校验 512 个 64 KiB 数据块，合计 256 MiB。16 个收发线程就绪后共用一个起点，最后一个接收线程校验完毕时结束计时。按中位速率反推，这一轮耗时约 131.17 ms。原日志只保存了取整到 0.1 MiB/s 的速率，无法还原该轮每条流的等待时间。

同一 Corduit 构建和 Concord 0.1.1+3 用相同的处理器掩码另做四轮交替对照。Corduit 与 Concord 的八路下载中位数分别为 3,411.75 和 3,051.25 MiB/s，Corduit 赢三轮。第四轮 Corduit 有六路在 42.15 ms 内完成，余下两路分别到 96.13 和 100.33 ms 才完成。第三轮 Concord 的最慢一路也达到 122.02 ms。分段计时包含驱动、代理和回环网络的完整收发过程，现有记录无法定位延迟的具体来源。[逐路完成时间和构建摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-relay-followup-parallel-trace.txt)

原驱动复用了刚完成 1 GiB 单路及双向传输的第 0 条隧道，其余七路只做过连通校验。新版默认使用第 1 至第 8 条隧道，RTT 改用第 9 条。下列命令用 `-ReuseFirstTunnel` 复现原连接选择。移除此选项即可测量八条传输历史一致的隧道。两种负载分开汇总。

```powershell
.\scripts\compare-relay.ps1 @common -ConcordOnly -TraceStages -ReuseFirstTunnel -Rounds 4 | Set-Content trace.txt -Encoding utf8
python scripts/summarize_relay.py trace.txt --parallel-trace --rounds 4
```

正式日志给出首条隧道索引 `parallel_first`、总字节数 `parallel_bytes` 和总耗时 `parallel_ns`。分段模式还记录各路收发开始时间、写入结束时间、接收校验结束时间、最慢一次 `read_exact` 和 `write_all` 的耗时及块序号。单次调用的墙钟时间包含线程被抢占的时间。校验脚本要求总耗时等于最晚的接收校验结束时间，并按 `parallel_bytes × 10⁹ / (2²⁰ × parallel_ns)` 复算速率。

#### Windows 八路慢流定位

在原构建上分别使用驱动默认套接字选项和 `TCP_NODELAY` 做了四轮配对。服务端通过 `SIO_TCP_INFO` 采集的 64 条流都没有新增重传。部分慢流的单次收发同时停顿约 15 至 20 ms。该计数只覆盖服务端到代理的 TCP 连接。[端点计时及 TCP 计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-endpoint-probe.txt)

为分离八路负载，每轮每个版本启动一个新代理，建立 128 条隧道，按连接顺序分成 16 批，每批八条，各传输 32 MiB。每条隧道仅参加一批。四轮交替先后顺序，共 64 对批次。下表比较各自 64 批的中位数，配对差按同轮同批次相减后取中位数，单位均为 MiB/s。同一进程中的 16 批共享调度和缓存状态，独立的进程对照只有四轮。部分探针运行期间主机有其他项目编译。这些数据仅用于选择候选和定位等待阶段。每行对应一项单独实验，诊断程序的摘要随原始数据保存。

| 实验 | 对照 | 候选 | 配对差 | 候选胜场 |
|---|---:|---:|---:|---:|
| [建连时设 512 KiB 接收缓冲区](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-window-setup.txt) | 3,627.80 | 4,820.45 | +1,150.50 | 44/64 |
| [非阻塞读取暂不可用时重试](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-retry.txt) | 3,872.85 | 3,454.80 | +150.55 | 34/64 |
| [持续传输后设 256 KiB](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-window-256.txt) | 4,223.75 | 3,787.55 | −630.90 | 19/64 |
| [持续传输后设 512 KiB](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-window-512.txt) | 3,031.60 | 3,980.45 | +797.15 | 39/64 |
| [持续传输后设 1 MiB](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-window-1024.txt) | 4,389.75 | 3,749.65 | −483.05 | 23/64 |
| [ACK 频率实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-ack.txt) | 3,706.90 | 3,367.10 | −315.55 | 29/64 |
| [`select` 实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-select.txt) | 3,469.05 | 3,840.05 | +2.60 | 32/64 |
| [每次读取最多 16 KiB](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-read-16.txt) | 3,392.95 | 2,148.50 | −1,153.10 | 14/64 |
| [每次读取最多 32 KiB](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-read-32.txt) | 2,933.70 | 4,304.65 | +1,280.20 | 45/64 |
| [每次读取最多 48 KiB](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-read-48.txt) | 3,850.05 | 3,496.00 | −275.25 | 29/64 |
| [每次读取最多 60 KiB](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-read-60.txt) | 3,595.60 | 2,683.65 | −620.00 | 26/64 |

32 KiB 与 16 KiB 组启动时都观察到了其他编译任务。待编译结束后，用同一个诊断代理分别运行默认模式和 32 KiB 读取上限，改用完整负载交替测八轮。上传从 605.20 增至 1,573.15 MiB/s，八轮均胜。八路下载中位数从 5,937.20 增至 6,207.40 MiB/s，但同轮只赢 3/8，配对差中位数为 −1,112.25 MiB/s。按总字节数和总耗时计算，八路速率从 4,966.62 降到 3,680.59 MiB/s。单路下载从 975.30 降到 742.90 MiB/s，双向从 1,779.15 降到 1,578.55 MiB/s，RTT P99 从 142.35 增至 151.75 µs，代理 CPU 从每 GiB 538.00 增至 763.20 ms。八轮代理 CPU 均增加，保留原有读取策略。[八轮完整记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-read-32-confirm.txt)

在按需设置 512 KiB 的实验里，驱动记录每批最慢一路的客户端端口，代理在一次写入跨过 256 KiB 时采集对端端口。短写后补齐数据时可能错过这个采样点，日志中以 `peer=0` 标识。对照有 63 批能匹配最慢一路，另 1 批仍计入吞吐统计。63 批里有 46 批在传输中出现超过 10 ms 的 `WSAPoll` 等待，合计 174 次。其中 45 批的最长轮询与客户端最长一次读取耗时相差不到 1 ms。最慢一批耗时 247.92 ms，经历 13 次长轮询，最长一次为 24.94 ms。候选的 64 批都能匹配，26 批出现长轮询，共 77 次，但最慢一批仍耗时 255.07 ms。轮询时间包含等数据、等可写和线程调度，现有计时无法将其全部归因于 Winsock。

另用原驱动做了四组完整负载的探索性对照。[发送缓冲区](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-send-pairs.txt)实验八路下载四轮全负。[ACK 频率](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-ack-pairs.txt)与 [`select`](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-poll-pairs.txt) 各赢两轮。[缓冲缓存与轮询退避候选](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-cache-pairs.txt)在六轮对照中赢四轮，吞吐中位数从 3,476.55 降到 3,464.30 MiB/s。以上候选均未采用。

#### Windows 八路下载十轮复核

同一台 Windows 主机上，五个版本共用新版驱动，各运行十轮，合计校验 62.5 GiB。表中的基线是原五轮测得 1,951.60 MiB/s 的同一个 Corduit 程序。候选在 Windows 上对代理持有的明文 TCP 回环套接字调整 `SO_RCVBUF`。一个方向完成 256 KiB 转发后，若接收缓冲区小于 512 KiB 就尝试调到 512 KiB，进程最多同时调整 16 个方向。下表仅“合计速率”和“最慢一轮”按十轮总量和极值计算，其他行均取中位数。[50 次原始测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-tcp.txt)

| 指标 | 原版 Corduit | 512 KiB 候选 | Concord | mihomo | sing-box |
|---|---:|---:|---:|---:|---:|
| 八路下载 MiB/s | 3,581.60 | 5,040.70 | 5,035.45 | 5,233.90 | 3,064.50 |
| 八路合计速率 MiB/s | 3,111.64 | 2,949.98 | 4,817.87 | 4,841.97 | 2,793.62 |
| 八路最慢一轮 ms | 178.57 | 248.83 | 74.49 | 81.77 | 170.80 |
| 上传 MiB/s | 742.95 | 887.70 | 1,028.10 | 954.20 | 327.50 |
| 下载 MiB/s | 742.10 | 1,075.10 | 768.50 | 598.40 | 342.45 |
| 双向 MiB/s | 1,552.90 | 1,406.25 | 1,292.40 | 1,717.70 | 334.50 |
| RTT P50 µs | 43.75 | 42.45 | 55.10 | 60.00 | 59.25 |
| RTT P95 µs | 70.35 | 67.40 | 81.35 | 91.00 | 93.75 |
| RTT P99 µs | 130.55 | 156.50 | 149.70 | 151.55 | 147.50 |
| 代理 CPU ms/GiB | 593.60 | 756.00 | 844.00 | 950.00 | 581.60 |
| 空闲私有提交 MiB | 2.74 | 2.73 | 5.54 | 63.87 | 60.39 |
| 负载后 RSS MiB | 11.67 | 11.71 | 19.00 | 31.65 | 42.10 |

候选的八路吞吐对原版、Concord、mihomo 和 sing-box 各赢 5、5、6、7 轮。对原版的配对差中位数为 +478.70 MiB/s，范围为 −2,844.30 至 +2,873.40 MiB/s。第 7、9 轮仅为 1,063.5 和 1,028.8 MiB/s。十轮八路传输各计 2,560 MiB，候选共耗时 867.80 ms，原版为 822.72 ms。考虑到合计速率、双向吞吐、CPU 和 RTT P99 的退化，已撤销这项调整。原版和三个对端的数值仍可在同一驱动下直接比较。

另做两组各四轮的分段诊断。使用[八条传输历史一致的连接](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-trace.txt)时，候选与 Concord 分别为 3,357.25 和 5,475.55 MiB/s。第二轮候选最慢一路的收发线程均在 0.08 ms 内起跑，第七路在 50.26 ms 完成，最后一路直到 209.26 ms 才校验完毕。该路服务端写完已用 193.57 ms，单次最长读写分别耗时 15.21 和 15.57 ms。[复用第 0 条连接](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-reuse-trace.txt)时，两者中位数分别为 4,518.60 和 5,427.40 MiB/s。候选第二轮最慢的是第 3 路，用时 234.94 ms。两种连接选择都能复现慢流。两组独立诊断各赢两轮，无法从这两组中位数推断复用本身的影响。

#### 撤销候选后的逐路验证

在当前源码上重新编译库和驱动，确认两者均未复用实验副本的产物。最终程序 SHA-256 为 `182a6ff10b00b2e9f48f4472cf0e5e68e23bf0bfd0aee7fb41f44fa4662b9821`。与 Concord 各跑四轮分段诊断，Corduit 的八路吞吐依次为 3,348.6、2,818.1、4,890.6 和 3,148.6 MiB/s，中位数 3,248.60 MiB/s。Concord 为 4,203.55 MiB/s，两者各赢两轮。[最终逐路计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-parallel-reviewed-trace.txt)

第二轮 Corduit 前七路在 35.03 ms 内完成，最慢一路的收发线程在 0.29 ms 内启动。服务端写完耗时 90.36 ms，客户端校验完耗时 90.84 ms。该路最长一次读取为 15.84 ms，最长一次写入为 16.07 ms。四轮中，最后一路比第七路晚 18.94 至 55.81 ms 才完成。计时表明慢流在传输期间已有长等待。原五轮缺少逐路时间，无法确认其中每一轮都受相同因素影响。

#### Windows 八路下载复测方法

每个源码副本使用独立的 `CARGO_TARGET_DIR`。构建后复制 Cargo 报告的 `relay` 可执行文件，先用 `Get-FileHash` 核对程序摘要。多份同名工程共用构建目录时，曾出现 Cargo 将实验副本的产物判定为可复用的情况。[受影响的四轮诊断](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-probe-cache-reuse-trace.txt)使用了读取上限实验程序，已从正式结果和最终验证中排除。对照脚本在 `-TcpBaseline` 和 TCP 分段模式下检查首条隧道、字节数以及总耗时，旧版日志仍能独立复核。

按[历史版本还原顺序](#共享转发线程的配对复测)完成前两步后，在一份副本应用[复核前的基线补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-before-parallel-review.patch)，构建原先测得 1,951.60 MiB/s 的版本。原程序 SHA-256 为 `0793aab0e4b93a5024d5ff32dc05c697022c2301b8f0aa0bee61a090371f1bea`。把该程序作为 `$previousRelayExe`。在另一份同样完成前两步的副本应用[未采用的 512 KiB 候选补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-window-candidate.patch)，构建 `relay` 作为 `$common.Driver`。当时的候选程序 SHA-256 为 `e3e619e6520a9d4c84fcfc1b4c90905d62224fb4607aa2934270d51e62ceb302`。沿用上文的发行包版本和处理器掩码，基线只作为代理运行。正式测量不采集分块计时。汇总脚本输出的 `corduit` 对应这次构建的候选，`baseline` 对应原版。

```powershell
.\scripts\compare-relay.ps1 @common -TcpBaseline $previousRelayExe -Rounds 10 | Set-Content direct.txt -Encoding utf8
.\scripts\compare-relay.ps1 @common -ConcordOnly -TraceStages -Rounds 4 | Set-Content trace.txt -Encoding utf8
.\scripts\compare-relay.ps1 @common -ConcordOnly -TraceStages -ReuseFirstTunnel -Rounds 4 | Set-Content reuse.txt -Encoding utf8
python scripts/summarize_relay.py direct.txt --tcp-baseline --rounds 10
python scripts/summarize_relay.py trace.txt --parallel-trace --rounds 4
python scripts/summarize_relay.py reuse.txt --parallel-trace --rounds 4
```

验证最终代码时，用未应用实验补丁的 `relay` 作为 `$common.Driver`，只运行上面的 `-ConcordOnly -TraceStages -Rounds 4` 对照。复核已归档的最终计时可执行 `python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-parallel-reviewed-trace.txt --parallel-trace --rounds 4`。

#### Windows Winsock 完成通知实验

在同一台 i7-11850H 主机上比较现有 `WSAPoll`、基于 IOCP 的就绪通知以及重叠 `WSARecv` 和 `WSASend`。代理使用逻辑处理器掩码 `255`，驱动使用 `65280`。用 Windows 拓扑接口确认两个掩码各含四个完整的物理核心。每种策略各四轮、每轮 16 批八路下载，同一轮中每个版本独立启动进程。合计速率用 64 批的总字节数除以总耗时。部分批次与主机上的其他项目编译重叠，数据仅用于筛选候选。

| 实验 | 对照 / 候选中位数 MiB/s | 对照 / 候选合计 MiB/s | 对照 / 候选最慢批次 ms | 候选同批胜场 |
|---|---:|---:|---:|---:|
| [IOCP 就绪通知](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-iocp.txt) | 5,374.70 / 6,123.25 | 3,964.75 / 3,954.89 | 166.62 / 253.85 | 37/64 |
| [转发线程缓存工作缓冲区](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-cache.txt) | 4,687.25 / 5,479.25 | 4,153.45 / 3,361.84 | 163.02 / 328.62 | 33/64 |
| [每轮最多 32 次转发](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-32.txt) | 5,067.75 / 5,282.15 | 3,318.27 / 3,291.69 | 374.59 / 339.01 | 34/64 |
| [IOCP 就绪通知加 32 次转发](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-iocp-32.txt) | 4,297.00 / 3,992.30 | 3,696.29 / 3,037.74 | 226.68 / 350.94 | 28/64 |
| [重叠收发，同步完成直接处理](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion.txt) | 5,645.75 / 5,161.40 | 3,901.42 / 3,503.38 | 314.42 / 273.48 | 33/64 |
| [重叠收发，所有完成都入队](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue.txt) | 4,587.25 / 5,428.35 | 3,634.96 / 4,239.78 | 476.50 / 176.18 | 30/64 |
| [重叠收发，每个方向从 64 KiB 起步](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-full.txt) | 5,698.40 / 4,679.55 | 3,703.06 / 3,033.82 | 497.05 / 455.54 | 31/64 |
| [完成入队并预读下一个块](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue-pipeline.txt) | 3,622.30 / 4,037.95 | 3,134.69 / 3,625.04 | 330.08 / 204.49 | 36/64 |
| [同步完成直接处理并预读下一个块](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-pipeline.txt) | 3,106.00 / 3,679.30 | 3,044.53 / 2,787.61 | 183.07 / 334.79 | 38/64 |
| [零字节接收通知与阻塞后的重叠发送](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue-hybrid.txt) | 5,496.85 / 4,838.95 | 4,110.20 / 3,528.48 | 189.68 / 193.05 | 26/64 |

所有完成入队的候选又与原策略跑了八轮完整 TCP 负载。八路中位数从 3,747.75 升到 4,644.00 MiB/s，合计速率从 3,021.76 升到 3,842.02 MiB/s，同轮各赢四次。上传中位数从 484.35 升到 627.25 MiB/s，单路下载从 831.90 降到 726.15 MiB/s，双向从 1,975.75 升到 2,012.75 MiB/s。RTT P50 从 35.80 升到 44.25 µs，P95 从 74.25 升到 82.15 µs，P99 从 153.75 降到 134.10 µs。每 GiB 代理 CPU 从 600.00 降到 587.60 ms。空闲私有提交量从 2.75 升到 3.96 MiB，负载后 RSS 从 11.73 升到 12.83 MiB。保留现有转发后端，避免把吞吐收益建立在单路下载、短消息时延和内存退化上。[完整 TCP 配对数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue-full.txt)

完成入队并预读的候选也跑了八轮完整负载。八路中位数从 5,115.55 降到 3,704.35 MiB/s，合计速率从 4,588.67 降到 3,571.47 MiB/s，最慢一轮从 93.365 升到 104.433 ms，同轮各赢四次。上传从 1,501.00 降到 1,023.55 MiB/s。单路下载中位数从 1,058.95 升到 1,097.60 MiB/s，同轮只赢一次。双向中位数从 1,401.90 升到 1,691.65 MiB/s，同轮赢七次。RTT P50 从 46.10 升到 55.50 µs，P95 和 P99 分别从 89.30 和 121.70 降到 87.00 和 120.50 µs。每 GiB 代理 CPU 从 624.80 升到 662.80 ms，空闲私有提交从 2.77 升到 3.99 MiB。该组结果保留为实验记录。[预读候选完整配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-completion-queue-pipeline-full.txt)

另做八轮配对，只让上传方向的单次读取保持在 32 KiB，同时保留下载的原缓冲策略。上传中位数从 803.70 升到 1,005.60 MiB/s，赢六轮。单路下载从 894.75 降到 454.50 MiB/s，八路中位数从 5,014.60 降到 4,398.95 MiB/s，两个指标均只赢两轮。对照最慢一轮为 345.274 ms，候选最慢一轮为 111.734 ms，合计速率从 2,884.34 升到 3,712.10 MiB/s。RTT P99 从 157.95 降到 152.85 µs，每 GiB CPU 从 575.20 升到 681.20 ms。生产构建保留原读取策略。[只限制上传读取的完整配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-upload-32-full.txt)

```powershell
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-socket-completion-queue-full.txt --tcp-pair --rounds 8
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-socket-completion-queue-pipeline-full.txt --tcp-pair --rounds 8
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-socket-upload-32-full.txt --tcp-pair --rounds 8
```

本轮收敛了可确认的系统调用和错误处理问题。DIRECT 拨号只设置一次上游保活。共享转发和调用方转发遇到暂时的轮询资源耗尽时保留连接，退避受最近期限约束。Wintun 发送环满按 `ERROR_BUFFER_OVERFLOW` 处理，正常停机和驱动 EOF 也使用类型及错误码识别。TUN 队列可接管独占载荷内存，仍按实际包长保留队列额度。[TCP 转发](../src/common/stream/tcp.rs) · [Wintun 错误处理](../src/netstack/tun/wintun_io.rs) · [TUN 包队列](../src/netstack/packet_queue.rs)

#### Windows 更新后构建的十轮 TCP 对照

更新依赖后的 Corduit 和还原 Winsock 复核前转发代码的基线用同一份锁文件独立构建。两版和三个对端共用驱动，分别启动独立进程，在上述处理器掩码下平衡运行顺位。50 次完整测量共校验 62.5 GiB。基线的复现补丁只在独立源码副本应用。下表为各指标的十轮中位数。[50 次测量与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-tcp.txt) · [基线复现补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-before-winsock-review.patch)

| 指标 | Corduit | Concord | mihomo | sing-box | Corduit 基线 | Corduit 胜场（Concord / mihomo / sing-box / 基线） |
|---|---:|---:|---:|---:|---:|---:|
| 单路上传 MiB/s | 342.45 | 751.35 | 1,176.10 | 239.55 | 533.15 | 2 / 1 / 6 / 4 |
| 单路下载 MiB/s | 516.65 | 805.50 | 987.55 | 325.20 | 493.85 | 3 / 4 / 7 / 5 |
| 双向合计 MiB/s | 949.95 | 1,351.90 | 1,564.95 | 407.50 | 926.20 | 4 / 4 / 10 / 7 |
| 八路下载 MiB/s | 2,860.60 | 5,505.70 | 4,219.50 | 3,191.75 | 1,595.50 | 2 / 3 / 5 / 8 |
| RTT P50 µs | 46.75 | 52.35 | 55.05 | 48.10 | 39.95 | 8 / 7 / 5 / 5 |
| RTT P95 µs | 74.60 | 84.45 | 92.65 | 78.50 | 77.75 | 8 / 8 / 6 / 3 |
| RTT P99 µs | 129.30 | 125.95 | 126.80 | 117.45 | 127.10 | 5 / 5 / 6 / 5 |
| 代理 CPU ms/GiB | 606.40 | 831.60 | 931.20 | 487.60 | 612.00 | 9 / 10 / 3 / 6 |
| 128 条空闲隧道私有提交 MiB | 2.74 | 5.59 | 63.95 | 60.67 | 2.74 | 10 / 10 / 10 / 4 |
| 负载结束 RSS MiB | 11.72 | 19.06 | 31.74 | 42.12 | 11.66 | 10 / 10 / 10 / 1 |

各代理八路下载共校验 2,560 MiB。按总字节数除以总耗时，五者的速率依次为 2,330.81、5,209.60、3,358.15、2,678.28 和 1,711.19 MiB/s。最慢一轮依次为 315.178、70.675、185.356、182.519 和 223.619 ms。Corduit 八路下载对自身基线赢八轮，单路上传中位数回落。对 Concord 和 mihomo，Corduit 的 CPU、内存、RTT P50 和 P95 较低，四项吞吐及 RTT P99 落后。当前结果未达到全面领先的验收目标。

```powershell
$common.Driver = $updatedRelayExe
.\scripts\compare-relay.ps1 @common -TcpBaseline $updatedBaselineRelayExe -Rounds 10 | Set-Content updated-direct.txt -Encoding utf8
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-socket-tcp.txt --tcp-baseline --rounds 10
```

#### Windows 接收窗口与停顿采样

诊断驱动在收发两端调用 `SIO_TCP_INFO`，以 900 µs 为目标采样间隔，统计传输中接收字节计数连续不变超过 3.5 ms 的区间。两次运行同一份旧版程序，共观察到 108 段停顿。区间中点的源端在途字节均为零，72 段的源端已发字节与目标端已收字节相同，34 段的源端发送窗口为零。仅凭两端采样无法分离代理背压、应用线程等待和 Windows 调度的影响。部分诊断与主机上的其他编译重叠。[两次原始采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-observe.txt)

另一次配对在交接时设置 1 MiB 接收缓冲区和 192 KiB 发送缓冲区。停顿从 91 段降至 11 段，其中发送窗口为零的从 16 段降至 1 段。此组只用于定位问题。后续筛选保留了系统发送策略。[收发窗口配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-measure-1048576-196608.txt)

短测每个进程建立 128 条隧道，前三条各跑一次上传、下载和双向传输，另取 80 条分十批跑八路下载。`up_gap` 和 `dn_gap` 记录单块接收超过 5 ms 的次数，`dx_gap` 取双向中耗时较长的一侧，`slow` 统计一批中出现至少一次 5 ms 慢读的流数。表中四项速率均按总字节数除以总时间计算，单位为 MiB/s。各行的对照和候选在同一组中轮换顺序，跨组不可直接配对。

| 设置 | 配对轮数 | 上传 对照 / 候选 | 下载 对照 / 候选 | 双向 对照 / 候选 | 八路 对照 / 候选 | 八路最慢一批 ms 对照 / 候选 |
|---|---:|---:|---:|---:|---:|---:|
| 交接时设 1 MiB 接收缓冲区 | 1 | 990 / 1,675 | 812 / 1,814 | 966 / 1,402 | 2,980 / 5,541 | 172.77 / 52.39 |
| 按需 1 MiB，单次通知，短读让出 | 3 | 827 / 1,824 | 772 / 1,951 | 1,749 / 1,933 | 2,851 / 4,723 | 376.43 / 119.13 |
| 按需 1.5 MiB，同上 | 3 | 828 / 1,747 | 682 / 1,801 | 1,606 / 1,698 | 5,070 / 5,786 | 136.42 / 53.88 |
| 按需 2 MiB，同上 | 3 | 713 / 1,881 | 815 / 1,462 | 1,755 / 1,443 | 3,226 / 6,095 | 261.87 / 55.59 |
| 在 1.5 MiB 组上改为 128 KiB × 4 | 2 | 1,469 / 1,907 | 1,777 / 2,115 | 1,448 / 1,796 | 5,207 / 5,623 | 67.24 / 61.77 |
| 在 1.5 MiB 组上改为 256 KiB × 8 | 2 | 1,816 / 1,351 | 1,814 / 1,461 | 1,496 / 1,601 | 5,357 / 5,246 | 57.86 / 58.27 |

隔离程序的模式依次记录接收缓冲区、发送缓冲区、读取上限和标志位。前三项以字节计，省略或为零时保留默认值。标志位 `4` 选择单次可读通知，`8` 在小于 4 KiB 的短读后让出，`16` 将调整推迟到单向传输满 128 KiB，`32` 和 `64` 分别选择 128 和 256 KiB 的用户态缓冲区，`128` 和 `256` 分别将每轮操作上限改为 4 和 16。实验开关仅存在于隔离程序中。共保留 41 轮配对。[初筛](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-initial.txt) · [按需调整](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-dynamic.txt) · [缓冲区与每轮操作数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-bulk.txt)

六轮完整负载配对固定 1.5 MiB 接收缓冲区和短读策略，单独比较 `WSAPoll` 与 `ProcessSocketNotifications`。后者将八路合计速率从 4,247.88 提至 4,553.35 MiB/s，RTT P99 中位数从 128.30 降到 117.90 µs。单路下载中位数从 1,380.25 降到 1,070.90 MiB/s，八路最慢一轮从 68.886 增至 84.061 ms。此实验仍在每次唤醒后遍历整组隧道。以上隔离程序没有正式构建的 16 个方向额度，只用于筛选。[六轮配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-ports.txt)

#### Windows 按需调整接收窗口的十轮对照

首轮正式构建采用 1.5 MiB 回环接收队列、128 KiB 大缓冲区和每个方向最多四次操作。单端就绪时直接推进该隧道。基线为上一组十轮的 Corduit 程序，SHA-256 以 `A1E438C2` 开头。本组五份代理都用 `F7449116` 开头的驱动。50 次独立进程测量共校验 62.5 GiB。表中是十轮中位数，最后一列按同轮比较，平局不算胜。要还原本组候选，在当前源码副本单独应用[首版补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-first-flow-control.patch)。[原始数据和程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-tcp.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | 上一版 | 胜场（Concord / mihomo / sing-box / 上一版） |
|---|---:|---:|---:|---:|---:|---:|
| 上传 MiB/s | 2,364.25 | 1,034.05 | 1,067.10 | 278.60 | 439.45 | 8 / 8 / 10 / 10 |
| 下载 MiB/s | 2,228.25 | 708.85 | 855.80 | 299.40 | 528.30 | 10 / 10 / 10 / 10 |
| 双向合计 MiB/s | 1,985.25 | 1,571.45 | 1,739.40 | 369.70 | 1,390.10 | 10 / 7 / 10 / 9 |
| 八路下载 MiB/s | 5,508.40 | 4,620.95 | 5,692.90 | 2,931.00 | 3,751.85 | 7 / 6 / 10 / 7 |
| RTT P50 µs | 43.70 | 48.20 | 48.95 | 47.10 | 40.00 | 6 / 8 / 8 / 2 |
| RTT P95 µs | 72.25 | 77.70 | 82.55 | 76.25 | 64.45 | 7 / 6 / 7 / 4 |
| RTT P99 µs | 138.70 | 152.20 | 143.85 | 158.90 | 136.85 | 8 / 5 / 7 / 5 |
| 代理 CPU ms/GiB | 581.20 | 737.60 | 874.80 | 512.40 | 556.40 | 10 / 10 / 6 / 3 |
| 空闲私有提交 MiB | 2.69 | 5.60 | 63.85 | 60.33 | 2.73 | 10 / 10 / 10 / 9 |
| 负载后 RSS MiB | 11.67 | 19.07 | 31.75 | 42.03 | 11.70 | 10 / 10 / 10 / 8 |

驱动保留 `upload_ns`、`download_ns`、`duplex_ns`、`parallel_ns`。双向每轮合计 512 MiB，其余各 256 MiB。下表每格左侧是十轮总字节数除以该项累计耗时的速率（MiB/s），右侧是同一项最慢一轮的耗时（ms）。

| 负载 | Corduit | Concord | mihomo | sing-box | 上一版 |
|---|---:|---:|---:|---:|---:|
| 上传 | 2,098.24 / 200.716 | 786.11 / 679.659 | 988.72 / 415.791 | 278.52 / 1,188.477 | 458.41 / 999.681 |
| 下载 | 2,187.76 / 164.927 | 574.66 / 761.318 | 704.03 / 667.616 | 294.23 / 1,206.094 | 400.49 / 1,420.933 |
| 双向 | 1,970.00 / 300.709 | 1,556.34 / 391.039 | 1,752.63 / 362.586 | 363.19 / 1,674.986 | 1,345.11 / 618.235 |
| 八路 | 5,622.84 / 54.123 | 3,633.46 / 214.616 | 4,921.36 / 80.234 | 2,962.56 / 105.803 | 3,755.21 / 117.019 |

Corduit 的四项吞吐中位数均高于 Concord。八路对 mihomo 的配对差中位数为 +660.55 MiB/s，但分别取十轮中位数时 Corduit 低 184.50 MiB/s。Corduit 的 CPU 和三项 RTT 中位数均高于上一版。第 3 轮 Concord 结束时检测到 `cargo`、`link`、`rustc`，第 8 轮上一版结束时检测到 `cargo`。进程采样只能反映测量结束时的状态。上表保留全部轮次。另行去掉这两整轮做敏感性检查，Corduit、Concord、mihomo 的八路中位数为 5,404.45、4,837.50、5,850.65 MiB/s，合计速率为 5,652.32、4,683.94、5,189.58 MiB/s，排序不变。[逐次进程记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-tcp-processes.txt)

```powershell
$prefix = 'benches/relay/windows-x64-2026-12-27-flow-burst'
python scripts/summarize_relay.py "$prefix-tcp.txt" --tcp-baseline --rounds 10 --process-log "$prefix-tcp-processes.txt"
python scripts/summarize_relay.py "$prefix-recovery.txt" --tcp-recovery --rounds 5 --process-log "$prefix-recovery-processes.txt"
```

#### Windows 空闲回收与地址复用的十轮对照

`2AC28B4E` 保留每方向 1.5 MiB 的接收队列，增加空闲回收和额度重试，DIRECT 记录成功拨号的地址。基线仍为 `A1E438C2`。50 次测量共校验 62.5 GiB，结束采样均未发现编译工具或测试虚拟机。表中为十轮中位数。胜场按同轮计算。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-tcp.txt) · [进程记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-tcp-processes.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | 上一版 | 胜场（Concord / mihomo / sing-box / 上一版） |
|---|---:|---:|---:|---:|---:|---:|
| 上传 MiB/s | 1,864.75 | 1,346.25 | 1,408.10 | 330.85 | 506.40 | 9 / 8 / 10 / 9 |
| 下载 MiB/s | 2,359.25 | 877.30 | 962.60 | 316.00 | 746.95 | 10 / 10 / 10 / 9 |
| 双向合计 MiB/s | 1,987.20 | 1,634.75 | 2,150.40 | 381.95 | 1,903.90 | 10 / 3 / 10 / 9 |
| 八路下载 MiB/s | 5,395.65 | 6,460.80 | 6,095.65 | 2,562.60 | 3,098.65 | 2 / 0 / 9 / 9 |
| RTT P50 µs | 42.15 | 45.55 | 47.25 | 44.35 | 35.65 | 8 / 10 / 10 / 2 |
| RTT P95 µs | 60.60 | 66.05 | 69.95 | 65.95 | 65.05 | 7 / 7 / 8 / 6 |
| RTT P99 µs | 126.35 | 142.80 | 136.50 | 141.65 | 135.70 | 7 / 4 / 8 / 5 |
| 代理 CPU ms/GiB | 619.20 | 737.20 | 837.60 | 393.60 | 550.00 | 9 / 10 / 1 / 0 |
| 空闲私有提交 MiB | 2.68 | 5.60 | 63.71 | 60.39 | 2.74 | 10 / 10 / 10 / 10 |
| 负载后 RSS MiB | 11.65 | 18.97 | 31.58 | 41.82 | 11.70 | 10 / 10 / 10 / 8 |

下表每格记录合计速率（MiB/s）和最慢一轮（ms）。八路对 Concord 只赢两轮，对 mihomo 十轮都落后。双向也低于 mihomo。与自身基线相比，四项合计速率均提高，代理 CPU 十轮均上升。

| 负载 | Corduit | Concord | mihomo | sing-box | 上一版 |
|---|---:|---:|---:|---:|---:|
| 上传 | 1,883.31 / 186.314 | 1,282.30 / 280.805 | 1,364.36 / 251.396 | 305.71 / 1,389.254 | 500.86 / 831.419 |
| 下载 | 2,077.64 / 164.512 | 670.11 / 944.982 | 804.56 / 572.305 | 317.91 / 920.939 | 700.03 / 640.068 |
| 双向 | 2,005.31 / 274.279 | 1,599.25 / 356.322 | 2,114.47 / 290.227 | 381.99 / 1,529.383 | 1,820.30 / 352.293 |
| 八路 | 5,273.52 / 53.120 | 5,446.14 / 94.671 | 6,098.52 / 43.744 | 2,656.54 / 121.361 | 2,425.42 / 304.379 |

#### 持续使用和更换八条连接

固定八条连接连续传输 14 批，每批每路校验 32 MiB。每个选项做三轮交替顺位的配对，合计速率按 42 批的总字节数和总耗时计算。各行独立配对。首批之后两端的 TCP 状态和缓冲区已有传输历史，不能用该组数据代替十轮对照。[六组配对原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-steady.txt)

| 单项变化 | 对照合计 MiB/s | 候选合计 MiB/s | 最慢一批 ms（对照 / 候选） | 候选胜场 |
|---|---:|---:|---:|---:|
| 持续水平触发通知 | 8,447.3 | 8,712.4 | 53.891 / 62.865 | 26/42 |
| 每个池的缓存上限改为 1 MiB | 8,942.6 | 9,343.5 | 56.931 / 57.526 | 26/42 |
| 四个初始工作线程 | 9,313.2 | 3,878.7 | 51.761 / 93.486 | 0/42 |
| 2 MiB 接收队列 | 9,131.5 | 9,389.6 | 50.602 / 48.827 | 26/42 |
| 3 MiB 接收队列 | 9,508.2 | 9,499.7 | 50.285 / 48.321 | 22/42 |
| 单向每轮两次操作 | 9,264.0 | 8,924.5 | 49.865 / 54.356 | 18/42 |

另一项诊断先在同一条隧道依次上传、下载和双向传输，再用六组不同的八条隧道下载，前面各批的连接保持打开。每批计时从放行发送和校验线程开始，到采样线程观察到全部校验完成为止。采样线程每轮查询两端的 `SIO_TCP_INFO`，然后请求休眠 900 µs。表中每格列出合计速率（MiB/s）和各路累计超过 3.5 ms 没有新字节到达的区间数。计时包括采样和调度开销。

| 实验 | 轮数 | 第一批 | 第二批 | 后四批 |
|---|---:|---:|---:|---:|
| 首轮对照 `A1E438C2` | 3 | 3,450.58 / 16 | 5,423.96 / 4 | 3,965.61 / 48 |
| 1.5 MiB、16 个方向，只在关闭时归还 `F7449116` | 3 | 5,153.18 / 5 | 5,865.99 / 2 | 2,106.64 / 112 |
| 回收实验对照 `A1E438C2` | 4 | 3,403.05 / 27 | 2,780.06 / 23 | 4,691.76 / 43 |
| 2 MiB、12 个方向、空闲回收 `03EA7ED1` | 4 | 4,780.97 / 11 | 5,688.20 / 5 | 7,218.89 / 6 |
| 复测对照 `A1E438C2` | 4 | 1,940.31 / 35 | 4,589.67 / 10 | 4,371.44 / 54 |
| 1.5 MiB、16 个方向、空闲回收 `2AC28B4E` | 4 | 4,601.30 / 11 | 5,219.81 / 0 | 6,855.38 / 2 |

首轮候选只在传输量首次达到阈值时尝试申请，前面保持打开的连接会占用额度。回收版增加空闲期限和额度不足时的重试，申请的总目标容量仍为 24 MiB。两组实验的对照也有波动，不能单独估算队列大小和回收逻辑各自的贡献。[首轮采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-progress.txt) · [回收版采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-reclaim-progress.txt)

不采集 `SIO_TCP_INFO` 的五轮配对中，每个进程另测三组单路和十批更换连接的八路负载。2 MiB 回收版的八路合计速率从 2,012.04 提高到 6,904.29 MiB/s，最慢一批从 357.327 降到 60.943 ms。上传、下载、双向合计速率分别从 1,866.27、2,015.24、1,996.56 降到 1,666.25、1,490.35、1,704.66 MiB/s，因此保留回收机制，队列目标值恢复为 1.5 MiB。[2 MiB 配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-reclaim-pairs.txt)

1.5 MiB 回收版另与首版配对五轮。八路合计速率从 2,084.76 提至 6,458.08 MiB/s，50 批中快于首版 44 批，最慢一批从 360.824 降至 53.017 ms。单路下载合计速率从 2,189.31 提至 2,217.10 MiB/s，上传从 2,056.65 降至 1,862.55 MiB/s，双向从 2,071.56 降至 1,991.79 MiB/s。本版也复用了成功拨号的地址。要还原 `2AC28B4E` 对应的源码，在当前源码副本单独应用[回收版补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-selected-flow-control.patch)。[1.5 MiB 配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-pairs.txt) · [逐路采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-progress.txt)

#### 首批八路下载的耗时分布

将 `accept` 返回的来源地址和 DIRECT 成功拨号的地址随套接字交给共享线程，可以在交接时判断哪些方向允许调整回环接收队列。额度不足时不再重复查询对端。资格判断只使用传输层地址，IPv4 映射 IPv6 地址先转成 IPv4。未指定的地址、非回环地址和带帧连接均跳过调整。

以下六组各交替配对四轮。每个进程先做三组单路和双向传输，再做十批八路下载，每批使用新的八条隧道。首行对照在申请额度时查询对端，其余各行两版都随套接字传递地址。表中每格按总字节和总耗时计算对照与候选的速率，单位为 MiB/s。[六组筛选记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-endpoints.txt)

| 改动 | 上传 | 下载 | 双向合计 | 首批八路 | 全部八路 |
|---|---:|---:|---:|---:|---:|
| 交接时判断地址 | 1,937 / 2,242 | 1,796 / 2,299 | 1,959 / 2,007 | 5,406 / 5,050 | 6,039 / 5,979 |
| 写满 128 KiB 后启用大缓冲区 | 1,746 / 1,673 | 2,261 / 2,277 | 2,096 / 2,066 | 4,740 / 5,458 | 5,940 / 5,781 |
| 每次短读后让出 | 1,848 / 1,595 | 2,116 / 2,048 | 2,045 / 1,861 | 4,982 / 5,104 | 5,962 / 5,821 |
| 1.75 MiB 接收队列 | 1,635 / 1,993 | 2,205 / 2,139 | 1,938 / 1,988 | 4,972 / 4,881 | 6,518 / 6,081 |
| 1.25 MiB 接收队列 | 1,866 / 2,008 | 2,247 / 2,096 | 2,067 / 2,166 | 5,175 / 4,948 | 6,276 / 5,925 |
| 2.25 MiB 接收队列 | 2,044 / 1,929 | 1,915 / 1,717 | 2,082 / 1,726 | 4,640 / 4,785 | 5,828 / 5,547 |

另做三轮配对，在代理内分别计时。每路的活跃时间从第一次产生负载写入的转发操作开始，至最后一次写入结束。读写时间统计系统调用经过的墙钟时间，包含调度影响。等待时间统计相邻两次有写入进展的操作之间的间隔，按后一次是否有待写后缀分类，包含就绪等待和其他连接的处理时间。各列独立取中位数，不可直接相加。[逐方向计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-costs.txt)

| 模式和批次 | 路数 | 活跃 ms | 读取 ms | 写入 ms | 等待读取 ms | 等待写入 ms |
|---|---:|---:|---:|---:|---:|---:|
| 查询地址，首批 | 24 | 49.208 | 30.556 | 16.222 | 0.399 | 1.565 |
| 查询地址，末六批 | 144 | 26.622 | 8.381 | 15.652 | 1.635 | 1.059 |
| 交接地址，首批 | 24 | 46.083 | 26.164 | 16.781 | 0.397 | 1.504 |
| 交接地址，末六批 | 144 | 36.096 | 16.631 | 16.011 | 0.725 | 0.796 |

两组首批每路检查或更新接收队列的累计耗时中位数分别为 0.059 和 0.054 ms。首批与末六批的主要差别出现在读取期间。这组诊断不区分内核处理与线程被抢占的时间，不能单凭这些数据判断具体原因。

#### 回环分段和读取上限

短测驱动保留 128 条隧道，每个进程用第一条做一组上传、下载和双向校验，再用另外三组各八条连接下载。每项交替配对五轮，首批有五次观测，全部八路有十五次。对照为 1.5 MiB 接收队列、128 KiB 读取上限和每次最多四次操作，累计写入满 128 KiB 后尝试调整队列。表中为合计速率（对照 / 候选），单位为 MiB/s。胜场比较同轮同批。短测不包含正式驱动的内存和 RTT 采样。[第一组](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-sizing.txt) · [第二组](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-sized.txt)

| 改动 | 上传 | 下载 | 双向 | 首批八路 | 全部八路 | 八路胜场 |
|---|---:|---:|---:|---:|---:|---:|
| 读取 65,495 字节 | 1,860 / 2,061 | 2,557 / 1,558 | 1,950 / 1,935 | 8,192 / 7,563 | 5,974 / 7,672 | 11/15 |
| 读取 96 KiB | 1,763 / 1,830 | 2,889 / 2,083 | 2,006 / 2,016 | 5,491 / 4,846 | 5,614 / 5,297 | 6/15 |
| 读取 32 KiB | 2,242 / 1,679 | 2,177 / 1,634 | 1,794 / 1,360 | 5,685 / 5,053 | 5,453 / 4,970 | 5/15 |
| 每轮一次操作 | 1,626 / 1,694 | 2,116 / 2,435 | 1,873 / 1,729 | 4,880 / 5,179 | 5,043 / 5,054 | 6/15 |
| 接收 768 KiB | 2,367 / 1,919 | 1,861 / 1,981 | 1,954 / 1,912 | 5,479 / 4,948 | 5,707 / 3,824 | 9/15 |
| 接收 512 KiB | 2,355 / 1,766 | 2,342 / 1,201 | 1,891 / 1,757 | 5,144 / 3,711 | 5,365 / 3,647 | 5/15 |
| 发送 512 KiB | 1,978 / 1,964 | 2,103 / 1,168 | 1,688 / 1,669 | 4,795 / 4,536 | 4,982 / 4,722 | 5/15 |
| 发送 1 MiB | 2,140 / 1,611 | 2,066 / 2,024 | 1,956 / 1,918 | 4,882 / 5,383 | 4,944 / 4,786 | 7/15 |
| 写满 32 KiB 后申请 | 2,029 / 1,951 | 2,119 / 1,434 | 1,873 / 1,587 | 4,707 / 5,320 | 5,344 / 5,009 | 5/15 |
| 接收 1 MiB、读取 65,495 字节 | 1,758 / 1,732 | 1,735 / 1,506 | 1,927 / 1,954 | 4,221 / 5,110 | 5,246 / 5,339 | 7/15 |
| 读取 64 KiB | 1,951 / 1,608 | 1,585 / 1,686 | 1,845 / 1,723 | 5,056 / 4,549 | 5,283 / 5,042 | 6/15 |
| 读取 65,495 字节复测 | 1,582 / 1,816 | 2,054 / 2,050 | 1,897 / 1,887 | 5,123 / 5,711 | 5,209 / 5,770 | 11/15 |
| 读取 130,990 字节 | 2,176 / 1,756 | 1,654 / 2,190 | 1,849 / 2,112 | 4,744 / 5,568 | 4,970 / 5,651 | 10/15 |

512 KiB 发送队列的首次尝试在第五轮对照建连时遇到 `WSAEADDRINUSE`（10048）。随后观察到 23,292 条回环连接处于 `TIME_WAIT`。中断前的四轮另存，表中使用检查动态端口余量后重新完成的五轮。主机端口范围和 TCP 配置保持不变。[中断前的四轮](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-sizing-interrupted.txt)

本机 `TCP_MAXSEG` 在 IPv4 回环上返回 65,495，在 IPv6 回环上返回 65,475。另用 `A1E438C2` 驱动在 IPv4 回环上配对八轮，把 128 KiB 读取上限改为 130,990 字节。上传、下载、双向、八路中位数分别从 1,636.40、2,047.40、1,959.10、4,869.45 提至 1,846.30、2,104.60、2,042.20、5,018.20 MiB/s。CPU 从 674.80 降至 600.40 ms/GiB，八轮中有七轮下降。但八路合计速率从 4,949.15 降至 4,875.29 MiB/s，最慢一轮从 55.457 增至 61.166 ms，RTT P99 中位数从 120.20 增至 144.50 µs。该驱动只记录八路的纳秒计时。[完整配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment.txt)

另一组十轮配对把读取上限设为 130,944 字节，沿用同一驱动。双向中位数从 2,222.40 提至 2,312.10 MiB/s，赢 8/10 轮。但上传从 2,416.00 降至 1,911.70 MiB/s，八路合计从 5,593.66 降至 5,265.20 MiB/s，RTT P99 从 102.00 升至 116.00 µs，十轮均比对照高。两项固定上限都未采用。[十轮配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-aligned.txt)

#### 按并发量调整读取上限的实验

隔离程序 `2469D291` 在接收队列扩容后查询写入端的 `TCP_MAXSEG`，对照和候选都执行查询。下表的低并发和高并发按进程已占用的扩容额度区分，分别为不超过两个方向和至少三个方向，可能包含等待回收的方向。每组五轮短测，表中为按总量计算的速率（对照 / 候选），单位为 MiB/s。单路阶段尚未进入高并发模式。在只改高并发策略的组中，单路波动不能算作该策略的收益。[八组完整记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-adaptive.txt)

| 低并发 / 高并发读取上限及附加改动 | 上传 | 下载 | 双向 | 首批八路 | 全部八路 | 八路胜场 |
|---|---:|---:|---:|---:|---:|---:|
| 2 MSS / 1 MSS | 1,703 / 2,413 | 2,154 / 1,630 | 2,002 / 2,168 | 5,391 / 5,500 | 5,288 / 5,909 | 9/15 |
| 128 KiB / 1 MSS | 1,708 / 2,116 | 1,596 / 2,304 | 1,594 / 1,872 | 4,557 / 5,480 | 4,850 / 5,609 | 13/15 |
| 2 MSS / 2 MSS，ACK 频率设为 1 | 1,976 / 1,997 | 2,053 / 2,406 | 1,900 / 2,114 | 4,752 / 5,354 | 5,350 / 5,481 | 8/15 |
| 128 KiB / 128 KiB，ACK 频率设为 1 | 1,622 / 1,544 | 1,645 / 2,153 | 1,655 / 1,727 | 4,708 / 4,563 | 4,903 / 5,106 | 12/15 |
| 2 MSS / 2 MSS，写入端启用 Nagle | 1,876 / 2,027 | 2,003 / 2,229 | 1,917 / 2,086 | 4,496 / 4,779 | 5,015 / 5,246 | 11/15 |
| 2 MSS / 2 MSS，高并发时每轮最多两次操作 | 1,417 / 1,925 | 2,550 / 2,463 | 2,235 / 2,269 | 4,928 / 6,067 | 5,129 / 5,721 | 12/15 |
| 两档都读 130,944 字节 | 1,841 / 1,669 | 1,853 / 2,211 | 2,293 / 2,418 | 5,306 / 6,381 | 5,324 / 6,113 | 10/15 |
| 两档都读 130,560 字节 | 1,887 / 1,705 | 2,154 / 2,079 | 2,209 / 2,403 | 5,159 / 5,203 | 5,384 / 5,438 | 10/15 |

在十轮完整 TCP 配对中，`2AC28B4E` 驱动使用同一份隔离程序，只在至少三个方向占用额度时将持续传输的读取上限改为写入端的一个 MSS。下表各项按十轮中位数比较，最后两行分别按合计耗时和最慢一轮计算。[原始纳秒计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-crowded.txt)

| 指标 | 固定 128 KiB | 按并发量调整 | 候选胜场 |
|---|---:|---:|---:|
| 上传 MiB/s | 2,281.75 | 2,099.55 | 6/10 |
| 下载 MiB/s | 2,443.40 | 2,718.85 | 6/10 |
| 双向 MiB/s | 2,000.70 | 1,976.30 | 5/10 |
| 八路 MiB/s | 5,215.25 | 7,266.50 | 8/10 |
| RTT P99 µs | 120.90 | 114.55 | 6/10 |
| 代理 CPU ms/GiB | 594.00 | 493.60 | 8/10 |
| 八路合计 MiB/s | 4,997.69 | 6,892.15 | — |
| 八路最慢一轮 ms | 97.171 | 58.160 | — |

两种启动顺序下八路均赢 4/5 轮。上传和双向的中位数有所下降。这两项在八路测试前完成，只有同一条隧道传输大块数据，候选的高并发分支尚未生效。生产实现只对两个传输层对端均为回环的明文隧道启用这项策略，在成功扩容时查询写入端的实际 MSS。查询失败、长度异常、返回值不在 32,769 至 65,535 字节之间时保留原读取上限。每轮开始时读取一次剩余额度，恢复原队列时同时清除该方向的 MSS。[读取上限与回收测试](../src/common/stream/tcp/pool/window.rs)

#### 同一条隧道双向可读时的短测

独立代理 `53F51FE9` 和驱动 `8C0070F2` 交替配对。每组每版六轮，每轮在一条隧道上依次校验上传、下载和双向传输，再各用八条新隧道做三批下载。对照 `0-4-0` 沿用分段读取版策略。各项改动仅在同一条明文回环隧道两端均已扩容、进入持续传输且同时可读时生效。直接处理双端通知还要求出队的两个事件恰好来自这条隧道的两端。表中速率均以总字节除以总耗时，单位为 MiB/s，各格按对照 / 候选列出。[36 轮原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex.txt) · [每组结束时的进程采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex-processes.txt)

| 模式与改动 | 上传 | 下载 | 双向 | 双向胜场 | 双向慢读次数 | 八路 |
|---|---:|---:|---:|---:|---:|---:|
| `3-4-0` 两个 MSS 向下对齐至 128 字节 | 1,377.63 / 1,184.31 | 1,959.63 / 1,468.79 | 1,758.01 / 2,063.89 | 5/6 | 3 / 1 | 6,145.23 / 6,295.02 |
| `2-4-0` 两个 MSS | 1,786.70 / 1,570.02 | 1,825.17 / 1,638.34 | 1,526.96 / 1,934.08 | 5/6 | 6 / 3 | 5,673.63 / 5,949.53 |
| `1-4-0` 一个 MSS | 1,398.82 / 1,754.37 | 1,349.66 / 2,112.50 | 1,533.25 / 1,518.18 | 3/6 | 5 / 5 | 5,172.38 / 6,011.47 |
| `0-2-0` 每方向每轮最多两次操作 | 1,217.19 / 1,179.53 | 2,007.50 / 1,707.24 | 1,746.50 / 1,578.27 | 2/6 | 1 / 2 | 5,817.90 / 6,042.70 |
| `0-4-1` 直接处理双端通知 | 1,042.08 / 1,626.91 | 1,405.08 / 1,517.49 | 1,344.11 / 1,241.63 | 3/6 | 2 / 8 | 6,379.84 / 5,753.72 |
| `3-4-1` 对齐并直接处理双端通知 | 1,202.00 / 1,426.79 | 1,519.38 / 1,380.72 | 1,142.37 / 1,290.66 | 5/6 | 4 / 1 | 5,129.50 / 5,119.72 |

双向慢读统计每轮耗时较长的那个方向读取完整 64 KiB 超过 5 ms 的次数。第二、第五、第六组结束时观察到编译工具。这些短测没有逐次采样、CPU 和 RTT 数据。两种单独限制为两个 MSS 的方案在两种启动顺位下都至少赢 2/3 轮。它们只影响双向传输，表中单向和八路负载的波动不能归因于该分支。

#### 双向传输的完整配对方法

每种候选与对照使用同一份隔离程序，奇数轮先启动对照，偶数轮先启动候选。独立驱动每次建立 128 条隧道，依次校验 256 MiB 上传、256 MiB 下载、双向各 256 MiB 和八路共 256 MiB 下载，再测回环 RTT。代理和驱动掩码分别为 `255`、`65280`。两项实验均仅用于 Windows 测量，生产程序不读取 `CORDUIT_RELAY_EXPERIMENT`。

| 实验 | 在独立副本中依次应用的补丁 | 驱动 | 对照 | 候选 |
|---|---|---|---|---|
| 限制同一隧道同时可读时的读取长度 | [分段读取版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-segment-aware-flow-control.patch)、[双向读取实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-flow-duplex-experiment.patch) | `A154603C` | `0-4-0` | `3-4-0`、`2-4-0` |
| 双向大流量时由辅助线程处理下行 | [缓冲区清理版](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-guarded-flow-control.patch)、[辅助线程实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-flow-paired-experiment.patch) | `A693DAE2` | `0` | `1` |

辅助线程实验的两版都通过 `Arc` 持有套接字。候选只有在两端均已扩容、有有效的回环 MSS、处于持续传输、同时可读且没有待写后缀时才会分派下行。进程最多启动两个辅助线程。主线程每次等待下行结果后再处理其他隧道，因此还要检查 CPU、八路吞吐和尾延迟。

每组各十轮，表中按对照 / 候选列出。吞吐单位为 MiB/s，合计速率按总字节除以总耗时计算。先启动和后启动的胜场各自以五轮为分母。RTT P99 与 CPU 取十轮中位数。

| 模式 | 双向中位数 | 双向合计 | 双向最慢一轮 ms | 先启动 / 后启动胜场 | 八路合计 | RTT P99 µs | CPU ms/GiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| [3-4-0](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex-full-3.txt) | 825.40 / 947.80 | 698.49 / 774.70 | 1,263.201 / 1,482.598 | 3 / 4 | 4,400.14 / 4,139.77 | 136.35 / 137.80 | 1,031.20 / 1,006.40 |
| [2-4-0](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex-full-2.txt) | 408.90 / 516.40 | 379.43 / 436.48 | 2,147.230 / 2,246.201 | 3 / 3 | 2,687.16 / 3,484.74 | 209.90 / 153.25 | 1,268.40 / 1,193.60 |
| [辅助线程](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-paired-full.txt) | 608.00 / 602.45 | 515.00 / 600.94 | 1,611.786 / 974.343 | 3 / 1 | 3,588.30 / 3,462.10 | 155.85 / 155.70 | 1,293.60 / 1,162.80 |

两种读取上限的 40 次试验全部观察到编译工具。两组双向合计速率都有提高，最慢一轮均更慢。对照的双向合计速率在两组间相差近一倍，无法从中区分外部负载和读取上限各自的影响。[对齐版启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex-full-3-starts.txt) · [对齐版结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex-full-3-processes.txt) · [两个 MSS 启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex-full-2-starts.txt) · [两个 MSS 结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-duplex-full-2-processes.txt)

辅助线程共处理 2,995 批下行。20 次试验都观察到编译工具。双向合计速率提高，中位数下降，先后两种顺位合计只赢 4 轮。八路合计速率也下降，未将辅助线程引入生产代码。[批次计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-paired-full-counters.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-paired-full-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-paired-full-processes.txt)

#### 双向读取上限的第二次配对

12 月 28 日保留相同的代理、驱动、掩码和轮内顺序，先测两个 MSS，再测向下对齐的上限。每种模式重新完成十轮，表中仍按对照 / 候选列出。40 次测量全部观察到编译工具。

| 模式 | 双向中位数 MiB/s | 双向合计 MiB/s | 双向最慢一轮 ms | 先启动 / 后启动胜场 | 八路合计 MiB/s | RTT P99 µs | CPU ms/GiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| [2-4-0](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-duplex-repeat-2.txt) | 584.30 / 651.55 | 552.79 / 595.52 | 1,685.428 / 1,344.280 | 3 / 3 | 3,135.65 / 2,777.38 | 164.90 / 153.85 | 1,200.00 / 1,206.00 |
| [3-4-0](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-duplex-repeat-3.txt) | 464.85 / 543.75 | 461.42 / 523.02 | 1,603.760 / 1,575.247 | 3 / 3 | 2,670.98 / 3,033.15 | 142.95 / 201.75 | 1,262.40 / 1,156.00 |

两次配对合计，两个 MSS 赢了 12/20 轮双向传输，对齐版赢了 13/20 轮。两版首次测试的最慢双向传输均比对照慢，复测时均更快。两个 MSS 复测的八路合计下降 11.43%，对齐版的 P99 中位数上升 41.13%。即使在未触发限长的单向下载中，对齐版的合计也从 485.54 变为 631.95 MiB/s。主机波动足以改变结论，两种限制均未采用。[两个 MSS 启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-duplex-repeat-2-starts.txt) · [结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-duplex-repeat-2-processes.txt) · [对齐版启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-duplex-repeat-3-starts.txt) · [结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-duplex-repeat-3-processes.txt)

#### Windows 五方复测和停机记录

用[构建命令](#构建和校验)生成 `$relayExe`，按[共享转发线程复测](#共享转发线程的配对复测)设置 `$common`。要还原基线 `A1E438C2`，在独立源码副本只应用[接收窗口和通知改动的逆向补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-before-flow-control.patch)，为该副本单独指定 `CARGO_TARGET_DIR`，将构建产物路径保存为 `$baselineRelayExe`。每项负载都使用同一个新版驱动，基线只担任代理。复测前检查处理器拓扑，记录电源计划，确保测量与其他编译、虚拟机工作负载错开。

`-StartProcessLog` 和 `-ProcessLog` 分别在试验开始前和结束后记录时间、轮次、代理名称以及检测到的编译工具和虚拟机。`-BuildWaitSeconds` 默认值为零。下例在开始每次试验前最多等编译工具退出 5 秒，达到上限仍照常记录并执行该次测量。QEMU 只做观察记录。两次采样都在计时区间外，无法排除中途有其他任务运行。汇总脚本先列出所有结果，发现外部进程后按完整轮次复算 TCP、恢复或 Shadowsocks 指标。三类负载都按同轮相对启动顺序统计胜场。有纳秒记录时用原始耗时判定吞吐胜负，耗时相同的轮次双方都不计胜。

编译工具和 QEMU 分开计数。一次测量在两个边界都出现同类进程时，该类只计一次。脚本依次列出两类均未观察到、未观察到编译工具、未观察到 QEMU 的完整轮次，重复的组合只计算一次。只排除其中一类的结果仍可能受另一类负载影响。

[汇总脚本](../scripts/summarize_relay.py)还会检查单轮对合计吞吐排名的影响。每次从双方同时去掉同一轮，按剩余字节和总耗时计算速率差百分比，列出所有这种组合中的最小值和最大值。这个范围只描述已有数据对单轮的敏感程度。例如 `A693DAE2` 复测的双向合计速率比 Concord 低 11.60%，逐轮去掉一对后差距在 −20.32% 至 +27.40% 之间。`2208A8EB` 八路比 Concord 低 7.26%，逐轮复算仍低 3.20% 至 12.73%。所有正式结果均保留完整轮次。

`-ShutdownLog` 从脚本开始关闭标准输入计时，到 `WaitForExit` 返回为止，含脚本和进程调度开销。只有两份 Corduit 程序按这个信号正常退出，等待上限为 2 秒。脚本结束其余三个进程，不据此比较它们的正常停机速度。三个附加日志都使用新文件，避免覆盖旧记录。

```powershell
$folder = New-Item -ItemType Directory -Path (Join-Path 'target' (New-Guid).ToString())
foreach ($job in 'tcp', 'recovery', 'ss', 'ss22') {
    $prefix = Join-Path $folder.FullName $job
    $rounds = if ($job -eq 'tcp') { 10 } else { 5 }
    $extra = @{}
    if ($job -in 'tcp', 'recovery') {
        $extra.TcpBaseline = $baselineRelayExe
        $extra.TcpRecovery = $job -eq 'recovery'
        $mode = if ($extra.TcpRecovery) { '--tcp-recovery' } else { '--tcp-baseline' }
    } else {
        $extra.ShadowsocksIdle = $true
        $extra.ShadowsocksBaseline = $baselineRelayExe
        $extra.ShadowsocksMethod = if ($job -eq 'ss') { 'aes-128-gcm' } else { '2022-blake3-aes-128-gcm' }
        $mode = '--shadowsocks-idle'
    }
    .\scripts\compare-relay.ps1 @common @extra -Rounds $rounds -BuildWaitSeconds 5 `
        -StartProcessLog "$prefix-starts.txt" -ProcessLog "$prefix-processes.txt" -ShutdownLog "$prefix-shutdown.txt" |
        Set-Content "$prefix.txt" -Encoding utf8
    python scripts/summarize_relay.py "$prefix.txt" $mode --rounds $rounds --start-process-log "$prefix-starts.txt" `
        --process-log "$prefix-processes.txt" --shutdown-log "$prefix-shutdown.txt"
    if ($LASTEXITCODE) { throw "Invalid $job trial log" }
}
```

#### Windows 分段读取首轮测量与编译干扰

`A154603C` 包含回环接收队列回收、实际拨号地址传递、通知失败后的期限重算及按并发量调整读取上限。构建采用默认特性和 Rust 1.100.1。基线为 `A1E438C2`，对端为 Concord 0.1.1+3、mihomo 1.19.36 和 sing-box 1.14.11。首组 50 次 TCP 测量有 25 次在结束时发现编译工具，涉及第 1 至 5 轮和第 10 轮。下表保留全部十轮，最后两行单独复算其余四轮。四轮内各代理的启动顺位不平衡，仅用于检查结果对取样范围的敏感性。[TCP 记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-aware-tcp.txt) · [进程采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-aware-tcp-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-aware-tcp-shutdown.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | Corduit 基线 |
|---|---:|---:|---:|---:|---:|
| 上传中位数 MiB/s | 1,972.15 | 1,476.40 | 1,361.05 | 216.75 | 1,375.30 |
| 下载中位数 MiB/s | 1,929.15 | 1,066.60 | 961.40 | 230.30 | 1,170.30 |
| 双向中位数 MiB/s | 1,828.05 | 1,505.70 | 1,838.35 | 270.75 | 1,744.25 |
| 八路中位数 MiB/s | 5,586.90 | 5,026.30 | 5,852.10 | 2,084.05 | 5,230.95 |
| RTT P99 中位数 µs | 124.05 | 130.65 | 125.10 | 144.10 | 174.20 |
| 代理 CPU 中位数 ms/GiB | 612.40 | 781.20 | 900.00 | 456.40 | 599.60 |
| 空闲私有提交中位数 MiB | 2.69 | 5.58 | 63.95 | 60.56 | 2.74 |
| 八路合计 MiB/s | 5,434.17 | 4,516.86 | 4,171.69 | 1,809.51 | 4,171.48 |
| 八路最慢一轮 ms | 57.081 | 104.683 | 167.807 | 326.545 | 129.553 |
| 第 6 至 9 轮八路中位数 MiB/s | 5,586.90 | 5,411.05 | 5,852.10 | 2,725.55 | 6,995.35 |
| 第 6 至 9 轮八路合计 MiB/s | 5,883.04 | 4,987.31 | 5,344.49 | 2,572.15 | 6,484.78 |

八路与 Concord、mihomo 分别比，Corduit 十轮中赢 7、5 轮，单看第 6 至 9 轮则赢 2、1 轮。四轮的 RTT P99 中位数依次为 127.20、126.50、114.75 µs。十轮双向合计速率为 1,358.37 MiB/s，低于 mihomo 的 1,662.62 和基线的 1,426.55。此次 TCP 负载结束后，Corduit 与基线的正常停机中位数为 5.403 和 3.837 ms，最慢为 57.589 和 16.421 ms。

首组恢复测试 25 次均完成，前四轮的 20 次进程采样均发现编译工具。Corduit、Concord、mihomo 重连回显中位数为 666.95、682.00、4,110.25 µs，最慢分别为 1.294、1.711、143.726 ms。Corduit 最慢重置通知为 617.10 µs，Concord 为 459.70 µs。两份 Corduit 构建各五次正常退出。[恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-aware-recovery.txt) · [进程采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-aware-recovery-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-aware-recovery-shutdown.txt)

#### 同一份分段读取程序的第二组十轮

`segment-confirm` 沿用 `A154603C` 及相同的四份对照程序、驱动和处理器掩码。50 次结束采样有 31 次发现编译工具。表中保留全部十轮，只有最后两行单列五份代理均未观察到编译工具的第 5、6 轮。可在当前源码副本独立应用[分段读取版补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-27-segment-aware-flow-control.patch)还原两组使用的源码。[TCP 记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-confirm-tcp.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-confirm-tcp-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-segment-confirm-tcp-shutdown.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | Corduit 基线 |
|---|---:|---:|---:|---:|---:|
| 上传中位数 MiB/s | 1,643.40 | 849.65 | 1,026.50 | 156.70 | 744.45 |
| 下载中位数 MiB/s | 1,413.30 | 776.30 | 906.95 | 154.60 | 734.30 |
| 双向中位数 MiB/s | 1,137.00 | 1,129.50 | 1,399.40 | 218.60 | 915.50 |
| 八路中位数 MiB/s | 5,135.30 | 4,698.00 | 3,772.20 | 1,696.05 | 2,797.00 |
| RTT P99 中位数 µs | 123.80 | 131.80 | 163.85 | 166.60 | 164.75 |
| 代理 CPU 中位数 ms/GiB | 793.60 | 937.60 | 1,087.20 | 737.20 | 794.00 |
| 空闲私有提交中位数 MiB | 2.68 | 5.59 | 63.73 | 60.56 | 2.73 |
| 八路合计 MiB/s | 5,234.58 | 2,914.99 | 3,484.90 | 918.60 | 2,487.89 |
| 八路最慢一轮 ms | 62.370 | 343.775 | 154.615 | 751.870 | 166.196 |
| 第 5、6 轮八路合计 MiB/s | 5,956.22 | 5,528.48 | 5,854.33 | 3,333.98 | 2,183.98 |
| 第 5、6 轮 RTT P99 中位数 µs | 111.00 | 112.45 | 104.85 | 143.05 | 197.60 |

八路对 Concord 和 mihomo 各赢 8 轮，双向分别赢 7 轮和 3 轮。只看第 5、6 轮，Corduit、Concord、mihomo 双向中位数依次为 1,756.45、1,431.90、1,983.65 MiB/s。两轮不足以覆盖全部启动顺位。Corduit 与基线各正常退出十次，停机中位数为 4.158 和 4.989 ms，最慢为 56.862 和 77.493 ms。第二组恢复测试在启动前等待编译进程退出，180 秒后仍未满足启动条件，没有产生恢复样本。

#### 缓冲区清理版的首次运行中断

`A693DAE2` 在自定义流读取前标记整个借用切片，复用前清理可能被改写的内容，并校验读写返回长度。首次运行在每次启动前最多等待编译工具 30 秒。第 9 轮 sing-box 有启动记录，缺少测量结果和结束采样。外层 PowerShell 把标准错误中的启动提示报告为 `NativeCommandError`，未保留足以确定底层原因的诊断。不能由此认定 sing-box 转发失败。随后将诊断输出和测量记录分开保存，失败时也记录结束采样。

中断前有 44 次完整测量，25 次在启动或结束时观察到编译工具，仅第 4 轮五份代理均未观察到。前八个完整轮次中，Corduit、Concord、mihomo 八路中位数分别为 5,241.70、4,032.85、4,379.20 MiB/s，双向分别为 1,631.35、1,168.40、1,737.10 MiB/s。这批记录单独保留，未补齐或合并到十轮对照。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-guarded-interrupted.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-guarded-interrupted-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-guarded-interrupted-processes.txt) · [正常停机](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-guarded-interrupted-shutdown.txt)

#### 缓冲区清理版的五方复测

12 月 28 日使用原程序 `A693DAE2` 重新开始完整对照。可在独立源码副本应用[缓冲区清理版还原补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-guarded-flow-control.patch)复现该版本的源码。基线为 `A1E438C2`。五份代理共用驱动，代理进程使用掩码 255，驱动和 Shadowsocks 服务端使用 65280。每次启动前最多等 5 秒。TCP 的 50 次测量和恢复的 25 次测量均在启动和结束时检测到编译工具，没有可单独复算的无检测完整轮次。这组数据反映了当时的主机负载，无法据此推断在空闲主机上也有相同排名。

十轮内 Corduit 的四项吞吐中位数均高于 Concord 和 mihomo。按十轮总字节数除以总耗时，Corduit 的双向速率比 Concord 低 11.60%。第 4 轮 Corduit 双向传输 512 MiB 用时 3,797,096,800 ns，速率为 134.8 MiB/s。下表和合计均保留这轮数据。胜场按同轮比较，顺序为 Concord、mihomo、sing-box、基线。[TCP 记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-tcp.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-tcp-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-tcp-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-tcp-shutdown.txt)

| 十轮中位数 | Corduit | Concord | mihomo | sing-box | Corduit 基线 | 胜场 |
|---|---:|---:|---:|---:|---:|---:|
| 上传 MiB/s | 819.60 | 614.40 | 482.90 | 65.40 | 704.90 | 8 / 9 / 10 / 7 |
| 下载 MiB/s | 790.20 | 595.00 | 477.00 | 75.20 | 644.10 | 9 / 10 / 10 / 7 |
| 双向 MiB/s | 695.50 | 598.20 | 600.95 | 127.30 | 560.55 | 8 / 7 / 10 / 8 |
| 八路 MiB/s | 4,424.45 | 2,234.40 | 1,852.80 | 816.45 | 3,685.10 | 9 / 8 / 10 / 7 |
| RTT P50 µs | 72.30 | 71.20 | 100.75 | 127.65 | 65.15 | 3 / 10 / 9 / 2 |
| RTT P95 µs | 106.60 | 112.00 | 2,272.20 | 2,664.60 | 99.65 | 7 / 10 / 9 / 5 |
| RTT P99 µs | 146.20 | 158.10 | 6,563.10 | 6,519.25 | 140.35 | 9 / 10 / 10 / 5 |
| 代理 CPU ms/GiB | 1,124.40 | 1,288.00 | 1,375.20 | 1,050.00 | 1,024.80 | 7 / 9 / 4 / 4 |
| 空闲私有提交 MiB | 2.67 | 5.58 | 63.97 | 60.19 | 2.73 | 10 / 10 / 10 / 10 |
| 负载后工作集 MiB | 11.61 | 19.03 | 31.74 | 41.72 | 11.69 | 10 / 10 / 10 / 9 |

| 合计 MiB/s 与最慢轮次耗时 ms | Corduit | Concord | mihomo | sing-box | Corduit 基线 |
|---|---:|---:|---:|---:|---:|
| 上传 | 780.67 / 715.880 | 617.90 / 633.342 | 509.43 / 712.617 | 69.42 / 7,861.807 | 417.57 / 2,809.755 |
| 下载 | 767.38 / 575.818 | 562.26 / 730.524 | 467.62 / 866.569 | 60.73 / 13,189.343 | 402.17 / 3,072.944 |
| 双向 | 493.36 / 3,797.097 | 558.07 / 1,482.618 | 414.65 / 3,386.534 | 132.81 / 6,352.283 | 315.00 / 8,375.491 |
| 八路 | 2,281.04 / 346.155 | 1,366.44 / 697.678 | 1,125.72 / 781.329 | 703.33 / 737.495 | 1,272.03 / 1,275.083 |

双向对 Concord 的两种相对启动顺位各赢 4/5，对 mihomo 先启动赢 5/5，后启动赢 2/5。Corduit 的 RTT P50 比 Concord 高 1.10 µs，RTT P99 和每 GiB 的 CPU 时间比自身基线高 4.17% 和 9.72%。TCP 结束后，Corduit 和基线各正常退出十次，中位数为 12.881 和 21.872 ms，最慢为 62.131 和 96.095 ms。

五轮恢复测试共核对 800 次重连和 200 次半关闭后的回包，回包合计 400 MiB。Corduit 的重置通知和重连回显中位数、最大值均高于 Concord。Corduit 和基线各正常退出五次，停机中位数为 7.4647 和 6.7326 ms，最慢为 21.4955 和 8.6478 ms。其余三个代理由脚本结束，未测正常停机。[恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-recovery.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-recovery-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-recovery-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-recovery-shutdown.txt)

| 代理 | 重置通知中位数 µs | 最慢重置通知 µs | 重连回显中位数 µs | 最慢重连回显 µs |
|---|---:|---:|---:|---:|
| Corduit | 75.45 | 743.40 | 909.50 | 2,654.40 |
| Concord | 74.25 | 256.50 | 825.80 | 1,666.00 |
| mihomo | 84.20 | 11,320.40 | 2,397.95 | 39,895.10 |
| sing-box | 118.60 | 28,342.40 | 1,195.40 | 45,506.40 |
| Corduit 基线 | 72.65 | 770.20 | 856.00 | 2,088.60 |

两种 Shadowsocks 负载均由独立的 sing-box 服务端转发。每次建立 400 条隧道，等待 4 秒后记录 8 秒空闲开销。驱动随后逐条核对单字节双向收发，再在第一条隧道预热 32 次，测量 512 次往返。表中的 RTT 描述恢复后的连续收发。驱动没有为 400 条隧道各自的第一次唤醒计时。[空闲测试源码](../benches/relay/Code/shadowsocks_idle.rs)

| AES-128-GCM 五轮统计 | Corduit | Concord | mihomo | sing-box | Corduit 基线 |
|---|---:|---:|---:|---:|---:|
| 空闲线程数中位数 | 11 | 13 | 12 | 16 | 11 |
| 空闲 CPU 中位数 ms | 0 | 0 | 15 | 0 | 0 |
| 空闲工作集中位数 MiB | 12.56 | 23.79 | 38.57 | 45.91 | 12.64 |
| 空闲私有提交中位数 MiB | 3.73 | 10.18 | 73.39 | 70.14 | 3.80 |
| RTT P50 中位数 µs | 142.40 | 174.20 | 147.80 | 157.60 | 206.30 |
| RTT P95 中位数 µs | 212.10 | 785.30 | 304.90 | 289.40 | 303.00 |
| RTT P99 中位数 µs | 500.20 | 2,504.30 | 713.30 | 618.00 | 446.10 |
| 最高单轮 P99 µs | 3,124.90 | 3,341.90 | 987.40 | 1,028.20 | 2,550.00 |

AES-128-GCM 共校验 10,000 条隧道。25 次测量均观察到编译工具。Corduit 的 P99 对三个对端和基线分别赢 4、2、3、3 轮。尽管五轮中位数低于三个对端，最高单轮 P99 仍高于 mihomo 和 sing-box。Corduit 与基线正常停机中位数为 6.1546 和 9.1528 ms，最慢为 17.5405 和 18.7441 ms。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss-shutdown.txt)

| 2022-blake3-aes-128-gcm 五轮统计 | Corduit | Concord | mihomo | sing-box | Corduit 基线 |
|---|---:|---:|---:|---:|---:|
| 空闲线程数中位数 | 11 | 13 | 13 | 14 | 11 |
| 空闲 CPU 中位数 ms | 0 | 0 | 16 | 0 | 0 |
| 空闲工作集中位数 MiB | 12.54 | 23.92 | 41.46 | 51.82 | 12.74 |
| 空闲私有提交中位数 MiB | 3.69 | 10.26 | 75.95 | 82.63 | 3.81 |
| RTT P50 中位数 µs | 157.70 | 166.00 | 285.20 | 582.60 | 508.30 |
| RTT P95 中位数 µs | 771.70 | 859.70 | 2,813.70 | 7,661.60 | 1,824.10 |
| RTT P99 中位数 µs | 1,698.80 | 2,354.00 | 5,625.80 | 17,634.40 | 2,227.20 |
| 最高单轮 P99 µs | 11,690.30 | 8,747.40 | 28,545.40 | 101,707.00 | 15,051.20 |

Shadowsocks 2022 另校验 10,000 条隧道。25 次测量的启动和结束采样均观察到编译工具。Corduit 的 P99 对 Concord、mihomo、sing-box 和基线分别赢 3、2、4、3 轮。第 3 轮的 P99 达 11,690.30 µs，高于 Concord 的最差一轮。Corduit 与基线正常停机中位数分别为 14.9087 和 13.4369 ms，最慢为 19.4181 和 39.6660 ms。两种加密方法分时测量，差异包含不同时段的主机负载。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss22.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss22-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss22-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-guarded-repeat-ss22-shutdown.txt)

#### 合并短消息读取的五方对照

从当前工作树的独立副本应用[短消息版还原补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-framing-flow-control.patch)可还原本组源码。复现换向和分档缓冲实验时，再分别应用[双向缓冲补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-flow-turns-experiment.patch)或[分档缓冲补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-flow-segments-experiment.patch)。每次从同一份短消息版源码开始。实验进程通过 `CORDUIT_RELAY_EXPERIMENT` 选择日志首行的模式。生产程序没有这个开关。

候选 `2208A8EB` 与上一版 `A693DAE2` 的依赖和驱动源码一致。两者都使用默认特性和 Rust 1.100.1。候选合并 SOCKS5 协商读取，TUN 桥接表为空时省去端点查询，并调整非阻塞 Shadowsocks 记录读取和 Windows 带帧流的短读处理。两版的明文 TCP 接收队列、MSS 上限和单向操作预算相同。下表列出十轮中位数，胜场按同轮比较，吞吐胜负使用原始纳秒数。50 次测量的启动和结束采样都观察到编译工具。

| 指标 | Corduit | Concord | mihomo | sing-box | 上一版 | 胜场（Concord / mihomo / sing-box / 上一版） |
|---|---:|---:|---:|---:|---:|---:|
| 上传 MiB/s | 1,183.00 | 855.95 | 804.40 | 110.65 | 907.80 | 9 / 9 / 10 / 8 |
| 下载 MiB/s | 1,006.75 | 852.15 | 694.80 | 101.60 | 943.45 | 9 / 10 / 10 / 8 |
| 双向 MiB/s | 865.15 | 863.55 | 974.45 | 214.45 | 803.25 | 4 / 3 / 10 / 5 |
| 八路下载 MiB/s | 3,648.55 | 4,075.40 | 2,993.10 | 1,640.50 | 4,469.20 | 4 / 9 / 10 / 3 |
| RTT P50 µs | 71.80 | 74.30 | 87.45 | 86.65 | 75.95 | 5 / 10 / 8 / 7 |
| RTT P95 µs | 112.70 | 117.60 | 166.45 | 201.60 | 116.80 | 5 / 9 / 8 / 5 |
| RTT P99 µs | 144.50 | 150.80 | 389.00 | 384.00 | 153.70 | 5 / 9 / 8 / 5 |
| 代理 CPU ms/GiB | 1,075.20 | 1,156.40 | 1,268.80 | 1,099.60 | 1,068.40 | 7 / 9 / 6 / 5 |
| 空闲私有提交 MiB | 2.68 | 5.56 | 63.95 | 60.35 | 2.68 | 10 / 10 / 10 / 4 |
| 负载后 RSS MiB | 11.61 | 18.98 | 31.71 | 41.72 | 11.60 | 10 / 10 / 10 / 3 |

下表每格为十轮总字节数除以总耗时所得的速率（MiB/s）和最慢一轮的耗时（ms）。

| 负载 | Corduit | Concord | mihomo | sing-box | 上一版 |
|---|---:|---:|---:|---:|---:|
| 上传 | 1,104.86 / 329.356 | 826.80 / 416.053 | 776.19 / 564.112 | 109.59 / 2,951.969 | 916.54 / 478.747 |
| 下载 | 1,063.84 / 297.573 | 798.23 / 481.075 | 661.28 / 633.890 | 100.80 / 3,746.169 | 908.23 / 473.069 |
| 双向 | 870.70 / 721.809 | 836.20 / 976.593 | 968.36 / 692.268 | 215.82 / 3,149.922 | 832.05 / 812.053 |
| 八路 | 3,742.55 / 89.892 | 4,035.63 / 83.129 | 2,571.84 / 167.364 | 1,560.47 / 253.745 | 4,100.14 / 95.157 |

候选的八路中位数比 Concord 低 10.47%，比上一版低 18.36%。与 Concord 比较，先启动时八路赢 3/5，后启动时赢 1/5。双向中位数比 mihomo 低 11.22%，先后启动分别赢 1/5、2/5。握手在大块传输计时前完成，不能将单路速率的变化归因于握手读取次数。两份 Corduit 各正常退出十次，停机中位数和最慢耗时分别为 6.091 / 19.142 ms、5.971 / 21.293 ms。[TCP 原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-tcp.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-tcp-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-tcp-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-tcp-shutdown.txt)

恢复负载的 25 次测量全部通过，共校验 800 次重连及 200 次半关闭后的 400 MiB 回包。下表按五个逐轮中位数取中位数，最慢值取全部五轮的最大值。单位均为 µs。

| 代理 | 重置通知中位数 | 最慢重置通知 | 重连回显中位数 | 最慢重连回显 |
|---|---:|---:|---:|---:|
| Corduit `2208A8EB` | 65.25 | 650.10 | 712.50 | 1,321.00 |
| Concord | 68.95 | 180.20 | 659.65 | 1,264.10 |
| mihomo | 68.35 | 294.70 | 1,993.30 | 2,425.90 |
| sing-box | 101.60 | 1,243.50 | 847.00 | 7,586.30 |
| Corduit `A693DAE2` | 60.55 | 596.10 | 648.70 | 1,133.50 |

重连回显中位数对 Concord 和上一版各赢 1/5 轮，对 mihomo 赢 5/5 轮。候选正常停机的中位数和最慢耗时为 5.632 / 30.584 ms，上一版为 5.265 / 7.798 ms。所有启动、结束采样均观察到编译工具。[恢复原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-recovery.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-recovery-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-recovery-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-recovery-shutdown.txt)

Shadowsocks 每次空闲后逐一核对 400 条隧道，随后在第一条隧道上预热 32 次、测 512 次单字节往返。表中按五轮取中位数，最后一列取五轮最大 P99。CPU 为八秒空闲期内的进程时间，计数器增量可能为零。

| 方法 | 代理 | 空闲线程 | 私有提交 MiB | RSS MiB | CPU ms | P50 µs | P95 µs | P99 µs | 最高 P99 µs |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 2017 | Corduit `2208A8EB` | 11 | 3.81 | 12.67 | 0 | 124.90 | 179.00 | 268.00 | 326.20 |
| 2017 | Concord | 13 | 10.05 | 23.65 | 0 | 103.50 | 162.90 | 206.50 | 305.40 |
| 2017 | mihomo | 13 | 73.44 | 38.62 | 15 | 131.60 | 238.80 | 348.30 | 1,114.20 |
| 2017 | sing-box | 16 | 70.41 | 45.94 | 0 | 130.30 | 187.50 | 337.30 | 793.40 |
| 2017 | Corduit `A693DAE2` | 11 | 3.73 | 12.57 | 0 | 114.30 | 184.80 | 262.40 | 350.50 |
| 2022 | Corduit `2208A8EB` | 11 | 3.71 | 12.63 | 0 | 118.20 | 180.10 | 212.30 | 275.20 |
| 2022 | Concord | 13 | 10.27 | 23.93 | 0 | 94.30 | 172.00 | 245.10 | 373.20 |
| 2022 | mihomo | 14 | 76.07 | 41.15 | 15 | 98.20 | 165.30 | 209.30 | 266.50 |
| 2022 | sing-box | 16 | 82.39 | 51.45 | 0 | 92.60 | 158.70 | 232.20 | 308.70 |
| 2022 | Corduit `A693DAE2` | 11 | 3.70 | 12.55 | 0 | 95.00 | 164.70 | 205.10 | 299.70 |

`aes-128-gcm` 共校验 10,000 条隧道。候选的 P99 对 Concord、mihomo、sing-box、上一版分别赢 2、5、5、3 轮。与上一版相比，P99 中位数和空闲私有提交均略高。两份 Corduit 停机中位数和最慢耗时分别为 5.855 / 20.168 ms、5.177 / 6.716 ms。25 次测量都观察到编译工具，其中 23 次启动和结束均有记录。[2017 原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss-shutdown.txt)

`2022-blake3-aes-128-gcm` 另校验 10,000 条隧道。按同样顺序，候选的 P99 赢 3、2、4、4 轮。对上一版的四场胜利均发生在候选后启动时。候选 P50 和 P95 的中位数高于其余四份代理。两份 Corduit 的停机中位数和最慢耗时分别为 6.261 / 14.881 ms、5.385 / 6.855 ms。25 次测量的启动和结束都观察到编译工具。[2022 原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss22.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss22-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss22-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-ss22-shutdown.txt)

四组共 125 次测量，全部至少有一次采样观察到编译工具。下表另列启动或结束采样出现 `qemu-system-x86_64` 的次数，并按整轮排除后计算中位数。保留的轮次仍有编译进程，两端采样也不能排除中途负载。TCP 各列按双向和八路排列，单位为 MiB/s。恢复列为重连回显，Shadowsocks 两列为 P99，单位均为 µs。

| 负载 | 观察到虚拟机的次数 | 保留轮次 | 候选 | Concord | mihomo | sing-box | 上一版 |
|---|---:|---|---:|---:|---:|---:|---:|
| TCP | 5/50 | 1–6、9、10 | 806.70 / 3,434.35 | 863.55 / 4,103.75 | 946.65 / 2,993.10 | 217.20 / 1,640.50 | 777.45 / 4,137.45 |
| 恢复 | 3/25 | 1–4 | 700.40 | 615.28 | 1,828.20 | 807.35 | 641.50 |
| 2017 | 2/25 | 2–5 | 246.80 | 211.35 | 361.00 | 311.95 | 244.30 |
| 2022 | 7/25 | 1、2 | 237.35 | 312.05 | 237.90 | 270.45 | 237.75 |

#### 短消息与套接字通知集成版的五方复测

Windows x64 程序 `3C28D67D` 使用 Rust 1.100.1、默认特性和优化等级 3。与 `A693DAE2` 基线相比，集成版合并了 SOCKS5 和 Shadowsocks 短消息读取，限制单次非阻塞记录处理的底层调用次数，并在首次登记 Winsock 通知时检查登记结果。两版使用相同的依赖和基准源码。代理与驱动分别使用处理器掩码 255 和 65280。每五轮中，每份代理在五个启动位置各出现一次。[源码与依赖还原补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-bounded-flow-control.patch)

十轮共校验 62.5 GiB。下表列出各轮中位数，吞吐胜负按原始纳秒数判定。Corduit 四项吞吐对 Concord 各赢八轮。双向中位数比 mihomo 低 1.79%，八路比 Concord 和 mihomo 分别高 4.22% 和 47.95%。RTT P99 中位数比 Concord 低 6.70 µs，但同轮只赢四次，最高单轮 P99 为 194.50 µs，高于 Concord 的 169.90 µs。

| 指标 | Corduit | Concord | mihomo | sing-box | 基线 | 胜场（Concord / mihomo / sing-box / 基线） |
|---|---:|---:|---:|---:|---:|---:|
| 上传 MiB/s | 1,653.90 | 1,236.70 | 1,030.10 | 158.15 | 1,230.20 | 8 / 7 / 10 / 6 |
| 下载 MiB/s | 1,475.55 | 909.50 | 840.30 | 140.20 | 1,569.30 | 8 / 9 / 10 / 5 |
| 双向 MiB/s | 1,238.85 | 1,106.15 | 1,261.45 | 242.70 | 1,145.10 | 8 / 4 / 10 / 6 |
| 八路下载 MiB/s | 4,863.50 | 4,666.70 | 3,287.20 | 1,655.20 | 4,702.30 | 8 / 9 / 10 / 7 |
| RTT P50 µs | 54.65 | 60.55 | 64.85 | 53.40 | 66.10 | 5 / 8 / 7 / 7 |
| RTT P95 µs | 97.20 | 108.90 | 106.00 | 95.05 | 99.15 | 7 / 6 / 6 / 6 |
| RTT P99 µs | 139.20 | 145.90 | 186.00 | 149.50 | 136.05 | 4 / 7 / 7 / 4 |
| 代理 CPU ms/GiB | 825.20 | 1,031.20 | 1,112.80 | 837.60 | 812.80 | 9 / 9 / 4 / 5 |
| 空闲私有提交 MiB | 2.69 | 5.59 | 64.04 | 60.59 | 2.69 | 10 / 10 / 10 / 4 |
| 负载后 RSS MiB | 11.62 | 19.00 | 31.60 | 41.79 | 11.63 | 10 / 10 / 10 / 6 |

下表每格列出十轮合计速率（MiB/s）和最慢轮耗时（ms）。第 10 轮 Corduit 和 Concord 的双向耗时分别为 1,070.112 和 473.393 ms。计入这轮，Corduit 双向合计比 Concord 低 0.28%。逐次去掉同一配对轮，差距为 −4.80% 至 +14.19%，对 mihomo 为 −3.98% 至 +16.07%。单路下载合计比 Corduit 基线低 19.33%，逐轮复算仍低 5.67% 至 31.27%。

| 负载 | Corduit | Concord | mihomo | sing-box | 基线 |
|---|---:|---:|---:|---:|---:|
| 上传 | 1,268.89 / 361.880 | 1,089.76 / 387.820 | 933.98 / 473.101 | 134.07 / 4,083.113 | 1,213.87 / 326.013 |
| 下载 | 1,027.00 / 537.573 | 932.77 / 374.032 | 727.12 / 711.671 | 136.38 / 3,332.007 | 1,273.13 / 423.349 |
| 双向 | 989.23 / 1,070.112 | 991.97 / 843.768 | 935.66 / 1,277.485 | 229.53 / 3,967.430 | 1,014.22 / 956.681 |
| 八路 | 4,991.34 / 72.607 | 3,495.99 / 186.101 | 3,018.47 / 152.266 | 1,487.64 / 486.259 | 4,143.36 / 138.748 |

按 Corduit 先启动、后启动分组，双向对 Concord 各赢 4/5 轮，对 mihomo 各赢 2/5 轮。八路对 Concord 各赢 4/5 轮，对 mihomo 分别赢 5/5 和 4/5 轮。50 次测量的启动和结束采样均有 QEMU，每次测量也至少有一次采样发现编译工具，没有可单独复算的完整无干扰轮次。两份 Corduit 都正常停机十次，停机中位数和最慢耗时分别为 9.083 / 19.377 ms 和 5.322 / 30.177 ms。[原始记录与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-tcp.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-tcp-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-tcp-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-tcp-shutdown.txt)

五轮恢复测试共校验 800 次重连和 200 次半关闭后的 400 MiB 回包。下表单位为 µs，中位数取自五轮各自的中位数，最慢值取自全部样本。Corduit 的重连回显中位数对 Concord 和 mihomo 分别赢 4 和 5 轮，最慢重置对 Concord 只赢 1 轮。

| 代理 | 重置中位数 | 最慢重置 | 重连回显中位数 | 最慢重连回显 |
|---|---:|---:|---:|---:|
| Corduit | 51.85 | 688.50 | 612.00 | 1,084.40 |
| Concord | 70.95 | 678.70 | 713.20 | 1,546.60 |
| mihomo | 80.25 | 4,174.30 | 2,100.60 | 6,748.00 |
| sing-box | 81.80 | 3,153.20 | 800.10 | 5,058.90 |
| 基线 | 63.85 | 701.10 | 721.90 | 1,437.30 |

25 次测量都观察到 QEMU，另有 7 次观察到编译工具。只有第 2 轮的五份代理均未观察到编译工具，该轮重连回显中位数按表中顺序为 612.00、743.25、2,084.55、587.30 和 485.75 µs。两份 Corduit 各正常停机五次，停机中位数和最慢耗时分别为 5.770 / 22.404 ms 和 4.857 / 10.350 ms。[恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-recovery.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-recovery-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-recovery-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-recovery-shutdown.txt)

Shadowsocks 2017 的首次测量在第 5 轮 Concord 启动时中断。完整记录有 22 次测量、23 次启动采样、22 次结束采样和 10 次 Corduit 正常停机。保留第 5 轮已经完成的两次测量及 Concord 的启动采样。中断发生在后台会话失去任务时，日志没有完整的转发错误。[中断批次](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-ss-interrupted.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-ss-interrupted-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-ss-interrupted-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-ss-interrupted-shutdown.txt)

#### 回调隔离与依赖更新后的五方复测

`30458159` 与 `3C28D67D` 在同一主机上与 Concord 0.1.1+3、mihomo 1.19.36 和 sing-box 1.14.11 共用驱动，完成十轮 IPv4 回环测试，校验 62.5 GiB。主机为 Windows build 26300、Core i7-11850H，采用平衡电源计划，代理掩码为 255，驱动掩码为 65280。新构建隔离阻塞转发和取消回调的异常，更新三个锁定依赖。两版的就绪通知、明文复制与接收队列源码逐字节一致。[验收记录](Verification.zh-CN.md#转发回调异常隔离与依赖更新)

表中列出各轮中位数。胜场按 Concord、mihomo、sing-box、Corduit 基线的顺序，吞吐用原始纳秒数判定胜负。Corduit 的双向中位数比 Concord 低 11.73%，比 mihomo 低 20.73%。八路中位数高出 Concord 0.49%，同轮只赢四次。上传比 mihomo 低 0.68%，同轮赢八次。

| 指标 | Corduit | Concord | mihomo | sing-box | 基线 | 胜场 |
|---|---:|---:|---:|---:|---:|---:|
| 上传 MiB/s | 967.50 | 852.90 | 974.15 | 85.90 | 895.80 | 8 / 8 / 10 / 5 |
| 下载 MiB/s | 932.75 | 755.75 | 841.90 | 80.60 | 1,025.30 | 8 / 9 / 10 / 4 |
| 双向 MiB/s | 769.10 | 871.30 | 970.25 | 174.25 | 826.05 | 3 / 4 / 10 / 3 |
| 八路下载 MiB/s | 4,194.10 | 4,173.70 | 2,208.60 | 1,209.70 | 4,688.65 | 4 / 9 / 10 / 3 |
| RTT P50 µs | 75.35 | 66.85 | 83.75 | 98.60 | 75.30 | 3 / 8 / 8 / 4 |
| RTT P95 µs | 101.50 | 105.45 | 235.05 | 563.35 | 111.65 | 7 / 7 / 10 / 6 |
| RTT P99 µs | 133.25 | 139.10 | 1,076.00 | 1,516.45 | 134.15 | 6 / 7 / 10 / 7 |
| 代理 CPU ms/GiB | 993.60 | 1,162.00 | 1,268.40 | 893.60 | 1,031.20 | 6 / 9 / 3 / 4 |
| 空闲私有提交 MiB | 2.68 | 5.58 | 63.94 | 60.30 | 2.68 | 10 / 10 / 10 / 4 |
| 负载后 RSS MiB | 11.63 | 18.99 | 31.64 | 41.18 | 11.60 | 10 / 10 / 10 / 5 |

下表每格为十轮合计速率（MiB/s）和最慢一轮（ms）。双向合计比 Concord 低 6.13%，比 mihomo 低 1.14%。逐一去掉一对轮次后，对 Concord 仍低 1.64% 至 12.83%，对 mihomo 的差距为 −14.77% 至 +4.30%。八路合计比旧 Corduit 低 17.68%，逐轮去除后仍低 14.24% 至 21.27%。

| 方向 | Corduit | Concord | mihomo | sing-box | 基线 |
|---|---:|---:|---:|---:|---:|
| 上传 | 940.39 / 439.579 | 819.54 / 486.666 | 654.57 / 799.800 | 85.48 / 4,804.997 | 940.81 / 437.485 |
| 下载 | 931.77 / 491.819 | 742.94 / 661.177 | 577.49 / 782.160 | 88.34 / 5,018.678 | 924.29 / 587.670 |
| 双向 | 784.70 / 975.154 | 835.91 / 1,126.498 | 793.78 / 1,720.309 | 175.29 / 4,608.547 | 855.58 / 855.527 |
| 八路 | 3,925.20 / 99.012 | 2,848.85 / 270.409 | 2,012.39 / 290.855 | 1,102.85 / 401.161 | 4,768.32 / 67.982 |

Corduit 的双向胜场在先于、后于 Concord 启动时分别为 3/5 和 0/5，八路为 3/5 和 1/5。100 次边界采样都观察到编译工具，26 次测量至少在一个边界观察到 QEMU。只用未观察到 QEMU 的第 7 至 10 轮，Corduit、Concord、mihomo 和旧 Corduit 的八路合计分别为 3,995.66、3,807.35、4,004.61 和 5,443.73 MiB/s。这四轮的双向吞吐均落后 Concord 和 mihomo。两份 Corduit 各正常停机十次，中位数分别为 5.789 和 5.345 ms，最慢为 292.323 和 29.513 ms。[原始记录及程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-tcp.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-tcp-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-tcp-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-tcp-shutdown.txt)

对照两份 Release 构建的 `.rlib` 目标文件，两个 `Duplex::advance` 实例和 `ReceiveWindows::update` 的指令字节一致。`Worker::run` 的指令从 1,689 条增至 1,761 条，代码从 7,907 增至 8,307 字节。这是链接前的静态结果，无法区分执行开销、代码布局和主机调度对吞吐的影响。

五轮恢复测试校验了 800 次重连和 200 次半关闭后的 400 MiB 回包。25 次测量均观察到编译工具，两次边界均未观察到 QEMU。表中单位为 µs，中位数取自各轮的中位数，最慢值取自全部样本。

| 代理 | 重置中位数 | 最慢重置 | 重连回显中位数 | 最慢重连回显 |
|---|---:|---:|---:|---:|
| Corduit | 50.40 | 495.00 | 528.95 | 1,013.10 |
| Concord | 62.75 | 179.30 | 584.65 | 1,548.50 |
| mihomo | 59.90 | 220.80 | 1,895.20 | 4,305.00 |
| sing-box | 74.15 | 161.30 | 617.25 | 1,165.90 |
| 基线 | 60.75 | 530.10 | 635.55 | 1,313.50 |

Corduit 的最慢重连回显对两家对手均赢五轮，最慢重置均输五轮。两份 Corduit 各正常停机五次，停机中位数和最慢耗时分别为 5.195 / 7.387 ms 和 5.245 / 9.611 ms。[恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-recovery.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-recovery-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-recovery-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-recovery-shutdown.txt)

Shadowsocks 2017 在第 2 轮启动 mihomo 时失败。mihomo 报告 UDP 回环端口已占用，驱动未启动。批次保留此前 6 次完整测量、该次失败、14 次边界采样和两次 Corduit 正常停机。复测脚本选取端口时同时检查 TCP 和 UDP。端口检查在计时前完成，关闭探测套接字后仍可能有其他进程抢占端口。[中断原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-ss-interrupted.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-ss-interrupted-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-ss-interrupted-processes.txt) · [停机记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-bounded-safe-ss-interrupted-shutdown.txt)

#### Windows 分阶段测量方法

[分阶段驱动](../scripts/measure_relay_io.py)在同一台 Windows 主机上交替启动两份 Corduit，代理和驱动的处理器掩码分别为 255 和 65280。每轮依次测 DIRECT、`aes-128-gcm` 和 `2022-blake3-aes-128-gcm`。两种 Shadowsocks 负载都使用 sing-box 1.14.11 作为服务端，与驱动共用处理器掩码。每次启动前和退出后分别记录编译工具与虚拟机进程。两次采样之间仍可能有其他负载。

| 阶段 | 每次测量的负载 | 计时范围 |
|---|---|---|
| 建连 | 顺序建立 128 条隧道 | 从客户端开始连接，到完成 SOCKS5 协商、目标端接受连接并校验首个双向字节 |
| 空闲后首次回显 | 所有隧道空闲一秒后逐条测一次 | 每条隧道各计一次单字节往返，不含前面隧道的等待时间 |
| 连续回显 | 第一条隧道预热 32 次，再测 1,024 次 | 每次单字节往返，预热不计入 |
| 上传和下载 | 第一条隧道每方向各 32 MiB | 每方向单独计时，包括发送线程、512 个 64 KiB 数据块的生成和逐字节校验 |

每次测量的 P99 取排序后第 127 个建连或首次回显样本、第 1,014 个连续回显样本。与五方对照中的 400 条空闲隧道及其恢复后 RTT 分开统计。分阶段的大块传输由 Python 驱动，不能直接与 Rust 驱动的 256 MiB 单路吞吐比较。

`QueryProcessCycleTime` 和 `GetProcessTimes` 在每个阶段两端采样，只统计代理进程。前者报告线程周期数，受处理器计时方式影响，不换算成时间。后者合计用户态和内核态 CPU 时间，短阶段可能没有可见增量。[初次校准](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-io-calibration.jsonl)只建立四条隧道、测 32 次回显、每方向传输 128 KiB。六次校准都成功收发，但 `GetProcessIoCounters` 在所有阶段的读写计数都为零，不能用它推算 Winsock 调用次数。

协议读取次数单独用[测试模块](../scripts/relay_read_counts.rs)统计。每种请求或单字节响应重复 128 次，先用 `peek` 确认完整消息已到达接收队列，再统计交给 `TcpStream::read` 的调用。计数不包括 `peek`、连接建立和 Shadowsocks 的首条响应。这个条件可比较完整消息的读取开销，分段到达时仍可能需要更多次读取。

| 消息 | `A693DAE2` 对应源码的读取总数 | `2208A8EB` 对应源码的读取总数 | 平均每条读取次数 |
|---|---:|---:|---:|
| SOCKS5 问候和 IPv4 CONNECT | 512 | 384 | 4 → 3 |
| SOCKS5 问候和 IPv6 CONNECT | 512 | 384 | 4 → 3 |
| SOCKS5 问候和域名 CONNECT | 768 | 384 | 6 → 3 |
| AEAD 2017 单字节响应 | 256 | 128 | 2 → 1 |
| SIP022 单字节响应 | 256 | 128 | 2 → 1 |

两份源码分别加入同一计数模块，使用全特性测试构建。SOCKS5 在 IPv4 回环上传递三种目的地址，问候和 CONNECT 分开发送。两版都通过目标、端口、命令和响应内容检查。[计数和源码摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-reads.txt)可用 `python scripts/compare_relay_reads.py benches/relay/windows-x64-2026-12-28-flow-framing-reads.txt` 复核。依赖已缓存时，`python scripts/compare_relay_reads.py --record reads.txt` 在临时副本还原两个版本并重新计数。输出文件须使用新路径。

#### 短消息候选的分阶段结果

六轮共运行 36 次，校验 4,608 条隧道、36,864 次预热后回显和 2,304 MiB 大块数据。全部 72 次边界采样都观察到 `cargo` 和 `rustc`。表中每一对数字先列 `A693DAE2`，再列 `2208A8EB`。周期数以百万为单位，按整个阶段计算。延迟列为各轮 P99 的中位数及最高值，单位 µs。胜场分别按周期数和 P99 统计，每项各有六轮。[原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-framing-io.jsonl)

| 负载 | 阶段 | 代理周期中位数 | P99 中位数 | 最高 P99 | 候选胜场 |
|---|---|---:|---:|---:|---:|
| DIRECT | 建连 | 251.50 / 254.10 | 16,794.80 / 16,727.70 | 18,062.10 / 21,503.80 | 2 / 3 |
| DIRECT | 首次回显 | 14.76 / 14.90 | 348.50 / 328.75 | 455.00 / 387.40 | 1 / 4 |
| DIRECT | 连续回显 | 75.90 / 75.12 | 164.80 / 146.70 | 195.60 / 199.20 | 2 / 3 |
| 2017 | 建连 | 288.41 / 280.66 | 17,257.50 / 24,409.00 | 27,931.40 / 35,409.40 | 3 / 2 |
| 2017 | 首次回显 | 18.22 / 18.35 | 544.20 / 534.00 | 696.50 / 3,540.70 | 3 / 3 |
| 2017 | 连续回显 | 88.06 / 83.74 | 224.80 / 206.85 | 384.70 / 386.40 | 4 / 4 |
| 2022 | 建连 | 287.63 / 280.17 | 23,403.35 / 17,197.30 | 26,511.40 / 22,186.70 | 3 / 4 |
| 2022 | 首次回显 | 20.57 / 16.58 | 523.15 / 461.75 | 1,643.50 / 571.70 | 4 / 4 |
| 2022 | 连续回显 | 112.97 / 90.08 | 261.80 / 216.45 | 2,591.30 / 272.60 | 5 / 4 |

大块传输的合计速率用每版每方向 192 MiB 除以六轮总耗时。最后一列按原始耗时统计候选胜场，括号中依次为候选先启动和后启动的胜场，每种顺位各三轮。

| 负载 | 方向 | 代理周期中位数 | 速率中位数 MiB/s | 合计 MiB/s | 最慢一轮 ms | 胜场 |
|---|---|---:|---:|---:|---:|---:|
| DIRECT | 上传 | 36.12 / 33.73 | 257.89 / 489.09 | 241.52 / 337.98 | 227.85 / 183.41 | 4（2 / 2） |
| DIRECT | 下载 | 35.93 / 33.70 | 259.40 / 341.17 | 269.72 / 371.22 | 186.97 / 149.92 | 4（2 / 2） |
| 2017 | 上传 | 260.03 / 255.82 | 301.48 / 306.77 | 272.15 / 276.08 | 191.81 / 154.76 | 4（3 / 1） |
| 2017 | 下载 | 234.88 / 227.67 | 301.82 / 333.09 | 291.20 / 283.86 | 151.37 / 153.07 | 2（2 / 0） |
| 2022 | 上传 | 184.73 / 173.28 | 422.78 / 441.54 | 356.90 / 443.17 | 164.71 / 73.72 | 5（2 / 3） |
| 2022 | 下载 | 171.30 / 195.94 | 340.49 / 236.81 | 267.43 / 230.16 | 211.88 / 189.26 | 2（0 / 2） |

2022 连续回显的周期中位数降低 20.26%，下载却增加 14.38%。2017 建连 P99 中位数增加 41.44%，空闲后首次回显最慢的单个样本从 1,397.60 增至 5,082.40 µs。此处的建连包含 Python 客户端、目标端和首个双向字节，不能据此推断代理自身的握手用时。可用 `python scripts/measure_relay_io.py benches/relay/windows-x64-2026-12-28-flow-framing-io.jsonl` 复算各轮中位数、代理 CPU 时间和顺位胜场。

#### Windows 客户端建连分段诊断

[七阶段记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-openings.jsonl)包含两轮。第一轮依次运行裸 TCP、`A693DAE2`、`2208A8EB`，第二轮反序。每次顺序建立 128 条连接，逐条核对首个双向字节，并保留到该次测量结束。`connect` 覆盖 Python `socket.create_connection` 和资源登记。随后分别记录设置 `TCP_NODELAY` 与 SOCKS5 问候、CONNECT 请求至应答、发送第一个字节、目标端接受连接并设置选项、目标端接收和反向回包。裸 TCP 省略两段 SOCKS5 交换。

| 路径 | 总耗时中位数 ms | `connect` 中位数 ms | 后续六段合计中位数 ms | 后续六段最慢合计 ms | 总耗时超过 10 ms |
|---|---:|---:|---:|---:|---:|
| 裸 TCP | 15.265 | 14.912 | 0.329 | 0.719 | 196/256 |
| `A693DAE2` | 15.404 | 14.247 | 1.097 | 2.373 | 224/256 |
| `2208A8EB` | 15.492 | 14.311 | 1.131 | 2.538 | 236/256 |

三条路径各合并两轮的 256 个样本计算中位数。656 次超过 10 ms 的建连都在客户端第一段耗时超过 10 ms。12 次边界采样均观察到 `cargo`、`rustc` 和 QEMU。此处的总耗时包含客户端自身开销，无法据此判断代理协议协商需要约 15 ms。[复算脚本](../scripts/measure_relay_openings.py)接受日志路径。重测时使用新文件名，并传入 `--guarded` 和 `--framing` 指定两份回环代理程序。

在[九阶段复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-openings-split.jsonl)中，`--split` 将第一段拆为 `getaddrinfo`、创建套接字与设置超时、`connect`。仍用数值地址 `127.0.0.1`，每条路径共 256 个样本。12 次边界采样仍都观察到编译工具和 QEMU。

| 路径 | 地址查询中位数 µs | 创建及设置中位数 µs | `connect` 中位数 ms | 后续六段合计中位数 ms | `connect` 超过 10 ms | 总耗时超过 10 ms |
|---|---:|---:|---:|---:|---:|---:|
| 裸 TCP | 30.80 | 38.50 | 13.063 | 0.321 | 138 | 139 |
| `A693DAE2` | 38.55 | 54.05 | 13.802 | 1.115 | 181 | 182 |
| `2208A8EB` | 38.60 | 53.45 | 14.097 | 1.172 | 225 | 225 |

546 次总耗时超过 10 ms 的样本中，544 次在 `connect` 中超过 10 ms。另两次分别耗时 9.672 和 9.495 ms，加上其他阶段才越过阈值。地址查询最慢为 3.802 ms，套接字创建及设置最慢为 0.135 ms。两轮裸 TCP 的 `connect` 中位数从 0.388 变为 14.587 ms，说明同一条路径在不同时间也会有很大的差异。

`--nonblocking` 将客户端 `connect` 区间拆为 `connect_ex`、可写等待和完成检查。完成检查包含 `SO_ERROR`、`getpeername` 和恢复带期限的 I/O。两轮各保留 128 条连接，12 次边界采样都发现编译工具和 QEMU。下表合并两轮，单位为 µs。[十一阶段原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-openings-nonblocking.jsonl)

| 路径 | 总耗时 P50 | 总耗时 P99 | 可写等待最长 | 完成检查最长 | 总耗时超过 10 ms |
|---|---:|---:|---:|---:|---:|
| 裸 TCP | 389.85 | 16,095.00 | 233.00 | 16,904.20 | 45/256 |
| `A693DAE2` | 872.15 | 48,854.90 | 37.10 | 25,252.40 | 11/256 |
| `2208A8EB` | 922.25 | 1,477.40 | 61.90 | 17.50 | 1/256 |

裸 TCP 的 45 个慢样本都发生在可写之后的完成检查。`A693DAE2` 有 3 次完成检查和 8 次目标端首字节接收超过 10 ms。其中一次总耗时 204.363 ms，SOCKS5 问候与目标端接收分别占 129.295 和 73.278 ms。`2208A8EB` 唯一超过 10 ms 的样本包含 8.521 ms 的问候，两轮没有单个阶段超过 10 ms。每个阶段的时间都包含调用线程的调度，当前记录只能定位到调用区间。

#### Windows 建连完成检查复测

用 Python 3.15.2 在同一台 Windows 主机上复测裸 TCP、`fed9520` 和 `e955f22`。两种客户端各跑两轮，第二轮反转三条路径的先后顺序，每条路径每轮校验 128 次首字节双向回显。24 次边界采样均未发现编译进程或虚拟机。`--split-completion` 组有 479 个超过 10 ms 的样本，每个样本都在套接字可写后的 Python `getsockopt(SO_ERROR)` 调用中耗时超过 10 ms。[分段记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-connect-completion.jsonl)

Windows 测量驱动改用有期限的 `connect_ex` 和 `select`。Winsock 用可写集合报告建连成功，用异常集合报告失败。失败时读取 `SO_ERROR`，成功后设置读写超时并校验后续回显。下表为两轮端到端 P99 的中位数，单位 ms。修订后的 768 次测量均低于 10 ms。[修订后原始记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-connect-winsock-select.jsonl) · [Winsock `select`](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-select)

| 路径 | `--split-completion` | `--winsock-select` |
|---|---:|---:|
| 裸 TCP | 16.491 | 0.537 |
| `fed9520` | 17.695 | 1.036 |
| `e955f22` | 24.282 | 1.291 |

`measure_relay_io.py` 的新记录包含 `client_connect=winsock-select`，用来区分两个客户端口径。两轮完整复测通过 DIRECT 和两种 Shadowsocks 的双向校验。另用 Rust 驱动跑四轮原生规则，Corduit 和 Concord 的建连回显 P99 中位数分别为 0.642 和 0.607 ms。Rust 对照已避开 Python 的完成检查，使用 `--trace-stages` 可查看同一条连接的 TCP、SOCKS5 问候、CONNECT 应答和回显耗时。[完整分阶段记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-connect-relay-io.jsonl) · [Rust 分段记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-connect-rust-stages.txt)

复测时运行 `python scripts/measure_relay_openings.py <新日志> --winsock-select --guarded <基线程序> --framing <当前程序>`。另用新日志运行 `--split-completion` 可诊断完成检查。两种模式均将代理和驱动分别绑定到掩码 `255` 和 `65280`。[测量脚本](../scripts/measure_relay_openings.py)

#### 双向缓冲复用和换向间隔

在 `2208A8EB` 对应源码的[隔离副本](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-flow-turns-experiment.patch)中，用同一个 `A308013D` 程序交替运行对照和候选。每组配对六轮，`8C0070F2` 驱动每次先跑一条连接的上传、下载和双向，再用三组各八条新隧道做下载。`0-4` 保持每方向最多四次操作。前三个候选只在两个方向同时可读、都已进入大块传输、已取得回环 MSS 且无待写数据时改变缓冲复用或换向时机。`0-8` 只在并发读取受单个 MSS 限制时提高操作数上限。

表中速率用总字节数除以总耗时，单位为 MiB/s。每格先列对照，再列候选。双向胜场按六轮统计，八路按同轮同批的十八次测量统计。末列为双向和八路各自最慢一次的毫秒数。

| 候选 | 上传 | 下载 | 双向 | 八路 | 双向、八路胜场 | 最慢双向、八路 ms |
|---|---:|---:|---:|---:|---:|---:|
| [共用缓冲，每方向四次](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-turns-1-4.txt) | 1,399.32 / 1,632.44 | 1,510.16 / 1,528.69 | 1,422.36 / 1,481.16 | 5,959.19 / 6,387.87 | 4、12 | 460.44 / 448.48、59.21 / 54.02 |
| [每次换向](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-turns-2-4.txt) | 840.88 / 901.26 | 936.53 / 958.80 | 1,091.07 / 856.31 | 4,299.70 / 3,925.42 | 1、7 | 709.54 / 881.86、92.32 / 115.59 |
| [每两次换向](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-turns-3-4.txt) | 946.59 / 712.20 | 939.69 / 836.56 | 820.26 / 839.90 | 3,821.83 / 3,552.28 | 4、9 | 1,638.48 / 1,408.38、125.45 / 124.79 |
| [并发时最多八次](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-turns-0-8.txt) | 982.83 / 881.24 | 1,175.45 / 1,057.31 | 932.67 / 981.42 | 4,354.64 / 4,622.29 | 3、10 | 819.88 / 711.85、77.31 / 69.26 |

四组 48 次测量的启动和结束采样均观察到 `cargo` 和 `rustc`。短测直接记录进程，不等待编译结束。共用缓冲的双向胜场在候选先启动和后启动时分别为 1/3 和 3/3。该改动只在双向同时就绪时生效，不能据此归因单向或八路的速率差。每次换向使双向合计速率下降 21.52%。每两次换向的上传和下载均退化。提高并发操作数上限后，按每轮三批合计耗时只赢 3/6 轮，出现长停顿的下载流从 7 条增至 14 条。

[十轮完整配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-turns-full-1-4.txt)保留 `A308013D` 的两种模式，改用 `2208A8EB` 作驱动，恢复每次启动前最多五秒的等待。共用缓冲时，每方向仍最多四次操作，只有一侧完整写出、无待写后缀时，另一侧才有机会沿用本轮的缓冲区。

| 方向 | 中位数 MiB/s | 合计速率 MiB/s | 最慢一轮 ms | 先启动、后启动胜场 |
|---|---:|---:|---:|---:|
| 上传 | 848.70 / 1,035.90 | 697.46 / 956.33 | 675.266 / 461.135 | 4、3 |
| 下载 | 910.35 / 1,159.75 | 900.11 / 1,104.27 | 472.738 / 416.654 | 4、4 |
| 双向 | 933.80 / 916.35 | 691.66 / 916.71 | 2,105.908 / 730.432 | 4、2 |
| 八路 | 3,834.55 / 3,781.40 | 2,488.38 / 3,587.74 | 434.015 / 105.805 | 2、3 |

RTT P99 中位数为 143.50 / 134.75 µs，最高值为 1,003.30 / 282.20 µs，候选只赢 4/10 轮。CPU 中位数为 1,069.20 / 1,012.40 ms/GiB，空闲私有提交为 2.703 / 2.705 MiB，负载后工作集为 11.627 / 11.629 MiB。对照四项吞吐最慢值均出现在第 5 轮。20 次测量的[启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-turns-full-1-4-starts.txt)和[结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-turns-full-1-4-processes.txt)均观察到编译工具，14 次还观察到 QEMU。仅保留两边都未观察到 QEMU 的第 2、9、10 轮，双向中位数为 772.70 / 707.20 MiB/s，合计速率为 729.04 / 813.96 MiB/s，八路合计速率为 4,122.16 / 3,559.33 MiB/s。共用缓冲未采用。

#### 64 KiB 与 128 KiB 缓冲的配对测量

[分档实验](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-flow-segments-experiment.patch)只在大块读取受回环 MSS 限制时借用 64 KiB 缓冲，其他大块读取仍用 128 KiB。两档共用八个借用名额和 512 KiB 的空闲缓存。对照只使用 128 KiB。`4765CFB3` 的两个模式都记录借用次数、分配次数和停机时的缓存，使用 `2208A8EB` 作驱动，每轮交换启动顺序。每次先在同一条隧道测上传、下载和双向，再用此前未做过大块传输的八条隧道测下载。速率单位为 MiB/s，先列对照，再列候选。胜场按原始纳秒比较，分列候选先启动和后启动的轮数，每种顺序各五轮。

| 组别 | 方向 | 中位数 | 合计速率 | 最慢一轮 ms | 先启动、后启动胜场 |
|---|---|---:|---:|---:|---:|
| [首测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-full.txt) | 上传 | 1,133.10 / 1,432.90 | 998.88 / 1,176.96 | 498.075 / 373.008 | 3、3 |
| 首测 | 下载 | 1,407.85 / 1,118.65 | 1,302.36 / 1,006.72 | 367.096 / 570.614 | 2、2 |
| 首测 | 双向 | 1,167.30 / 1,225.80 | 1,156.71 / 1,158.84 | 570.461 / 647.703 | 2、3 |
| 首测 | 八路 | 4,687.90 / 5,052.50 | 4,242.57 / 4,699.33 | 110.017 / 68.454 | 4、3 |
| [复测](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-repeat.txt) | 上传 | 1,445.75 / 1,098.70 | 880.14 / 782.23 | 1,015.535 / 863.341 | 2、2 |
| 复测 | 下载 | 1,030.80 / 980.30 | 939.77 / 741.73 | 566.678 / 738.388 | 1、2 |
| 复测 | 双向 | 1,184.95 / 973.65 | 905.77 / 646.44 | 1,735.716 / 2,224.840 | 2、0 |
| 复测 | 八路 | 4,628.45 / 4,989.80 | 4,365.12 / 4,388.19 | 78.207 / 102.788 | 3、2 |

[首测计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-full-raw.txt)中，对照借用大块缓冲 30,706 次，新分配 92 块。候选借用 128 KiB 和 64 KiB 缓冲各 20,674 和 10,178 次，新分配各 41 和 80 块。十次进程运行累计新分配的缓冲容量从 11,776 降至 10,368 KiB，分配次数从 92 增至 121。20 次停机采样的未归还数都为零，空闲缓存都为 512 KiB。该计数只覆盖大块缓冲池。

首测 RTT P99 中位数为 122.50 / 122.20 µs，最高值为 171.40 / 149.40 µs。两者 CPU 中位数均为 837.20 ms/GiB，空闲私有提交为 2.717 / 2.709 MiB，负载后工作集为 11.637 / 11.617 MiB。20 次测量的[启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-full-starts.txt)和[结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-full-processes.txt)均观察到 `cargo` 和 `rustc`。八路合计速率提高 10.77%，单路下载下降 22.70%。单条隧道占用的两个接收队列达不到启用小块缓冲所需的并发量，单路差值不能直接归因于这项调整。

[复测计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-repeat-raw.txt)中，对照借用 30,620 次，新分配 80 块。候选借用两档缓冲各 20,650 和 10,293 次，新分配各 37 和 80 块。累计容量从 10,240 降至 9,856 KiB。20 次停机采样均为零借用、512 KiB 缓存。全部[启动](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-repeat-starts.txt)和[结束](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-segments-repeat-processes.txt)采样都有编译工具。八路合计速率仅提高 0.53%，最慢一轮多用 24.581 ms。RTT P99 中位数为 130.40 / 140.25 µs，最高值为 160.80 / 208.30 µs。CPU 中位数为 894.00 / 1,031.20 ms/GiB，空闲私有提交为 2.701 / 2.703 MiB，负载后工作集为 11.625 / 11.629 MiB。分档缓冲未采用。

#### 同一隧道双端就绪的直接转发实验

隔离程序 `01445676` 在两条同时出队的通知都指向同一隧道的相反方向时，直接推进两个方向并重装订阅。对照将两条通知交给共享线程的常规扫描。两种模式使用同一个程序和 `3C28D67D` 驱动，交替启动十轮。候选直接处理 5,072 对通知，对照记录 5,033 对。[实验补丁](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/2026-12-28-flow-both-experiment.patch) · [逐次计数](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-both-full-raw.txt)

各格先列对照，再列候选。吞吐胜场按原始耗时计算，顺序为候选先启动、后启动，每种顺序各五轮。

| 方向 | 中位数 MiB/s | 合计速率 MiB/s | 最慢一轮 ms | 胜场 |
|---|---:|---:|---:|---:|
| 上传 | 1,729.35 / 1,492.30 | 1,586.73 / 1,447.59 | 298.704 / 293.770 | 3 / 1 |
| 下载 | 1,268.70 / 1,469.30 | 1,091.12 / 1,360.49 | 458.843 / 312.357 | 4 / 2 |
| 双向 | 1,189.95 / 1,211.80 | 1,166.65 / 1,245.00 | 708.357 / 593.308 | 2 / 2 |
| 八路 | 4,518.60 / 4,950.15 | 4,407.10 / 4,996.49 | 73.821 / 65.881 | 3 / 3 |

双向合计高 6.72%，逐一去除配对轮后为 −3.33% 至 +10.40%。八路高 13.37%，逐轮复算仍高 6.94% 至 18.37%。上传合计下降 8.77%。RTT P99 中位数从 116.25 升至 132.90 µs，最高值从 264.70 降至 190.70 µs。代理 CPU 从 824.80 升至 899.60 ms/GiB，空闲私有提交为 2.715 / 2.709 MiB，负载后工作集为 11.707 / 11.689 MiB。

20 次测量在两个采样边界均有 QEMU，其中 14 次观察到编译工具。仅保留未观察到编译工具的第 1、2 轮，双向合计为 902.11 / 964.33 MiB/s，八路合计为 4,189.16 / 4,257.85 MiB/s。每轮只记录进程级命中次数，无法把单向差值归到某个通知分支。上传合计、RTT P99 和 CPU 退化，因此保留为实验。[十轮配对](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-both-full.txt) · [启动采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-both-full-starts.txt) · [结束采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-28-flow-both-full-processes.txt)

#### Windows DIRECT 连接恢复和半关闭

`-TcpRecovery` 使用独立的诊断驱动。每次测量由源站在 32 条已建立的连接上分别发出 TCP 重置。驱动记录客户端观察到连接结束的时间，再对每次重置测量重新协商 SOCKS5 并完成连通回显所需的时间。另有八次客户端写半关闭，服务端确认 EOF 后各回传 2 MiB，驱动校验全部数据和最终 EOF。Corduit 进程关闭标准输入后须在两秒内正常退出。[诊断驱动](../benches/relay/Code/recovery.rs) · [对照脚本](../scripts/compare-relay.ps1)

首组五份代理完成 25 次试验，共验证 800 次重置后重连和 200 次半关闭后的回包，校验 400 MiB。两个 Corduit 构建都在五轮中按时正常退出。表中的中位数取五个逐轮中位数，最慢值取各轮最大值中的最大者。[完整对照](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-recovery.txt)

| 代理 | 重置通知中位数 µs | 最慢重置通知 µs | 重连回显中位数 µs | 最慢重连回显 µs |
|---|---:|---:|---:|---:|
| Corduit | 39.70 | 434.50 | 567.25 | 15,436.90 |
| Concord | 51.50 | 588.90 | 544.60 | 1,218.30 |
| mihomo | 38.85 | 161.10 | 1,619.55 | 2,170.60 |
| sing-box | 50.20 | 204.90 | 514.40 | 987.40 |
| Corduit 基线 | 35.40 | 700.20 | 499.50 | 1,273.70 |

首批运行的结果变量与 PowerShell 的 `-Record` 开关同名，收集环节失败，25 条错误记录均已保留。修复变量名后重新运行完整顺位。复测中 Corduit 的重连回显最慢一次耗时 15.437 ms。[首批采集失败记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-recovery-runner-failed.txt)

按需调窗首版 `F7449116` 的五轮重连回显中位数为 443.10 µs，最慢一次为 22.780 ms。Concord 对应为 428.80 µs 和 1.155 ms，mihomo 为 1,594.35 µs 和 2.149 ms。25 次测量全部完成。[按需调窗首版恢复对照](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-recovery.txt) · [逐次进程记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-recovery-processes.txt)

分段驱动另测三轮，每轮每版重连 192 次。基线 `A1E438C2` 有 41 次超过 5 ms，首版有 23 次，最长的阶段均为目标端 `accept` 返回后至读取首字节完成。这个区间还包括将目标端改成阻塞模式和设置读写超时。没有一次触发 `accept` 的 1 ms 退避。[分段计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-burst-stages.txt)

三项隔离实验各做三轮带代理计时的初筛和八轮关闭代理计时的复测。每项复测每版 1,536 次，P99 取排序后第 1,521 个样本。三项均未采用。每格按对照 / 候选列出。

| 变动 | 初筛超过 5 ms | 复测超过 5 ms | 复测 P99 ms | 复测最慢 ms |
|---|---:|---:|---:|---:|
| 直接唤醒空闲线程 | [2 / 0](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-admission-1536-4-36-8-stages.txt) | [25 / 41](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-admission-1536-4-4-8-stages.txt) | 15.133 / 15.676 | 25.086 / 22.731 |
| 交接前尝试非阻塞读取 | [0 / 0](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-admission-1536-4-40-8-stages.txt) | [91 / 76](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-admission-1536-4-8-8-stages.txt) | 16.406 / 15.951 | 24.136 / 25.184 |
| 入站端每段确认 | [0 / 0](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-admission-1536-4-48-8-stages.txt) | [71 / 79](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-admission-1536-4-16-8-stages.txt) | 15.931 / 15.922 | 25.334 / 25.791 |

进一步将代理端的 SOCKS5 回复、目标地址记录、保活设置、交接准备、排队、等待就绪和首次转发分别计时。对照及提前设置保活的候选各测 1,920 次，分别有 90 和 105 次重连超过 5 ms。按连接序号匹配，195 次均在记录目标地址时延迟，驱动端首字节等待与该阶段耗时的绝对差最大为 0.556 ms。该阶段包括 `peer_addr()`、地址格式化和更新连接记录。DIRECT 现在沿用成功拨号的地址，域名并发拨号将实际胜出的地址和套接字一起返回。目标地址未指定时仍向系统查询对端。[双端计时](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-firstbyte-1536-4-96-8-stages.txt) · [拨号实现](../src/common/socket.rs)

关闭代理计时后，用分段驱动将 `F7449116` 和 `2AC28B4E` 交替配对十轮，各重连 1,920 次。重连中位数从 439.40 降至 437.60 µs，P99 从 16,170.80 降至 728.30 µs，最慢一次从 23,685.20 降至 1,233.10 µs。超过 5 ms 的次数从 107 降至 0。该负载未达到增大接收队列的 128 KiB 阈值。两组均未触发 `accept` 退避。[逐次分段结果](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-stages.txt)

`2AC28B4E` 的五方对照完成 800 次重连和 200 次半关闭回包，全部通过。重连中位数比 Concord 高 21.90 µs，最慢重连比 Concord 低 116.70 µs。最慢重置通知仍比 Concord 高 249.20 µs。[五轮恢复记录](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-recovery.txt) · [进程采样](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-flow-selected-recovery-processes.txt)

| 代理 | 重置通知中位数 µs | 最慢重置通知 µs | 重连回显中位数 µs | 最慢重连回显 µs |
|---|---:|---:|---:|---:|
| Corduit | 33.50 | 427.80 | 441.25 | 891.70 |
| Concord | 36.30 | 178.60 | 419.35 | 1,008.40 |
| mihomo | 36.05 | 2,013.30 | 1,599.55 | 5,347.00 |
| sing-box | 47.55 | 240.30 | 494.00 | 1,631.40 |
| Corduit 基线 | 34.05 | 438.40 | 466.90 | 25,737.60 |

```powershell
$common.Driver = $recoveryRelayExe
.\scripts\compare-relay.ps1 @common -TcpRecovery -TcpBaseline $updatedBaselineRelayExe -Rounds 5 | Set-Content recovery.txt -Encoding utf8
python scripts/summarize_relay.py recovery.txt --tcp-recovery --rounds 5
```

#### Windows Shadowsocks 空闲五轮结果

同一组构建在 AES-128-GCM 负载下共校验 10,000 条隧道。每个代理每轮测量 400 条空闲隧道，随后验证逐条恢复的双向往返。表中取五轮中位数，胜场按同轮比较。[Shadowsocks 原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-relay-followup-shadowsocks.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | 加固基线 | 胜场（Concord / mihomo / sing-box / 基线） |
|---|---:|---:|---:|---:|---:|---:|
| 空闲线程数 | 11 | 13 | 14 | 16 | 20 | 5 / 5 / 5 / 5 |
| 8 秒空闲 CPU ms | 0 | 0 | 16 | 0 | 0 | 0 / 4 / 0 / 0 |
| 单核 CPU 占比 | 0.00% | 0.00% | 0.20% | 0.00% | 0.00% | 0 / 4 / 0 / 0 |
| 空闲 RSS MiB | 12.69 | 23.69 | 39.02 | 45.90 | 12.95 | 5 / 5 / 5 / 5 |
| 空闲私有提交 MiB | 3.82 | 10.02 | 73.63 | 70.21 | 4.29 | 5 / 5 / 5 / 5 |
| 关闭后线程数 | 7 | 13 | 14 | 16 | 7 | 5 / 5 / 5 / 0 |
| 恢复后 RTT P50 µs | 114.90 | 105.40 | 123.50 | 108.00 | 134.20 | 1 / 2 / 3 / 2 |
| 恢复后 RTT P95 µs | 206.50 | 186.60 | 195.90 | 176.00 | 216.40 | 1 / 2 / 2 / 2 |
| 恢复后 RTT P99 µs | 279.10 | 243.40 | 254.50 | 283.20 | 324.60 | 2 / 2 / 2 / 3 |

Corduit 在全部五轮中的空闲线程数、RSS 和私有提交均低于三个对端及加固基线。恢复 P99 的配对差对加固基线为 −35.80 µs，取五轮中位数。恢复 P50 高于 Concord 和 sing-box，P95 高于三个对端，P99 高于 Concord 和 mihomo。这组加密负载覆盖无插件的 Shadowsocks 2017。

#### Windows 更新后构建的 Shadowsocks 空闲对照

沿用[更新依赖后首组 TCP 对照](#windows-更新后构建的十轮-tcp-对照)的程序和处理器掩码，使用 sing-box 1.14.11 作为共同的 Shadowsocks 服务端。每种构建跑五轮，每轮核对 400 条隧道各自的恢复读写。CPU 统计 8 秒空闲窗口，RTT 计时在恢复全部隧道后进行。下表为 AES-128-GCM 组的中位数。[25 次原始测量与程序摘要](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-shadowsocks.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | Corduit 基线 |
|---|---:|---:|---:|---:|---:|
| 空闲线程数 | 11 | 13 | 13 | 17 | 11 |
| 空闲 CPU ms | 0 | 0 | 16 | 0 | 0 |
| 空闲 RSS MiB | 12.66 | 23.72 | 38.85 | 45.97 | 12.65 |
| 空闲私有提交 MiB | 3.82 | 10.15 | 73.91 | 70.20 | 3.82 |
| 关闭后线程数 | 7 | 13 | 13 | 17 | 7 |
| 恢复后 RTT P50 µs | 163.80 | 88.50 | 87.10 | 95.20 | 161.50 |
| 恢复后 RTT P95 µs | 236.60 | 143.00 | 145.30 | 137.90 | 230.70 |
| 恢复后 RTT P99 µs | 283.70 | 187.00 | 198.50 | 181.50 | 293.20 |

Corduit 的线程数和代理内存五轮均低于三个对端。恢复后三项 RTT 中位数均高于三个对端。P99 中位数低于 Corduit 基线五轮的中位数，同轮赢两次。Corduit 的五轮 P99 从 209.80 到 597.50 µs。Concord、mihomo、sing-box 和 Corduit 基线各自的最高 P99 分别为 261.40、251.90、240.00 和 399.20 µs。

另一组使用 `2022-blake3-aes-128-gcm`，保持相同的五份代理、驱动、服务端版本、处理器掩码和 400 条空闲隧道负载。25 次测量共验证 10,000 条隧道。下表为各自的五轮中位数。[Shadowsocks 2022 原始测量](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/windows-x64-2026-12-27-socket-shadowsocks-2022.txt)

| 指标 | Corduit | Concord | mihomo | sing-box | Corduit 基线 |
|---|---:|---:|---:|---:|---:|
| 空闲线程数 | 11 | 13 | 14 | 16 | 11 |
| 空闲 CPU ms | 0 | 0 | 15 | 0 | 0 |
| 空闲 RSS MiB | 12.69 | 23.79 | 41.29 | 51.72 | 12.68 |
| 空闲私有提交 MiB | 3.79 | 10.33 | 75.89 | 82.71 | 3.80 |
| 关闭后线程数 | 7 | 13 | 14 | 16 | 7 |
| 恢复后 RTT P50 µs | 165.40 | 116.00 | 126.00 | 108.10 | 133.80 |
| 恢复后 RTT P95 µs | 242.30 | 179.30 | 189.60 | 173.00 | 205.10 |
| 恢复后 RTT P99 µs | 320.80 | 253.80 | 243.90 | 231.70 | 284.90 |

Corduit 的三项恢复 RTT 中位数均高于三个对端，P99 五轮均高于自身基线。各版本五轮的最高 P99 依次为 498.80、278.90、750.40、295.50 和 316.60 µs。两种加密方法均测量无插件路径。SIP003 和策略组尚缺同条件负载数据。

```powershell
$common.Driver = $updatedRelayExe
.\scripts\compare-relay.ps1 @common -ShadowsocksIdle -ShadowsocksBaseline $updatedBaselineRelayExe -Rounds 5 | Set-Content updated-ss.txt -Encoding utf8
.\scripts\compare-relay.ps1 @common -ShadowsocksIdle -ShadowsocksMethod 2022-blake3-aes-128-gcm -ShadowsocksBaseline $updatedBaselineRelayExe -Rounds 5 | Set-Content updated-ss-2022.txt -Encoding utf8
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-socket-shadowsocks.txt --shadowsocks-idle --rounds 5
python scripts/summarize_relay.py benches/relay/windows-x64-2026-12-27-socket-shadowsocks-2022.txt --shadowsocks-idle --rounds 5
```

#### Ubuntu 空闲线程复测

Ubuntu 虚拟机沿用 Linux 6.8.0-155 和 Rust 1.97.0。代理固定在 vCPU 0，驱动与 sing-box 1.14.11 固定在 vCPU 1，描述符软上限为 8,192。首次容量实验交替执行加固版和容量候选，四轮共校验 3,200 条隧道。两版各轮的 8 秒空闲窗口均记录到 0 次调度唤醒、0 次上下文切换和 0 ms CPU 增量。[Ubuntu 容量实验原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/linux-x64-2026-12-27-relay-density-shadowsocks.txt)

| Ubuntu 指标 | 加固基线 | 容量实验 |
|---|---:|---:|
| 400 条空闲隧道的线程数 | 16 | 7 |
| 空闲 RSS MiB | 13.51 | 13.08 |
| 关闭全部隧道后的线程数 | 3 | 3 |
| 恢复后 RTT P99 µs | 247.60 | 279.80 |

最终版本用同一加固基线另测四轮，校验 3,200 条隧道。每轮两版的 8 秒空闲窗口均记录到 0 ms CPU 增量、0 次上下文切换和 0 次调度唤醒。下表列出各版的中位数和最终版的同轮胜场。[Ubuntu 最终测量原始数据](https://github.com/blueokanna/Corduit/blob/f08fd6d11a11d13a25adf496866370d4129021fa/benches/relay/linux-x64-2026-12-27-relay-followup-shadowsocks.txt)

| Ubuntu 指标 | 加固基线 | Corduit | Corduit 胜场 |
|---|---:|---:|---:|
| 400 条空闲隧道的线程数 | 16 | 7 | 4/4 |
| 空闲 RSS MiB | 13.43 | 13.21 | 4/4 |
| 关闭全部隧道后的线程数 | 3 | 3 | 0/4 |
| 恢复后 RTT P50 µs | 165.80 | 244.90 | 0/4 |
| 恢复后 RTT P95 µs | 241.70 | 342.60 | 1/4 |
| 恢复后 RTT P99 µs | 302.60 | 479.55 | 0/4 |

最终版恢复 P99 四轮均高于基线，配对差中位数为 +178.75 µs，第四轮升至 1,607.80 µs。调度计数来自虚拟机内的代理进程。两组复测的 sing-box 均承担同一个 Shadowsocks 服务端角色。

在 Ubuntu 以同样的默认特性构建 `current-relay`。在独立源码副本应用本节的逆向补丁并构建 `baseline-relay`。启用调度统计后，使用同一个驱动和服务端复测两版。

```sh
sudo sysctl -w kernel.sched_schedstats=1
(ulimit -Sn 8192 && taskset -c 0,1 python3 scripts/compare_relay_linux.py ./current-relay ./baseline-relay ./sing-box --rounds 4)
```

## 缺陷类型一：闩锁唤醒被当作普通唤醒

引擎的空闲等待建立在 `common::sync::Notify` 上。它是一个**闩锁**：`notify_*` 置位，`wait` 观察并消费。

问题在于 `wait` 的返回值只回答“是否观察到通知”，而这件事同时覆盖两种情况：

| 情况 | 是否阻塞 | 含义 |
|---|---|---|
| 闩锁唤醒（`latched`） | **没有阻塞** | 进入 `wait` 时闩锁已置位，立即返回 |
| 等待后超时 | 阻塞了 `timeout` | 时钟走完，期间没有通知 |

对条件变量式的调用者（“缓冲非空就返回，否则等待”）来说，这两者必须区分：前者如果不携带数据，直接重入就是**用户态忙等**——`Notify` 内部只有一把 `parking_lot` 互斥锁和一个原子标志，无竞争时不产生任何系统调用，于是线程满核运行而 `strace` 上什么都看不到。

修复方式是把这个区别显式化：

```rust
// common/sync.rs
pub fn wait_latched(&self, timeout: Duration) -> (bool, bool)
//                  (observed a notification, the call never blocked)
```

调用侧 `netstack::tcp::read_blocking` 只在「闩锁唤醒 **且** 接收缓冲仍为空」时退避 `NOTIFY_NO_PROGRESS_BACKOFF`（1 ms）：

- 携带数据的唤醒在上面的判断里已经取到数据并返回，**不受影响**；
- 超时路径不进入这个分支，**不受影响**；
- 只有“被叫醒却没有数据”这一种情况付出 1 ms。

## 缺陷类型二：没有数据却占用唤醒

唤醒是一种稀缺资源，只有“可读状态发生变化”才值得消耗一次。`push_recv_data` 原先在两种情况下一并置位闩锁：

```rust
if inner.recv_buffer.len() + data.len() > MAX_RECV_BUFFER { return; }  // 缓冲满：什么都没存
inner.recv_buffer.extend_from_slice(data);                            // 载荷为空：缓冲长度不变
self.inner.lock().notify.notify_waiters();                            // 却仍然通知
```

纯 ACK、零窗口探测这类无载荷段在用户态网络栈里出现得非常频繁。读者被叫醒、发现无数据可读、重入等待，而下一段又把它叫醒——这就是上面那条“不阻塞也不让出”的第三条路径，也正是需要被消除的东西。

现在两个分支都提前返回，不再置位闩锁：

```rust
if inner.recv_buffer.len() + data.len() > MAX_RECV_BUFFER { return; }
if data.is_empty() { return; }
```

`close` 同理，只在 `open → closed` 的翻转上通知一次；重复关闭不再为已经收到 EOF 的读者置位。

## 缺陷类型三：中继线程的所有权不完整

`common::stream::relay_with` 是同步接口，返回时两个方向的复制任务都已结束。Unix 和 Windows 上的普通 TCP 使用套接字就绪通知，由调用线程处理双向 I/O。需要阻塞读写的协议由额外的工作线程处理上行，调用线程处理下行。空闲工作线程可短暂保留，以便复用。

旧版为两个方向分别创建线程。在第二个线程启动失败或某个方向发生 panic 时，提前返回可能让另一个线程一直阻塞在读取上。连接已从列表中移除时，遗留线程仍可能持有两侧的套接字。

阻塞转发在工作线程启动失败时释放两侧传输。任一方向发生 panic，先唤醒另一侧，调用线程等待上行任务结束后再返回错误。

SOCKS5 和 HTTP CONNECT 命中 DIRECT 出站时，入口可将套接字、连接跟踪记录和监听器名额一起移交给共享线程。一个方向写入受阻时，暂停该方向的读取，保留未发送的字节，反向流量和其他隧道仍可继续。收到单向 FIN 后，连接仍占用名额，直至反向也结束、超时或取消。`handed_off_tunnels_keep_permits_and_account_independently` 覆盖此生命周期。

普通 TCP 隧道按需借用 32 KiB 缓冲区。单向累计写入达到 256 KiB 且单次读取至少 16 KiB 后，Linux 明文 TCP 在前缀检查完成时优先尝试 `splice`。全进程最多 32 条管道，只有空管道可以跨连接复用。短写时仅把未发送的尾部转入待写缓冲区，按实际写入量计费。内核拒绝调用或管道用尽时，轮询循环回退到普通读写，一秒后才重试。

明文 TCP 的大块缓冲按需分配，借出与空闲合计最多 512 KiB。Windows 可用两块 128 KiB 和四块 64 KiB，Unix 可用八块 64 KiB。额度用尽时回退到 32 KiB，归还时清零已写入的区域。阻塞式传输使用 16 KiB 方向缓冲区。Shadowsocks 在记录边界等待输入时将读缓冲区收回到最多 1 KiB，保留已收到的部分记录。完整发送后只复用容量不超过 128 字节的密文缓冲区。

共享线程的就绪等待遇到临时资源不足时以 5–100 ms 退避重试。退避期间保留连接、待写字节和统计，并继续处理取消和空闲期限。单条隧道的 I/O 错误只关闭该隧道。不可恢复的就绪等待错误会结束对应线程并释放它所管理的连接。工作线程每 30 秒检查一次队列，补偿可能丢失的通知。

回归测试 `a_panicking_direction_does_not_strand_its_partner` 分别在工作线程和调用线程触发 panic，验证函数返回时两个传输对象都已释放。另有[公开 API 测试](../tests/public_api/relay.rs)让目标端停止读取，等待上传持续受阻后，检查反向回包和其他十条隧道的双向传输。按连接 ID 取消后，客户端必须读到 EOF 或连接中止错误，其余十条隧道继续完成半关闭和回包。

## 缺陷类型四：可重试的错误码把失败变成死循环

`std::io::Write::write_all` 会自动重试 `ErrorKind::Interrupted`。旧版 `protocol::ws::session_error` 把已取消的会话映射到这个错误码。会话无法继续写入，每次重试又要格式化一次错误文本。

当时设备上的相关线程已存活数分钟，采样期间没有新建线程，`voluntary_ctxt_switches` 为零，用户态 CPU 时间接近每线程一个核。调用图显示约三分之二的样本落在分配器，下面是旧版的调用路径。

```mermaid
flowchart TD
    A["copy_direction"]
    B["Side::shutdown"]
    C["VmessStream as SyncStream::shutdown"]
    D["std::io::Write::write_all"]
    E["WebSocket::write"]
    F["ws::session_error"]
    G["Error as fmt::Display::fmt"]
    H["core::fmt::write"]
    I["String::write_str"]
    J["RawVec::reserve → finish_grow → realloc"]

    A --> B --> C --> D --> E --> F --> G --> H --> I --> J
```

[WebSocket 错误映射](../src/protocol/ws.rs)现在将取消映射到 `ConnectionAborted`。`Deferred` 保存原始错误，显示时才格式化文本。回归测试 `a_cancelled_session_is_not_retried_by_write_all` 确认 `write_all` 对已取消会话只尝试写入一次。测试中的 64 次调用是手动限制次数的对照循环。

## 连接列表与 DNS 开销

HTTP `CONNECT` 和 SOCKS5 可以直接把域名交给远端代理。本机为列表额外解析一次会暴露域名，所得地址也可能与实际出口不同。当前实现直接记录 IP 字面量。[DIRECT 交接](../src/engine/outbound/tcp.rs)复用实际拨号成功的地址。目标是未指定地址时，才通过 `peer_addr()` 查询系统选择的对端。远端解析且目标地址未知时，列表保留域名，目的 IP 留空。路由规则、代理节点及直连拨号所需的解析仍按正常策略执行。

`fill_destination_ip_in_background` 作为兼容接口保留，只接受 IP 字面量，不派生线程或发起 DNS 查询。`TrackedConnection::destination_ip()` 和 `set_destination_ip()` 负责读取和更新已知地址。

运行 `cargo test --locked --test connection_dns` 可在本机复测。[回环测试](../tests/connection_dns.rs)让 HTTP `CONNECT` 和 SOCKS5 各转发一个不同的域名，同时保留一条直连。测试代理收到两个完整域名。受控 DNS 只收到直连目标的 A 和 AAAA 查询。三条连接都完成双向数据传输，列表中只有直连一项显示实际对端 IP。

状态、流量摘要及连接列表均使用 `global_tracker()`。`active_count()` 统计跟踪器中的活动记录，关闭后回落。TCP 半连接与等待到期的 UDP 映射由网络栈独立维护。`total_count()` 用于累计建连统计。回归测试覆盖 4,096 条 TCP 和 UDP 记录的创建与回收。

`common/listener.rs` 为接受的 TCP 套接字设置 `TCP_NODELAY`，减少小块请求头和记录层分片在本地等待前一块 ACK 的时间。

## 空转的可观测特征

在同一时间窗口比较 CPU 时间、读写量和线程等待状态。下表列出常见迹象，判断原因还需结合调用栈或系统调用记录。

| 观测量 | 空转时 | 正常空闲时 |
|---|---|---|
| 进程 `utime` 增量 | 高（可达每线程一个核） | 接近 0 |
| 进程 `stime` 增量 | 纯用户态循环时较低 | 取决于系统调用频率 |
| `rchar` / `wchar` 增量 | CPU 时间持续增长而读写量很低 | 通常较低，包括非网络读写 |
| 线程的 `wchan` | 运行中可能显示 `0` | 睡眠中可能读到内核等待符号 |

一个实际测量到的样例（手机，隧道开启、应用在前台，15 s 窗口）：

```text
user = 104.94 s   sys = 0.74 s        => 7.00 核 / 0.05 核
rchar +31 KB      wchar +833 KB       => 约 57 KB/s
线程状态: 113 R / 334 S
wchan 分布: 117 线程 wchan=0, 49 wait_woken, 6 hrtimer_nanosleep, 4 futex_wait
线程名: corduit-relay-u 136, corduit-relay-d 41
```

这次采样来自每个方向各使用一条线程的旧版。当前 DIRECT 可移交给共享工作线程，阻塞式转发则复用 `corduit-relay-up` 工作线程。`wchan` 为 `0` 也可能是读取权限受限。上述读数无法单独排除锁竞争或计算密集型任务。

## Linux 进程采样

在允许读取目标进程 `/proc` 条目的环境中，将 `P` 设为单个进程的 PID。`stat` 中的时间除以 `CLK_TCK` 得到秒数。两次采样的 `starttime` 应一致，以排除 PID 复用。

```bash
getconf CLK_TCK
sample_process() {
    awk '{sub(/^.*\) /, ""); print "utime", $12, "stime", $13, "starttime", $20}' "/proc/$P/stat"
    grep -E '^(rchar|wchar):' "/proc/$P/io"
}
sample_process
sleep 15
sample_process
awk '{sub(/^.*\) /, ""); print $1}' /proc/"$P"/task/*/stat | sort | uniq -c
for task in /proc/"$P"/task/*; do
    printf '%s %s\n' "$(cat "$task/comm")" "$(cat "$task/wchan")"
done | sort | uniq -c | sort -rn
```

Linux 在启用 Pressure Stall Information 时提供系统级 CPU 等待数据。

```bash
cat /proc/pressure/cpu      # some avg10 持续偏高 => 有进程在抢 CPU
grep procs_running /proc/stat   # 就绪队列长度，用户感受到的“卡”
```

在该设备上，样例进程运行时的系统级读数为 `PSI cpu some avg10 = 78.58%` 和 `procs_running = 118`，进程退出后分别为 `3.85%` 和 `1`。将这些读数与进程的线程数和 CPU 时间增量对照，可以定位值得进一步采样的时段。

## 排查高 CPU 占用

- 重试循环持续占用 CPU 时，检查它是否在等待 I/O 或其他线程推进。`yield_now()` 仍可立即被调度。持续等待宜由有界 I/O、事件通知或有截止时间的退避处理。
- 阻塞式编解码器需要串行访问时，转发器为读取设置 25 ms 超时。无进展时先释放锁，再让出 2 ms，给反向写入留出机会。自定义传输需要实际支持超时才能限制阻塞时长。
- 检查 `poll()` 或读取超时后的返回值和重试次数。无条件睡眠会延迟已经就绪的连接。
- 对照多次采样的 `utime`、`stime` 和同一窗口的实际业务量，再用调用栈定位耗时函数。

---

## 当前转发与调度结构

普通 DIRECT TCP 使用共享就绪组，每组最多 32 条已建立隧道。每个进程根据可用并行度逐步创建最多 8 组，容量填满后继续扩容。每组使用一个可唤醒的 UDP 套接字和可复用的轮询存储。每个方向单次在 Windows 上最多推进 4 次，在 Unix 上最多 8 次。

支持 `ProcessSocketNotifications` 的 Windows 主机在整组只等待读取时，用单次、水平触发的可读通知。新增隧道首次登记时先做零等待检查，避免已经关联其他完成端口的套接字把错误拖到读取超时。后续重新登记可与等待合并。只有一个读端就绪时，最多连续处理 32 次通知再检查整组，期间仍监听其他读端和唤醒套接字。待写、半关闭、编解码器有可处理的缓存或系统不支持时使用 `WSAPoll`。登记或等待失败后，工作线程重建轮询集合，重算期限并切回 `WSAPoll`。[通知与回退](../src/common/stream/tcp/pool/notifications.rs)

Windows 共享线程只在独占的明文 TCP 回环接收端尝试增大 `SO_RCVBUF`。单向实际写入满 128 KiB 后，若原值小于 1.5 MiB 且不为零，尝试调至 1.5 MiB。全进程最多同时调整 16 个方向，目标容量合计最多 24 MiB。额度用尽后每多转发 2 MiB 才能重试。隧道双向都停止写入 32 ms 后，工作线程对没有待写数据的方向尝试恢复原值。恢复成功才归还额度，失败则保留到套接字关闭。非回环接收端沿用 Windows 自动调优。内核实际占用随排队数据变化，代理私有提交量无法反映这部分开销。[接收队列预算](../src/common/stream/tcp/pool/window.rs)

Windows 两端均为回环且接收队列扩容成功时，转发线程读取写入端的 `TCP_MAXSEG`。有效范围为 32,769 至 65,535 字节。进程占用一至两个方向的扩容额度时，在 128 KiB 内取整数个 MSS。占用三个及以上方向时，单次读取上限为一个 MSS。查询失败时以缓冲区容量为限。按读取上限优先借用合适大小的缓冲区，缺额时借用另一档，实际读取不会超过借到的容量。[读取上限](../src/common/stream/tcp/pool/window.rs) · [转发循环](../src/common/stream/tcp.rs)

非阻塞 Shadowsocks 在长度阶段最多预读 128 字节，长度和载荷分别认证，后续密文留待下一条记录。大块连续传输时精确读取长度，把载荷直接读入目标位置。SIP022 首次响应的盐值与固定头必须在一次成功写入中完整发出。单次非阻塞读或写最多调用下层八次，再交还调度权。Windows 带帧方向完成不足 4 KiB 的读取后，下次只提供 4 KiB，读满后同一轮恢复 32 KiB。自定义流可见的整个切片在归还缓冲时清零。就绪回调失败或切换套接字标识会终止对应隧道。[记录处理](../src/protocol/shadowsocks.rs) · [共享线程](../src/common/stream/tcp/pool.rs)

SolidTCP 将握手与已建立连接分开调度。握手队列最多 128 项，同时最多 16 个拨号线程，排队和协商总时限为 10 秒，空闲拨号线程 3 秒后退出。已建立 TCP 连接按组共享就绪线程，每组最多 32 条流。UDP 建连最多保留 64 个待处理关联、每个流最多 8 个待发送数据报、聚合待处理存储最多 1 MiB，关联总数最多 1,024 条或配置的 `max_sessions`，取较小值。

TUN DNS 使用 64 个待处理报文的 FIFO，按需创建最多 4 个解析线程。线程空闲 3 秒后退出，停止时立即释放尚未处理的报文。解析回调仍受自身超时约束，队列满时调用方得到明确的丢弃结果。

这些上限用于防止并发连接把线程、文件描述符或待处理数据无限扩大。它们是实现约束，不代表所有设备和网络条件下的最优参数。

## 内存布局：静态数据怎么存

规则集和 Geo 数据库的索引会随配置常驻。下面列出三种主要索引。进程工作集还包含连接、缓存、线程和操作系统共享页。

| 结构 | 承载什么 | 存储和查询方式 |
|---|---|---|
| `ruleset::succinct::SuccinctSet` | 域名（精确 / 后缀 / 通配） | 反序域名共享前缀，每个节点只存「标签 + 是否存在」；一个十万条后缀的集合，其条目文本本身就有数 MB，而压缩域的常驻开销与**去重后的前缀数**成正比，而不是与条目数乘以字符串头成正比 |
| `geo::ipset::IpRangeSet` | CIDR 与地址区间 | 构建时排序合并，查询二分；相比保留成百上千个 CIDR 值，合并后的区间数组更短，且一次查询只触碰相邻元素 |
| `regex::RegexSet` | Geo 分类里的正则 | 一次扫描全部表达式；只有当集合里有无法编译的表达式时才退化为逐条 `Regex`（失败会记警告，不会静默） |

- **文本规则集**逐条写入域名压缩构建器和 `IpRangeSet`，加载时即检查条目、关键词与正则表达式上限。文件内容和构建缓冲仅在本次加载期间持有。匹配索引在完整验证后一次替换，失败时此前生效的索引仍可继续匹配。
- **Geo 分类惰性编译**。`geoip.dat` 和 `geosite.dat` 通过 `Arc<Vec<u8>>` 共享文件缓冲。每个分类预先记录名称、字节区间和初始化槽位。并发首次命中同一分类时只编译一次，结果随该数据库实例保留。每个索引最多记录 128 个长度不超过 128 字节的未知标签，用于抑制重复告警。
- **二进制规则集**：`.srs` / `.mrs` 的域集直接就是压缩域集，解码时不经过中间文本形态；地址集直接合并成区间。

单个规则集解码上限为 64 MiB，单个 Geo 数据库文件上限为 512 MiB。TUN DNS 观察缓存使用 4,096 条目的 LRU，处理队列最多保留 64 个待处理报文并启动 4 个工作线程。配置文件内联规则的嵌套深度上限为 8，规则集逻辑的上限为 100。每轮代理组健康探测最多使用 8 个工作线程。上述限制各自适用于对应的组件与实例。

常驻内存可在加载完成后采样工作集。加载峰值用独立进程的峰值工作集或加载期间的高频采样测量。两种指标都应记录使用的配置、数据库版本和实例数量。
