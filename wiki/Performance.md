# 性能实测

[English](Performance.en.md) · [文档首页](Home.md) · [集成验收](Verification.zh-CN.md)

## Windows 单段读取批次复测

![Windows TCP 独立与复用连接的单路、八路下载变化，以及复用连接的 RTT P99](assets/windows-tcp.zh-CN.webp)

在 Windows 11 x64、Core i7-11850H、Rust 1.100.1 上，将八次单段读取方案与 `6a6464f` 配对比较。候选程序构建于本次 Tsubasa 扩展之前。使用同一个候选驱动执行三批 IPv4 回环 SOCKS5 DIRECT 测试，每批每种连接模式各八对。代理、驱动与源端分别使用处理器掩码 `255`、`65280`，96 个代理进程均正常退出。

每轮建立 128 条连接。新建组为上传、下载、全双工各开一条连接，复用组按同一顺序在一条连接上完成三个阶段。两组均另用八条连接下载。单向阶段各传输 256 MiB，全双工合计 512 MiB，八路下载合计 256 MiB。吞吐计时从建连后开始。

### 吞吐量

百分比为候选相对同批基线的变化。各阶段以总字节数除以总耗时。筛选组剔除任一边界观测到编译工具的整对，采样范围为每次运行的起点和终点。

| 连接与样本 | 配对数 | 上传 | 单路下载 | 全双工 | 八路下载 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 新建连接 | 24 | +9.52% | +8.10% | −17.11% | −3.19% |
| 复用连接 | 24 | +5.40% | +9.75% | +2.44% | −6.48% |
| 新建连接，筛选后 | 16 | +3.90% | +10.06% | −3.23% | −1.88% |
| 复用连接，筛选后 | 21 | +11.51% | +11.18% | +7.18% | −1.14% |

筛选后逐次剔除一对重新计算，独立单路下载仍提高 0.85% 至 22.78%。八路变化在独立组为 −9.53% 至 +3.52%，在复用组为 −5.66% 至 +3.19%。八路下载仍低于基线，独立全双工也有回退。

### 时延与内存

RTT P99 是每轮往返时延的第 99 百分位。表中取各轮的中位数，私有提交统计负载结束后的代理进程。Windows 明文 TCP 的共享大块缓冲池上限为 512 KiB。单段读取每轮最多八次迭代，受每方向 512 KiB 的转发额度约束。[转发实现](../src/common/stream/tcp.rs)

| 连接与样本 | RTT P99，基线 → 候选（µs） | 私有提交，基线 → 候选（MiB） |
| --- | ---: | ---: |
| 新建连接 | 130.95 → 133.90 | 3.467 → 3.475 |
| 复用连接 | 130.75 → 123.10 | 3.457 → 3.477 |
| 新建连接，筛选后 | 131.40 → 134.55 | 3.467 → 3.496 |
| 复用连接，筛选后 | 129.80 → 121.20 | 3.465 → 3.477 |

### 按字节扣减额度的实验

候选实验按读取缓冲及待写数据的长度扣减每轮额度，与八次单段读取版在两种模式下各测六对。24 个进程均正常退出，边界采样未观察到编译工具或虚拟机。

| 连接 | 单路下载 | 八路下载 | RTT P99，八次读取版 → 实验版（µs） |
| --- | ---: | ---: | ---: |
| 独立 | +21.20% | −18.18% | 140.75 → 124.50 |
| 复用 | +79.66% | +9.48% | 133.65 → 136.10 |

独立八路下载逐对剔除后的变化介于 −26.20% 与 −9.96% 之间，当前构建采用八次单段读取方案。[原始计时、进程采样与退出记录](../benches/records/2026-12-30.zip)

## 复现与诊断

使用 `cargo bench --locked --bench relay --no-run` 分别构建候选和基线。将 Cargo 输出的两个可执行文件路径赋给 `$candidate` 和 `$baseline`，并确认掩码对应测试主机的有效逻辑处理器。

```powershell
.\scripts\compare-relay.ps1 -TcpPair -Driver $candidate -TcpBaseline $baseline `
    -Assets target -Rounds 8 -FreshTransfers -ProcessorMask 255 -DriverProcessorMask 65280 `
    -StartProcessLog target/tcp-starts.csv -ProcessLog target/tcp-processes.csv `
    -ShutdownLog target/tcp-shutdown.csv
```

省略 `-FreshTransfers` 即可测复用组。记录吞吐、RTT、CPU、代理私有提交及边界进程，按批次比较。`python -B scripts/benchmark_records.py` 可重算归档数据并校验各轮输入及退出状态。[测量脚本](../scripts/compare-relay.ps1) · [记录校验](../scripts/benchmark_records.py)

| 负载 | 运行方式 | 测量范围 |
| --- | --- | --- |
| 持续混合负载 | `relay --mixed-direct raw 15`、`socks 15`、`tun 15` | 四路校验下载、TCP 回显、DNS 查询、重传与 CPU。TUN 组需要系统权限及空闲的 `198.19.91.0/24`。 |
| TCP 背压 | `relay --tcp-backpressure` | 慢接收端积压期间的反向交付与半关闭。 |
| TUN DNS 压力 | `cargo test --locked --test tun_dns_pressure -- --nocapture` | Fake-IP A、静态 AAAA、代理 DoH 槽及 TCP DNS 槽的满载响应。 |
| UDP 规则切换 | `relay --udp-rule-churn` | 多客户端的回复源地址、载荷和会话隔离。 |

需要分段计时时，以 `relay-diagnostics` 特性构建候选，再通过 `-TcpPair -TraceStages` 采集读写计数、待写数据排空时间和大缓冲借用失败数。Windows TUN 可通过 `get_windows_tun_io_stats` 查看队列深度、容量拒绝及环满计数。[混合负载驱动](../benches/relay/Code/mixed.rs) · [DNS 压测](../tests/tun_dns_pressure.rs)

## 历史对照

较早的 Windows 多内核对照、Linux 与 Wintun、IPv4/IPv6 中继、规则索引及 DNS 测量均有固定修订号。完整报告保留各构建的测试环境、逐轮结果及失败记录。[历史性能报告](https://github.com/blueokanna/Corduit/blob/1e7c77293d3871b64456f69530b8998734c4b67c/wiki/Performance.md) · [历史回归原始记录](https://github.com/blueokanna/Corduit/tree/1e7c77293d3871b64456f69530b8998734c4b67c/benches/records/2026-12-30-recovery) · [基准驱动](../benches/relay/Code)
