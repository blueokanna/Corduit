# 性能实测

[English](Performance.en.md) · [文档首页](Home.md) · [集成验收](Verification.zh-CN.md)

[PID 分流构建](#windows-本机-pid-分流构建)单独记录了四轮对照与真实网卡复测。下方保留上一轮 TCP 调优数据，便于复核不同构建之间的差异。

## Windows 11 回环对照

Windows 11 x64 · Intel Core i7-11850H，rustc 1.100.1，Concord 0.1.1+3, mihomo 1.19.36, sing-box 1.14.11

本轮在同一台 Windows 11 x64 主机上以默认处理器亲和性串行运行。112 条回环样本分为 7 组，每组轮换 4 轮。六组比较四个内核，规则组比较两个内核各自的原生和脚本策略。原生规则每轮预热 32 次，再测 256 次建连及一次拒绝。Corduit 建连 P99 的四轮中位数为 **753.80 µs**，Concord 为 732.90 µs。计时覆盖 SOCKS 协商、出站拨号、回显和关闭。[逐轮记录](../benches/records/windows-relay-tuning.zip)

TCP 驱动建立并校验 128 条隧道。单向各传输 256 MiB，全双工传输 512 MiB，另用 8 条独立连接并行下载 256 MiB。复用组在同一条隧道上依次进行上传、下载和双向传输。新建组为每段单独拨号。驱动在建连后开始计时，CPU 读数覆盖代理进程的整次负载。连接空闲、传输后和关闭后分别采样进程内存。表内使用四轮中位数，最慢复位、最慢重连取四轮最大值。单项只有一个最优内核时加粗。CPU 为零表示读数可能低于采样分辨率。

首批复用与新建组各有一条样本在起止边界观测到编译进程。两组各 16 条样本整体保存在 `diagnostics/`。下表采用相同二进制的完整四轮复测。[测量脚本](../scripts/compare-relay.ps1) · [归档校验](../scripts/benchmark_records.py)
本轮对端的版本与平台接入阶段一致。回归验证另含 5 组探索性构建的 60 条样本、定版前后的 32 条配对样本。四内核表另测有效载荷固定的 112 条样本。接收队列的预算按设置值计算，内核缓冲区的实际驻留量随系统变化。

复用连接时八路下载中位数为 **6,103.60 MiB/s**。Concord 为 6,116.40 MiB/s，差距为 0.21%。每段新建连接时，Corduit 为 **8,452.00 MiB/s**，四轮中有三轮领先 Concord 和 mihomo，四轮均领先 sing-box。代理 CPU 在复用和新建组分别比 sing-box 多用 81.60 和 75.20 ms/GiB。两种连接模式下的负载私有提交量中位数分别为 **3.55 和 3.56 MiB**，均为四内核最低。

## TCP 改动前后

同机运行旧版与本次构建，复用连接、每段新建连接各 8 对。奇数轮先跑旧版，偶数轮先跑新版。每对共用同一客户端和源端，代理进程独立启动。表中为各版本的 8 轮中位数。胜场按同轮逐项比较，平局不计。[逐轮日志与进程记录](../benches/records/windows-relay-tuning.zip)

| 连接模式与指标 | 旧版 | 本次构建 | 本次胜场 |
| --- | ---: | ---: | ---: |
| 复用 · 八路下载（MiB/s） | 3,735.80 | 5,856.05 | 6/8 |
| 复用 · CPU（ms/GiB） | 700.00 | 612.40 | 6/8 |
| 复用 · 单路上传（MiB/s） | 2,153.35 | 2,102.95 | 5/8 |
| 复用 · 单路下载（MiB/s） | 1,932.50 | 2,004.80 | 2/8 |
| 复用 · 全双工（MiB/s） | 1,961.85 | 2,070.90 | 4/8 |
| 复用 · RTT P99（µs） | 109.05 | 113.35 | 4/8 |
| 新建 · 八路下载（MiB/s） | 5,552.05 | 5,637.40 | 4/8 |
| 新建 · CPU（ms/GiB） | 637.20 | 669.20 | 5/8 |
| 新建 · 单路上传（MiB/s） | 1,722.90 | 2,197.20 | 6/8 |
| 新建 · 单路下载（MiB/s） | 2,137.00 | 1,790.45 | 3/8 |
| 新建 · 全双工（MiB/s） | 1,646.25 | 1,716.40 | 5/8 |
| 新建 · RTT P99（µs） | 98.95 | 110.55 | 3/8 |

复用组八路下载中位数提高 56.8%。按总字节数除以八轮总耗时，吞吐从 4,249.23 增至 5,301.88 MiB/s，提高 24.8%。新建组按总耗时计算从 5,571.85 降至 5,305.65 MiB/s。回环吞吐受调度影响，配对结果与下方四内核对照各自独立统计。

Windows 为持续传输超过 128 KiB 的回环接收端申请扩容。前两个方向各申请 1.5 MiB，后续方向最多申请 2 MiB，并发上限 12 个方向，申请总额上限 24 MiB。每个方向独立计时，连续 32 ms 没有写入进展且已排空待写数据时恢复原接收窗口。持续下载期间可提前回收空闲的上传队列。复用组的负载私有提交量中位数增加 20 KiB，新建组增加 10 KiB。表中的进程私有提交量不含内核为套接字分配的全部内存。[Windows 接收队列](../src/common/stream/tcp/pool/window.rs)

另有 5 个候选方案各测 6 对。减至 4 个工作线程后，八路下载 6 轮均落后。缩小接收队列、放宽批量读取上限和延长单轮转发时间也出现单项退化。归档保留全部 60 条试验样本。

400 条空闲 Shadowsocks 连接的进程私有提交量中位数为 **3.91 MiB**（AES-128-GCM）和 **3.83 MiB**（2022）。SOCKS5 UDP 组中，Corduit 处理 31,274.50 次请求/秒，代理 CPU 用时 171.50 ms。Concord 为 31,816.15 次请求/秒。Corduit 最慢一次复位耗时 482.90 µs，另外三个内核为 115.50 至 177.10 µs。

## 七组负载对照

TCP、UDP、复位与重连均通过 SOCKS5 转发。UDP 每轮验证 4,096 次请求的 8,192 条回复。Shadowsocks 组使用独立的 sing-box 1.14.11 服务端，核对 400 条流，空闲观测持续 8 秒。规则组计时覆盖建连与回显。轮换顺序可均衡启动位置，宿主调度仍会影响结果。[原始数据](../benches/records/windows-relay-tuning.zip)

### TCP · 复用连接

| 指标 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | **1,858.65** | 1,257.75 | 1,237.20 | 208.45 |
| 下载（MiB/s） | **2,173.40** | 1,074.95 | 900.30 | 184.30 |
| 全双工（MiB/s） | **1,769.80** | 1,219.55 | 1,667.60 | 344.05 |
| 八路下载（MiB/s） | 6,103.60 | **6,116.40** | 6,042.55 | 2,402.00 |
| RTT P50（µs） | **57.50** | 62.20 | 60.00 | 58.05 |
| RTT P95（µs） | 78.55 | **75.20** | 85.25 | 85.60 |
| RTT P99（µs） | 125.40 | **112.30** | 114.85 | 113.25 |
| 代理 CPU（ms/GiB） | 631.60 | 912.80 | 1,025.20 | **550.00** |
| 空闲私有提交量（MiB） | **2.78** | 6.15 | 64.27 | 61.18 |
| 负载私有提交量（MiB） | **3.55** | 6.56 | 67.56 | 67.92 |
| 关闭后私有提交量（MiB） | **3.03** | 5.93 | 67.73 | 68.63 |
| 负载工作集（MiB） | **12.13** | 19.29 | 32.14 | 42.57 |

### TCP · 每段新建连接

| 指标 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 上传（MiB/s） | **1,708.90** | 1,288.10 | 1,259.25 | 244.00 |
| 下载（MiB/s） | **1,872.40** | 1,332.95 | 1,244.35 | 204.60 |
| 全双工（MiB/s） | **1,654.15** | 1,228.10 | 1,584.55 | 299.55 |
| 八路下载（MiB/s） | **8,452.00** | 6,174.70 | 5,929.20 | 1,962.55 |
| RTT P50（µs） | **57.70** | 57.90 | 63.70 | 61.95 |
| RTT P95（µs） | **76.20** | 82.95 | 86.50 | 88.55 |
| RTT P99（µs） | 120.00 | 119.90 | **118.35** | 127.80 |
| 代理 CPU（ms/GiB） | 581.60 | 843.60 | 1,024.80 | **506.40** |
| 空闲私有提交量（MiB） | **2.76** | 6.07 | 65.95 | 61.04 |
| 负载私有提交量（MiB） | **3.56** | 6.50 | 68.21 | 67.99 |
| 关闭后私有提交量（MiB） | **3.03** | 5.92 | 68.37 | 67.92 |
| 负载工作集（MiB） | **12.20** | 19.28 | 32.22 | 42.92 |

### SOCKS5 UDP

| 指标 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 请求速率（/s） | 31,274.50 | **31,816.15** | 17,808.35 | 29,909.90 |
| 批次 P50（µs） | **248.45** | 249.15 | 435.40 | 260.45 |
| 批次 P95（µs） | 314.05 | **305.85** | 550.80 | 309.80 |
| 批次 P99（µs） | 384.40 | **353.50** | 703.75 | 357.80 |
| 代理 CPU（ms） | **171.50** | 297.00 | 422.00 | 304.50 |
| 负载工作集（MiB） | **11.77** | 19.21 | 31.27 | 36.09 |
| 负载私有提交量（MiB） | **3.38** | 6.31 | 66.82 | 62.28 |

### 复位与重连

| 指标 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 复位中位数（µs） | **41.40** | 47.00 | 44.23 | 59.23 |
| 最慢复位（µs） | 482.90 | **115.50** | 123.10 | 177.10 |
| 重连中位数（µs） | **460.20** | 461.07 | 1,605.40 | 564.45 |
| 最慢重连（µs） | **749.50** | 1,351.60 | 2,198.80 | 1,294.50 |

### Shadowsocks 400 个空闲连接 · AES-128-GCM

| 指标 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 空闲私有提交量（MiB） | **3.91** | 10.65 | 75.65 | 72.90 |
| 空闲工作集（MiB） | **13.20** | 23.96 | 39.38 | 46.94 |
| 空闲线程数 | **10.00** | 21.00 | 21.00 | 24.00 |
| 代理 CPU（ms） | 0.00 | 0.00 | 16.00 | 0.00 |
| 单核占用（%） | 0.00 | 0.00 | 0.20 | 0.00 |
| RTT P50（µs） | **82.20** | 87.60 | 89.55 | 84.55 |
| RTT P95（µs） | **117.35** | 127.50 | 129.55 | 122.60 |
| RTT P99（µs） | **142.05** | 156.45 | 166.40 | 143.05 |

### Shadowsocks 400 个空闲连接 · 2022 BLAKE3 AES-128-GCM

| 指标 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 空闲私有提交量（MiB） | **3.83** | 10.83 | 79.84 | 84.36 |
| 空闲工作集（MiB） | **13.16** | 24.10 | 43.46 | 52.24 |
| 空闲线程数 | **10.00** | 21.00 | 21.00 | 23.00 |
| 代理 CPU（ms） | 0.00 | 0.00 | 23.50 | 0.00 |
| 单核占用（%） | 0.00 | 0.00 | 0.30 | 0.00 |
| RTT P50（µs） | **79.60** | 85.90 | 83.00 | 82.65 |
| RTT P95（µs） | 121.80 | 128.55 | **119.50** | 122.35 |
| RTT P99（µs） | 155.60 | 159.25 | **155.15** | 156.10 |

### 规则执行

| 指标 | Corduit 原生 | Corduit 脚本 | Concord 脚本 | Concord 原生 |
| --- | ---: | ---: | ---: | ---: |
| 建连 P50（µs） | 486.60 | 491.40 | 1,159.25 | 481.75 |
| 建连 P95（µs） | 648.65 | 651.30 | 1,449.85 | 627.75 |
| 建连 P99（µs） | 753.80 | 771.60 | 1,641.60 | 732.90 |
| 负载工作集（MiB） | 11.48 | 11.48 | 19.79 | 18.54 |

### 历史数据 · Windows 拨号改动前后

单地址拨号等待 `ConnectEx` 完成，更新套接字上下文后再交给转发器。规则用例的计时覆盖 SOCKS 协商、出站建连、一次回显和关闭。每轮预热 32 次，测量 256 次建连，另核对一次拒绝。恢复用例每轮检查 32 次复位与重连、8 次半关闭，共回传 16 MiB。前后两个本地构建在不同时间段测量。[拨号实现](../src/common/socket/connect_ex.rs) · [规则用例](../benches/relay/Code/rules.rs) · [恢复用例](../benches/relay/Code/recovery.rs)

| Corduit 指标 | 较早的本地构建 | 上轮构建 |
| --- | ---: | ---: |
| 原生规则建连 P99（µs） | 24,739.05 | 841.45 |
| 脚本规则建连 P99（µs） | 21,074.75 | 707.55 |
| 重连中位数（µs） | 14,308.08 | 490.65 |
| 复用连接上传（MiB/s） | 2,024.95 | 1,462.85 |
| 新建连接下载（MiB/s） | 1,586.90 | 1,827.25 |
| 新建连接八路下载（MiB/s） | 6,311.10 | 4,997.00 |

中间构建的 Windows 半关闭用例曾返回错误 10057。另一次早期新建连接试跑在第三轮等待 sing-box 启动时超时。两次记录均保存在[前次归档](../benches/records/windows-platform-access.zip)的 `diagnostics/`。上轮构建完成入表的全部 112 条样本，并通过 2,048 个立即半关闭的连接检查。[套接字与平台验证](Verification.zh-CN.md)

## Windows 本机 PID 分流构建

尝试把回环队列放大阈值从 128 KiB 提前到 64 KiB，把大块读取阈值从 256 KiB 提前到 128 KiB。六对样本的八路下载中位数从 7,807.00 降至 7,639.80 MiB/s，CPU 从 524.80 降至 512.40 ms/GiB。最终构建采用原有阈值，以下配对和四方对照均使用该设置。

同机重跑 7 组、每组 4 轮，共 112 条有效样本。使用普通本机代理配置，进程查询仅在启用相关规则后触发。比较对象为 Concord 0.1.1+3、mihomo 1.19.36 和 sing-box 1.14.11。受编译进程干扰的整组记录保留在 `diagnostics/`，另行复测。数值为四轮中位数。[实测日志、进程采样和摘要](../benches/records/windows-pid-routing.zip)

| 负载 | Corduit | Concord | mihomo | sing-box |
| --- | ---: | ---: | ---: | ---: |
| 复用 八路下载（MiB/s） | 4,598.30 | 5,754.00 | 5,686.70 | 3,627.25 |
| 复用 进程 CPU（ms/GiB） | 712.80 | 837.60 | 893.60 | 762.40 |
| 复用 负载私有提交量（MiB） | 3.54 | 6.53 | 67.67 | 68.27 |
| 复用 回环 RTT P99（µs） | 138.25 | 110.40 | 101.50 | 161.20 |
| 新建 八路下载（MiB/s） | 4,999.50 | 6,200.25 | 6,123.45 | 2,625.20 |
| 新建 进程 CPU（ms/GiB） | 668.40 | 737.60 | 818.80 | 688.00 |
| 新建 负载私有提交量（MiB） | 3.59 | 6.49 | 68.30 | 67.95 |
| 新建 回环 RTT P99（µs） | 127.10 | 124.55 | 131.85 | 152.20 |
| UDP 请求/秒 | 32,901.15 | 32,407.30 | 22,314.30 | 32,586.80 |
| UDP 批次 P99（µs） | 467.55 | 455.70 | 642.65 | 520.85 |
| 最慢复位（µs） | 510.85 | 108.85 | 91.90 | 126.15 |
| 最慢重连（µs） | 976.70 | 1,102.05 | 1,988.95 | 854.20 |
| AES-128-GCM 空闲私有提交量（MiB） | 3.89 | 10.63 | 75.79 | 72.16 |
| SS2022 空闲私有提交量（MiB） | 3.83 | 10.84 | 79.45 | 84.89 |

原生规则建连 P99 为 Corduit 1,173.70 µs，Concord 2,157.10 µs。配对实验分别使用八轮复用和八轮新建连接。按累计耗时折算，八路下载从 3,339.79 降到 3,022.71 MiB/s，从 4,922.51 降到 4,536.76 MiB/s。对应的进程 CPU 中位数从 1,018.8 降到 968.4 ms/GiB，从 693.6 降到 662.4 ms/GiB。转发队列沿用前一版的参数。

## Windows 管理员权限下的网卡实测

同一台 x64 主机每条路径各测一次。每组同时运行四路持续传输、短 TCP 连接和 DNS，负载持续 15 秒。吞吐按包含收尾在内的总耗时计算，请求数按负载窗口统计。[原始记录](../benches/records/windows-pid-routing.zip)

| 路径 | 传输字节数 | MiB/s | 短 TCP 成功数 | TCP P99（µs） | DNS 成功数 | DNS P99（µs） |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 直连 | 77,275,136,000 | 4,897.67 | 2,742 | 228 | 2,736 | 254 |
| SOCKS5 | 45,296,844,800 | 2,869.76 | 2,629 | 1,491 | 2,564 | 1,737 |
| Wintun | 2,481,913,856 | 155.24 | 2,089 | 6,337 | 2,145 | 5,666 |

三组短 TCP 和 DNS 请求全部成功。TUN 协议栈丢弃了 71 个非单播 UDP 报文，TCP 重传为零。Wintun 的 15 个采样窗口中收发队列溢出、驱动发送环满及驱动发送错误都为零。该路径包含 Windows 网卡和用户态 TCP 栈。[网卡验收用例](../src/netstack/windows_route/adapter/integration.rs)

## 早期普通用户令牌下的回归负载

本轮 15 秒 SOCKS 混合测试使用四路连接，共传输 52,307,623,936 字节。2,678 次短连接和 2,627 次 DNS 查询全部通过，P99 分别是 474 和 684 µs。直连组传输 83,589,791,744 字节。TUN 组申请独立适配器时，Windows 返回错误 5。子进程退出后驱动读到 EOF，退出码为 101。

4 MiB TCP 背压下，反向半关闭耗时 261 µs。UDP 规则轮换覆盖 512 个关联、4,096 个请求，总耗时 651 ms。栈内 DNS 测试向 16,384 个名称发送 65,536 个查询，测得 1,480,983 次/秒。这三项各运行一次。[本轮附加负载](../benches/records/windows-relay-tuning.zip)

## 平台接入阶段的附加负载

15 秒 SOCKS 混合负载通过四路连接传输 54,474,440,704 字节。短连接完成 2,670 次，DNS 查询完成 2,615 次，失败数均为零。两者的 P99 分别为 739 和 1,044 µs。直连对照组传输 85,607,120,896 字节。TUN 组创建适配器时收到 Windows 错误 5，子进程退出，驱动读到 EOF，吞吐数据缺失。

| Corduit 负载 | 本轮观测 |
| --- | --- |
| TCP 背压 | 写入积压 4 MiB 时，反向半关闭耗时 321 µs。 |
| UDP 规则切换 | 512 个关联、4,096 个请求耗时 650 ms，首批 P99 为 6,466 µs。 |
| SolidTCP | 128 条连接、每方向 16 MiB，正常组和注入 8 次丢包组分别耗时 179 和 176 ms。 |
| TUN DNS 夹具 | 16,384 个域名、65,536 次查询，速率 934,914 次/秒，负载私有提交量 5.45 MiB。 |
| 规则提供器 | 300,000 条规则加载耗时 692.51 ms，100,000 次查询耗时 42.42 ms，命中 50,000 次。 |
| 国家数据库 | 每种模式各测 4 次。共享映射后加载时间中位数从 11.533 降至 10.255 ms，峰值工作集中位数从 20.10 降至 12.61 MiB。 |
| WireGuard | 发布构建每方向核对 16 MiB。上传耗时 218.99 ms，下载耗时 153.49 ms。512 次 256 字节 UDP 请求的往返 P99 为 128.4 µs。 |

除表中列出重复次数的项目外，附加负载各执行一次。归档保留所有Sudoku 编解码组合、混合负载、地理库摘要和 TUN 权限失败记录。[负载与进程记录](../benches/records/windows-platform-access.zip) · [DNS 压力](Verification.zh-CN.md#dns-压力与队列预算)

## 复现本轮 TCP 配对

保持同一构建配置，将本轮驱动和紧邻上个版本的驱动分别赋给 `$driver`、`$reference`。两个可执行文件的 SHA-256、轮换顺序和记录在归档 `pairs/` 中。

```powershell
foreach ($mode in @('reused', 'fresh')) {
    $pair = @{
        Driver=$driver; Assets=$assets; TcpBaseline=$reference; TcpPair=$true
        Rounds=8; FreshTransfers=($mode -eq 'fresh'); BuildWaitSeconds=90
        ProcessLog="${mode}-end.csv"; StartProcessLog="${mode}-start.csv"
        ShutdownLog="${mode}-shutdown.csv"
    }
    ./scripts/compare-relay.ps1 @pair | Out-File "${mode}-pair.txt" -Encoding utf8
}
```

## 复现四内核对照

在仓库根目录中使用 PowerShell 7。执行 `cargo bench --locked --bench relay --no-run`，将 Cargo 输出的可执行文件路径赋给 `$driver`，将三个对端的发行包放入 `$assets`。驱动按指定版本核对各可执行文件摘要。每组运行四轮，四个对象轮换启动位置。规则测试对照 Corduit 和 Concord 的原生规则与脚本规则。其余组加入 mihomo 与 sing-box。

```powershell
$ErrorActionPreference = 'Stop'
$common = @{
    Driver = $driver
    Assets = $assets
    Rounds = 4
    ConcordVersion = '0.1.1+3'
    MihomoVersion = '1.19.36'
    SingBoxVersion = '1.14.11'
}
function Run-Trial([string]$name, [hashtable]$options) {
    ./scripts/compare-relay.ps1 @common @options | Out-File "$name.txt" -Encoding utf8
    $rows = @(Select-String -Path "$name.txt" -Pattern '^round=')
    if ($rows.Count -ne 16 -or ($rows.Line -match ' failed=')) {
        throw "Incomplete workload $name"
    }
}
Run-Trial route @{RouteRules=$true}
Run-Trial recovery @{TcpRecovery=$true}
Run-Trial tcp @{}
Run-Trial fresh @{FreshTransfers=$true}
Run-Trial udp @{Socks5Udp=$true; AllUdpPeers=$true}
Run-Trial idle @{ShadowsocksIdle=$true}
Run-Trial ss2022 @{ShadowsocksIdle=$true; ShadowsocksMethod='2022-blake3-aes-128-gcm'}
python -B scripts/summarize_relay.py tcp.txt --four-tcp --rounds 4
python -B scripts/summarize_relay.py fresh.txt --four-tcp --rounds 4
python -B scripts/summarize_relay.py udp.txt --four-udp --rounds 4
python -B scripts/summarize_relay.py recovery.txt --tcp-recovery --rounds 4
python -B scripts/summarize_relay.py idle.txt --shadowsocks-idle --rounds 4
python -B scripts/summarize_relay.py ss2022.txt --shadowsocks-idle --rounds 4
python -B scripts/benchmark_records.py
```

两个归档均包含可重放的规则记录。本轮 `current/route.txt` 补入本机驱动与 Concord 的 SHA-256，并为每行添加 `protocol=route`，原始标准输出保存在 `diagnostics/`。`python -B scripts/benchmark_records.py` 校验各组摘要、轮换次序、载荷、进程样本、退出码和中位数，并输出八路总吞吐。 [本轮记录](../benches/records/windows-relay-tuning.zip) · [平台接入阶段记录](../benches/records/windows-platform-access.zip)

```powershell
Expand-Archive ./benches/records/windows-relay-tuning.zip -DestinationPath target/platform-records
python -B scripts/summarize_relay.py target/platform-records/current/route.txt --route-only --rounds 4
```

## 早期 Windows 配对试验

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

### 配对复测与诊断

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
