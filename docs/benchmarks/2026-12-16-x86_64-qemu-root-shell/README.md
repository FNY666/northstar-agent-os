# 固定 QEMU 根 shell 延迟基线：20 次完整功能场景

2026-12-16 的连续 20 次根 shell 验收全部通过。固定 pc/TCG、`cpu=max`、64 MiB 内存和 16 MiB raw IDE FAT16 镜像下，shell 写入验证阶段的 P50 为 1.572 秒，P95 为 1.584 秒。这个阶段包含键盘编辑、help/list/cat/write、拒绝路径及 CHILD.ELF 调度与退出，不是单独 4 KiB 追加的延迟。完整功能场景的宿主耗时范围为 10.774–11.305 秒，包含 20 次独立构建和其他验收阶段。

测量执行于 ARM64 沙箱，x86_64 guest 使用 QEMU 8.2.2 TCG。`/proc/cpuinfo` 显示 6 个逻辑 CPU，CPU part 为 `0xd0c`。本文件与 [summary.json](summary.json) 对应同一批样本；未并行运行其他 QEMU 场景。宿主没有设置 CPU 隔离或固定亲和性。每个场景仍执行原有的键盘、VGA、冷重启、满盘和兼容性断言，没有把失败的运行替换成重试样本。

## 四个阶段及样本数

| 阶段 | n | P50 秒 | P95 秒 | 阶段范围 |
|---|---:|---:|---:|---|
| QEMU 进程启动到 shell 就绪 | 60 | 0.322477 | 0.331426 | 每次运行 3 个全新进程，包含固件和内核启动；止于首个 QMP 键盘 shell prompt |
| shell 写入与调度验证 | 20 | 1.572002 | 1.584439 | 首个 prompt 之后，到 CHILD.ELF 退出、prompt 返回和 VGA 文本读回校验完成 |
| 冷启动持久化读回 | 20 | 0.101876 | 0.102863 | 第二个全新进程的 prompt 之后，到 `cat PERSIST1.TXT` 精确读回完成 |
| 满盘写入拒绝与空文件读回 | 20 | 0.244393 | 0.276769 | 第三个全新进程的 prompt 之后，到拒绝路径和空文件 cat 完成 |

shell 就绪阶段有 60 个记录，因此不能用它作为 20 个样本的 P95。其余三个阶段各有 20 个记录。前两个阶段包含多个文件系统调用及不相关的控制路径；不能把整段耗时除以簇数当作设备 IOPS。当前尚未测量每次 4 KiB syscall 的独立延迟分布、MB/s 或物理介质吞吐率。

## 时钟和分位数

采集器使用宿主 Python `time.monotonic()` 的墙钟，单位秒。没有使用 guest TSC、估算 CPU 频率、fio、主机页面缓存基准或真实物理硬盘。QEMU 的启动和磁盘模型配置决定了这些数值的适用环境。[3]

分位数采用 nearest-rank：对升序数组取 1-based `ceil(p*N)`，返回对应 order statistic。N=20 时，P50 是第 10 个值，P95 是第 19 个值，最大值是第 20 个值。没有线性插值、warmup 排除、异常值删除或百分位置信区间。第 20 个慢样本仍保留在原始记录中。Criterion 的 warmup/measurement/analysis 流程用于评估这种采样的取舍，但本项目没有新增 criterion 或外部 Rust 依赖。[1]

首个启动阶段从 `Popen` 之前开始。串口文件以 30 ms 间隔读取，因此其就绪记录有对应轮询量化，VGA 读回也计入首阶段。后续阶段从已确认的 prompt 开始，避免把完整启动时间重复计入 shell 操作段。

## 复现和 CI 保存

在 `kernel/northstar-kernel-x86_64` 目录运行：

```sh
NORTHSTAR_LATENCY_SAMPLES=20 \
NORTHSTAR_LATENCY_OUTPUT=/tmp/northstar-qemu-latency-new \
  sh tests/run-qemu-latency-baseline.sh
```

输出目录必须是尚不存在的路径。工具不覆盖已有目录。默认值由包装脚本提供为 20；Python 采集器默认也是 20，允许 1–50。单次完整功能场景有 180 秒时限，内部 QEMU 仍执行各自的超时和断言。只保存成功完成的样本；失败时保留日志并停止。

原生 CI 的功能测试 job 成功后，固定采样 job 连续运行 20 次同一功能场景，上传 `summary.json`、`samples.csv`、每次功能日志和每次 6 条原始计时记录。CI 的 x86_64 runner 与这里 ARM64 TCG 宿主是不同环境，两批数据不能拼接成一个分布。CI 采样仅生成比较基线，不是物理性能或延迟保证。

`summary.json` 记录 guest 参数、QEMU 版本、宿主 Python、kernel revision 和计时方法。这批数据在 kernel `77ad16d541fe93ad47c356f49f2d794551a64c4c` 基础上测得，当时工作树只有计时采集器及文档改动，`kernel_worktree_dirty=true` 保留了这一事实。没有修改 ATA/FAT 内核路径来获得更快结果。原始环境的 CPU 字段是自动解析到的 `processor: 0`，具体 ARM CPU part 以上述 `/proc/cpuinfo` 记录为准。

[samples.csv](samples.csv) 是 20×6=120 条逐次 phase 记录。`run-01.log` 至 `run-20.log` 是完整功能日志，`measurements-01.json` 至 `measurements-20.json` 是对应未聚合计时记录。统计计算基于全部成功记录，没有删除数据。

## 与耐久性及后续比较的关系

这个基线衡量模拟环境中的完整启动与功能路径，不能证明真实 IDE/SATA/SSD 的延迟，也不证明断电安全。FAT 写入仍使用已验收的正文、双 FAT 和目录顺序；目录发布后执行 FLUSH。Linux 对 volatile write-back 与 fsync 的语义讨论用于确认耐久性边界，而不是直接移植 Linux block 层。[2]

下一次比较应固定相同 CPU/内存/镜像/日志配置，保留全部成功样本和阶段划分，分别记录命令计数、shell 段、独立 syscall 段。当前模型中的“4 KiB 追加 4 条写命令、3 次 FLUSH”仍是静态设备命令计数，不能用本表推算真实提速百分比。

## CI 超时修复与验证状态

`d4e28156` 的功能门禁为 29 passed、0 failed，但同提交的独立 benchmark job 在第 2 次采样失败。完整磁盘场景的 create 返回 `DeviceWrite ata=timeout`，发生于目录项写入或原目录项恢复路径。零长度 create 尚未分配正文簇；FAT 满盘拒绝断言没有放宽，也没有重试替代失败样本。

原实现用 1,000,000 次状态轮询作为超时上限。轮询次数不是经过的时间。QEMU 8.2.2 的 IDE 写和 FLUSH 使用宿主异步 AIO，状态在宿主完成回调中更新。TCG 与 CI 宿主负载可以改变同一轮询预算的实际耗时，解释命令没有在预算内完成的观察。[5]

修复加入中断屏蔽期间的 64 位 TSC 截止时间，每个 ATA 状态等待上限为 8,000,000 guest TSC cycles。独立 64,000,000 次轮询上限保留为第二个停止条件。TSC 是 guest 周期预算，QEMU 该配置没有启用 icount，因此它不是物理宿主墙钟截止时间，也不是物理硬盘延迟保证。LBA28、8 扇区范围、单命令锁、400 ns 端口延时和每次成功写入后的 FLUSH 保持原样。

ATA 宿主回归为 11 passed，新增覆盖 64 位回绕、截止时间和轮询上限、设备错误和故障优先级、READY 与 DRQ 区分。修复后完整原生验收为 29 passed、0 failed。临时 ATA 读取 LBA 与操作诊断保留在串口输出，便于区分真实超时与文件系统拒绝。已读取的 QEMU IDE/PIT 源码是故障定位依据；未引入 DMA、异步 IRQ 完成或重试协议。[6][7]

[5]: https://gitlab.com/qemu-project/qemu/-/raw/v8.2.2/hw/ide/core.c "QEMU v8.2.2 IDE core and asynchronous block callbacks"
[6]: https://gitlab.com/qemu-project/qemu/-/raw/v8.2.2/hw/timer/i8254.c "QEMU v8.2.2 PIT latch and mode-3 counter reads"
[7]: https://gitlab.com/qemu-project/qemu/-/raw/v8.2.2/hw/timer/i8254_common.c "QEMU v8.2.2 PIT common device implementation"

## References

[1]: https://bheisler.github.io/criterion.rs/book/analysis.html "Criterion.rs Analysis Process"
[2]: https://docs.kernel.org/block/writeback_cache_control.html "Linux Explicit volatile write back cache control"
[3]: https://www.qemu.org/docs/master/system/introduction.html "QEMU System Emulation Introduction"
[4]: https://www.qemu.org/docs/master/interop/qmp-spec.html "QEMU Machine Protocol specification"
