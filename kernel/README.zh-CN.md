# Northstar 原生内核目录

这里存放独立启动的 Northstar 内核，与 `components/northstar-kernel/` 的 Linux POSIX 监督后端区分。两个组件复用 Northstar 的主体、任务与审计语义，但运行边界不同；Linux namespace 能力不会自动出现在 BIOS 内核中，原生内核也不需要宿主 Linux 内核或容器运行时才能启动。

| 目录 | 形态 | 当前验收 |
| --- | --- | --- |
| `northstar-kernel-core/` | `no_std` 固定容量策略、任务身份与审计核心 | `verify.sh`：编译期 safe-context 反证与 23 项宿主测试 |
| `northstar-kernel-x86_64/` | freestanding Rust、汇编入口、独立 BIOS/QEMU 目标 | 7 组其余 Rust 宿主测试、统一核心验证及 18 个 QEMU 场景 |

`northstar-kernel-x86_64/tests/run-native-suite.sh` 是集成回归入口。工具链由 `northstar-kernel-x86_64/rust-toolchain.toml` 固定，CI 在 x86_64 Ubuntu 上安装 `qemu-system-x86` 后真实冷启动验收。失败场景保留退出码和尾部日志；超时会回收测试进程组，避免遗留 QEMU。

当前里程碑实现 BIOS 多阶段加载、x86_64 ELF64 ET_EXEC、CPL3 用户任务、独立 CR3、PIT 抢占与 idle、x87/SSE 上下文、有限 IPC、E820 有界页框池、按需零页与 16 页 brk、ATA PIO LBA28、FAT16 根目录读写和 VGA/PS2 OS_ROOT shell。没有 ARM64 原生后端、SMP、动态链接、完整 Unix ABI、通用文件系统或生产级崩溃恢复。

快速验收：

```sh
rustup target add x86_64-unknown-none
sh kernel/northstar-kernel-x86_64/build.sh
sh kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
```

详细 ABI、内存布局、验收覆盖与后续顺序见 [原生内核原型架构](../docs/architecture/native-kernel-prototype.zh-CN.md)；QEMU 启动与调试细节见 [x86_64 README](northstar-kernel-x86_64/README.md)。
