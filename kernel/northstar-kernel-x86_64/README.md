# Northstar x86_64 CPL3 内核纵切

这是独立 BIOS 启动的 Northstar 自研 OS x86_64 内核目标。QEMU 冷启动后，内核在 CPL0 建立内核级 `OsRoot` principal（ID 1）和 root 控制 task（ID 1），再创建两个不可信用户任务。root 身份属于 Northstar OS 内核，不是 Linux 宿主 root，也不是对现有 Android/Linux 设备的替换或越狱方案。

## 构建与 QEMU 验收

需要 Rust stable、`x86_64-unknown-none`、GNU binutils 和 QEMU x86 系统模拟器：

```sh
rustup target add x86_64-unknown-none
./kernel/northstar-kernel-x86_64/build.sh
./kernel/northstar-kernel-x86_64/run-qemu.sh
```

`run-qemu.sh` 会通过 BIOS floppy 冷启动镜像，并检查串口验收标记和 `isa-debug-exit` 状态。构建产物默认位于 `build/`；可用 `NORTHSTAR_KERNEL_BUILD_DIR=/some/path` 指定隔离的构建目录，用 `QEMU=/path/to/qemu-system-x86_64` 指定 QEMU。

一次成功验收应包含以下证据：两个任务分别以 `CS.RPL=3` 执行；任务 A 对任务 B 的终止系统调用被策略核心拒绝并返回 CPL3；A 对 B 私有虚拟页的写入触发用户 `#PF`，A 被标记 Faulted；B 在自己的地址空间中可写同一虚拟地址并正常退出；调度器至少切换三次，root 最终核对策略审计与任务状态后输出 `NORTHSTAR_CPL3_SCHEDULER_OK`。

## 已实现的硬件路径

- 启动汇编从 32 位保护模式建立初始 1 GiB supervisor-only identity map，再进入 64 位 CPL0。内核安装含 ring0/ring3 段和 TSS 描述符的 GDT、256 项 IDT，以及 CPL3→CPL0 陷入所需的 TSS `RSP0`，并由中断门进入 trap dispatcher。
- 内核将两个固定用户代码镜像分别复制到独立的 4 KiB 代码页；每个任务有自己的 PML4/PDPT/PD/PT 和 ring0 内核栈，加载不同 CR3。两边共享的内核 identity map 仍是 supervisor-only。用户代码页只读，用户栈可写；任务 B 另有一个 A 不映射的私有数据页。若 CPU 支持 NX，用户栈和私有数据页也设为不可执行。
- 内核以 `iretq` 真正进入 CPL3。两个用户任务通过 DPL3 `int 0x80` 门调用限量 ABI：受限报告标记、协作 `YieldSelf`、`ExitSelf`，以及一个用于权限测试、最终交由内核策略核心裁决的 `TerminateTask`。调用方身份来自内核维护的当前任务状态，不读取用户寄存器中的 actor ID。串口端口 I/O 留在 CPL0，用户 `RFLAGS.IOPL=0`，TSS 的越界 I/O bitmap 偏移拒绝用户直接 I/O。
- 用户页故障由 IDT 的 `#PF` 入口接管，读取 CR2 和错误码，再通过核心 `FaultSelf` 只隔离当前任务。CPL0 异常走 fail-stop 路径；串口日志与最终断言会验证真实 CPL、syscall 拒绝、调度切换、私有页隔离及任务结束状态。
- `northstar-kernel-core` 提供固定容量的 task/principal/audit 状态与权限策略。架构入口使用显式 unsafe context 工厂；其安全契约要求身份只能来自受信 scheduler，不得来自用户寄存器。数字 task ID 只是引用，不是 capability。安全 Rust 调用方不能无声伪造这个架构边界。

## 仍未实现

这是一个可实测的硬件隔离子集，不是完整通用操作系统。当前仅单核、两个静态内置用户镜像、固定页表和协作式调度；没有时钟中断抢占、SMP/锁、每任务 FPU/SIMD 上下文保存、通用 ELF/文件加载器、动态物理页分配、进程复制/信号、用户可用文件系统/网络、完整 shell 或持久化审计。现有测试镜像只使用通用整数寄存器。异常/IRQ 路径只有本轮需要的陷入处理；外部硬件 IRQ 未启用，默认向量不等于完整设备中断控制器支持。

因此，这一里程碑能证明 QEMU 中真实 CPL3 执行、内核陷入、每任务页表/栈、策略拒绝和协作式任务切换，但不能外推为生产级 OS、完整通用安全沙箱或针对所有恶意机器码的已审计安全保证。

## 相关实现

- `src/boot_sector.S`：BIOS 软盘加载器，最多读取 120 个 payload 扇区。
- `src/boot.S`：保护模式/长模式启动、GDT、规范化 trap stubs、寄存器保存/恢复及 `iretq`。
- `src/main.rs`：IDT/TSS、页表、架构 syscall ABI、真实任务调度与 QEMU 验收。
- `src/user_tasks.S`：两个随内核打包、之后复制至用户映射的测试任务镜像。
- `linker.ld` / `build.rs`：固定低地址布局并链接启动汇编和用户镜像。
