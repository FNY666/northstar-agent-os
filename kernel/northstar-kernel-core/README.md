# Northstar Kernel Control Core

这是 Northstar 自研 OS 的 `no_std` 内核控制面核心。它以固定容量表实现内建 OS root principal、task 生命周期策略、显式 actor/target 审计记录，以及容量耗尽时的 fail-closed 行为；x86_64 架构 crate 会在真实 trap 入口调用它。

## 真实内核纵切中的责任

- `Kernel::boot()` 在内核中建立 ID 为 1 的 `OsRoot` principal 与 root 控制 task。这个身份属于 Northstar 自己的 OS，不读取或改变 Linux UID/POSIX 权限，也不等同于 AgentOS 应用层 principal。
- root 创建的 task 具有独立 principal、task class、父 task 与 `job_id`、`run_id`、`session_id` 关联字段；这些关联号不构成权限凭据。
- 架构 trap adapter 从内核 scheduler 当前 task 状态派生 syscall actor；用户态不能在 syscall 参数中选择 actor。架构使用的 `SyscallContext::from_arch_current_task` 是显式 unsafe 接口，安全契约要求传入的 ID 必须来自受信 scheduler，而不能来自用户寄存器。该接口只应由受信内核架构代码调用。
- 不可信 skill 可受限地检查自身、协作 yield、退出或报告自身故障；不能创建/启动/查看/终止其他 task。root 控制 task 能创建并启动任务。task ID 是被策略检查的引用，不是 capability。
- task 的成功/拒绝会记录 actor、target、操作和结果；审计表耗尽时 fail closed。`Ready → Running → Ready` 的 `YieldSelf` 转换供单核协作式调度使用，退出和用户故障分别进入 `Exited` 与 `Faulted`。

## 核心边界

这个 crate 只负责固定容量策略与审计，不创建页表、IDT/TSS、用户栈或硬件上下文，也不单独证明 CPL3 隔离。真实硬件边界、受限 syscall ABI 和任务换页表/栈由 `northstar-kernel-x86_64` 实现并通过 QEMU 冷启动验证。x86_64 纵切已实现 ELF64 加载、每任务页表、E820 有界物理帧池、PIT 抢占、受限 IPC、ATA/FAT16 文件 ABI 和 OS_ROOT shell；仍是单核 BIOS/QEMU 原型，没有 ARM64 原生后端、SMP、通用可扩展进程表或生产级文件系统。内核路径见 [架构说明](../../docs/architecture/native-kernel-prototype.zh-CN.md)。

## 独立验证

在此目录运行：

```sh
./verify.sh
```

脚本使用本机 `rustc` 编译无标准库 library，确认外部 safe Rust 不能构造内部 syscall context，然后运行内嵌单元测试。该策略测试不替代 x86_64 QEMU 硬件验收；后者通过 `kernel/northstar-kernel-x86_64/run-qemu.sh` 执行。
