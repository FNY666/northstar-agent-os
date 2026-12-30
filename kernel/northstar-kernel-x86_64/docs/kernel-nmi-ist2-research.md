# Northstar x86-64 NMI IST2：研究、实现与验证

## 结论

在既有 #DF 专用 IST1 的基础上，本轮为 x86-64 NMI vector 2 配置独立 TSS IST2 和一页、页对齐的专用栈。NMI 不受 `RFLAGS.IF` 屏蔽，可能在普通内核栈状态不适合继续压帧时到达；IST2 为它提供独立入口栈，不依赖 `RSP0`，也不覆盖 #DF 的 IST1。

首期入口刻意保持极短：`src/boot.S:isr_2` 不修改通用寄存器、不调整栈、不调用 Rust 通用 trap 分派；仅保存硬件帧起始 `RSP`、用一条硬件原子 `lock incq` 更新计数，然后 `iretq`。这些行为用于可验证的最小返回路径，不构成一般 NMI handler、故障恢复或嵌套处理框架。

## 架构依据与设计选择

x86-64 IDT gate 的 IST 字段是 1 起始索引：vector 2 的门设 `IST=2` 时，CPU 使用当前 TSS 的第二个 IST 指针（通常对应零基数组 `ist[1]`）。本仓库把 IST2 栈顶写入 64-bit TSS 偏移 44；已有 #DF IST1 位于偏移 36，`RSP0` 保持原值。NMI 不带硬件 error code；经 IST 切栈后，返回帧应含 `RIP/CS/RFLAGS/旧 RSP/SS` 共 5 个 qword（40 字节），由 `iretq` 返回。

IDT[2] 使用 present、DPL 0 的 64-bit interrupt gate（属性 `0x8e`），与 #DF IST1 门分开。NMI 入口不走普通 Rust trap 分派，减少受打断栈、通用分派和编译器 ABI 对入口的影响。NMI handler 中的 `lock incq` 是单条硬件原子计数指令，不是获取软件自旋锁；当前内核和测试限定单 vCPU。

公开资料显示，Linux、FreeBSD 与 NetBSD 都为 NMI 配置专用 TSS/IST 入口，但具体 IST 编号、每 CPU 状态、嵌套处理和返回路径各不相同。Linux 的入口还处理复杂的嵌套/IRET 窗口；本实现不照搬其平台相关机制。ACPI MADT 描述平台/APIC 的 NMI 路由，不负责分配内核 IST 栈、TSS 或 IDT gate；UEFI/BIOS 交接也不替 Northstar 建立可依赖的 NMI handler。

## 实现与 BIOS/QEMU 测试

实现包括：

- TSS IST2 指向独立、静态、4 KiB 对齐的 NMI 栈；启动安装路径在 IDT 中只给 vector 2 配置 `IST=2`，保留 #DF `IST=1` 和 `RSP0`。
- `NORTHSTAR_KERNEL_NMI_TEST` 独立构建开关，验证值域，并由 build script 阻止与其他 runtime-test 配置并用。
- `tests/run-kernel-nmi-qemu.sh` 与 `tests/kernel_nmi_qemu.py`：经 PC BIOS 启动镜像，在 QEMU 单 vCPU TCG guest 完成初始化后，通过 QMP `inject-nmi` 注入 NMI；不是软件 `int 2`。

在 QEMU 8.2.2（Debian build）、`pc,accel=tcg`、`-cpu max`、单 vCPU、64 MiB 的配置下，NMI BIOS/QMP runner 连续通过三次（首次通过及两次重复）。guest 断言检查 IDT vector 2 handler/selector/属性/IST、TSS IST1/IST2 与栈不重叠、IST2 canary、硬件帧完整落在 IST2、`RIP/CS/SS/IF/旧 RSP`、IF=0 下实际交付、`RBX/R12/RSP` 恢复、NMI 计数恰为 1、`RSP0` 未改变及最终 debug-exit。成功证据：

```text
NORTHSTAR_NMI_IST_OK vector=2 ist=2 frame_on_ist2=1 hardware_error_code=none if=0 registers_restored=1 count=1 bytes=40 rsp0_unchanged=1
```

本轮其余回归通过：真实异常交付的 BIOS/QEMU #DF IST 测试；CPL0 #UD fail-stop；SMAP/usercopy；e1000 absent、双节点收发与 link-down timeout；OS_ROOT BIOS shell；trap-frame host tests；kernel-core host tests（25/25）。`NORTHSTAR_KERNEL_NMI_TEST` 非法值和与 #DF runtime-test 并用均按预期被拒；`cargo fmt --check`、shell/Python 语法和 `git diff --check` 通过。

额外复跑 `tests/run-user-fault-isolation-qemu.sh` 时，guest 在最后报告 `NORTHSTAR_KERNEL_FAIL user_fault_final_invariant_check`。同一测试在本分支父提交 `3c4c59f4fec4c7b19f8278bbae89f6d692280f38` 的干净临时工作树中也以相同标记失败，因此不将其记作本次 NMI 变更的成功回归或归因于本次改动；这是当前已知的独立基线失败。

## 限制

- 当前验证只覆盖 QEMU TCG 单 vCPU 与一次串行的 QMP NMI；不覆盖实体 CPU、主板/芯片组物理 NMI 来源、其他 BIOS/UEFI、KVM、多核广播注入或型号特定 errata。
- 同一 IST 栈不会自动提供嵌套栈。NMI 中的 fault/IRET 可能重新开放 NMI；本实现没有嵌套深度管理、每 CPU 栈或 SMP 语义，不宣称任意嵌套安全。
- 4 KiB 静态 IST 栈有 canary 检查，但没有不可映射 guard page；不能据此推断普通内核栈溢出可检测或安全恢复。
- 此能力只验证 NMI 入口和受控上下文返回，不处理 MCE、NMI 来源诊断、故障恢复、调度或 NMI storm 可用性。

## 公开来源

- Intel，《Intel® 64 and IA-32 Architectures Software Developer’s Manual, Volume 3A: System Programming Guide, Part 1》： [官方 PDF](https://cdrdv2-public.intel.com/835754/253668-sdm-vol-3a.pdf)。
- AMD，《AMD64 Architecture Programmer’s Manual, Volume 2: System Programming, Rev. 3.46》： [AMD 官方文档入口](https://docs.amd.com/api/khub/documents/LNBl5evreogi0r25VIFF2g/content)。
- Linux 内核文档，《Kernel Stacks》： [x86 栈/IST 说明](https://docs.kernel.org/arch/x86/kernel-stacks.html)；上游实现：[IDT](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/idt.c)、[x86-64 entry](https://github.com/torvalds/linux/blob/master/arch/x86/entry/entry_64.S)、[NMI handling](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/nmi.c)。
- FreeBSD amd64：[TSS/IST 初始化](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/machdep.c)、[异常入口](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/exception.S)。NetBSD amd64：[TSS/IDT 初始化](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/machdep.c)。
- QEMU：[QMP Reference Manual](https://qemu-project.gitlab.io/qemu/interop/qemu-qmp-ref.html)、[QAPI `inject-nmi` 定义](https://raw.githubusercontent.com/qemu/qemu/master/qapi/machine.json)、[system emulation 概述](https://www.qemu.org/docs/master/system/introduction.html)、[Python functional testing](https://www.qemu.org/docs/master/devel/testing/functional.html)。
- UEFI Forum：[UEFI 2.11 Overview](https://uefi.org/specs/UEFI/2.11/02_Overview.html)、[Boot Services](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html)；[ACPI 6.6 MADT](https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html)。

以上采用公开可访问的架构规范、官方文档和开源项目资料；不声称访问或检索了私有、不可访问的社区内容。
