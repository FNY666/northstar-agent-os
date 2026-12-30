# Northstar x86-64 双重故障 IST：公开研究与设计依据

## 结论

Northstar 已有加载的 64-bit TSS 和按 task 更新的 `RSP0`，但之前没有配置 IST。`RSP0` 用于 CPL3→CPL0 等特权级切换；当内核已在 CPL0、普通异常又需要向一个已损坏或耗尽的当前栈压入异常帧时，`RSP0` 并不是额外的紧急栈。

本轮选择的最小原生可靠性改进，是给 IDT vector 8（#DF）配置独立 TSS IST1 栈：单核内核静态分配一页、页对齐的 4 KiB 栈，把栈顶写入 64-bit TSS 的 IST1 槽，并只把 #DF 门的 IST 字段设为 1。原有 `RSP0` 与普通门保持不变；e1000 测试专用 IDT 也复制保留 #DF 门。

IST 提高的是**双重故障入口**抵达 handler 的机会，不是从 #DF 恢复内核。当前 #DF 仍 fail-stop；没有为 NMI/MCE 配置独立 IST，没有 SMP/per-CPU TSS/栈方案，也没有栈 guard page。硬件不会替 OS 分配、映射、保护或验证 IST 指针。同一 IST 的嵌套事件也可能从相同栈顶覆盖已有帧。因此这项改动作为受界限的应急诊断/停止路径，不作为生产级恢复或防止任意栈损坏的保证。

## 规范与异常入口语义

x86-64 TSS 提供独立于 `RSP0–RSP2` 的最多七个 64-bit IST 指针。IDT 门的 3-bit IST 字段为 0 时使用通常的栈选择；非零值从当前 TSS 取对应 IST 栈顶，并在保存异常帧前切换 `RSP`。因此 IST 与 CPL 特权切换及 `RSP0` 是两种不同机制。64-bit 异常帧包含处理器保存的控制状态；#DF 的硬件 error code 为 0，但该值不说明原始故障原因。#DF 是某些异常组合不能串行处理时产生的 abort，并非“handler 内任何异常”的统称。若 #DF 交付过程再次出错，处理器/仿真器可能进入 shutdown 或 triple-fault reset。

Intel 官方 SDM 的相关章节覆盖 IA-32e stack switching、IST 与 vector 8；AMD APM Rev. 3.46 的 §8.9.3、§8.9.4、§8.2.9 对 64-bit 异常帧、IST 选择、#DF/error code 与交付失败有更直接的文本交叉核对。Intel 官方 PDF 的本次提取主要暴露目录/章节信息，AMD 官方页面则为动态文档入口；AMD PDF 文本从公开镜像核读，故实现时仍应以厂商规范原文为准，而非仅凭二手提取。

## 上游实现与工程实践

- Linux x86-64 的 IDT 为 #DF 使用 IST gate；CPU 初始化代码给每个 CPU 的 TSS 配置专用 DF 栈，异常入口和处理函数将它作为诊断/panic 路径。FreeBSD amd64 的 IDT 路径也为 #DF 指向独立 per-CPU IST；其 NMI、MCE、debug 有不同的 IST 分配。NetBSD amd64 同样为 #DF、NMI、debug 分配栈，但其所查 native 配置没有给 MCE 配置非零 IST。三个内核表明 #DF IST 是常见工程模式，具体事件分配仍是各 OS 的策略，而非统一要求。
- Linux 官方 VMAP_STACK 文档把 guard page 视为检测内核栈溢出的手段，并明确说明 x86 在 double-fault stack 上处理指示内核栈溢出的 page fault。guard page 检测与 IST 应急入口互补：检测到溢出后，handler 仍必须有剩余栈空间；这并不意味着能安全恢复。
- QEMU TCG 的异常实现可在可控 VM 中重复检查嵌套异常与 #DF 路径，但这是 QEMU 建模的 CPU/分页行为，不是实体芯片或特定 BIOS 的证明。软件 `INT 8` 不能替代由异常交付故障真实产生 #DF 的测试。
- 公开 OSDev 社区的内核栈溢出讨论指出，guard-page fault 的异常帧若仍无法压入当前栈会继续升级；其早期讨论建议 task gate，反映的是当时的工程方案，不直接作为现代 long-mode IST 规范。Philipp Oppermann 的 Rust OS 教程说明了使用 IST 切换到单独 #DF 栈的教育性路径；它是第一版旧教程，不能取代规范，教程中“防止 triple fault”的概括也不应理解为 IST 栈自身故障时仍安全。

## 学术研究的相关性

检索到的 2014 年论文 *Toward preventing stack overflow using kernel properties* 研究由内核在程序启动时注入轻量代码、监控栈使用并检测溢出。它讨论的是软件栈使用监控，不是 x86-64 TSS/IDT 的 IST 配置，所以只作为相邻的栈溢出防护背景，不作为本次设计依据。对于这一项窄范围的硬件入口变更，厂商架构手册与成熟内核的公开实现比相邻论文更直接。

## 实现与验证判据

本实现将 `DOUBLE_FAULT_STACK` 设为 `repr(C, align(4096))` 的 4 KiB 静态对象，把栈顶写到 TSS 偏移 36（IST1），并在 vector 8 的门写入 IST=1。新增的 `NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST` 构建开关与其他 runtime test 互斥；测试专用汇编将 `RSP` 设为非规范地址，再加载无效 DS selector，令 #GP 交付时的栈访问失败，在 QEMU TCG guest 中由异常交付机制产生 #DF（不是软件 `int 8`）。

`tests/run-kernel-double-fault-qemu.sh` 从 BIOS floppy 以 QEMU TCG 冷启动，要求启动标记、故障注入标记和 `NORTHSTAR_DOUBLE_FAULT_IST_OK vector=8 error=0 frame_on_ist=1 bytes=4096` 按顺序出现；异常分派还核对整个归一化 `TrapFrame` 区间位于该 4 KiB IST 栈内，失败或跑到通用 kernel exception/panic 路径都会令测试失败。本轮该断言已通过。此用例验证的是 #DF 帧的落点，不测量生产 fail-stop handler 的最坏调用深度，也不证明 4 KiB 对未来复杂诊断足够；如扩大 handler，须另做栈深度/保护页设计和验证。

本轮回归已通过：CPL0 #UD fail-stop；SMAP 开启/隐藏及 usercopy fault fixup；默认 OS_ROOT BIOS shell 全套回归；e1000 absent、双节点收发与 link-down timeout 三种 QEMU 场景；kernel-core Host tests 25/25。构建验证确认 `NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST=2` 被拒，且与 `NORTHSTAR_KERNEL_EXCEPTION_TEST=1` 同时启用被拒；`cargo fmt --check`、两个 shell 脚本的 `sh -n` 与 `git diff --check` 均通过。QEMU TCG BIOS 测试不等于实体硬件/固件验收。

## 公开来源

### 规范、厂商文档与内核文档

- Intel，《Intel 64 and IA-32 Architectures Software Developer’s Manual, Vol. 3A: System Programming Guide, Part 1》，IA-32e stack switching、Interrupt Stack Table、Interrupt 8—Double Fault 相关章节：[Intel 官方 PDF](https://cdrdv2-public.intel.com/835754/253668-sdm-vol-3a.pdf)。
- AMD，《AMD64 Architecture Programmer’s Manual, Volume 2: System Programming》，24593 Rev. 3.46（2026-10-28），§8.9.3–8.9.4、§8.2.9：[AMD 官方版本页](https://docs.amd.com/v/u/en-US/24593_3.46_APM_Vol2)；[公开 PDF 文本镜像](https://kib.kiev.ua/x86docs/AMD/AMD64/24593_APM_v2-r3.46.pdf)。
- Linux 内核文档，[Kernel Stacks (x86-64)](https://www.kernel.org/doc/html/latest/arch/x86/kernel-stacks.html)；[Virtually Mapped Kernel Stack Support](https://docs.kernel.org/mm/vmalloced-kernel-stacks.html)。
- QEMU 官方文档：[TCG translator/emulator](https://www.qemu.org/docs/master/devel/tcg.html)、[system emulation](https://www.qemu.org/docs/master/about/emulation.html)。

### 开源内核与仿真实现

- Linux upstream：[x86 IDT](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/idt.c)、[TSS/IST per-CPU 初始化](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/cpu/common.c)、[#DF 入口汇编](https://github.com/torvalds/linux/blob/master/arch/x86/entry/entry_64.S)、[#DF handler](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/traps.c)。
- FreeBSD：[amd64 TSS/IST 初始化](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/machdep.c)、[异常入口](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/exception.S)、[trap handler](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/trap.c)。
- NetBSD：[amd64 TSS/IDT 初始化](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/machdep.c)、[trap handler](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/trap.c)。
- QEMU upstream：[x86 TCG nested exception 与 #DF 分类](https://github.com/qemu/qemu/blob/master/target/i386/tcg/excp_helper.c)。

### 公开社区与相邻研究

- OSDev.org，[Handling kernel stack overflow](https://f.osdev.org/viewtopic.php?t=23661)，公开工程讨论；其中 task-gate 建议是早期讨论语境，不照搬为本实现。
- Philipp Oppermann，[Double Faults (Writing an OS in Rust, first edition)](https://os.phil-opp.com/double-faults/)，教育性 walkthrough，已停止更新。
- [Toward preventing stack overflow using kernel properties](https://store.computer.org/csdl/proceedings-article/icsoft-ea/2014/07293885/12OmNASILVL)，IEEE Computer Society Digital Library 的摘要页；该论文关注运行时栈监控而非 IST。

本次依据公开规范、官方文档、开源仓库、公开论文摘要和可访问社区页面；未搜索私人或不可访问群组。
