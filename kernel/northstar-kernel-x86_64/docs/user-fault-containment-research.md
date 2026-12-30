# Northstar x86-64 CPL3 故障隔离：硬件语义、内核栈与任务回收

## 结论先行

本轮复现中，task 5 的预期用户态 `#PF` 后，task 2 在恢复地址 `0x40000084` 再次发生 PFEC `0x14` 的用户态 instruction-fetch not-present `#PF`，并触发原有最终不变量失败。根因已定位为 **user-fault BIOS 测试为 task 2/3 只分配了一页内核栈，无法容纳调度时的嵌套子任务回收/重建路径**。栈越界与 task 2 页表中的代码 PTE 消失同时出现。

将该测试配置改为给 task 2/3 分配 16 个连续页的内核栈后，完整 `run-user-fault-isolation-qemu.sh` 成功；所有原有 fault、兄弟任务、资源回收、slot 重用、guard-page marker 和顺序断言仍然启用，没有放宽断言。此修正只作用于 `northstar_user_fault_test` 且非 FAT16 的测试配置；其他构建配置保持原值。

## 根因证据与修复

- 一页栈基线运行中，task 2 的 `kernel_stack_top` 为 `0x108000`，因此其分配栈区间为 `[0x107000, 0x108000)`。调度入口采样的 RSP 已到 `0x105b10`，位于分配区间下方 `0x14f0`；此时 PTE 还为 `0x104025`。进入子任务回收及 slot 重建路径后，该 PTE 变成 `0`，task 2 随后在 `0x40000084` 发生额外取指页故障。
- 诊断读取确认两次恢复的 CR3 都是 `0x100000`，所以异常不是仅由切回了错误 CR3 解释；父任务页表帧地址 `0x103000` 的代码叶子 PTE 在故障阶段已不存在。
- 修正配置后，task 2/3 各使用 16 个连续页的测试内核栈。成功运行的调度路径采样到 RSP `0x1149b0`、栈顶 `0x117000`；父任务代码 PTE 保持 `0x104025`，task 5 的 #PF、后续 #GP 和 stack-guard fault 均被隔离，所有原有 sibling continuation 与回收不变量通过。
- 这些证据将失败归因于测试任务内核栈配置不足导致的栈越界，而不是 task 5 的用户页故障本身。临时诊断日志已从源码移除；正式修复是 test-only 连续栈容量配置，并为该构建开放既有连续帧分配器接口。

## x86-64 实现约束

`#PF` 是同步 fault。硬件提供页故障错误码并将故障线性地址写入 `CR2`；PFEC `0x14` 表示 P=0（not-present）、W/R=0（非写访问）、U/S=1（用户访问）、I/D=1（instruction fetch）。错误码描述触发访问的属性；是否隔离为用户任务故障还要结合保存帧的 CPL、当前 task、异常类型、地址空间和资源所有权判断。依据：[Intel SDM Vol. 3A §7.14–7.15](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf)、[AMD64 APM Vol. 2 §8.2.15、§8.4.2](https://docs.amd.com/api/khub/documents/LNBl5evreogi0r25VIFF2g/content)。

硬件异常帧与 OS 自定义 `TrapFrame` 不是同一概念：异常向量决定硬件是否压入错误码；通用寄存器保存、无错误码向量的占位槽、调度器返回帧和 CR3 策略都是软件职责。Northstar 的本地入口和帧布局可见 [`boot.S`](../src/boot.S) 与 [`trap_frame.rs`](../src/trap_frame.rs)。`IRETQ` 依硬件帧恢复控制状态，不会替 OS 选择正确的 task、栈或地址空间。

公开实现展示了不同的 OS 策略，而不是硬件强制规则：Linux x86 页故障路径读取 `CR2`，结合保存寄存器态区分用户与内核 fault，并分别走 MM 修复/重试、用户信号或内核 fixup/oops 路径；其异常表文档展示精确 fault-RIP fixup。[Linux `fault.c`](https://github.com/torvalds/linux/blob/master/arch/x86/mm/fault.c)、[Linux exception-table 文档](https://docs.kernel.org/arch/x86/exception-tables.html)。FreeBSD amd64 的 [`exception.S`](https://cgit.freebsd.org/src/plain/sys/amd64/amd64/exception.S) 明确区分 CPU 压入的状态和软件保存的通用寄存器，并在页故障入口保存 `CR2`。NetBSD amd64 的 [`trap.c`](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/arch/amd64/amd64/trap.c) 结合 `CR2`、错误码和 VM 结果区分可修复 fault、用户信号与内核态恢复/致命路径。

Northstar 的相关生命周期不变量包括：故障帧与任务身份绑定；调度器不再返回 faulting task；活动地址空间切离后才回收其页表/用户帧；内核栈不在仍被使用时释放；mailbox、FPU、页框和 slot 的清理/重用状态一致。单 vCPU 测试不能证明多核 TLB shootdown 或 SMP 安全。

## BIOS/QEMU 验收与边界

[`run-user-fault-isolation-qemu.sh`](../tests/run-user-fault-isolation-qemu.sh) 使用 QEMU 8.2.2、PC machine、TCG、64 MiB、BIOS floppy 启动和默认单 vCPU。修正后 runner 以退出码 0 完成，代表 QEMU 收到成功 debug-exit 状态 33，且脚本所需 marker 按原顺序全部出现：CPL3 `#UD/#PF/#GP` 与 stack-guard fault、task 2/3 继续运行、fault child 回收、帧归零和 slot 重用、最终 isolation invariant。诊断版还观测到修正后父任务 PTE 在故障处理和回收过程中保持映射。

QEMU 官方说明 system emulation 提供虚拟 CPU、内存和设备模型，默认 TCG 是软件模拟：[QEMU system emulation](https://www.qemu.org/docs/master/system/introduction.html)。因此本次结果是上述版本、machine、TCG、启动镜像和单 vCPU 路径内的回归证据；没有覆盖实体 CPU、其他加速器、SMP 竞态、硬件 errata 或任意微架构行为。

## 公开来源

本笔记核对了公开厂商规范、上游内核源代码/文档和仿真器资料；没有访问或声称访问私有仓库、私有邮件/群组或不可访问讨论。

1. **Intel 架构规范** — *Intel 64 and IA-32 Architectures SDM, Vol. 3A*，异常帧、IRET、IST 与页故障：[官方 PDF](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf)。
2. **AMD 架构规范** — *AMD64 Architecture Programmer’s Manual, Vol. 2: System Programming*，公开官方文档 Rev. 3.46（2026-10）：[官方文档](https://docs.amd.com/api/khub/documents/LNBl5evreogi0r25VIFF2g/content)。
3. **Linux 文档与 x86 上游实现** — [Exception Tables 文档](https://docs.kernel.org/arch/x86/exception-tables.html)、[页故障处理 `fault.c`](https://github.com/torvalds/linux/blob/master/arch/x86/mm/fault.c)、[x86-64 异常入口](https://github.com/torvalds/linux/blob/master/arch/x86/entry/entry_64.S)。
4. **FreeBSD amd64 上游实现** — [异常/页故障入口 `exception.S`](https://cgit.freebsd.org/src/plain/sys/amd64/amd64/exception.S)。
5. **NetBSD amd64 上游实现** — [trap 与页故障处理 `trap.c`](https://raw.githubusercontent.com/NetBSD/src/trunk/sys/arch/amd64/amd64/trap.c)。
6. **QEMU 官方系统仿真说明** — [System Emulation Introduction](https://www.qemu.org/docs/master/system/introduction.html)，用于界定 TCG 与虚拟机模型的测试范围。
7. **QEMU x86 TCG 参考实现** — [异常辅助代码 `excp_helper.c`](https://github.com/qemu/qemu/blob/master/target/i386/tcg/excp_helper.c)，用于交叉理解仿真器异常路径，不作为 x86 规范。

参考规范定义硬件契约；Linux、FreeBSD、NetBSD 与 QEMU 源码仅提供可核验的工程实现示例，不证明 Northstar 采用相同策略或覆盖同样的执行范围。
