# CPL3 同步异常任务隔离：#DE 与 #BP

## 结论

本里程碑只把 CPL3 的除零异常 `#DE`（向量 0）和断点异常 `#BP`（向量 3）加入现有任务 Faulted/回收路径；保留 `#UD/#GP/#PF`，其他向量继续 fail-closed。`#DE/#BP` 都不由 CPU 压入 error code，通用 ISR 必须提供合成零槽。#DE 保存的 RIP 指向故障除法指令；#BP 保存的 RIP 指向 `INT3` 之后的继续地址，内核记录原始 RIP，不尝试反向解码。

为了让 CPL3 的 `INT3` 真正进入 #BP handler，只将 IDT 向量 3 的 DPL 设为 3；其他异常门保持 DPL 0，syscall 门仍保持 DPL 3。CPL0 对照测试分别触发 `#DE/#BP/#UD`，必须仍走内核 fail-closed 路径，而不进入用户故障回收。

## 架构依据

- [Intel® 64 and IA-32 Architectures SDM, Volume 3A](https://cdrdv2-public.intel.com/825758/253668-sdm-vol-3a.pdf)：官方异常/中断向量、CPU error-code、64 位异常栈帧和 #BP 调试语义参考。硬件帧形状必须逐向量处理，不能因异常“同步”就推断任何向量均可安全恢复。
- [Linux Kernel Entries (x86-64)](https://docs.kernel.org/arch/x86/entry_64.html)：不同 IDT 入口有不同调用约定；只有部分异常压入 error code，NMI/MCE/DEBUG 等仍需特别策略。
- [Linux `arch/x86/kernel/traps.c`](https://codebrowser.dev/linux/linux/arch/x86/kernel/traps.c.html)：公开上游实现将 `#DE`、`#BP/#DB` 与其他异常分别处理，并区分用户态与内核态；这是工程参考，不是 Northstar 必须复制的策略。
- [Linux Machine check 文档](https://www.kernel.org/doc/Documentation/x86/x86_64/machinecheck)：机器检查常不可恢复，恢复策略须考虑 CPU 状态及持锁/调度风险，因此本里程碑不把 `#MC` 并入普通用户 fault 回收。
- [AMD64 Architecture Programmer’s Manual, Vol. 2](https://docs.amd.com/v/u/en-US/24593_3.46_APM_Vol2)：AMD 官方交叉参考入口；其网页正文为动态加载，本轮未据此声称核实逐向量细节。

公开资料限定：只引用可访问公开规范、官方文档和上游实现；没有访问或声称访问私有仓库、邮件列表或不可访问社群。

## 实现边界与风险

`#DE` 用显式除零指令构造，验证 saved RIP 正好指向除法指令。`#BP` 用 `INT3` 构造，验证 saved RIP 正好等于断点后的标签。错误码必须是合成 0；CR2 对这两种异常不读取、记录为 0。每个异常只 fault 当前 CPL3 task，现有 sibling 应继续运行，mailbox、用户帧、内核栈和任务槽清理/复用必须保持不变量。

#BP 作为致命用户任务异常意味着应用内嵌 `INT3` 会终止该任务；当前内核没有调试器或信号递送机制。`#DB` 可能由单步或硬件断点触发，状态管理不同，因此不纳入。传统 `INTO` 在 64 位模式不可用，软件 `INT 4` 也不等价于 `#OF`。NMI、MCE、#DF、FPU/SIMD、#AC、CET/虚拟化相关向量保持原策略。

QEMU TCG 的 BIOS 测试只能证明被测模拟 CPU/镜像配置中的异常入口、帧形状和任务回收路径；不能证明所有 Intel/AMD 实体 CPU、其他虚拟化配置或硬件 errata。

## 实测验证

- CPL3 runner 验证六个 child：`#UD/#PF/#GP`、stack-guard `#PF`、`#DE` 和 `#BP`；六个 fault 全部被隔离、资源回收并复用任务槽，两个 sibling 均继续执行。`#DE` saved RIP 精确等于 `divl` 指令地址，`#BP` saved RIP 精确等于 `INT3` 后续地址；两者的 RIP 在 fault record、reap 和保存帧中保持一致。stack guard 仍满足 `present_absent_present`。runner 退出码为 0。
- CPL0 `#UD/#DE/#BP` fail-closed 负向测试通过；异常不进入 CPL3 fault/reap 路径。
- NMI QMP 注入通过：向量 2、IST2 帧、IF=0、寄存器/RSP 返回状态正确且 RSP0 不变。
- QEMU HMP machine-check 合成注入通过：向量 18、IST3 56-byte 帧、合成 error=0、MCG/MC0 状态、CR4.MCE 与 RSP0 检查通过。它验证虚拟注入路径，不代表实体硬件 MCA/ECC。
- #DF IST 测试通过：错误码/向量和独立 4 KiB IST 栈位置断言通过。
- W^X、SMEP、SMAP 回归全部通过，含精确权限故障、正向控制及特性隐藏回退。
- BIOS 多阶段启动、OS_ROOT shell、FAT16 `INIT.ELF` / `CHILD.ELF` CPL3 启动回收，以及 CRC 损坏/截断镜像 fail-closed 测试通过。
- Host trap-frame 测试 6/6、`northstar-kernel-core` 测试 26/26 通过；`cargo fmt --check`、`git diff --check` 和相关 runner 的 `sh -n` 均通过。

## BIOS 布局与验证边界

在基线 `f07b3cbfb95e1cecce92cb1f3bc46ce2b28f1fa6` 上以 `NORTHSTAR_USER_FAULT_TEST=1` 和正式 BIOS 优化参数构建，已复现链接器错误：`kernel image/BSS overlaps the boot stack or user ELF staging/load buffer`。基线的 NMI 专项构建也复现同一断言。引导器把 staged user ELF 放在物理 `0x80000`，因此不能单纯放宽 `linker.ld` 的 `__kernel_end` 断言或移动缓冲区。

CPL3 user-fault、CPL0 exception、NMI、MCE、#DF、W^X、SMEP 和 SMAP 这些隔离 CPU 行为的测试 profile 通过 test-only cfg 跳过无关 e1000 发现/初始化与 IRQ 接线；未降低 BIOS 链接边界、未跳过目标异常/权限断言。生产启动和网络测试仍走原 e1000 路径。

验证证据只覆盖 BIOS + QEMU TCG 的当前配置。它不代表对真实硬件 MCA、所有 Intel/AMD CPU、其他虚拟机监控器或 errata 的验证。
