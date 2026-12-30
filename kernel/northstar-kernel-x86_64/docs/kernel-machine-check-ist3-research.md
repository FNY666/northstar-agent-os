# Northstar x86-64 #MC IST3：公开研究与实现依据

## 结论

为 x86-64 Machine-Check Exception（#MC，vector 18）配置独立 TSS IST3，是 Northstar 当前单核 IDT 内核的合适最小增量。架构不会自动给 #MC 切到安全栈；OS 必须为 IDT[18]显式设置非零 IST。独立栈只提高入口时不依赖被打断的普通栈的机会，不提供错误恢复、重入或物理硬件故障检测保证。

实现选择保守 fail-stop：为 IST3 分配独立 4 KiB 对齐栈，按无硬件 error code 的方式建立入口；异常处理不返回、不尝试恢复。启动代码先清除可能由固件遗留的 CR4.MCE，等 TSS、IDT、IST 和 MCA 控制寄存器准备完成后，再按 CPUID 能力启用 MCE。QEMU HMP `mce` 可在 TCG guest 中生成可核验的合成 MCA/#MC 交付，适合作为 BIOS/QEMU 端到端测试；它不等同于实体 CPU 检测到真实硬件错误。

## 架构语义与栈帧

Intel SDM 与 AMD64 APM 都说明：真实 #MC 不压入异常 error code；诊断状态通过 MCA MSR 提供。64 位模式使用 IST 时，处理器先从当前 TSS 指定的 IST 栈顶建立入口帧，同时保存原 RIP、CS、RFLAGS、RSP、SS。Northstar 的统一异常 ABI 需要一个错误槽，因此 #MC stub 只由软件合成零值，不能把 MCA bank 状态误当栈帧 error code。

AMD 手册将 #MC 描述为 abort，但并非每个处理器都必须支持相同 MCA 机制；应先检查 CPUID.1:EDX[MCE] 与 [MCA]，读取 MCG_CAP，再只访问实际实现的 banks。MCG_STATUS 的 RIPV/EIPV/MCIP 以及 bank 状态是诊断和恢复决策输入，保存的 RIP 本身不证明可以安全继续。MCIP 未清除时又发生机器检查可能导致 shutdown。Northstar 本增量不做恢复，也不返回注入点。

IDT 的 IST 字段不是 #MC 专属硬件属性，而是 OS 选择。Linux 与 FreeBSD 在传统 IDT 路径为 #MC 配置专用 IST；本次查阅的 NetBSD native amd64 路径则将 #MC 留在普通 IST=0 的 fatal trap 路径。这是内核实现策略差异，不是架构矛盾。FreeBSD IDT 路径也采用 IST3 作为 #MC 栈；编号是实现选择，不能作为跨内核规范。

## 实现边界与验证设计

- TSS IST1 继续给 #DF，IST2 继续给 NMI；IST3 只给 vector 18。静态栈各自页对齐、独立，不改变 RSP0。现有 TSS 大小 104 字节，IST3 的 64 位槽位偏移为 52。
- 在清除固件遗留 MCE 后，只有在 #MC gate、独立入口与 TSS 已装好后才启用 CR4.MCE。若 CPUID 报告 MCA，则按 MCG_CAP 的 bank 数设置可用控制位；不清除现存 bank 状态，也不伪造恢复语义。
- #MC 入口采用独立的 fail-stop 路径，不经过通用 trap/FPU 保存和常规任务调度；生产路径不 IRET。受控测试模式用同一入口帧验证 vector、合成零 error 槽、帧落点、被中断 RIP/CS/RFLAGS/RSP/SS、MCA 状态、CR4.MCE、RSP0 不变以及 IST 栈 canary，然后通过 QEMU debug-exit 结束测试。
- QEMU 的 UC 注入必须满足该实例的 MCG_CTL（若存在）与目标 MCi_CTL 全 1、CR4.MCE 已置位、bank 有效且没有正在处理的 MCE。测试通过 QMP `human-monitor-command` 调 HMP `mce`，不是 `int $18`。`status=0xa000000000000000` 实际包含 MCI_STATUS.VAL（bit 63）和 UC（bit 61）；它不设置 EN（bit 60）。`mcgstatus=0x5` 包含 RIPV（bit 0）与 MCIP（bit 2）。
- QMP 的 `human-monitor-command` 是 HMP 的转发入口，QEMU 文档将其描述为过渡性接口，依赖构建包含 HMP。测试依赖本机 QEMU 8.2.2 Debian/TCG 配置；QEMU 版本、CPU 模型、HMP 构建选项或 bank 控制状态不同都会影响注入。

## 限制

1. QEMU TCG 证明的是虚拟 CPU 的合成 MCA 状态与 #MC 交付路径，不证明实体 CPU、主板/芯片组、ECC/缓存/总线错误检测、真实 syndrome/bank 拓扑或硬件恢复能力。
2. 当前配置是 BIOS 启动、QEMU `pc,accel=tcg`、`-cpu max`、单 vCPU；不覆盖物理 BIOS/UEFI、KVM/其他 accelerator、多核广播、SMP 同步或具体 CPU errata。
3. 4 KiB 静态 IST3 没有 guard page，且 IST 不是自动可重入栈。机器检查时处理器状态或内存本身也可能已损坏；单独 IST 不能保证 handler 一定安全执行。
4. 生产路径保持 fail-stop，不读取或清除 MCA 状态、不恢复，也不返回。若后续要增加持久化 crash record、银行解码或恢复，需依据目标厂商/型号实现单独设计和验证。

## 公开来源

### 架构与厂商资料

- Intel，《Intel® 64 and IA-32 Architectures Software Developer’s Manual》： [Vol. 3A（2024 standalone PDF）](https://cdrdv2-public.intel.com/825758/253668-sdm-vol-3a.pdf)、[Vol. 3B（MCA 章节）](https://cdrdv2-public.intel.com/671427/253669-sdm-vol-3b.pdf)、[较新版 Vol. 3A（章节重编号）](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf)、[SDM 官方索引](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html)。本次核对 #MC abort 语义、无错误码、IDT/IST 栈切换及 MCIP/RIPV/EIPV 约束；不同版次的章节/页码有重排。
- AMD，《AMD64 Architecture Programmer’s Manual, Volume 2: System Programming, 24593 Rev. 3.46》： [官方版本页](https://docs.amd.com/v/u/en-US/24593_3.46_APM_Vol2)、[官方 PDF](https://docs.amd.com/api/khub/documents/LNBl5evreogi0r25VIFF2g/content)。重点为 §8.2.18、§8.9.3–8.9.4、§9.2、§9.3.1.2、§9.5.2。

### Linux 与 BSD 上游实现

- Linux 官方文档：[Kernel Stacks](https://docs.kernel.org/arch/x86/kernel-stacks.html)、[Machine Check](https://docs.kernel.org/arch/x86/x86_64/machinecheck.html)、[FRED](https://docs.kernel.org/arch/x86/x86_64/fred.html)；上游源码：[IDT](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/idt.c)、[TSS/IST 初始化](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/cpu/common.c)、[入口汇编](https://github.com/torvalds/linux/blob/master/arch/x86/entry/entry_64.S)、[MCE handler](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/cpu/mce/core.c)、[severity 策略](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/cpu/mce/severity.c)。Linux IDT 模式中 #MC 使用专用 MCE IST；FRED 使用不同事件栈机制。
- FreeBSD：[amd64 TSS/IST 初始化](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/machdep.c)、[异常入口](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/exception.S)、[MCA handler](https://github.com/freebsd/freebsd-src/blob/main/sys/x86/x86/mca.c)。传统 IDT 路径为 #MC 配置 IST3，并有专用 MCA handler。
- NetBSD：[amd64 TSS/IDT 初始化](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/machdep.c)、[#MC 汇编入口](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/amd64_trap.S)、[trap handler](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/trap.c)。本次查阅的 native amd64 路径没有给 #MC 指派非零 IST，最终进入 fatal/debugger/panic 路径。

### QEMU 注入与公开接口

- [QEMU 官方 Monitor 文档](https://qemu-project.gitlab.io/qemu/system/monitor.html)、[HMP 命令表](https://raw.githubusercontent.com/qemu/qemu/master/hmp-commands.hx)、[x86 注入实现](https://raw.githubusercontent.com/qemu/qemu/master/target/i386/helper.c)、[HMP 转发实现](https://raw.githubusercontent.com/qemu/qemu/master/target/i386/monitor.c)、[MCA 位定义](https://raw.githubusercontent.com/qemu/qemu/master/target/i386/cpu.h)、[TCG CPU 特性](https://raw.githubusercontent.com/qemu/qemu/master/target/i386/cpu.c)。上游 HMP 语法为 `mce [-b] cpu bank status mcgstatus addr misc`；UC 注入会检查 MCG_CTL、MCi_CTL 与 CR4.MCE，并请求 CPU_INTERRUPT_MCE。
- QEMU [QMP human-monitor-command schema](https://raw.githubusercontent.com/qemu/qemu/master/qapi/misc.json) 与 [QEMU system manpage](https://www.qemu.org/docs/master/system/qemu-manpage.html)。QMP 转发 HMP 仅作为当前 HMP 构建下的自动化测试方式，不当作稳定长期 QAPI。

本研究使用可公开访问的架构规范、官方文档和上游开源源码；没有声称检索私有或不可访问社区内容。
