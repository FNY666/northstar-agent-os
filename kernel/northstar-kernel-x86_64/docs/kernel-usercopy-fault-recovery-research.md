# Northstar 用户拷贝页故障恢复：公开研究与设计依据

## 结论

Northstar 已有 `copy_from_user` / `copy_to_user` 地址范围和页表预检，以及 SMAP 的短暂 STAC/CLAC 访问窗口；但底层 `copy_nonoverlapping` 没有受控的异常恢复点。预检不能替代 fault handling：页映射或权限在检查后仍可能改变，实际指令仍可能触发 `#PF`。

本轮选择最小的原生能力：用一条专用 x86-64 用户拷贝汇编例程和只读异常表，把**精确标注的用户内存访问指令**映射到失败返回路径。页故障只有在 CPL0、fault RIP 与表项精确匹配、CR2 位于 Northstar 允许的用户地址窗口、CR2 等于该指令的用户源/目的寄存器、访问方向与错误码一致时才恢复。页表预检继续保留；未登记 RIP、内核缓冲区故障、非用户地址故障和其他内核异常仍走原有 fail-stop 路径。

Northstar 当前 API 使用 `bool`，本轮不改变已有调用者契约：`true` 表示完整拷贝，`false` 表示失败。底层 REP 可能已复制前缀，失败**不**承诺回滚或原子性；调用者必须检查失败并丢弃不完整输入。未来若要暴露精确剩余字节数，应作为单独 API/ABI 变更设计。

## 规范与异常帧

Intel SDM 与 AMD APM 说明，`#PF` 的 CR2 保存线性故障地址，错误码中的 P/W/R/U/S 等位描述故障类别；U/S 表示触发访问的特权级，不表示地址本身是不是用户地址。因此不能仅凭 vector 14 或 U/S 位就把任意 CPL0 页故障转换成用户拷贝错误。故障返回通常会重试保存的 RIP；只有命中明确登记的修复点并改写保存 RIP，才可避免重复故障。

本内核使用 IDT 入口，而不是 FRED；ISR 入口清除 live RFLAGS.AC，但硬件返回帧仍保留被中断时的 RFLAGS。因而 SMAP 开启时，恢复路径除了清 live AC，还必须清除返回帧中的 AC，再经正常 IRETQ 路径回到失败标签。CLAC 只在 CPUID 支持且 SMAP 已启用时执行。异常处理器应尽早捕获 CR2，避免嵌套故障改写它。

主要规范来源：

- Intel《64 and IA-32 Architectures SDM》，Vol. 3A，Version 093 (2026-09)，§5.6、§5.7、§7.12.1.3、§7.15：[官方 PDF](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf)。
- AMD《AMD64 Architecture Programmer’s Manual, Volume 2: System Programming》，Rev. 3.46 (2026-10)，§5.6.6、§8.2.15、§8.4.2、§8.9.3：[AMD 官方公开文档](https://docs.amd.com/api/khub/documents/LNBl5evreogi0r25VIFF2g/content)。

## 系统实现和工程取舍

- Linux 当前 x86 将 faulting RIP 与 fixup RIP（及类型数据）写入 `__ex_table`；页故障路径只对匹配表项执行修复。x86-64 的 `copy_user_generic()` 在复制前后配对 STAC/CLAC，并把 fault 转到指定 continuation；raw-copy 返回未复制长度，普通 `copy_from_user()` 的零填充属于其上层 wrapper 语义，不是所有低层 copy 的自然保证。[异常表文档](https://docs.kernel.org/arch/x86/exception-tables.html)、[异常表定义](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/extable.h)、[表项生成宏](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/asm.h)、[x86 页故障路径](https://github.com/torvalds/linux/blob/master/arch/x86/mm/fault.c)、[64 位用户拷贝](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/uaccess_64.h)、[copy 汇编](https://github.com/torvalds/linux/blob/master/arch/x86/lib/copy_user_64.S)。Linux 当前表项是相对位移与类型字段，不是旧示例里的两个绝对地址；Northstar 采用自己的最小只读表 ABI，不复制 Linux 的格式。
- FreeBSD 与 NetBSD 也有显式恢复目标。BSD 常用 PCB/thread 的 `onfault` 状态；NetBSD 文档特别要求 `kcopy` 保存并恢复既有 handler，暴露了嵌套/重入复杂度。它们的页故障路径还会排除不安全的中断上下文。对于这轮只需恢复一个汇编用户拷贝点的范围，不可变的精确 RIP 表无需线程可变状态，边界更容易审计。[NetBSD trap](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/trap.c)、[NetBSD copy](https://github.com/NetBSD/src/blob/trunk/sys/arch/amd64/amd64/copy.S)、[NetBSD kcopy(9)](https://man.netbsd.org/kcopy.9)、[FreeBSD trap](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/trap.c)、[FreeBSD copy 汇编](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/support.S)。FreeBSD 的公开 SMAP 安全公告也记录了 fault 返回时漏清 AC 的真实回归，说明异常路径必须单独验证。[FreeBSD-SA-21:11.smap](https://www.freebsd.org/security/advisories/FreeBSD-SA-21:11.smap.asc)
- Redox Rust 内核用显式汇编用户拷贝区间和页故障处理器将不可修复 fault 转成 EFAULT；它展示了适用于 Rust 内核的机器态修复，不依赖 Rust unwind。其返回 API 同样不回滚已复制前缀。[Redox 用户拷贝](https://github.com/redox-os/kernel/blob/master/src/arch/x86_64/mod.rs)、[Redox 页故障分发](https://github.com/redox-os/kernel/blob/master/src/memory/mod.rs)、[Redox UserSlice](https://github.com/redox-os/kernel/blob/master/src/syscall/usercopy.rs)。
- OpenBSD 公开的 amd64 实现使用 PCB onfault 指针，copy 入口保存/恢复它，并在页故障时跳到明确的恢复点；公开 OSDev 工程讨论也强调不能从 C handler 中随意 iret/跳过任意指令，应使用稳定的汇编入口和正确的 trap frame。[OpenBSD copy](https://raw.githubusercontent.com/openbsd/src/master/sys/arch/amd64/amd64/copy.S)、[OpenBSD trap](https://raw.githubusercontent.com/openbsd/src/master/sys/arch/amd64/amd64/trap.c)、[OSDev 用户内存拷贝讨论](https://f.osdev.org/viewtopic.php?t=24325)、[OSDev 异常恢复讨论](https://f.osdev.org/viewtopic.php?t=30427)。本轮只参考公开可访问页面；未检索私人群组或不可访问社区。

## 学术研究的相关性与边界

- Zussman 等人在 SOSP 2026 发表的 *It’s the Kernel’s Fault! Custom Page Fault Handling With bpf_fault*，研究应用自定义页故障处理（如 lazy population、write-protect），在 Linux/eBPF 中扩展一般 fault handler，并评估性能与应用。它说明通用页故障定制是更宽的 VM 能力；Northstar 本轮只需将不可恢复的已登记用户拷贝访问转为失败，不引入 eBPF、用户态 pager 或通用 demand-paging 框架。[ACM 论文 PDF](https://dl.acm.org/doi/pdf/10.1145/3830418.3843896)。
- Momeu 等人的 *IUBIK: Isolating User Bytes in Commodity Operating System Kernels via Memory Tagging Extensions* 分析恶意用户可控内核对象与内核内存破坏风险，提出 ARM MTE 隔离机制。它支持把用户字节视为攻击面、在进入内核敏感逻辑前完成复制与验证；但其目标不是 x86 uaccess page-fault fixup，故仅作威胁背景，不作为本实现细节依据。[公开论文全文](https://par.nsf.gov/servlets/purl/10677802)。

## 验证依据与范围

QEMU 官方文档允许显式暴露或隐藏 CPU feature；测试必须同时读取 guest CPUID 与 CR4，不能只信 `-cpu` 参数。BIOS/TCG 用于可重复的架构行为验证，不证明实体 CPU、KVM、UEFI 或微架构安全属性。[QEMU x86 CPU 配置](https://www.qemu.org/docs/master/system/i386/cpu.html)、[QEMU 系统仿真说明](https://www.qemu.org/docs/master/system/introduction.html)。

本轮 BIOS/QEMU 测试应覆盖：SMAP 开启与 feature-hidden 两种启动；正常用户读/写成功；预检先接受的页在访问前变为 not-present 后，读/写分别触发准确的 supervisor #PF（检查 vector、PFEC、CR2、fault RIP、源/目的寄存器对应关系）；fixup 返回失败；恢复后的 AC 与 live flags 均清零；重新映射后随即完成有效 copy；页外或非用户地址、非登记 RIP 不得走用户拷贝修复。SMAP hidden 场景不得执行未枚举的 STAC/CLAC。

验证边界：QEMU TCG 只验证仿真器所实现的架构路径；需在实体 CPU 上验证兼容性时应另行安排，不把虚拟机结果描述成硬件验收。
