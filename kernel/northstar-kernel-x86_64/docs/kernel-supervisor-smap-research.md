# Northstar 内核 SMAP：规范、现有系统实现与验证设计

## 结论

SMAP 是适合接在 SMEP 基线之后的 supervisor 数据访问防护：它让 CPL0 对用户页的显式数据读写在默认 AC=0 时触发页故障；内核只有在经过校验的 user-copy 区间内短暂置 RFLAGS.AC 才能访问用户缓冲区。它不取代用户地址范围检查、页表权限检查或故障处理。

Intel SDM 与 AMD APM 的基础机制一致：先检查 CPUID leaf 7/subleaf 0 的 EBX bit 20，再设置 CR4 bit 21；RFLAGS.AC 是 bit 18，STAC/CLAC 置位/清除 AC。SMEP 保护 supervisor 指令取指，SMAP 保护数据访问，两者分别门控、分别测试。

## 规范与异常行为

- Intel SDM Vol. 3A §2.5.1、§5.1.3、§5.6 与 AMD APM Vol. 2 §5.6.6 均支持上述能力枚举和访问条件。SMAP 开启且 AC=0 时，CPL0 对 present、U/S=1 用户数据页读/写触发 `#PF`。AC=1 放行的是显式 supervisor 数据访问，不是通用授权；架构定义的 implicit access 仍受保护。
- 对本测试中的 present、可读写且无其它保护冲突页，PF error code 的 P 位为 1、U/S 位为 0；读访问预期完整错误码 `0x1`，写访问预期 `0x3`。目标页虽为 U/S=1，PF error code 的 U/S 描述的是触发访问的 CPL，故 CPL0 故障仍为 0。
- 传统 IDT 入口保存 RFLAGS 到硬件返回帧，但 Intel 对 interrupt/trap gate 的描述没有把 AC 列入自动清除项。因此入口代码显式清 live AC，并保留硬件帧中的原返回 RFLAGS；异常处理器在 AC 清零状态执行，IRETQ 可恢复被打断的访问状态。该结论仅针对本内核实现和测试，不应误写成处理器会自动清 AC。

主要规范来源：

- Intel《64 and IA-32 Architectures SDM》，Vol. 3A，253668-093US (2026-09)，§2.3、§2.5.1、§5.1.3、§5.6、§5.7、§7.12.1.3、§7.15：[Intel 官方 PDF](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf)。
- Intel SDM Vol. 2A，CLAC 条目：[官方 PDF](https://cdrdv2-public.intel.com/929353/253666-093-sdm-vol-2a.pdf)；Vol. 2B，STAC 条目：[官方 PDF](https://cdrdv2-public.intel.com/929354/253667-093-sdm-vol-2b.pdf)。
- AMD《AMD64 Architecture Programmer's Manual, Volume 2: System Programming》，§5.6.6、§3.4.3、§6.2.3。AMD 官方出版页当前列出 Rev 3.46，但网页正文是 viewer 占位；可读取的详细条文来自 AMD 出版物 Rev 3.39 (2022-10) 的公开托管副本：[AMD 官方出版页](https://docs.amd.com/v/u/en-US/24593_3.46_APM_Vol2)、[可读副本](https://www.cs.wm.edu/~smherwig/readings/manuals/amd/sdm/amd64_arch_programmers_manual-vol2-system_programming.pdf)。AMD Family 17h OSRR 的 CPUID 表也列出叶 7 EBX bit 20：[AMD 官方 PDF](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/56255_OSRR.pdf)。

## 生产内核的工程经验

- Linux 的 `arch/x86/include/asm/smap.h` 将 STAC/CLAC 纳入 feature-aware helper；x86-64 `uaccess_64.h` 将其限制在 raw user-copy 的实际复制范围，并为 faulting copy 设置 exception-table fixup。`getuser.S` 的 fault helper 也明确 CLAC。由此可见 SMAP 是 uaccess 访问边界的一部分，不只是 CPU feature 开关。[Linux SMAP helper](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/smap.h)、[uaccess API](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/uaccess.h)、[x86-64 copy](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/uaccess_64.h)、[entry 入口](https://github.com/torvalds/linux/blob/master/arch/x86/entry/entry_64.S)。
- FreeBSD amd64 按 CPU 特性启用 CR4.SMAP，copyin/copyout helper 在数据搬运附近 STAC/CLAC，并以 onfault 机制处理 fault。[FreeBSD 页表启用](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/pmap.c)、[用户访问汇编](https://github.com/freebsd/freebsd-src/blob/main/sys/amd64/amd64/support.S)。
- FreeBSD 官方安全公告记录了 CVE-2021-29628：用户内存 fault 经 trampoline 返回的路径曾遗漏 AC 清理，导致 SMAP 在系统调用期间处于关闭状态；修复为 fault exits 加入 CLAC。[FreeBSD-SA-21:11.smap](https://www.freebsd.org/security/advisories/FreeBSD-SA-21:11.smap.asc)、[官方修复补丁](https://security.FreeBSD.org/patches/SA-21:11/smap.patch)。因此正常路径的 CLAC 不足以证明异常路径安全，入口与 fault/unwind 必须单独验证。

Northstar 的 `copy_from_user` / `copy_to_user` 仍在访问前检查整段地址范围及当前任务页表的 present/user/write 权限；实际传输现使用显式 `rep movsb` 汇编访问点和只读 exception table。仅当 CPL0 `#PF` 的 fault RIP 精确命中表项、CR2 在允许的用户窗口且与 RSI（读）或 RDI（写）相符、PFEC 方向和异常类别有效时，才改写保存 RIP 转到失败返回；同时清除保存 RFLAGS.AC，异常入口也已清 live AC。其他 CPL0 fault 继续 fail-stop。接口仍返回 `bool`；失败可能留下已复制前缀，不保证回滚，调用者必须丢弃不完整数据。实现细节及研究比较见[用户拷贝故障恢复研究](kernel-usercopy-fault-recovery-research.md)。

## QEMU 与可重复测试

QEMU 上游将 `smap` 映射到 CPUID 7.0 EBX[20]，TCG feature set 包含该位，并在 TCG MMU 中实现 SMAP 相关 user-page 权限限制。[QEMU CPU 文档](https://www.qemu.org/docs/master/system/i386/cpu.html)、[CPU feature 源码](https://github.com/qemu/qemu/blob/master/target/i386/cpu.c)、[TCG fault/MMU 路径](https://github.com/qemu/qemu/blob/master/target/i386/tcg/system/excp_helper.c)。CPU 参数只是请求，guest 必须自行读取 CPUID；本项目 runner 因此运行 `-machine pc,accel=tcg`，并要求 guest 同时报告 CPUID 和 CR4 状态。

`tests/run-kernel-smap-qemu.sh` 使用 BIOS 冷启动和 QEMU TCG，分别请求 `max,+smap`、`max,-smap`。SMAP-enabled 场景检查 CPUID=1、CR4.SMAP=1；以 CPL0 对 present 用户栈页读/写，fault handler 严格断言 vector 14、精确 CR2、精确 faulting RIP 和 error code `0x1`/`0x3`；还检查受控 user-copy 读写成功、异常入口 live AC 已清、IRETQ 恢复被中断的 AC=1 状态。两种配置都通过 test-only 注入在完成 usercopy 预检后清除实际用户 PTE，验证 source-read PFEC `0x0`、destination-write PFEC `0x2`、fault 地址/方向/RIP 精确匹配、保存 AC 清除、失败返回、重新映射及后续正常拷贝；合成不匹配用例覆盖错误方向、未登记 RIP、CPL3、非 `#PF`、错误码类别和非用户地址。feature-hidden 场景检查 CPUID=0、CR4.SMAP=0，并继续验证未启用 SMAP 时的访存与 usercopy 路径。两个场景都要求原有 CPL3 task 创建、运行、退出的串口证据。其他 SMAP、SMEP、W^X、CPL0 异常 fail-closed、默认 OS_ROOT BIOS/QEMU 与 Host kernel-core 回归结果以本分支测试日志为准。

验证边界：这是 BIOS 启动的 QEMU TCG guest 验证，不代表实体 CPU、KVM、其他 QEMU 版本或硬件微架构安全属性。TCG 架构可见的故障行为不证明特定投机执行/缓存侧信道效果。

## 本轮实现摘要

1. IDT 安装后读取 CPUID leaf 7/subleaf 0 EBX[20]；能力存在时先 CLAC，再保留其他 CR4 位、置 CR4.SMAP bit 21，回读验证。能力隐藏时清除该位，并用保留其他 RFLAGS 的 push/and/pop 序列清 AC（不执行未枚举的 CLAC）；user-copy 不走 STAC/CLAC 指令路径。
2. `copy_from_user` / `copy_to_user` 保留长度、地址窗口及逐页权限预检，并转入显式汇编 `rep movsb`。不可变 16-byte exception-table 表项将唯一标注的访问 RIP 映射到 `bool` 失败出口；处理器还核对 CR2、RSI/RDI、方向与 PFEC，并清除保存 AC。错误不原子，调用者不得消费失败拷贝留下的前缀。
3. 通用 ISR 及 E1000 专用测试入口清 live RFLAGS.AC；通过栈上 RFLAGS 暂存仅改 AC 位，不改由处理器保存的返回帧。
4. 独立的 QEMU SMAP 测试配置在真实任务页表上验证保护与用户复制行为，并保留 CPL3 控制路径。
