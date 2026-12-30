# Northstar supervisor W^X：公开依据与实现边界

Northstar 启动时把首 1 GiB identity map 建成可写的 2 MiB supervisor 页。即使设置了 CR0.WP 和 EFER.NXE，页表项仍为 RW 且可执行，因此这些控制位本身不会使内核映像只读或不可执行。新实现只拆分内核映像与固定引导栈所在的 2 MiB 窗口，窗口内普通页保留可写并设置 NX，再为链接器明确标记的区段设置权限：text 为只读可执行，rodata 为只读且 NX，data/BSS/boot stack 为可写且 NX。启动期由 Rust 改写的 GDT/TSS 描述符也单独放在 `.data.boot_gdt`，因而保持 RW/NX；任务地址空间继续共享同一内核页目录，独立 PCI MMIO 分支不变。

Intel 架构手册规定 CR0.WP 会让 supervisor 对只读页的写入触发页故障；页故障错误码的 present/write/supervisor 组合为 `0x3`。NX 页需要先启用 `IA32_EFER.NXE`。修改正在使用的页表后重新载入 CR3，可使旧翻译不再沿用原来的大页权限。[1] [2]

Linux 内核页表文档说明内核映像和直接映射可能使用大页；需要细粒度页权限时，必须拆分相关大页，并留意同一物理页的其它映射别名。[3] GNU ld 的链接脚本 `ALIGN()` 能将输出区段边界对齐到 4 KiB，使单个页表叶项不会跨越不同权限的内核区段。[4]

## 本次实现的验收含义

链接期断言检查 `.text`、`.rodata`、`.data` 和 BSS 边界的页对齐、顺序以及 BSS 与引导栈不重叠。运行期保留原来的 1 GiB覆盖范围，只把前两张 2 MiB 大页转换为 4 KiB 叶项；text/rodata 的写保护和 BSS 的可写性由真实 CPL0 存储操作验证。QEMU 场景同时检查 task CR3 的共享内核叶项，并确认用户任务仍进入 CPL3 与退出。

这次只证明被检查的内核区段及共享 identity-map 叶项具有目标权限；它没有证明未来任何可能的物理别名都满足完整的系统级 W^X 策略。测试异常恢复仅在专用测试 cfg 下对精确匹配的 fault RIP、CR2 和 `0x3` 错误码恢复；普通内核异常仍维持 fail-stop。

## References

[1]: https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf "Intel 64 and IA-32 Architectures Software Developer’s Manual, Volume 3A"
[2]: https://xem.github.io/minix86/manual/intel-x86-and-64-manual-vol3/o_fe12b1e2a880e0ce-226.html "Intel SDM public extract: Page-Fault Exception"
[3]: https://docs.kernel.org/mm/kernel-page-tables.html "Linux kernel documentation: Kernel Page Tables"
[4]: https://sourceware.org/binutils/docs/ld.pdf "GNU ld manual: linker scripts and ALIGN"
