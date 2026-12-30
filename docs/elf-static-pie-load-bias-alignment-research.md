# static PIE load-bias 对齐研究

## 结论

本轮选择的增量是保持 ET_DYN load bias 与所有 `PT_LOAD.p_align` 约束兼容，而不是在当前窄地址空间内增加低熵 ASLR。ELF gABI 把 load bias 定义为运行时地址与链接时 `p_vaddr` 之间的恒定差值；它没有要求 OS 随机化。对 x86-64 `R_X86_64_RELATIVE`，重定位写入值为 `B + A`，因此基址选择必须在映像各段、入口点、动态表和重定位计算中保持一致。

## 与实现相关的公开事实

- [ELF gABI §7：Program Header](https://gabi.xinuos.com/elf/07-pheader.html) 规定 `PT_LOAD` 的文件/内存范围与对齐字段；`p_align` 为 0 或 1 时没有额外对齐要求，否则应为 2 的幂，`p_vaddr` 与 `p_offset` 对 `p_align` 同余。load bias 是各可加载段运行地址与链接地址的共同差值；规范并未规定必须随机选址。
- [AMD64 psABI §4.4](https://raw.githubusercontent.com/wiki/hjl-tools/x86-psabi/x86-64-psABI-1.0.pdf) 将 `R_X86_64_RELATIVE` 的计算定义为 `B + A`。这是 x86-64 处理器 ABI，不是跨架构规则。
- [Linux ELF loader](https://github.com/torvalds/linux/blob/master/fs/binfmt_elf.c) 展示了对 ET_DYN 映像总跨度与最大 PT_LOAD 对齐的处理；这是 Linux 实现方式，不是要求所有 OS 复制其 ASLR 策略。
- [GNU ld 的 PIE 与 RELRO 选项](https://sourceware.org/binutils/docs/ld/Options.html) 描述 ET_DYN PIE 及重定位完成后保护 `PT_GNU_RELRO` 的工具链约定。`PT_GNU_RELRO` 是 GNU 扩展，不能据此推导 load bias 必须随机。

## 适用范围

本结论支持的是项目的受限 x86-64 static-PIE 子集。它要求在页映射约束外保留 `p_align` 语义，并继续拒绝不支持的 ELF/动态元数据；不代表完整兼容任意 GNU static PIE、共享对象或动态链接器行为。
