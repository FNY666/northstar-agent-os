# Northstar x86_64 CPL3 与 ELF64 用户程序加载

这是独立 BIOS 启动的 Northstar 自研 OS x86_64 内核目标。QEMU 冷启动后，内核在 CPL0 建立内核级 `OsRoot` principal（ID 1）和 root 控制 task（ID 1），再创建两个不可信用户任务。root 身份属于 Northstar OS 内核，不是 Linux 宿主 root，也不是对现有 Android/Linux 设备的替换或越狱方案。

## 构建与 QEMU 验收

需要 Rust stable、`x86_64-unknown-none`、GNU binutils、Python 3 和 QEMU x86 系统模拟器：

```sh
rustup target add x86_64-unknown-none
./kernel/northstar-kernel-x86_64/tests/run-elf-loader-tests.sh
./kernel/northstar-kernel-x86_64/run-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-elf-rejection-qemu.sh
```

`build.sh` 会单独汇编并链接 `src/user_task_a.S`，把生成的 ELF64 `ET_EXEC` 作为独立文件按扇区边界追加到 BIOS floppy 镜像，而不是嵌入内核 ELF。也可用 `NORTHSTAR_USER_ELF=/path/to/program.elf` 替换默认程序；自定义镜像仍由内核 loader 检查。构建产物默认位于 `build/`；可用 `NORTHSTAR_KERNEL_BUILD_DIR=/some/path` 指定隔离构建目录，用 `QEMU=/path/to/qemu-system-x86_64` 指定 QEMU。

`run-qemu.sh` 会通过 BIOS 冷启动镜像并检查串口标记与 `isa-debug-exit` 状态。成功输出证明 floppy 上的 ELF 有两个 PT_LOAD/两个映射页，随后 task A 从解析出的 entry 进入 CPL3，并实际写读独立 RW 数据段（`NORTHSTAR_ELF_RW_SEGMENT_OK`）；脚本还检查 syscall 权限拒绝、用户页故障、任务切换顺序和最终审计断言。负向 QEMU 脚本分别启动坏 magic 与含 W+X `PT_LOAD` 的 ELF，并要求内核报告拒绝原因后退出。

## 硬件加载与隔离路径

- BIOS boot sector 从软盘 sector 2 起将连续内核 payload 与外部 ELF staging 数据读入低内存；启动参数传递 ELF 精确字节数及其扇区对齐位置。进入保护模式后，汇编先把 ELF 搬到物理地址 `0x80000`，再清理内核 BSS。内核链接脚本确保自身 BSS/静态页帧低于 `0x80000`；保护模式与长模式入口栈顶均设为 `0xA0000` 并向低地址增长。staging 绝对上限 61,440 字节（结束于 `0x8F000`），与栈顶之间至少留 68 KiB；此固定布局没有 guard page。
- `src/elf_loader.rs` 以固定容量、无动态分配的方式解析真实 ELF64 header 和 program headers，校验 little-endian、x86_64、`ET_EXEC`、文件/地址边界、加法溢出、对齐、入口及段页权限。它复制每个 `PT_LOAD` 的文件字节，清零 `p_memsz - p_filesz` 的 BSS 区，并返回逐页虚拟地址和权限。当前最多 4 个非重叠 `PT_LOAD`、16 个 4 KiB 页；加载窗口是 `0x40000000` 起的 2 MiB 用户页表范围，顶部两页留给栈和任务 B 私有页。
- task A 运行由独立源文件生成、从 floppy 载入的 ELF，包含只读可执行 text 和独立可写 data 两个 PT_LOAD；task B 仍使用一个内核内置的小型回归镜像，以持续验证两个地址空间的隔离和切换。两个任务分别有 PML4/PDPT/PD/PT、ring0 栈和 CR3。共享内核 identity map 的叶项保持 supervisor-only；用户映射只在自己的页表中可见。
- ELF `PT_LOAD` 必须有 `PF_R`；`PF_W | PF_X`、未知权限位和未知非空 program header 一律拒绝。文本页按只读/可执行映射，写页按可写映射；若 CPU 支持 NX，非执行页被标为不可执行。用户 ELF 段不能覆盖固定栈或私有页。用户页不会获得 supervisor 权限。
- 内核仍以 `iretq` 进入 CPL3。用户通过 DPL3 `int 0x80` 门调用限量 ABI：受限报告、协作 `YieldSelf`、`ExitSelf` 和由内核策略核心裁决的 `TerminateTask`。调用身份来自内核调度器状态而不是用户寄存器。页故障仅隔离当前任务；root task 保持内核级管理者身份，并核对策略审计与结束状态。

## 加载器当前边界

这是有边界的静态启动介质加载器，不是完整文件系统或动态进程执行环境。只接受 64 位 little-endian x86_64 `ET_EXEC`，最多 4 个不共享页的 `PT_LOAD`，总计不超过 16 页；BIOS 启动 payload（内核与 ELF 合计）最多 120 个扇区。`ET_DYN`/PIE、动态链接、解释器、重定位、共享页段合并、未知 program header/权限位、运行时块设备读取和文件系统均未实现。ELF 载入只做格式与边界/权限校验，不验证签名或启动介质真实性。若 CPU 不支持 NX，loader 仍拒绝 W+X 段并保持代码页只读，但硬件无法禁止数据/栈页执行。页帧和两套地址空间为静态容量；调度仍是单核协作式，没有时钟中断抢占、SMP/FPU 上下文切换或通用用户进程管理。

因此，本版本可实测从 BIOS floppy 载入独立构建的 ELF64、校验 `PT_LOAD` 并以用户权限执行；它不等于通用 Unix ELF ABI、生产级 OS 或经全面审计的恶意代码沙箱。

## 相关实现

- `src/boot_sector.S`：BIOS floppy 扇区加载与 ELF boot-info handoff。
- `src/boot.S`：保护模式 staging 拷贝、长模式启动、GDT/IDT/TSS、trap stubs 和 `iretq`。
- `src/elf_loader.rs`：固定容量 ELF64 parser/loader；`tests/elf_loader_tests.rs`：host 单元测试。
- `src/user_task_a.S` / `user_elf.ld`：单独构建的用户程序和最小静态 ELF 链接布局。
- `src/user_tasks.S`：task B 的内置回归镜像。
- `src/main.rs`：启动介质映射、页表权限映射、受限 syscall、异常隔离、调度与串口断言。
- `build.sh` / `run-qemu.sh`：软盘镜像构建及正向 QEMU 验收；`tests/run-elf-rejection-qemu.sh`：负向拒绝验证。
