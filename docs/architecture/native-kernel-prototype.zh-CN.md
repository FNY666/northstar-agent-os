# Northstar 原生内核 x86_64 原型

> 状态快照：2026-12-16。原生提交栈由旧 `e3968c2c` 上的 27 个提交组成，已做过宿主和真实 QEMU 验收。本文记录这一原型的实现、ABI 与运行边界；Linux 后端的 namespace/rootfs 能力见 [平台战略](platform-strategy.zh-CN.md)。

## 两条内核路径

`components/northstar-kernel/` 是运行在 Linux 宿主上的 POSIX 进程监督后端，提供进程表、资源预算、Landlock、seccomp 与 namespace。`kernel/northstar-kernel-core/` 和 `kernel/northstar-kernel-x86_64/` 是独立启动的 Northstar 内核。二者共享部分主体和审计语义，但不共享启动链、ABI 或设备实现。

原生 x86_64 目标使用 Rust `no_std`、汇编入口和 GNU binutils。默认镜像从 BIOS 冷启动，加载 FAT16 IDE 根盘上的 `INIT.ELF`，进入 CPL3 shell。它不是 Linux 内核模块，也不是在 Linux ELF 上做 syscall 翻译的兼容层。

## BIOS、内存与执行边界

512 字节 stage1 位于软盘 LBA0。stage2 固定占 4 扇区，由 stage1 载入物理 `0x8000`。stage2 从 LBA5 开始逐扇区加载内核和可选 staging ELF。物理负载窗口为 `[0x10000, 0x80000)`，总计最多 896 扇区。默认 `INIT.ELF` 来自 FAT16，不占软盘 staging 区；兼容路径的独立 staging ELF 仍受 120 扇区限制。

每扇区读取有三次重试，载入后校验大小和 CRC32。损坏或截断镜像会报告显式启动错误并停止。CRC 发现传输损坏，不是签名，也不证明介质真实性。这里没有 UEFI 启动路径。

启动阶段查询 BIOS E820，最多保留 32 条记录。帧分配器只接受完全位于启用 usable 区间、且不与内核、BSS、启动缓冲区和暂存区相交的页。物理池范围为 `[1 MiB,1 GiB)`，超过 1 GiB 的区域只统计不分配。当前使用 2 MiB supervisor-only identity mapping；没有超过这一窗口的通用虚拟地址空间。

ELF loader 接受 little-endian x86_64 `ET_EXEC`。最多 4 个不重叠 `PT_LOAD`，最多 16 个映射页。文本页只读可执行，数据页可写，非执行页使用 NX。W+X、未知非空 program header 和非法权限位会被拒绝。CPU 不支持 NX 时，数据页执行限制不可用；W+X 仍被格式检查拒绝。

每个任务拥有独立 PML4/PDPT/PD/PT、CR3、内核栈和用户页所有权。用户映射不会获得 supervisor 权限。入口以 `iretq` 进入 CPL3，syscall 门为 DPL3 `int 0x80`。trap 来源和当前 actor 由内核调度状态确定，用户寄存器不能自报身份。

## 原型 ABI

这是内核控制的受限调用约定，不是 Linux/Unix syscall ABI。调用入口为 `int 0x80`，调用号在 `RAX`，参数按具体操作使用 `RDI/RSI/RDX/RCX`。返回值位于 `RAX`；部分 IPC 和等待调用使用 `RDX/RCX` 返回附加信息。操作数以 64 位寄存器传递，指针只在指定文件和 TTY 调用中解释。

| 编号 | 操作 | 原型约定 |
| --- | --- | --- |
| 1 | `report` | 受限身份/状态报告，不代表任意宿主 syscall |
| 2 | `yield` | 主动让出当前任务 |
| 3 | `exit` | 当前任务退出，`RDI` 为退出码 |
| 4 | `terminate` | 由核心策略决定能否终止目标，不能用户自升权 |
| 5 | IPC send | `RDI=task ID`、`RSI=64-bit payload`；返回序号在 `RDX` |
| 6 | IPC receive | 空队列阻塞；返回 payload、sender 和 sequence |
| 7 | `sleep` | `RDI=PIT tick deadline`，唤醒后重新执行调用 |
| 8 | create | 由核心策略决定任务创建；普通任务创建/提权会被拒绝 |
| 9 | brk | `RDI=绝对 break`，`0` 查询；返回有效 break |
| 10 | file open | NUL 结尾 ASCII 8.3 路径；返回 task-local fd |
| 11 | file read | `RDI=fd`、`RSI=buffer`、`RDX=length`；单次最多 4 KiB |
| 12 | file close | `RDI=fd`；退出和 fault 时内核也会清理描述符 |
| 13 | process spawn | `RDI=8.3 文件名`、`RSI=参数指针`、`RDX=参数长度` |
| 14 | process wait | `RDI=直接子任务 ID`；阻塞后由原调用重试；返回并回收退出状态 |
| 15 | TTY read line | 有界行读取，最大 128 字节 |
| 16 | TTY write | 有界控制台输出，单次最多 512 字节 |
| 17 | file list | 根目录 8.3 名称，最多 32 项 |
| 18 | file write | 只允许 create 返回的可写 fd 顺序追加，单次最多 4 KiB |
| 19 | file create | 独占创建，已有名称返回 `EEXIST` |

堆范围为 `[0x401ee000,0x401fe000)`，每任务最多 16 个 4 KiB 页，按需零填充。缩堆会释放完整尾部页，不回收仍在当前 break 内的页。窗口外和 break 以上访问仍按用户页故障处理。

IPC 仅允许同一 parent/run/session 的非 root 活动任务。每任务 FIFO 最多 8 条消息，一个阻塞接收者。没有共享内存、端点、跨 session 通信或权限委托。

FAT16 文件 ABI 每任务最多 4 个描述符，单文件最大 61,440 字节。内核在 ATA I/O 前校验并复制用户缓冲区，不把用户指针直接交给设备。错误使用负 errno。shell 的整行最多 128 字节，最长 12 字符的 8.3 文件名后最多 109 字节正文；这是 shell 命令容量，不是文件 ABI 的通用行长限制。

这些调用号和布局仍是原型约定。尚无独立版本协商、稳定 ABI 承诺或完整应用 SDK。

## 调度、故障与文件持久化

PIT 设置为 100Hz，用户任务使用独立 FXSAVE64/FXRESTOR64 区保存 x87、SSE 与 MXCSR 状态。仅开放 IRQ0，CPL3 抢占会切换 trap frame、TSS `RSP0` 和 CR3。没有 Ready 任务但仍有 Blocked 用户任务时，内核进入专用 CPL0 idle 栈执行 `sti; hlt`，到期 sleep 或 IPC 消息再唤醒用户任务。

`#UD`、`#PF` 和 `#GP` 从确认的 CPL3 上下文隔离到故障任务，记录 vector/error code/CR2，清空邮箱，切到健康任务。CPL0 同类型故障及其他不支持的上下文直接停止内核。尚无 IST、double fault/NMI/machine check 恢复，也没有 SMP。

生命周期包含两个基础用户 runtime slots 和一个 root 管理的可复用 child slot。child 创建成功前必须取得完整资源；失败回滚。root 在切出 child 后清理映射、栈、fd 和邮箱，reap 后释放并清零页框。它不是任意数量的通用进程表。

ATA 驱动只探测 primary-master legacy IDE，使用同步 PIO LBA28 单扇区读写、有界轮询和 FLUSH CACHE。CPL3 不能直接访问 ATA I/O 端口。FAT16 仅支持 raw superfloppy、固定根目录、ASCII 8.3，没有分区、子目录、LFN、覆盖写或 seek。写入只针对独占新建文件，更新数据与两份 FAT 后发布目录项；写失败尽力回滚，持续介质故障或断电不能保证元数据原子一致。

FAT16 使用 8 个 512 字节槽的轮换元数据缓存，约 4.2 KiB，仅缓存 boot/root/FAT 扇区。文件系统 syscall 共用静态缓存，一次 open、read、write 或 list 不必反复读取同一 FAT 扇区；数据扇区始终直接访问设备。容量变化清空缓存，错误丢弃脏项。FAT 更新在 RAM 中暂存，先写完全部 copy-zero 扇区，再写 copy-one 扇区，最后执行一次 FLUSH CACHE 屏障，成功后才发布目录项。文件数据仍按扇区执行原有持久化写入。恢复旧链尾并执行屏障后才会释放新簇；恢复屏障持续失败时保留新簇。共享缓存及暂存事务由 RFLAGS 保存和 IF 屏蔽保护，syscall 不会因 PIT 重入修改同一事务。这里没有写回脏数据的通用块缓存，也没有日志或断电原子提交。

默认 shell 为 VGA 80×25 加 PS/2 set-1 键盘，键盘 FIFO 64 字节、行编辑器 128 字节。串口同步输出用于诊断，可显式选择串口交互。root principal/task ID 为 1，shell task ID 为 2，身份属于 Northstar 内核，不继承 Linux UID。

## 持续验收

统一入口 `kernel/northstar-kernel-x86_64/tests/run-native-suite.sh` 先运行核心验证，再运行 8 组宿主测试和 18 个 QEMU 场景。核心 23 项加其余宿主 88 项，共 111 项宿主测试；x86_64 环境运行全部 111 项，当前 ARM64 构建沙箱只运行排除 ATA inline-asm 的其余宿主套件。QEMU 覆盖多阶段大内核、损坏/截断拒绝、ELF 格式与 W+X 拒绝、计时器/FPU、idle、任务生命周期、三类用户异常、ELF 页权限、E820 多内存配置、高物理帧、按需页、brk、ATA 冷启动持久化、FAT16 用户读写、子进程 spawn/wait/reap，以及 VGA/PS2 文件 shell。

FAT16 新增宿主回归验证两条：120 簇文件的尾部 4 KiB 读取只访问 8 个数据扇区，完整链校验复用缓存；4096 字节追加把 8 个新簇的同一 FAT 扇区分别对两份副本各写一次，总计 10 次屏障，即 8 次数据、1 次 FAT 和 1 次目录。旧单条目访问模式在相同夹具上重读 120 次 FAT；旧逐条目双副本更新模型为 25 次屏障。这些是宿主设备计数，不是 QEMU 或物理硬盘的耗时、MB/s 基准。

`.github/workflows/native-kernel.yml` 使用固定 Rust 1.97.1，安装 x86 QEMU 后真实运行这些场景。CI 的 build 成功不计作启动通过；QEMU 场景必须满足其串口/QMP/物理内存/磁盘内容断言。单场景默认 240 秒上限，CI job 为 30 分钟；超时回收完整测试进程组。`NORTHSTAR_NATIVE_LOG_DIR` 可保留场景日志。

宿主测试检查策略、格式、页表位与坏介质模型；QEMU 测试检查真实 CPU 特权级、CR3、trap、PIT、IDE 和冷启动。两者使用不同的证据层级。

验收方法参考 [QEMU Testing](https://www.qemu.org/docs/master/devel/testing/main.html) 的自动断言与超时设计，以及 [The Embedded Rust Book: QEMU](https://docs.rust-embedded.org/book/start/qemu.html) 的模拟器运行验收。QEMU 本身使用真实 BIOS，未使用 semihosting 作为内核退出或文件证据。Actions 配置参考 [GitHub 并发文档](https://docs.github.com/actions/how-tos/writing-workflows/choosing-when-your-workflow-runs/control-the-concurrency-of-workflows-and-jobs) 与 [workflow syntax](https://docs.github.com/actions/using-workflows/workflow-syntax-for-github-actions)。

## 尚未实现的能力

当前原生后端只有 x86_64 BIOS/QEMU，尚无 ARM64 原生启动、页表、中断和设备路径。x86 裸机验收也尚未覆盖真实物理机上的 ACPI、USB、AHCI、显卡模式切换或不同 BIOS 兼容性。

ELF 不支持 `ET_DYN/PIE`、动态链接、解释器、重定位、共享页合并或签名认证。内存不支持通用堆、mmap、写时复制、换页和超过 1 GiB 的分配。进程和 IPC 仍是有界原型，没有完整 Unix/Windows ABI。文件系统没有日志、覆盖写、通用目录树或用户态块设备 syscall。异常栈、SMP、AVX/xsave 和持续介质故障恢复均未完成。

后续顺序应先让原生 CI 成为合入门禁，再定义移植接口与 ABI 版本，随后增加第二架构启动后端和中断控制器，最后引入通用进程/内存管理及更完整文件系统。兼容运行时应在稳定内核 ABI 上分别实现，每个运行时单独报告支持子集。这里已交付的是一个可运行原型，不是支持所有芯片或所有 App 的完成版 OS。
