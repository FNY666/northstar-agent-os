# Northstar x86_64：BIOS、CPL3、ELF64 与 FAT16 原型

这是独立 BIOS 启动的 Northstar 自研 OS x86_64 内核目标。QEMU 冷启动后，内核在 CPL0 建立内核级 `OsRoot` principal（ID 1）和 root 控制 task（ID 1），默认再创建继承 `OS_ROOT` 身份的 CPL3 shell task 与一个不可信用户任务。root 身份属于 Northstar OS 内核，不是 Linux 宿主 root，也不是对现有 Android/Linux 设备的替换或越狱方案。

## 构建与 QEMU 验收

工具链固定为 Rust `1.97.1`，目标为 `x86_64-unknown-none`。还需要 GNU binutils、Python 3、Bash/coreutils 和 QEMU x86 系统模拟器。本目录的 `rust-toolchain.toml` 声明了经过实测的版本和目标；CI 在 x86_64 Ubuntu runner 上直接构建原生目标，不使用 ARM64 原生后端。

构建显式使用 `x86_64-linux-gnu-as`、`x86_64-linux-gnu-ld` 和 `x86_64-linux-gnu-objcopy`，可用 `NORTHSTAR_X86_AS`、`NORTHSTAR_X86_LD`、`NORTHSTAR_X86_OBJCOPY` 指定路径。ARM64 Ubuntu 主机可交叉构建 x86_64 内核，并通过 x86 QEMU TCG 执行验收；当前验证环境为 aarch64 主机、Rust 1.97.1 和 QEMU 8.2.2。ATA 的纯状态/范围测试保留在宿主架构运行，端口汇编和中断守卫仅在 x86_64 编译。该能力不是 ARM64 原生内核或 ARM 硬件后端。

统一回归入口覆盖核心策略验证、8 组 Rust 宿主测试、1 组 QEMU 启动契约测试和 18 个真实 QEMU 场景：

```sh
rustup target add x86_64-unknown-none
sh kernel/northstar-kernel-x86_64/build.sh
bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
```

`run-native-suite.sh` 使用独立构建和临时磁盘；每个场景默认有 180 秒上限，子 QEMU 默认有 90 秒上限，超时会清理整个测试进程组及 QEMU。可用 `NORTHSTAR_NATIVE_TEST_TIMEOUT` 和 `NORTHSTAR_QEMU_TIMEOUT` 覆盖对应上限。QEMU 启动器使用 `isa-debug-exit` 的正常 guest-shutdown 路径，不传入 `-no-shutdown` 或 `-no-reboot`，因此批量脚本可读取退出码而不等待已关机的模拟器。设置 `NORTHSTAR_NATIVE_LOG_DIR` 可保留逐场景日志，设置 `QEMU` 可指定模拟器路径。契约测试同时验证启动参数、退出端口及内嵌 Python 语法。`.github/workflows/native-kernel.yml` 对 `main` 和 `native/**` push、面向 `main` 的 PR 自动执行，也可手动触发。直接 `run-qemu.sh` 的交互入口不进入批量验收，其默认 shell 路径由 `run-root-shell-qemu.sh` 覆盖。

以下命令仍可单独运行：

默认构建会生成 BIOS floppy 内核镜像和 16 MiB FAT16 primary-master IDE 根盘镜像，后者包含 `INIT.ELF`（OS_ROOT shell）、`CHILD.ELF`（用于验证启动后执行）和 `README.TXT`。内核从 FAT16 固定根目录只读加载 `INIT.ELF`，由同一个 ELF64 loader 验证并运行；默认 shell 使用 VGA 80×25 文本控制台和 PS/2 键盘，串口同步镜像输出用于诊断。`run-qemu.sh` 默认把两张镜像都接入 QEMU。shell 提供 `help`、`list`、`cat FILE.TXT`、`write FILE.TXT TEXT` 和 `run NAME.ELF`。`cat` 以 512 字节块读取固定根目录文件，文件上限为 61,440 字节；`write` 只接受非空 ASCII 文本与 FAT16 8.3 名称，整行最多 128 字节，最长 12 字符的文件名下正文最多 109 字节。它只独占创建新文件，不会覆盖或截断同名文件；若创建后写入遇到磁盘空间耗尽，会明确报错且新文件可能保留为空。缺盘、坏卷或缺少 `INIT.ELF` 会明确拒绝启动并 fail-closed；FAT16 不支持分区扫描、子目录或 LFN。

FAT16 syscall 共用 8 槽、约 4.2 KiB 的 boot/root/FAT 元数据缓存，数据扇区直接访问设备。FAT 修改先暂存于 RAM，再批量更新两份副本并执行一次 FLUSH CACHE，最后发布目录项。新宿主回归在 120 簇夹具上验证尾部 4 KiB 读取只有 8 次数据扇区访问；4096 字节追加的 8 个新簇各副本共用一次 FAT 扇区写入，屏障总数为 10，其中 8 次属于数据写入。这里是设备操作计数，不是物理磁盘速度测量。没有通用脏页回写、日志或断电原子提交。

`NORTHSTAR_SERIAL_SHELL=1 ./kernel/northstar-kernel-x86_64/run-qemu.sh` 可启用串口交互后端作兼容/诊断用途。VGA/PS/2 默认路径使用 set-1 扫描码、有界 64-byte 键盘队列及 128-byte 行编辑器；队列饱和会丢弃新字节并让当前行丢弃到 Enter 后恢复。

旧的软盘 ELF 与双不可信任务 smoke 路径保留为显式兼容模式：`NORTHSTAR_COMPAT_BUILD=1 ./kernel/northstar-kernel-x86_64/build.sh` 构建它，`NORTHSTAR_COMPAT_BUILD=1 ./kernel/northstar-kernel-x86_64/run-qemu.sh` 运行原 smoke 验收。兼容模式不包含 OS_ROOT shell 或 FAT16 启动逻辑。

```sh
rustup target add x86_64-unknown-none
./kernel/northstar-kernel-x86_64/tests/run-elf-loader-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-fat16-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-fat16-user-abi-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-fat16-process-spawn-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-root-shell-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-elf-page-permissions-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-frame-allocator-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-frame-allocator-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-e820-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-high-physical-frame-qemu.sh
./kernel/northstar-kernel-x86_64/run-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-elf-rejection-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-timer-preemption-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-idle-task-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-process-lifecycle-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-trap-frame-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-user-fault-isolation-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-kernel-exception-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-demand-page-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-demand-paging-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-brk-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-brk-qemu.sh
```

默认 `build.sh` 会编译 `src/user_task_root_shell.S`，把 `INIT.ELF` 和磁盘子程序 `CHILD.ELF` 放进生成的 FAT16 根盘；也可用 `NORTHSTAR_USER_ELF=/path/to/program.elf` 替换 `INIT.ELF`，并由内核 loader 校验。FAT16 启动直接从 IDE 根盘加载 `INIT.ELF`，不把它追加进 BIOS floppy payload。BIOS stage1 只负责读取固定 4 扇区 stage2；stage2 再逐扇区加载 kernel 与可选 staging ELF。总 payload 的上限由物理载入窗口决定，为 896 扇区（`[0x10000, 0x80000)`）；单独 staging 的软盘 ELF 仍限制为 120 扇区。非 FAT16 的软盘 ELF/兼容路径继续使用 staging ELF，兼容模式选用旧的 `src/user_task_a.S`。构建产物默认位于 `build/`；可用 `NORTHSTAR_KERNEL_BUILD_DIR=/some/path` 指定隔离构建目录，用 `QEMU=/path/to/qemu-system-x86_64` 指定 QEMU。

默认 `run-qemu.sh` 通过 BIOS 冷启动并打开 OS_ROOT shell。`tests/run-root-shell-qemu.sh` 通过 QMP 发送 PS/2 按键，验证退格、help、文件列表、`cat`/`write`、最长 8.3 名称、同名拒绝且旧内容不变、非法名/缺失文件、超长行恢复、磁盘 ELF 子进程运行/等待/回收；之后关闭并重新启动 QEMU、挂接同一 IDE 镜像，再用 `cat` 逐字节核验内容持久化。另用隔离的满盘副本检查磁盘满提示及空文件状态，从 QEMU 物理地址 `0xB8000` 读取 VGA 文本，并回归串口交互和缺盘 fail-closed。兼容模式 `run-qemu.sh` 仍检查原双 CPL3 任务的 ELF、IPC 阻塞/唤醒、权限拒绝、页故障和合法调度切换。负向 ELF QEMU 脚本显式使用兼容模式，分别启动坏 magic 与含 W+X `PT_LOAD` 的 ELF，并要求内核报告拒绝原因后退出。timer 测试仍单独验证 PIT IRQ0 抢占和跨 syscall/抢占的 x87/SSE 状态保留。

`tests/run-ata-pio-qemu.sh` 把 BIOS 启动 floppy 与独立 16 MiB primary-master IDE raw 镜像连接到同一 QEMU。内核通过 IDENTIFY 读取 LBA28 容量，实测 LBA 42 的 256-word PIO 写入、FLUSH CACHE 和读回；随后启动全新的 QEMU 进程，只读同一镜像验证冷启动后数据保留。其他阶段检查无盘探测、设备返回的 ATA ERR/错误寄存器，以及容量边界和 LBA28 上界在发出硬件 I/O 前被拒绝。`tests/run-ata-pio-tests.sh` 覆盖状态解析、错误分类、LBA28 范围与有界轮询超时。

`src/fat16.rs` 实现有界 FAT16 superfloppy 读写：只接受 512-byte sectors、合法 FAT16 簇数和固定根目录中的 ASCII 8.3 文件名；校验 BPB/容量/元数据区、文件长度、FAT 簇链、路径与每个 LBA，单文件上限 61,440 字节。新建只使用空闲固定根目录项并拒绝重名；写入限于新建文件的顺序追加，更新数据与两份 FAT 后才发布目录项，不支持覆盖或任意偏移写。`tests/run-fat16-tests.sh` 使用稀疏内存块设备覆盖坏 BPB、非法/重复名称、根目录满、簇链环/坏簇、跨簇写、满盘及数据/FAT/目录/设备写错误。`tests/run-fat16-qemu.sh` 创建独立 16 MiB FAT16 主盘镜像，检查文件字节 CRC 与镜像中的 ELF 一致、ELF loader 接受该文件且任务实际进入 CPL3，并验证坏卷、路径穿越、缺失文件、声明容量越界和无设备时 fail-closed。

FAT16 启动模式提供 CPL3 文件 syscall：`RAX=10` 的只读 `open` 接收 `RDI=以 NUL 结尾的 ASCII 8.3 路径` 并返回 task-local fd；`RAX=11` 的 `read` 使用 `RDI=fd, RSI=用户输出缓冲区, RDX=字节数`，返回实际字节数、EOF 时返回 0；`RAX=12` 的 `close` 接收 `RDI=fd`。`RAX=19` 的 `create` 接收 `RDI=路径`，只独占创建新文件并返回可写 fd；已有文件返回 `EEXIST=-17`。`RAX=18` 的 `write` 使用 `RDI=fd, RSI=用户输入缓冲区, RDX=字节数`，仅接受 `create` 返回的可写 fd，并从当前文件末尾顺序追加；没有打开已有文件写入、覆盖、truncate 或 seek。每个 task 最多 4 个独立 fd；单次 read/write 最多 4 KiB，单文件最多 60 KiB。写入用户区在 ATA I/O 前先校验并复制到有界内核缓冲区；读出也先使用内核缓冲区再复制到用户页。每个 ATA 扇区写成功前执行 `FLUSH CACHE`。错误以负 errno 返回，包括 `ENOENT=-2`、`EBADF=-9`、`EACCES=-13`、`EFAULT=-14`、`EINVAL=-22`、`EMFILE=-24`、`EFBIG=-27`、`ENOSPC=-28`、`ENAMETOOLONG=-36`、`EIO=-5` 和 `E2BIG=-7`。Exit、用户 fault 与 root reap 会清空该 task 的描述符表。`tests/run-fat16-user-abi-qemu.sh` 用一次性镜像在 QEMU 中实际创建/写入并 flush，再启动独立 QEMU 冷启动并精确读回；同时验证只读 fd 写入拒绝、无效路径/指针、请求上限、另一 task 的 fd 隔离及 task 清理。

`tests/run-idle-task-qemu.sh` 使用独立 ELF 先令 task B 阻塞在 IPC receive，再令 task A 睡眠 5 个 PIT tick。两者均为 Blocked、没有 Ready task 时，scheduler 切换到专用 CPL0 idle 栈并执行 `sti; hlt`；PIT IRQ 到期后将 task A 置为 Ready，从 IRQ handler 选择其保存的用户 trap frame，`iretq` 恢复到 CPL3。测试还要求 task A 实际报告恢复、发送 IPC 唤醒 task B 并让 task B 恢复运行，最后检查 core 审计与任务状态。

FAT16 task ABI `RAX=36` 是有界 IPC receive，`RDI=timeout_ticks`（基于内核单调 PIT tick）。已有消息优先返回 payload/发送者/sequence 到 `RAX`/`RDX`/`RCX`；空队列且 timeout 为 0 时立即返回 `ETIMEDOUT=-110`，timeout 大于 0 时阻塞等待。任务恢复后应重试同一 syscall：有消息返回消息，deadline 到期返回 `ETIMEDOUT=-110`；重试不会重置原 deadline。若 deadline 到期后才到达消息，超时结果先返回，消息仍保留在 mailbox。`tests/run-fat16-process-spawn-qemu.sh` 由 task 11 实测 2-tick timeout，并同时验证 parent wait/reap 与 orphan cleanup。

FAT16 task ABI `RAX=37` 是 direct-child 有界 wait：`RDI=child_id`，`RSI=timeout_ticks`。零预算轮询可等待状态；正预算在 PIT tick deadline 阻塞。deadline 到期返回 `ETIMEDOUT=-110` 并以 `RDX=0` 区分 child 状态；child 已结束时返回 signed exit status 于 `RAX`、child ID 于 `RDX`，syscall 37 在返回终态时内部以 `ReapChild` 自动回收 child；用户态无需也不应再次调用 `ReapChild`。timeout 不终止/回收 child，下一次 wait 仍可取得其状态。时间单位是内核 PIT ticks，不承诺纳秒级墙钟精度。进程 QEMU 场景验证 task 11 在 3 ticks 超时后继续运行，最终以 exit status `-110` 被后续 wait/reap。

`RAX=14` 的无超时 child wait 在成功时返回 signed child exit status 于 `RAX`、child ID 于 `RDX`；错误返回负 errno 且 `RDX=0`，因此合法的负 child exit status 不会与 wait 错误混淆。当前审计账本固定有界；触发 `AuditFull=-5` 时 wait/reap fail-closed，root shell 明确报告审计容量已满，而不把 `-5` 显示成 child 的退出码。此版本尚无审计日志导出/轮替，达到上限后需重启才能恢复后续审计写入。`tests/run-root-shell-qemu.sh` 用真实 BIOS 串口 Shell 压测该边界。若终态 WaitChild 恰好占用最后一个审计槽，后续隐式 ReapChild 返回 `AuditFull`，syscall 返回 `RAX=-5,RDX=0` 且保留终态 child 的运行时资源，不伪造退出码或触发内核 fatal；`tests/run-root-shell-audit-wait-reap-full.sh` 以 255→256 精确注入回归覆盖该路径。

`tests/run-process-lifecycle-qemu.sh` 由 OS root 在内核启动流程中创建一个不可信 CPL3 child。child ELF 在构建时生成并作为内核预载模块嵌入，再经同一 ELF64 loader 校验；这不是从文件系统读取的运行时动态加载。child 获得独立 CR3、用户栈、内核栈、私有页和单调递增的 task ID；QEMU 验证它实际运行于 CPL3、用户态创建 `SystemService` 被拒、退出时 mailbox 清空。root 在切出 child 后清除页表映射和资源，再 reap 并复用第一个 child slot，随后启动 replacement 并再次验证退出/回收。此测试构建有 4 个 runtime user slots：两个既有回归任务和两个可复用 child slot，此场景仅使用其中一个子槽；不是通用多进程或文件系统执行环境。

`tests/run-user-fault-isolation-qemu.sh` 通过 BIOS floppy 冷启动，让独立 CPL3 child 4 执行真实 `ud2`（#UD），child 5 读未映射用户页触发 #PF，child 6 对 present 的 DPL0 IDT gate 执行 `int $0x81` 触发 #GP。两名健康 CPL3 sibling 在每次 fault 前后继续运行；内核按真实 vector、硬件 error code 和 #PF 的 CR2 记录 fault，将当前 task 标记为 `Faulted` 并立即切出，再由 root 在后续调度点清空 mailbox、清除页表/栈资源、reap task 并复用 child slot。测试先给 child 4 留下待处理 IPC 消息，再验证 fault 时邮箱清空。`run-kernel-exception-qemu.sh` 另在 CPL0 执行 `ud2`，要求内核记录 vector 6 后 fail-closed 停止，不走用户 task containment。`run-trap-frame-tests.sh` 与 kernel-core host tests 覆盖归一化 error slot 和 faulted task 清理/reap。

## 物理页框分配与回收

`src/boot.S` 在离开 BIOS real mode 前通过 `INT 15h, EAX=E820h` 查询物理内存图，最多收集 32 条记录；BIOS 的 20/24-byte 返回项会归一化为 24-byte handoff 项。carry、错误 `SMAP` 签名、非法返回尺寸、条目溢出、缺图、截断、零长度、地址加法溢出或任意 E820 区间重叠都会让内核 fail-closed，不初始化 allocator。内核只把完整落在启用状态 E820 type-1 区间、且不与保留范围相交的 4 KiB 页加入 bitmap；非 usable 类型、holes、低端 BIOS/设备区、kernel image/BSS（含静态 paging 与栈）、E820 buffer/header、ELF staging 和 boot transition stack 均不会进入池。没有 UEFI 支持。

此版本管理范围为 `[0x00100000, 0x40000000)`（1 MiB 至 1 GiB，不含末端）。引导页表以 2 MiB supervisor-only 页 identity-map `[0,1 GiB)`，allocator 不会返回超出 CPU 当前映射的物理页；超过 1 GiB 的 E820 条目数量与其超界字节数会打印统计，但这些范围永不分配。QEMU BIOS runner 的串口实际验收覆盖 `-m 32M`、`-m 64M` 与 `-m 128M`，其中 128 MiB 配置必须暴露超过旧 64 MiB cap 的 managed frames。独立高帧 runner 用 `-m 128M` 逐一消耗并保留所有 `≤64 MiB` 的可用帧，再确认真实 CPL3 child 的代码页、CR3、用户栈和内核栈均位于 `>64 MiB`，代码页 PTE 为 present/user 且 child 实际运行。运行时打印 E820 count、每条 base/length/type/attributes、cap 外统计及 allocator total/free；动态 child 的关键帧还须通过同一 E820 bitmap 的 usable/not-reserved 断言。启动期 ELF scratch 与 idle 栈仍是静态内核 BSS 对象，不由本 allocator 管理。

两个基础用户 task 与之后动态创建的 child 都通过所有权记录管理其 CR3 页表树和栈/用户页帧。child 的页表帧、ELF 映射页、用户栈、私有页及内核栈由池中独立物理页框支持；任务只在全部资源成功分配并完成映射后才注册，部分分配或映射失败会回滚并清零已取得帧。Exit/fault 后由 root 在切离该 task 后按其所有权清除映射并释放帧，释放时清零；replacement 会验证复用同一组帧且内容全零。池耗尽时拒绝创建 child，不留下已注册任务或部分资源。

`tests/run-frame-allocator-tests.sh` 覆盖池边界、64 MiB 旧 cap 边界、1 GiB 独占末端、cap 外统计、页对齐、holes、低端与高端 reserved overlay、重叠拒绝、entry count/size、截断、SMAP handoff 签名、状态失败、长度溢出、kernel/boot reservations、唯一分配、耗尽、拒绝释放非 managed 页、回收再分配和整页清零。`tests/run-frame-allocator-qemu.sh` 使用 24 帧测试池验证两个 CPL3 task 的 CR3/代码/栈帧不同、child 分配不足时部分回滚、池耗尽时新 task 被拒绝且既有任务继续运行。`tests/run-e820-qemu.sh` 冷启动真实 BIOS，并在 32/64/128 MiB 三种 QEMU RAM 配置下检查 E820 ranges/count、usable/free 帧数和动态 child 关键帧资格；另以 1 MiB RAM 负测确认未覆盖的 bootstrap stack 在首次写入前 fail-closed；`tests/run-high-physical-frame-qemu.sh` 专门耗尽低帧后，在高物理页映射下运行 CPL3 child 并检查回收、清零与同帧复用。process lifecycle 与 fault isolation QEMU 测试额外验证 exit/#UD/#PF/#GP 后的 9 帧回收、free count 恢复、清零和同帧复用。

## 有界按需匿名页

每个 CPL3 地址空间在 ELF 装载范围之后预留最多 16 个 4 KiB 匿名堆页，虚拟地址范围为 `[0x401ee000, 0x401fe000)`；每个任务从空堆起点 `0x401ee000` 开始，break 按字节变化并独立保存在该任务运行时状态中。syscall 9 使用 `RAX=9`、`RDI=请求的绝对 break 地址`，返回值 `RAX` 是新 break；传入 `RDI=0` 查询当前值。合法请求必须在含闭合上界的 `[0x401ee000, 0x401fe000]` 内。越界或内部释放校验失败时返回旧 break，保持 break、页表和页框所有权一致。缩堆仅回收完全落在新 break 之外的页：先预检 PTE 与帧所有权，再原子验证批量释放，清除映射、失效 TLB 并清零帧；增长本身不预先分配，首次读写缺页才按需分配零页。上方仍分别保留任务私有页与用户栈，ELF loader 不得占用堆区；缺页路径只接纳堆窗口内且低于当前 byte break 的 non-present 用户访问。页框属于当前 task 的 CR3 与所有权记录，child 被 root reap 时与其余资源一起清零回收；窗口外访问、break 以上访问、对现有只读页的写保护错误及其他异常仍按用户故障隔离处理。

`tests/run-demand-page-tests.sh` 覆盖允许/拒绝的 fault 分类；`tests/run-demand-paging-qemu.sh` 让 task 2 与 root 创建的 child task 4 分别触碰相同两个虚拟页，实际验证读到零、写入保持、各自 CR3 映射到不同物理帧、PTE 的 present/user/RW/NX 位，以及 child 退出后的帧清零与回收。`tests/run-brk-tests.sh` 覆盖 break 转换、非页对齐边界及批量释放计划；`tests/run-brk-qemu.sh` 实测查询、非法请求回滚、跨页读写、缩堆后重扩读零、task/child 的同虚拟地址隔离、child 帧回收，以及缩堆后访问被拒并作为用户 #PF 隔离。当前堆仍严格限于预留的 16 页和单层 2 MiB 用户映射窗口；没有通用堆分配器、`mmap`、按需文件映射、写时复制、换页或超出窗口的扩展。

## 硬件加载与隔离路径

- BIOS stage1 必须保持 512 字节并以 `0x55AA` 结尾；它从软盘 LBA 1–4（CHS sector 2–5）逐扇区把固定 4 扇区 stage2 载入 `0x8000`，失败时经 debugcon 报错并停机。stage2 从 LBA 5 开始逐扇区加载 kernel payload 与需要时的 staging ELF 到物理 `[0x10000, 0x80000)`，总上限 896 扇区；单次 BIOS 传输固定为一个扇区，避免跨 track、DMA 边界和段内 offset 回绕。每扇区最多重试三次并重置 BIOS 设备；读取成功后对完整的扇区填充 payload 校验 CRC-32，大小元数据或 CRC 不合法时 fail-closed。CRC 用于发现损坏/截断，不是启动介质真实性认证。FAT16 启动的 `INIT.ELF` 来自 IDE 根盘，不占 floppy staging 扇区；兼容及其他非 FAT16 模式仍可 staging ELF，staging 上限为 120 扇区（61,440 字节，结束于 `0x8F000`）。`boot.S` 在 real mode 从独立 `0x1000` buffer 查询最多 32 条 E820 entries，handoff header 位于 `0x700`；两处均在 1 MiB 以下并显式保留。进入保护模式后，汇编先把 ELF（若有）搬到物理地址 `0x80000`，再清理内核 BSS；kernel 当前链接在 `0x10000`，自身 BSS/静态页帧必须低于 `0x80000`。保护模式与长模式早期使用 `0xA0000` transition stack；进入 Rust `kernel_main` 前切换到 E820 帧池起点处预留的 256 KiB 物理 bootstrap stack（`0x00100000..0x00140000`）。首次写 stack 或 canary 之前，`boot.S` 先校验 E820 handoff，并以顺序无关的区间合并验证整段连续覆盖于 enabled type-1 RAM；相邻可用区间允许合并，任何 hole、disabled/非 RAM overlap 或无效 handoff 都通过 debugcon fail-closed 停机。低端 4 KiB canary 在 Rust 入口及首个用户任务启动前检查；该范围由 frame allocator 显式保留，避免大型初始化栈覆盖 BIOS ELF staging。canary 是软件检查，不是硬件 guard page。
- `src/elf_loader.rs` 以固定容量、无动态分配的方式解析真实 ELF64 header 和 program headers，校验 little-endian、x86_64、`ET_EXEC`、文件/地址边界、加法溢出、ELF `p_align`、入口及段页权限。它把每个 `PT_LOAD` 的文件字节复制到新分配的虚拟页，并清零 `p_memsz - p_filesz` 的 BSS；因此文件偏移按 ELF `p_align` 校验，不要求与虚拟地址的 4 KiB 页内偏移相同。紧凑用户 ELF 使用 512-byte `p_align`，但各段仍映射到独立 4 KiB 页并保留段权限。当前最多 4 个非重叠 `PT_LOAD`、16 个 4 KiB 页；用户页表窗口为 `0x40000000` 起的 2 MiB，其中 ELF 可装载区域截止于按需匿名页堆起点 `0x401ee000`，再往上是 16 页堆、任务私有页与用户栈。
- 普通 smoke 中，task A 运行由独立源文件生成、从 floppy 载入的 ELF，包含只读可执行 text 和独立可写 data 两个 PT_LOAD；task B 使用内核内置的小型回归镜像。进程生命周期测试再为 root 创建的 child 用现有 loader 验证预载 ELF 模块。每个运行中的用户任务分别有 PML4/PDPT/PD/PT、ring0 栈和 CR3；共享内核 identity map 的叶项保持 supervisor-only，用户映射只在自己的页表中可见。
- ELF `PT_LOAD` 必须有 `PF_R`；`PF_W | PF_X`、未知权限位和未知非空 program header 一律拒绝。文本页按只读/可执行映射，写页按可写映射；若 CPU 支持 NX，非执行页被标为不可执行。用户 ELF 段不能覆盖固定栈或私有页。用户页不会获得 supervisor 权限。
- 内核以 `iretq` 进入 CPL3。用户通过 DPL3 `int 0x80` 门调用限量 ABI：受限报告、协作 `YieldSelf`、定时 `SleepSelf`、`ExitSelf`、由内核策略核心裁决的 `TerminateTask`，以及 IPC send/receive。调用身份来自内核调度器状态而不是用户寄存器。IDT 对 #UD（vector 6，无 CPU error code）、#GP（13）和 #PF（14）使用对应的归一化入口；只有确认来源为 CPL3 且 CS/SS selector 正确，才将这三个向量隔离为当前 task 的 `Faulted` 状态。内核记录 vector/error code 与 #PF 的 CR2，清空该 task 的 IPC mailbox，再切换到健康用户 task 或 idle；root 随后清除 child 地址空间/栈并 reap。相同异常若来自 CPL0，或向量/上下文格式不支持，则 fail-closed 停止内核，不将它误记为用户 task fault。
- `src/ata_pio.rs` 在 primary-master legacy IDE 设备上实现同步、轮询式 ATA PIO LBA28 单扇区读写：IDENTIFY 校验 LBA 支持与容量，访问按 512-byte sector 限界；BSY/DRQ/ERR/DF 状态均有固定上限轮询和错误返回，写入后只有设备支持 FLUSH CACHE 时才报告成功。全局原子锁与本地关中断覆盖整个命令/数据/flush 序列，避免任务或 CPU 间交错；CPL3 的 TSS I/O bitmap 仍禁止直接访问 ATA 端口。当前只探测 primary master，不处理 IRQ14、中断/DMA、多扇区队列、分区或文件系统，也没有 CPL3 块设备 syscall。
- `src/fat16.rs` 与 `tests/fat16_tests.rs` / `tests/run-fat16-tests.sh`：无分配 FAT16 根目录 8.3 文件读取、独占新建和有界顺序追加；`tests/run-fat16-qemu.sh` 验证 ATA 磁盘文件被 ELF loader 接受并实际执行，`tests/run-fat16-user-abi-qemu.sh` 验证 CPL3 写入经 ATA PIO/FLUSH CACHE 后可在独立冷启动精确读回。写入失败时实现会尽力回滚；FAT16 未实现日志，持续介质故障下不能保证元数据原子一致，未回收簇可能暂时占用空间。当前仅支持 raw superfloppy 卷，不扫描 MBR/分区、不支持子目录/LFN、覆盖写或写入既有文件；没有 CPL3 块设备 syscall。
- IPC 使用 syscall 5 发送（`rdi=目标 task ID`、`rsi=64-bit scalar payload`；成功时 `rax=0`、`rdx=内核消息序号`），syscall 6 接收（成功时 `rax=payload`、`rdx=内核记录的 sender task ID`、`rcx=sequence`）。每个 task 独立固定容量队列最多 8 条，FIFO；空队列会将调用者标为 Blocked 并切出，不向用户态返回，直到合法发送入队并将其唤醒为 Ready；恢复后 syscall 返回 `-12`，用户程序应立即重试以取走消息。队列满返回 `-11`，发送失败不会唤醒收件人。只有非 root 同 parent、同 run ID、同 session ID 的活动/就绪/阻塞任务可互通；job ID 不单独授权或拒绝 IPC。队列记录的发送者来自 trap 当前 task，而非用户 payload；payload 是标量，不接受或解引用用户指针。task 退出、终止或故障时其接收队列会清空；root 仍可终止阻塞任务。阻塞及每次发送/接收和被拒绝的尝试均写入有界 syscall audit。
- `brk` 使用 syscall 9：`RAX=9`、`RDI=绝对 break 地址`、返回 `RAX=新 break`；`RDI=0` 查询，非法地址或失败回滚返回旧值。仅允许范围 `[0x401ee000, 0x401fe000]`，每个 CPL3 task 的 break 和页框所有权互相独立；其余地址空间不受此调用改变。
- timer-preemption 构建把 PIT 设为 100 Hz，PIC remap 后只开放 IRQ0；普通 IPC smoke 则屏蔽 IRQ0，确保接收者先阻塞。vector 32 的硬件中断帧由 IDT stub 保存；CPL3 IRQ0 可调用 core `timer_preempt`，切换保存帧、TSS `RSP0` 和 CR3，再由 `iretq` 恢复另一用户任务。若没有 Ready 任务但仍有 Blocked 用户任务，内核改切到专用 idle 栈执行 `sti; hlt`；idle 中的 IRQ0 推进 core deadline，只将到期 sleeper 置为 Ready，再从 idle IRQ 直接选择其已保存的 CPL3 trap frame。IPC-blocked 任务不会被定时器错误唤醒，仍须由授权消息唤醒。每个用户任务有独立、16 字节对齐的 512-byte `FXSAVE64` 区；idle IRQ 使用独立 FPU 保存区，避免覆盖阻塞用户帧的 x87/SSE/MXCSR 状态。独立 timer-preemption 计数器不占用有限容量 syscall audit；QEMU 已验证硬件 tick、idle 唤醒、用户帧恢复与既有的双向抢占/FPU 保留。

异常处理只把 #UD、#GP、#PF 纳入用户任务 containment；其他 CPL3 异常目前报告为 unsupported 后 fail-closed，尚无逐任务恢复策略。内核态异常（包括当前未专门恢复的 double fault、NMI、machine check、保护错误和其他同步异常）均停止内核；本测试验证的是同步 #UD 的 CPL0 路径。此范围不替代异常栈、IST/双重故障恢复、SMP 或生产级 panic/recovery 设计。

## 加载器当前边界

这是有边界的静态启动介质加载器，不是完整文件系统或通用动态进程执行环境。只接受 64 位 little-endian x86_64 `ET_EXEC`，最多 4 个不共享页的 `PT_LOAD`，总计不超过 16 页；BIOS stage2 最多加载 896 扇区（kernel 与可选 ELF 合计），stage1 固定为 4 扇区的 stage2 提供入口，独立 staging ELF 最多 120 扇区。`tests/run-bios-multistage-qemu.sh` 在真实 QEMU BIOS 下验证超过 120 扇区的大内核、FAT16 OS_ROOT shell 与 child ELF，并验证损坏和截断 payload 在 CRC/BIOS 读取路径 fail-closed。`ET_DYN`/PIE、动态链接、解释器、重定位、共享页段合并、未知 program header/权限位、分区扫描、FAT16 以外的完整通用文件系统、异步/多扇区块队列、DMA 和用户态块设备 syscall 均未实现；FAT16 文件 syscall 仅限上一节所述的 `open/read/close/create/write`，只可独占新建根目录文件并顺序追加，不支持覆盖或 seek。块访问目前仅限 primary-master ATA PIO LBA28 单扇区 API。ELF 载入只做格式与边界/权限校验，不验证签名或启动介质真实性。若 CPU 不支持 NX，loader 仍拒绝 W+X 段并保持代码页只读，但硬件无法禁止数据/栈页执行。物理页框池依据 BIOS E820 管理 `[1 MiB,1 GiB)`；超过 1 GiB 的范围只计数、不分配。allocator 的实测高帧路径依赖当前 1 GiB identity map；启动期 ELF scratch/idle 栈仍是静态 BSS 对象。运行时有两个基础任务槽和两个可复用子槽，不是可并发扩展的通用进程表。IPC 当前只支持同一 parent/run/session 的 64-bit 消息队列（每 task 8 条）、一个阻塞接收者在入队成功后被唤醒，没有共享内存、端点名称、跨 session 通信或权限委托。所有任务阻塞时现在会进入内核 idle loop，不再走 final-invariant failure-exit；此里程碑只实现 PIT tick deadline 睡眠与 IRQ0 驱动唤醒，不是通用等待队列，IPC-blocked 任务仍等待授权消息。定时器调度只支持单核双用户任务和 idle 中的 IRQ0；AVX/AVX-512/更高 xstate 保存未实现。用户态上下文仅保存 legacy x87/SSE 区（MXCSR 与 XMM0–15），`CR4.OSXSAVE` 未启用；IRQ0 以外的 PIC IRQ 保持屏蔽，也没有通用用户进程管理。
因此，本版本可实测从 BIOS floppy 载入独立构建的 ELF64、校验 `PT_LOAD` 并以用户权限执行；它不等于通用 Unix ELF ABI、生产级 OS 或经全面审计的恶意代码沙箱。

## 相关实现

- `src/boot_sector.S` / `src/boot_stage2.S`：512-byte BIOS stage1、固定 4-sector stage2、逐扇区 CHS 载入、有限重试、payload CRC 与 fail-closed 错误；由 `tests/run-bios-multistage-qemu.sh` 验证大内核及损坏/截断镜像。
- `src/boot.S`：BIOS real-mode E820 discovery/handoff、保护模式 staging 拷贝、长模式启动、x87/SSE 启用、GDT/IDT/TSS、trap stubs、idle 栈切换、FXSAVE64/FXRSTOR64 和 `iretq`。
- `src/ata_pio.rs`：primary-master ATA PIO LBA28 IDENTIFY、范围校验、单扇区读写、状态超时、错误处理与 FLUSH CACHE；由 `tests/run-ata-pio-tests.sh` 和 `tests/run-ata-pio-qemu.sh` 覆盖。
- `src/elf_loader.rs`：固定容量 ELF64 parser/loader；`tests/elf_loader_tests.rs`：host 单元测试。
- `src/user_task_a.S` / `user_elf_compact.ld`：BIOS staging 用户 ELF 的紧凑静态链接布局；独立 RX/RW PT_LOAD 映射仍按虚拟页分离。`user_elf.ld` 继续供构建时预载的 child ELF 使用。
- `src/user_task_a_idle.S`：idle 测试专用定时睡眠任务；`tests/run-idle-task-qemu.sh`：全部用户任务阻塞、进入 CPL0 idle、PIT 唤醒和 CPL3 恢复的 BIOS/QEMU 验收。
- `src/user_task_a_process.S` / `src/user_task_process_child.S`：进程生命周期测试的基础任务与预载 child ELF；`tests/run-process-lifecycle-qemu.sh`：root 创建、CPL3 执行、拒绝提权、退出清理、延迟回收和 child slot 复用的 BIOS/QEMU 验收。
- `src/user_task_a_fault.S` / `src/user_tasks_fault.S` / `src/user_task_fault_child.S`：fault containment 测试的两个健康 sibling 与三种异常 child；`src/trap_frame.rs` 和 `tests/run-trap-frame-tests.sh`：归一化 trap-frame ABI/错误码 host tests；fault 与 CPL0 负测由 `tests/run-user-fault-isolation-qemu.sh`、`tests/run-kernel-exception-qemu.sh` 验收。
- `src/frame_allocator.rs` 与 `tests/frame_allocator_tests.rs`：E820-validated 有界物理页框 bitmap allocator/host tests；`tests/run-frame-allocator-qemu.sh`：物理帧隔离、分配失败回滚、耗尽拒绝和既有 task 继续执行的 QEMU 验收；`tests/run-e820-qemu.sh`：BIOS map 与 32/64/128 MiB RAM matrix 实测。
- `src/demand_page.rs`、`src/user_task_a_demand.S`、`src/user_task_demand_child.S` 与 `tests/demand_page_tests.rs`：有界 fault 分类、两个 CPL3 task 的匿名零页访问和 child 页框回收；由 `tests/run-demand-page-tests.sh` 与 `tests/run-demand-paging-qemu.sh` 验收。
- `src/brk.rs`、`src/user_task_a_brk.S`、`src/user_task_brk_child.S` 与 `tests/brk_tests.rs`：动态 break 验证、每任务堆帧所有权及子任务隔离；由 `tests/run-brk-tests.sh` 与 `tests/run-brk-qemu.sh` 验收。
- `src/user_tasks.S`：task B 的内置回归镜像。
- `src/main.rs`：启动介质映射、页表权限映射、受限 syscall、异常隔离、调度、VGA/PS2 与串口控制台。
- `build.sh` / `run-qemu.sh`：软盘镜像构建及正向 QEMU 验收；`tests/run-elf-rejection-qemu.sh`：负向拒绝验证。

## 双子进程验收

FAT16 spawn 测试在 IRQ0 屏蔽下同时保留子任务 4、5，第三次创建返回 EAGAIN。两个 OS_ROOT 子进程对彼此的 IPC send/receive 按 ROOT capability 拒绝；测试核验审计中的双方 Denied 和无消息交付。基础非 root sibling 的允许 IPC 由 scheduler/核心测试另行覆盖。父任务等待 4 时阻塞，等待已退出的 5 时直接回收；6 验证文件描述符隔离，7 故障，8 复用槽。最终检查五次回收及空闲帧基线。协作调度、定时抢占与 idle 唤醒共用四槽扫描。process-spawn 另有 PIT 模式：四个用户任务各被 IRQ0 抢占两轮，分别核对 R15、XMM15、MXCSR 与 x87 控制字。这只证明该单核场景中的任务切换保存，不证明多核并行。
