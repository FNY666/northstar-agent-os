# Northstar x86_64 CPL3、ELF64 用户程序加载与 legacy FPU 上下文

这是独立 BIOS 启动的 Northstar 自研 OS x86_64 内核目标。QEMU 冷启动后，内核在 CPL0 建立内核级 `OsRoot` principal（ID 1）和 root 控制 task（ID 1），默认再创建继承 `OS_ROOT` 身份的 CPL3 shell task 与一个不可信用户任务。root 身份属于 Northstar OS 内核，不是 Linux 宿主 root，也不是对现有 Android/Linux 设备的替换或越狱方案。

## 构建与 QEMU 验收

需要 Rust stable、`x86_64-unknown-none`、GNU binutils、GCC、Python 3 和 QEMU x86 系统模拟器：

默认构建会生成 BIOS floppy 内核镜像和 16 MiB FAT16 primary-master IDE 根盘镜像，后者包含 `INIT.ELF`（OS_ROOT shell）、`CHILD.ELF`（用于验证启动后执行）、`README.TXT` 和 `HTTPGET.ELF`。内核从 FAT16 固定根目录只读加载 `INIT.ELF`，由同一个 ELF64 loader 验证并运行；默认 shell 使用 VGA 80×25 文本控制台和 PS/2 键盘，串口同步镜像输出用于诊断。`run-qemu.sh` 默认把两张镜像都接入 QEMU。shell 提供 `help`、`pwd`、`cd [PATH]`、`list [PATH]`、`stat PATH`、`cat FILE.TXT`、`touch PATH`、`write FILE.TXT TEXT`、`append FILE.TXT TEXT`、`pwrite FILE OFFSET TEXT`、`chmod +w/-w PATH`、`cp SRC DST`、`cp -r SRC DST`、`mkdir PATH`、`rm FILE`、`rmdir DIR`、`mv SRC DST`、`run NAME.ELF`、`ping IPv4`、`udp-send IPv4 SOURCE_PORT DESTINATION_PORT TEXT`、`udp-recv PORT`、`tcp-echo IPv4 PORT TEXT`、`tcp-serve PORT [PEERS 1|2]`、`http-get URL`；监听器默认只接收一条连接，`tcp-serve PORT 2` 请求最多两个并发 peer。`list` 默认浏览当前工作目录（启动时为根目录），`list PATH` 按当前目录解析并可浏览最多四段的 8.3 路径；每页最多 32 项，每目录扫描上限为 4,096 项，目录名以 `/` 结尾。`stat PATH` 只读查询最多四段的 FAT16 8.3 路径，普通文件返回目录项记录的字节数，目录返回类型标记；它复用目录分页读取，每页最多 32 项、每目录最多扫描 4,096 项，不读取文件内容。`cat`、`touch`、`write`、`append`、`pwrite` 和 `cp` 支持根目录或既有子目录路径；`cat` 和单文件 `cp` 以块流方式处理最多 61,440 字节的文件，`cp` 仅创建新目标并在失败时清理部分副本。`cp -r SRC DST` 由 OS_ROOT-only syscall 74 实现，复制普通文件与目录组成的树；源、目标各最多 4 个 FAT 8.3 路径组件、树最多 256 个条目，目标必须不存在且父目录已存在。复制前会校验来源并预检所需 clusters，目标目录可按需扩展，目录扩展簇也纳入复制前的空间预检；已打开文件、不支持的目录项及复制到源目录自身子树都会拒绝。介质写入失败会尝试删除部分目标；若清理写入也失败，目标可能保留部分内容。`touch` 只独占创建空文件，不更新既有文件或覆盖同名项；`write` 只独占创建非空文件，不覆盖或截断同名文件；`append` 仅向既有可写文件末尾追加，不创建或覆盖文件；`pwrite FILE OFFSET TEXT` 覆盖既有字节或从 EOF 连续扩展，偏移为十进制且必须在 `0..EOF`，不创建空洞；文件须已存在且可写，单文件上限为 61,440 字节；shell 输入行上限为 640 字节，磁盘空间不足时新文件可能保持为空。`mkdir` 只创建路径末端目录且要求父目录已存在；嵌套子目录在条目槽用尽时可按需追加 cluster，最多扫描 4,096 项；固定根目录容量不变。缺盘、坏卷或缺少 `INIT.ELF` 会明确拒绝启动并 fail-closed；FAT16 启动支持 LBA 0 superfloppy 与 primary-master ATA 磁盘上的单个 MBR FAT16 主分区（唯一候选类型为 0x04、0x06、0x0E）；严格校验 MBR/VBR 签名、活动标志、分区范围与重叠、hidden sectors 与 BPB 长度，并拒绝扩展/GPT、多候选和 LFN。

默认 OS_ROOT shell 的 `df` 显示 FAT16 可分配数据簇的总字节数、空闲字节数与空闲簇数；统计前扫描完整 FAT，并在镜像不一致或读取失败时拒绝给出数字。容量按簇取整，不包含 FAT、固定根目录等元数据区。

`http-get URL` 启动 FAT16 根目录中的 `HTTPGET.ELF`，URL 参数最多 128 字节；客户端使用 HTTP/1.0 GET，响应头最多 256 字节、响应体最多 256 字节、完整响应最多 512 字节，并打印状态码和响应体。域名通过 DHCP 租约提供的 DNS 配置解析，IPv4 字面地址可直接连接。`tests/http_user_hostname_qemu.py` 的默认 shell QEMU 场景验证键盘命令、DHCP、DNS、TCP 请求和 FAT16 响应内容。

默认 FAT16 根目录也包含 `HTTPD.ELF`；OS_ROOT shell 的 `http-serve`（不带参数）启动只读 HTTP responder，逐个处理最多五条 TCP 8088 `Connection: close` 请求，达到上限或 accept 有界空闲超时后关闭 listener、退出子任务并恢复 shell 提示符。内核只在 shell 启动该指定 ELF 时授予所需的服务端 TCP 能力；它不能调用 connect、DHCP 或 UDP，普通 shell 子任务也不会继承网络权限。服务端路径、协议与大小边界见 [`README.http-user-client.md`](README.http-user-client.md)。`tests/http_user_hostname_qemu.py` 的真实 QEMU 场景验证顺序请求、精确 FAT16 文件响应、请求上限、空闲退出、子进程回收和权限隔离。

`NORTHSTAR_SERIAL_SHELL=1 ./kernel/northstar-kernel-x86_64/run-qemu.sh` 可启用串口交互后端作兼容/诊断用途。VGA/PS/2 默认路径使用 set-1 扫描码、有界 64-byte 键盘队列及 640-byte 行编辑器；队列饱和会丢弃新字节并让当前行丢弃到 Enter 后恢复。

旧的软盘 ELF 与双不可信任务 smoke 路径保留为显式兼容模式：`NORTHSTAR_COMPAT_BUILD=1 ./kernel/northstar-kernel-x86_64/build.sh` 构建它，`NORTHSTAR_COMPAT_BUILD=1 ./kernel/northstar-kernel-x86_64/run-qemu.sh` 运行原 smoke 验收。兼容模式不包含 OS_ROOT shell 或 FAT16 启动逻辑。

```sh
rustup target add x86_64-unknown-none
./kernel/northstar-kernel-x86_64/tests/run-elf-loader-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-ata-pio-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-ata-pio-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-fat16-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-fat16-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-fat16-mbr-qemu.sh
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
./kernel/northstar-kernel-x86_64/tests/run-pci-network-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-tcp-tests.sh
./kernel/northstar-kernel-x86_64/tests/run-e1000-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-udp-user-api-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-user-dns-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-http-user-api-qemu.sh
./kernel/northstar-kernel-x86_64/tests/run-root-shell-network-qemu.sh
```

默认 `build.sh` 会编译 `src/user_task_root_shell.S`，把 `INIT.ELF` 和磁盘子程序 `CHILD.ELF` 放进生成的 FAT16 根盘；也可用 `NORTHSTAR_USER_ELF=/path/to/program.elf` 替换 `INIT.ELF`，并由内核 loader 校验。FAT16 启动直接从 IDE 根盘加载 `INIT.ELF`，不把它追加进 BIOS floppy payload。BIOS stage1 只负责读取固定 4 扇区 stage2；stage2 再逐扇区加载 kernel 与可选 staging ELF。总 payload 的上限由物理载入窗口决定，为 896 扇区（`[0x0e000, 0x7e000)`）；单独 staging 的软盘 ELF 仍限制为 120 扇区。非 FAT16 的软盘 ELF/兼容路径继续使用 staging ELF，兼容模式选用旧的 `src/user_task_a.S`。构建产物默认位于 `build/`；可用 `NORTHSTAR_KERNEL_BUILD_DIR=/some/path` 指定隔离构建目录，用 `QEMU=/path/to/qemu-system-x86_64` 指定 QEMU。

默认 `run-qemu.sh` 通过 BIOS 冷启动并打开 OS_ROOT shell。`tests/run-root-shell-qemu.sh` 通过 QMP 发送 PS/2 按键，验证退格、help、根目录和嵌套目录列表、40 项目录跨页枚举、`cat`/`touch`/`write`/`append` 根目录与嵌套文件、空文件同名拒绝、追加错误、最长 8.3 名称、同名拒绝且旧内容不变、非法名/缺失文件、超长行恢复、磁盘 ELF 子进程运行/等待/回收及 `run` 参数转发（含空格文本、128-byte 接受和 129-byte 拒绝）；并验证目录跨父目录移动、目标冲突和循环拒绝。之后关闭并重新启动 QEMU、挂接同一 IDE 镜像，再核验文本和根目录/嵌套目录中的空文件项持久化，以及移动目录的父链与嵌套文件读回和递归清理；同时验证子目录扩容、多簇树复制、冷启动读回和递归回收。另用隔离的满盘副本检查磁盘满提示及空文件状态，从 QEMU 物理地址 `0xB8000` 读取 VGA 文本，并回归串口交互和缺盘 fail-closed。兼容模式 `run-qemu.sh` 仍检查原双 CPL3 任务的 ELF、IPC 阻塞/唤醒、权限拒绝、页故障和合法调度切换。负向 ELF QEMU 脚本显式使用兼容模式，分别启动坏 magic 与含 W+X `PT_LOAD` 的 ELF，并要求内核报告拒绝原因后退出。timer 测试仍单独验证 PIT IRQ0 抢占和跨 syscall/抢占的 x87/SSE 状态保留。

OS_ROOT shell 的 `run NAME.ELF [ARGS]` 把文件名之后整段文本作为单个、不拆词的参数字节串传给新建 CPL3 子进程入口：`RDI` 指向子进程用户栈中的副本，`RSI` 是字节长度。参数最多 128 字节；超长输入在启动前拒绝。该接口不提供 shell 引号解析或 Unix `argv` 数组。

`tests/run-ata-pio-qemu.sh` 把 BIOS 启动 floppy 与独立 16 MiB primary-master IDE raw 镜像连接到同一 QEMU。内核通过 IDENTIFY 读取 LBA28 容量，实测 LBA 42 的 256-word PIO 写入、FLUSH CACHE 和读回；随后启动全新的 QEMU 进程，只读同一镜像验证冷启动后数据保留。其他阶段检查无盘探测、设备返回的 ATA ERR/错误寄存器，以及容量边界和 LBA28 上界在发出硬件 I/O 前被拒绝。`tests/run-ata-pio-tests.sh` 覆盖状态解析、错误分类、LBA28 范围与有界轮询超时。

`src/fat16.rs` 实现有界 FAT16 superfloppy 与单个 MBR 主分区读写：只接受 512-byte sectors 和合法 FAT16 簇数；只读 `open` 支持 ASCII 8.3 路径，最多 4 个组件、每个目录最多扫描 4,096 项，单文件上限 61,440 字节。文件可在固定根目录或既有子目录中独占创建并顺序追加；目录创建限于在已存在父目录下创建单个 8.3 子目录，不递归创建父路径；嵌套目录满时自动追加簇，固定根目录不扩展；顺序文件写入仅追加；有界定位写入可覆盖已有数据或从 EOF 连续扩展，不生成空洞；校验 BPB/容量/元数据区、文件长度、FAT 簇链、路径与每个 LBA。`tests/run-fat16-tests.sh` 使用稀疏内存块设备覆盖坏 BPB、非法/重复名称、子目录链、路径穿越/深度限制、簇链环/坏簇、跨簇读写、满盘及数据/FAT/目录/设备写错误。`tests/run-fat16-qemu.sh` 创建独立 16 MiB FAT16 主盘镜像，检查文件字节 CRC 与镜像中的 ELF 一致、ELF loader 接受该文件且任务实际进入 CPL3，并验证坏卷、路径穿越、缺失文件、声明容量越界和无设备时 fail-closed。

MBR 挂载只扫描四个 primary-table 项，要求至多一个活动项和唯一 FAT16 候选；允许存在互不重叠的其他主分区类型，但不挂载它们。所有卷内扇区读写（包括失败回滚）都经卷起点转换，并同时受 BPB 卷长、分区长度、设备容量和 LBA28 限制。`tests/run-fat16-mbr-qemu.sh` 通过 BIOS/QEMU 从 LBA 2048 启动，核对 `INIT.ELF` 精确 CRC、进入 CPL3 root shell、写入并冷启动读回文件、检查分区前后哨兵，并验证坏签名、歧义候选、重叠和越界分区表 fail-closed。

FAT16 启动模式提供 CPL3 文件 syscall，权限按当前运行任务的 `OS_ROOT` principal 校验。`RAX=10` 的只读 `open` 接收 `RDI=以 NUL 结尾的 ASCII 8.3 路径`，最多 51 字节、4 个非空组件，可沿 FAT16 子目录链查找；单目录最多扫描 4,096 个目录项，不接受 `.`/`..`、重复分隔符或 LFN。`RAX=11` 的只读 `read` 使用 `RDI=opaque handle, RSI=用户输出缓冲区, RDX=字节数`，返回实际字节数、EOF 时返回 0；`RAX=12` 的 `close` 接收 opaque handle；既有 `readdir` 仍只枚举、不会改变文件。句柄是 task-bound generation token，最多 4 个槽位，generation 不复用；每次操作校验当前 task 与句柄所有者，其他 task 不能借用。syscall 不保留用户指针；路径、读写缓冲区和范围先校验，数据经有界内核缓冲区复制。`RAX=19` 的 `create` 接受最多 4 段有效路径，在固定根目录或既有子目录中独占创建 8.3 普通文件并拒绝重名；固定根目录使用已有目录项；嵌套子目录满时可按需扩展。`RAX=45` 的 `mkdir` 仅 OS_ROOT 可用，接受最多 4 段有效路径并只创建最后一个 8.3 目录项；父目录必须已存在，拒绝 `.`/`..`、重复项、LFN 和超深路径，不递归创建父目录。新目录初始化 `.`/`..` 与单个已分配簇；若嵌套父目录需要扩展，先预检扩展簇和新目录簇，空间不足时返回 `ENOSPC` 且不改父目录。`RAX=47` 的 `rmdir` 仅 OS_ROOT 可用，按 `RDI=以 NUL 结尾的 ASCII 8.3 路径` 删除固定根目录或既有子目录中的单个空目录；不能删除卷根目录、非空目录、只读目录或普通文件，不递归删除。删除前验证完整目录 FAT 链、FAT 镜像一致、`.`/`..` 内容与父簇、以及卷内无其他目录/FAT 交叉引用；目录项先隐藏再释放簇，介质写故障时尽力回滚，无法确认安全恢复时保持目录项隐藏。待删目录链最多 256 簇，目录项扫描独立限制为 4,096 项；`ENOTEMPTY=-39` 表示目录非空。`RAX=48` 的 `rename` 仅 OS_ROOT 可用，按 `RDI=旧路径、RSI=新路径` 接收两个 NUL 结尾 ASCII 8.3 路径；同目录改名只更新原目录项名称，跨目录时可将已关闭的普通文件移动到已存在的目录。移动保留源项元数据与原簇链，不分配或释放簇，不覆盖目标；普通文件须关闭后才能移动，目录可重命名或移入既有目录。跨父目录移动目录时同步更新其 `..` 簇号，并拒绝将目录移入自身或后代；只读项不可移动。目标嵌套目录满时按需扩展，固定根目录不扩展。任一 task 打开源文件时返回 `EBUSY=-16`，目标已占用返回 `EEXIST=-17`，缺少父目录返回 `ENOENT=-2`，目录循环返回 `ELOOP=-40`。跨目录写入先隐藏源项再发布目标项，目录移动还更新 `..`；写失败时尽力回滚；FAT16 无日志，断电或持续介质错误仍可能留下不可达但已分配的簇，无法保证多扇区原子性。`RAX=49` 的 append-open 仅 OS_ROOT 可用，要求路径指向既有、非只读普通文件，并将可写句柄的偏移初始化为文件 EOF；它支持最多 4 段、每段 8.3 格式的路径，不创建、不覆盖文件。`RAX=18` 的 `write` 只接受该 task 通过 create 或 append-open 得到的可写句柄并顺序追加，不支持覆盖或 truncate；可写句柄不能 seek。`RAX=51` 的只读属性切换仅 OS_ROOT 可用：`RDI=以 NUL 结尾的 ASCII 8.3 路径`，`RSI=0` 清除 read-only bit（设为可写），`RSI=1` 设置该 bit；拒绝其他模式、目录、系统/隐藏项、卷标与无效路径。目标文件必须没有被任何 task 打开，否则返回 `EBUSY=-16`；无效路径返回 `EINVAL=-22`，权限不足返回 `EACCES=-13`。属性更新只改 FAT16 目录项的 bit `0x01`，保留内容、长度、簇链和其余目录元数据，扇区写入失败时尽力回滚；FAT16 无日志保护。read/write 单次最多 4 KiB，单文件最多 61,440 字节；exit、reap、terminate 和用户 fault 清理该 task 的全部句柄。错误以负 errno 返回，包括 `ENOENT=-2`、`EEXIST=-17`、`EBADF=-9`、`EACCES=-13`、`EFAULT=-14`、`EINVAL=-22`、`EMFILE=-24`、`EFBIG=-27`、`ENOSPC=-28`、`ENAMETOOLONG=-36`、`ENOTEMPTY=-39`、`EIO=-5` 和 `E2BIG=-7`。新文件首次写入遇到磁盘空间耗尽时返回 `ENOSPC`，文件保持为空；既有文件追加超过 61,440 字节时返回 `EFBIG`，写入失败不会推进文件长度；数据/FAT/目录写失败会尽力回滚，但 FAT16 没有日志，持续介质错误不保证多扇区原子性。每个 ATA 扇区写成功前执行 `FLUSH CACHE`。HTTP responder 只使用只读 open/read/close，不获得写入或删除能力。`tests/run-fat16-user-abi-qemu.sh` 以真实 BIOS/ATA/FAT16 QEMU 验证在 `WEB/ASSETS` 中 create+append+read-back 与 mkdir 后目录枚举/嵌套文件读回、61,440 字节固定模式的逐字节读回与下一字节 `EFBIG`、跨目录移动文件冷启动精确持久化、冷启动后 mkdir 目录读回、嵌套目录耗尽全部空闲簇后的 file/mkdir `ENOSPC` 安全失败，以及冷启动后确认 `RECOVER` 已删除、其簇被 `AFTERDIR.TXT` 精确复用且数据逐字节匹配，以及 read-only 属性冷启动持久化；非 root 的 create/mkdir/write/unlink/rmdir/rename/chmod 拒绝、无效指针、句柄隔离与 exit/fault 清理。

`RAX=54` 的只读 FAT16 空间查询仅 OS_ROOT 可用，成功时返回 `RAX=free_bytes`、`RDX=total_data_bytes`、`RCX=free_cluster_count`；总量只计算数据区的 FAT16 clusters，字节数按簇大小取整。它完整读取所有 FAT 扇区，并要求每个有效数据簇的镜像条目一致；FAT 镜像不一致和扇区读取错误均返回 `EIO=-5`，不会写入磁盘。

`RAX=55` 是 OS_ROOT-only 的只读文件绝对 seek：`RDI=task-bound handle`、`RSI=目标字节偏移`，成功返回新偏移；偏移允许从 0 到文件 EOF（含 EOF）。越过 EOF 或整数范围无效返回 `EINVAL=-22`，并保持原偏移不变；无效句柄返回 `EBADF=-9`，可写句柄返回 `EACCES=-13`。因此它不改变 `RAX=18` 的追加语义。`tests/run-fat16-user-abi-qemu.sh` 在真实 BIOS/ATA QEMU 中验证非零位置读取、偏移 0 和 EOF、越界值与 `u64::MAX` 的失败不推进偏移、可写句柄拒绝、无效句柄错误，以及非 root task 的权限拒绝；同一用例也在冷启动持久化回归中运行。

`RAX=56` 是 OS_ROOT-only 的路径元数据查询（stat）：`RDI=以 NUL 结尾的 ASCII 8.3 路径`，`RSI=可写的 16-byte DirectoryEntry 输出区`。成功返回 0，并填写 11-byte 短文件名、属性 byte 与 32-bit 文件大小；空路径代表 FAT16 根目录，名称为 11 个空格、属性为目录、大小为 0。普通文件和目录都可查询；最多 4 段路径，任何中间组件必须是目录。缺少路径返回 `ENOENT=-2`，中间组件不是目录返回 `ENOTDIR=-20`，路径格式错误返回 `EINVAL=-22`，无效用户地址返回 `EFAULT=-14`，非 OS_ROOT task 返回 `EACCES=-13`。查询不读文件数据、不分配句柄，也不修改磁盘。`tests/run-fat16-user-abi-qemu.sh` 在 BIOS/QEMU 中验证根目录、普通文件、嵌套文件和目录属性/大小，以及缺失路径、路径穿越、文件前缀、坏指针和非 root 拒绝；host FAT16 tests 同时确认该查询不写磁盘。

`RAX=57` 是 OS_ROOT-only 的定位只读（pread）：`RDI=task-bound handle`、`RSI=绝对字节偏移`、`RDX=用户输出缓冲区`、`RCX=字节数`，最多 4 KiB。成功返回复制的字节数；EOF 或任何大于 EOF 的偏移返回 0，且无论成功或 EOF 都不改变句柄游标，因此可以在一次 syscall 中做随机读取而不扰动后续顺序 `read`。可写句柄返回 `EACCES=-13`，无效句柄返回 `EBADF=-9`，无效输出缓冲区返回 `EFAULT=-14`，超限长度返回 `E2BIG=-7`。`tests/run-fat16-user-abi-qemu.sh` 验证非零位置、跨 EOF 的短读、EOF/越界偏移、最大 u64 偏移、游标保持、无效指针/句柄、长度上限、可写句柄及非 root 拒绝。

`tests/run-idle-task-qemu.sh` 使用独立 ELF 先令 task B 阻塞在 IPC receive，再令 task A 睡眠 5 个 PIT tick。两者均为 Blocked、没有 Ready task 时，scheduler 切换到专用 CPL0 idle 栈并执行 `sti; hlt`；PIT IRQ 到期后将 task A 置为 Ready，从 IRQ handler 选择其保存的用户 trap frame，`iretq` 恢复到 CPL3。测试还要求 task A 实际报告恢复、发送 IPC 唤醒 task B 并让 task B 恢复运行，最后检查 core 审计与任务状态。

`tests/run-process-lifecycle-qemu.sh` 由 OS root 在内核启动流程中创建一个不可信 CPL3 child。child ELF 在构建时生成并作为内核预载模块嵌入，再经同一 ELF64 loader 校验；这不是从文件系统读取的运行时动态加载。child 获得独立 CR3、用户栈、内核栈、私有页和单调递增的 task ID；QEMU 验证它实际运行于 CPL3、用户态创建 `SystemService` 被拒、退出时 mailbox 清空。root 在切出 child 后清除页表映射和资源，再 reap 并复用唯一 child slot，随后启动 replacement 并再次验证退出/回收。此测试构建有 3 个 runtime user slots：两个既有回归任务和一个可复用 child slot；不是通用多进程或文件系统执行环境。

`tests/run-user-fault-isolation-qemu.sh` 通过 BIOS floppy 冷启动，让独立 CPL3 child 4 执行真实 `ud2`（#UD），child 5 读未映射用户页触发 #PF，child 6 对 present 的 DPL0 IDT gate 执行 `int $0x81` 触发 #GP；child 7 先实际写入可写用户栈和 private page，再向紧邻其下方、PTE 精确为零的 guard page 写入并触发 #PF（error code `0x6`，CR2 `0x401fe000`）。两名健康 CPL3 sibling 在每次 fault 前后继续运行，包括 guard fault 之后；内核按真实 vector、硬件 error code 和 #PF 的 CR2 记录 fault，将当前 task 标记为 `Faulted` 并立即切出，再由 root 在后续调度点清空 mailbox、清除页表/栈资源、reap task 并复用 child slot。测试先给 child 4 留下待处理 IPC 消息，再验证 fault 时邮箱清空，并核验 guard、stack、private 三个 PTE 的相邻布局。`run-kernel-exception-qemu.sh` 另在 CPL0 执行 `ud2`，要求内核记录 vector 6 后 fail-closed 停止，不走用户 task containment。`run-trap-frame-tests.sh` 与 kernel-core host tests 覆盖归一化 error slot 和 faulted task 清理/reap。

## 物理页框分配与回收

`src/boot.S` 在离开 BIOS real mode 前通过 `INT 15h, EAX=E820h` 查询物理内存图，最多收集 32 条记录；BIOS 的 20/24-byte 返回项会归一化为 24-byte handoff 项。carry、错误 `SMAP` 签名、非法返回尺寸、条目溢出、缺图、截断、零长度、地址加法溢出或任意 E820 区间重叠都会让内核 fail-closed，不初始化 allocator。内核只把完整落在启用状态 E820 type-1 区间、且不与保留范围相交的 4 KiB 页加入 bitmap；非 usable 类型、holes、低端 BIOS/设备区、kernel image/BSS（含静态 paging 与栈）、E820 buffer/header、ELF staging 和 boot transition stack 均不会进入池。没有 UEFI 支持。

此版本管理范围为 `[0x00100000, 0x40000000)`（1 MiB 至 1 GiB，不含末端）。引导页表以 2 MiB supervisor-only 页 identity-map `[0,1 GiB)`，allocator 不会返回超出 CPU 当前映射的物理页；超过 1 GiB 的 E820 条目数量与其超界字节数会打印统计，但这些范围永不分配。QEMU BIOS runner 的串口实际验收覆盖 `-m 32M`、`-m 64M` 与 `-m 128M`，其中 128 MiB 配置必须暴露超过旧 64 MiB cap 的 managed frames。独立高帧 runner 用 `-m 128M` 逐一消耗并保留所有 `≤64 MiB` 的可用帧，再确认真实 CPL3 child 的代码页、CR3、用户栈和内核栈均位于 `>64 MiB`，代码页 PTE 为 present/user 且 child 实际运行。运行时打印 E820 count、每条 base/length/type/attributes、cap 外统计及 allocator total/free；动态 child 的关键帧还须通过同一 E820 bitmap 的 usable/not-reserved 断言。启动期 ELF scratch 与 idle 栈仍是静态内核 BSS 对象，不由本 allocator 管理。

两个基础用户 task 与之后动态创建的 child 都通过所有权记录管理其 CR3 页表树和栈/用户页帧。child 的页表帧、ELF 映射页、用户栈、私有页及内核栈由池中独立物理页框支持；任务只在全部资源成功分配并完成映射后才注册，部分分配或映射失败会回滚并清零已取得帧。Exit/fault 后由 root 在切离该 task 后按其所有权清除映射并释放帧，释放时清零；replacement 会验证复用同一组帧且内容全零。池耗尽时拒绝创建 child，不留下已注册任务或部分资源。

`tests/run-frame-allocator-tests.sh` 覆盖池边界、64 MiB 旧 cap 边界、1 GiB 独占末端、cap 外统计、页对齐、holes、低端与高端 reserved overlay、重叠拒绝、entry count/size、截断、SMAP handoff 签名、状态失败、长度溢出、kernel/boot reservations、唯一分配、耗尽、拒绝释放非 managed 页、回收再分配和整页清零。`tests/run-frame-allocator-qemu.sh` 使用 24 帧测试池验证两个 CPL3 task 的 CR3/代码/栈帧不同、child 分配不足时部分回滚、池耗尽时新 task 被拒绝且既有任务继续运行。`tests/run-e820-qemu.sh` 冷启动真实 BIOS，并在 32/64/128 MiB 三种 QEMU RAM 配置下检查 E820 ranges/count、usable/free 帧数和动态 child 关键帧资格；`tests/run-high-physical-frame-qemu.sh` 专门耗尽低帧后，在高物理页映射下运行 CPL3 child 并检查回收、清零与同帧复用。process lifecycle 与 fault isolation QEMU 测试额外验证 exit/#UD/#PF/#GP 后的 9 帧回收、free count 恢复、清零和同帧复用。

## 有界按需匿名页

每个 CPL3 地址空间在 ELF 装载范围之后预留最多 16 个 4 KiB 匿名堆页，虚拟地址范围为 `[0x401ed000, 0x401fd000)`；每个任务从空堆起点 `0x401ed000` 开始，break 按字节变化并独立保存在该任务运行时状态中。syscall 9 使用 `RAX=9`、`RDI=请求的绝对 break 地址`，返回值 `RAX` 是新 break；传入 `RDI=0` 查询当前值。合法请求必须在含闭合上界的 `[0x401ed000, 0x401fd000]` 内。越界或内部释放校验失败时返回旧 break，保持 break、页表和页框所有权一致。缩堆仅回收完全落在新 break 之外的页：先预检 PTE 与帧所有权，再原子验证批量释放，清除映射、失效 TLB 并清零帧；增长本身不预先分配，首次读写缺页才按需分配零页。堆之上依次是 private page `0x401fd000`、不可映射 guard page `0x401fe000` 和用户栈页 `0x401ff000`；guard PTE 必须保持为零，stack/private 映射为 present/user/writable/NX。ELF loader 不得占用堆区或固定任务页；缺页路径只接纳堆窗口内且低于当前 byte break 的 non-present 用户访问。页框属于当前 task 的 CR3 与所有权记录，child 被 root reap 时与其余资源一起清零回收；窗口外访问、break 以上访问、对现有只读页的写保护错误及其他异常仍按用户故障隔离处理。

`tests/run-demand-page-tests.sh` 覆盖允许/拒绝的 fault 分类；`tests/run-demand-paging-qemu.sh` 让 task 2 与 root 创建的 child task 4 分别触碰相同两个虚拟页，实际验证读到零、写入保持、各自 CR3 映射到不同物理帧、PTE 的 present/user/RW/NX 位，以及 child 退出后的帧清零与回收。`tests/run-brk-tests.sh` 覆盖 break 转换、非页对齐边界及批量释放计划；`tests/run-brk-qemu.sh` 实测查询、非法请求回滚、跨页读写、缩堆后重扩读零、task/child 的同虚拟地址隔离、child 帧回收，以及缩堆后访问被拒并作为用户 #PF 隔离。当前堆仍严格限于预留的 16 页和单层 2 MiB 用户映射窗口；没有通用堆分配器、`mmap`、按需文件映射、写时复制、换页或超出窗口的扩展。

## PCI、Ethernet 与基础 IPv4 网络

`src/pci.rs` 通过 x86 PCI configuration mechanism 1（CF8/CFC）读取配置空间，扫描全部 256 个 bus、每 bus 32 个 device，并只在 function 0 标记 multifunction 时继续探测 functions 1–7。`src/e1000.rs` 只支持 QEMU Intel 82540EM（`8086:100e`）及 32-bit memory BAR0；驱动为 BAR 建立 supervisor-only、PCD/PWT uncached identity mapping，启用 PCI memory/bus-master，初始化固定静态 DMA 区域中的 8-entry TX/RX descriptor rings 和有界 packet buffers。收发使用轮询与固定上限等待，不启用 NIC IRQ；无设备时默认 OS 启动继续，测试模式会单独验证设备缺失。

`src/network.rs` 在 Ethernet II 上实现无动态分配的 ARP、IPv4、ICMPv4 echo 与 UDP：ARP 邻居表固定 8 项，满时按轮替槽替换；有效 ARP 请求/定向回复才会学习地址。IPv4 检查 version、IHL、总长度与头校验和，拒绝保留/分片标志及非零分片偏移；只处理本机地址或本地广播目的，不转发、不分片。ICMP 校验整个消息的 checksum，支持 echo request/reply 并保留 identifier、sequence 与 payload。UDP 检查头部、长度与伪首部 checksum，允许 IPv4 UDP 的零 checksum；datagram 长度必须与 IPv4 payload 完全一致。单个 Ethernet frame 上限 1514 bytes（14-byte header + 1500-byte MTU，不含 FCS）；ICMP 与 UDP payload 上限均为 1472 bytes，短帧按 60 bytes 补零。DHCPv4 客户端使用固定 300-byte 报文缓冲区，通过广播 UDP 68→67/67→68 执行 Discover/Offer/Request/ACK；校验事务 ID、客户端 MAC、消息类型、服务器标识、地址和选项长度，最多重试 3 次，每阶段最多轮询 2,000,000 次。DHCP NAK、无服务器和无效/不匹配响应会有界失败。该通用网络模块没有 DHCP 租约续期/释放、VLAN 或任意应用网络 API；下文单独说明的 TCP 命令是范围有限的演示路径。

收到目的为本机、有效单播且协议号未实现的 IPv4 数据报时，内核返回 RFC 792 ICMP Destination Unreachable（Type 3 / Code 2），引用原始 IPv4 头（包括选项）和最多 8 个原始负载字节，并计算外层 IPv4 与 ICMP checksum。TCP 协议号 6 仍交给既有服务端/RST 路径；UDP、ICMP 与 ARP 行为不变。对链路层或 IP 广播/多播、无效/非单主机源、非首片、收到的 ICMP 错误、无回程路由或远端下一跳 MAC 不匹配的输入不发送错误响应；不支持的分片仍按原有 IPv4 分片策略丢弃。

FAT16 默认启动时，内核先为 OS_ROOT shell 配置静态 `192.0.2.0/24` 初始地址：MAC `52:54:00:12:34:02` 使用 `.2`，其他 e1000 MAC 使用 `.1`；无网卡或初始化失败不会阻止启动。shell 的 `dhcp`（syscall 25）成功后替换本机 IPv4 地址、掩码和子网广播地址、清空旧 ARP 邻居项，并保存 DHCP 网关与 DNS。出站目的地址若在直连子网则 ARP 解析目标；否则仅当 DHCP 提供了有效同子网单网关时，ARP 解析该网关 MAC，同时保持原 IPv4 目的地址和传输层校验和。无路由立即返回不可达，邻居解析最多发 4 次 ARP 并在固定轮询上限内结束。`route`（syscall 27）显示内核维护的地址、掩码、默认网关和 DNS。`ping IPv4`（syscall 22）、`udp-send`（23）、`udp-recv`（24）、`dhcp`（25）、DNS（26）、`route`（27）和 `tcp-echo`（28）只允许启动 shell 的 runtime slot 0；判定要求 OS_ROOT principal、`SystemService` class、root parent 和精确 task slot，因此继承身份的子进程也不能调用。用户指针经内核范围验证与安全复制，网络状态、DMA 与收发缓冲区始终留在 supervisor 空间；shell 等待输入时每次 TTY read retry 最多处理一个 RX descriptor。`udp-send IPv4 SOURCE_PORT DESTINATION_PORT TEXT` 只接受非零端口与可打印 ASCII，发送单个不超过 IPv4/MTU 上限的数据报；128-byte shell 行限制正文长度。`udp-recv PORT` 等待并消费一个 datagram，shell 输出缓冲区最多 512 bytes；超过容量时丢弃整包，pending 接收槽也只有一个（最大 1472-byte payload）。发送无交付确认；收包校验 UDP checksum，超时、无设备和畸形包分别明确处理。路由仅支持一个直连子网与单个 DHCP 默认网关，不包含通用路由表、路由守护进程、IPv6、VLAN 或通用应用网络 API。

### 有界 TCP/IPv4 echo

`src/tcp.rs` 负责 TCP segment 的固定容量解析、构造和 IPv4 伪首部 checksum。`tcp-echo IPv4 PORT TEXT` 通过窄范围 syscall 28，在内核中维护唯一活动客户端控制块、序号、累计 ACK、对端窗口和固定大小缓冲；用户命令先复制到内核缓冲区，不保存 CPL3 指针，也不向 child task 授予网络权限。`tcp-serve PORT [PEERS 1|2]` 由同一 OS_ROOT-only 边界进入固定双槽监听器；旧写法默认等待一条完成的 peer，指定 `2` 时可同时跟踪至多两个连接，并在请求数量的连接完成后或全局轮询超时后退出。每槽独立保存控制块、peer tuple、序号、512-byte 收发流缓冲、重传和空闲计时状态；只按精确 IPv4/端口 tuple 分流，第三条新连接会被 RST 拒绝并报告 backlog full。经过本机目标地址、路由邻居和 TCP 校验和验证后，未匹配活动 tuple、TIME_WAIT 或 listener 的有效入站段会收到无 payload 的 TCP reset；ACK 段使用其 ACK 作为 RST 序号，其他段以 RST|ACK 确认其 payload、SYN 与 FIN 占用的序列空间，收到的 RST 不再响应。应用流上限为 shell 512 bytes、用户 TCP socket 8 KiB，固定 MSS 为 64 bytes（parser 允许的单段 payload 上限仍为 96 bytes）。客户端和服务端的每条连接都使用内核固定数组发送窗口，最多保存 16 个未确认段；数据 payload 的在途上限为 1,024 bytes，实际发送量还受对端广告接收窗口、剩余数据和空闲槽位共同约束。累计 ACK 释放已确认段，部分 ACK 只裁剪首个未确认段的已确认前缀；ACK 范围按 32-bit 序号回绕规则校验，SYN/FIN 也各自占用序列空间和一个发送槽。接收端通过固定容量的 8 KiB 序号位图缓存缺口后的字节，应用字节仍写入对应的静态流缓冲区；仅连续前缀推进 `RCV.NXT` 和累计 ACK，旧前缀会裁剪，重叠冲突保留首份字节，缺口期间回 ACK 当前累计边界。PSH 仅在其边界连续到达后就绪，FIN 仅在其之前的数据全部连续后消费。广告接收窗口按剩余缓冲空间计算，零窗口等待和 ACK/FIN 处理都有固定 polling 上限。数据都得到累计确认后才排队 FIN；每个待处理段最多重传 3 次，RST、空闲超时及协议错误仅清理对应槽位。

该实现是可实测的有界 TCP 子集，不是完整或生产级 TCP：最多两个 listener slots，每条连接的发送窗口固定为 16 段、数据 payload 至多 1,024 bytes；没有 congestion control、SACK/选择性重传、动态 RTT 估计、IPv6 或完整 TCP option 协商。对有未确认数据且最早未确认段含数据的 flight，只有在 ACK 合法、纯 ACK、ACK 等于当前 `SND.UNA`、广告窗口保持不变时，才累计重复 ACK；第三个合格重复 ACK 保存当时的 `SND.NXT` 作为 recovery point，并快速重传最早未确认数据段。恢复期间，合法的累计 partial ACK 若仍低于 recovery point，会先由发送窗口裁剪已确认前缀，再立即重传新暴露的队首数据段；recovery episode 保持有效，直到 ACK 到达或跨过保存的序号边界。recovery point 与 ACK 比较使用 32-bit 序号回绕规则；无效 ACK 不改变恢复状态。进入恢复或每次 partial-ACK 重传都会重置当前待处理段的 RTO 计时起点，不消耗普通超时重传次数。恢复以外的窗口变化、ACK 前进或非纯 ACK 会重置重复 ACK 计数；恢复期间只有 ACK 前进能触发下一次缺段重传。若未能进入快速恢复或后续 ACK 停滞，原有有界 RTO 仍会重传整个未确认 flight，最多普通重传 3 次后失败。SYN/FIN 仍各自记账一个序列号，快速恢复的缺段触发要求当前队首含数据。接收端只在固定 8 KiB 序号范围及对应应用缓冲容量内重组，不会动态扩容。监听槽、帧收发缓冲及控制块均为静态有界内存，不支持动态扩展 socket 数量。

`tests/run-pci-network-tests.sh` 的 host cases 覆盖 mechanism-1、多功能枚举、bus 255、Ethernet 边界、IPv4 version/IHL/总长/头 checksum/分片、ICMP 与 UDP checksum、UDP 长度/端口/伪首部、ARP 字段、邻居缓存、动态子网广播、DHCP 固定缓冲区编码/解析、无路由与网关 next-hop 构帧，以及身份与选项错误；新增 Protocol Unreachable 用例验证引用头/选项、checksum、广播/非法源/支持协议/分片抑制、网关下一跳和短输出缓冲区。`tests/run-e1000-qemu.sh` 运行 BIOS/QEMU 驱动集成矩阵：无网卡 absent；双实例通过 socket netdev 交换 raw frame 并验证 DMA rings 回绕、ARP/ICMP 收发与错误帧丢弃；另验收未解析邻居和链路 down 的有界超时。`tests/run-root-shell-network-qemu.sh` 还启动双 QEMU 网段：Northstar 客户端经 DHCP 收到地址/掩码/网关/DNS，测试 peer 拒绝坏掩码和异网段网关，再将远端 ICMP 和 UDP 经网关转发到另一台 Northstar QEMU 并验证返回/校验和，同时确认直连 ICMP 使用目标主机 MAC；另测无默认路由、网关 ARP 超时和 `route` 查询。真实 shell QEMU 测试还注入未支持 IPv4 协议并核验唯一 Type 3/Code 2 回复、原始引用字节与 checksum，以及链路/IP 广播和非法源抑制。该软件路由 peer 是集成测试设施，不是 Northstar 内核功能。原有 PS/2/QMP 静态与动态 ping/UDP、DHCP 重试/错误/NAK、广播、DNS、畸形包、无 NIC 和 BIOS 装载窗口回归仍一并运行。
`tests/run-tcp-tests.sh` 的 host cases 覆盖发送窗口满载与累计 ACK 释放、部分 ACK 裁剪、跨段和序号回绕、拒绝过期/越界 ACK，以及 SYN/FIN 序列空间记账；恢复 tracker 另覆盖第三个重复 ACK 阈值、多个 partial ACK 逐个暴露缺段、recovery point 等于/跨越时退出、非法 ACK 状态保持、序号回绕和 SYN/FIN 数据资格。同一网络 runner 执行 `tests/tcp_qemu_peer.py`、`tests/tcp_two_guest_qemu.py` 与 `tests/tcp_three_guest_qemu.py`。单 peer 与双 guest 测试覆盖兼容客户端流、分段长度/顺序、累计 ACK、窗口、丢包重传、重复/超序重组、零窗口背压、FIN 和有界超时；双 guest 的 L2 relay 在双向各观察到 8 段在途后释放 ACK，注入部分 ACK 并令客户端/服务端序号跨越 32-bit 回绕，检查数据累计 ACK 先于 FIN。既有单段丢失回归仍在客户端→listener 与服务端→客户端方向严格检查第三个重复 ACK 后仅重传缺失序号；新增两处相隔缺段场景也在两个发送方向分别运行，逐帧核验只丢失指定的两个 64-byte 序号、首个快速重传后的 partial ACK 到达第二缺口、仅两处缺段各重传一次、其他段不重传、checksum 与完整字节流正确、recovery edge ACK 和 FIN 完整，且没有 data RTO whole-flight 回退。ACK 全丢场景仍验证 8 段 flight 中每段恰好初发一次、RTO 恰好重传三次后有界超时；双 guest 的 L2 relay 还在客户端→listener 与服务端→客户端两个接收方向注入 checksum 正确的缺口/重叠段，并验证缺口期间 ACK 不前进、补齐后 ACK 推进及应用流字节不变。三 guest 验收由一台 Northstar server 与两台 Northstar client 组成，通过真实 QEMU e1000 同时交换不同的 512-byte 流，交错确认各自 echo；测试还注入单连接丢包、错误 tuple/sequence/ACK、第三 SYN、RST/FIN 隔离、空闲超时及槽位复用。三机及双机脚本中的 Ethernet relay 仅作 L2 帧透明转发与受控故障注入，不路由 IP、不终止 TCP，也不是 Northstar router/server。


DNS 解析作为独立的 OS_ROOT shell 能力，通过 `dns HOSTNAME`（syscall 26）查询 DHCP option 6 提供的 DNS server，只接受单个 A/IN 问题和直接 A 答案；DNS 目的在直连网段外时使用已安装的 DHCP 默认网关。协议 parser 使用固定 512-byte DNS 报文、253-byte 名称、32 条资源记录和 16 跳压缩指针上限；验证事务 ID、问题名称/类型/类、完整资源记录边界及压缩循环，并区分 NXDOMAIN、SERVFAIL/不支持 RCODE、畸形响应、超长响应和有界超时。CNAME 遍历、DNS over TCP、IPv6、通用多跳路由及任意 URL 请求均未实现；无路由的 DNS server 会明确返回不可达。DNS response 不交给通用 UDP 接收槽；该 syscall 与既有网络 syscall 一样仅授权 OS_ROOT shell runtime slot 0。

网络验收脚本还使用真实 QEMU PS/2/QMP 键盘输入查询合成 `northstar.test` A 记录，覆盖 DHCP DNS server 安装、成功解析、NXDOMAIN、缺少 option 6、畸形压缩、超过 512 bytes、错误 RCODE、错事务 ID/问题名与静默 server 超时；新增双 QEMU 路由场景验证真实 e1000 帧出口、测试 peer 双向转发和 IPv4/ICMP/UDP checksum，既有 DHCP、ICMP、UDP/广播以及 BIOS 载入窗口检查继续运行。

独立的 CPL3 用户态 C library 位于 `src/user_dns_resolver.{h,c}`，用 UDP socket syscall 38–42 查询显式指定的 DNS IPv4 地址；当前 CPL3 syscall ABI 未提供 DHCP option 6 的读取接口，因此调用方须配置 DNS server。wire parser `src/user_dns_wire.{h,c}` 固定限制 DNS 包 512 bytes、名称 253 bytes、资源记录 32 条与压缩指针 16 跳，严格校验 transaction ID、单个 A/IN question、来源地址/端口、响应标志、RCODE、记录边界与压缩指针；只接受直接 A 记录，不追踪 CNAME、不回退 DNS/TCP、不解析 IPv6，也不提供 URL fetch。resolver 将 NXDOMAIN 返回为 `-68`、协议/畸形/不匹配返回 `-71`，UDP timeout 保留为 `-110`，每条路径都关闭 task-owned socket。`tests/run-user-dns-qemu.sh` 先编译并运行 host wire parser tests，再用两个真实 Northstar QEMU guest：FAT16 启动 CPL3 resolver ELF 和 CPL3 DNS responder ELF，二者只通过内核 UDP API 与 L2-only Ethernet relay 互通；覆盖 `northstar.test → 10.55.0.42`、NXDOMAIN、错 XID/问题名、越界压缩/错误 A RDLENGTH、静默超时、invalid handle、non-root task syscall 拒绝及 socket/task 退出清理。该 runner 与 `tests/run-udp-user-api-qemu.sh` 是独立回归；shell 现有 kernel resolver 的 QEMU 覆盖仍由 `tests/run-root-shell-network-qemu.sh` 运行。

## 硬件加载与隔离路径

- BIOS stage1 必须保持 512 字节并以 `0x55AA` 结尾；它从软盘 LBA 1–4（CHS sector 2–5）逐扇区把固定 4 扇区 stage2 载入 `0x8000`，失败时经 debugcon 报错并停机。stage2 从 LBA 5 开始逐扇区加载 kernel payload 与需要时的 staging ELF 到物理 `[0x0e000, 0x7e000)`，总上限 896 扇区；单次 BIOS 传输固定为一个扇区，避免跨 track、DMA 边界和段内 offset 回绕。每扇区最多重试三次并重置 BIOS 设备；读取成功后对完整的扇区填充 payload 校验 CRC-32，大小元数据或 CRC 不合法时 fail-closed。CRC 用于发现损坏/截断，不是启动介质真实性认证。FAT16 启动的 `INIT.ELF` 来自 IDE 根盘，不占 floppy staging 扇区；兼容及其他非 FAT16 模式仍可 staging ELF，staging 上限为 120 扇区（61,440 字节，结束于 `0x8F000`）。`boot.S` 在 real mode 从独立 `0x1000` buffer 查询最多 32 条 E820 entries，handoff header 位于 `0x700`；两处均在 1 MiB 以下并显式保留。进入保护模式后，汇编先把 ELF（若有）搬到物理地址 `0x80000`，再清理内核 BSS；kernel 当前链接在 `0x0e000`，自身 BSS/静态页帧必须低于 `0x80000`。保护模式与长模式入口栈顶均设为 `0xA0000` 并向低地址增长。ELF staging 与栈顶之间至少留 68 KiB；此固定布局没有 guard page。
- `src/elf_loader.rs` 以固定容量、无动态分配的方式解析真实 ELF64 header 和 program headers，校验 little-endian、x86_64、`ET_EXEC`、文件/地址边界、加法溢出、ELF `p_align`、入口及段页权限。它把每个 `PT_LOAD` 的文件字节复制到新分配的虚拟页，并清零 `p_memsz - p_filesz` 的 BSS；因此文件偏移按 ELF `p_align` 校验，不要求与虚拟地址的 4 KiB 页内偏移相同。紧凑用户 ELF 使用 512-byte `p_align`，但各段仍映射到独立 4 KiB 页并保留段权限。当前最多 4 个非重叠 `PT_LOAD`、16 个 4 KiB 页；用户页表窗口为 `0x40000000` 起的 2 MiB，其中 ELF 可装载区域截止于按需匿名页堆起点 `0x401ed000`，再往上是 16 页堆、private page、不可映射 guard page 和用户栈。
- 普通 smoke 中，task A 运行由独立源文件生成、从 floppy 载入的 ELF，包含只读可执行 text 和独立可写 data 两个 PT_LOAD；task B 使用内核内置的小型回归镜像。进程生命周期测试再为 root 创建的 child 用现有 loader 验证预载 ELF 模块。每个运行中的用户任务分别有 PML4/PDPT/PD/PT、ring0 栈和 CR3；共享内核 identity map 的叶项保持 supervisor-only，用户映射只在自己的页表中可见。
- ELF `PT_LOAD` 必须有 `PF_R`；`PF_W | PF_X`、未知权限位和未知非空 program header 一律拒绝。文本页按只读/可执行映射，写页按可写映射；若 CPU 支持 NX，非执行页被标为不可执行。用户 ELF 段不能覆盖固定栈或私有页。用户页不会获得 supervisor 权限。
- 内核以 `iretq` 进入 CPL3。用户通过 DPL3 `int 0x80` 门调用限量 ABI：受限报告、协作 `YieldSelf`、定时 `SleepSelf`、`ExitSelf`、由内核策略核心裁决的 `TerminateTask`，以及 IPC send/receive。调用身份来自内核调度器状态而不是用户寄存器。IDT 对 #UD（vector 6，无 CPU error code）、#GP（13）和 #PF（14）使用对应的归一化入口；只有确认来源为 CPL3 且 CS/SS selector 正确，才将这三个向量隔离为当前 task 的 `Faulted` 状态。内核记录 vector/error code 与 #PF 的 CR2，清空该 task 的 IPC mailbox，再切换到健康用户 task 或 idle；root 随后清除 child 地址空间/栈并 reap。相同异常若来自 CPL0，或向量/上下文格式不支持，则 fail-closed 停止内核，不将它误记为用户 task fault。
- `src/ata_pio.rs` 在 primary-master legacy IDE 设备上实现同步、轮询式 ATA PIO LBA28 单扇区读写：IDENTIFY 校验 LBA 支持与容量，访问按 512-byte sector 限界；BSY/DRQ/ERR/DF 状态均有固定上限轮询和错误返回，写入后只有设备支持 FLUSH CACHE 时才报告成功。全局原子锁与本地关中断覆盖整个命令/数据/flush 序列，避免任务或 CPU 间交错；CPL3 的 TSS I/O bitmap 仍禁止直接访问 ATA 端口。当前只探测 primary master，不处理 IRQ14、中断/DMA、多扇区队列、分区或文件系统，也没有 CPL3 块设备 syscall。
- `src/fat16.rs` 与 `tests/fat16_tests.rs` / `tests/run-fat16-tests.sh`：无分配 FAT16 8.3 文件读取、在固定根目录或既有子目录中独占新建并有界顺序追加；root-only syscall 45 创建单级目录，syscall 52 与 shell `mkdir -p PATH` 创建或复用最多四级目录；`tests/run-fat16-qemu.sh` 验证 ATA 磁盘文件被 ELF loader 接受并实际执行，`tests/run-fat16-user-abi-qemu.sh` 验证 CPL3 新建与既有文件追加经 ATA PIO/FLUSH CACHE 后可在独立冷启动精确读回，并覆盖 root-only syscall 52 的递归目录创建、冷启动持久化、ENOSPC 和 non-root 拒绝，以及只读文件与文件大小上限。写入失败时实现会尽力回滚；FAT16 未实现日志，持续介质故障下不能保证元数据原子一致，未回收簇可能暂时占用空间。当前仅支持 raw superfloppy 卷，不扫描 MBR/分区；嵌套子目录可按需扩展至最多 4,096 个扫描项，固定根目录不可扩展；不支持 LFN、覆盖写或任意偏移写；既有文件仅支持顺序追加；没有 CPL3 块设备 syscall。
- IPC 使用 syscall 5 发送（`rdi=目标 task ID`、`rsi=64-bit scalar payload`；成功时 `rax=0`、`rdx=内核消息序号`），syscall 6 接收（成功时 `rax=payload`、`rdx=内核记录的 sender task ID`、`rcx=sequence`）。每个 task 独立固定容量队列最多 8 条，FIFO；空队列会将调用者标为 Blocked 并切出，不向用户态返回，直到合法发送入队并将其唤醒为 Ready；恢复后 syscall 返回 `-12`，用户程序应立即重试以取走消息。队列满返回 `-11`，发送失败不会唤醒收件人。只有非 root 同 parent、同 run ID、同 session ID 的活动/就绪/阻塞任务可互通；job ID 不单独授权或拒绝 IPC。队列记录的发送者来自 trap 当前 task，而非用户 payload；payload 是标量，不接受或解引用用户指针。task 退出、终止或故障时其接收队列会清空；root 仍可终止阻塞任务。阻塞及每次发送/接收和被拒绝的尝试均写入有界 syscall audit。
- `brk` 使用 syscall 9：`RAX=9`、`RDI=绝对 break 地址`、返回 `RAX=新 break`；`RDI=0` 查询，非法地址或失败回滚返回旧值。仅允许范围 `[0x401ed000, 0x401fd000]`，每个 CPL3 task 的 break 和页框所有权互相独立；其余地址空间不受此调用改变。
- timer-preemption 构建把 PIT 设为 100 Hz，PIC remap 后只开放 IRQ0；普通 IPC smoke 则屏蔽 IRQ0，确保接收者先阻塞。vector 32 的硬件中断帧由 IDT stub 保存；CPL3 IRQ0 可调用 core `timer_preempt`，切换保存帧、TSS `RSP0` 和 CR3，再由 `iretq` 恢复另一用户任务。若没有 Ready 任务但仍有 Blocked 用户任务，内核改切到专用 idle 栈执行 `sti; hlt`；idle 中的 IRQ0 推进 core deadline，只将到期 sleeper 置为 Ready，再从 idle IRQ 直接选择其已保存的 CPL3 trap frame。IPC-blocked 任务不会被定时器错误唤醒，仍须由授权消息唤醒。每个用户任务有独立、16 字节对齐的 512-byte `FXSAVE64` 区；idle IRQ 使用独立 FPU 保存区，避免覆盖阻塞用户帧的 x87/SSE/MXCSR 状态。独立 timer-preemption 计数器不占用有限容量 syscall audit；QEMU 已验证硬件 tick、idle 唤醒、用户帧恢复与既有的双向抢占/FPU 保留。

异常处理只把 #UD、#GP、#PF 纳入用户任务 containment；其他 CPL3 异常目前报告为 unsupported 后 fail-closed，尚无逐任务恢复策略。内核态异常（包括当前未专门恢复的 double fault、NMI、machine check、保护错误和其他同步异常）均停止内核；本测试验证的是同步 #UD 的 CPL0 路径。此范围不替代异常栈、IST/双重故障恢复、SMP 或生产级 panic/recovery 设计。

## 加载器当前边界

这是有边界的静态启动介质加载器，不是完整文件系统或通用动态进程执行环境。只接受 64 位 little-endian x86_64 `ET_EXEC`，最多 4 个不共享页的 `PT_LOAD`，总计不超过 16 页；BIOS stage2 最多加载 896 扇区（kernel 与可选 ELF 合计），从物理 `0x0e000` 开始；stage1 固定为 4 扇区的 stage2 提供入口，独立 staging ELF 最多 120 扇区。`tests/run-bios-multistage-qemu.sh` 在真实 QEMU BIOS 下验证超过 120 扇区的大内核、FAT16 OS_ROOT shell 与 child ELF，并验证损坏和截断 payload 在 CRC/BIOS 读取路径 fail-closed。`ET_DYN`/PIE、动态链接、解释器、重定位、共享页段合并、未知 program header/权限位、分区扫描、FAT16 以外的完整通用文件系统、异步/多扇区块队列、DMA 和用户态块设备 syscall 均未实现；FAT16 文件 syscall 限于上一节所述的 `open/read/close/create/write/mkdir/unlink/rmdir/rename/chmod`：RAX=18 顺序写用于新建或 append-open 文件的末尾追加，RAX=58 另支持后文所述的受限定位覆盖/EOF 扩展，`mkdir` 只在既有父目录下创建单层目录，`unlink` 只删除未打开的普通文件，`rmdir` 只删除经过完整性校验的空目录；`rename` 允许同目录普通文件改名，以及在已存在目录间移动已关闭的普通文件；拒绝覆盖、目录改名/移动及打开文件，且不会扩展目标目录。跨目录更新跨多个目录扇区时无日志保护，掉电或持续介质故障可能留下孤立簇。块访问目前仅限 primary-master ATA PIO LBA28 单扇区 API。ELF 载入只做格式与边界/权限校验，不验证签名或启动介质真实性。若 CPU 不支持 NX，loader 仍拒绝 W+X 段并保持代码页只读，但硬件无法禁止数据/栈页执行。物理页框池依据 BIOS E820 管理 `[1 MiB,1 GiB)`；超过 1 GiB 的范围只计数、不分配。allocator 的实测高帧路径依赖当前 1 GiB identity map；启动期 ELF scratch/idle 栈仍是静态 BSS 对象。进程生命周期验收场景只有两个基础 runtime user slots 和一个由 OS root 管理、退出后清理并复用的 child slot，不是可并发扩展的通用进程表。IPC 当前只支持同一 parent/run/session 的 64-bit 消息队列（每 task 8 条）、一个阻塞接收者在入队成功后被唤醒，没有共享内存、端点名称、跨 session 通信或权限委托。所有任务阻塞时现在会进入内核 idle loop，不再走 final-invariant failure-exit；此里程碑只实现 PIT tick deadline 睡眠与 IRQ0 驱动唤醒，不是通用等待队列，IPC-blocked 任务仍等待授权消息。定时器调度只支持单核双用户任务和 idle 中的 IRQ0；AVX/AVX-512/更高 xstate 保存未实现。用户态上下文仅保存 legacy x87/SSE 区（MXCSR 与 XMM0–15），`CR4.OSXSAVE` 未启用；IRQ0 以外的 PIC IRQ 保持屏蔽，也没有通用用户进程管理。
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


## CPL3 FAT16 目录枚举

新增 `RAX=44` 的只读 `readdir`：`RDI` 指向 NUL 结尾路径，空字符串表示 FAT16 根目录；非空路径沿用 `open` 的 ASCII 8.3 规则（最多 4 个组件、51 字节，不接受 `.`/`..`、重复分隔符或 LFN）。`RSI` 指向用户态记录数组，`RDX` 为请求记录数（1–32），每条 `#[repr(C) DirectoryEntry]` 为 16 字节：`name[11]`、`attributes:u8`、`size:u32`。`RCX` 是从 0 开始的可见项游标；成功时 `RAX` 返回本页记录数，`RCX` 返回下一游标，调用方将其原样带入下一次调用，直到 `RAX=0` 表示到达末尾。游标按过滤后的可见条目计数；每次调用最多扫描 4,096 个目录项，越界请求或目录超过扫描上限返回 `-7`。缓冲区必须覆盖请求的全部槽位。输出过滤删除项、LFN、卷标及 `.`/`..`。该 syscall 仅授权给精确的 `OS_ROOT` task，不创建或改变文件句柄，不增加任何写入能力；越权返回 `-13`，无效指针返回 `-14`，非法路径返回 `-22`。`tests/run-fat16-user-abi-qemu.sh` 以 BIOS 启动真实 FAT16 镜像，在 CPL3 验证根目录、嵌套目录、40 项跨簇 BIGDIR 的 32+8 分页与 EOF、元数据、容量边界、无效输入、非 root 拒绝，并进行冷重启回归。

## OS_ROOT FAT16 当前目录与相对路径

新增仅限 root principal 任务的 `RAX=75` `chdir` 与 `RAX=76` `getcwd`。`chdir` 的 `RDI` 指向 NUL 结尾路径，成功返回 0；空路径回到根目录，目标必须是既有目录，失败时当前目录保持不变。`getcwd` 的 `RDI` 指向输出缓冲区、`RSI` 为容量；输出 NUL 结尾的 `/` 或 `/COMPONENT/...`，成功返回不含 NUL 的字节数，缓冲区不足返回 `-7`，越权返回 `-13`，无效用户地址返回 `-14`。工作目录按任务隔离，FAT16 子任务继承父任务的工作目录；文件系统 syscall 的路径参数按调用任务的工作目录解析，空路径仍保留原有“根目录”ABI 语义。路径支持相对路径和以 `/` 开始的绝对路径；`.`、`..`、重复分隔符及尾随分隔符会规范化，越过根目录的 `..` 停留在根目录。路径最多四个 8.3 组件，规范路径最多 51 字节，绝对输入路径最多 52 字节。OS_ROOT shell 的 `cd [PATH]` 与 `pwd` 使用这两个 syscall；无参数 `cd` 回到根目录，裸 `list` 列出当前目录。`tests/run-fat16-user-abi-qemu.sh` 和 `tests/run-root-shell-qemu.sh` 覆盖权限边界、相对/绝对路径、子任务继承和失败 `cd` 不改变工作目录。

## CPL3 FAT16 定位写入

新增仅限精确 `OS_ROOT` task 的 `RAX=58` `pwrite`：`RDI` 是可写文件句柄，`RSI` 是绝对字节偏移，`RDX` 指向用户输入缓冲区，`RCX` 是写入长度（最多 4,096 字节）；成功返回写入字节数，失败返回负 errno。该 syscall 可覆盖已有字节，也可从当前 EOF 开始连续扩展；偏移大于 EOF 会以 `-22` 拒绝，不会制造文件空洞。文件总长度不能超过 61,440 字节（超限 `-27`），无效句柄、只读句柄、越权和无效用户地址分别返回 `-9`、`-13`、`-13`、`-14`，单次长度超限返回 `-7`。定位写入更新打开句柄的文件元数据但保留顺序游标；既有 `RAX=18` 顺序写会从文件最新 EOF 追加，因此 pwrite 扩展后仍不会覆盖刚写入的尾部。对已存在数据扇区会先保存快照，数据或 FAT/目录提交失败时尽力恢复数据和元数据；这不是断电原子事务，恢复写入本身也可能遭遇介质故障。host 故障注入测试及 `tests/run-fat16-user-abi-qemu.sh` 的 CPL3 BIOS/ATA 冷启动测试覆盖覆盖写、EOF 扩展、空洞拒绝、权限/地址/长度错误、顺序追加和跨重启读回。
