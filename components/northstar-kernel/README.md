# northstar-kernel

Northstar Agent OS 的 Linux/POSIX 用户态进程监督器（当前能力含 v0.9 durable journal）：**进程表 + 调度器 + POSIX 子进程监督器 + 可选 cgroup v2 资源治理 + 可选 Landlock 文件系统隔离 + 可选 seccomp 系统调用拒绝列表 + 可选 user/mount/PID/network namespace + 可选 rootfs/pivot_root + 递归只读 rootfs bind + 常驻 watch**。

它回答的是宿主 OS 之上的进程生命周期与调度问题，而不是 kernel-mode OS 内核或“模型该说什么”：

- 谁被启动了（argv、cwd、优先级、标签）？
- 谁在运行（内核 pid、OS pid、开始时间、日志）？
- 谁结束了（退出码、超时、信号、丢失）？
- 谁有权调度（单例锁、并发上限、孤儿回收）？

## 不是什么

这不是容器运行时，也不是完整沙箱。它管理**本机 POSIX 子进程**；cgroup v2 是可选限额与记账，Landlock 是可选的文件系统限制，seccomp 是可选的高风险系统调用拒绝列表，namespace 是可选的三层进程/挂载隔离，外加可选的 network namespace；rootfs 是可选的新根视图。它们组合起来仍不提供 UTS、IPC、cgroup、time namespace，network namespace 只提供隔离而不是联网策略，rootfs 也不是独立 OS 镜像，不能替代容器或 VM：

- 默认**不启用**隔离；只有显式传入 `--isolation landlock` 时才创建 Landlock 规则集，`--seccomp` 还必须在 Landlock 基础上显式开启。
- Landlock 后端只约束文件系统访问，不创建 namespace、不隔离网络；seccomp 只减少系统调用攻击面，不约束文件路径、网络或进程身份。两者都不能替代容器或 VM。
- cgroup 限额默认关闭；请求限额但宿主无法创建或写入 cgroup 时，进程**不会启动**，不会静默降级为无限运行。
- Landlock 与 seccomp 都默认关闭；显式请求但宿主不支持、ABI/架构不匹配、规则或 BPF 创建失败、子进程强制失败时，进程**不会以无策略方式运行**。
- namespace 默认关闭；必须显式 `--isolation landlock --namespaces`。非 Linux、缺 user namespace、UID/GID 映射失败、私有 mount 或 `/proc` 挂载失败、cgroup 预迁移失败时，目标不会 exec，不会退回无 namespace 运行。
- rootfs 默认关闭；必须显式 `--isolation landlock --namespaces --rootfs`。挂载 tmpfs、bind 系统目录、bind workspace、挂 `/proc`/`/tmp`、`pivot_root`、detach 旧根任一步失败都退出 126，不会退回宿主根。
- rootfs 额外 bind 是显式、只读、数量受限的能力：`--rootfs-bind SRC:DST`，最多 8 条；source 必须是已存在的绝对目录，destination 必须是绝对路径且不能占用 `/`、`/proc`、`/tmp`、`/dev`、`/workspace`、`/.oldroot`、系统只读目录；宿主根和 `/proc`/`/sys`/`/dev` 不能作为 source。它不会把宿主根变成可写。
- 不自动重启失败进程。`lost` 是诚实状态，不是“大概没事”。
- 不解析日志来判断成功。成功只来自 `waitpid` 观察到的退出码。
- 不跨主机。单例锁是本地 `flock`，不是分布式租约。

## 快速开始

```sh
cd components/northstar-kernel
mkdir -p /tmp/ns-kernel

# 1) 入队一个 argv（JSON 数组，无 shell）
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","print(\"hello from kernel\")"]' \
  --cwd /tmp/ns-kernel --json

# 2) 启动调度器，排空队列
python3 -m northstar_kernel --root /tmp/ns-kernel up

# 3) 查看进程表与日志
python3 -m northstar_kernel --root /tmp/ns-kernel ps
python3 -m northstar_kernel --root /tmp/ns-kernel logs p-000001
```

常驻模式（终端 A）与心跳（终端 B）：

```sh
# 终端 A：排空后继续等待新提交；SIGTERM/SIGINT 会优雅停机并回收 live 子进程
python3 -m northstar_kernel --root /tmp/ns-kernel up --watch

# 终端 B：提交、查看心跳、再优雅停止
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","print(\"while watching\")"]' --cwd /tmp/ns-kernel
python3 -m northstar_kernel --root /tmp/ns-kernel status --json
kill -TERM "$(python3 -m northstar_kernel --root /tmp/ns-kernel status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["pid"])')"
```

`--idle-timeout` 让 watch 在连续空闲后退出；`--max-seconds` 是硬生命周期上限（超时退出码 124）。`status` 读取 `kernel.status.json` 的原子心跳；它只是存活提示，`kernel.lock` 才是所有权权威。SIGKILL 留下的旧 `running` 心跳会被 `status` 标为 stale。

请求 cgroup v2 限额（需要可写的 cgroup v2 挂载点；`--cgroup-root` 可指向测试用假文件系统）：

```sh
python3 -m northstar_kernel --root /tmp/ns-kernel --cgroup-root /sys/fs/cgroup submit \
  --argv '["python3","-c","import time; time.sleep(1)"]' \
  --cwd /tmp/ns-kernel \
  --memory-mb 256 --pids-max 32 --cpu-quota-us 50000
```

`submit --json` 会显示请求的 `resources`；进程结束后 `show`/`ps --json` 会显示 `cgroup_path`、`memory_peak_bytes`、`cpu_usage_usec`、`pids_peak`。

显式请求 Landlock 文件系统隔离（默认 `none`）：

```sh
mkdir -p /tmp/ns-input /tmp/ns-output
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","print(\"confined\")"]' \
  --cwd /tmp/ns-kernel \
  --isolation landlock \
  --seccomp \
  --read-only-path /tmp/ns-input \
  --writable-path /tmp/ns-output
```

Landlock 策略固定为：cwd 可写；`/usr`、`/bin`、`/sbin`、`/lib`、`/lib64`、`/etc`、`/usr/local`、`/opt`（存在时）只读；`--read-only-path` 追加只读路径；`--writable-path` 追加可写路径。`/` 以及受保护系统根（及其子树）不能作为 cwd 或可写路径。路径必须已存在且为绝对路径，最多各 16 条。

`--seccomp` 安装固定 profile `northstar-v1` 的 seccomp-BPF 拒绝列表，覆盖 mount/umount2/reboot/kexec、模块加载、ptrace、跨进程内存访问、setns/unshare、keyring、bpf、perf、userfaultfd、文件句柄、kcmp、io_uring 等高风险系统调用；命中时返回 `EPERM`，不是杀死进程。BPF 先检查 audit 架构，架构不匹配时杀死进程，避免 compat 模式绕过；x86_64 还拒绝带 x32 系统调用位的调用。启动成功后会写入一条 `isolation` 事件（backend、ABI、cwd；开启 seccomp 时附 profile、架构和拒绝列表）；`ps --json`/`show` 会回显请求的策略。

显式请求 rootless namespace（必须同时有 Landlock；`--seccomp` 可选）：

```sh
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","import os; print(os.getpid(), os.getppid())"]' \
  --cwd /tmp/ns-kernel \
  --isolation landlock \
  --namespaces \
  --seccomp
```

目标在新 PID namespace 中是 PID 2，父进程是 PID 1；`/proc` 是私有 procfs。L/I/T 的启动协议、失败边界和跨平台策略见 [namespace launcher](../../docs/architecture/namespace-launcher.zh-CN.md)。

只给目标一个私有网络栈（仍必须同时有 Landlock 和 namespace；`--seccomp` 可选）：

```sh
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","import pathlib; print(pathlib.Path(\"/proc/net/dev\").read_text())"]' \
  --cwd /tmp/ns-kernel/work \
  --isolation landlock \
  --namespaces \
  --netns
```

目标只能看到 `lo`，且 L 在 fork 前已把它置为 up；宿主网卡不可见。`--netns` 不提供 veth、NAT、DNS、代理或防火墙，需要联网的 workload 必须显式接入受控网络后端。`northstar run --kernel` 当前没有暴露这个选项，runtime 仍使用宿主网络。

在 namespace 基础上请求 rootfs（仍必须同时有 Landlock；`--seccomp` 可选）：

```sh
mkdir -p /tmp/ns-kernel/work
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","import os; print(os.getcwd(), os.getpid(), os.getppid())"]' \
  --cwd /tmp/ns-kernel/work \
  --isolation landlock \
  --namespaces \
  --rootfs \
  --seccomp
```

目标看到 `/workspace`（cwd 的 bind mount）、只读的 `/usr`/`/bin`/`/sbin`/`/lib`/`/lib64`/`/etc`、私有 `/proc` 和私有 `/tmp`；宿主 `/home` 等目录不可见，`/.oldroot` 已 detach 并删除。rootfs 只含最小 `/dev`（见下），不包含 `/sys`、`/run`，也没有大小配额；需要这些路径的程序应显式失败，而不是回退到宿主根。

rootfs 还会挂载最小 `/dev`：只 bind 宿主的 `/dev/null`、`/dev/zero`、`/dev/random`、`/dev/urandom`，并建立 `/dev/fd`、`/dev/stdin`、`/dev/stdout`、`/dev/stderr` 指向私有 `/proc/self/fd`。不 bind 宿主 `/dev` 整棵树；Shell、Python `subprocess.DEVNULL` 和常规 stdio 因此可用。`/sys`、`/run`、`/home`、`/root`、`/var` 仍然不可见。

在 rootfs 中把额外的只读目录挂到 `/opt/northstar-extra`（例如 checkout 的 runtime 代码）：

```sh
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","import pathlib; print(pathlib.Path(\"/opt/northstar-extra/marker\").read_text())"]' \
  --cwd /tmp/ns-kernel/work \
  --isolation landlock \
  --namespaces \
  --rootfs \
  --read-only-path /tmp/runtime-checkout \
  --rootfs-bind /tmp/runtime-checkout:/opt/northstar-extra
```

`--read-only-path` 是给 Landlock 的授权，`--rootfs-bind` 是给挂载视图的授权；两者都必须提供，目标才能读取。写入目标仍会被 Landlock 拒绝。

## runtime 接入：`northstar run --kernel`

产品入口现在可以把一次 agent run 真正放进上述内核边界：

```sh
bin/northstar run --kernel \
  --workspace /path/to/project \
  --provider scripted \
  --prompt "inspect the workspace" \
  --session-dir /path/to/project/.northstar/sessions
```

包装层会把 `--workspace` 映射为 `/workspace`，把 workspace 内的脚本、提示文件、策略、session/evidence 目录和 socket 映射到 guest 路径；workspace 外的路径、`--prompt-file -`、尚未支持的 `--mcp-server` 都 fail-closed（退出 64）。如果 runtime checkout 不在 workspace 或系统目录内，包装层自动把 checkout 只读 bind 到 `/opt/northstar-runtime`，并同时加入 Landlock 只读规则。子进程通过 `NORTHSTAR_KERNEL_CHILD=1` 防止递归进入内核；内核日志实时转发，超时返回 124，`lost` 返回 70。详细限制见 [namespace launcher](../../docs/architecture/namespace-launcher.zh-CN.md#runtime-接入northstar-run---kernel)。

产品入口（checkout，无需安装）：

```sh
bin/northstar-kernel --root /tmp/ns-kernel ps
```

安装后：

```sh
pip install components/northstar-kernel
northstar-kernel --root /tmp/ns-kernel ps
```

## 状态机

```text
queued --start--> running --exit 0----------> exited
                        |--exit != 0--------> failed
                        |--kernel signal----> killed
                        |--deadline---------> timed_out
                        |--kernel restart---> lost
queued --spawn failure-----------------------> failed (exit_code = NULL)
```

`lost` 只由内核在取得单例锁后对遗留 `running` 行标记；新内核不会重新接管不是它 `fork` 的子进程，也不会自动重放。

## 设计约束

- **argv，不是 shell 字符串**：`shell=False`，拒绝空参数、NUL 和超长向量；需要 shell 的调用方显式写 `/bin/sh -c`，让选择留在进程表里。
- **进程组信号**：子进程以 `start_new_session=True` 启动，TERM/KILL 发给整个进程组，避免孙进程漏网。
- **只信号自己启动的子进程**：数据库里的 `os_pid` 可能被系统复用；`signal` 只查内存中的 live 表，绝不按数据库 pid 发信号。
- **单例内核**：`kernel.lock` 上的非阻塞 `flock`；第二个 `up`/`recover` 立即失败（退出码 75），不会出现两个调度器抢同一队列。
- **常驻 watch 是同一个单例**：`up --watch` 在整个生命周期持有锁；`submit`/`ps`/`status` 不拿锁，所以能在 watch 运行时工作。心跳文件原子替换、权限 0600，不参与调度决策。
- **日志 0600**：每个进程一个 append-only 日志，stdout/stderr 合并；日志不是成功判据。
- **SQLite WAL**：`submit`/`ps` 可以在 `up` 运行时并发读写；进程 pid 由 `AUTOINCREMENT` 分配，永不复用。
- **cgroup v2 是可选治理层**：每个进程一个 `northstar-kernel/p-000001` 子目录，写入 `memory.max`、`pids.max`、`cpu.max`，结束后读取 `memory.peak`、`cpu.stat`、`pids.peak`；请求限额时任何创建/写入失败都 fail-closed。
- **Landlock 是可选文件系统层**：父进程在 fork 前创建 ruleset 和 path-beneath 规则；子进程在 exec 前设置 `PR_SET_NO_NEW_PRIVS` 并调用 `landlock_restrict_self`。ABI < 3 拒绝启用（ABI 3 才能控制 `truncate`）；子进程强制失败写 stderr 并以 126 退出，进程表记录 `failed`，不会静默无策略运行。
- **seccomp 是可选系统调用层**：父进程在 fork 前编译固定 profile 的 BPF 程序；子进程在 exec 前设置 `PR_SET_NO_NEW_PRIVS` 并调用 `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`。仅支持 x86_64/aarch64；未知架构或未知系统调用直接拒绝启动。它是 denylist，不是完整沙箱，也不能证明进程安全。
- **namespace 是可选进程/挂载层**：L 创建 user+mount+PID namespace（可选再叠加 network namespace）、写 UID/GID 映射、把根挂载设为 private、预迁移 cgroup；请求 netns 时在 fork 前把唯一的 `lo` 置为 up。I（PID 1）挂载私有 `/proc`、fork T（PID 2）并回收；T 在 exec 前追加新 `/proc` 的 Landlock 只读规则，再安装 seccomp。任一步失败都以 126/127 在目标 exec 前退出，不静默降级。
- **rootfs 是可选根视图**：L 在 `/tmp`（若 workspace 就是 `/tmp`，改用 `/var/tmp` 或 `XDG_RUNTIME_DIR`）创建暂存目录；I 在自己的嵌套 mount namespace 中挂 tmpfs 根、只读 bind 系统目录、可选只读 bind 额外目录、最小 `/dev`、bind cwd 到 `/workspace`、挂私有 `/proc` 和 `/tmp`，`pivot_root` 后 detach 旧根；L 在 I 退出后删除暂存目录。T 额外把 `/tmp` 和 `/dev/null` 加入 Landlock 可写规则，并给私有根目录、`/dev`、`/proc` 添加最小遍历/只读规则。rootfs 不是独立镜像，不含 `/sys`/`/run`/`/home`/`/root`/`/var`，没有大小配额。
- **忙碌 cgroup 不静默清理**：正常退出后如果 cgroup 里仍有后代进程，删除目录会失败；内核记录 `cgroup-busy` 事件并保留目录，不自动杀死可能有意留下的后台进程。超时和内核关闭仍按进程组 TERM→KILL。

## 测试

```sh
cd components/northstar-kernel
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

当前 76 个测试（1 项 x86_64 专用测试在 aarch64 上跳过），覆盖：契约校验、状态迁移、成功/非零退出/启动失败（含 `SubprocessError`）、超时进程组击杀、信号、并发上限、单例锁、重开持久化、cgroup 限额写入/统计解析/fail-closed、状态文件原子写/校验、常驻 watch 的提交/空闲/超时/优雅停机、Landlock 契约/持久化/损坏记录/真实允许与拒绝/非 Linux 与旧 ABI fail-closed、seccomp 默认 profile/非 Linux/未知架构/未知系统调用 fail-closed/真实子进程拒绝/与 Landlock 组合/不可用启动失败、namespace 真实 L/I/T 身份/私有 `/proc`/Landlock 组合/seccomp 组合/I 退出清理/目标 mount 被拒绝/cgroup 预迁移/不可用启动失败/非 Linux fail-closed、network namespace 只有 `lo` 且 loopback 可用、rootfs 真实视图/宿主根不可见/私有 tmp/Landlock 拒绝/暂存目录清理/额外只读 bind/最小 `/dev`/组合校验、mountinfo 只读断言（`/usr`、`/etc`、额外 bind 为 `ro`，`/workspace` 为 `rw`）、CLI 端到端（含资源、隔离、namespace、netns、rootfs 与 rootfs-bind 参数）。

## 路线

- v0.1：cgroup v2 CPU/内存/PIDs 限额与记账；请求限额时 fail-closed。
- v0.2：常驻 `up --watch`、原子心跳 `status`、SIGTERM/SIGINT 优雅停机；`submit`/`ps` 可在 watch 运行时并发使用。
- v0.3：可选 Landlock 文件系统隔离，默认关闭；不可用时 fail-closed；只记录内核观察到的启动/退出事实。
- v0.4：在 Landlock 基础上增加可选的 seccomp-BPF 系统调用拒绝列表；默认关闭，仅支持 x86_64/aarch64，未知架构/系统调用和安装失败均 fail-closed；不把 denylist 宣传成完整沙箱。
- v0.5b：实现 L（launcher）/I（PID 1 init）/T（PID 2 target）三层，组合 user + mount + PID namespace、私有 `/proc`、Landlock 和 seccomp；cgroup 在 fork 前预迁移；默认关闭，显式请求，失败即拒绝。
- v0.5c（已完成）：在 namespace 之上增加可选 rootfs：I 在嵌套 mount namespace 中挂 tmpfs 根、只读 bind 系统目录、bind cwd 到 `/workspace`、挂私有 `/proc` 和 `/tmp`，`pivot_root` 后 detach 旧根；T 在 Landlock 中追加 `/tmp` 可写规则；L 清理暂存目录。rootfs 是宿主系统树的受控视图，不是独立镜像，不含 `/dev`/`/sys`/`/run`，没有大小配额。设计、伪代码和平台策略见 [namespace launcher](../../docs/architecture/namespace-launcher.zh-CN.md)，权限矩阵和实验见 [namespace 隔离评估](../../docs/architecture/namespace-isolation-evaluation.zh-CN.md)。
- v0.5d（已完成）：在 L 的 unshare 中增加可选 `CLONE_NEWNET`，写 ID 映射后用 `SIOCGIFFLAGS`/`SIOCSIFFLAGS` 把唯一 `lo` 置为 up；目标看不到宿主网卡，loopback 连接可用。`--netns` 要求 `--namespaces`，默认关闭；它只提供隔离，不提供 veth/NAT/DNS/代理/防火墙，`northstar run --kernel` 尚未暴露该选项。
- v0.6（已完成）：把 rootfs 接入 `northstar run --kernel`；增加只读 rootfs 额外 bind、最小 `/dev`、rootfs 根目录/设备 Landlock 遍历规则、runtime checkout 自动 bind、guest 路径改写、子进程环境翻译和真实外部 workspace 集成测试。内核测试 74 项；runtime 包装测试 16 项。
- v0.7（已完成）：runtime 把内存/PID/CPU 预算传入内核 `ResourceLimits`，覆盖整个 L/I/T 进程树；cgroup 不可写即拒绝；host 能力不足统一返回配置错误 64。
- v0.8（已完成）：rootfs 系统目录与额外 bind 在 `MS_BIND|MS_REC` 后用 `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` 递归只读；旧 libc/内核回退 `MS_REMOUNT|MS_RDONLY`，顶层仍只读；测试接受 `EROFS` 并用 mountinfo 断言 `ro`/`rw`。
- v0.9（本轮）：runtime 通过 `--kernel-durable-dir` + `--run-id` 把 kernel run 映射到 durable-run 事件历史与租约；`run.created`/`run.started`/`run.finished|failed`、后台心跳、fencing、终态幂等与 `lost` 记录由 runtime/durable-run 桥接层负责，内核本身仍只记录进程事实。
- v1（下一阶段）：把 runtime 的 turn/tool 步骤接入同一 step journal，并让 `--resume` 从事件/检查点恢复。
- v2：让内核成为 agent run 的默认进程管理层，并补 network/UTS/IPC/cgroup namespace 与持久化 rootfs。
