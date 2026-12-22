# Agent OS 内核：进程、调度与监督（v0.5d + v0.6 runtime 接入 + v0.8 rootfs 加固 + v0.9 durable journal）

> 状态：2026-12-11 实现 v0.5c，并在 v0.6 接入 `northstar run --kernel`，v0.7 增加 runtime 资源预算，v0.8 把 rootfs 系统目录与额外 bind 升级为递归只读挂载，v0.9 把 kernel run 接入 durable-run 的事件历史与租约；v0.5d 增加可选的 network namespace。**本文中的“内核”指 Linux/POSIX Host 上的用户态进程/执行监督器，不是 kernel-mode OS 内核；Android M1 仍是提案、未实现。**代码在 [`components/northstar-kernel`](../../components/northstar-kernel/README.md)，测试 76 项（1 项 x86_64 专用测试在 aarch64 上跳过）；runtime 包装测试 25 项，durable-run 全量 508 项。v0.5c/v0.5d 的 L/I/T 启动协议、rootfs/pivot_root、network namespace 与跨平台策略见 [namespace launcher](namespace-launcher.zh-CN.md)，权限矩阵和实验见 [namespace 隔离评估](namespace-isolation-evaluation.zh-CN.md)。本文说明为什么需要这一层、它保证什么、不保证什么，以及下一步往哪里走。

## 1. 为什么 Agent OS 需要内核层

Northstar 已有的 runtime 解决的是“一次受治理的 agent 循环”：权限门、预算、工具、会话、检查点。它没有回答一个更底层的问题：**当多个 agent 进程同时存在时，谁在运行、谁该运行、谁结束了、谁该被回收？**

这正是操作系统的进程管理问题。没有这一层，`northstar run` 只能一次跑一个前台进程；多个 run 只能靠人肉开终端，孤儿进程、重复写会话、失败无人回收都只能事后发现。内核 v0 把这些问题收敛为四个原语：

| 原语 | 作用 | 实现 |
| --- | --- | --- |
| 进程表 | 持久记录每个进程的 argv、cwd、状态、OS pid、退出码、日志 | SQLite WAL，`processes` + `events` |
| 调度器 | 按优先级和并发上限决定谁可以启动 | `priority ASC, pid ASC`，不抢占 |
| 监督器 | `fork/exec`、进程组、超时、信号、回收 | `subprocess.Popen(start_new_session=True)` + `killpg` |
| 单例锁 | 只允许一个调度器拥有状态目录 | `kernel.lock` 上的非阻塞 `flock` |
| 资源治理 | 可选的 CPU/内存/PIDs 限额与用量记账 | cgroup v2 文件接口，请求限额时 fail-closed |
| 文件系统隔离 | 可选的单进程文件系统访问限制 | Landlock path-beneath 规则，默认关闭，显式请求 |
| 系统调用过滤 | 可选的高风险系统调用拒绝列表 | seccomp-BPF denylist，默认关闭，显式请求 |
| namespace 隔离 | 可选的 user + mount + PID namespace | L/I/T 三层，默认关闭；不可用即拒绝 |

## 2. 进程模型

```text
ProcessSpec (argv, cwd, timeout, priority, labels, resources?, isolation?)
        |
        v
ProcessRecord (pid, state, os_pid, exit_code, log_path, timestamps,
               cgroup_path, memory_peak_bytes, cpu_usage_usec, pids_peak)
```

内核 pid 是 `p-000001` 形式的自增整数，永不复用；`os_pid` 只是运行期的观察值。这样即使操作系统复用了 pid，历史日志和回执仍然指向唯一的进程记录。

状态机：

```text
queued -> running -> exited | failed | killed | timed_out
queued -> failed（spawn 失败，exit_code 为 NULL）
running -> lost（内核重启，无法重新接管）
```

`lost` 是刻意保守的状态。新内核不会假装旧子进程还活着，也不会自动重放；调用方必须显式重新提交。

## 3. 调度语义

调度器只做**准入控制**，不做公平份额、不做抢占、不做优先级反转补偿：

- 运行数达到 `max_running` 时，队列保持原样；
- 低优先级进程可能饥饿，这是宿主调度策略问题，不是模块偷偷保证的东西；
- 一个进程一旦运行，就占着槽位直到退出或被信号；
- 启动失败会记为 `failed`，调度器继续看下一个候选，不会卡死队列。

这些限制是刻意的：一个“看起来公平”的调度器如果无法解释自己的排序，比一个简单的优先级队列更难审计。

## 4. 安全边界

内核 v0.5d **默认只做进程生命周期，不提供隔离**。只有调用方显式请求 `isolation=landlock` 时，才额外施加文件系统限制；`seccomp=True`、`namespaces=True`、`netns=True` 和 `rootfs=True` 还必须在 Landlock 基础上显式开启。即使全部开启，它仍不是容器或 VM。它明确拒绝以下“安全剧场”：

- **不把 argv 拼成 shell 字符串**：`shell=False`，需要 shell 的调用方显式写 `/bin/sh -c`。
- **不按数据库 pid 发信号**：`os_pid` 可能被复用；只信号本内核 `fork` 出来、仍在内存 live 表里的子进程。
- **不把日志当成功证据**：成功只来自 `waitpid` 的退出码；日志是给人看的。
- **不自动重启**：`failed`/`timed_out`/`lost` 都不会被内核重试。
- **默认不做隔离**：不传 `isolation` 时，子进程的权限与直接 `fork/exec` 相同；内核不偷偷套一层“大概安全”的沙箱。
- **Landlock 只约束文件系统**：它本身不创建 namespace、不隔离网络，也不阻止同 UID 进程间的信号；namespace 是独立的可选层。
- **seccomp 只减少系统调用攻击面**：固定 denylist 不覆盖所有危险系统调用，不约束文件路径、网络或进程身份，也不能证明进程安全；可与 namespace 组合，但仍不是完整沙箱。
- **namespace 不是完整隔离**：默认只创建 user/mount/PID namespace 和私有 `/proc`；`netns=True` 时额外创建 network namespace 并把唯一 `lo` 置 up；`rootfs=True` 时额外建立 tmpfs 根和 `pivot_root`。它仍不创建 UTS/IPC/cgroup/time namespace，也不是容器或 VM。Landlock 还会拒绝目标自行 `mount`/`pivot_root`。
- **cgroup 限额不静默降级**：调用方请求 `memory_bytes`/`pids_max`/`cpu_quota_us` 后，如果 cgroup 目录无法创建或限额文件无法写入，子进程不会被启动，记录为 `failed` 且 `exit_code=NULL`。
- **Landlock 不可用不静默降级**：宿主不支持、ABI < 3、规则创建失败或子进程强制失败时，进程不会以无策略方式运行；启动失败记录为 `failed`，子进程强制失败以 126 退出并被观察为 `failed`。
- **seccomp 不可用不静默降级**：宿主不是 Linux、架构不是 x86_64/aarch64、系统调用表未知、BPF 构建失败或子进程安装失败时，进程不会以无策略方式运行；启动失败记录为 `failed`，子进程安装失败以 126 退出并被观察为 `failed`。
- **namespace 不可用不静默降级**：非 Linux、user namespace 被禁用、UID/GID 映射失败、mount private 失败、私有 `/proc` 挂载失败或 cgroup 预迁移失败时，目标不会 exec；L/I/T 以 126/127 退出，进程表记录 `failed`，不会退回无 namespace 运行。

## 5. cgroup v2 资源治理

资源限额是**可选的**：`ProcessSpec.resources=None` 时内核不碰 cgroup。请求限额时，监督器在 `fork` 之前创建 `northstar-kernel/p-000001` 子目录，写入 `memory.max`、`pids.max`、`cpu.max`（格式 `quota period`），子进程启动后把 OS pid 写入 `cgroup.procs`。

进程结束或内核关闭时，监督器先读取 `memory.peak`（回退 `memory.current`）、`cpu.stat` 的 `usage_usec`、`pids.peak`（回退 `pids.current`），写入进程表，再尝试删除 cgroup 目录。目录仍忙时返回 False 并记录 `cgroup-busy` 事件，不覆盖进程的终止状态。正常退出后如果 cgroup 里仍有后代进程，内核不会自动杀死它们——超时和内核关闭仍按进程组 TERM→KILL；保留目录是比“假装已清理”更诚实的处理。

这条路径的设计重点不是“限额一定生效”，而是**请求了限额就不能假装它生效了**。cgroup 是宿主机能力，容器/VM/CI 可能没有可写的 v2 挂载点；这种情况下拒绝启动比无限运行更诚实。测试使用临时目录模拟 `cgroup.controllers`、`cgroup.subtree_control` 和各统计文件，不需要真实 cgroup 挂载。

## 6. 可选 Landlock 文件系统隔离

Landlock 是 Linux 的非特权 LSM：进程可以给自己施加不可逆的文件系统限制，限制会被后代继承。v0.3 把它作为**可选后端**，而不是默认路径：

- `ProcessSpec.isolation=None`（CLI 的 `--isolation none`，默认值）时，内核不创建任何 Landlock 规则。
- 显式 `--isolation landlock` 时，父进程在 `fork` 之前创建 ruleset，并通过 `landlock_add_rule` 安装 path-beneath 规则；子进程在 `exec` 之前执行 `prctl(PR_SET_NO_NEW_PRIVS)` 和 `landlock_restrict_self`。
- 实现直接使用 Linux 通用 syscall 444/445/446（ctypes），因为 Python 标准库没有 Landlock 绑定。当前测试宿主为 Landlock ABI 7；内核要求 ABI ≥ 3，因为 ABI 3 才能控制 `truncate`。

策略是白名单式：cwd 可写；`/usr`、`/bin`、`/sbin`、`/lib`、`/lib64`、`/etc`、`/usr/local`、`/opt`（存在时）只读/可执行；调用方可用 `--read-only-path` 和 `--writable-path` 各追加最多 16 条已存在的绝对路径。`/` 和受保护系统根及其子树不能作为 cwd 或可写路径，否则拒绝启动。未列入规则的路径（包括 `/tmp`、`/dev`、`/proc` 的大部分访问）在 Landlock 处理的权限范围内被拒绝；已经由父进程打开并继承的 fd 不受影响，例如 stdin 的 `/dev/null`。

这是一层**文件系统**限制，边界必须说清楚：

- Landlock 本身不提供 PID、mount、user、network namespace；namespace 是独立的可选层。cgroup 之外的 CPU/内存硬限额仍由 cgroup 层负责。
- 不阻止同一 UID 进程之间发信号；默认路径也不阻止通过 socket 访问网络。显式 `netns=True` 可移除外部接口，但它不是联网策略；需要这些边界时，应使用 runtime 的隔离执行后端或容器/VM。
- 进程在限制生效后无法自行撤销策略；但策略只覆盖 Landlock 处理的文件系统权限，不覆盖其他内核攻击面。
- 失败必须可见：父进程创建 ruleset/规则失败会关闭 cgroup 并标记 `failed`，不会启动子进程；子进程强制失败会写 stderr 并以 126 退出，父进程记录 `failed`，不会静默无策略运行。
- 启动成功会写一条 `isolation` 事件，包含 backend、ABI 和 cwd；策略本身也随 `ProcessSpec` 持久化，可在 `ps --json`/`show` 中审计。

测试在真实宿主上验证了允许与拒绝两侧：cwd 写入成功、额外可写路径成功、系统路径读取成功；cwd 外文件读写被 `PermissionError` 拒绝，额外只读路径的写入也被拒绝；非 Linux 平台与 ABI 2 均模拟为 fail-closed；旧进程表迁移后 `isolation` 为空。

## 7. 可选 seccomp 系统调用拒绝列表

seccomp-BPF 是 Linux 的系统调用过滤器。v0.4 把它作为 Landlock 之上的**可选组合层**，仍然默认关闭：只有 `--isolation landlock --seccomp` 才会构建并安装过滤器。策略是固定 profile `northstar-v1` 的 denylist，不是白名单，也不尝试枚举所有危险调用。

父进程在 `fork` 之前编译 BPF 程序。程序先加载 `seccomp_data.arch` 并与当前架构的 audit 值比较；不匹配时返回 `SECCOMP_RET_KILL_PROCESS`，匹配时再逐条比较系统调用号。x86_64 上带 bit 30 的 x32 系统调用会绕过精确编号比较，因此在比较前直接拒绝整个 x32 范围。默认拒绝 mount/umount2/reboot/kexec、模块加载、ptrace、process_vm_readv/writev、setns/unshare、keyring、bpf、perf_event_open、userfaultfd、name_to_handle_at/open_by_handle_at、kcmp、io_uring 和较新的 mount API。命中时返回 `SECCOMP_RET_ERRNO | EPERM`，子进程看到 `PermissionError`/`OSError`，而不是被无声杀死。

子进程在 `exec` 之前依次执行 Landlock 强制和 seccomp 安装：设置 `PR_SET_NO_NEW_PRIVS`，然后调用 `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`。过滤器和 `no_new_privs` 会被后代继承，子进程无法撤销。当前只覆盖 x86_64 和 aarch64；其他架构、未知系统调用、BPF 构建失败都会在父进程抛出 `SeccompUnavailable`，进程记录为 `failed`，不会启动无过滤的子进程。子进程安装失败写 stderr 并以 126 退出，同样记录为 `failed`。

边界必须说清楚：

- 这是 denylist，不是完整沙箱。未列入的攻击面仍然存在；过滤器不能替代 Landlock、namespace、cgroup 或容器/VM。
- 不提供 seccomp 用户通知、TSYNC 或动态策略；没有运行时热更新。
- 不检查系统调用参数，只按系统调用号拒绝；例如不会区分 `mount` 的目标路径。
- 不能阻止通过 `clone(CLONE_NEW*)` 创建命名空间；可与 v0.5c namespace/rootfs 组合，但 namespace 仍不是完整容器。
- 系统调用号是架构相关的，代码不猜测未知架构的编号；不支持就拒绝启动。
- 启动成功会在 `isolation` 事件中附带 `seccomp` 对象（profile、architecture、denied_syscalls），便于审计实际安装的固定策略。

测试覆盖：默认 profile 的确定性与摘要；非 Linux、未知架构、未知系统调用均 fail-closed；自定义 denylist 在真实子进程中拒绝 `kill` 而允许 `getpid`；Landlock 与 seccomp 组合后 cwd 仍可写、正常 Python 子进程可启动；模拟 `SeccompUnavailable` 时记录启动失败；CLI 的 `--seccomp` 组合与参数校验。

## 8. 可选 user + mount + PID/network namespace 与 rootfs（v0.5c/v0.5d）

namespace 是 Landlock/seccomp 之上的**可选进程与挂载层**，默认关闭，必须显式 `--isolation landlock --namespaces`。实现采用 L/I/T 三进程：

```text
supervisor
  └─ L  launcher：unshare(user+mount+PID)、UID/GID 映射、mount private、cgroup 预迁移
       └─ I  init（PID 1）：挂载私有 /proc；rootfs 时嵌套 mount namespace + pivot_root；fork T、回收后代
            └─ T  target（PID 2）：Landlock（含新 /proc 规则；rootfs 时加 /tmp 可写）→ seccomp → exec
```

关键点：

- L 在 unshare 前保存外层 UID/GID，映射为命名空间内 0；先写 `setgroups=deny`，再写 `gid_map`。
- L 在 unshare/fork 前把自己写入 cgroup；I/T 通过 fork 继承，避免 supervisor 事后 attach 只覆盖 L。
- I 在新 PID namespace 中挂载 procfs；T 必须在新 mount namespace 中把 `/proc` 追加到 Landlock ruleset，再 `landlock_restrict_self`，否则新 procfs 不受父规则覆盖。
- seccomp 最后安装；当前 profile 会拒绝 `mount`/`unshare`/`setns`，所以所有需要特权的准备必须在它之前完成。
- L/I 用 no-op 信号处理保持存活，T 在 exec 前恢复 `SIGTERM`/`SIGINT`/`SIGHUP` 为 `SIG_DFL`，避免目标继承“忽略信号”。
- 请求 `--rootfs` 时，L 在 `/tmp`（cwd 为 `/tmp` 时用 `/var/tmp` 或 `XDG_RUNTIME_DIR`）创建暂存目录；I 在自己的嵌套 mount namespace 中挂 tmpfs 根、只读 bind `/usr`/`/bin`/`/sbin`/`/lib`/`/lib64`/`/etc`、按 `rootfs_binds` 只读 bind 额外目录、挂最小 `/dev`、bind cwd 到 `/workspace`、挂私有 `/proc` 和 `/tmp`，再 `pivot_root` 并 detach 旧根；L 在 I 退出后清理暂存目录。
- 最小 `/dev` 只 bind 宿主 `/dev/null`、`/dev/zero`、`/dev/random`、`/dev/urandom`，并建立 `/dev/fd`、`/dev/stdin`、`/dev/stdout`、`/dev/stderr` 指向私有 `/proc/self/fd`；不 bind 宿主 `/dev` 整棵树。
- rootfs 的 `/tmp` 是新 tmpfs，T 必须在 Landlock enforce 前追加 `/tmp` 和 `/dev/null` 可写规则，并给私有根目录、`/dev` 添加最小遍历规则；否则目标的 no-follow 目录链和 `subprocess.DEVNULL` 会失败。
- 任一步失败都写 stderr 并以 126 退出；exec 失败 127；不会让目标在无 namespace/无 Landlock/无 seccomp 的情况下运行。
- I 退出时内核清理该 PID namespace 的剩余进程；这提供了比普通进程组更强的后代回收边界，但也意味着目标留下的后台进程会被杀死。

这不是完整容器：rootfs 是宿主系统树的只读视图，不是独立镜像；只含最小 `/dev`，没有 `/sys`/`/run`/`/home`/`/root`/`/var`，也没有 rootfs 大小配额。network namespace 是可选的隔离层，只保留 loopback，不提供 veth/NAT/DNS/代理/防火墙；UTS/IPC/cgroup/time namespace 仍未实现。额外 bind 最多 8 条，source 不能是宿主根或 `/proc`/`/sys`/`/dev`，destination 不能占用保留路径。目标在 Landlock 生效后不能自行修改挂载拓扑。完整伪代码、失败矩阵、x86_64/aarch64 架构无关性和多平台后端路线见 [namespace launcher](namespace-launcher.zh-CN.md)。

## 9. 常驻 watch 与心跳状态

v0.1 的 `up` 只排空当前队列就退出。常驻模式把内核变成一个有明确生命周期的进程：

```text
up --watch
  -> 非阻塞 flock(kernel.lock)          # 拿不到锁：退出 75
  -> recover()                          # 上一代 running 标记 lost
  -> 写首个 status=running 心跳
  -> 循环 run_once(poll_interval)       # 按调度器准入并回收
  |    每 status_interval 原子替换心跳
  |    SIGTERM：优雅停机，退出 0
  |    SIGINT：优雅停机，退出 130
  |    idle_timeout / max_seconds 到期：退出 0 / 124
  -> 终止仍存活的子进程（进程组 TERM -> KILL）
  -> 写 status=stopped，释放锁
```

所有权始终由 `kernel.lock` 决定，`kernel.status.json` 只是**咨询性心跳**：`submit`、`ps`、`status` 都不需要拿锁，可以在 watch 运行时并发使用；第二个 watch 会因锁忙返回 75。状态文件包含 pid、时间戳、当前计数、轮询/心跳间隔、停止原因和 cgroup 根，schema 为 `northstar.kernel.status.v1`，权限 0600，通过同目录临时文件加 `os.replace` 原子发布，读者不会看到半截 JSON。

心跳会过期。进程被 `SIGKILL` 后无法写最终状态，`status` 默认把超过 5 秒未更新的 `running` 心跳报告为 stale 并返回 1；`--stale-after` 可以调整阈值。此时状态文件可能仍写着 `running`，这是 advisory 设计的正常代价，锁才是权威。测试覆盖了状态文件损坏、权限、缺失、watch 期间提交、单例互斥、优雅回收、idle timeout、`max_seconds`、SIGINT 退出码、stale 心跳与参数校验。

## 10. 与现有组件的关系

```text
northstar-agent-runtime
  ├─ loop / code_task / permissions / budgets / sessions   # 治理内核
  ├─ tools/os_sandbox.py                                   # 隔离执行后端
  └─ northstar-kernel                                      # 进程生命周期（本组件）
northstar-durable-run
  └─ LeaseManager / EventStore / ToolEffectLedger          # 持久执行词汇
```

v0.6 已把内核接入 `northstar run --kernel`，但保持组件边界：`kernel_run.py` 负责路径改写、runtime checkout 只读 bind、子进程环境翻译、kernel 提交/日志/退出码映射；`cli.py` 在进入 `_run()` 前把整个 runtime 交给内核。runtime 继续管理 run 内部的工具与验证，内核管理 run 进程的命名空间、rootfs、生命周期和日志。这样内核仍可单独测试、打包和替换，也不会把 `loop.py` 变成 Linux 专用代码。

v0.9 在这个边界上再加一层可选的 durable-run 桥接：`kernel_run.py` 只把内核观察到的进程事实（`run.created`、`run.started`、终态）写入 `kernel_journal.py`，内核本身仍不依赖 durable-run，也不把模型/工具语义塞进进程表。租约、事件幂等和 `lost` 解释由桥接层负责；如果 durable-run 未安装，只有显式请求 `--kernel-durable-dir` 的路径会失败，普通 `--kernel` 不受影响。

## 11. 路线

| 阶段 | 内容 | 验收 |
| --- | --- | --- |
| v0（上一批） | 进程表、调度器、监督器、单例锁、CLI、16 项测试 | `make test` 通过；CLI 可提交/排空/查看/信号 |
| v0.1 | cgroup v2 CPU/内存/PIDs 限额与记账；24 项测试 | 请求限额时 fail-closed；用量写入进程表 |
| v0.2 | 常驻 `up --watch`、原子心跳状态、优雅停机；34 项测试 | `status` 可观测；SIGTERM/SIGINT 有确定退出码；stale 心跳可识别 |
| v0.3 | 可选 Landlock 文件系统隔离；46 项测试 | 默认无隔离；显式请求时真实允许/拒绝；ABI < 3 与规则失败均 fail-closed |
| v0.4 | Landlock 之上可选 seccomp-BPF 系统调用拒绝列表；58 项测试 | 默认无 seccomp；x86_64/aarch64 架构门控；真实子进程拒绝；未知架构/系统调用与安装失败均 fail-closed |
| v0.5b | L/I/T launcher、user+mount+PID namespace、私有 `/proc`、Landlock/seccomp 组合、cgroup 预迁移；67 项测试 | 真实 PID 2/PPID 1/私有 proc；失败即拒绝；目标 mount 被 Landlock 拒绝；代码路径跨架构，真实双架构验证待补（x86_64 CI 的 namespace 测试可能跳过） |
| v0.5c（已完成） | 可选 rootfs + rootless `pivot_root`：tmpfs 根、只读系统目录 bind、`/workspace`、私有 `/tmp`、嵌套 mount namespace、Landlock `/tmp` 规则、L 侧清理；71 项测试 | 目标 cwd `/workspace`、宿主根不可见、私有 proc/tmp、`/etc` 可读、workspace/tmp 可写、Landlock 拒绝 `/etc` 写与 mount、暂存目录清理 |
| v0.5d（已完成） | 可选 network namespace：`--netns` 要求 `--namespaces`；L 在 user namespace 中 `CLONE_NEWNET`，写 ID 映射后用 ioctl 把唯一 `lo` 置 up；目标看不到宿主网卡，loopback 连接可用 | 真实子进程只看到 `lo`；loopback 可连接；`--netns` 无 namespace 时 CLI/策略均拒绝；76 项内核测试 |
| v0.6（已完成） | `northstar run --kernel`：runtime 包装、guest 路径改写、runtime checkout 自动只读 bind、最小 `/dev`、rootfs 根/设备 Landlock 规则、额外 rootfs bind；74 项内核测试 + 16 项 runtime 包装测试 | 真实 scripted run 在 checkout 外 workspace 中 `pwd=/workspace`、Write 落盘、session 持久化；宿主路径不可见；不可用即拒绝 |
| v0.7（已完成） | runtime 资源预算：`--kernel-memory-mb`/`--kernel-pids-max`/`--kernel-cpu-quota-us` 传入 cgroup v2 `ResourceLimits`，覆盖 L/I/T 进程树；`--kernel-cgroup-root` 支持委托挂载点；能力不足返回 64 | 真实内核 run 写入 `memory.max`/`pids.max`/`cpu.max`；cgroup 不可写即拒绝；预算不影响 rootfs 与 Landlock |
| v0.8（已完成） | rootfs 只读加固：系统目录与额外 bind 在 `MS_BIND|MS_REC` 后用 `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` 递归只读；旧内核回退 `MS_REMOUNT|MS_RDONLY` | mountinfo 显示 `/usr`、`/etc` 与额外 bind 为 `ro`，`/workspace` 为 `rw`；写入返回 `EROFS`；74 项内核测试通过 |
| v0.9（已完成） | kernel run durable journal：`--kernel-durable-dir DIR` + `--run-id` 把 kernel 进程映射为 `run.created`/`run.started`/`run.finished|failed`；`LeaseManager` 租约、后台心跳、逐次 fencing；终态重复提交直接返回记录结果；过期未完成记录 `lost` | 真实 scripted kernel run 写出 3 条事件且租约释放；重复提交不重跑；workspace 内 journal 被拒绝；24 项 runtime 测试、508 项 durable-run 测试 |
| v1（下一阶段） | 把 runtime 的 turn/tool 步骤接入同一 step journal，并让 `--resume` 从事件/检查点恢复；详细设计见 [runtime step journal 与 resume 架构](runtime-step-journal-resume.zh-CN.md) | 崩溃后 step 级 `lost` 可解释；重复提交有幂等键 |
| v2 | 成为 agent run 的默认进程管理层，补 UTS/IPC/cgroup/time namespace、受控联网后端与持久化 rootfs | 多 run 并发、信号、审计端到端 |

## 12. 复现

```sh
cd components/northstar-kernel
python3 -m unittest discover -s tests -p 'test_*.py' -v

python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","print(1)"]' --cwd /tmp/ns-kernel
python3 -m northstar_kernel --root /tmp/ns-kernel up
python3 -m northstar_kernel --root /tmp/ns-kernel ps

# 常驻 watch：另一个终端可并发 submit/ps/status
python3 -m northstar_kernel --root /tmp/ns-kernel up --watch --status-interval 0.5
python3 -m northstar_kernel --root /tmp/ns-kernel status --json

# 可选：Landlock 文件系统隔离（默认 none；需要 Landlock ABI >= 3）
mkdir -p /tmp/ns-input /tmp/ns-output
python3 -m northstar_kernel --root /tmp/ns-kernel submit \
  --argv '["python3","-c","print(\"confined\")"]' --cwd /tmp/ns-kernel \
  --isolation landlock --seccomp \
  --read-only-path /tmp/ns-input --writable-path /tmp/ns-output

# 可选：在可写 cgroup v2 挂载点上请求资源限额
python3 -m northstar_kernel --root /tmp/ns-kernel --cgroup-root /sys/fs/cgroup submit \
  --argv '["python3","-c","import time; time.sleep(1)"]' --cwd /tmp/ns-kernel \
  --memory-mb 256 --pids-max 32 --cpu-quota-us 50000
```
