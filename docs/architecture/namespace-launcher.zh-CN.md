# v0.5b namespace launcher：L/I/T 三进程模型（2026-12-11）

> 状态：已实现并通过真实进程测试。本文描述 `northstar-ns-v1` 的启动协议、失败边界和平台策略；它是 v0.5b 的设计说明，不是“完整容器”或“跨平台沙箱”的完成声明。

## 1. 目标与边界

v0.5b 的目标是把 v0.5 评估中的 rootless user + mount + PID namespace 组合落成一个可运行的 launcher，并与已有的 Landlock、seccomp、cgroup 层按固定顺序组合。

它保证：

- 显式请求 `IsolationPolicy(namespaces=True)`（CLI：`--isolation landlock --namespaces`）才启用；默认关闭。
- 目标进程在命名空间内是 PID 2，父进程是 PID 1；`/proc` 是该 PID namespace 的私有 procfs，只显示命名空间内进程。
- user namespace 把调用者的 UID/GID 映射为命名空间内的 0；`setgroups` 被拒绝，避免组映射绕过。
- mount namespace 的传播被设为 private；宿主挂载变化不会传播进来，命名空间内的挂载也不会传播出去。
- 目标在 exec 前已经应用 Landlock；请求 seccomp 时，seccomp 最后安装。
- 任何一步失败都在目标 exec 前终止：launcher 写 stderr，L 以 126 退出；exec 失败以 127 退出。不会出现“namespace 没建成但目标照常运行”的静默降级。
- cgroup 请求存在时，L 在 fork 前把自己写入 `cgroup.procs`，I/T 通过 fork 继承；目标不会先在没有 cgroup 的情况下运行。

它不保证：

- 不是完整容器或 VM；没有 rootfs 构建、`pivot_root`、network/UTS/IPC/cgroup/time namespace。
- 不提供网络隔离、设备隔离、内核漏洞防护或对恶意内核代码的防护。
- 不改变目标程序自身的权限模型；目标在命名空间内是 root，但仍受 Landlock/seccomp 和宿主内核策略约束。
- 不是“所有平台已经可用”。当前只有 Linux 后端；其他平台必须实现自己的原语，缺失时拒绝启动。

## 2. 为什么是三个进程

把目标直接做成 PID 1 会迫使每个 agent 程序实现 init 语义：回收孤儿、处理信号、在退出时清理后代。大多数目标程序不是 init，也不应该被要求变成 init。因此使用三个角色：

```text
宿主 supervisor
  └── L  (Popen child, 宿主 PID = os_pid)
        ├── I  (PID 1, namespace init)
        │     └── T  (PID 2, target)
        └── waitpid(I)
```

- **L（launcher）**：负责创建 user/mount/PID namespace、写 UID/GID 映射、设置 mount private、预迁移 cgroup，然后 fork I 并等待 I。
- **I（init）**：PID 1。挂载私有 `/proc`，fork T，回收 namespace 内被 reparent 的后代；T 结束后以 T 的状态退出。I 退出时内核会杀死该 PID namespace 中仍存活的进程。
- **T（target）**：PID 2。恢复默认信号处置，向继承的 Landlock ruleset 追加新 `/proc` 规则，强制 Landlock，安装 seccomp，最后 `execvpe` 目标 argv。

这个设计把“命名空间生命周期”与“目标程序”分开：目标可以普通地退出，I 负责收尾；目标意外退出时，I 退出会触发内核清理，避免后台进程逃逸。

## 3. 启动协议（伪代码）

下面是实际实现的等价伪代码。错误路径全部落到 `_exit(126)` 或 `_exit(127)`，`preexec_fn` 永不返回。

```text
NamespaceLauncher(argv, landlock, seccomp, cgroup_path):
    require Linux
    require argv non-empty
    outer_uid = getuid()          # 必须在 unshare 前保存
    outer_gid = getgid()
    store argv, landlock, seccomp, cgroup_path

preexec_fn():                     # 由 subprocess.Popen 在 fork 后的子进程调用
    return start

start():
    try:
        L()
    except any error:
        write stderr "namespace: ..."
        _exit(126)                # 永不返回；Popen 不会在 L 里 exec 目标

L():
    hold TERM/INT/HUP with no-op handlers

    if cgroup_path:
        write cgroup.procs = getpid()   # L 的宿主 PID，不是 supervisor 的 PID
        # 必须在 fork I/T 前完成；I/T 继承 cgroup 成员关系

    unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)
    write /proc/self/setgroups = "deny"
    write /proc/self/uid_map = "0 <outer_uid> 1"
    write /proc/self/gid_map = "0 <outer_gid> 1"
    require getuid()==0 and getgid()==0

    mount(NULL, "/", NULL, MS_REC|MS_PRIVATE, NULL)

    init = fork()
    if init == 0:
        try:
            I()
        except any error:
            write stderr "namespace init: ..."
            _exit(126)

    status = waitpid(init)
    _exit(exit_code(status))       # 把 I/T 的退出码传回 supervisor

I():                               # PID 1
    hold TERM/INT/HUP with no-op handlers
    require getpid() == 1

    mount("proc", "/proc", "proc", MS_NOSUID|MS_NODEV|MS_NOEXEC, NULL)

    target = fork()
    if target == 0:
        T()

    status = wait_target(target)
    _exit(exit_code(status))

wait_target(target):
    while target not reaped:
        pid, status = waitpid(-1)
        if pid == target: remember status
        # 其他被 reparent 的后代在这里回收，避免僵尸
    return target_status

T():                               # PID 2
    reset TERM/INT/HUP to SIG_DFL

    if landlock:
        landlock.add_read_only_path("/proc")  # 新 procfs 是不同 inode
        landlock.enforce()                     # 内部 PR_SET_NO_NEW_PRIVS

    if seccomp:
        seccomp.enforce()                      # 最后安装，避免阻塞前面的 mount

    execvpe(argv[0], argv, environ)
    # 只有 exec 失败才会到这里
    write stderr "namespace exec: ..."
    _exit(127)
```

### 3.1 顺序为什么不能变

1. **保存 outer UID/GID 必须在 unshare 前**。unshare 后、映射写入前，`getuid()` 可能返回 overflow UID 65534；此时再读就写不出正确的 `0 <uid> 1`。
2. **先写 `setgroups=deny`，再写 `gid_map`**。没有 deny 的 gid_map 写入会被内核拒绝；这是 rootless 组映射的硬性顺序。
3. **cgroup 预迁移必须在 fork 前**。如果 supervisor 在 Popen 之后才 `scope.attach(L_pid)`，I/T 可能已经在旧 cgroup 中创建，造成“部分进程受限、部分进程不受限”。L 在 fork 前写自己，I/T 自然继承。
4. **mount private 必须在 I 挂载 `/proc` 前**。否则新挂载可能沿共享传播链影响宿主或其他命名空间。
5. **I 先挂 `/proc`，T 再追加 Landlock 规则**。父进程创建的 Landlock 规则绑定的是宿主 `/proc` 的 inode；新 mount namespace 里的 procfs 是另一个实例，必须由 T 在 `landlock_restrict_self` 前追加 `/proc` 只读规则。
6. **seccomp 最后安装**。当前 `northstar-v1` profile 拒绝 `mount`、`unshare`、`setns` 等；如果在 I 挂载 `/proc` 前安装，I 自己就无法完成私有 procfs 挂载。T 先完成所有需要特权的准备，再安装 seccomp，之后只 exec。
7. **T exec 前恢复信号默认处置**。L/I 用 no-op handler 保护自己不被 supervisor 的组信号提前终止；但被忽略的 disposition 会跨 `execve` 保留。T 必须恢复 `SIG_DFL`，否则目标会继承“忽略 TERM/INT/HUP”的错误语义。

### 3.2 退出码与状态传播

| 事件 | 退出码 | supervisor 记录 |
| --- | --- | --- |
| 目标正常退出 0 | 0 | `exited` |
| 目标非零退出 | 目标码 | `failed` |
| 目标被信号杀死 | `128 + signum` | `failed`（超时场景由 supervisor 标记 `timed_out`） |
| namespace 建立/映射/挂载失败 | 126 | `failed`，stderr 有原因 |
| Landlock/seccomp 强制失败 | 126 | `failed`，stderr 有原因 |
| `execvpe` 失败 | 127 | `failed`，stderr 有原因 |

I 以 T 的状态退出，L 以 I 的状态退出；因此 supervisor 观察到的是目标语义，而不是 launcher 的“包装成功”。

## 4. 组合矩阵

| 请求 | namespace | Landlock | seccomp | cgroup | 结果 |
| --- | --- | --- | --- | --- | --- |
| 默认 | 否 | 否 | 否 | 否 | 原有 POSIX supervisor 路径 |
| `--isolation landlock` | 否 | 是 | 否 | 可选 | 原有 Landlock preexec 路径 |
| `--isolation landlock --seccomp` | 否 | 是 | 是 | 可选 | 原有组合 preexec 路径 |
| `--isolation landlock --namespaces` | 是 | 是 | 否 | 可选 | L/I/T；T 强制 Landlock |
| `--isolation landlock --namespaces --seccomp` | 是 | 是 | 是 | 可选 | L/I/T；T 按 Landlock→seccomp 顺序 |
| 只给 `--namespaces` | 拒绝 64 | — | — | — | 不静默创建无文件系统隔离的 namespace |
| 非 Linux / 缺 user namespace / 缺映射 / 挂载失败 | 拒绝 | — | — | — | 启动失败，目标不 exec |

`IsolationPolicy.__post_init__` 也拒绝 `namespaces=True` 与不兼容 backend 的组合；CLI 的 64 退出码只是更早的用户错误提示，不是唯一防线。

## 5. 平台与架构策略

### 5.1 当前：Linux 第一后端

v0.5b 的 Linux 实现是 Northstar 的第一个可运行隔离后端，不是 Northstar 的最终形态。代码不写死 CPU 架构：

- `CLONE_NEWUSER`、`CLONE_NEWNS`、`CLONE_NEWPID`、`MS_*` 是 Linux UAPI 常量，x86_64 与 aarch64 共用。
- Landlock 使用通用 syscall 号 444/445/446；这些是当前支持架构的通用编号。
- seccomp 的 syscall 表显式覆盖 `x86_64/amd64` 与 `aarch64/arm64`；未知架构在父进程构建阶段就拒绝。
- namespace launcher 本身不包含架构相关指令、寄存器或页表操作。

因此“x86 和 ARM 都可以”在当前 Linux 后端上是同一套语义；测试矩阵仍需要在真实 x86_64 主机上跑一遍，不能只凭 aarch64 通过就宣称双架构已验证。

### 5.2 未来：多平台后端，不是假装可移植

“支持所有平台”需要为每个平台实现真正的内核原语，而不是把 Linux namespace 改名：

| 平台 | 候选原语 | 状态 |
| --- | --- | --- |
| Linux | user/mount/PID namespace、Landlock、seccomp、cgroup v2 | v0.5b 已实现 |
| Windows | Job Objects、AppContainer、restricted token、mitigation policies | 未实现；需要独立后端 |
| macOS | App Sandbox、seatbelt profiles、launchd 进程边界 | 未实现；需要独立后端 |
| FreeBSD | jails、Capsicum、rctl | 未实现；需要独立后端 |
| 裸机/Northstar 原生内核 | 自研地址空间、能力表、调度器、IPC、文件系统 | 长期方向；当前没有可运行实现 |

共同接口应只暴露语义，例如 `launch(argv, filesystem_policy, process_policy, resource_policy)`，而不是暴露 `unshare` 标志。后端能力不足时必须返回“不可用”，由上层决定拒绝还是选择其他策略；不能降级为无隔离运行。

### 5.3 应用兼容性：内核后端与 ABI 适配器分离

“支持所有平台的软件 App”不能靠 namespace 实现，也不能靠把不同平台的二进制文件硬塞进同一个 loader。需要把问题拆成两层：

1. **隔离/执行后端**：决定进程如何被创建、限制和回收；Linux namespace 只是其中一种。
2. **ABI/运行时适配器**：决定某个平台的二进制如何加载、系统调用如何翻译、图形/音频/输入/文件选择器如何桥接。

长期方向是 Northstar 原生 ABI 优先，同时为不同生态提供明确的兼容层：

| 应用形态 | 需要的适配层 | 不能假装的事情 |
| --- | --- | --- |
| Northstar 原生应用 | Northstar syscall/ABI、能力模型、原生图形与 IPC | 当前尚未定义完整 ABI |
| Linux ELF | ELF loader、Linux syscall 兼容、`/proc`/`/sys`/`/dev` 视图、动态链接器 | namespace 不会自动让任意 ELF 运行 |
| Windows PE | PE loader、Win32/NT 系统调用翻译、注册表/COM/图形服务桥 | 仅靠容器不能运行 Windows App |
| macOS Mach-O | Mach-O loader、Mach IPC、Cocoa/Metal 等框架桥 | 需要独立的 ABI 与框架适配 |
| Android APK | ART/Dalvik 运行时、Binder、Android framework 服务 | 需要 Android 运行时，不是普通 ELF |
| Web/WASM | 浏览器/WASM 运行时、DOM/网络/存储能力桥 | 需要能力受控的宿主接口 |

隔离后端和 ABI 适配器必须正交组合：同一个 Northstar 进程策略可以约束原生应用、Linux 兼容进程或 WASM 实例；不能因为“用了某个平台的兼容层”就绕过 Northstar 的权限、资源和审计。每个适配器都必须报告自己实际支持的系统调用/框架子集；未实现的接口返回明确错误，不能静默替换成语义不同的实现。

这是长期生态路线，不是 v0.5b 的已交付能力。v0.5b 只提供 Linux 上的隔离后端和可验证的启动协议；ABI 兼容层需要单独的加载器、系统服务桥和测试套件。

### 5.4 自研 OS 的边界

Northstar 的目标是自研 OS，不是 Linux 发行版封装。当前代码运行在 Linux 宿主上，是因为这是现阶段唯一能真实验证进程、命名空间、文件系统和系统调用语义的环境。后续需要把以下能力逐步变成 Northstar 自己的内核原语：

- 进程树与 PID 分配；
- 地址空间与执行映像；
- 文件系统视图与挂载命名空间；
- 能力/权限模型；
- 调度、资源核算与回收；
- 设备与网络边界。

在这些原语存在前，不能把 Linux 后端称为“Northstar 原生内核”。v0.5b 的价值是固定了 launcher 协议、失败语义和测试方法，为后续替换后端提供可验证的行为基线。

更完整的芯片、平台、应用兼容层和阶段路线见 [Northstar 平台战略](platform-strategy.zh-CN.md)。

## 6. 已知限制与后续

- **没有 rootfs/pivot_root**：目标看到宿主文件系统视图，只靠 Landlock 限制路径；这不是完整容器隔离。v0.5c 再评估只读系统树和 `pivot_root`。
- **目标不能修改挂载拓扑**：Landlock 的文件系统限制明确拒绝 `mount(2)`/`pivot_root(2)`；这是纵深防御，不是 bug。私有 `/proc` 由 I 在 Landlock 前挂载。
- **PID 1 退出即清理**：I 只等到 T 退出就退出；T 的后台后代会被内核杀死。这是有意的 containment 语义，不是通用 init 的“等所有后代自然结束”。
- **cgroup 仍需宿主委托**：rootless user namespace 不会自动获得 cgroupfs 写权限；请求限额时，宿主必须提供可写的 delegated cgroup。失败即拒绝启动。
- **没有 network/UTS/IPC/cgroup/time namespace**：这些需要单独评估，不能因为“已经用了 namespace”就默认安全。
- **Landlock ABI 与 seccomp 架构限制**：Landlock 需要 ABI ≥ 3；seccomp 只支持 x86_64/aarch64；不满足即拒绝。
- **双架构验证待补**：aarch64 已实测；x86_64 需要 CI 或真实主机复跑。

## 7. 测试与验证

当前内核测试为 67 项（1 项在非 x86_64 上跳过），其中 namespace 真实测试覆盖：

- T 是 PID 2，父进程是 PID 1，UID/GID 为 0；
- 私有 `/proc` 只显示 PID 1/2；
- Landlock 在 T 中生效（cwd 可写、外部路径拒绝）；
- I 退出会清理 T 留下的后代；
- Landlock 拒绝 T 的 `mount(2)`，证明目标不能修改挂载拓扑；
- seccomp 在私有 `/proc` 挂载之后安装，`unshare` 返回 `EPERM`，cwd 写入仍成功；
- cgroup 预迁移写入的是 L 的宿主 PID，不是 supervisor 的 PID；
- 模拟 `NamespaceUnavailable` 时记录启动失败；
- 非 Linux 构造 launcher 时 fail-closed；
- CLI `--namespaces` 必须与 `--isolation landlock` 同时使用，且持久化到进程表。

测试命令：

```sh
cd components/northstar-kernel
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

真实 namespace 测试在缺少 user/mount/PID namespace 的宿主上会 skip，而不是伪造通过；这正是“不可用即拒绝”的测试侧对应。
