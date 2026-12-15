# v0.5 namespace 隔离评估：PID 与 mount（2026-12-11）

> 状态：评估完成；v0.5b 的 L/I/T launcher、v0.5c 的可选 rootfs/pivot_root 和 v0.5d 的可选 network namespace 已实现并通过真实进程测试。本文保留为设计输入和权限矩阵记录；实现细节、伪代码与平台策略见 [namespace launcher](namespace-launcher.zh-CN.md)。
> 结论先行：在当前无特权运行环境中，**rootless user namespace 是 PID/mount namespace 的前置条件**；单独的 PID 或 mount namespace 都会因缺少 `CAP_SYS_ADMIN` 失败。可行方案是 user + mount + PID 三层一起启用，由一个专用 init 进程承担 PID 1，目标进程作为 PID 2。v0.5b 第一版只做私有 mount 传播和私有 `/proc`；v0.5c 已把 `pivot_root` 和受控 rootfs 视图做成显式可选层，默认仍关闭。

## 1. 评估范围

本文只评估 Linux 上的三种 namespace：

| namespace | 隔离对象 | 本文用途 |
| --- | --- | --- |
| user | UID/GID 映射与 namespace 内的 capability | 让无特权进程获得创建其他 namespace 所需的 namespace 内 `CAP_SYS_ADMIN` |
| PID | 进程 ID 空间与进程可见性 | 让目标进程只看到自己和后代，形成可回收的进程树 |
| mount | 挂载点视图与传播 | 为 PID namespace 提供独立的 `/proc`，阻止挂载事件传播回宿主 |

不在本文评估范围内：network、UTS、IPC、cgroup、time namespace；也不把 namespace 当作完整安全沙箱。v0.5d 已另行实现 network namespace（只有 loopback），UTS/IPC/cgroup/time 仍未实现。

## 2. 调研结论

### 2.1 通用权限规则

Linux 的通用规则是：除 user namespace 外，创建 namespace 需要调用者在**当前 user namespace**中拥有 `CAP_SYS_ADMIN`。user namespace 是例外，未授权用户可以在内核允许时创建它；创建后，调用者在新的 user namespace 中获得一整套 capability。

`unshare(2)` 的 NOTES 说得很直接：创建所有类型的 namespace（user namespace 除外）都需要 `CAP_SYS_ADMIN`；但如果在同一次 `unshare()` 调用中同时指定 `CLONE_NEWUSER` 和其他 namespace 标志，内核保证先创建 user namespace，因此无特权调用者也能获得后续 namespace 所需的 capability。

这意味着：

- 先单独 `unshare(CLONE_NEWPID)` 或 `unshare(CLONE_NEWNS)`，在无特权进程上会得到 `EPERM`。
- 先 `unshare(CLONE_NEWUSER)`，再单独创建 PID/mount namespace，理论可行，但需要正确处理 UID/GID 映射。
- 更简单的是在**一次** `unshare()` 中同时请求 `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID`，由内核保证顺序。

### 2.2 PID namespace

`pid_namespaces(7)` 的关键语义：

- 新 PID namespace 中的第一个进程是 PID 1，即 namespace 的 init。
- 调用 `unshare(CLONE_NEWPID)` 的进程**不会**被移动到新 PID namespace；它的后续子进程才会进入。调用者自己的 `getpid()` 不变，`/proc/self/ns/pid` 也不变。
- PID 1 退出时，内核会向该 namespace 内所有进程发送 `SIGKILL`，之后不能再在该 namespace 中创建进程。
- namespace 内其他进程只能向 PID 1 发送它已经建立处理函数的信号，避免成员意外杀死 init；来自祖先 namespace 的 `SIGKILL`/`SIGSTOP` 是例外，可以强制送达。
- 新 PID namespace 中的 `/proc` 只显示该 namespace 可见的进程；要得到正确的 `/proc`，需要重新挂载 procfs。
- PID namespace 可嵌套，最大深度 32。

因此，如果像当前 `subprocess.Popen` 的 `preexec_fn` 那样只在子进程里调用 `unshare(CLONE_NEWPID)` 然后直接 `exec`，被 exec 的进程仍然是旧 PID namespace 的成员；它只是“以后创建的子进程”会进入新 namespace。这个进程不能充当新 namespace 的 PID 1，也不能在 exec 前挂载属于新 PID namespace 的 `/proc`。

### 2.3 mount namespace

`mount_namespaces(7)` 的关键语义：

- 新 mount namespace 的挂载列表是父 namespace 的副本；创建需要 `CAP_SYS_ADMIN`。
- 挂载传播类型包括 shared、private、slave、unbindable。现代系统通常把根挂载设为 shared；创建新 mount namespace 后，应用通常先执行等价于 `mount --make-rprivate /` 的操作，避免新挂载传播回宿主。
- 由较低特权 user namespace 拥有的 mount namespace 是“less privileged”的：继承的 shared 挂载会降级为 slave，来自更特权 namespace 的挂载可能被锁定，不能单独卸载。
- 在 user namespace 中拥有 `CAP_SYS_ADMIN`，可以 bind mount，也可以挂载 proc、sys、devpts、tmpfs、ramfs、mqueue、bpf、overlayfs 等受限类型；块设备文件系统仍然只能由初始 user namespace 中的 `CAP_SYS_ADMIN` 挂载。
- **挂载 procfs 需要 `CAP_SYS_ADMIN`，并且需要在该 procfs 所对应 PID namespace 的拥有者 user namespace 中拥有该 capability。** 只在新的 mount namespace 中、没有新的 PID namespace 时，挂载 `/proc` 会失败；只有同时进入由该 user namespace 拥有的新 PID namespace，才能挂载属于它的 procfs。

最后一点是 v0.5 设计的关键：mount namespace 和 PID namespace 不能各自独立地“顺手加一下”。至少对于“私有 `/proc`”这个目标，二者必须一起出现。

### 2.4 user namespace 与 ID 映射

`user_namespaces(7)` 的关键语义：

- 未授权用户可以创建 user namespace（受内核配置、sysctl、LSM 限制）；创建后在新 namespace 内拥有完整 capability，但在父 namespace 中没有。
- 新 user namespace 初始没有 UID/GID 映射；需要写 `/proc/<pid>/uid_map` 和 `gid_map`。
- 无特权写入者通常只能写一行映射：把父 namespace 中自己的有效 UID/GID 映射到子 namespace 中的一个 ID。为了让目标在 namespace 内表现为 root，常用映射是 `0 <host_uid> 1`。
- 写 `gid_map` 前通常需要先写 `setgroups` 为 `deny`，否则无特权写入可能被拒绝。
- 如果映射的是父 namespace 的 UID 0，还会涉及 `CAP_SETFCAP` 规则；映射父 namespace 的非零 UID（例如 1000）到子 namespace 的 0，不触发这条规则。
- `execve()` 会重新计算 capability；如果进程在 namespace 内 UID 为 0，通常仍能保留 namespace 内的有效 capability。

一个容易踩的坑：`unshare(CLONE_NEWUSER)` 之后，进程在映射写入前显示为 `nobody`/`65534`。如果在 unshare 之后再读取 `os.getuid()` 来构造映射，会把 `65534` 写进父 ID 字段，导致 `EPERM`。必须在 unshare 之前保存外层 UID/GID。

### 2.5 与 Landlock、seccomp 的关系

当前 v0.4 的 seccomp 固定 profile 已拒绝 `unshare`、`setns`、`mount`、`umount2` 等系统调用。因此 namespace 的创建、UID 映射、mount 私有化和 `/proc` 挂载都必须在安装 seccomp 之前完成；一旦安装，目标进程不能再做这些操作。

Landlock 是路径/inode 规则，不是 mount 规则。新的 `/proc` 是一个新的 procfs 实例，父进程在宿主机上打开的 `/proc` inode 规则不能自动覆盖它。若 v0.5 要与 Landlock 组合，需要在目标进程进入新 mount namespace 后，把新的 `/proc` 以只读规则加入同一个 Landlock ruleset，再执行 `landlock_restrict_self`。

## 3. 本机实验

环境：Linux 6.18.38+，aarch64，Ubuntu 24.04，运行用户 UID 1000，`CapEff=0`，`CONFIG_USER_NS=y`、`CONFIG_PID_NS=y`、`CONFIG_PROC_FS=y`；`max_user_namespaces=15802`、`max_pid_namespaces=15802`、`max_mnt_namespaces=15802`。宿主没有 `unprivileged_userns_clone` 或 AppArmor userns 限制文件。

| 实验 | 结果 | 解释 |
| --- | --- | --- |
| `unshare -p true` | `EPERM` | 无 `CAP_SYS_ADMIN`，不能单独创建 PID namespace |
| `unshare -m true` | `EPERM` | 无 `CAP_SYS_ADMIN`，不能单独创建 mount namespace |
| `unshare -Ur true` | 成功 | user namespace 可创建；内部 UID 0，映射为 `0 1000 1` |
| `unshare -Urm sh -c 'mount -t proc proc /proc'` | `EPERM` | 有新 mount namespace，但没有由同一 user namespace 拥有的新 PID namespace，不能挂载 proc |
| `unshare -Urmpf --mount-proc ...` | 成功 | PID 1 可见，`ps` 只显示 namespace 内进程，`/proc` 属于新 PID namespace |
| `unshare -Urmpf` 中挂载 tmpfs、bind mount | 成功 | rootless user namespace 内的 `CAP_SYS_ADMIN` 足够 |
| `unshare -Urmpf` 中 `mount --make-rprivate /` | 成功 | 可阻止挂载传播回宿主 |
| `unshare -Urmpf` 中 init `kill -9 $$`，并留下 `sleep 100 &` | 无宿主残留进程 | PID 1 退出触发内核 SIGKILL 整个 namespace |
| `unshare -Urm` 中 tmpfs + bind `/usr` + `pivot_root` | 成功 | rootless `pivot_root` 机制可行；但缺少完整 rootfs 时命令不可用 |
| Python 中直接 `unshare(CLONE_NEWPID)` 后 fork | 调用者 PID 不变，子进程 PID 1 | 直接 exec 不能把目标变成 PID 1，必须 fork |

补充观察：`/proc/self/ns/pid_for_children` 在直接 `unshare(CLONE_NEWPID)` 但未进入新 mount namespace 的进程上可能不可见；这再次说明“先进入 namespace，再重建 `/proc`”的重要性。

## 4. 权限矩阵与可行性判断

| 运行身份/能力 | user namespace | PID namespace | mount namespace | 私有 `/proc` | 结论 |
| --- | --- | --- | --- | --- | --- |
| 当前无特权 UID 1000，`CapEff=0` | 允许（受 sysctl/LSM） | `EPERM` | `EPERM` | 不可 | 必须先创建 user namespace |
| UID 1000 + 新 user namespace | 已进入 | 允许 | 允许 | 允许，前提是 PID namespace 由该 user namespace 拥有 | 推荐的 rootless 路径 |
| 初始 user namespace 中 root/有 `CAP_SYS_ADMIN` | 可不需要 | 允许 | 允许 | 允许 | 不作为默认路径；目标保留宿主特权，风险更高 |
| user namespace 被禁用或被 LSM 限制 | `EPERM` | `EPERM` | `EPERM` | 不可 | fail-closed，不做静默降级 |
| PID/mount 内核配置缺失 | 不适用 | `EINVAL`/`ENOSPC` | `EPERM`/`EINVAL` | 不可 | fail-closed |

可行性结论：

1. **可行，但只能作为组合能力实现。** 在当前运行环境，rootless user namespace + mount namespace + PID namespace 的组合已经实测成功。
2. **不能只在现有 `preexec_fn` 中 unshare PID 后直接 exec。** 目标不会成为新 PID namespace 的 PID 1，且无法在 exec 前挂载新 `/proc`。
3. **不能把 mount namespace 单独当作文件系统沙箱。** 它复制宿主挂载视图；第一版不改变根文件系统，只让挂载传播私有化并替换 `/proc`。文件访问仍由 Landlock 约束。
4. **不能把 user namespace 当作强安全边界。** 它增加了内核攻击面；其价值是让无特权进程获得 namespace 内 capability，不是证明进程安全。

## 5. 推荐设计：v0.5 namespace 后端

### 5.1 能力范围

第一版建议采用 all-or-nothing 的 `northstar-ns-v1` profile：

- user namespace：当前外层 UID/GID 映射为 namespace 内 0；
- mount namespace：根挂载递归设为 private；
- PID namespace：专用 init 进程为 PID 1，目标进程为 PID 2；
- `/proc`：init 在目标 fork 前挂载新的 procfs；
- v0.5b 第一版不执行 `pivot_root`，不构建新的 rootfs；v0.5c 已作为显式可选层实现，见 [namespace launcher](namespace-launcher.zh-CN.md) 的 rootfs 章节；
- 默认关闭，必须显式请求；任何一步失败都 fail-closed；
- 与 Landlock、seccomp 组合时，namespace 建立最早，Landlock 次之，seccomp 最后。

第一版不创建 network/UTS/IPC/cgroup/time namespace。网络仍是宿主网络，hostname 仍共享，SysV IPC 仍共享。

### 5.2 进程树

```text
supervisor (kernel)
  └─ L  launcher，宿主 PID；负责 unshare、ID 映射、mount private、等待 I
       └─ I  init，新的 PID namespace 内 PID 1；负责挂载 /proc、fork T、回收
            └─ T  target，新的 PID namespace 内 PID 2；应用 Landlock/seccomp 后 exec
```

为什么不让 T 直接做 PID 1：

- 任意 agent 进程不一定按 PID 1 的规则处理孤儿回收和信号；
- 把 init 职责放在固定、最小的 I 中，T 可以保持普通进程语义；
- T 退出后 I 退出，内核会清理该 PID namespace 中仍存活的进程，避免后台进程逃逸；
- I 可以在 T 运行期间回收被 reparent 到 PID 1 的孤儿，避免僵尸累积。

代价是多两个进程：L 和 I。cgroup 的 PIDs 预算必须把它们计算在内。

### 5.3 启动顺序

推荐在 `Popen` 的 `preexec_fn` 内实现 L/I/T 三层，复用父进程已经构建好的 Landlock ruleset 和 seccomp filter。关键顺序：

1. 父进程保存外层 UID/GID，创建 Landlock ruleset 和 seccomp filter；如果请求了 cgroup，把 cgroup 路径传给 launcher。
2. L 在 unshare 之前保存外层 UID/GID。
3. L 调用 `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)`。
4. L 写 `/proc/self/setgroups=deny`、`uid_map=0 <outer_uid> 1`、`gid_map=0 <outer_gid> 1`；任何写入失败都退出 126。
5. 如果请求了 cgroup，L 在 unshare 之前、fork 之前把自己写入 cgroup 的 `cgroup.procs`（使用外层凭据；写入的是 L 的宿主 PID）；否则 I/T 不会自动继承 cgroup 成员关系。
6. L 调用 `mount(NULL, "/", MS_REC | MS_PRIVATE, NULL)`，使挂载传播私有化。
7. L fork I；I 是新 PID namespace 的 PID 1。
8. I 挂载新的 procfs 到 `/proc`，使用 `MS_NOSUID | MS_NODEV | MS_NOEXEC`；失败则退出 126。
9. I fork T；T 是 PID 2。
10. T 在新的 mount namespace 中把 `/proc` 以只读规则加入 Landlock ruleset，然后执行 Landlock 限制。
11. T 安装 seccomp filter，最后 `execve` 目标 argv。
12. I 用 `waitpid(-1)` 循环回收；T 退出后 I 以 T 的状态退出。L 等待 I，并以 I 的状态退出，使 supervisor 看到的仍是原有进程生命周期。

伪代码：

```python
uid, gid = os.getuid(), os.getgid()          # 必须在 unshare 之前
if cgroup_path:
    write_cgroup_procs(cgroup_path)          # 在 unshare/fork 前，使用外层凭据
unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)
write_setgroups_deny()
write_map("/proc/self/uid_map", 0, uid, 1)
write_map("/proc/self/gid_map", 0, gid, 1)
mount_private_recursive("/")

init = fork()
if init == 0:                                # PID 1
    mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    target = fork()
    if target == 0:                          # PID 2
        landlock.add_read_only_path("/proc")
        landlock.enforce()
        seccomp.enforce()
        execve(argv)
    waitpid(-1)                              # 回收；target 退出后退出
    _exit(target_status)

waitpid(init)
_exit(init_status)
```

### 5.4 信号与回收

L 和 I 必须处理 supervisor 的进程组信号：

- supervisor 的 `SIGTERM`/`SIGKILL` 发给整个进程组，T 会直接收到；
- L 和 I 应安装只负责等待/转发的处理函数（不能简单设为 `SIG_IGN`，否则 T 会继承忽略状态；exec 不会重置被忽略的信号），不能先于 T 退出；
- T 在 exec 前应把 `SIGTERM`/`SIGINT` 等需要由目标接管的信号显式恢复为 `SIG_DFL`，避免继承 L/I 的忽略状态；
- 如果 T 忽略 `SIGTERM`，supervisor 在宽限期后发送 `SIGKILL`；I/L 被杀死后，PID namespace 的内核清理会杀死 T；
- I 应在 T 运行期间回收被 reparent 到 PID 1 的孤儿；T 退出后 I 退出，剩余进程由内核清理；
- supervisor 仍以进程组作为超时/关闭的权威，不依赖 I 的信号转发。

如果 L 在 T 之前退出，而 supervisor 只看到 L 的退出码，就可能过早把进程标记为结束，留下 I/T。因此 L 的 `SIGTERM`/`SIGINT` 处理是正确性要求，不是优化。

### 5.5 退出码与事件

- T 正常退出：I 以 T 的退出码退出，L 以 I 的退出码退出；supervisor 记录 `exited`/`failed`。
- T 被信号杀死：I 可以退出 `128 + signal`，并写一条事件说明是 target 信号；不要让 L/I 的信号状态覆盖真实原因。
- namespace 安装失败：L/I/T 写 stderr 并退出 126；supervisor 记录 `failed`，不启动未隔离的目标。
- 成功的 `isolation` 事件应记录请求的 profile 和实际观察到的 namespace inode（能读取时）：
  - `profile: northstar-ns-v1`
  - `user: true`、`mount: true`、`pid: true`
  - `uid_map: 0:<host_uid>:1`、`gid_map: 0:<host_gid>:1`
  - `pid_init: 1`、`target_pid: 2`
  - `/proc/<launcher>/ns/user`、`/proc/<launcher>/ns/mnt`、`/proc/<launcher>/ns/pid_for_children` 的链接值（若进程已退出则省略，不伪造）。
- `ProcessRecord.os_pid` 仍保存 L 的宿主 PID；PID 1/2 是 namespace 内的观察值，不写入 `os_pid`。

### 5.6 CLI 与契约

建议保持“层”而不是“后端”的语义：

- 新增 `IsolationPolicy.namespaces: bool = False`，旧 JSON 缺省为 false；
- 新增 `--namespaces`，v0.5 要求与 `--isolation landlock` 同时使用；只给 `--namespaces` 不给 Landlock 返回 64；
- `--seccomp` 可以与 `--namespaces` 组合，但必须在 namespace 建立之后安装；
- 不把 `namespaces` 塞进现有 `backend` 字符串；`backend` 继续表示文件系统后端，namespace 是独立层。未来若需要 namespace-only，再把 `IsolationPolicy` 重构为显式的 layer set；
- 对非 Linux、user namespace 不可用、PID/mount 配置缺失、ID 映射失败、`/proc` 挂载失败、cgroup 迁移失败，统一抛出 `NamespaceUnavailable`，由 supervisor 标记 `failed`，不做“降级为无 namespace”。

### 5.7 cgroup 注意事项

namespace 方案会让一个内核进程变成三个宿主进程（L、I、T）。当前 cgroup 逻辑在 `Popen` 之后只把 L 写入 scope；I/T 如果是 L 的后代且在 attach 之前已经 fork，不一定会自动进入 scope。实现时必须：

- 在 L fork I 之前，把 L 自己写入目标 cgroup 的 `cgroup.procs`；这样 I/T 在 fork 时继承成员关系；
- 启动后检查 L 的 `/proc/<pid>/cgroup` 是否确实指向目标 scope；不符合就杀掉并 fail-closed；
- 文档说明 `pids.max` 包含 L、I、T；例如 `pids.max=32` 时，目标最多只能再创建 29 个进程；
- memory/CPU 统计包含 helper 开销，不应把它宣传成“纯目标进程”的用量。

### 5.8 测试计划

至少需要以下真实 Linux 测试（不能只用 mock）：

1. 无 user namespace 的 PID/mount 创建返回 `EPERM`，记录为 fail-closed。
2. 正常启动后，目标内 `getpid()==2`、`getppid()==1`，`/proc/self/ns/pid` 与宿主不同。
3. 目标内 `/proc` 只显示 namespace 内进程；宿主仍能看到自己的进程。
4. 私有 `/proc` 证明 mount namespace 生效；目标自行挂载 tmpfs 应被 Landlock 的文件系统拓扑限制拒绝（`EPERM`），而不是传播到宿主。
5. PID 1 退出时，namespace 内的 `sleep` 后代被清理，宿主无残留。
6. namespace 安装各阶段失败（ID 映射、private mount、proc mount、fork）都以 126 退出，进程记录 `failed`，没有未隔离目标。
7. Landlock 组合：cwd 可写、受保护路径拒绝；新 `/proc` 可读。
8. seccomp 组合：`bpf`/`unshare`/`mount` 返回 `EPERM`，但 namespace 建立和 `/proc` 挂载已经完成。
9. cgroup 组合：L/I/T 都在目标 scope，`pids.max` 包含三个进程；超限时 fork 失败而不是静默忽略。
10. 超时、SIGTERM、SIGKILL：进程组清理后无宿主残留；L 不会先退出留下 I/T。
11. 非 Linux、user namespace 被禁用、内核缺少 PID/mount 配置时，显式请求不会启动未隔离目标。

### 5.9 v0.5b 实现结果与偏差

v0.5b 已实现 `northstar_kernel/namespace.py` 并接入 supervisor、契约、CLI、scheduler：

- 真实 L/I/T 启动通过：T 为 PID 2、PPID 1、UID/GID 0，私有 `/proc` 只显示 PID 1/2。
- Landlock 在 T 中生效：cwd 可写，外部路径被拒绝；新 `/proc` 在 `landlock_restrict_self` 前加入只读规则。
- seccomp 在 `/proc` 挂载之后安装：`unshare` 返回 `EPERM`，但 cwd 写入成功。
- I 退出会清理 T 留下的后代；测试用延迟写入标记确认没有宿主残留。
- cgroup 预迁移在 L unshare/fork 之前写 `cgroup.procs`，写入的是 L 的宿主 PID；测试同时断言它不是 supervisor 的 PID。
- `NamespaceUnavailable` 和 CLI 组合错误都 fail-closed；旧进程表 JSON 缺少 `namespaces` 时默认 false。
- 内核测试从 58 项增加到 67 项（1 项 x86_64 专用测试在 aarch64 上跳过）。

与原测试计划的偏差：

- **第 4 项 tmpfs 传播测试改为“目标 mount 被 Landlock 拒绝”**。Landlock 文档明确说明，受文件系统限制的进程不能修改文件系统拓扑，`mount(2)`/`pivot_root(2)` 会被拒绝。因此 T 不能在 Landlock 之后自行挂载 tmpfs；私有 `/proc` 由 I 在 Landlock 之前挂载，已能证明 mount namespace 生效。这是纵深防御，不是实现缺陷。
- **cgroup 没有在 Popen 后再次读取 `/proc/<pid>/cgroup` 做二次校验**。L 在 unshare/fork 之前写 cgroup；写入失败会立即以 126 退出，I/T 不会被创建，因此目标不会在无 cgroup 的情况下运行。supervisor 观察到的是启动后的 126 失败，而不是一个“已成功但未受限”的目标。对真实 cgroupfs，写入成功即保证成员关系；对测试用的普通目录，额外读取宿主 `/proc` 没有意义。
- **事件记录不包含 namespace inode 链接值**。当前成功事件记录 profile、user/mount/pid 布尔值、UID/GID 映射和 PID 1/2；没有读取 `/proc/<launcher>/ns/*`，因为 L 可能在事件写入前已经退出，读取会得到不存在或竞态值。事件不伪造未观察到的 inode。

## 6. 明确不保证的事情

- 这不是完整容器：没有 network、UTS、IPC、cgroup namespace，网络和 hostname 仍共享。
- 这不是根文件系统隔离：第一版不 `pivot_root`，宿主 `/`、`/sys`、`/dev` 等挂载视图仍然可见；文件访问靠 Landlock。
- 这不是 VM 级隔离：user namespace 增加内核攻击面，namespace 本身不能证明安全。
- 这不允许挂载块设备文件系统；rootless user namespace 只允许受限的文件系统类型。
- 这不会让 `pids.max`、memory.max、CPU 统计只计算目标进程；helper 开销会计入。
- 这不会把 PID 1 当作目标；目标是 PID 2，不能假设自己是 PID 1。
- 这不会在失败时静默退回无 namespace；显式请求但不可用，进程必须失败。

## 7. 分阶段建议

| 阶段 | 内容 | 验收 |
| --- | --- | --- |
| v0.5a（本文） | 调研、权限矩阵、本机实验、实现方案 | 文档评审通过；不改变运行时代码 |
| v0.5b（已完成） | L/I/T launcher、user+mount+PID、私有 `/proc`、fail-closed、事件与测试 | 真实 namespace 测试通过；无未隔离降级 |
| v0.5c | rootfs 构建与 `pivot_root`，可选的只读系统树 | 根文件系统视图可控；仍保留 Landlock/seccomp |
| v0.5d | network/UTS/IPC 等按需评估 | 只在有明确隔离目标和测试时增加，不一次性全开 |

建议先完成 v0.5b，不把 `pivot_root` 和 network namespace 混进同一个变更。这样每一步都能用真实进程验证，失败时也能明确是权限、映射、挂载还是生命周期问题。

## 8. 参考

- [`namespaces(7)`](https://man7.org/linux/man-pages/man7/namespaces.7.html)：namespace 概览与通用权限规则。
- [`pid_namespaces(7)`](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)：PID 1、fork 语义、信号、`/proc`、嵌套限制。
- [`mount_namespaces(7)`](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html)：挂载传播、less privileged namespace、锁定挂载、user namespace 限制。
- [`user_namespaces(7)`](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)：未授权创建、capability、UID/GID 映射、可挂载文件系统类型。
- [`unshare(2)`](https://man7.org/linux/man-pages/man2/unshare.2.html)：`CLONE_NEW*` 标志、`EPERM`/`EINVAL` 语义、user namespace 例外。
- [`clone(2)`](https://man7.org/linux/man-pages/man2/clone.2.html)：PID namespace 创建和子进程语义。
- 本机实验：2026-12-11，Linux 6.18.38+，aarch64；命令和结果见第 3 节。
