# Agent OS 内核：进程、调度与监督（v0.2）

> 状态：2026-12-11 实现 v0.2。代码在 [`components/northstar-kernel`](../../components/northstar-kernel/README.md)，测试 34 项。本文说明为什么需要这一层、它保证什么、不保证什么，以及下一步往哪里走。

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

## 2. 进程模型

```text
ProcessSpec (argv, cwd, timeout, priority, labels, resources?)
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

内核 v0 只做进程生命周期，不提供隔离。它明确拒绝以下“安全剧场”：

- **不把 argv 拼成 shell 字符串**：`shell=False`，需要 shell 的调用方显式写 `/bin/sh -c`。
- **不按数据库 pid 发信号**：`os_pid` 可能被复用；只信号本内核 `fork` 出来、仍在内存 live 表里的子进程。
- **不把日志当成功证据**：成功只来自 `waitpid` 的退出码；日志是给人看的。
- **不自动重启**：`failed`/`timed_out`/`lost` 都不会被内核重试。
- **不声称 OS 隔离**：bubblewrap/Landlock/seccomp 仍由 runtime 的沙箱层负责；内核只记录进程事实。
- **cgroup 限额不静默降级**：调用方请求 `memory_bytes`/`pids_max`/`cpu_quota_us` 后，如果 cgroup 目录无法创建或限额文件无法写入，子进程不会被启动，记录为 `failed` 且 `exit_code=NULL`。

## 5. cgroup v2 资源治理

资源限额是**可选的**：`ProcessSpec.resources=None` 时内核不碰 cgroup。请求限额时，监督器在 `fork` 之前创建 `northstar-kernel/p-000001` 子目录，写入 `memory.max`、`pids.max`、`cpu.max`（格式 `quota period`），子进程启动后把 OS pid 写入 `cgroup.procs`。

进程结束或内核关闭时，监督器先读取 `memory.peak`（回退 `memory.current`）、`cpu.stat` 的 `usage_usec`、`pids.peak`（回退 `pids.current`），写入进程表，再尝试删除 cgroup 目录。目录仍忙时返回 False 并记录 `cgroup-busy` 事件，不覆盖进程的终止状态。正常退出后如果 cgroup 里仍有后代进程，内核不会自动杀死它们——超时和内核关闭仍按进程组 TERM→KILL；保留目录是比“假装已清理”更诚实的处理。

这条路径的设计重点不是“限额一定生效”，而是**请求了限额就不能假装它生效了**。cgroup 是宿主机能力，容器/VM/CI 可能没有可写的 v2 挂载点；这种情况下拒绝启动比无限运行更诚实。测试使用临时目录模拟 `cgroup.controllers`、`cgroup.subtree_control` 和各统计文件，不需要真实 cgroup 挂载。

## 6. 常驻 watch 与心跳状态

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

## 7. 与现有组件的关系

```text
northstar-agent-runtime
  ├─ loop / code_task / permissions / budgets / sessions   # 治理内核
  ├─ tools/os_sandbox.py                                   # 隔离执行后端
  └─ northstar-kernel                                      # 进程生命周期（本组件）
northstar-durable-run
  └─ LeaseManager / EventStore / ToolEffectLedger          # 持久执行词汇
```

v0.2 仍是独立组件，不强行改 runtime 的主循环。这样做的好处是：内核可以被单独测试、单独打包、单独替换；坏处是还没有接进 `northstar run`。下一步的接口是 `northstar run --kernel` 或 `northstar kernel submit --argv '["northstar","run",...]'`，让内核管理 run 进程，而 runtime 继续管理 run 内部的工具与验证。

## 8. 路线

| 阶段 | 内容 | 验收 |
| --- | --- | --- |
| v0（上一批） | 进程表、调度器、监督器、单例锁、CLI、16 项测试 | `make test` 通过；CLI 可提交/排空/查看/信号 |
| v0.1 | cgroup v2 CPU/内存/PIDs 限额与记账；24 项测试 | 请求限额时 fail-closed；用量写入进程表 |
| v0.2（本轮） | 常驻 `up --watch`、原子心跳状态、优雅停机；34 项测试 | `status` 可观测；SIGTERM/SIGINT 有确定退出码；stale 心跳可识别 |
| v1 | namespace/seccomp/Landlock 可选后端 | 隔离证明包含 cgroup 路径与用量，并区分执行器自报与内核观察 |
| v2 | 接入 durable-run 的 run lease / step journal | 崩溃后 `lost` 可解释；重复提交有幂等键 |
| v3 | 接入 `northstar run`，成为 agent run 的默认进程管理层 | 多 run 并发、信号、审计端到端 |

## 9. 复现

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

# 可选：在可写 cgroup v2 挂载点上请求资源限额
python3 -m northstar_kernel --root /tmp/ns-kernel --cgroup-root /sys/fs/cgroup submit \
  --argv '["python3","-c","import time; time.sleep(1)"]' --cwd /tmp/ns-kernel \
  --memory-mb 256 --pids-max 32 --cpu-quota-us 50000
```
