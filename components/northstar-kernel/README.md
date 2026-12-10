# northstar-kernel

Northstar Agent OS 的本地内核 v0.2：**进程表 + 调度器 + POSIX 子进程监督器 + 可选 cgroup v2 资源治理 + 常驻 watch**。

它回答的是操作系统最基础的问题，而不是“模型该说什么”：

- 谁被启动了（argv、cwd、优先级、标签）？
- 谁在运行（内核 pid、OS pid、开始时间、日志）？
- 谁结束了（退出码、超时、信号、丢失）？
- 谁有权调度（单例锁、并发上限、孤儿回收）？

## 不是什么

这不是容器运行时，也不是 namespace/seccomp/Landlock 的替代品。它只管理**本机 POSIX 子进程**；cgroup v2 是可选限额与记账，不是文件系统、网络或用户隔离：

- 不提供文件系统、网络或用户隔离；这些仍由 runtime 的 `tools/os_sandbox.py`（bubblewrap/Landlock/seccomp）和宿主策略负责。
- cgroup 限额默认关闭；请求限额但宿主无法创建或写入 cgroup 时，进程**不会启动**，不会静默降级为无限运行。
- 不自动重启失败进程。`lost` 是诚实状态，不是“大概没事”。
- 不解析日志来判断成功。成功只来自 `waitpid` 观察到的退出码。
- 不跨主机。单例锁是本地 `flock`，不是分布式租约。

## 快速开始

```sh
cd components/northstar-kernel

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
- **忙碌 cgroup 不静默清理**：正常退出后如果 cgroup 里仍有后代进程，删除目录会失败；内核记录 `cgroup-busy` 事件并保留目录，不自动杀死可能有意留下的后台进程。超时和内核关闭仍按进程组 TERM→KILL。

## 测试

```sh
cd components/northstar-kernel
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

覆盖：契约校验、状态迁移、成功/非零退出/启动失败、超时进程组击杀、信号、并发上限、单例锁、重开持久化、cgroup 限额写入/统计解析/fail-closed、状态文件原子写/校验、常驻 watch 的提交/空闲/超时/优雅停机、CLI 端到端（含资源参数）。

## 路线

- v0.1：cgroup v2 CPU/内存/PIDs 限额与记账；请求限额时 fail-closed。
- v0.2（本轮）：常驻 `up --watch`、原子心跳 `status`、SIGTERM/SIGINT 优雅停机；`submit`/`ps` 可在 watch 运行时并发使用。
- v1：namespace/seccomp/Landlock 作为可选启动后端，内核仍只记录“执行器自报 + 内核观察”。
- v2：接入 durable-run 的 run lease / step journal，为重复提交提供幂等键。
- v3：接入 `northstar run`，成为 agent run 的默认进程管理层。
