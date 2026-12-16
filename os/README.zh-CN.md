# Northstar AgentOS · OS 核心：进程模型与生命周期

## 先读仓库，再确定边界

基线 `933cb078`。本设计把 **agent 的一次实例**建模为 Northstar OS 的逻辑进程，不等同于 Unix PID、模型会话、一次工具调用，也不等同于已持久化运行。该区别允许以后独立选择进程表、执行和隔离实现；本轮不改变现有 Python 运行路径。

| 仓库现有模型（已阅读） | 对应关系与冲突 |
|---|---|
| [`agents.py`](../components/northstar-agent-runtime/agents.py) 的 `AgentDefinition` | 不可变的专家定义是将来创建进程的输入，不是活实例。子 agent 今天是独立的受治理 run，有自己的 transcript、预算与工具集；父权限门仍审查委派。定义名不可用作进程 ID；新类型不能被当成继承或提升父权限的机制。旧 `max_tool_calls`、USD 预算、turn 上限与 compaction threshold 分别是不同概念；本轮只定工具调用次数和当前上下文 token 上限，不做换算。 |
| [`app_server.py`](../components/northstar-agent-runtime/app_server.py) 的 `RunManager` | `start` 从请求签名和 `request_id` 查进程内幂等索引，生成 `run_id` 并启动后台线程；`cancel` 请求合作取消。它是将来的控制面适配点，但不是持久 PID 表，也不能把 cancel 当作 kill 已完成。OS 的 `spawn` 只进入已创建态，不发起工作。 |
| [`governed_dispatch.py`](../components/northstar-durable-run/governed_dispatch.py) 的 `GovernedActionDispatcher` | 执行前绑定已准入计划步骤，为每次尝试生成受权 `ToolCall`，区分审批等待、拒绝、执行失败。它是进程内动作的治理边界，不是“选择哪个进程运行”的调度器；审批等待也不自动等同于本轮 `Suspended`，需要将来的安全点/恢复协议。 |
| claim/ledger：[`runner.py`](../components/northstar-durable-run/runner.py) 的 `LeaseManager`、[`session_lease.py`](../components/northstar-agent-runtime/session_lease.py)、[`tool_ledger.py`](../components/northstar-durable-run/tool_ledger.py) | 未发现名为 `claim-ledger` 的运行组件。与执行所有权最接近的是本地可过期 lease + fencing epoch；会话写锁由活进程持有，不因元数据到期而可抢占。工具账本按 `(run_id, tool_call_id)` 追踪副作用并对账；大结果的 claim-check 是 blob 引用，并非抢占所有权。仓库还有[研究报告的 Claim ledger](../research/nextgen-continuity-2026-09/c-line-trust-continuity/C-NEXTGEN-TRUST-CONTINUITY-20260922-S6/REPORT.md)，那是证据结论表。进程状态不能替代任何租约、fence 或工具收据；`Killed` 不推出已取消、已回滚或可以安全重发。 |
| Codex：[仓库研究](../research/2026-10-17/01-openai-codex.md)、[sidecar 协议](../components/northstar-codex-sidecar/README.md)与[启动/清理实现](../components/northstar-codex-sidecar/sidecar.py) | 未找到独立的 Codex OS 进程模型设计文档。研究写的是 thread 恢复、turn 事件和 sandbox/approval 分层；现有 sidecar 才是真正启动临时 `codex exec` 子进程组，超时做 TERM/KILL 清理。一条 socket 请求也不是 agent 间邮箱。恢复 Codex thread 不等于恢复同一 OS 进程；工作树也不是权限隔离。本轮仅借鉴分层，不接 sidecar 或 Codex。 |

## OS 任务 2：进程表、命令归属与停止协议

### 状态机

```text
New ──spawn──▶ Spawned ──run──▶ Running ──suspend──▶ Suspended
                                 ▲                      │
                                 └────── resume ───────┘
Spawned / Running / Suspended ──kill──▶ Stopping ──confirm_stop──▶ Killed
                                          │                         │
                           超时：向宿主发出升级记录           reap：移除表项
                              状态仍为 Stopping                   （ID 不回收）
```

| 当前 | 可接受操作 → 新状态 | 其余状态命令 |
|---|---|---|
| `New` | `Spawn → Spawned` | 拒绝；`New` 是内部构造态，未注册不可见。 |
| `Spawned` | `Run → Running`、`Kill → Stopping` | 拒绝。 |
| `Running` | `Suspend → Suspended`、`Kill → Stopping` | 拒绝。 |
| `Suspended` | `Resume → Running`、`Kill → Stopping` | 拒绝；`Run` 不绕过 `Resume`。 |
| `Stopping` | `ConfirmStopped → Killed`，必须经表的确认入口 | 拒绝；重复 kill 不重置期限，不能 resume。超时升级不是状态命令。 |
| `Killed` | 无；只有单独授权的 `reap` 可移除表项 | 全部拒绝。 |

`ProcessTable` 是外部生命周期唯一写入口；`Process::new` 与 `Process::transition` 已收为 crate 内部。`spawn` 认证后分配 ID、转为 `Spawned` 并注册；`get(ProcessId)` 返回只读借用，`stop_status` 返回待停止请求与升级记录的只读快照。直接保留进程借用时 Rust 不允许同时修改表；复制出的 ID、stop ticket、审计记录不会赋予写权限。

### ID 不回收规则

使用宿主进程内这份 core 实例共享的**单调高水位**，跨表从 1 递增，删除或销毁表都不回收，不依赖引用计数，也不保留全量墓碑。`u64::MAX` 可分配一次，之后永久返回 `IdExhausted`，不回绕。因此持有已删除的 ID 或票据的本地引用不可能误指后来注册的实例。保证仅覆盖**同一个宿主进程中的同一份 core 实例**；数字 ID 不得单独持久化或跨宿主/重启恢复。若将来需要这类引用，须先引入持久代际标识或持久分配器。

### 命令归属与认证

| 受信组件 | 授权范围 | 行为 |
|---|---|---|
| 宿主 bootstrap（保管 `LifecycleAuthority`） | 只能为绑定的表发授予；不把铸造权交给 agent 或执行器 | 为具体组件签发不透明的本地 bearer capability；表仍要求出示对应 capability。 |
| 注册/准入控制面 | `Spawn(domain)` | 只在指定域注册，返回与生命周期授权分离的数据访问授予句柄。 |
| 生命周期控制面 | `Control(id, Run/Suspend/Resume/Kill)`，逐个命令精确授予 | 只操作指定 ID 的指定命令，`Kill` 仅发出停止请求。 |
| 执行端确认桥 | `ConfirmStop(id)` | 对匹配停止票据提交退出回执 ID 和副作用已记账回执 ID。 |
| 宿主监督端 | `EscalateStop(id)` 或 `Reap(id)`，互不蕴含 | 超时后生成升级，或回收已确认的 `Killed` 表项。 |

进程表在查询可变条目或修改分配器前检查 capability 是否存在、是否与当前表实例绑定，以及 scope 是否精确匹配。未授权返回带原因的 `TableError::Denied` 并且不改状态。数据访问 capability 和生命周期 capability 是不同类型；复制授权元数据、ID 或票据均不能代替证明。`ControllerId` 是宿主发授予时绑定的审计标签；本地认证依据是持有真正的 capability，不接受调用方自报身份。跨进程分发和认证由将来的可信传输/代理负责。

### 停止请求、执行端确认与升级

- `Kill` 先创建有 `requested_at`、`deadline`、进程票据、来源授权和转移记录的 `StopRequest`，状态改为 `Stopping`。既不发送宿主信号，也不假定副作用已经取消或记账。`stopping` 期间不再准入原来的数据访问。
- `confirm_stop` 必须出示目标专用 capability、匹配票据，并同时提供 `ExitReceiptId` 和 `EffectLedgerReceiptId`（无副作用也由可信桥提交相应账本确认）。缺一项即拒绝且保留 `Stopping`；成功才进入 `Killed`、清除待停止记录，并返回含两项凭证及可选升级记录的审计结果。核心检查凭证是否齐全并接受受信桥的声明，**不验证真实进程退出或外部账本**。之后由独立 `reap` 权限移除表项，而不是一进入 `Killed` 就自动删除。
- 宿主构造表时配置 `stop_grace: Duration`；零表示立即可升级。宿主注入同一单调时钟的时间，期限用 `checked_add`；溢出时不改状态。监督端在期限到达或之后调用 `escalate_if_due`，每次停止只生成一条 `RequestHostForcedStop` 通知，含原请求、期限、观察时间、授权来源，待停止期间可通过 `stop_status` 查阅。核心不定时、不调用 kill 系统调用、不强制转为 `Killed`；迟到的合法确认仍可完成。若先收到确认再检查超时，就没有待停止项可升级；这是按表接受操作的顺序处理，不是后台计时器。通知目前只保存在内存及返回记录里，不是持久 outbox。

### 默认拒绝与隔离边界

- `ProcessIdentity` 包含逻辑进程 ID 和 `IsolationDomainId`，二者都是元数据，不是宿主 PID、隔离句柄或权限凭据。可信宿主创建进程时单独获得 `GrantAuthority` 并保留它，不交给 agent；进程本身没有铸造权限接口。授予结果 `Capability` 的字段私有，绑定到**这一个活描述符**，不是只比对编号。即使重新构造相同 ID / 域的描述符，也不能用其 capability 访问原实例。
- `Process::admit_access` 要求每次显式出示相应 capability；未出示、实例不符、范围不符、进程不在 `Running` 或资源超限，一律返回结构化 `AccessDenied`。capability 绑定精确的文件对象与操作、IP/端口/传输协议，或目标进程及对端操作；没有通配、继承、DNS 或环境权限。传入的文件对象及对端身份必须由可信代理绑定到实际目标；文件对象 ID 不是原始路径、文件句柄或路径解析授权。
- `GrantMetadata` 记录授予 ID、授予者、受授进程/域与范围；允许和拒绝的返回值可供审计，但可复制的元数据不是 capability，不能凭它授权。`Message` 的发送方和进程目的地携带进程/域，元数据包括消息 ID、trace ID 和可选回复关联。消息体只含文本、字节或共享状态引用；不支持 capability 通过载荷、消息 ID 或引用转移。字段尚需可信传输层认证；没有邮箱、队列、共享存储、审计持久化或投递保证。

### 资源和公平性

`ResourceLimits::admit` 比较由可信宿主提供的操作后预计用量，任一维度超限即返回 `ResourceLimitExceeded`。保留 `WithinLimit / AtLimit / Exceeded`，额度等于预计用量可准入，零上限不是无限制。上下文使用当前占用（可因压缩下降），工具预算累计次数而非美元；墙钟从 `Run` 起算，暂停也计入。未来适配器必须用可信时钟、检查算术溢出，并原子核算、预留或扣记；调用前检查不能单独解决并发超卖或在途任务超时。单进程上限隔离资源消耗，**不保证公平**：跨进程配额、轮转/排队、公平等待与反饥饿验证仍属于后续调度层。

### 最小可信核心

`northstar-os-core` 只有进程与生命周期注册表、资源、IPC、权限，标准库之外零依赖并禁止 `unsafe`。没有历史兼容适配、宿主文件或网络 I/O、监听器、调度、执行、模型、工具调用与持久化。Rust 私有字段和实例绑定能保护库内授权不变量，不能隔离可在宿主上直接执行代码的 agent；真正的隔离需要可信进程表、通信身份认证、强制执行代理和宿主 sandbox，不能以逻辑域字段替代。

### 八条风险对照

| 要避免的问题 | 骨架中的措施 | 仍待实现 |
|---|---|---|
| 单体内核臃肿与巨大攻击面 | 只加入生命周期注册与确认协议，零外部依赖，不执行 I/O | 执行器、调度、模型和工具留在核心外；后续审查接入面 |
| 历史兼容包袱 | 不复用 Python run ID、权限模式或 Codex thread 作为核心语义 | 对旧服务的兼容由边缘适配器负责，不承诺当前类型的稳定 ABI/线协议 |
| 默认环境权限 | 每次必须显式出示实例绑定 capability，精确匹配范围；否则拒绝 | 真实资源代理、授权策略、撤销与持久身份管理 |
| 内存不安全 | Rust 安全代码，`#![forbid(unsafe_code)]`，私有字段保护 capability 不变量 | 将来审查依赖和宿主接口；不把内存安全等同于全部安全 |
| 进程隔离薄弱 | 逻辑进程/域身份，加上不靠编号的实例绑定；不把 IPC ID 当权限 | 宿主进程/命名空间隔离、经认证的 IPC、持久注册和安全点 |
| 没有内置可审计性 | 成功及拒绝的状态转移、grant 来源、访问拒因、消息 trace/reply 字段 | 可信时间/顺序、持久日志、防篡改与关联查询 |
| 调度不公平与资源饥饿 | 三类上限和预计用量，超限返回类型化拒绝 | 可信预留与计量、跨进程公平调度及反饥饿测试 |
| 安全事后打补丁 | 把默认拒绝、实例绑定、资源准入、审计记录作为初始 API 契约 | 强制所有执行入口经过该契约并做端到端验证 |

## 文件、验证与下一步

| 位置 | 用途 |
|---|---|
| [`Cargo.toml`](Cargo.toml)、[`Cargo.lock`](Cargo.lock)、[`.gitignore`](.gitignore) | 独立 workspace、无外部依赖的锁文件、忽略本地构建目录。 |
| [`core/Cargo.toml`](core/Cargo.toml)、[`lib.rs`](core/src/lib.rs) | `northstar-os-core` 库；只用标准库并禁止 `unsafe`。 |
| [`process.rs`](core/src/process.rs) | `Process`、隔离域/身份、可审计状态转移和 capability/资源准入；状态机及准入测试。 |
| [`process_table.rs`](core/src/process_table.rs)、[`process_table/tests.rs`](core/src/process_table/tests.rs) | ID、注册/查找/回收、生命周期 capability、停止确认与超时升级；6 项进程表测试。 |
| [`resources.rs`](core/src/resources.rs) | `ResourceLimits`、`ResourceUsage`、逐项 `ResourceStatus` 与超限拒绝。 |
| [`ipc.rs`](core/src/ipc.rs)、[`permissions.rs`](core/src/permissions.rs) | IPC 地址/载荷/关联元数据；不透明 capability、授予者元数据及文件/网络/对端范围。 |

在 `os/` 实跑，Cargo/rustc 1.85.1，rustfmt 1.8.0：

```sh
cargo check --workspace --all-targets --offline --locked   # 通过
cargo fmt --all -- --check                                 # 通过
cargo test --workspace --offline --locked                  # 11 通过、0 失败
```

验证环境使用解包后的 Debian Rustfmt、可用的 `XDG_CONFIG_HOME` 和本地盘 `CARGO_TARGET_DIR`。进程状态矩阵覆盖 36 种组合（8 合法、28 拒绝）；本任务新增 6 项测试：跨表单调分配及回收后不复用、耗尽不回绕、缺权/错域/错表/错目标/错命令拒绝、`Kill → Stopping → Killed` 与两类凭证、恰到期限且只升级一次、期限溢出不改状态。任务复核会重跑全套并检查工作区成员与文档链接。

**任务 2 完成时的边界：**调度器（见下方任务 3）、资源计量或资源强制执行、真实执行器/强制终止、宿主隔离、进程重启后的持久 ID、持久审计/通知、认证 IPC、正常退出和模型/工具接线。下一步可先定义执行器/监督端适配契约和退出/账本凭证来源，以最小 fixture 验证不丢停止确认、升级通知和副作用待对账状态。不要把超时、升级或逻辑状态当作实际停止或外部副作用完成的证据。未提交、合并或推送，原暂存区不变。

## OS 任务 3：单队列协作式调度与真实栈切换

本节为任务 3 的增量：上文核心仍**不包含调度器**，独立的 workspace 成员才负责调度和切换。没有改 `ProcessTable` 的生命周期授权，也没有将其 `Running` 重新解释为“此刻占用 CPU”。这里 `Running` 是表允许调度的条件，`Scheduler::current()` 才是调度器内部当前执行的进程 ID。宿主可信驱动拥有一个 scheduler，在初次 dispatch、让出、阻塞、退出或 idle 后的外部唤醒边界调用 `step`。被执行任务只持有生命周期受限的 `Yielder`，不能借此修改 `ProcessTable`。

### 队列行为

| 边界 | 调度动作 |
|---|---|
| 初次 `attach` / `wake` | 仅接纳当前表中 `Running` 的 ID；`VecDeque<ProcessId>` 尾部插入，重复唤醒不重复入队。 |
| `yield_now` | 保存任务栈继续点、回到驱动；仍可运行的任务排到尾部，下一次 `step` 取队首。 |
| `block` | 返回驱动但不重新入队；保留上下文，待显式 `wake`。无 I/O 事件循环，普通阻塞系统调用会阻塞整个驱动线程。 |
| 任务退出 | 移除任务栈和可运行项，同一调度器不再接纳该 ID；返回 `Dispatch::Exited`。这不是 `ProcessTable::confirm_stop`，不伪造停止或副作用记账回执。 |
| 队列为空 | 实际调用宿主提供的 idle 任务回调（驱动栈，无 agent ID），再返回 `Dispatch::Idle`。没有定时器或隐式轮询。 |
| 表项消失、暂停或停止 | 取队首时重新查表，跳过非 `Running` 项，不恢复其协程，也不销毁仍然挂起的 Rust 栈。 |

### 切换布局与审查边界

- [`northstar-os-context`](context/src/linux_x86_64.rs) 是唯一含 `unsafe`/汇编的 crate，仅切换上下文和管理其栈映射；不参与权限、预算、生命周期或队列决策。`northstar-os-core` 与 [`northstar-os-scheduler`](scheduler/src/lib.rs) 均继续 `#![forbid(unsafe_code)]`。
- Linux x86-64 SysV 保存 `RSP`、`RBX`、`RBP`、`R12–R15`，以及 `MXCSR` 与 x87 控制字。返回地址留在保存的任务栈上，恢复 `RSP` 后以 `ret` 回到先前让出的位置。按 ABI 不保存 caller-saved 通用寄存器、XMM 数据或 x87 状态；这不是任意中断点的完整 CPU 快照。
- 每个新任务用匿名映射建立 512 KiB 可用栈与两侧不可访问的 guard page。栈顶预置 trampoline 槽和终止槽，第一次恢复后 SysV 函数入口栈对齐为 `RSP % 16 == 8`；trampoline 从 `R12` 取稳定的任务描述符，进入 Rust 入口。任务上下文 `!Send/!Sync`，在单宿主线程内使用；`panic=unwind` 的任务 panic 在任务栈内捕获，不跨汇编边界。
- 这是运行可信任务入口的原型，不是运行任意 agent 原生代码的宿主沙箱。guard page 不是完整的栈溢出恢复或进程隔离。挂起栈仍可能保存活跃 Rust 借用：若宿主丢弃未结束的 fiber，当前实现**保留映射、故意泄漏**，不强行释放或运行其中的析构器。协作取消与可验证回收见任务 4；不能把逻辑 `Stopping` 当作协程终止。禁止在任务 unwind 期间切换；不支持 CET shadow stack、跨线程迁移或依赖原生线程栈的 FFI/栈分析场景。非 Linux x86-64（64 位指针）明确编译拒绝；没有其它汇编路径冒充已验证。

### 文件与本机验收

| 文件 | 作用 |
|---|---|
| [`Cargo.toml`](Cargo.toml)、[`Cargo.lock`](Cargo.lock) | 加入 `northstar-os-context` 和 `northstar-os-scheduler`，仍无第三方依赖。 |
| [`context/Cargo.toml`](context/Cargo.toml)、[`context/src/lib.rs`](context/src/lib.rs)、[`linux_x86_64.rs`](context/src/linux_x86_64.rs) | 目标门控、受保护任务栈、低层切换和任务栈内 unwind 测试。 |
| [`scheduler/Cargo.toml`](scheduler/Cargo.toml)、[`scheduler/src/lib.rs`](scheduler/src/lib.rs)、[`cooperative.rs`](scheduler/tests/cooperative.rs) | 安全 Rust 轮转、协作边界和 6 个执行型集成测试。 |

Linux x86-64 本机用 Cargo/rustc 1.85.1、rustfmt 1.8.0 实跑：

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
cargo test -p northstar-os-scheduler --offline --locked yielding_tasks_resume_live_frames_and_emit_abab -- --nocapture
```

构建和格式通过；debug 与 release 各 **18/18**（core 11、scheduler 6、context 1）。实测 `ABAB`，测试同时验证入口各执行一次、被挂起的嵌套栈帧及局部变量恢复；另验退出不再入队、空队列执行 idle、不让出不抢占、阻塞需显式唤醒、`Stopping` 不被恢复，以及 panic 不穿过切换边界。

**任务 3 完成时的边界：**抢占、优先级、每 CPU 队列、资源强制执行、宿主沙箱、协作取消回收（见任务 4）、异步事件循环和真实退出/副作用凭证桥。不让出的任务可独占该队列，轮转公平只适用于持续让出且可运行的任务。建议下一步先接入协作取消和退出凭证、做挂起栈回收测试，再扩展 I/O 唤醒模型。

## OS 任务 4：协作取消与挂起栈回收

### 两条独立的停止路径

| 操作 | 调度端行为 | `ProcessTable` 状态 |
|---|---|---|
| `Scheduler::request_cancel` | 通过该表的 `LifecycleScope::CancelTask(id)` 不透明能力认证后，为指定本地协程置取消标志。请求幂等并返回授权来源；不会隐式唤醒或重排队列。 | 必须仍为 `Running`；不修改表，也不授予 `Kill` 或 `ConfirmStop`。 |
| 已让出的取消任务到队首，或阻塞任务被显式唤醒 | 同一个 FIFO 的该项只走 `resume_cancelled`，普通 `resume` 拒绝。已启动任务在 `yield_now`/`block` 的恢复点、回到任何用户代码之前检查标志并在**任务原栈**发起 Rust unwind；未开始的任务在入口之前检查。 | 只有仍为 `Running` 才允许清理恢复；不更改表状态。 |
| 清理完成 | 由 bootstrap 确认任务用户帧已经退出后切回宿主，移除上下文，并回收栈；`Dispatch::Exited(_, Cancelled)` 不是 `confirm_stop` 或外部副作用回执。 | 可信宿主需要时另发 `Kill` 并按任务 2 通过两类凭证进入 `Killed`。 |
| 表先进入 `Stopping`（或已 `Killed`） | `step` 同时检查队列项和未入队的阻塞任务；绝不恢复（包括已排队的清理恢复）。待停止任务从调度器摘除，返回 `Dispatch::Detached` 和栈处置结果，不伪造执行端退出。 | 严格服从任务 2 的确认协议；调度器不改变该状态。 |

取消与生命周期两类权限分别授予；没有能力、错目标、错表或拿 `Kill` 代替 `CancelTask` 都不得置位。可信单线程驱动在协作边界提交取消：没有异步强杀或中断原生阻塞调用的机制。阻塞任务的取消标志在下一次显式唤醒前保持待处理。使用 `panic=unwind`，以私有 unwind 载荷在任务栈内展开，不跨越切换汇编；`panic=abort` 时拒绝武装取消。任务仍须是可信且支持 Rust 展开的代码：如果用户代码拦截 unwind 或在不会展开的 FFI 边界上运行，不能保证清理及时完成；不让出且不退出的代码不能被这个调度器强制中止。若任务捕获取消后再次调用检查点，会再触发取消；不会得到一次普通调度。

### 栈回收规则

- **允许解除映射：**入口从未进入、没有活任务帧（只需宿主侧正常销毁闭包捕获），或者任务已经返回／完成展开，后端标记 `Done`，且控制权已经回到宿主栈。`munmap` 由栈唯一所有者调用，`StackProbe` 记录真实返回结果、尝试次数。摘除后仅保留只读报告，不能重新挂接该进程 ID 或再释放一次；`UnmapFailed` 不伪称已回收。
- **必须保留映射：**已启动但仍挂起的栈可能持有等待析构的资源、活借用，甚至被 scoped 线程借用的局部变量。若不能安全恢复到清理点（例如先进入 `Stopping`、驱动被丢弃），刻意保留整个栈和上下文存储，返回/记录 `RetainedLiveFrames`，`munmap` 尝试 **0** 次。不跳过析构，不把逻辑状态、超时或宿主外部退出凭证当作本地 Rust 帧已清空的证明；即使表随后进入 `Killed`，这类仍在宿主地址空间内的存储也不能解除映射。宿主整个进程退出，由内核回收地址空间，非本库的栈回收。
- **需要无泄漏关闭时的推荐顺序：**先发有专用能力的协作取消；如果阻塞则唤醒，等实际栈展开及解除映射；再发逻辑 `Kill`，由可信执行端和副作用账本提供确认。不能保证展开的任务要么继续交由宿主处置，要么明确报告保留，而非冒险释放。已从表移除而未被调度器观察到状态的条目不会恢复；驱动销毁时仍按同一活帧规则处理。

### 文件与本机验收

`core/src/process_table.rs` 增加取消能力范围和认证入口（现有 `Kill` 转移不变）；`core/src/process_table/tests.rs` 更新范围 fixture。`context/src/lib.rs` 与 `context/src/linux_x86_64.rs` 增加取消检查、清理入口和栈观察器。`scheduler/src/lib.rs` 与 `scheduler/tests/cooperative.rs` 增加取消分流、摘除、报告与实跑测试，汇编切换 ABI 不变。

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

Linux x86-64 本机验证：check 与 fmt 均通过；debug 与 release 各 **26 通过 / 0 失败**（core 11、context 2、scheduler 13）。新增覆盖：无效 capability 拒绝；让出后析构并实际 `munmap`；阻塞取消等待显式唤醒；先 `Stopping` 时既不恢复也不尝试回收活栈（即使随后提供外部确认）；同一栈无重复释放；未进入入口的捕获被正常清理；已标记取消不能被普通 resume。

仍未实现抢占、优先级、资源强制执行、宿主隔离和真实退出/副作用凭证桥；未引入新的调度优先级或定时器。下一步可把可信宿主的停止流程接到上述取消→确认顺序，并增加对保留栈的计量和回收策略，不要把超时当作本地展开完成。

## OS 任务 5：可信宿主关闭流程与保留栈报告

[`northstar-os-host`](host/src/lib.rs) 是独立的安全 Rust crate，持有 `ProcessTable` 与协作调度器，不暴露二者的可变引用。一个宿主适配实例同时推进一条关闭流程；`begin` 登记目标，宿主在协作边界以 `poll` 每次最多推进一个阶段。整个流程不铸造权限：宿主分别出示目标进程的 `CancelTask`、`Control(Kill)` 和 `ConfirmStop` capability。

| 阶段 | 推进所需证据 |
|---|---|
| `RequestCancel` | 当前目标有可取消任务，且取消能力通过 `ProcessTable` 认证，调度器确认已置位或原本已置位。 |
| `Wake` | 调度器确认任务已入队（阻塞时显式唤醒；已就绪时不重复入队）。 |
| `AwaitUnwindAndUnmap` | 驱动协作调度，等待**目标**的任务退出记录为 `Cancelled`，且栈报告为 `Unmapped`、实际 `munmap` 尝试次数为 1。保留映射、解除映射失败、异常退出或仅有逻辑状态都不满足。 |
| `RequestKill` | 重新验证本地取消及栈回收，再用 `Kill` 能力取得 `StopRequest`；此时表状态才进入 `Stopping`。 |
| `AwaitReceipts` | 可信 `StopBridge` 针对同一个停止票据提交退出回执与副作用账本回执。缺任一种则保持等待，错票据拒绝。协程退出不会被提升为两类真实执行证据。 |
| `ConfirmKilled` | 再核对待停止票据和两类回执，由表验证独立 `ConfirmStop` 能力、确认进入 `Killed`，保存完整确认记录。 |

**超时与停滞。** 六个阶段分别配置 `Duration`，进入该阶段计算单调时钟 deadline；到时（含等于）返回终态 `TimedOut { phase, entered_at, deadline, observed_at }`，并追加带进程身份和阶段的审计记录。之前完成的步骤不会回滚；之后的步骤不会自动执行。等待展开与获取回执还会在调用返回后再次看时钟，迟到的完整回执或 `munmap` 成功也不推进原流程。缺权限或证据不符则报告 `Failed`。没有后台计时器；如果协程不让出或桥接调用不返回，同一线程无法即时报告超时，最早在重新取得控制时观察。可信 `StopBridge` 仍是接口，集成测试使用可信的固定回执桥；未接真实外部执行器或账本。

**保留栈可观测性。** [`stack_snapshot()`](scheduler/src/stack_observability.rs) 返回独立只读用途的值快照：`observed_at`、`retained`、保留计数与累计成功回收计数。每个保留条目含进程 ID、处置原因、持有者（例如为了保留活帧而故意保留的 fiber 分配、解除映射失败后仍由宿主持有的映射）、首次记录的 `retained_since`、快照时的 `retained_for` 和实际栈处置结果。它不包含内存地址、句柄、恢复入口或 capability。仅在 `munmap` 成功后增加回收计数；正常附着的活任务不计入保留或回收。保留条目保存在宿主进程内的共享记录簿，覆盖显式摘除及调度器直接销毁，进程表回收、适配器/调度器销毁或丢弃快照都不会删除条目。当前没有安全重入或重试解除映射接口，因此这种刻意保留的活栈由宿主进程退出时回收；记录不跨宿主重启。成功回收仅累计计数，不保留每个成功映射的全量历史。

### 文件与验收

- `os/Cargo.toml`、`Cargo.lock`：增加 `northstar-os-host`，无第三方依赖。
- [`host/src/lib.rs`](host/src/lib.rs)、[`host/src/shutdown.rs`](host/src/shutdown.rs)：关闭协议、分阶段超时及审计；任务 5 的 9 项宿主用例（任务 6 起在模块内用测试专用的回执替身运行）。
- [`scheduler/src/lib.rs`](scheduler/src/lib.rs)、[`scheduler/src/stack_observability.rs`](scheduler/src/stack_observability.rs)：区分取消退出与摘除，记录任务栈释放／保留；无新增 `unsafe`。

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

Linux x86-64 实跑 check、fmt 均通过；debug 和 release 均 **35 通过、0 失败**（core 11、context 2、scheduler 13、host 9）。宿主用例覆盖完整顺序、六个阶段各自超时、晚到的解除映射/完整回执、回执缺项或票据不符、三个授权均不可跳过、以及保留报告在表项回收和驱动销毁后仍可查询。未实现抢占、优先级、资源强制执行、外部账本、强制终止及审计持久化。后续建议接入真实确认桥与持久审计，并在不让出的任务阻塞驱动时由独立宿主监督端做可观测性验证。

## OS 任务 6：真实本地执行、认证回执与独立锚定

### 现有模型如何映射到 OS

上层 `ToolEffectLedger` 在工具执行边界保存结果、去重和重放信息；这些历史记录、任务自述、`ProcessId` 和停止票据本身都不是本地 OS 执行证明。`ProcessTable` 仍只做生命周期授权和两类回执引用的准入，不负责执行工具、保管密钥或验签。任务 5 的协作取消与真实 `munmap` 仍是活任务逻辑 `Kill` 的前置条件；它们不证明副作用已入账。

### 本地适配器与两类回执

[`LocalExecutor`](host/src/local_executor.rs) 绑定一个不可随意更换执行器的 `StopHost`。宿主从自己的 `ProcessTable` 选取已授权的 `Running` 进程，以 `attach_local` 提交数据型 `Work`，用 `drive` 在原生协程上实际执行，必要时 `wake_local`。工作包含写入宿主新建的本地文件、让出和阻塞；不是回放器，也不是任意命令或任意插件执行接口。任务不能提交“已执行”的清单、指定文件路径或取得签发密钥。正在运行的任务沿用任务 5 的取消顺序；已正常结束且栈已回收的任务仍需核验 `CancelTask` 权限，但记为 `AlreadyExited`，不会伪装成取消或尝试恢复已退出的栈。

| 记录 | 来源与绑定 |
|---|---|
| `ExitReceipt` | 执行器观察调度器实际退出状态，按执行结果写入自然完成、协作取消、写入失败或 panic 原因；含签发者、`ProcessId`、停止票据及该日志内单调回执号。 |
| `EffectsReceipt` | 执行器只记录真实 `File::write` 成功返回的字节与偏移；部分写入只记录实际成功的前缀，未执行的后续动作不入账；签发前同步该执行会话的文件。与退出回执绑定到同一进程和停止票据。 |

两类回执分别以区分类型的确定性二进制编码做 HMAC-SHA-256。`StopHost` 在绑定时固定本地签发实例，不从 `StopBridge` 的返回值选择信任对象；对票据、进程、类型、回执号及完整负载验签，并要求与该实例已经锚定的签发对逐项一致。不同签发者、被篡改的副作用清单、只给引用或缺少任一完整回执，都不能推进确认；原有独立 `ConfirmStop` 权限仍不可省略。相同请求重取已签发回执会先验证日志和锚，不会重复记账；提交不同的 `StopRequest` 即使保留相同票据也不能触发签发。这里是宿主内的共享密钥认证，不是公钥签名或第三方不可抵赖证明。密钥每个执行实例从系统随机源生成，当前不跨重启保留；旧回执不会自动获得新宿主生命周期的确认权。

### 审计链、宿主锚与恢复

[`ReceiptAudit` / `HostAnchor`](host/src/audit_chain.rs) 将收据日志和宿主锚作为独立的存储对象。部署时由宿主管理员预建两个互不包含的目录：日志主体只应有**日志目录或日志文件**的写权限；宿主锚位于宿主独占的 `0700` 目录，宿主管理其祖先目录，不共享可替换该锚目录的父目录写权限。锚的 `head` 文件为 `0600`。代码拒绝共用或嵌套目录、通过符号链接/硬链接取得日志及第二个同时持有锚锁的宿主实例。锁文件的 inode 必须稳定，不得由部署脚本删除后重建。日志后端不获得锚更新能力。**两个目录同属已经被攻破的 UID，或攻击者能够一起替换日志和锚（含整机快照回滚）时，不提供独立防回滚保证。** 不要把同 UID 或同一不可信卷的两个路径当成两个安全主体。

1. 初次部署才调用 `ReceiptAudit::create`，独立生成随机创世值，并创建新日志及锚。已有部署恢复只调用 `open`：先读宿主持有的锚（版本、创世值、记录数、头哈希），再从日志首条回放。锚缺失、截断、有效前缀遭删除、额外后缀或头不一致均拒绝；不根据日志倒推或重置锚。
2. 每条记录对域标签、创世值、序号、上一条哈希、长度和含认证码的回执负载计算 SHA-256。签发前先验证当前锚和日志，再分别写入退出与副作用条目，`fsync` 日志并重放校验，然后同步锚临时文件、原子重命名为 `head`、同步锚目录；两条记录全部锚定后才向桥交付。发生失败不交付；存储会话进入不可继续写入状态。重启若看到已写日志但未更新锚的间隙，拒绝继续，不静默采用后缀或自动截断。
3. 链验证证明**恢复出的日志字节与独立锚一致**，不证明签发者真实，也不从日志重建 `ProcessTable` 或重新签发。在线接收回执时单独验签并核对执行器签发记录。日志含副作用数据本身，需按业务敏感数据控制读取权限。

### 验收结果与边界

新增 [`local_executor.rs`](host/src/local_executor.rs)、[`audit_chain.rs`](host/src/audit_chain.rs) 和 [`local_bridge.rs`](host/tests/local_bridge.rs)；更新 `host/src/lib.rs`、`host/Cargo.toml`、`Cargo.lock`、本说明，并把任务 5 的测试移入 [`host/src/shutdown.rs`](host/src/shutdown.rs)，使旧回执替身不会进入生产构建。新增依赖用于 SHA-256/HMAC、文件锁及 Linux 路径打开标志；core、scheduler、context 未新增依赖或修改接口。

| 验收项 | 本轮证据 |
|---|---|
| 实际执行与回执 | 自然完成与阻塞后取消均验证；核对写入字节、偏移和本地文件，未执行的后缀不入账；错误清单和不同停止请求被拒。 |
| 签发者与回执完整性 | 用另一把密钥生成形状正确的退出回执仍被拒；分别移除任一完整回执，即使两个引用仍在也阻止确认。 |
| 链与独立锚 | 删除最新完整条目、修改后整链重算、替换运行中的日志均检测；锚更新故障不交付、不自动修复；拒绝嵌套路径和并发持锚。 |
| 重启 | 启动独立 OS 进程，从已保存锚回放整个日志并比对头；随后正常追加第二对回执，再次重放验证四条记录。 |

在 `os/` 下实跑（Linux x86-64）：

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

check、fmt 通过；debug 与 release 各 **47 通过、0 失败、0 忽略**（core 11、context 2、scheduler 13、host 回归 9、本轮端到端 12）。

未实现抢占、优先级、资源强制执行、通用执行插件或真实外部工具接入。文件副作用与回执锚不是跨存储原子事务：宿主崩溃可能留下已发生但未签发的写入，当前不自动重放、不保证跨重启 exactly-once，也不持久化进程表或把任务 5 的所有内存超时审计写进本回执链。后续可为签发密钥及锚接入独立服务，增加显式崩溃恢复/对账协议和大日志分段验证；当前签发时的整链重放是线性成本。

## OS 任务 7：原生任务的定时抢占与 FIFO 公平性

本节记录任务 7 当时的 FIFO 策略；混合优先级的当前选择和公平性界见任务 12。

### 模型与启用方式

仍使用任务 3 的同线程 guarded fiber、一个 FIFO ready 队列，以及 core 的 `Running` 准入。任务 7 新增 `Dispatch::Preempted(id)`，与 `Yielded` 一样把该任务放回队尾，与 `Blocked` 和真正退出不同；它不更改 `ProcessTable`，也不产生退出或副作用回执。

- `Scheduler::new` 默认纯协作。`attach_native(table, id, slice, program, probe)` 为一个已授权 `Running` 的原生任务设置非零 `Duration`，`set_preemption(true)` 启用；`set_preemption(false)` 停止装配定时器，已挂起的信号帧仍可完整恢复。Linux 按本线程 CPU 时间计时，配置值不是精确的墙钟截止时间；实际触发受内核计时粒度、信号交付和驱动影响。
- **可抢占的是闭合的原生指令工作负载**：`NativeOp::Compute`、`Spin`，以及受调度器控制的 `Yield` / `Block` 边界。`Spin` 的原生内循环没有 yield、取消轮询或调度检查；观察探针只读取任务已经执行的计数，不向内循环反馈。旧 `attach` 支持的任意 Rust 闭包、任务 6 的本地文件执行器仍是协作任务。不在任意 Rust、libc、锁或 I/O 临界区异步切走；否则另一个同线程任务可能重入分配器、锁、TLS 或 panic 运行时。

### 触发链与安全点

1. [`context/src/preempt.rs`](context/src/preempt.rs) 在进入原生 fiber 前为 dispatch 线程装配 Linux 一次性 `CLOCK_THREAD_CPUTIME_ID` 定时器，由 `SIGEV_THREAD_ID` 向该 TID 投递保留信号 `SIGRTMIN()+5`。宿主与 Rust 边界阻塞可屏蔽信号；仅原生计算汇编在固定栈布局建立后解屏蔽定时信号，离开前重新屏蔽。处理返回宿主后，删除 timer、排干残余定时信号并恢复原 signal action 与线程 mask。任务 7 当时一个进程只允许一个此类 dispatch；任务 13 改为每线程一个，并共享受管理的信号处置。保留信号仍不能与其他应用用途共用。
2. **安全点是内核送达信号时，在原生计算区建立 Linux signal frame 的位置**，不是源代码检查点。处理入口仅用汇编验证 `SI_TIMER`、活动 slot、线程 ID、保存的 RIP 范围以及栈 canary。它标记抢占，保存处理器自己的续点，通过原有 SysV 切换返回宿主栈。处理器不分配、不加锁、不跑 Rust 或任务代码、不改调度队列；队列操作发生在宿主续点。
3. 恢复同一个 fiber 时先回到原 handler，再由 `rt_sigreturn` 恢复内核帧中的中断 RIP/RSP、整数寄存器、标志与浮点/SIMD 状态，包括协作 ABI 不负责保留的寄存器。信号帧一直留在原任务栈；不复制、不释放活栈。获得 `CancelTask` 并走 cleanup-only 路径时，handler 只可将这个受限计算区的返回位置改为已知的屏蔽信号收尾指令，正常还原栈布局，再回 Rust 在原栈展开，执行析构器后才 `munmap`。对 `Stopping` / `Killed` 仍严禁恢复，已挂起信号帧的活栈按任务 5 契约报告为保留。

### 公平性界

在**单个驱动持续调用 `step`、队列中的任务均保持可运行且每次派发能结束**的条件下，FIFO 队尾的一个任务若前面有 `k` 个就绪项，最多等 **`k` 次其他就绪派发**，第 `k+1` 次轮到它。固定 `N` 个就绪任务时，至多等 **`N−1` 个其他时间片/提前结束的派发**，任意连续 `N` 次派发覆盖每个任务。新接纳、唤醒和抢占重排均入队尾，不会越过已经排队的任务。摘除和空闲不是时间片；时间片不等长时不保证周期或 CPU 用量相等。该界不覆盖不让出的普通协作闭包、宿主停止驱动或底层计时器故障，**不是硬实时墙钟界**。

### 实跑与二轮复核

| 用例 | 观察结果 |
|---|---|
| 无穷 `Spin` + 普通让出任务 | 实测 `ABAB`；A 两次由定时信号打断，B 的局部变量跨让出保持；A 在授权取消后只析构并回收一次。 |
| 双 `Spin` 和四个原生就绪任务 | 两任务严格交替 64 次；四任务队尾唤醒后，最多等待 3 个其他派发，连续核对 3 轮。 |
| 按任务配置时间片及关闭抢占 | 相同有限工作随短时间片多次中断、长时间片直接完成；关闭后原已被抢占的任务按 `Yielded` / `Exited` 路径运行，精确总计数不变。零时间片在入队前拒绝。 |
| 栈和信号状态 | 1,024 次真实抢占，每次检查栈 canary、推进计数和映射仍在，结束后 guard 析构一次、`munmap` 一次；有限计算验证中断恢复后的 SIMD 校验。额外验证 driver mask 恢复及 `Stopping` 绝不恢复活信号帧。 |

在 Linux x86-64 / Rust 1.85.1，从 `os/` 实跑：

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

check、fmt 通过；debug 和 release 各 **56 通过、0 失败、0 忽略**（core 11、context 3、scheduler 21、host 21）。另对 release ABAB 用例运行 `strace -f -e trace=timer_create,timer_settime,timer_delete,rt_sigreturn`，观察到同一 TID 两次 `SI_TIMER`、各自的 timer 删除与后续 `rt_sigreturn`；`objdump` 核实 handler 实际调用 `northstar_os_switch_context_v1`。

新增 `context/src/preempt.rs`；修改 `context/src/{lib,linux_x86_64}.rs`、`context/Cargo.toml`、`Cargo.lock`、`scheduler/src/lib.rs`、`scheduler/tests/cooperative.rs` 和本说明。`libc` 已在 workspace lockfile 内，本轮增加 context 的直接依赖；新增 unsafe/汇编只在 context crate，core、scheduler、host 不放宽安全边界。仅支持 Linux x86-64 SysV，仍拒绝 CET shadow stack。**未实现优先级、资源强制执行、任意 Rust/外部插件抢占或多 CPU 调度**；建议后续评审信号/ABI 边界并用进程隔离承载要求可抢占但可能执行任意本地代码的工作负载。

## OS 任务 8：治理进程的资源强制执行

### 与任务 1–7 的关系及强制范围

任务 1 的 `ResourceLimits` 仍是上层上下文、工具与墙钟准入判断，**不是**实际消费计量。任务 8 在 [`ProcessTable`](core/src/process_table.rs) 上增加治理模式和 [`Budget`](core/src/budget.rs)：总 CPU 时间 `Duration`、可同时存活的托管缓冲区字节数 `memory_bytes`、累计工具调用次数 `tool_calls`。[`BudgetHost`](host/src/budget_host.rs) 持有只读对外的表、定时调度器、真实缓冲区/本地工具和任务 6 的独立锚日志。旧 `ProcessTable::new` / `StopHost` 继续支持非治理任务；**治理表**拒绝旧 `spawn`，其任务不能通过旧协作入口挂接，也不能用普通 `Scheduler::step` 绕过计量。任务 8 的治理驱动不是任意 Rust 或外部插件的沙箱，也未将治理任务接入任务 6 的 `StopBridge` 关闭协议；两种记录可以复用同一持久链，由持锚锁的单一宿主顺序追加。

| 资源 | 强制点 | 边界 |
|---|---|---|
| CPU | 每次治理派发使用 `min(任务时间片, 剩余总 CPU 预算)` 的单次 Linux 线程 CPU 定时器。用同一 `CLOCK_THREAD_CPUTIME_ID` 在 fiber 切换前后取样，按进程累计实测差值，不把申请的整片当作用量。耗尽把仍存活的任务设为 `Suspended`，保留栈，向宿主返回 `BudgetDispatch::CpuSuspended`，而非发 `Kill`。原生任务在中介边界恰好耗尽时，中介请求也暂停，不提前执行。 | 计入原生任务及探针边界之间的切栈和信号处理；不计宿主日志、工具/缓冲区中介、壁钟阻塞或其他线程 CPU。量化以每次派发取样，定时信号可能因 Linux CPU 定时器粒度和交付延迟而超过末片；实际超额仍计入累计用量，不声称纳秒级硬上限。 |
| 内存 | 先以 checked arithmetic 审核并预留**治理任务通过 `Allocate` 请求的有效负载**，合法时才调用 `try_reserve_exact` 并创建有内容的实际缓冲区。超限立即返回 `MemoryLimit`；底层可报告的分配失败退还预留，`FreeLast` 与任务正常退出释放占用。任务可读取前一中介结果并决定下一次调用。 | 只管受中介的活缓冲区有效字节，不包含 Rust 原始堆分配、容量对齐/分配器元数据、栈映射、宿主程序/账本、内核内存或 RSS；不拦截进程级 OOM，也不是 cgroup 级约束。现有缓冲仍有效时，拒绝把内存上限收紧到低于当前占用。 |
| 工具 | `AppendByte` 是实际本地文件工具。先检查已用次数，获准后对执行尝试收费（I/O 失败也计一次）；达到上限，拒绝下一次调用，不进入工具，并在交付 `ToolDenied` 前将拒绝写入哈希链。 | 只管经治理中介发出的调用，不计未选择的条件分支，不自动限制外部副作用。本轮工具范围是单字节文件追加。 |

### 授权、挂起与恢复

- 引导宿主持有独立 `BudgetIssuer`，生命周期发证权不能代替预算发证权。创建时，常规 `Spawn(domain)` 和同表、同域的 `BudgetAuthority::SetAtSpawn(domain)` 都要通过；无有效预算能力不登记进程。`Change(process)` 是另一种同表、精确 PID 授权。
- 任一维度上升（包括同时收紧另一维度）均要求**同时**持有该进程的 `BudgetAuthority::Change` 与显式 `LoosenBudget`，两者绑定同一表、同一进程、同一控制者。未通过授权不修改状态；不变的值不记为变更。累计 CPU/工具用量不会因调额清零。
- **CPU 续配没有旁路。** 耗尽时普通 `Resume` 被表拒绝；收紧至不高于已用量也会立即挂起并通知。只有用 `LoosenBudget` 通过锚定审计提交、且新总额高于已用量，才有可运行余量；随后仍须另持常规生命周期 `Resume` 权限，扩大额度不会自动唤醒。零 CPU 预算甚至不能 `Run`。挂起时不释放栈或缓冲区。

### 审计格式与提交顺序

[`budget_journal.rs`](host/src/budget_journal.rs) 在任务 6 `ReceiptAudit` 的帧内写入 `Northstar budget v1` 域标签、随机宿主会话 ID、记录类型和 PID；定宽大端编码（CPU 用 `u128` 纳秒）。`Set` 带旧值（spawn 无旧值）、新值、签发者/控制者/预算授权 ID，以及实际需要的 `LoosenBudget` 授权 ID；`ToolDenied` 带次数上限与已用次数；定时耗尽的 `CpuSuspended` 带上限与实测用量。因紧缩而挂起以已提交的 `Set` 解释，并向宿主通知。`read_budget_records` 先验证独立锚及整链才返回事件；旧回执记录不受影响。创建/变更必须先完成日志同步及锚更新，才提交表状态；写入失败时治理宿主关闭后续派发。若实时 CPU 挂起后的审计失败，任务仍挂起、不因错误恢复。锚的保护假设与任务 6 一致；哈希链是完整性校验，不能取代 capability 验证，也不重建进程表。

### 验收与限制

- [`budget_enforcement.rs`](host/tests/budget_enforcement.rs)：实测超限内存不分配，任务按失败结果分支并继续；真实无限循环耗尽、挂起、审计扩额、授权恢复并再耗尽；真实文件仅含获准的工具操作，拒绝在重开链后仍可查；松绑拒绝（缺能力、控制者不匹配、外表证明）、创建与变更的操作者和额度，以及日志失败不提交变更或执行工具。
- 二轮复核补测了零 CPU/零工具、不允许老调度入口绕过计量、收紧后的挂起及活缓冲区保护、CPU 耗尽时延迟尚未执行的中介请求，以及任务 6 的回执与预算条目在同一锚链上兼容。
- 主要改动：新增 `core/src/budget.rs`、`host/src/{budget_host,budget_journal}.rs`、`host/tests/budget_enforcement.rs`；更新 core 表与导出、context 线程 CPU 取样、scheduler 计量派发、host 审计链及导出与本说明；无新依赖。

在 `os/` 下实跑（Linux x86-64 / Rust 1.85.1）：

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

check、fmt 通过；debug 与 release 各 **65 通过、0 失败、0 忽略**（core 11、context 3、scheduler 21、host 30）。未实现优先级、多 CPU 调度、通用堆/cgroup 限制、跨重启任务恢复或工具副作用事务。后续建议将治理路径组合进可信停机和副作用回执，若要限制任意工作负载则引入独立进程与内核级资源控制，并明确是否把中介工作纳入独立 CPU 账户。

## OS 任务 9：不可信工具的 WASM 沙箱

本节记录任务 9 基线。解释器已在任务 11 移出宿主进程，没有进程内回退；当前启动方式与额外边界见任务 11。

### 运行时和资源边界

先在本环境检查 `command -v wasmtime`、Cargo registry 源码/归档缓存、`cargo info --offline wasmtime`；没有二进制，也没有可离线解析的 Wasmtime。Wasmi 同样不在初始缓存。本轮只联网获取 Rust 1.85.1 兼容的 **Wasmi 0.46.0**（解释器，生产仅启用 `std`）及必要依赖；没有安装 Wasmtime、WASI 或 Cranelift。`wat` 只是测试把文本样例编成二进制的依赖，生产不接受 WAT。下载后用锁文件离线构建、测试通过；新环境仍需预先填充 Cargo 缓存或提供 vendor 目录。

[`BudgetHost::invoke_wasm`](host/src/budget_host.rs) 只为 `Running` 的治理进程执行工具，每次获准尝试先扣一个任务 8 工具调用配额（模块错误、trap、fuel 耗尽仍算一次）。[`WasmSandbox`](host/src/wasm.rs) 每次新建 engine/store/instance，执行二进制模块的 `run(i32) -> i32` 编译后内部指令，不执行任务提交的本地闭包、插件或命令；启动函数不执行。开启 Wasmi fuel，宿主配置每次 **1–1,000,000** fuel，无限循环耗尽返回 `FuelExhausted`；每个 scratch 进口另扣 `512 + 路径长度 + 请求读写长度`，最多完成 32 次中介调用，第 33 次拒绝。模块上限 64 KiB、单线性内存上限 1 MiB、表限 1,024 元素，另限执行栈和递归深度。Fuel 不是任务 7 的线程 CPU 时间：工具解释与中介开销在原生 CPU 采样区外，解析依赖模块大小上限，宿主同步 I/O 不受 fuel 计时，也没有硬墙钟期限。

### 默认拒绝与逐次能力门控

- 无 WASI、无环境文件描述符、无网络、时钟、随机源或通用宿主调用。未识别的 import 无法链接。`northstar.net_connect` 是仅返回拒绝并审计的 ABI 槽位，不包含网络或 DNS 实现。
- 仅有 `northstar.scratch_read(path_ptr, path_len, dst_ptr, capacity)` 与 `northstar.scratch_write(path_ptr, path_len, src_ptr, len)` 两个实际宿主入口。宿主必须为**本次工具执行**显式传入一个 `Scratch` 预开对象以及具名的 `scratch_read` 或 `scratch_write` 证明。每次调用均用 core 的进程实例绑定和精确 `File { object, operation }` 规则核对对应证明；仅传目录、其他进程的证明、不同操作或不同目录对象均不可用。证明不进入 guest 线性内存。路径上限 512 字节，I/O 上限 64 KiB，先检查 guest 缓冲区范围及额外 fuel，再接触 scratch。
- 每次通过能力/参数门控的调用先将 `Authorized` 写入任务 6 的锚链，再执行 I/O；完成或失败另记结果。缺能力、越界缓冲、路径逃逸、超限等拒绝也写入链。记录包含进程/域、模块 SHA-256、调用实例、序号、操作/结果和可用的对象/授权元数据；路径只记录哈希。`Authorized` 不是 I/O 成功证明；两个事件之间崩溃可能留下已执行但尚未记完成的写入。审计失败阻止执行后续调用，不能把失败的完成审计视为回滚文件。

### Scratch 边界和确定性

[`Scratch`](host/src/wasm_scratch.rs) 由宿主在受信配置中预开私有目录，guest 只能提供该目录下的 UTF-8 相对路径。拒绝绝对路径、空/`.`/`..` 路径段及 NUL。Linux `openat2` 从目录描述符解析，启用 `BENEATH | NO_SYMLINKS | NO_MAGICLINKS | NO_XDEV`，中间及末尾符号链接一律拒绝，禁止挂载点跨越；不支持该内核功能时失败关闭，没有按字符串拼接的退路。已有目标用 `O_PATH` 先查验为单链接普通文件，才通过受信 Linux `/proc/self/fd` 重开已固定的 inode，不跟随 guest 指定的 proc 路径；目录、设备、FIFO 和多链接文件不能作为数据目标。创建用独占打开，写入同步文件和父目录。宿主必须提供受控的本地 scratch 树，不能把审计日志、独立锚或敏感目录放入其内，也不能让其他不受信任的宿主进程修改预开树；这是文件代理边界，不是对恶意宿主管理员的防护。

禁用浮点，不向 guest 暴露宿主时间、随机值或审计用调用 ID。相同模块、整数输入、fuel 与权限，在相同初始 scratch 内容和 I/O 结果下，输出可复现；每次实例全新，模块全局状态不串场。允许的 scratch 是显式外部状态，其内容变化当然可能改变输出；不保证同步 I/O 延迟或宿主故障可复现，也不保证整个 scratch 的跨调用磁盘配额。

### 验收与复核

[`wasm_sandbox.rs`](host/tests/wasm_sandbox.rs) 10 项端到端测试：实际无限循环 fuel 耗尽且宿主随后成功执行；绝对路径和 `..`、末尾/中间符号链接及硬链接逃逸拒绝并核验锚定记录；网络拒绝和缺失 WASI 时钟/随机/文件接口；真实 scratch 读写与双次确定性。第二轮还核对外进程/错操作/错对象能力拒绝、描述符绑定（目录改名后并不跟随新路径）、越界指针、宿主调用 fuel 和次数上限、锚更新故障无文件副作用、禁止 start 与线性内存限制。

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

Linux x86-64 / Rust 1.85.1 实跑 check、fmt 均通过；debug 与 release 各 **75 通过、0 失败、0 忽略**（core 11、context 3、scheduler 21、host 40）。新增 `host/src/{wasm,wasm_scratch}.rs` 和 `host/tests/wasm_sandbox.rs`；更新 core 权限门控与宿主接入、依赖、锁文件及本说明。

未实现优先级、多 CPU 调度、WASI、网络代理、进程级隔离或跨存储原子副作用事务。**进程内 WASM 沙箱不替代进程隔离；解释器缺陷和受信宿主调用仍属于攻击面。** 后续建议在独立低权限进程运行解释器并加外部超时和磁盘配额；每增加一个宿主入口都应单独审查权限、资源计量与参数边界。

## OS 任务 10：真实 SIGKILL 的审计锚崩溃验证

### 验证对象与方法

任务 6 的 `LocalExecutor` 先同步实际副作用文件，再由 `ReceiptAudit` 追加并同步退出与副作用回执，最后原子替换宿主的独立 `head` 并同步锚目录；这个顺序**不是**跨文件原子事务。任务 10 增加 [`crash_recovery.rs`](host/src/crash_recovery.rs)，不更改生产恢复语义：测试二进制启动独立宿主子进程，走真实 `Work::Append`、协程退出、可信关闭、回执签发流程。子进程在 [`audit_chain.rs`](host/src/audit_chain.rs) 中命中仅 `cfg(test)` 编译的停点后写阶段标记并停住；父进程调用 `Child::kill()`（Linux `SIGKILL`），回收子进程并断言终止信号是 `SIGKILL`，然后再启动另一个 OS 进程，用正常 `HostAnchor::lock` / `ReceiptAudit::open` 从磁盘恢复。未发生正常退出、析构或原进程内存继承。停点不在生产库中，也不由生产环境变量开启。

| 崩溃/退出点 | 杀死后磁盘实际状态 | 重启结果 |
|---|---|---|
| **追加之前**（副作用文件已同步） | 副作用文件有原始字节；日志无新记录，独立锚不变 | 旧链可验证；不把文件写入当作已完成，无回执、不重放。原始副作用文件也不能被新执行器当作已有执行接手。 |
| **记录写到一半**（额外撕裂用例） | 第一条回执完整；第二条只写入 36 字节头部并由测试同步；锚不变 | `InvalidChain`；拒绝继续，不截断、不修改锚。 |
| **两条日志追加并同步之后、锚更新之前** | 两条回执内部哈希链接完整，但锚仍是旧头，副作用文件已写 | `AnchorMismatch`；不采纳未锚定的完整后缀，不修复、不重放。 |
| **锚更新并同步之后、回执返回之前** | 两条回执及独立锚匹配；旧宿主尚未完成实时确认 | 完整历史可验证；不会合成旧进程的 `Killed` 或重新交付其回执。显式执行另一个新工具可追加回执 3、4，再重开验证四条记录。 |
| **干净退出并重启** | 两条回执、锚及旧宿主实时确认均存在 | 重放验证历史，显式新工具正确追加；旧文件及日志前缀逐字节不变。 |

测试在拒绝分支对比重启前后的真实日志及锚字节，确认未发生静默修复；成功分支核对回执类型、序号、签发者关联、进程/票据字段及实际副作用内容。另用 `strace -f -y -e trace=kill,pidfd_send_signal,wait4,fsync,rename` 复核，观察到四次成功的 `kill(..., SIGKILL)` 和对应 `wait4` 的 `WTERMSIG == SIGKILL`。

**已验证的保证：**在所测 Linux 文件系统上的宿主进程崩溃后，短帧与不匹配的头会失败关闭；只有与独立锚一致的完整链才能恢复为可追加的历史。持久回执的存在，不等于客户端收到回执，也不等于旧进程实时确认完成。**仍不保证：**没有跨文件事务、没有 exactly-once、没有自动重放、自动补签、自动截断或进程状态恢复。未覆盖整机断电、设备写缓存失效、文件系统掉电顺序，也未覆盖重命名返回到锚目录 `fsync` 成功之间的各个断电窗口；测试中的撕裂是写完帧头、尚未写负载时杀死进程所留下的真实短帧，不是扇区断电仿真。独立锚的权限、部署和防回滚假设不变；未实现优先级或多 CPU 调度。后续若有任务，可在保持失败关闭的前提下增加显式的外部副作用对账和人工恢复协议。

在 `os/` 下实跑（Linux x86-64 / Rust 1.85.1）：

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

check、fmt 通过；debug 与 release 各 **80 通过、0 失败、0 忽略**（core 11、context 3、scheduler 21、host 45，其中 5 项为本轮新增）。本轮新增 `host/src/crash_recovery.rs`，更新 `host/src/{audit_chain,lib}.rs` 和本说明，无新增依赖。

## OS 任务 11：低权限 WASM worker 进程

### 启动和 IPC

[`WasmSandbox::new`](host/src/wasm.rs) 接受宿主部署的**可信绝对路径**，每次工具调用用 `Command` 启动新的 [`northstar-wasm-worker`](host/src/bin/northstar-wasm-worker.rs)，不用线程或进程内解释器回退。开发环境可用 `cargo build --offline --locked -p northstar-os-host --bin northstar-wasm-worker` 构建同版本 worker；部署方须保护其可执行文件、加载器与目录，不得接收 guest 提供的 worker 路径。WASM 模块只在 [worker 解释路径](host/src/wasm_worker.rs) 中由 Wasmi 0.46.0 装载执行。新增逻辑使用已有 `libc` 和 `rustix` 的 `event`、`process`、`net` 功能，无新增 crate。

[`wasm_child.rs`](host/src/wasm_child.rs) 用内核缓冲有界的 Linux Unix socketpair 作为双向 IPC，worker 用 fd 0/1 读写。协议是长度前缀定长字段的二进制帧（单帧最多 66,112 字节），在分配前检查帧长；两侧受控解析，宿主独立限制模块、路径、读写大小及每次最多 32 个宿主调用，不接受 worker 自报的 PID、capability、对象、描述符或审计元数据。父端非阻塞 `poll`，发送使用 `MSG_NOSIGNAL`，避免写入已死亡 worker 反过来使宿主收到致命 `SIGPIPE`。默认五秒可配置墙钟期限覆盖启动后的协议读写及等待退出；超时杀死并回收 worker。该期限不能中断已经进入的可信宿主文件 I/O 或锚同步，也不限制可信观察回调自己阻塞。

### 低权限边界和 capability

- 在读取任何模块前，可信 worker 清理继承的 fd（仅保留 IPC）、移除有效/许可/继承及 ambient Linux capabilities、禁止 dump 和新增权限、限制地址空间及 core dump。若以 root 启动，先清理补充组、降到 UID/GID 65534；若无法建立限制则失败关闭。正常非 root 的 worker 与宿主可以同 UID，**这不是 UID 或 namespace 隔离**。宿主清空子进程环境。
- Linux x86-64 seccomp 默认拒绝，只放行指定 fd 的 `read`/`write`、受限的非执行匿名内存/堆操作以及退出/信号返回。禁止直接打开文件、创建网络 socket、启动其他进程、直接系统时钟和系统随机调用。启动移除 vDSO/vvar 映射并禁用户态 TSC；上线前用真实 syscall 自检 `openat`、`socket`、`clock_gettime`、`getrandom` 均返回 `EPERM`。需要支持 seccomp、`close_range`（Linux 5.9 起）和相关 Linux x86-64 机制的宿主。WASM 客体无时钟/随机导入，**不声称消除本地代码缺陷利用后的硬件随机指令、微架构侧信道或内核漏洞**。
- **worker 连 scratch fd 都不持有。** 每个调用只通过 IPC 请求；预开的 scratch 描述符、进程实例绑定的只读或写入 capability 与审计锚全部留在宿主。宿主逐次核对实例、对象、操作和边界，沿用 `openat2` 拒绝绝对路径、`..`、符号链接及多链接目标；授权先入锚链，实际操作后记录结果。未提供权限则拒绝；没有 WASI 或网络代理。

### Fuel、崩溃与完成回执

每次开始前沿用任务 8 对治理进程扣一次工具调用预算。每个 worker 独立配置 `1–1,000,000` fuel，宿主中介另按原 ABI 成本扣除 guest fuel；无限循环返回 `FuelExhausted`。未正常退出的 worker 可得到带退出码/信号的 `WorkerCrash`，无响应返回 `WorkerTimeout`，畸形消息拒绝。父进程在错误路径也清理子进程，没有自动重试。

只有收到格式正确的成功终帧、读到 IPC EOF、且同一 worker 被观察到 **exit 0**，宿主才把 `WasmCompletion` 写入同一独立锚定链，再把结果交给调用方。记录绑定进程/域、模块哈希、调用实例、worker PID、输出及剩余 fuel。这是可信宿主的完成观察，不是任务 6 `StopBridge` 的进程退出回执，也不是对受损解释器的密码学远程证明。中途 `SIGKILL` 后，已经发生的 scratch 写入和相应的单次操作审计可能仍在；**不签发这次 WASM 执行的完成回执**，不回滚、不自动重放，不保证 exactly-once。显式重跑会启动新 worker、消耗新工具配额；相同输入、fuel、能力、scratch 初始状态与 I/O 结果下，纯整数模块输出可复现。

### 实跑验收

[`wasm_sandbox.rs`](host/tests/wasm_sandbox.rs) 共 13 项端到端测试。新增用例核对真实子 PID/PPID、`NoNewPrivs`、seccomp 和零有效 capabilities；在 worker 阻塞等真实 scratch 操作回包时用 `SIGKILL` 杀死它，核对退出信号、无幽灵完成回执及同模块显式重跑的一致输出；用 `SIGSTOP` 验证超时杀死并回收、宿主还能运行下一工具。其余用例继续经子进程覆盖真实 fuel 无限循环、不同进程/对象/操作的拒绝、scratch 路径逃逸、网络拒绝、审计故障、资源边界与跨 worker 确定性。

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

Linux x86-64 / Rust 1.85.1 实跑 check、fmt 均通过；debug 与 release 各 **83 通过、0 失败、0 忽略**（core 11、context 3、scheduler 21、host 48）。新增 worker 二进制入口、`wasm_child.rs`、`wasm_wire.rs`、`wasm_worker.rs`；更新宿主 broker/导出/预算接入、测试与清单。隔离只覆盖解释器，不覆盖可信文件代理和锚日志进程；这不是完整 OS 沙箱。未实现优先级、多 CPU 调度、网络代理、WASI 或完整宿主 I/O 截止机制。后续可评估独立服务 UID/namespace、磁盘配额，以及可超时的代理和崩溃后对账。

## OS 任务 12：固定优先级、就绪抢占与有界老化

### 进程属性、授权与派发

[`Priority`](core/src/process.rs) 是进程属性：`High > Normal > Low`。可信创建方用 `spawn_with_priority` 或治理版 `spawn_budgeted_with_priority` 设置初值；原来的 `spawn` 默认 `Normal`。创建授权不授予后续改优先级的能力。创建后只能用 [`ProcessTable::set_priority`](core/src/process_table.rs)，凭同一进程表、精确目标 PID 的 `LifecycleScope::SetPriority` 证明。`CancelTask`、普通生命周期控制、其他 PID、其他表的证明都不能替代；guest 没有给自己升优先级的接口。变更返回操作者的授权元数据和新旧优先级，本轮没有为该操作新增持久审计协议。`Stopping` / `Killed` 拒绝修改、拒绝恢复。

[`Scheduler`](scheduler/src/lib.rs) 仍只有一个驱动和一个就绪队列。每次选择读取表中的**当前**优先级，不复制到固定优先队列；在没有老化项时，取最高优先级，同级按 FIFO。已经就绪的进程改变优先级，会在下一派发生效，并保留原排队年龄。`set_preemption(false)` 禁用非治理原生任务的信号抢占，不撤销优先队列选择；全 `Normal` 时维持原 FIFO 行为。

### 新就绪任务如何中断正在运行的原生任务

1. 宿主可以为一个已挂接任务发出绑定目标的 `WakeHandle`，交给受信事件生产者。事件线程只能给确认已阻塞的任务发布去重就绪通知；它不运行 fiber、不改表、不授予权限。驱动在同一短锁内消费通知并发布当前派发；接纳时重新检查表、阻塞状态及预算准入。新创建和改优先级仍在宿主边界进行，不从外部线程直接操作进程表。
2. 如果更高优先级的任务变为就绪，且当前任务正在可抢占的、非老化保护的原生派发中，通知者通过 [`WakeInterrupt`](context/src/preempt.rs) 把**现有** Linux 线程 CPU 一次性定时器缩到 1 纳秒（若读到已到期或最多剩 1 纳秒，则不重设；读取与重设不是原子操作）。同一互斥锁保护通知者与定时器安装、撤销的生命周期；每次派发用新 latch，不公开定时器 ID。若通知略早于定时器安装，先记请求，安装后应用。
3. Linux 仍通过任务 7 的同一 `SI_TIMER`、同一 TID 投递；没有新信号处理器，也没有在信号处理器里访问队列、互斥锁或 Rust 代码。任务栈上的 signal frame、恢复的 `rt_sigreturn` 与取消时受限计算区的安全收尾不变。驱动收到 `PriorityPreempted` 后将旧任务重新入队；下一派发按优先级与老化规则选择。任意 Rust 闭包和 I/O / 分配器 / 锁临界区仍不异步抢占。调度器不承诺精确 1ns 或硬实时响应。

### 公平性界及预算/停止交互

采用**有界老化**。一个持续就绪项等待 **3 次其他成功派发**后成为老化项；有老化项时，队列中最老的老化项先于基础优先级。若入队时有 `P` 个条目排在它前面，则至多等待 **`3 + P` 次其他成功派发**：成为老化项后，只有原先排在前面的仍就绪项能抢在它之前，且每个至多一次，重新入队回到队尾；新项不会超越一个老化项。老化获得的这一轮**不被更高优先级的异步唤醒缩短**，但仍受普通时间片和剩余 CPU 预算限制。这是避免高优先级连续唤醒反复打断低优先级的明确例外。

该界从真正进入就绪队列算起，要求同一驱动持续派发、任务持续符合准入条件、每轮可结束，且没有底层调度错误；不是墙钟界，不覆盖无限运行的普通协作闭包、挂起/阻塞任务或驱动不再推进。空闲和挂起前未实际派发的摘除不算时间片。

优先级只参与候选排序，不跳过生命周期和预算检查。高优先级进程同样计入线程 CPU 实测用量，耗尽后仍挂起；当 `Stopping` 时，即使已有高优先级通知，也丢弃通知、不恢复活栈。授权取消仍走原安全收尾与析构，未把优先级当停止能力。异步通知接口位于调度器；治理宿主仍用同步驱动处理工具操作，不暴露绕过代理的异步唤醒入口。

### 实跑验收

新增 [`priority.rs`](scheduler/tests/priority.rs) 的 6 项测试：高优先级优先与同级 FIFO；双高负载下低优先级持续在界内（`P=2`，最多 5 次其他派发，测 60 次）；已排队任务改优先级、缺/错/外表证明拒绝；低任务已在 native 循环中时被新高就绪抢占并能授权取消；老化派发不被新高唤醒缩短；有挂起通知的高优先级 `Stopping` 活栈不恢复。另在 [`budget_enforcement.rs`](host/tests/budget_enforcement.rs) 测试高任务先运行、实测耗尽后仍挂起且低任务能运行。`strace -f` 核对了事件线程把剩余约 3 秒的定时器改为 1ns、驱动线程随后收到 `SI_TIMER` 并经 `rt_sigreturn` 恢复，而不是协作轮询。

```sh
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

Linux x86-64 / Rust 1.85.1 实跑 check、fmt 均通过；debug 与 release 各 **90 通过、0 失败、0 忽略**（core 11、context 3、scheduler 27、host 49）。修改 core 进程/进程表、context 原生计时接线、scheduler、治理宿主接入、测试和本说明，无新增依赖。未实现多 CPU 调度、网络代理、WASI 或硬实时调度。后续可以针对高频真实事件源量化抢占延迟与队列扫描成本，不放宽现有信号安全边界。

## OS 任务 13：多 CPU 调度

### 每 CPU 调度队列与软亲和

[`MultiScheduler`](scheduler/src/multi.rs) 是可选的多 CPU 入口。可信宿主把已准入的 `ProcessTable` 移交给调度器，给定一组固定的 Linux **逻辑 CPU ID**，每个 CPU 一个 `CpuDriver`、一个就绪队列、一个阻塞/挂起集合和一个活动槽。宿主先创建 worker 线程，再在各线程调用 `bind(cpu)`；[`context` 的 affinity guard](context/src/cpu.rs) 用 `sched_setaffinity` 绑住当前线程，释放时恢复它原来的 mask。CPU 在调度器生命周期中只允许绑定一个驱动。`step` 驱动一个派发，可在空闲时用 `wait_for_local_work(timeout)` 等本队列通知，超时重查其他队列。调用者负责持续驱动以及在销毁前协调退出。原单 CPU API 和可信宿主执行/关闭路径保持可用，不会自动改走多 CPU。

第一次进入指定 CPU；之后在该 CPU 上重新排队与唤醒，只有空闲 worker 窃取才改归属。**只迁移数据续点，不迁移活栈**：`NativeOp` 数据程序在一个闭合 `Compute` 返回后、显式 `Yield` 或 `Block` 边界没有跨线程活栈，可迁移；原生计算被信号打断时，信号帧和 Rust 栈留在原 worker，直到本次计算完成。`Fiber` 保持 `!Send`；任意 Rust 闭包可通过 `attach_local` 运行，但永久 pin 且仅协作式让出。`attach_native` 还支持永久 CPU pin。`Spin` 一旦进入活栈，不再是可迁移任务。

### 窃取界与每 CPU 老化

- 自己队列空且无待处理停止项才探测其他队列，每次 `step` 最多查看每个对端一次；每次成功**只取 1 项**，受害队列必须**至少 2 个就绪项**，并且**至少留下 1 项**。从队尾方向取第一个非老化、未 pin、无活帧的条目。按固定索引顺序持有两把队列锁，原子地摘除条目、改属主并直接为目的 CPU 认领当前派发；不会排入目的队列重新等待。
- 每 CPU 用自己的成功派发计数。非老化时 `High > Normal > Low`，同等级 FIFO；等待 **3 次其他成功派发**即老化，有老化项时最老的先走且不被新高优先级的唤醒缩短这一轮。对持续就绪、一直可运行且驱动持续推进的条目，入队时若前面有 `P` 个条目，至多等待 **`3 + P` 次该 CPU 的其他成功派发**。3 次后只可能被原来在前面的条目超越，每个至多一次；窃取不推动受害方计数，也不重排留下的条目。被取走的非老化条目立即被目的 CPU 认领，等待不重置或延长。后续派发结束后才按新归属入队，形成新的等待窗口。不保证墙钟延迟，不覆盖驱动不推进、普通闭包不归还控制、底层错误或不再可运行的任务。

### 跨 CPU 唤醒、独占执行与预算

1. 绑定目标的 `CpuWake` 读取属主，然后只锁目标队列，并在锁内复验属主；若碰上迁移则重试。阻塞任务以当前属主入队，同时可唤醒在本地条件变量上休眠的目标 worker。仅已提交的 `Blocked` 状态接受通知，重复通知、`Suspended` 和 `Stopping` 不接受；这不是任意时刻保存事件的邮箱。路径不获取全局进程表锁或进程级信号注册锁。
2. 新就绪优先级高于目标 CPU 上正在运行的非老化原生任务时，通知方调用该**派发独有**的 `WakeInterrupt` 缩短其目标线程 CPU timer；不影响发送方。任务 7/12 的 `SI_TIMER`、闭合汇编计算区和 `rt_sigreturn` 路径仍在。进程级 `sigaction` 只在登记/撤销时短时串行并引用计数，执行期间不持全局锁；信号处理器直接通过 ELF TLS 读取**本线程**活动槽，先比对信号载荷指针，再验证 TID、RIP 和栈 canary。每线程分别撤销计时器并排干信号，无锁、无任意 Rust 代码的 handler。
3. 就绪、阻塞/挂起、认领三处只有一份可派发条目；活动槽的认领在释放队列锁前完成。其他 CPU 只能窃取尚在就绪队列的条目，不能窃取活动槽。生命周期和优先级修改必须持归属队列锁，仍检查原精确 capability；对活动目标返回 `Active`，须在下一个派发边界重试。`Stopping` 一旦被接受，即在同一队列临界区撤除就绪/阻塞条目；任何 CPU 都不再恢复该任务。所有者仍按原规则记录并保留不能安全回收的活帧，不生成虚假退出凭证。
4. 调度前由 `ProcessTable` 取同一 PID 的剩余 CPU 预算；原生片以 `min(普通片长, 剩余 CPU)` 执行，并把实际线程 CPU 时间计回同一 PID。迁移不复制或清零预算。完成派发后，在同一队列临界区先计费再决定重排或挂起；耗尽时返回 `BudgetEvent::CpuSuspended`，无预算不能通过唤醒、改优先级或普通 `Resume` 恢复。进程表锁只用于准入、控制与计费，不跨实际执行。任务 8 的宿主持久审计、增额恢复和工具治理仍走旧宿主接口；本轮未把这些宿主流程切到多 CPU，新的驱动只报告预算事件，不自动写持久日志，也没有增额旁路。

### 实测与边界

环境为 Linux x86-64 KVM guest，guest 可见 CPU **0、1**，`lscpu` 报告同一 core 的两个逻辑 CPU，未验证独立物理核拓扑。7 项 [`multi_cpu.rs`](scheduler/tests/multi_cpu.rs) 集成测试使用两个绑定不同逻辑 CPU 的真实 OS 调度线程（有些测试由测试线程担任其中一个驱动；并行计时器用例另外有一个观察线程）。覆盖同时作出原生进展、闲 worker 有界窃取及迁移后唤醒路由、真实跨 CPU 抢占及老化保护、竞争下每个续点只执行一次、迁移前后预算累加耗尽、`Stopping` 清除远端已发布的唤醒且不恢复活栈。另有 2 项确定性**单线程队列策略测试**验证阈值/pin/活栈/老化排除，以及对两个队列交换受害方角色时的 `3 + P` 界；这两项不模拟信号，也不计作并行验证。 Release 另重复运行 5 轮多 CPU 集成测试，全通过。`strace -f -ttt` 确认两个绑核 TID 的线程 CPU 定时器在首个 `SI_TIMER` 之前都已装定；跨 CPU 用例中，CPU 1 上的 TID 将 CPU 0 上目标线程的计时器缩至 1 ns，只有目标 TID 收到该 `SI_TIMER`，随后经 `rt_sigreturn` 恢复。

```sh
export NORTHSTAR_REQUIRE_TWO_CPUS=1  # 不足两个可绑定 CPU 时让并行验收失败，而非跳过
cargo check --workspace --all-targets --offline --locked
cargo fmt --all -- --check
cargo test --workspace --offline --locked
cargo test --workspace --release --offline --locked
```

check、fmt 通过；debug 与 release 各 **99 通过、0 失败、0 忽略**（core 11、context 3、scheduler 36、host 49）。本轮无新增依赖。未实现 **NUMA 感知放置、CPU 热插拔、硬实时保证、跨线程迁移活栈**，也未对多 CPU 驱动接入持久化宿主 broker 或停机确认桥。后续若分配，可在更多真实拓扑上测量唤醒延迟、表锁争用和队列扫描成本，再评估宿主接入；本轮不扩展。

## OS 任务 14：多 CPU 计费、排空与关停确认

[`MultiHostBuilder` / `MultiHost`](host/src/multi_host.rs) 是治理入口：宿主保管能力、worker、可信本地 append 计划和任务 6 的独立锚，不把原始调度器或审计写权限交给工作负载。任务 13 的底层 `MultiScheduler` / 单 CPU 入口仍可独立使用；下列持久化承诺只适用于治理入口。

- **计费与迁移。** 初次授予、增减额、初始 CPU、偷取、迁移、派发意图、实际 CPU 样本（含累计值和挂起标记）、工具尝试/拒绝都写进同一条哈希链。每次窃取在唯一派发认领下，用一次锚提交写入相邻的 `Steal`、`Migrate` 两条记录；只有目的 CPU 执行，交接不重复计费。实际样本以 `(session, PID, turn)` 识别，先持久锚定再记入进程表和重新入队。预算变更沿用精确 `Change`/`LoosenBudget` 授权，先写锚再应用；增额不隐式恢复，仍需单独 `Resume`。审计失败时停止治理驱动，不继续派发未记账的任务。
- **恢复。** [`restore_budgets`](host/src/multi_ledger.rs) 从独立锚验证整条链，再按顺序验证旧额度、CPU 归属、交接配对、派发序号、累计用量、工具次数与会话封印。它恢复预算状态，不恢复旧 PID、运行栈或副作用。`restore_job_budget` 可用新授权为新 PID 显式承接旧会话的限额、CPU 和工具债务，同一历史键不能重复导入。如果崩溃只留下已锚定的派发意图而没有样本，实际 CPU 时间不可重建；恢复将剩余额度设为零并标记不确定派发，而不是伪造样本或返还额度。
- **排空与确认。** `shutdown` 主动驱动绑定 CPU 的 worker，观察真实退出，并经任务 6 的本地执行器同步 append 文件、签发并锚定 `ExitReceipt` 和每任务副作用汇总。每个成功写入的效果另有独立的 `EffectLedgerReceipt`（短写只按实际成功字节记账）。只有全部任务退出、全部回执采集且终止记录持久锚定并复验后，才用独立 `ConfirmStop` 证明确认。外部就绪或预算补充尚未到达、排空轮次用完时返回 `Incomplete`；不是成功，也不会假唤醒、强杀或提前确认。回执已落盘而封印失败时仍不能确认。

封印是**会话级**的末尾记录，后续新会话可继续追加到同一链。无外部副作用事务或自动重试，仍不保证掉电下的 exactly-once。治理入口只做有界、显式授权的本地 append 计划，不接入新工具。锚提交会重验日志，未针对高吞吐优化。

验收命令（设 `NORTHSTAR_REQUIRE_TWO_CPUS=1` 确保双 CPU 迁移用例真实执行）：`cargo check --workspace --all-targets --offline --locked`、`cargo fmt --all -- --check`、`cargo test --workspace --offline --locked`、`cargo test --workspace --release --offline --locked`。新增 7 项：真实双 worker 交接单次计费、加额顺序与落锚失败、主动排空及独立效果回执、磁盘重开及债务承接、终止锚故障阻止确认、拒绝哈希正确但重复的样本、未完成派发的保守恢复。

实际验收：Linux x86-64 的两个可绑定逻辑 CPU，check、fmt 均通过；debug 和 release 各 **106 通过、0 失败、0 忽略**。无新增依赖；原 10 项暂存 diff 未改动。

## OS 任务 15：Landlock 失败即关闭

外部审计意见：要求 Landlock 隔离时必须显式检查可用性，隔离无法保证就立即失败，不能静默地在无隔离状态下继续执行。

### 既有 Landlock 代码与原行为

仓库里原本**只有 Python 一侧的 Landlock 实现**：[`components/northstar-agent-runtime/tools/sandbox.py`](../components/northstar-agent-runtime/tools/sandbox.py) 提供 `landlock_abi_version` 探针、策略构造和 `python3 -c` 加载器，[`tools/os_sandbox.py`](../components/northstar-agent-runtime/tools/os_sandbox.py) 的进程后端使用它。模式有三种：`on`（要求隔离）、`auto`（默认，内核支持就用）和 `off`（显式放弃）。原行为：

- `on` 在内核不支持 Landlock、以及 `landlock_create_ruleset` / `landlock_restrict_self` 失败时已经会以退出码 126 终止，不执行工具；
- 但**规则级失败只告警不终止**：`landlock_add_rule` 失败、路径打不开、TCP 规则失败都只写一条 WARNING，随后照常执行工具。运维要求的是完整策略，实际生效的却是被削弱的策略；
- `auto` 模式告警后继续，只剩 seccomp 层（该模式在文档中就是显式命名的降级路径）。

Rust 侧此前**完全没有 Landlock**：不可信 WASM worker 只依赖任务 9/11 的 seccomp 拒绝表。

### 失败即关闭的实现

新增内部 crate [`northstar-os-isolation`](isolation/src/landlock.rs)：只封装 Landlock 内核 ABI 与失败即关闭的策略层，不涉及进程身份、预算、调度或审计。宿主 crate 仍然 `#![forbid(unsafe_code)]`，系统调用集中在新 crate 内。

- **显式检查可用性。** `landlock_abi_version()` 用 `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)` 探测 ABI；为 0 表示内核没有 Landlock（老内核、未开启 `CONFIG_SECURITY_LANDLOCK` 或被策略禁止）。
- **只处理已知的权利。** 按运行 ABI 掩码 `handled_access_fs`（ABI 1 的 13 个位、ABI 2 的 `REFER`、ABI 3 的 `TRUNCATE`、ABI 5 的 `IOCTL_DEV`），不声称内核不认识的权利。
- **任一步失败都是硬错误。** 建规则集、加规则、`PR_SET_NO_NEW_PRIVS`、`landlock_restrict_self` 全部失败即返回错误；**不接受被削弱的策略**，也不会在没有规则集的情况下继续。
- **唯一的例外是显式命名的退出。** `Isolation::Disabled` 必须由调用方点名（宿主侧 `WasmSandbox::without_landlock()`，worker 侧 `--isolation=disabled`），没有隐式降级路径。

接入方式：Landlock 限制的是请求它的线程，所以规则集由 worker 进程自己安装，宿主不能代劳。宿主在启动 worker **之前**先探针，内核没有 Landlock 就直接返回硬错误，工作负载根本不启动；worker 在 seccomp 之前（加规则需要 `openat`）安装规则集，并在就绪帧里报告是否真的生效，宿主核对这份报告：要求隔离却报告未生效即拒绝。

### 错误类型与消息

宿主侧：

- `WasmError::Landlock(LandlockError::Unsupported { abi: 0 })` —— 宿主探针发现内核没有 Landlock，worker 未启动、工作负载未运行；
- `WasmError::IsolationNotApplied` —— worker 报告没有规则集，而宿主要求隔离；
- `WasmError::IsolationFailed { reason }` —— worker 拒绝启动并说明原因，`reason` 是 worker 原文，例如 `landlock rule for /nonexistent-task15 failed (errno 2); refusing to run the workload with a partial filesystem policy`；
- `WasmError::WorkerCrash { code: Some(126), .. }` —— worker 以隔离失败码退出（宿主将其映射为 `IsolationNotApplied`）。

`LandlockError` 的完整消息（[`isolation/src/landlock.rs`](isolation/src/landlock.rs)）：

- `landlock unavailable: the kernel reports Landlock ABI v0; refusing to run the workload without filesystem isolation`
- `landlock ruleset creation failed (errno {errno}); refusing to run the workload without filesystem isolation`
- `landlock rule for {path} failed (errno {errno}); refusing to run the workload with a partial filesystem policy`
- `landlock PR_SET_NO_NEW_PRIVS failed (errno {errno}); refusing to run the workload without filesystem isolation`
- `landlock restriction failed (errno {errno}); refusing to run the workload without filesystem isolation`

Python 侧同步收紧：`on` 模式下规则级失败改为终止（退出码 126，stderr 为 `northstar: landlock: ...`），不再只告警。`auto` 与 `off` 的既有语义不变。

### 测试与实测

新增 [`host/tests/landlock_fail_closed.rs`](host/tests/landlock_fail_closed.rs) 8 项：要求隔离但内核模拟不可用 → 硬错误且 worker 从未启动、无完成记录；规则无法授予 → worker 拒绝运行并给出原因；规则集真实生效（子进程内自证：允许目录可读、目录外路径被内核以 `EACCES` 拒绝）；宿主拒绝自称没有规则集的 worker；显式退出是唯一无规则集路径。`isolation` crate 另有 4 项单元测试（按 ABI 掩码权利、不可用即硬错误、只有显式退出才跳过、探针唯一来源）。Python 侧新增 1 项：`on` 模式下坏规则必须以 126 终止且不执行工具。

实测环境：Linux 6.1.190，Landlock **ABI 2**（本机内核不支持 ABI 4+ 的网络限制，worker 的 socket 仍由 seccomp 拒绝）。`cargo check --workspace --all-targets --offline --locked`、`cargo fmt --all -- --check` 通过；debug 与 release 各 **118 通过、0 失败、0 忽略**（isolation 4、core 11、context 3、scheduler 36、host 64）。Python：`tests/test_landlock.py` 21 通过 1 跳过；相关沙箱套件 117 通过 3 跳过。

边界：Landlock 只管文件系统，网络仍靠 seccomp；规则集一经施加不可撤销，因此自检只能在子进程里做；`--isolation=disabled` 允许在没有 Landlock 的内核上运行，但必须由运维显式选择；本轮未做 Landlock 与 seccomp 之外的第三层隔离，也未把策略持久化。

## OS 任务 16：seccomp 失败即关闭与网络隔离反例

外部审计意见：seccomp 过滤器的安装必须失败即关闭，任何不完整或未安装的过滤器都不能被接受，也不能在告警后继续执行。

### 审计：既有 seccomp 代码与原行为

Rust 侧过滤器只有一处，在 WASM worker 的可信启动脚本里：

- 构造：`os/host/src/bin/northstar-wasm-worker.rs` 的 `filter()` 与 BPF 辅助函数（原 213-280 行），允许 `exit`、`exit_group`、`brk`、`munmap`、`rt_sigreturn`，以及只在 fd 0 上 `read`、fd 1 上 `write`、受限参数的 `mmap`/`mprotect`/`mremap`；其余一律 `EPERM`。
- 安装：原 150-162 行 `require(libc::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog))?`，`require`（原 71-78 行）把非零返回变成 `io::Error`。
- 失败去向：`lockdown()` 返回 `Err` → `main` 退出码 126 → 宿主把 126 映射为 `WasmError::IsolationNotApplied`（`host/src/wasm_child.rs`）。**安装失败本身已经是失败即关闭**，没有告警后继续的路径。
- 自检：原 282-315 行 `verify_denied()` 主动探测 `openat`、`socket`、`clock_gettime`、`getrandom` 是否都得到 `EPERM`，不符即退出 126。

但存在四处缺口：**没有**显式的可用性探测（内核不支持 seccomp 只表现为一次普通 errno，没有类型化错误）；错误与 Landlock 的退出码 126 混在一起，宿主分不清是过滤器还是规则集失败；**没有**任何命名方式表示“无过滤器”；就绪帧只报告 Landlock 状态，宿主无法核实过滤器是否真的生效。

仓库另一侧（Python 运行时，不在 `os/` 内）[`components/northstar-agent-runtime/tools/seccomp.py`](../components/northstar-agent-runtime/tools/seccomp.py) 原 347-353 行：`PR_SET_NO_NEW_PRIVS` 或 `PR_SET_SECCOMP` 失败即退出 126，本来就是失败即关闭；`seccomp="auto"` 可能整体不装过滤器，那是显式命名的模式。

### 失败即关闭的实现

过滤器策略与安装整体搬进 [`northstar-os-isolation`](isolation/src/seccomp.rs)，宿主 crate 仍然 `#![forbid(unsafe_code)]`：

- **显式可用性检查。** `is_supported()` 用 `seccomp(SECCOMP_GET_ACTION_AVAIL, 0, &SECCOMP_RET_ALLOW)` 询问内核；不支持就是 `SeccompError::Unsupported`。
- **一次装全或失败。** `install()` 先检查可用性，再以 `SECCOMP_SET_MODE_FILTER` 装入整个程序；内核会逐条校验指令，任何一条不合法就整体失败，不存在“装了一半”。
- **唯一例外是显式命名的退出。** `SeccompIsolation::Disabled` 必须点名（宿主侧 `WasmSandbox::without_seccomp()`，worker 侧 `--seccomp=disabled`），没有隐式降级。
- **宿主核实。** 宿主在启动 worker 前先探针，不支持就直接返回硬错误，worker 根本不启动；就绪帧现在携带 `[READY, VERSION, landlock, seccomp]` 两个状态字节，宿主逐项核对：要求隔离却报告未生效即拒绝；未知状态字节按协议错误处理，不当作通过。
- **失败可分类。** worker 用 FAIL 帧回报失败，帧里带失败种类与 errno：Landlock 失败仍走 `IsolationFailed { reason }`，seccomp 失败走类型化的 `WasmError::Seccomp(...)`。
- **自检更严。** `verify_denied()` 现在额外探测 `connect`，与 `socket` 一样必须得到 `EPERM`；不符即退出 126。

### 错误类型与消息

- `WasmError::Seccomp(SeccompError::Unsupported)` —— 内核不能安装过滤器，worker 未启动、工作负载未运行；
- `WasmError::Seccomp(SeccompError::InstallFailed { errno })` —— 安装被内核拒绝；
- `WasmError::SeccompNotApplied` —— worker 报告没有过滤器，而宿主要求过滤器。

`SeccompError` 的完整消息（[`isolation/src/seccomp.rs`](isolation/src/seccomp.rs)）：

- `seccomp unavailable: this kernel cannot install a seccomp filter; refusing to run the workload without syscall isolation`
- `seccomp filter installation failed (errno {errno}); refusing to run the workload without syscall isolation`

### 测试与实测

新增 [`host/tests/seccomp_fail_closed.rs`](host/tests/seccomp_fail_closed.rs) 11 项：过滤器拒绝 TCP socket 与对外 connect（子进程内装上真实 worker 过滤器后探测：新建 socket 与继承 socket 的 connect 都得 `EPERM`）；内核模拟不支持 seccomp → 宿主硬错误、worker 从未启动；安装失败 → worker 在就绪前中止并回报 errno；宿主拒绝自称无过滤器的 worker；显式退出在就绪帧里与“已装上”明显不同且可用；两个隔离开关相互独立；默认两项都要。`isolation` crate 另有 2 项单元测试（策略只放行解释器需要的 10 个系统调用，`socket`/`connect`/`openat`/`execve` 等一律不在其中；空程序不会被静默接受）。

实测环境：Linux 6.1.190（seccomp 可用，Landlock ABI 2）。`cargo check --workspace --all-targets --offline --locked`、`cargo fmt --all -- --check` 通过；debug 与 release 各 **131 通过、0 失败、0 忽略**（isolation 6、core 11、context 3、scheduler 36、host 75）。

边界：过滤器只作用于安装它的线程（worker 启动时是单线程，所以等价于进程级）；过滤器不限制已经打开的描述符，因此 worker 在装过滤器前必须自己关掉多余 fd（现有 `close_range` 已做）；`--seccomp=disabled` 会让解释器进程恢复网络与文件访问能力，只应由运维显式选择；本轮未加 seccomp 之外的第三层网络隔离，也没有做多线程 worker 下的 `TSYNC` 安装。

## OS 任务 17：命名空间隔离失败即关闭

外部审计意见：要求命名空间隔离时必须显式检查可用性，隔离无法保证就立即失败；宿主不能只听 worker 自报隔离，必须自己核实 worker 真的在请求的那一组命名空间里。

### 审计：既有命名空间代码与原行为

Rust 侧此前**完全没有命名空间隔离**：不可信 WASM worker 与宿主共享同一个 user / mount / pid / net / ipc / uts 命名空间。任务 15（Landlock）与任务 16（seccomp）管的是文件系统与系统调用，管不到"负载能看见宿主的哪些进程、能不能看到宿主网络、能不能看到宿主挂载"。

仓库另一侧（Python 运行时，不在 `os/` 内）[`components/northstar-agent-runtime/tools/os_sandbox.py`](../components/northstar-agent-runtime/tools/os_sandbox.py) 的 bwrap 后端早就 unshare 了 pid / net / ipc / uts，并挂载新的 `/proc` 与 `/dev`；但那是另一条执行路径，且它的能力探测是"真跑一次 bwrap"而不是读 flag，属于可接受的诚实做法。本轮不改动它（见文末"边界"）。

本轮在 Rust 侧落地命名空间隔离时，逐条核对发现以下**必须修正**的问题：

1. **请求的集合从未传给 worker。** `with_namespace_set()` 只改了宿主内存里的值，协议里没有这个字段，worker 只能按自己的默认值建命名空间。请求什么与实际得到什么可以完全不一致。
2. **只核对一个布尔量。** 就绪帧只有 `NAMESPACE_APPLIED` / `NAMESPACE_DISABLED` 一个字节，宿主无法判断 worker 到底建了哪几个命名空间。
3. **宿主不独立验证。** 宿主完全采信 worker 自报的"隔离已生效"；一个根本没 unshare 的 worker 报 APPLIED 即可通过。
4. **宿主写 id map 时不校验 pid。** worker 可以报任意 pid，让宿主去写一个毫不相干进程的 `uid_map`（混淆代理）。
5. **worker 无条件请求 id map。** 即使请求的集合里没有 user namespace，也照样走 SETUP/GO 握手并等 id map，语义没有定义。
6. **mountinfo 解析写错了字段。** `shared:` / `master:` 这些可选字段在 `" - "` **左侧**，原实现从右侧解析，于是"根挂载是否仍然与宿主相连"的自检永远读到别的字段，等于没有检查。
7. **PID 命名空间的自检判据错了。** 在新 PID 命名空间里挂载的新 procfs 上，`NSpid` 只有一项，判据"至少两项"永远不成立。
8. **PID 命名空间与 mount 命名空间没有绑定。** 只建 PID 命名空间而不建 mount 命名空间，`/proc` 仍是宿主的，负载照样看得见宿主的进程列表。

### 失败即关闭的实现

新增内部 crate 的 [`isolation/src/namespace.rs`](isolation/src/namespace.rs)：只封装命名空间内核原语与失败即关闭的策略层，宿主 crate 仍然 `#![forbid(unsafe_code)]`。

- **集合是类型化的、可核对的。** `NamespaceSet` 是六个布尔量，另有紧凑编码 `bitmap()`（每命名空间一位）与文本编码 `token()`（`user,mount,pid,net,ipc,uts`）。宿主用 `--namespace-set=` 把请求原样交给 worker，worker 回报自己实际建成的集合；宿主逐位比对，**多一个或少一个命名空间都算不匹配**（`NamespaceSetMismatch`），而不是"建了一部分就算过"。
- **请求本身可满足才启动。** 两条硬约束在宿主侧就拒绝，不会启动 worker：无 user namespace 却要别的命名空间（内核实测：非特权进程在没有 user namespace 时无法 unshare mount/net/ipc/uts），以及要 PID 命名空间却不建 mount 命名空间（否则 `/proc` 仍是宿主的）。worker 侧同样校验，两边都说得出理由。
- **宿主自己核对命名空间。** worker 在 SETUP 帧里报自己的 pid 与集合；宿主确认这个 pid 就是自己启动的那个子进程，然后**在 worker 丢掉权限之前**读 `/proc/{pid}/ns/*`，把六个命名空间的 inode 与自己的逐一比对：只要有一个还是宿主那个 inode，就拒绝启动。实测确认 worker 在 `unshare(CLONE_NEWUSER)` 之后仍然可读（`/proc/{pid}/ns/*` 与 `/proc/{pid}/root` 均返回成功），这正是核对能成立的前提；负载在 fork 之后已 `PR_SET_DUMPABLE=0`，宿主读不到它的命名空间链接，这部分只能由负载自证。
- **握手是强制的。** 宿主要求隔离时，**必须**先收到 SETUP 帧才接受就绪帧；跳过握手直接报就绪的 worker 一律按协议错误拒绝，不给"只报状态不做事"留口子。
- **id map 的语义是确定的。** 只有请求里真的有 user namespace 时才走 SETUP/GO；映射是调用者的身份映射（`1000 1000 1`），负载保留宿主 uid，同时在自己的 user namespace 里拿到能力——不给它凭空造一个 root 身份。
- **PID 命名空间的父子拆分是显式的。** PID 命名空间只覆盖创建者的子进程，所以 worker 在建好命名空间后 fork：子进程是那个命名空间的 init 进程（自检要求 `/proc/self/status` 的 `Pid:` 为 1），父进程退化成 supervisor，只负责等子进程并转述它的退出状态。子进程用 `PR_SET_PDEATHSIG=SIGKILL` 绑住 supervisor：supervisor 被杀，负载跟着死，不留孤儿。
- **挂载传播被真正检查。** 修正后的解析从 `" - "` 左侧取可选字段，自检要求根挂载**既没有 `shared:` 也没有 `master:`**才算与宿主断开（实测：宿主根挂载是 `shared:1`，新 mount 命名空间里是 `master:1`，`MS_REC|MS_PRIVATE` 之后两个字段都没有）。
- **worker 在自己的进程组里运行。** 宿主用 `process_group(0)` 启动 worker，清理时按组 kill：负载在嵌套 PID 命名空间里，不是宿主的子进程，只杀 supervisor 杀不到它。

### 协议变化

就绪帧从五字节变六字节：`[READY, VERSION, landlock, seccomp, namespace, namespace_set]`。最后一个字节是命名空间集合的位图，宿主按位比对。SETUP 帧为 `[SETUP, pid(4 字节小端), namespace_set]`：worker 报自己的 pid 和它建成的集合，宿主核对后才写 id map 并回 GO。失败种类新增 `FAIL_NAMESPACE_REQUEST`（请求本身不可满足）。

### 错误类型与消息

宿主侧：

- `WasmError::Namespace(NamespaceError::Unsupported)` —— 内核或策略不允许所需命名空间，worker 未启动；
- `WasmError::Namespace(NamespaceError::InvalidRequest { reason })` —— 请求本身不可满足（空集合、没有 user namespace、PID 没有 mount、显式退出却又点名了集合）；
- `WasmError::Namespace(NamespaceError::UnshareFailed { errno })` / `MappingFailed { errno }` / `MountFailed { errno }` —— worker 侧建命名空间、写映射、挂载的失败；
- `WasmError::Namespace(NamespaceError::SelfCheckFailed { reason })` —— worker 或宿主发现"不在承诺的命名空间里"；
- `WasmError::NamespaceNotApplied` —— worker 报告没有命名空间，而宿主要求命名空间；
- `WasmError::NamespaceSetMismatch { expected, actual }` —— worker 建的集合与请求的集合逐位不同；
- `WasmError::Protocol` —— 跳过握手、报别人的 pid、帧长不对等协议违规。

`NamespaceError` 的完整消息（[`isolation/src/namespace.rs`](isolation/src/namespace.rs)）：

- `namespace isolation unavailable: this kernel or its policy does not allow the requested namespaces; refusing to run the workload in the host namespaces`
- `namespace isolation request is not satisfiable: {reason}; refusing to run the workload in the host namespaces`
- `namespace creation failed (errno {errno}); ...`
- `namespace id mapping failed (errno {errno}); ...`
- `namespace mount setup failed (errno {errno}); ...`
- `namespace self-check failed: {reason}; ...`

### 测试与实测

新增 [`host/tests/namespace_fail_closed.rs`](host/tests/namespace_fail_closed.rs)：请求不可满足（空集合 / 没有 user namespace / PID 没有 mount）→ 宿主硬错误、worker 从未启动、无完成记录；显式退出与点名集合互相矛盾 → 硬错误；内核模拟不支持命名空间 → 硬错误；跳过握手的 worker → 协议错误；报别人 pid 的 worker → 协议错误；报不同集合的 worker → `NamespaceSetMismatch`；**自称建好了集合却仍在宿主命名空间里的 worker → 宿主按 inode 比对当场识破**；真实 worker 跑通负载，且请求里的集合能从 `/proc/{pid}/cmdline` 看到、负载的 `NSpid` 显示它在嵌套 PID 命名空间里。`isolation` crate 另有 5 项单元测试（位图与文本编码往返、未知位不是集合、集合之间的依赖关系、宿主命名空间永远不算私有）。

实测环境：Linux 6.1.190，内核允许非特权 user namespace（`max_user_namespaces=7909`，无 `unprivileged_userns_clone` 文件）。本机实测确认：先 `unshare(CLONE_NEWUSER)` 再 `unshare(CLONE_NEWNS|NEWNET|NEWIPC|NEWUTS|NEWPID)` 全部成功；父进程可以写子 user namespace 的 id map；子进程在新 PID 命名空间里是 PID 1，新 procfs 下 `/proc` 只有 `1` 一项；`MS_REC|MS_PRIVATE` 在 user namespace 内成功、在外失败。

### 边界

- **回执里的 `worker_pid` 是宿主看得见的那个进程**，即 supervisor；真正的负载在嵌套 PID 命名空间里，宿主按 pid 找不到它，也无法向它发信号（命名空间边界）。
- **宿主只能从外部核对 user / mount / net / ipc / uts 五个命名空间**（靠 SETUP 阶段读 `/proc/{pid}/ns/*` 的 inode）。**PID 命名空间没法从外部核对**：创建者自己仍在旧 PID 命名空间里，只有它 fork 出来的子进程才在里面，所以这一项由负载自证（`Pid: 1`）。
- **命名空间隔离不替代 Landlock 与 seccomp**：命名空间管的是"能看见什么"，文件与系统调用边界仍然由任务 15/16 的两层负责。
- **显式退出仍然存在**（`without_namespaces()` / `--namespaces=disabled`），但它必须由运维点名，且此时不能同时点名集合，否则按矛盾请求拒绝。
- **Python 侧本轮不改**，逐路径审计的结论是"没有失败即打开的路径"：
  - `os_sandbox.py` 的 bwrap 后端不自己创建 user namespace（依赖 bubblewrap 自身的提权模型），但它的能力探测是**真跑一次 bwrap**（带 `--unshare-pid --unshare-net` 与新的 `/proc`、`/dev`），探测失败就是不可用；显式点名 bwrap 而它不可用时给的是配置错误而不是静默降级，`auto` 降级到进程后端时会把"这是进程隔离不是 OS 隔离"明确写进告警。
  - `execution_sandbox.py` 的准入路径要求策略里每个必需能力（`user_namespace` / `mount_namespace` / `pid_namespace` / `network_namespace` / `seccomp` / `cgroup_v2` / `no_new_privs` / `readonly_workspace` / `no_inherited_fds`）都有 `True` 的证据，否则 `SandboxAdmissionError`；证据本身还要过摘要校验并与计划、策略摘要绑定，容器/微虚机后端（oci / gvisor / microvm）同样只能靠证据准入，不能靠声明。
  - `systemd_scope.py` 的 cgroup 聚合限额要求非 root 运行时且 `systemd-run`/`systemctl` 都在，否则是配置错误。
  - 审计中发现的唯一缺口是 bwrap 探测用的参数比真实运行少（探测没有覆盖 `--unshare-ipc` / `--unshare-uts`），它只会让探测比真实运行宽松，不会造成"以为有隔离其实没有"——真实运行失败即请求被拒绝。要收紧只需把这两个参数补进探测。


## OS 任务 18：能力边界集清空与特权锁定失败即关闭

外部审计意见：worker 必须清空 capability bounding set、设置 `PR_SET_NO_NEW_PRIVS`，并自证这件事；宿主不能只听 worker 自报，必须自己读内核报告的状态来核实。

### 审计：既有能力处理代码与原行为

任务 11 引入低权限 worker 时，`drop_privileges()` 已经清了 ambient / effective / permitted / inheritable 四组并在 root 时切到 `nobody`，但**留下三个缺口**：

1. **bounding set 没有清。** `CapBnd` 仍然是继承来的全量 41 位。bounding set 是"这个进程还可能获得的全部能力"的清单；只要它非空，且进程手里还有 `CAP_SETPCAP`，一次 `capset` 就能把清单里的能力重新抬回 permitted。清掉 E/P/I 只是让当前时刻没有能力，bounding set 才是终点。
2. **没有自检。** 清完之后没有任何一处读回 `/proc/self/status` 确认"真的清了"。`capset` 返回 0 就当成清了。
3. **宿主无从核实。** 就绪帧只有六字节隔离状态（Landlock / seccomp / namespace / 集合位图），宿主拿不到任何能力信息；宿主也从不读 `/proc/{pid}/status`。一个什么都没做、只是照抄了隔离字节的 worker 可以蒙混过关。

另外实测确认了一条前提，也纠正了一条想当然：**在宿主上下文（非特权进程）里 `PR_CAPBSET_DROP` 全部返回 `EPERM`** —— 内核要求 `CAP_SETPCAP`，非特权进程没有，所以"直接清 bounding set"这条路在宿主上下文里根本走不通。可行路径只有一条：**在自己新建的 user namespace 里**，创建者会拿到该命名空间的全量能力（含 `CAP_SETPCAP`），此时清 bounding set 才有权限、才成功。实测在写入真实 id map（`1000 1000 1`）之后，41 次 `PR_CAPBSET_DROP` 全部成功，`CapBnd` 归零。

### 失败即关闭的实现

新增内部 crate 的 [`isolation/src/capability.rs`](isolation/src/capability.rs)：只封装能力原语与失败即关闭的策略层，宿主 crate 仍然 `#![forbid(unsafe_code)]`。

- **清 bounding set 的时机是有讲究的。** 清它需要 `CAP_SETPCAP`，所以必须趁能力还在时做。worker 在 **SETUP/GO 握手完成（id map 已写入、uid/gid 映射已生效）之后、fork 负载之前**清空 bounding set 并设置 `PR_SET_NO_NEW_PRIVS`。放在 fork 之前有两个好处：两半（supervisor 与负载）**继承**同一份已清空、已锁定的状态；宿主事后从外部读 supervisor 的状态时**没有竞态**。
- **顺序是"先清 bounding set，再清 E/P/I，最后锁 NNP"。** bounding set 要靠 `CAP_SETPCAP`，而 `CAP_SETPCAP` 在 `capset` 清空 permitted 时就没了，所以它必须排在前面；`PR_SET_NO_NEW_PRIVS` 让 `execve` 不再因为 setuid 位或文件能力而提权。
- **自检读的是内核，不是自己的记账。** 清完之后 worker 读 `/proc/self/status`，要求 `CapInh` / `CapPrm` / `CapEff` / `CapAmb` 全为 0、`NoNewPrivs` 为 1；当且仅当进程确实持有过 `CAP_SETPCAP`（也就是有能力清空它）时，还要求 `CapBnd` 为 0。**任何一项不成立就是硬错误，负载不启动。** 自检必须在 Landlock 规则集与 seccomp 过滤器安装**之前**做——那两层都会让 `/proc/self/status` 读不出来。
- **证据随就绪帧上报。** 就绪帧带上 worker 自己测到的五个掩码与 NNP 标志，宿主据此核对。
- **宿主两道独立核对。**
  - 第一道：核对证据。要求 worker 不持有任何能力（E/P/I/Amb 全 0）、NNP 已置位；当宿主要求命名空间隔离时，还要求 `CapBnd` 为 0——因为那时 worker 必然在 user namespace 里、必然持有过 `CAP_SETPCAP`、也就必然清得掉。
  - 第二道：**宿主自己读 `/proc/{pid}/status`**（它启动的那个进程的 pid），看内核怎么说。要求 NNP 已置位；当宿主要求命名空间隔离时同样要求 `CapBnd` 为 0。**worker 自报"已经锁了"而内核说没锁，当场拒绝。**
- **外部核对只看不会被竞态影响的两项。** bounding set 与 NNP 是在 fork 之前就生效的，宿主读到的必然是最终值；而 supervisor 的 effective 集合是在 fork 之后才清的，宿主此刻读它属于竞态，所以**不查**。负载自身的四个掩码由 worker 自检并在证据里上报。
- **两半各有自己的 mount namespace。** 这是本轮实测暴露出来的一个真实缺陷：supervisor 与负载在 fork 之后共用同一个 mount namespace，而负载要在里面挂载新的 procfs —— 新 procfs 只显示新 PID 命名空间里的进程，于是 supervisor 在 `/proc` 里**看不见自己**（`/proc/self` 指向一个不存在的 pid，读 `/proc/self/maps` 与 `/proc/self/status` 都报 `No such file or directory (os error 2)`）。任务 17 的 supervisor 只是"等一等再转述退出码"，读不到 `/proc` 无关紧要；任务 18 要读自己的状态证明特权已放下来，这就会让 supervisor 随机失败（实测 wasm 沙箱套件 13 项里随机挂 1~5 项）。修法不是"读不到就跳过"，而是把结构分开：**负载在 fork 之后自己 unshare 一个 mount namespace**，supervisor 保留宿主在 SETUP 阶段核对过的那个（宿主核对的那份 inode 仍然成立），负载在自己那一份里挂载私有 procfs —— 两边的 `/proc` 互不影响，负载的挂载也永远传不到 supervisor 那一侧。supervisor 同时把自己那份的根挂载设为私有，保持"worker 的挂载树与宿主断开"这条不变量。

### 协议变化

就绪帧从六字节变四十七字节：`[READY, VERSION, landlock, seccomp, namespace, namespace_set]` 之后追加 worker 实测的能力状态——五个 64 位小端掩码（inheritable / permitted / effective / ambient / bounding）加一个 NNP 标志位。失败种类新增 `FAIL_CAPABILITY`（worker 自己没能把特权放下来）。

### 错误类型与消息

宿主侧：

- `WasmError::CapabilityNotDropped { reason }` —— worker 仍持有能力、NNP 未置位、bounding set 非空，或宿主读不到 worker 的内核状态；负载不启动；
- `WasmError::IsolationFailed { reason }` —— worker 侧的失败帧仍按原路径上报（`FAIL_LANDLOCK` 等）。

worker 侧 `CapabilityError` 的完整消息（[`isolation/src/capability.rs`](isolation/src/capability.rs)）：

- `the capability state cannot be read: {reason}; refusing to run the workload with unknown privileges`
- `the worker still holds capabilities: {reason}; refusing to run the workload with privileges`
- `the bounding set of the worker is not empty: {reason}; refusing to run the workload that could still acquire a capability`
- `the worker may still gain privileges: {reason}; refusing to run the workload that could still acquire a capability`

### 测试与实测

新增 [`host/tests/capability_fail_closed.rs`](host/tests/capability_fail_closed.rs)：真实 worker 的就绪帧里五个掩码全 0、NNP 为 1，且内核对 worker 进程报告的状态一致（`CapBnd` 为 0、`NoNewPrivs` 为 1）→ 负载照常跑完并留下完成记录；自报仍持有能力的 worker → 拒绝；自报没有锁 NNP 的 worker → 拒绝；**自报一切正常但内核说不是的 worker → 拒绝**（证明宿主不采信 worker 的自报）。`isolation` crate 另有 3 项能力相关单元测试（能读到自己进程的状态；没有 `CAP_SETPCAP` 时内核会拒绝清空且函数如实报告而不是假装清空；空状态即"什么都没持有"）。

实测环境：Linux 6.1.190，`max_user_namespaces=7909`，允许非特权 user namespace。逐条实测结论：

- 宿主上下文里 41 次 `PR_CAPBSET_DROP` 全部 `EPERM`（非特权进程没有 `CAP_SETPCAP`）；
- 在新建 user namespace 并写入真实 id map（`1000 1000 1`）之后，worker 持有 41 项能力，41 次 `PR_CAPBSET_DROP` **全部成功**，`CapBnd` 归零；
- 清空之后 `CapInh` / `CapPrm` / `CapEff` / `CapAmb` / `CapBnd` 全为 0、`NoNewPrivs` 为 1，宿主从外部读 worker 的 `/proc/{pid}/status` 得到同样结论；
- worker `PR_SET_DUMPABLE=0` 之后，父进程仍然读得到它的 capability / NNP 字段——这是宿主外部核对能成立的前提（任务 17 的命名空间测试也早就在读 `PR_SET_DUMPABLE=0` 的负载的 `/proc/{pid}/status`）。

### 全仓验收

本轮（任务 18 + 上述 mount namespace 修复 + 负测夹具升级）跑完整 workspace 回归：

- `cargo test --workspace --all-targets --offline --locked --no-fail-fast` —— **EXIT 0，17 个测试目标全部通过，合计 155 项通过、0 失败、0 忽略**（host lib 17、host bin 3、budget 10、capability 5、landlock 8、local_bridge 12、multi_host 4、namespace 11、seccomp 11、wasm_sandbox 13、isolation lib 14、isolation bin 2、cooperative 21、multi_cpu 7、priority 6）。
- `cargo test --workspace --doc --offline --locked` —— EXIT 0。
- `cargo check --workspace --all-targets --offline --locked` —— EXIT 0，零警告。
- 随机性复跑：`wasm_sandbox` / `capability_fail_closed` / `landlock_fail_closed` / `namespace_fail_closed` / `seccomp_fail_closed` 各连跑 3 次，均全绿——此前 `wasm_sandbox` 的随机失败已由双 mount namespace 修复消除。
- 原 10 项暂存 diff 未改动（cached SHA `8364fa274ee836d1d3dbd834608a491a9c6f50b6fcb6058143b62bc3b92372f0`），未 commit、未 push、未 merge。

> 上面这一行记录的是**任务 18 收尾时**的全仓结果（17 个目标 / 155 项）。任务 19 之后仓库的当前全仓结果是 **18 个目标 / 188 项全部通过**，见下文任务 19 的「全仓验收」。

需要说明的是，这一轮全绿是靠**修结构**而不是**放宽容错**得到的：任务 18 的宿主外部核对要求 supervisor 能读到自己的 `/proc`，而负载挂载私有 procfs 会把这个可见性带走，于是把两半分到各自的 mount namespace；负测夹具则是按线上的 47 字节就绪帧体重新生成的字节（长度前缀声明 47、实际载荷 47），宿主侧的解析规则一行未改。

### 边界

- **显式退出命名空间时，bounding set 未必能清空。** 非特权宿主 + `--namespaces=disabled` 的组合下，worker 不在 user namespace 里，没有 `CAP_SETPCAP`，内核会拒绝 `PR_CAPBSET_DROP`。此时 worker 报告"没清成"，并且它本来就不持有任何能力——bounding set 对它没有用处（要动用清单里的能力需要 `CAP_SETPCAP` 或一次提权 `execve`，而 NNP 已经挡住了后者）。宿主在显式退出时不要求 `CapBnd` 为 0，只要求"不持有任何能力 + NNP 已置位"；要求命名空间隔离时则**必须**为空。
- **外部核对看的是 supervisor，不是负载本身。** 真正的负载在嵌套 PID 命名空间里，宿主按 pid 找不到它（与任务 17 的边界相同）。两半是同一段代码路径，且 bounding set 与 NNP 在 fork 之前就已生效，所以 supervisor 的状态与负载的状态在这两项上相同。
- **能力清空不替代 Landlock 与 seccomp。** 能力边界管的是"能不能做特权操作"，文件与系统调用边界仍然由任务 15/16 的两层负责。
- **Python 侧本轮不改**：它的沙箱后端不涉及 capability bounding set 的清空路径，本轮 Rust 侧的能力原语与宿主核对没有对应的 Python 等价物需要修补。

## OS 任务 19：能力撤销原型（派生树与线性化点）

外部审计意见：能力一旦发出就必须能被收回；收回一个能力时，它派生出去的子能力必须一并失效；撤销与在途 IPC 之间必须有一个明确的线性化点，撤销生效点之后的请求一律拒绝，生效点之前已线性化的请求结果要可解释、可复现。

### 威胁模型

本原型要挡住的是三类越权，而不是"进程崩溃"这类可用性问题：

| 威胁 | 攻击者的动作 | 本原型的防线 |
| --- | --- | --- |
| **撤销后复用**（撤销不彻底） | 能力被收回后，攻击者拿着旧的手柄继续用它 | 撤销沿派生树向下把整棵子树标记为失效；被撤销的能力再被使用一律 `Revoked` |
| **委托放大**（权限沿派生树变大） | 主体 A 持有只读能力，让它派生出一个能写的子能力 | 派生的权利必须是父能力权利的**子集**，否则 `EscalationRefused`；能力只能沿树向下衰减 |
| **混淆代理**（confused deputy） | 低权限主体 B 借用高权限主体 A 的能力（或让 A 代 B 行事时用 A 自己的权限） | 准入检查比对的是**请求者**而不是持有者：能力只对被授予的那个主体有效（`WrongSubject`）；代理替某主体行事时，权限上限是该主体持有的能力，不是代理自己的 |

不在本轮范围内（明确不做）：跨重启/跨主机的能力持久化与吊销列表同步、能力的时间戳与重放、capability 在网络协议上的编解码、以及把撤销接到内核（`PR_CAPBSET_DROP` 之外的路径）。本轮是**逻辑层原型**：它决定"这个请求能不能跑"，不负责内核层的强制。

### 派生树与撤销语义

新增 [`core/src/revocation.rs`](core/src/revocation.rs) 与 [`core/src/revocation_ipc.rs`](core/src/revocation_ipc.rs)。树是可信的注册表：

- **节点**：一个能力有父节点、持有主体（subject）、权利集合（`Rights`，精确 scope 集合，无通配）、可选的租约（`Lease`）。
- **派生** `derive(parent, delegator, subject, rights)`：只有父能力的**持有主体**可以委托它；派生权利必须是父权利的**子集**；子租约不得比父租约活得久。三条任一不满足即拒绝。
- **撤销** `revoke(cap)`：**沿派生树向下**把该能力及其全部后代标记为失效，父节点与兄弟**不受影响**。撤销只向下，这是能力派生树（CDT，Capsicum 风格）的语义。重复撤销返回同一条记录，所以撤销的生效点不取决于它被请求了几次。
- **租约**：`Lease::until(ms)` 在单调时钟上给能力一个期限。**严格早于**期限才有效，到点即失效。树**从不自己读挂钟**——时钟由调用方注入（`ManualClock` / `SystemClock`），这样到期点可以被精确放置，而不是靠等待撞上去。

### 线性化点

每个可能与撤销排序的操作都在**同一把锁**下取下一个**序列号**。序列号是全序，协议需要两个点：

- **撤销的生效点** = 撤销取得的那一个序列号（`Revocation::revoked_at`）。从这个点起，被撤销的能力和它派生的全部子能力都死了。
- **请求的线性化点** = 它**提交**时取得的序列号（`Receipt::committed_at`）。提交就是请求的副作用发生的那一刻。

由此得到三条可判定的规则：

1. **在生效点之前已线性化的请求：结果成立，且可解释。** 它的收据带着提交序列号，与撤销的生效点一比就知道先后（`order()` 返回 `Order::Before`）。撤销**不回溯**它已经跑完的请求。
2. **在生效点之后到达的请求：在准入处直接拒绝。** `Revoked`。
3. **跨越生效点的在途请求：在提交处拒绝，副作用不发生。** 准入时还活着、提交时已经死了，报 `RevokedSinceAdmission { admitted_at, revoked_at }`——**两个序列号都写进错误里**，所以这个结果是可解释的。

请求的副作用跑在提交**内部**、**同一把锁**下，所以撤销不可能落在"判定"和"生效"之间；被拒绝的请求不留任何痕迹（没有半生效状态）。可复现性来自序列号是全序：同一串操作序列给出同一串序列号，因而给出同一个判定（测试 `the_same_sequence_of_operations_gives_the_same_sequence_numbers` 连跑 17 次断言完全一致）。

### 失败语义

所有拒绝都是**硬失败**：请求不跑，副作用不发生，树的状态与拒绝之前一致（既没有"撤销"，也没有"放行"的记账）。

| 错误 | 含义 |
| --- | --- |
| `Revoked { id, revoked_at, epoch }` | 能力已被撤销，或它的某个祖先已被撤销 |
| `RevokedSinceAdmission { id, admitted_at, revoked_at }` | 准入之后、提交之前被撤销；两个序列号都给出 |
| `LeaseExpired { id, deadline_millis }` | 租约到期（在途请求在提交处被这条拦住） |
| `WrongSubject { id, holder, presented }` | 拿别人的能力来用（混淆代理的直接形态） |
| `ScopeNotHeld { id, requested }` | 能力不覆盖请求的 scope |
| `EscalationRefused { parent, delegator }` | 派生时想要比父能力更多的权利 |
| `NotTheHolder { id, holder, delegator }` | 不是持有主体却想委托这个能力 |
| `LeaseEscalationRefused { parent }` | 派生的租约比父租约活得久 |
| `UnknownCapability` / `UnknownTree` | 树里没有这个能力 / 准入属于另一棵树 |

### 测试与实测

新增 [`core/tests/revocation_fail_closed.rs`](core/tests/revocation_fail_closed.rs)，28 项，覆盖任务要求的三个负向场景：

1. **已撤销能力再被使用必须 fail-closed**（7 项）：被撤销的能力再准入 → `Revoked`；**从被撤销能力派生的子能力、孙能力全部失效**；撤销**不向上、不向旁**（父与兄弟仍然可用）；从被撤销能力继续派生 → 拒绝；撤销前已提交的请求**成立且可解释**（收据序列号 < 撤销生效点）。
2. **租约到期与在途请求的竞态**（4 项 + 2 项并发复现）：租约在请求在途时到期 → 提交处拒绝、副作用不发生、树保持一致（能力只是租约过期，**不是**被撤销）；到期发生在准入之前 → 准入处拒绝。**竞态用两个真线程复现，交错由 channel 强制**：请求线程告知"已在途"→ 主线程精确推进时钟/执行撤销 → 再放行提交。**没有 sleep、没有超时**，所以测试不靠机器快慢通过。两种交错下结果只能是"明确成功"或"明确拒绝"，不允许部分生效；状态一致性同时被断言。
3. **混淆代理**（4 项）：低权限主体拿高权限主体的能力 → `WrongSubject`；权利只能沿派生树向下衰减（派生更大权利 → `EscalationRefused`，派生出的弱能力覆盖更宽的 scope → `ScopeNotHeld`）；只有持有主体可以委托（`NotTheHolder`）；代理替主体行事时权限上限是该主体的能力（代理自己的更强能力不能被借走）。

另外 `core` crate 另有 4 项单元测试（子集关系、手动时钟、撤销向下不向上、派生不得放大）。

**实测结果**：`cargo test -p northstar-os-core --all-targets --offline --locked` → 单元 15 passed、集成 29 passed、0 failed；`revocation_fail_closed` 连续 20 次均为 29 passed、0 failed（确定性）。

**全仓验收**：`cargo test --workspace --all-targets --offline --locked --no-fail-fast` → **EXIT 0，18 个测试目标全部通过，合计 188 项通过、0 失败、0 忽略**（core 单元 15、core 单元（bin）3、**revocation_fail_closed 29**、host lib 17、host bin 0、budget 10、capability 5、landlock 8、local_bridge 12、multi_host 4、namespace 11、seccomp 11、wasm_sandbox 13、isolation lib 14、isolation bin 2、cooperative 21、multi_cpu 7、priority 6）。`cargo test --workspace --doc --offline --locked` → EXIT 0。`cargo check --workspace --all-targets --offline --locked` → EXIT 0，零警告。

Task 19 没有改动 Python，因此没有重跑 Python 套件；Task 18 收尾时跑过的结果见上文「全仓验收」。

### 已知限制

- **这是逻辑层原型，不是内核强制。** 它决定"请求能不能跑"，真正的强制点仍在调用方（传输层、宿主）。内核层的对应能力（`PR_CAPBSET_DROP`）在任务 18 已经落地，但两套机制目前**没有打通**：撤销树里的 `revoke()` 不会去调用内核清 bounding set。
- **树是单进程内的内存结构。** 跨进程、跨重启的撤销不成立：进程重启后树是空的，被撤销的能力在新的树里查无此物——这在本原型的语义里是"拒绝"（`UnknownCapability`），但那是因为**记录丢了**而不是因为**撤销生效了**。真正的持久化吊销列表不在本轮范围内。
- **撤销与在途请求的裁决是"到点即定"。** 一个已准入的在途请求，在撤销生效后提交，会被拒绝并丢掉副作用；这在语义上是正确的（撤销优先），但对已经在执行的外部副作用无能为力——本原型只能保证**自己的**副作用不发生。
- **序列号只在单棵树的范围内可比。** 跨树比较序列号没有意义，所以 `Admission` 带了树的标识，`UnknownTree` 拒绝跨树提交。
- **时钟是注入的，测试才能确定性地复现竞态。** 生产路径用 `SystemClock`（挂钟），但挂钟会跳变（NTP 调整、虚拟机迁移），单调性只是近似；本原型没有做时钟跳变的补偿。
- **权利集合是精确 scope 的集合，没有部分序。** "读权限是写权限的子集"这种更细的偏序没有建模；派生只能做集合意义上的子集，不能做"从写降为读"。
- **没有涉及 cgroup / rootfs / 命名空间等其他隔离机制。** 本轮范围严格限于撤销原型与其测试。

## OS 任务 20：审计链尾部截断防御（外部哈希锚 + 只追加收据日志）

外部审计意见：审计链的完整性不能只靠链自己自证。链是哈希链，所以它只能证明**自己的字节前后一致**；被砍掉尾巴的链从种子重放依然干净，而能改锚文件的人可以把锚改写成"与截断后链头匹配"的值，于是截断被静默接受。链必须被**链之外**的东西锚住，而且锚与链的更新过程本身要留下**只追加**的凭据。

### 威胁模型

| 威胁 | 攻击者的动作 | 本轮的防线 |
| --- | --- | --- |
| **尾部截断**（删掉最后一条或多条记录） | 在日志侧截断文件 | 锚钉住条目计数与链头哈希；重放结果与锚不符 → `AnchorMismatch` |
| **条目重排/插入/改写** | 交换或篡改已有记录 | 链自身的哈希链接断裂 → `InvalidChain`；即使攻击者把整条链重新哈希，锚仍指向旧链头 → `AnchorMismatch` |
| **伪造锚**（用与截断后链头匹配的值掩盖截断） | 改写锚文件，令其"自洽" | 锚受 MAC 保护，MAC 密钥是宿主的秘密；伪造锚在**与链比较之前**就被拒 → `AnchorUnauthenticated` |
| **锚回滚**（把锚换回旧的、真实的状态） | 用旧的检查点覆盖新检查点 | 锚钉住收据序号与收据尖；旧的锚与只追加收据日志对不上 → `ReceiptMismatch` |
| **收据日志被改写/重排/截断** | 原地改一个字节、交换两条记录、删掉最后一条 | 每条收据有 MAC 与前驱链接，锚钉住收据计数 → `ReceiptLogCorrupt` / `ReceiptMismatch` |

**受信与不可信的划分**：日志存储主体（journal 目录的写者）不可信，它可以追加、截断、重排、替换日志文件；它对锚目录没有任何权限。监督宿主受信，它持有锚目录（`0700`）、锚密钥与只追加收据日志，并用独占 `flock` 保证同一时刻只有一个写者。

**Task 20 之前的缺口（已修复）**：旧的 `head` 只存 seed、entries、链头哈希，**没有任何认证**。只要能改锚文件，就能把 entries 与链头改成"截断后链"的真实值，`replay` 随即通过——这正是"用与截断后链头匹配的伪造 anchor 掩盖截断"。

不在本轮范围内：跨主机的锚同步、远程只追加日志、单调计数器/TPM 见证、以及把审计链接到 Python 侧。

### 锚语义

锚目录（`0700`，独占 `flock`）里有四份宿主私有产物：

| 文件 | 作用 |
| --- | --- |
| `head` | **认证检查点**。152 字节：magic(8) ‖ seed(32) ‖ **条目计数**(8) ‖ **链头哈希**(32) ‖ **收据序号**(8) ‖ **收据尖哈希**(32) ‖ MAC(32) |
| `receipts` | **只追加收据日志**。每条 152 字节定长记录 |
| `key` | **锚认证密钥**（32 字节，`0600`） |
| `lock` | 独占 `flock`，保证单写者 |

- **前 80 字节与旧格式逐字节一致**（magic / seed / entries / 链头哈希的位置和含义不变），新字段一律追加在后面，因此旧的崩溃恢复断言仍然成立。
- **MAC = HMAC-SHA256(key, `"Northstar external anchor v1\0"` ‖ head[0..120])**，用常量时间比较。MAC 覆盖链头、条目计数与收据绑定，所以**链完整性不再依赖链自证**。
- **密钥是外部锚的信任根**。默认由 `HostAnchor::lock` 在锚目录内生成并落盘；也可以由宿主**带外**配置后用 `HostAnchor::lock_with_key` 传入（落盘密钥与带外密钥不一致时报 `AnchorKeyMismatch`，绝不静默替换）。密钥在 `Drop` 时清零。
- **锚钉住的可核对信息**：链头哈希（链尾状态）、条目计数、收据序号与收据尖，外加链的种子。
- **产物身份也被钉住**：`head` 与 `key` 都用 `O_NOFOLLOW` 打开（符号链接一律拒绝，**绝不跟随**），并核对文件身份（`nlink == 1`、不是符号链接、inode 与路径一致）；`head.next` 用 `create_new` 独占创建后 `rename` 覆盖，符号链接被整体替换而不是被写穿。这一条堵住了"攻击者在宿主第一次加锁前，先在 `key` 路径上放一个指向自己文件的符号链接，从而**自行选定锚的信任根**"的口子——否则伪造锚重新变得可能。

### 只追加收据日志语义

- **格式**：magic(8) ‖ 序号(8) ‖ 条目计数(8) ‖ 链头哈希(32) ‖ 前一条收据尖(32) ‖ MAC(32) ‖ 收据哈希(32)。定长记录让"截断在记录中间"可以被立即识别。
- **只追加**：宿主只用 `O_APPEND` 打开它，每条记录一次 `write` 落盘，**从不原地改写、从不对它 `set_len`、从不重命名它**。收据之间用哈希链接成一条链（`收据哈希 = SHA256(domain ‖ 前 88 字节 ‖ MAC)`）。
- **不可原地改写**：改任何一个字节 → 该记录 MAC 不符 → `ReceiptLogCorrupt`。
- **不可重排**：交换两条记录 → 前驱链接断裂 → `ReceiptLogCorrupt`。
- **不可回退计数**：锚钉住收据序号与收据尖；删掉最后一条收据 → 锚与收据日志不一致 → `ReceiptMismatch`。
- **持有者**：监督宿主独占（`flock` + `0600` + 目录 `0700`）；日志存储主体没有任何权限。读的时候还会核对文件身份（`nlink == 1`、不是符号链接、inode 与路径一致），被替换的收据日志同样是 `ReceiptLogCorrupt`。

### 写入时序与崩溃窗口

一次提交（提交 N 条记录并发布新检查点）的顺序是固定的，每一步都落盘：

1. **校验**：锚 MAC → 收据日志完整性 → 锚与收据日志的绑定 → 重放日志。
2. 把记录**追加**到日志并 `fsync`。
3. 重新读日志并重放，确认新的链头。
4. 向只追加收据日志**追加一条收据**并 `fsync`。
5. **发布认证检查点**：写临时文件 → `fsync` → `rename` 覆盖 → `fsync` 目录。
6. 更新内存中的头。

两个崩溃窗口都 **fail-closed**，宿主不会静默修复后缀：

| 崩溃点 | 现场 | 重开结果 |
| --- | --- | --- |
| 第 2 步之后、第 4 步之前 | 日志领先于锚 | `AnchorMismatch`（既有 `kill_after_append_before_anchor...` 覆盖） |
| 第 4 步之后、第 5 步之前 | 收据日志领先于锚 | `ReceiptMismatch`（本轮新增 `kill_after_receipt_before_anchor...`） |

### 失败语义

所有拒绝都是硬失败：**不接受、不部分接受**，并且句柄被**毒化**（后续调用一律 `Poisoned`），不会在半验证的链上继续。

| 错误 | 含义 |
| --- | --- |
| `AnchorUnauthenticated` | 锚检查点的 MAC 校验失败：伪造、篡改，或用别的密钥签的检查点。**在与链比较之前**就被拒 |
| `AnchorKeyMismatch` | 落盘的锚密钥与带外提供的密钥不一致 |
| `ReceiptLogCorrupt` | 收据日志被原地改写、重排、截断在记录中间，或被替换成别的文件 |
| `ReceiptMismatch` | 锚与收据日志不一致：收据序号/收据尖被回退，或锚没有描述收据尖 |
| `AnchorMismatch` | 重放出的链头与锚描述的不一致（尾部被删、锚被回滚、锚描述了更长的链） |
| `InvalidChain` | 日志自身的哈希链被破坏（重排、插入、改写记录体、截断在帧中间） |
| `InvalidAnchor` | 锚产物本身不可信：文件被换成符号链接或别的 inode、长度不对、magic 不符 |
| `Poisoned` | 上一次校验失败，句柄不再继续 |

### 测试与实测

新增 [`host/tests/audit_anchor_fail_closed.rs`](host/tests/audit_anchor_fail_closed.rs)，**31 项**，全部是确定性的字节编辑，**没有 sleep、没有重试、没有时间依赖**：

1. **锚与链的基本绑定（1 项）**：新建链的检查点钉住链头、条目计数、收据序号与收据尖；每提交一次追加一条收据；检查点在宿主密钥下 MAC 合法；重开接受被锚定的状态。
2. **截断尾部（4 项）**：删掉最后一条记录 → `AnchorMismatch`；一次删掉最后两条 → `AnchorMismatch`；截断在帧中间 → `InvalidChain`；攻击者改记录体并把整条链重新哈希（链内部仍然自洽）→ 锚仍指向旧链头 → `AnchorMismatch`。
3. **重排（1 项）**：交换前两条记录 → 链链接断裂 → `InvalidChain`。
4. **伪造/篡改锚（7 项）**：**用与截断后链头匹配的伪造锚掩盖截断** → `AnchorUnauthenticated`（测试同时断言伪造锚的条目计数与链头哈希**恰好等于**截断后链的真实值，所以拒绝确实来自认证而不是巧合的不匹配）；无签名的伪造锚 → `AnchorUnauthenticated`；篡改锚里的链头一个比特 → `AnchorUnauthenticated`；伪造锚不能被用来签发收据（重开被拒且日志一个字节都没多）；用真密钥签一个描述更长链的锚 → 锚与收据日志不符 → `ReceiptMismatch`；把锚换成指向别处的符号链接 → `InvalidAnchor`（绝不跟随）；把锚密钥换成符号链接 → `InvalidAnchor`（攻击者不能自行选定信任根）。
5. **锚回滚（1 项）**：把锚换回**旧的、真实的**检查点 → MAC 仍然合法，但收据日志知道更新的检查点 → `ReceiptMismatch`。
6. **只追加收据日志（6 项）**：截断最后一条收据 → `ReceiptMismatch`；原地改写一条收据 → `ReceiptLogCorrupt`；重排两条收据 → `ReceiptLogCorrupt`；伪造整份收据日志去认证截断后的链 → `ReceiptLogCorrupt`；用符号链接替换收据日志 → `ReceiptLogCorrupt`；把收据日志截断在记录中间 → `ReceiptLogCorrupt`。
7. **只追加性与目录边界（6 项）**：收据日志只增长、既有字节不被改写；收据日志不能被目录冒充；锚目录与日志目录不得互相包含（`SharedDirectory`）；锚文件、收据日志、锚目录对其他主体不可读写；日志写者即使能改锚文件也改不动结果；锚被占用时第二个宿主拿不到锁。
8. **fail-closed 与确定性（3 项）**：校验失败后句柄被毒化（后续 `verify`/`append_record` 都是 `Poisoned`），拒绝打开时**不向日志追加任何字节**；同一串字节编辑连做 5 轮、每轮重复 3 次判定完全一致。
9. **密钥与带外配置（2 项）**：带外配置的密钥能正常认证检查点并被后续宿主复用；换一把密钥开不了 → `AnchorKeyMismatch`（宿主绝不静默替换落盘密钥）。

**负向测试确实有牙齿（变异测试）**：为了证明这些断言不是"恰好通过"，把防线分别临时删掉再重跑同一套件：

| 变异 | 结果 |
| --- | --- |
| 删掉锚检查点的 **MAC 校验** | **24 passed / 5 failed**：`a_forged_anchor_that_matches_a_truncated_chain_is_refused`、`a_forged_anchor_without_any_signature_is_refused`、`a_tampered_anchor_is_refused`、`the_anchor_cannot_be_written_by_the_journal_writer` 等随即失败——伪造锚正是靠这道 MAC 被挡住的 |
| 删掉**锚与链、锚与收据日志的全部绑定**（`check_binding` 与 `replay` 的链头比对） | **20 passed / 9 failed**：两条尾部截断用例、整链重哈希、锚回滚、收据计数回退、"锚描述更长的链"、以及确定性与毒化用例全部失败——证明**外部锚确实是承重构件**，去掉它截断就会被静默接受 |

两次变异都只改本地源码、跑完立刻还原，还原后与变异前的文件**逐字节一致**（`diff` 无输出）。

**实测结果**：`cargo test -p northstar-os-host --test audit_anchor_fail_closed --offline --locked` → **31 passed、0 failed**（连跑 5 次，每次都是 31/31，结果完全一致）。`cargo test -p northstar-os-host --lib --offline --locked` → **18 passed、0 failed**（含新增的 `kill_after_receipt_before_anchor_refuses_the_unpublished_checkpoint`）。

**行为变更（一处）**：`host/tests/local_bridge.rs` 的 `failed_anchor_update_does_not_deliver_receipts_or_repair_the_suffix` 原本期望重开得到 `AnchorMismatch`；由于收据在检查点之前落盘，锚写失败时收据日志已经领先，重开得到的是更精确的 `ReceiptMismatch`。两种分类都是硬失败，语义不变（不投递回执、不修复后缀）。

### 全仓验收

`cargo test --workspace --offline --locked -j 1` → **EXIT 0，19 个测试目标全部通过，合计 220 项通过、0 失败、0 忽略**（context lib 3、core lib 15、**revocation_fail_closed 29**、host lib **18**、host bin 0、**audit_anchor_fail_closed 31**、budget 10、capability 5、landlock 8、local_bridge 12、multi_host 4、namespace 11、seccomp 11、wasm_sandbox 13、isolation lib 14、scheduler lib 2、cooperative 21、multi_cpu 7、priority 6）。

> 本机只有 2 GB 内存与 2 核，**并行链接会被 OOM killer 杀掉**（`ld terminated with signal 9`），因此最终验收用 `-j 1` 串行链接。这是环境限制，不是代码问题：串行后同一套件全部通过。
>
> 对照：任务 19 收尾时的全仓结果是 **18 个目标 / 188 项**（见上文任务 19 的「全仓验收」），任务 20 新增 **1 个测试目标（audit_anchor_fail_closed，31 项）**与 **host lib 的 1 项崩溃恢复用例**，故为 19 个目标 / 220 项。

`cargo test --workspace --doc --offline --locked` → EXIT 0。`cargo check --workspace --all-targets --offline --locked` → EXIT 0，零警告。`audit_anchor_fail_closed` 连跑 5 次，每次都是 31/31，判定完全一致。

Task 20 没有改动任何 Python 文件，因此按约定**没有重跑 Python 套件**；Task 18 收尾时的 Python 结果见上文。

### 已知限制

- **协同回滚挡不住。** 如果攻击者能同时把**日志、锚、收据日志三份产物一起**回滚到一个自洽的旧状态，本机无法发现——锚的根信任就是密钥，而密钥在本机。要真正防御需要**本机之外**的见证：远程只追加日志、单调计数器、或 TPM/HSM 内的单调计数器。本原型覆盖的是"篡改/截断/伪造/回滚**单份**产物"。
- **密钥默认落在锚目录里。** 锚目录 `0700`、密钥 `0600`，但如果宿主的文件权限模型不可靠，密钥会被读到，伪造锚就重新变得可能。带外配置（`lock_with_key`）更严格，本原型把它做成了可选 API 而不是默认路径。
- **"只追加"是宿主的行为约定，不是文件系统的强制。** 没有用 append-only 挂载或 `chattr +a`；能改锚目录的进程仍能 `truncate` 收据日志——但那会破坏 MAC 链并被检出（除非同时回退锚，而那需要密钥）。
- **锚目录的完整性依赖宿主自己的文件系统权限。** 产物身份检查（`O_NOFOLLOW`、`nlink == 1`、inode 与路径一致）能挡住"替换成别的文件"，但如果攻击者能在宿主**读取之前**就以原子方式把 `head` 与 `receipts` 整体换成一份自洽的旧副本，本机仍无法察觉——这与上面的协同回滚是同一个限制。要真正绑定，需要本机之外的见证。
- **崩溃窗口需要人工介入。** `ReceiptMismatch` 与 `AnchorMismatch` 都不会被自动修复，宿主拒绝继续；这是 fail-closed 的代价，不是缺陷。
- **原型范围。** 本轮只做审计链的尾部截断防御与对应负向测试，没有扩展到 cgroup/rootfs/跨主机锚同步，也没有改动 Python。


## OS 任务 21：派生继承审计（子代理能力只减不增 + 环境权限清单）

外部审计意见：spawn 出来的子进程继承的不只是宿主"打算"给它的能力。它还继承**环境变量**、**打开的文件描述符**、**工作目录**和**身份**；而且父进程的能力集就是子进程**永远**能达到的上限。能力集通常是被审计的那一部分，也最容易在无意中放大；环境变量和文件描述符则通常**根本没有被审计**，却同样能构成提权通道（`LD_PRELOAD`、继承下来的 socket、继承下来的日志 fd）。

本轮把 spawn 变成一个**可核对、可拒绝**的边界：宿主在子进程拿到任何权限之前，先量出父子双方的实际状态，再逐条核对子进程继承的东西是不是**父进程的一个子集**。

### 威胁模型

| 威胁 | 攻击者的动作 | 本轮的防线 |
| --- | --- | --- |
| **能力放大（spawn）** | 让子进程持有父进程没有的能力（ambient / permitted / effective / bounding 任一） | 只减不增的推导：子进程的能力集必须是父进程的**子集**，否则 `CapabilityWidened` |
| **请求本身就要得多** | 父进程请求交给子进程的能力超过自己持有的 | 推导先检查**请求**：请求超过父进程 → `CapabilityWidened`（来源是 Request 而不是 Child） |
| **能力锁被解开** | 子进程比父进程更容易通过 `execve` 拿权限 | `no_new_privs` 是继承的：父进程锁了，子进程必须也锁了，否则 `PrivilegesUnlocked` |
| **环境变量继承（提权通道）** | 把 `LD_PRELOAD`、`LD_LIBRARY_PATH` 之类塞进子进程的环境 | 环境清单：子进程的环境必须是**计划点名过**的变量与值，否则 `EnvironmentInherited` / `EnvironmentChanged` |
| **文件描述符继承（提权通道）** | 让子进程继承宿主的 socket、日志 fd、密钥 fd | 描述符清单：子进程只允许持有标准三个和计划点名的描述符；**并且要比对 fd 号与指向的目标**，否则 `DescriptorInherited` / `DescriptorChanged` |
| **工作目录 / 身份继承** | 子进程落在别的目录，或以别的身份运行 | 工作目录与身份逐项核对，否则 `WorkingDirectoryInherited` / `IdentityWidened` |

**受信划分**：宿主是可信的，它做计划、量状态、下判定；子进程不被信任，它的每一项继承都要对上计划才允许继续。

**不在本轮范围内**：跨主机的 spawn 继承、容器运行时（runc/containerd）的继承语义、以及把审计链接到 Python 侧。

### 只减不增的能力推导

`CapabilityAuthority` 是进程的五个能力集加 `no_new_privs`：

- **推导规则**：子进程可以丢掉父进程的任何能力，但**不能抬高任何一项**。逐集合检查 `child & !parent == 0`，集合包括 inheritable / permitted / effective / ambient / bounding。
- **父进程是天花板**：请求里点名的能力集本身也不能超过父进程持有的（否则 `CapabilityWidened`，来源标记为 `Request`）。
- **`no_new_privs` 是继承的**：父进程锁了权限，子进程必须也锁着。
- **跨 user namespace 不比较掩码**。进程在 `/proc/<pid>/status` 里报的是**它自己那个 user namespace** 的掩码，拿来和父进程的掩码比是没有意义的——子进程在**父进程的 namespace** 里的权限才是有意义的。因此 `capability_scope()` 先量两边的 user namespace：
  - `Shared`（同一个 user namespace）→ 掩码可比，做完整的最减不增比较；
  - `Separated`（子进程在自己的 user namespace 里）→ 掩码**不比**，因为子进程是被**关起来**而不是被抬高；此时仍然检查 `no_new_privs`。
  
  这条规则很重要：不做区分就会产生假阳性（子进程在自己 namespace 里"持有"全部能力），做了区分才既不漏报也不误报。

### 环境权限清单

清单里的每一项都是**从内核量出来的**，不是子进程自报的：

| 项 | 来源 | 判定 |
| --- | --- | --- |
| 环境变量 | `/proc/<pid>/environ`（exec 时内核记下的原始环境） | 必须是计划点名的变量与值 |
| 文件描述符 | `/proc/<pid>/fd` + `/proc/<pid>/fdinfo/<fd>` 的 `flags` | 只允许标准三个与计划点名的；**fd 号与目标都要对上** |
| 工作目录 | `/proc/<pid>/cwd` | 必须等于计划点名的目录 |
| 身份 | `/proc/<pid>/status` 的 `Uid:` / `Gid:` / `Groups:` | 必须等于计划点名的身份 |
| 能力 | `/proc/<pid>/status` 的 `Cap*` 与 `NoNewPrivs` | 见上面的推导规则 |

**为什么描述符要比对目标而不只是 fd 号**：fd 号会被回收。一个 fd 被关掉又重新打开，编号不变但指向别的东西——只比编号会漏掉这种替换。所以计划里写的是"fd 5 → 某个目标"，子进程必须**编号和目标都对上**。

### 写入时序与持有者

审计发生在**子进程拿到任何权限之前**：

1. 宿主在 **spawn 之前**量出自己的能力与环境权限清单（`Authority::of_self()`），并写下计划（`Inheritance`）：环境为空、描述符只有标准三个、工作目录是 `/`、身份保持宿主的。
2. 宿主在 `pre_exec` 里**关掉子进程继承到的所有多余描述符**（只保留交给子进程的那两个 socket 端）。清单在 fork 之前读好，所以子进程只需要关闭编号——`close()` 是 fork 与 `execve` 之间少数几个安全的操作之一。
3. 子进程起来后先发 `SETUP` 请求 id map，宿主**在回 `GO` 之前**依次做两道核对：
   - **先核对 namespace**：子进程此时**还没降权**，宿主还能读出它实际在哪些 namespace 里。这一步先做，是因为它给出的是更具体的诊断（"你根本不在你声称的 namespace 里"），而且它是审计的前提——审计要在子进程降权**之前**量它的状态。
   - **再核对继承**：量子进程的实际状态，逐条核对计划。
4. 任何一道不通过 → 宿主**不回 `GO`**，子进程拿不到 id map，也就拿不到新 user namespace 里的任何权限，工作负载根本不会运行。两道核对都在 `write_id_maps` **之前**，顺序是：namespace 核对 → 继承审计 → 写 id maps → 回 `GO`。

**持有者**：能力推导、环境清单、判定逻辑都在 `isolation` crate（`isolation/src/spawn.rs`），宿主只调用安全接口；`host` crate 保持 `#![forbid(unsafe_code)]` 不变。

### 失败语义

所有拒绝都是硬失败：**不接受、不部分接受**，宿主在回 `GO` 之前就退出，子进程不会运行工作负载。

| 错误 | 含义 |
| --- | --- |
| `CapabilityWidened` | 能力集被放大；`set` 指出是哪一项，`source` 区分是**请求**要多了还是**子进程**真的多了 |
| `PrivilegesUnlocked` | 父进程锁了 `no_new_privs`，子进程却没锁 |
| `EnvironmentInherited` | 子进程有一个计划没有点名的环境变量 |
| `EnvironmentChanged` | 子进程的计划内变量值和计划不一样 |
| `DescriptorInherited` | 子进程持有计划没有点名的描述符 |
| `DescriptorChanged` | 同号描述符指向了别的目标 |
| `WorkingDirectoryInherited` | 子进程的工作目录和计划不一样 |
| `IdentityWidened` | 子进程的身份和计划不一样 |
| `Unreadable` | 父进程或子进程的状态量不出来 → 同样拒绝（fail-closed） |

### 本轮查出的真实缺陷

审计第一次跑在真实的 WASM worker 上时，**直接抓到了一个真实的 fd 泄漏**：worker 继承了宿主的一个多余描述符（`fd 4 → /sys/fs/cgroup/ptys`），宿主自己都没意识到它把这个 fd 交给了子代理。原来的 spawn 只做 `env_clear()`，**没有关闭多余描述符**，能不能继承完全取决于 Rust 标准库的 `CLOEXEC` 默认值和宿主进程恰好持有什么。

修法不是放宽审计，而是**堵住泄漏**：宿主在 `pre_exec` 里显式关掉子进程继承到的所有多余描述符（只保留交给子进程的那两个 socket 端），让 worker 精确地只持有 0/1/2。审计仍然是**兜底**：万一还有漏的，它会直接拒绝启动。

### 测试与实测

新增 [`host/tests/spawn_inheritance.rs`](host/tests/spawn_inheritance.rs)，**18 项**，全部确定性，**没有 sleep、没有重试、没有时间依赖**：

1. **只减不增的推导（4 项）**：子进程持有的是父进程的子集 → 接受；子进程多持有一项能力 → `CapabilityWidened`（并断言是哪一项、父进程多少、子进程多少）；**请求本身**就要得比父进程持有的多 → `CapabilityWidened`（来源是 Request）；子进程能通过 `execve` 拿权限 → `PrivilegesUnlocked`。
2. **环境权限清单（5 项）**：继承一个环境变量 → `EnvironmentInherited`；同一个变量值被改 → `EnvironmentChanged`；继承一个描述符 → `DescriptorInherited`；工作目录不同 → `WorkingDirectoryInherited`；身份不同 → `IdentityWidened`。
3. **真实子进程（3 项）**：**真的**起一个子进程，往它的环境里塞 `LD_PRELOAD` → 审计报出这个变量；**真的**起一个子进程，让它继承一个**没有 `CLOEXEC`** 的描述符 → 审计报出这个描述符；一个什么都不多继承的子进程 → 接受。
4. **量测本身（4 项）**：本进程的权威可以被量出来（且环境与内核记下的完全一致）；同一 user namespace 的两个进程共享比较域；Rust 打开的描述符带 `CLOEXEC`、不会存活过 `execve`；标准三个描述符永远允许。
5. **生产路径（1 项）**：真实的生产 spawn 经过审计之后，工作负载照常运行（审计没有把正常路径堵死）。
6. **子进程角色（1 项）**：父进程把测试二进制再起一次当子进程，子进程用**写标记**告诉父进程"我已经被 exec 过了"，父进程据此测量——**不用 sleep、不用轮询**，测量的一定是 exec 之后的最终状态。

**实测结果**：`cargo test -p northstar-os-host --test spawn_inheritance --offline --locked` → **18 passed、0 failed**（连跑 5 次，每次都是 18/18，判定完全一致）。

**全仓验收**：`cargo test --workspace --offline --locked -j 1` → **EXIT 0，25 个测试目标合计 245 passed、0 failed、0 ignored**（含 `spawn_inheritance` 18 项、`namespace_fail_closed` 11 项、`audit_anchor_fail_closed` 31 项、`wasm_sandbox` 13 项、isolation crate 单元 21 项等）；连跑 3 次结果一致。`cargo check --workspace --all-targets --offline --locked -j 1` → **EXIT 0**，零警告。

> 构建环境说明：本次验收机器只有 2 GB 内存且无 swap，`ld` 在链接 `northstar-wasm-worker` / `wasm_sandbox` 时会被 OOM killer 杀掉（`collect2: fatal error: ld terminated with signal 9`）。这是**构建环境的资源限制**，不是代码问题：把 `CARGO_TARGET_DIR` 指到本地磁盘（`/var/tmp/...`）后同样的源码链接与全部测试均正常通过。上面引用的数字来自该配置下的串行运行。

### 负向测试的"牙齿"：变异证据

负向测试如果只是断言"会拒绝"，那它也可能根本不拒绝。所以对四处判定做了**变异测试**——把判定改坏，确认测试**真的会红**：

| 变异 | 改坏的地方 | 结果 | 被抓到的测试 |
| --- | --- | --- | --- |
| M1 | 跳过描述符继承检查 | **EXIT 101，16 passed / 2 failed** | `a_child_that_inherits_a_descriptor_is_refused`、`a_real_child_that_inherits_a_descriptor_is_detected` |
| M2 | 跳过能力放大检查 | **EXIT 101，17 passed / 1 failed** | `a_child_that_holds_more_than_its_parent_is_refused` |
| M3 | 跳过环境变量检查 | **EXIT 101，15 passed / 3 failed** | `a_child_that_inherits_an_environment_variable_is_refused`、`a_child_that_changes_an_environment_variable_is_refused`、`a_real_child_that_inherits_an_environment_variable_is_detected` |
| M4 | 宿主不再关闭多余描述符 | **EXIT 101，17 passed / 1 failed** | `the_audited_spawn_still_runs_a_workload` |

M4 最有说服力：把生产路径的"关闭多余描述符"去掉之后，**审计自己抓住了它**并拒绝了 worker：

```
called `Result::unwrap()` on an `Err` value:
Wasm(SpawnInheritance(DescriptorInherited { fd: 3, target: ".../host-audit.log (deleted)" }))
```

也就是说 M4 证明的不是"少关一个 fd 会怎样"，而是**审计是真正的兜底**：即使泄漏复发，宿主也会在回 `GO` 之前硬失败，绝不带着多余的描述符把子进程放出去。

四次变异之后源码都已**按位还原**（SHA-256 与变异前完全一致），仓库里没有残留任何 `MUTATION` 标记。变异日志：`/tmp/mut1_descriptor_check_disabled.log`、`/tmp/mut2_capability_check_disabled.log`、`/tmp/mut3_environment_check_disabled.log`、`/tmp/mut4_stray_fd_close_removed.log`。

### 已知限制

- **只管宿主自己起的进程。** 审计点是 `Worker::spawn` 这条路径；宿主里别处用 `Command` 直接起的进程不经过它（当前只有崩溃恢复测试用的自举子进程）。要覆盖全部，需要把审计做成 `Command` 的包装器。
- **跨 user namespace 时不比能力掩码。** 这是有意的：两个 namespace 的掩码本来就不可比。但也意味着"子进程在自己 namespace 里持有全部能力"这件事没有被当作放大——它确实不是放大，只是被关起来了。
- **描述符清单是"白名单"而不是"授权"。** 它保证子进程不多拿，但不会因为子进程持有某个描述符就给它更多权限；真正的权限边界仍然是能力集、Landlock 与 seccomp。
- **父进程自己的多余描述符仍然存在。** 本轮只保证它们**不传给子进程**，没有清理宿主进程自身的 fd 表。
- **`pre_exec` 的固有竞态。** 描述符清单在 fork 之前读好；如果此刻有别的线程正好打开/关闭描述符，编号可能对不上。这种情况会被审计兜住（fail-closed），不会漏过去。
- **审计只能看到"此刻"的子进程状态。** 它在 `SETUP` 那一帧测量，之后子进程若自己再打开描述符或改环境，本轮不覆盖；那是子进程**自己**的运行时行为，由 Landlock/seccomp 与能力集兜底，不是继承面。
- **原型范围。** 本轮只做派生继承审计与对应负向测试，没有扩展到跨主机继承、容器运行时语义，也没有改动 Python。

## OS 任务 22：配额记账与预算闸门

本轮只做**离线、确定性**的配额记账与硬预算闸门：没有网络、没有 provider 调用、没有 `sleep`、没有重试。实现是一个纯逻辑模块 `core/src/quota.rs`（`northstar-os-core::quota`），core crate 仍然 `#![forbid(unsafe_code)]`。

### 范围与边界

- **是闸门库，不是 provider 接入。** 账本只决定"能不能调、最多能花多少、结算后花了多少"。真实模型调用路径接入它是后续工作，本轮没有任何 provider 代码。
- **不与任务 8 的 `BudgetHost` 合并。** 任务 8 管的是 CPU、内存和工具次数（进程表计量）；本轮管的是 token、金额（整数最小单位）、步数和墙钟，是另一套账本。
- **时钟**复用 `revocation::Clock`（毫秒）。测试用可手动设定、甚至可以回拨的时钟，不依赖真实时间。
- **不持久化。** 账本在内存中，进程退出即丢失。

### 预算树：三级、切分、只收紧

```
Account（用户） ──切出──▶ Task ──切出──▶ SubAgent（可多级）
```

- 每个节点的 `Allocation { tokens, money_minor, steps }` 从父节点的**可用额度**中切出（carve-out）。父节点不能花掉已交给未关闭子节点的额度；子节点关闭时，未用的额度回到父节点。
- `Policy` 决定每次调用的上限：`max_call_tokens`（单次输入加输出）、`max_context_tokens`（单次输入）、`max_output_tokens`（即 `max_tokens`）、`max_call_money_minor`（单次金额）、`max_effort`（推理强度）、`max_identical_calls`（相同参数次数）、`wall_millis`（墙钟）。子节点的 `Policy` **只能收紧**，任何一项放宽都返回 `Widening`。
- 价格表 `Price` 由可信宿主提供：每次调用固定费 `per_call_minor`，加上输入和输出各自每百万 token 的费率。金额为整数最小单位，**向上取整**，所以不存在"不足一个最小单位就免费"的调用。

### 调用流程：先闸门，后执行

1. **`reserve`**：对最坏情况（输入估计 + `max_tokens`）逐项检查。任何一项不通过都返回错误，**provider 闭包不会被调用**。
2. 通过后，最坏情况被**保留（reserve）**，并返回 `Admission`，里面是闸门强制的 `max_tokens` 与 `effort`。
3. 执行后结算：
   - `settle(Completed(usage))`：按实际用量计费，差额释放；
   - `settle(NotExecuted)`：执行前失败或取消，全额释放，不计费；
   - `settle(UnknownUsage)`：结果未知，**按全额保留计费**（最坏情况）。
4. `run(node, call, f)` 把以上串起来。`f` 只能拿到被闸门收紧过的 `Admission`。

### 记账不变式

| 编号 | 不变式 | 违反时 |
| --- | --- | --- |
| I1 | 每个节点、每个维度：`used + reserved + carved ≤ cap` | 闸门拒绝（`BudgetExhausted`） |
| I2 | `available = cap − used − reserved − carved`，不下溢 | 下溢是 `AccountingInvariant` |
| I3 | 每个保留只能从 `Open` 转一次，到 `Settled` 或 `Released` | `NotOpen { state }` |
| I4 | 实际用量 ≤ 保留（输入与 `max_tokens` 各自） | `Overrun`：按保留额全额计费，并污染（taint）到任务 |
| I5 | 费用对用量单调，且向上取整，所以实际费 ≤ 保留费 | 由 I4 保证 |
| I6 | 关闭前不能有未结算保留，也不能有未关闭子节点 | `OpenReservations` / `OpenChildren`：泄漏显式报告，不静默丢弃 |
| I7 | 时钟读数单调不减 | `ClockRegressed`，账本被**毒化**，之后一律 `Poisoned`（包括 settle 与 close） |
| I8 | 步数在**准入**时计入，失败或取消不退还 | 防止"失败后重试"绕过步数上限 |
| I9 | 相同参数的计数沿链向上计到任务（含子代理） | 子代理不能通过 spawn 重置循环上限 |
| I10 | 子代理在 `floor(cap × 90%)` 处停止，并返回报告 | `SoftLimitReached(ChildReport)` |

I10 之所以不会超过父节点，是因为子节点额度已经在 spawn 时从父节点切出，它的任何花费都只在自己的额度内。

### 失败语义

所有拒绝都是**硬失败**：返回具体错误变体，**不静默截断，不部分接受**。调用在闸门处被拒时，provider 闭包一次都不运行。

| 错误 | 含义 |
| --- | --- |
| `ContextLimit` / `OutputLimit` / `EffortLimit` | 单次输入、`max_tokens` 或推理强度超过上限 |
| `CallTokenLimit` / `CallMoneyLimit` | 单次总 token 或单次金额超过上限 |
| `UnknownModel` | 模型没有价格，拒绝（不默认免费） |
| `IdenticalCallLimit { limit }` | 相同参数的调用超过上限（沿链计数） |
| `StepLimit { limit }` | 步数耗尽 |
| `BudgetExhausted { dimension }` | 节点自身的 token、金额或步数已耗尽 |
| `SoftLimitReached(ChildReport)` | 子代理到达 90%，附带已用、保留与上限的报告 |
| `Widening { field }` | 子节点的切分或策略超过父节点可用额度或上限 |
| `DeadlineExceeded` | 墙钟到期（等于截止时刻也拒绝） |
| `ClockRegressed` / `Poisoned` | 时钟回拨 / 账本已毒化 |
| `Tainted` | 节点或其任务曾发生 Overrun，之后不再接受新调用 |
| `Overrun { reserved, actual }` | provider 报告的用量超过保留 |
| `NotOpen { state }` | 重复结算、结算后退款、释放后结算 |
| `OpenReservations { count }` / `OpenChildren { count }` | 关闭时仍有未结算保留或未关闭子节点 |
| `WrongNode` | 账户上不能直接调用；任务不能开在任务下面 |
| `Arithmetic` | 溢出，不回绕 |
| `AccountingInvariant` | 内部不变式被破坏（不应出现，出现即拒绝） |
| `Closed` / `UnknownNode` / `UnknownReservation` | 节点已关闭，或句柄无效 |

### 威胁模型

| 威胁 | 闸门如何应对 | 对应测试 |
| --- | --- | --- |
| 成本 DoS：大量小调用耗尽预算 | 固定费 + 任务与用户上限；闸门在执行前拒绝 | `many_small_calls...`、`the_fixed_per_call_charge...`、`the_per_user_budget...` |
| 工具调用循环：相同参数反复调用 | `max_identical_calls`，沿链计数，子代理不能重置 | `identical_parameters...`、`a_sub_agent_cannot_reset...` |
| 上下文膨胀：每步输入越来越大 | 单次输入上限 + 累计预算 | `growing_context...` |
| 失败或取消导致的保留泄漏 | 执行前失败释放，未知结果全额计费，关闭时检测未结算保留 | `a_provider_failure...`、`an_unknown_outcome...`、`an_open_reservation...` |
| 重复结算、结算后退款 | 状态机：每个保留只能转一次 | `double_settle...`、`refund_after_settle...`、`settle_after_release...` |
| 子代理越权或超过父节点 | 切分（carve-out）、策略只收紧、截止时间不延长、90% 停止 | `a_child_budget_larger...`、`a_child_never_exceeds...`、`a_child_cannot_widen...`、`a_child_cannot_outlive...` |
| provider 报告超出保留的用量 | `Overrun`，计满保留，并污染任务 | `an_overrun_is_refused...`、`a_child_overrun_taints_its_task` |
| 时钟回拨（绕过墙钟） | 毒化账本，之后一律拒绝 | `a_clock_going_backwards...` |
| 整数溢出 | checked 算术，返回 `Arithmetic` | `money_overflow...` |

**攻击者假设**：代理可以控制 `CallSpec` 的内容，包括参数和它声称的输入估计。价格表和 `Policy` 由可信宿主设置。provider 报告的 `Usage` 视为**不可信**：超界即 Overrun。

### 限制（诚实说明）

- **输入估计是调用方给的上界，闸门无法验证。** 低估输入时，闸门只能在结算时发现（`Overrun`）。但那次调用已经发生，闸门能做的是：把它按保留额全额计费、污染任务、拒绝之后的调用。也就是说，**第一次执行无法被阻止**。本轮没有分词器，也没有估计器。
- **没有接入真实 provider 路径。** 本轮只证明闸门本身的逻辑，不证明端到端的调用链。
- **在内存中，不持久化，不接入审计链。** 进程崩溃后账本丢失。
- **子代理 90% 是"可以继续直到 90%，之后拒绝并报告"**，不是终止子进程。子代理仍可以 close，把剩余额度还给父节点。
- **边界取"可用额度相等即接受"**（子节点 cap 等于父节点可用额度时接受）。如果要求"严格真子集"，需要把等号改成拒绝，这是一个明确的策略选择，本轮未采用。
- **步数在准入时计入，失败不退还**：这是有意为之（防止重试绕过）。代价是一次执行前失败也会消耗一步。
- **provider 闭包 panic 会留下未结算保留**：之后 `close` 会以 `OpenReservations` 拒绝（失败即关闭），但账本不会被毒化。
- **价格按模型名字符串匹配**，没有版本或别名映射。
- **墙钟精度为毫秒**，且只在准入时检查（不会中途打断正在执行的调用）。

### 测试：41 项，全部确定性

测试文件：[`core/tests/quota_fail_closed.rs`](core/tests/quota_fail_closed.rs)。时钟由测试自己设定，没有 `sleep`，没有重试；拒绝的调用通过计数证明 provider 闭包从未运行。

| 类别 | 项数 | 测试 |
| --- | --- | --- |
| 基线与准入 | 4 | 准入后保留再结算；恰好等于每个上限仍准入；任务整额可用但不能多花；差额返还父节点 |
| 成本 DoS | 3 | 大量小调用耗尽任务预算后，第 67 次调用在执行前被拒；固定费使零 token 调用也要花钱；用户预算跨任务共同约束 |
| 单次调用闸门 | 6 | 输出上限、推理强度、输入上限、单次金额、单次总 token、无价格模型 |
| 循环、步数与上下文膨胀 | 5 | 相同参数的重复上限；不同参数不计重复；步数上限；子代理不能靠 spawn 重置重复上限；上下文增长在上限处被拒 |
| 墙钟与时钟 | 3 | 截止时刻起拒绝（等于也拒绝）；子代理不能超过父截止时刻；时钟回拨后毒化 |
| 保留生命周期 | 10 | 执行前失败释放；未知结果全额计费；未结算保留阻止关闭；未关闭子节点阻止关闭；重复结算；结算后退款；释放后结算；超界 Overrun；输入低估即 Overrun；子代理 Overrun 污染任务 |
| 子代理 | 8 | 切分超过父节点剩余额度被拒；到 90% 停止并报告；最后 10% 不可用；重复 spawn 不超过父节点；切分期间父节点不能花；不能放宽单次上限；父节点存活时才能开子节点；账户与任务的结构约束 |
| 算术 | 2 | 价格溢出被拒而不回绕；不足一个最小单位的费用向上取整 |

**实测**：`cargo test -p northstar-os-core --test quota_fail_closed --offline --locked -j 1` → **41 passed、0 failed、0 ignored**，连跑 3 次判定一致。

### 变异证据：每道闸门都有测试会红

对 `core/src/quota.rs` 中的 27 道判定逐一做变异（把判定替换为恒通过或去掉），每次只改一处，再运行 `quota_fail_closed`：

| 变异 | 被改坏的判定 | 结果 | 被抓到的测试（示例） |
| --- | --- | --- | --- |
| G01 | 单次输入上限 | 39 通过 / **2 失败** | `a_request_above_the_context_cap_is_refused_before_execution` |
| G02 | `max_tokens` 输出上限 | 40 / **1** | `a_request_above_the_output_cap_is_refused_before_execution` |
| G03 | 推理强度上限 | 40 / **1** | `a_request_above_the_reasoning_effort_cap_is_refused_before_execution` |
| G04 | 单次总 token 上限 | 40 / **1** | `a_call_above_the_per_call_token_cap_is_refused` |
| G05 | 单次金额上限 | 40 / **1** | `a_call_above_the_per_call_money_cap_is_refused` |
| G06 | 相同参数上限 | 39 / **2** | `a_sub_agent_cannot_reset_the_repeat_limit_by_spawning` |
| G07 | 重复计数只计叶子（不沿链） | 40 / **1** | `a_sub_agent_cannot_reset_the_repeat_limit_by_spawning` |
| G08 | 步数上限 | 40 / **1** | `the_step_limit_refuses_the_call_after_the_last_step` |
| G09 | 任务 token 预算 | 36 / **5** | `a_child_cannot_use_the_last_ten_percent_of_its_budget` 等 |
| G10 | 任务金额预算 | 39 / **2** | `many_small_calls_drain_the_task...` |
| G11 | 准入时的墙钟截止 | 40 / **1** | `the_wall_clock_refuses_calls_from_the_deadline_onward` |
| G12 | 时钟回拨检查 | 40 / **1** | `a_clock_going_backwards_poisons_the_ledger...` |
| G13 | 子代理 90% 上限（改为 100%） | 40 / **1** | `a_child_cannot_use_the_last_ten_percent_of_its_budget` |
| G14 | 子节点切分的 token 收紧检查 | 38 / **3** | `a_child_budget_larger_than_the_parent_remaining_is_refused` 等 |
| G15 | 子节点策略收紧检查 | 39 / **2** | `a_child_cannot_outlive_its_parent_deadline`、`a_child_cannot_widen_its_per_call_caps` |
| G16 | 子节点截止不超过父节点 | 40 / **1** | `a_child_cannot_outlive_its_parent_deadline` |
| G17 | 结算只允许从 `Open` 出发 | 38 / **3** | `double_settle...`、`refund_after_settle...`、`settle_after_release...` |
| G18 | 结算时的超界检测 | 38 / **3** | `a_child_overrun_taints_its_task` 等 |
| G19 | 有未结算保留时拒绝关闭 | 40 / **1** | `an_open_reservation_blocks_closing_the_task` |
| G20 | 有未关闭子节点时拒绝关闭 | 40 / **1** | `an_open_child_blocks_closing_its_parent` |
| G21 | 污染后拒绝新调用 | 39 / **2** | `a_child_overrun_taints_its_task` 等 |
| G22 | 无价格模型拒绝（改为默认免费） | 40 / **1** | `a_model_without_a_price_is_refused` |
| G23 | 费用溢出检查（改为回绕） | 40 / **1** | `money_overflow_in_the_price_is_refused_not_wrapped` |
| G24 | 费用向上取整（改为向下） | 40 / **1** | `a_fraction_of_a_minor_unit_is_never_free` |
| G25 | 子节点额度从父节点切出 | 32 / **9** | `a_child_can_only_be_opened_under_a_live_parent` 等 |
| G26 | 子节点未用额度返还父节点 | 38 / **3** | `a_child_never_exceeds_the_parent_across_repeated_spawns` 等 |
| G27 | 超界时污染任务 | 39 / **2** | `a_child_overrun_taints_its_task` 等 |

27 项变异全部被至少一个测试抓到（**27 / 27**）。每次变异后用 `sha256` 验证源文件**按位还原**（还原前后均为 `146034b8b13fb8fd1094cf5abc611418b3961cc7461fae332f434810c5072a46`）。

### 全仓验收

- **`cargo test --workspace --offline --locked`**（实际命令附加了 `-j 1` 与 `CARGO_TARGET_DIR=/var/tmp/nstar-target`，原因见下面的环境说明）：**EXIT 0**，21 个测试二进制加 5 个 doc-test 段，**286 passed、0 failed、0 ignored**（任务 21 基线 245，加上本轮 41）。连续 **3 次**结果完全一致。
- `cargo check --workspace --all-targets --offline --locked -j 1`：**EXIT 0，零警告**。
- **格式检查未通过，也未运行**：`cargo fmt --version` → `error: no such command: 'fmt'`；`rustfmt` 不存在；`cargo clippy` 也不可用。**本轮不能声称格式或 lint 检查通过。** 代码按现有风格手写，但没有经过机器检查。
- 构建环境：本机 2 GB 内存、无 swap，沿用任务 21 的结论，把 `CARGO_TARGET_DIR` 指向 `/var/tmp`，避免 FUSE 目录上的链接器被 OOM 杀掉。本轮没有重试默认目录。

### 文件清单

| 文件 | 说明 |
| --- | --- |
| `os/core/src/quota.rs` | 新增：账本、三级切分、闸门、结算与状态机（约 880 行） |
| `os/core/src/lib.rs` | 新增一行 `pub mod quota;` |
| `os/core/tests/quota_fail_closed.rs` | 新增：41 项确定性负向测试 |
| `os/README.zh-CN.md` | 本节（任务 22） |
| `/home/user/task22/mutate.py` | 变异脚本（27 项变异，逐项还原并校验 sha256） |
| `/home/user/task22/mut/*.log`、`results.json` | 变异逐项日志与汇总 |
| `/home/user/task22/ws_1.log`、`ws_2.log`、`ws_3.log` | 全仓三次回归日志 |

## OS 任务 23：防篡改审计日志哈希链与检查点锚

本轮在 **core** crate 中实现一个**纯逻辑、追加写、带哈希链**的审计日志，并配上由外部锚持有的检查点。全部离线、确定性：没有时钟、没有随机数、没有浮点、没有 I/O，没有任何 provider 调用。`core` 仍然 `#![forbid(unsafe_code)]`。

### 范围与边界

- **新增**：`core/src/audit_log.rs`（`northstar-os-core::audit_log`）与 `core/tests/audit_log_fail_closed.rs`；`core/src/lib.rs` 增加 `pub mod audit_log;`。
- **新增依赖**：`core` 增加 `hmac = "0.12.1"`、`sha2 = "0.10.9"`（与 host 已经使用的版本相同，已在 `Cargo.lock` 中，离线可用）。`Cargo.lock` 中唯一的变化是 `northstar-os-core` 的依赖列表新增这两项。
- **与任务 6 / 10 / 20 的关系**：host crate 中已经有一条**文件持久化**的审计链（`host/src/audit_chain.rs`，带 MAC 锚）。本轮**不替换、不修改**它。本轮的 `core` 日志是纯内存的、与 I/O 无关的参考实现，用来把"哈希链 + 检查点"的协议边界单独钉死。两者之间没有接口，也没有共享状态。
- **不持久化、不接入真实路径**：没有写盘，没有网络，没有调用 provider。

### 记录格式与哈希

每条记录 `Record { seq, prev, payload, hash }`：

- `hash = SHA-256( "Northstar audit record v1\0" ‖ seq (u64 BE) ‖ prev (32 字节) ‖ len(payload) (u64 BE) ‖ payload )`
- 创世哈希 `genesis(log_id) = SHA-256( "Northstar audit genesis v1\0" ‖ log_id )`，它是第一条记录的 `prev`。因此**日志标识被绑进了链的起点**，一条记录无法被接到另一条日志上。
- 输入中每一段都有固定宽度或长度前缀，所以两组不同的 `(seq, prev, payload)` 不会产生相同的哈希输入。
- `encode_fields(&[&[u8]])` 提供无歧义的字段编码（每段为 u64 长度前缀加字节）。`["ab","c"]` 与 `["a","bc"]` 编码结果不同，测试已覆盖。
- 单条 payload 上限 `MAX_PAYLOAD_BYTES = 65536`，在追加和校验两侧都检查。

### 检查点

检查点 `Checkpoint { log_id, length, head, mac }` 覆盖前 `length` 条记录：

- `length` 同时也是下一条记录应有的 `seq`；`head` 是第 `length-1` 条记录的哈希（`length = 0` 时为创世哈希）。
- `mac = HMAC-SHA-256(key, "Northstar audit checkpoint v1\0" ‖ log_id ‖ length ‖ head)`。**额外绑定**：日志标识和长度都在 MAC 输入里，所以一个检查点无法被挪到另一条日志上，也无法把长度改成别的数。
- **密钥由锚（验证者）持有，写日志的一方不持有**。这是防止"日志写者同时伪造锚"的唯一手段。

锚 `Anchor { log_id, key, latest }` 保存它接受过的最新检查点：

- `advance(cp, records)`：只有当 cp 通过 MAC、属于本日志、与 records 的链对得上、不比已保存的更旧、并且 records 确实**扩展**了已保存的历史时，才接受；失败则锚不变。
- `verify(records)`：对照最新检查点校验。没有检查点时**失败关闭**（`MissingCheckpoint`）。
- `verify_with(records, cp)`：对照调用方给出的检查点校验，但 cp 必须通过 MAC，且不能比锚里已有的更旧（`StaleCheckpoint`）。

### 不变式

| 编号 | 不变式 | 违反时 |
| --- | --- | --- |
| I1 | 序号严格为 0,1,2,…：无缺口、无重复、无倒退 | `SequenceGap` / `SequenceDuplicate` / `SequenceRegression` |
| I2 | 第一条的 `prev` 等于本日志的创世哈希 | `GenesisMismatch` |
| I3 | 每条的 `prev` 等于上一条的哈希 | `ChainBroken { seq }` |
| I4 | 每条的 `hash` 等于按上式重算的哈希 | `RecordHashMismatch { seq }` |
| I5 | payload 不超过上限（追加与校验两侧） | `PayloadTooLarge` |
| I6 | 检查点 MAC 在锚密钥下有效 | `CheckpointUnauthenticated` |
| I7 | 检查点属于本日志 | `CheckpointForOtherLog` |
| I8 | 日志长度不小于检查点长度 | `Rollback { anchored, found }` |
| I9 | 日志在检查点长度处的哈希等于检查点的 head | `CheckpointMismatch { length }` |
| I10 | 锚必须有检查点才能校验 | `MissingCheckpoint` |
| I11 | 不接受比已保存更旧的检查点 | `StaleCheckpoint { latest, presented }` |
| I12 | 同长度不同 head，或新检查点不扩展已保存历史 | `ForkedCheckpoint { length }` |
| I13 | 追加失败或锚推进失败时，状态完全不变 | 所有错误路径都在修改前返回 |

### 失败语义

- **失败关闭**：任何一条不通过，整个操作被拒绝，不做部分接受。`AuditLog::open` 要么全部通过，要么拒绝整条日志。
- **每种拒绝都有独立的变体**，测试中断言的是精确变体，而不是"出错了"。
- **所有写操作先校验后修改**：`append`、`append_record`、`Anchor::advance` 都在改动状态之前返回错误；测试在每个拒绝之后检查日志的长度和头、以及锚的 `latest`。
- 有一处**不是**干净错误、而是 panic 的路径：如果 I8（回滚检查）被移除，`head_at` 会越界索引。在当前代码中它不会被绕过（回滚检查位于前面），但这是"失败关闭"依赖的顺序，而不是类型系统保证的。

### 威胁模型

| 威胁 | 本设计如何应对 | 对应测试 |
| --- | --- | --- |
| 篡改中间记录的内容 | 记录哈希不匹配 | `tampering_a_middle_payload_is_a_record_hash_mismatch` |
| 篡改中间记录的哈希字段 | 记录哈希不匹配 | `tampering_a_middle_stored_hash_is_a_record_hash_mismatch` |
| 篡改中间记录的 prev | 链断裂 | `tampering_a_middle_prev_link_is_a_chain_break` |
| 篡改后"修正"自身哈希 | 下一条的 prev 对不上 | `an_attacker_who_recomputes_one_hash_still_breaks_the_next_link` |
| 篡改后**整段重算哈希**（重写尾部） | 链本身**无法发现**；只有更早的检查点能发现 | `a_fully_rechained_rewrite_passes_the_chain_but_not_an_anchor` |
| 删除尾部（无检查点） | **无法发现**（见下面的限制） | `deleting_the_tail_without_a_checkpoint_is_not_detected` |
| 删除尾部（有检查点） | 回滚（`Rollback`） | `deleting_the_tail_with_a_checkpoint_is_a_rollback` |
| 截断后再追加新记录"补齐"长度 | 检查点的 head 对不上 | `a_rollback_cannot_be_repaired_by_appending_new_records` |
| 交换相邻记录 | 序号缺口 | `swapping_two_adjacent_records_is_a_sequence_gap` |
| 删除中间记录 | 序号缺口 | `deleting_a_middle_record_is_a_sequence_gap` |
| 重复记录 | 序号重复 | `duplicating_the_last_record_is_a_sequence_duplicate` |
| 重放旧记录或整段历史 | 序号倒退 | `replaying_an_earlier_record_at_the_tail_is_a_sequence_regression`、`replaying_the_whole_history_is_a_sequence_regression` |
| 从同一点分叉的两条历史 | 链本身都合法；被锚在**分叉之后**的检查点区分开 | `forking_two_histories_from_one_point_both_verify_as_chains`、`a_checkpoint_after_the_fork_point_accepts_only_one_history` |
| 同长度、不同 head 的分叉被锚 | 同长度冲突 | `a_second_history_cannot_be_anchored_at_the_same_length` |
| 不扩展已锚历史的分支被锚 | 前缀不一致 | `a_fork_that_does_not_extend_the_anchored_history_is_refused` |
| 错误的创世 / prev | 创世不匹配或链断裂 | `records_of_another_log_fail_at_the_genesis`、`a_wrong_prev_on_the_first_record_is_a_genesis_mismatch` |
| 伪造检查点 MAC | 拒绝 | `a_checkpoint_with_a_forged_mac_is_unauthenticated` |
| 用别的密钥签的检查点 | 拒绝 | `a_checkpoint_issued_under_another_key_is_unauthenticated` |
| 把另一条日志的检查点拿来用 | 拒绝 | `a_checkpoint_for_another_log_is_refused_even_when_authenticated` |
| 没有检查点时校验 | 失败关闭 | `verifying_with_no_checkpoint_fails_closed` |
| 用旧检查点"回放"回滚后的日志 | 陈旧检查点 | `verifying_against_a_stale_checkpoint_after_a_rollback_is_refused` |
| 锚被倒退 | 陈旧检查点被拒，锚保留新的 | `a_stale_checkpoint_is_refused_and_the_anchor_keeps_the_newer_one` |

### 检查点能证明什么、不能证明什么（不夸大）

**一条未锚定的截断前缀（只有链、没有检查点）能证明的**：这些保留下来的记录是**同一条链的连续前缀**，内容、顺序和序号都没有被改过，并且它们确实从该日志的创世开始。

**它不能证明的**：它**不能**证明"后面没有被删掉记录"。截断到第 3 条的前缀，与原本只有 3 条的日志，在链的意义上完全不可区分。也**不能**证明历史没有被从某一点整段重写：攻击者可以重算之后所有哈希，得到一条内部完全一致的新链。

**一个检查点（由锚持有密钥签发）能证明的**：在它的长度处，历史的 head 是那个哈希。因此：
- 删除到检查点长度以下 → 回滚被发现（`Rollback`）；
- 之后整段重写，只要改动发生在检查点长度之内 → 哈希不一致（`CheckpointMismatch`）；
- 分叉若发生在检查点**之后**，且两支都扩展了检查点，那么只能被**另一个更靠后**的、已被锚接受的检查点区分。

**一个检查点不能证明的**：
- **它不能证明检查点之后的内容**。检查点之后被追加或被改写的记录，不在它的覆盖范围内；要覆盖它们，需要更新的检查点。
- **分叉若发生在检查点长度之前或之内**：两支都被同一个检查点"接受"，检查点在这里无能为力（测试 `a_checkpoint_before_the_fork_point_accepts_both_histories` 固化了这一点）。只有在分叉之后的检查点存在时才能区分。
- **锚密钥泄漏或锚被攻破**：此时攻击者可以签发任意检查点。本设计假定密钥只在锚一侧。
- **锚自身的状态持久化、回滚保护**：`Anchor` 是内存对象。如果锚的 `latest` 被倒退（例如锚进程重启、从旧快照恢复），本模块**无法**检测。这必须由锚所在环境保证。
- **新鲜性（freshness）**：检查点证明的是"历史在某个长度时的样子"，不证明"现在是最新的那个长度"。没有更新的检查点，锚只能证明到它覆盖的长度。

### 限制

- **没有截断后的"最新性"证明。** 同上，锚只覆盖到它接受过的长度。
- **锚只在内存中。** 没有持久化、没有回滚保护。
- **只有一条日志对应一个锚。** 多日志、跨日志的一致性不在本轮范围。
- **payload 作为不透明字节。** 字段语义、类型校验由调用方负责；本模块只保证"这些字节按这个顺序被记录"。
- **没有时间戳。** 记录不含时间，因为时间是环境输入，必须由调用方注入后作为 payload 的一部分，本模块不读时钟。
- **没有并发控制。** `AuditLog` 与 `Anchor` 都要求单写者，由调用方同步。
- **溢出上限的 `Full` 分支没有测试。** `u64::MAX` 条记录在测试中不可达，因此 `Full` 只有代码路径、没有变异覆盖。
- **检查点 `length` 与 `seq` 的关系**：检查点的 `length` 是覆盖的记录数，同时等于下一条记录的 `seq`。这是本实现的约定，不是 `seq` 的最后一个值。

### 未验证的事项（Not verified）

- **没有跨进程、跨机器的验证**：只在单个进程的内存中验证。
- **没有与 host 任务 6 / 10 / 20 的持久化审计链互通**：两者的格式不同，本轮未做迁移或桥接，也未修改 host 中的任何代码。
- **没有对真实的锚持久化与回滚保护做测试**：锚的状态来自内存，测试直接操作它。
- **没有模糊测试或形式化证明**：正确性依赖 50 项确定性测试和 19 项变异。
- **没有性能测试**：验证是 O(n) 的全量重算，未做大日志的基准。
- **`Full` 分支未被测试**：见上面的限制。
- **rustfmt / clippy 未运行**：本环境没有 `rustfmt` 与 `cargo clippy`（`cargo fmt` 报 `no such command`），因此**不能声称格式或 lint 检查通过**。

### 测试：50 项，全部确定性

测试文件：[`core/tests/audit_log_fail_closed.rs`](core/tests/audit_log_fail_closed.rs)。密钥与 payload 都是常量，没有时钟、没有随机数、没有 sleep。每个拒绝都断言精确的 `LogError` 变体，并检查被拒操作之后的状态。

| 类别 | 项数 | 说明 |
| --- | --- | --- |
| 基线与规范化 | 5 | 空日志与普通日志校验；哈希绑定序号/prev/payload；字段编码无歧义；检查点随后续追加推进 |
| 中间记录篡改 | 4 | payload、哈希字段、prev 篡改；只重算一条哈希仍在下一条断链；整段重写能过链但被锚发现 |
| 截断（删尾） | 4 | 无检查点不可发现（固化限制）；有检查点回滚；差一条也回滚；截断到恰好锚长仍通过；截断后补齐仍被发现 |
| 重排与删中间 | 3 | 相邻交换、整体反转、删除中间记录，均为序号缺口 |
| 重复与重放 | 3 | 重复尾部记录为重复；重放旧记录与整段历史为倒退 |
| 分叉 | 5 | 两支都能过链；分叉前的检查点接受两支（固化限制）；分叉后的检查点只接受一支；同长度不同 head 不能被锚；不扩展已锚历史的分支被拒 |
| 创世与 prev | 3 | 另一日志的记录在创世处失败；首条 prev 错误；空日志首条链不上创世 |
| 追加时的序号与链 | 8 | 追加缺口、重复、倒退、错误 prev、错误哈希均被拒且日志不变；正确记录可追加；打开含缺口的存储日志则整条拒绝 |
| 检查点身份与新鲜性 | 11 | 伪造 MAC；别的密钥签发；别的日志；无检查点失败关闭；错误 head；比日志长的检查点为回滚；陈旧检查点被拒；回放陈旧检查点；只前进、幂等；失败推进不改变锚；只有记录扩展时才接受 |
| 载荷上限 | 3 | 追加超限被拒且不改变日志；存储中超限在校验时被拒；恰好上限的 payload 被接受 |

**实测**：`cargo test -p northstar-os-core --test audit_log_fail_closed --offline --locked -j 1` → **50 passed、0 failed、0 ignored**。

### 变异证据：每道闸门都有测试会红

对 `core/src/audit_log.rs` 中的 19 处判定逐一做变异（移除、旁路或改成常量），每次只改一处，再运行 `audit_log_fail_closed`：

| 变异 | 被改坏的判定 | 结果 | 被抓到的测试（示例） |
| --- | --- | --- | --- |
| M01 | 追加时的 payload 上限 | 49 通过 / **1 失败** | `an_oversized_payload_is_refused_on_append_and_the_log_is_unchanged` |
| M02 | `append_record` 的序号检查被旁路 | 47 / **3** | `appending_a_duplicate_sequence_is_refused` 等 |
| M03 | `append_record` 的 prev 检查被旁路 | 48 / **2** | `appending_a_record_with_a_wrong_prev_is_refused_and_the_log_is_unchanged` 等 |
| M04 | 记录哈希校验 | 47 / **3** | `tampering_a_middle_payload_is_a_record_hash_mismatch` 等 |
| M05 | 校验时的 payload 上限 | 49 / **1** | `an_oversized_stored_payload_is_refused_on_verification` |
| M06 | 序号单调性检查 | 40 / **10** | `appending_a_record_with_a_gap_is_refused_and_the_log_is_unchanged` 等 |
| M07 | 重复的分类 | 48 / **2** | `duplicating_the_last_record_is_a_sequence_duplicate` 等 |
| M08 | 创世的分类 | 47 / **3** | `a_wrong_prev_on_the_first_record_is_a_genesis_mismatch` 等 |
| M09 | prev 链接校验 | 44 / **6** | `a_wrong_prev_on_the_first_record_is_a_genesis_mismatch` 等 |
| M10 | 链固定到常量创世（不绑定日志标识） | 17 / **33** | 几乎全部（这一变异影响广，只能说明它被抓到） |
| M11 | 检查点 MAC 不强制 | 48 / **2** | `a_checkpoint_with_a_forged_mac_is_unauthenticated` 等 |
| M12 | 检查点的日志标识绑定 | 49 / **1** | `a_checkpoint_for_another_log_is_refused_even_when_authenticated` |
| M13 | 回滚（日志过短）拒绝 | 46 / **4** | `deleting_one_record_at_the_anchored_tail_is_a_rollback` 等（表现为越界 panic，不是干净拒绝，见限制） |
| M14 | 检查点 head 比较 | 45 / **5** | `a_checkpoint_after_the_fork_point_accepts_only_one_history` 等 |
| M15 | 无检查点时退化为仅校验链 | 49 / **1** | `verifying_with_no_checkpoint_fails_closed` |
| M16 | 陈旧检查点拒绝 | 48 / **2** | `a_stale_checkpoint_is_refused_and_the_anchor_keeps_the_newer_one` 等 |
| M17 | 同长度分叉拒绝 | 49 / **1** | `a_second_history_cannot_be_anchored_at_the_same_length` |
| M18 | 锚扩展的前缀一致性 | 49 / **1** | `a_fork_that_does_not_extend_the_anchored_history_is_refused` |
| M19 | 校验时链节点未推进 | 19 / **31** | 广泛影响（同上） |

19 项变异全部被至少一个测试抓到（**19 / 19**）。每次变异后，源文件都用 `sha256` 与变异前的副本比对，结果**按位还原**，`audit_log.rs` 的 SHA-256 在变异前后都是 `f179a522a989b49de9a57cb89560f5a5cf9219285cc1186b49c0388841f60731`。

### 全仓验收

- **`cargo test --workspace --offline --locked`**（与 Task 22 相同，附加 `-j 1` 与 `CARGO_TARGET_DIR=/var/tmp/nstar-target`，原因同任务 21、22）：**EXIT 0**，22 个测试二进制加 5 个 doc-test 段，**336 passed、0 failed、0 ignored**。与 Task 22 的基线 **286 passed** 相比，新增 **50** 项，其余数字完全不变。连续 **3 次**结果一致。
- `cargo check --workspace --all-targets --offline --locked -j 1`：**EXIT 0，零警告**。
- **格式与 lint 未通过、也未运行**：`cargo fmt` → `no such command`，`rustfmt` 不存在，`cargo clippy` 不可用。**不能声称格式或 lint 检查通过。**

### 文件清单

| 文件 | 说明 |
| --- | --- |
| `os/core/src/audit_log.rs` | 新增：记录格式、哈希、检查点、`AuditLog`、`Anchor`（约 435 行） |
| `os/core/src/lib.rs` | 新增一行 `pub mod audit_log;` |
| `os/core/Cargo.toml` | 新增依赖 `hmac = "0.12.1"`、`sha2 = "0.10.9"` |
| `os/Cargo.lock` | 仅 `northstar-os-core` 的依赖列表新增上面两项 |
| `os/core/tests/audit_log_fail_closed.rs` | 新增：50 项确定性负向测试（约 745 行） |
| `os/README.zh-CN.md` | 本节（任务 23） |
| `/home/user/task22/mutate23.py` 与 `mut23_*.log`、`mut23_results.json` | 变异脚本、逐项日志与汇总（复用任务 22 的工作目录） |
| `/home/user/task22/ws23_{1,2,3}.log`、`check23.log` | 全仓三次回归与 all-targets 检查日志 |

## OS 任务 24：PreToolUse 钩子的失败即拦截（fail-closed）闸门

实现位于 `core/src/hook_gate.rs`，测试位于 `core/tests/hook_gate_fail_closed.rs`（33 项，全部确定性）。仅离线运行，未提交、未推送、未合并。

### 威胁模型

- 被防护的对象：工具调用在执行前经过 PreToolUse 钩子。钩子可能崩溃（panic）、挂起、返回空内容、返回乱码、返回过期或被重放的裁决、返回不完整的证据，或与本次请求不匹配的绑定。
- 防护目标：上述任何一种故障都不能让工具执行。
- 不防护：恶意钩子。若钩子本身恶意，且能拿到本次请求的正确证据摘要，它可以伪造一个格式完全正确的 ALLOW。本闸门只防护“出错的钩子”，不防护“故意作恶的钩子”。这一点在下文“限制”中再次说明。

### 不变式

1. 唯一的 ALLOW 路径：钩子返回格式良好、新鲜、绑定本次请求（nonce、请求摘要、`request_at`）的 ALLOW 裁决，且裁决携带全部三类证据（Policy、Scope、Budget），每类证据摘要都与闸门自己计算的值相等。
2. 其他任何结果都是 BLOCK，并带有明确的 `BlockReason`。
3. BLOCK 绝不运行工具。`guard` 只在 `Decision::Allow` 时调用 `run`。
4. 钩子错误不会向上传播，也不会被默认成 ALLOW。模块内没有任何“默认值”会得出 ALLOW。
5. nonce 由种子和计数器经带域分隔的 SHA-256 派生，无随机性。nonce 在钩子运行前就已登记为已消费，因此同一裁决只能被接受一次。
6. 时间只来自注入的 `Clock`。新鲜度按“裁决被判定的时刻”计算，而不是按请求发出的时刻计算，所以钩子耗时不会让合法裁决被误判为过期。

### 失败语义

| 情形 | 结果 |
|---|---|
| 证据不完整（闸门侧） | `IncompleteEvidence`，钩子不运行 |
| 钩子 panic（通道断开） | `HookPanicked` |
| 超时 | `HookTimedOut` |
| 线程无法创建 | `HookUnavailable` |
| 空裁决 | `EmptyVerdict` |
| 截断、魔数错误、未知决定字节、ALLOW 带非零代码、证据种类未知或重复、证据数超限、尾随字节 | `Malformed(...)` |
| 请求摘要或 `request_at` 不匹配，或 nonce 不匹配且不在已消费集合中 | `BindingMismatch` |
| nonce 已在已消费集合中 | `Replayed` |
| 裁决时间晚于判定时刻 | `ClockSkew` |
| 裁决早于请求时间，或年龄超过 `max_age_millis` | `Stale` |
| 钩子自身返回 BLOCK | `HookBlocked { code }` |
| ALLOW 裁决缺少某类证据 | `IncompleteVerdictEvidence` |
| 证据摘要与闸门计算值不符 | `EvidenceMismatch` |
| 计数器溢出 | `Unavailable` |

### 限制

- 只防护出错的钩子。恶意钩子若持有正确的证据摘要，可以伪造裁决。要防住它，需要对裁决做签名，而本任务不做。
- 已消费集合在内存中，进程重启即清空。跨进程或跨重启的重放防护不在本任务范围内。
- 超时后钩子线程仍会在后台运行到结束，闸门只是不再等待它的结果。钩子若永不返回，会留下一个挂起的线程。
- 没有对裁决做密码学签名，绑定只靠摘要和 nonce 的相等比较。

### 未验证的事项（Not verified）

- 未运行 rustfmt（本机 `cargo fmt` 报 `error: no such command: 'fmt'`），因此不声称格式检查通过。
- 未运行 clippy（本机不可用）。
- 未做真实的钩子集成（没有接入任何真实的 Agent 运行时或工具调用路径）。
- 未在多线程高负载或真实挂起的外部进程下做压力测试；超时与断开的测试是在确定性的注入条件下完成的。

### 测试：33 项，全部确定性

`cargo test -p northstar-os-core --test hook_gate_fail_closed --offline --locked -j 1` 连续运行三次，结果均为 33 passed、0 failed、0 ignored（日志：`/home/user/task22/hook24_{1,2,3}.log`）。

覆盖内容：
- 故障注入：panic、超时、空裁决、乱码、线程创建失败、证据截断（逐字节截断的每一个前缀都被拒绝，且没有任何一个会被接受为 ALLOW）。
- 部分证据：闸门侧不完整、裁决侧缺失或重复、摘要不符。
- 重放：同一 nonce 的重放，以及把旧裁决拿到新请求上重放。
- 新鲜度：年龄恰好等于上限时仍有效、超过上限一纳秒即过期、未来时间为时钟偏差。
- 正向路径：完整证据的 ALLOW 确实放行，且工具确实执行了一次。
- 每个失败用例都断言精确的 `BlockReason`，并断言工具执行次数为 0。

### 变异证据：22 道闸门，逐一破坏，全部被测试捕获

脚本：`/home/user/task22/mutate24.py`；汇总：`/home/user/task22/mut24_results.json`；逐项日志：`/home/user/task22/mut24_G*.log`。

每个变异都是对 `hook_gate.rs` 的一处精确替换（替换前先断言匹配次数）。替换后运行闸门套件，结束后恢复源文件，并校验 SHA-256。

| 变异 | 失败测试数 |
|---|---|
| G01 空裁决检查移除 | 4 |
| G02 解码错误默认为 ALLOW | 9 |
| G03 panic（断开）改为 ALLOW | 2 |
| G04 超时改为 ALLOW | 1 |
| G05 线程创建失败改为 ALLOW | 1 |
| G06 nonce 绑定移除 | 4 |
| G07 请求摘要绑定移除 | 2 |
| G08 `request_at` 绑定移除 | 1 |
| G09 重放分类（已消费集合）移除 | 3 |
| G10 钩子运行前登记已消费移除 | 5 |
| G11 时钟偏差检查移除 | 1 |
| G12 过期上界移除 | 1 |
| G13 过期下界（早于请求）移除 | 1 |
| G14 新鲜度按请求时刻判定 | 1 |
| G15 钩子自身 BLOCK 改为 ALLOW | 2 |
| G16 裁决证据完整性检查跳过 | 1 |
| G17 证据摘要相等检查移除 | 1 |
| G18 闸门侧完整证据预检移除 | 1 |
| G19 BLOCK 时仍运行工具 | 4 |
| G20 ALLOW 带非零代码被接受 | 1 |
| G21 尾随字节被接受 | 1 |
| G22 魔数检查移除 | 27 |

结果：22/22 个变异均可编译且被检测到。恢复后的源文件 SHA-256 与变异前一致：`5d2db7bdc6633f1f433a739600b856449a08c92e395e0ab93aa00e5096155ab9`。

### 全仓验收

- `cargo test --workspace --offline --locked -j 1`（`CARGO_TARGET_DIR=/var/tmp/nstar-target`）连续三次：每次 369 passed、0 failed、0 ignored。相对任务 23 的基线 336 passed，新增 33 项，即 336 + 33 = 369。日志：`/home/user/task22/ws24_{1,2,3}.log`。
- `cargo check --workspace --all-targets --offline --locked -j 1`：退出码 0，零 warning（日志：`/home/user/task22/check24.log`）。

### 文件清单

| 文件 | 变更 |
|---|---|
| `os/core/src/hook_gate.rs` | 新增：闸门实现 |
| `os/core/src/lib.rs` | 新增一行 `pub mod hook_gate;` |
| `os/core/tests/hook_gate_fail_closed.rs` | 新增：33 项确定性故障注入测试 |
| `os/README.zh-CN.md` | 本节（任务 24） |
| `/home/user/task22/mutate24.py`、`mut24_*.log`、`mut24_results.json` | 变异脚本、逐项日志与汇总 |
| `/home/user/task22/hook24_{1,2,3}.log`、`ws24_{1,2,3}.log`、`check24.log` | 测试与检查日志 |

## OS 任务 25：审计日志尾部截断的锚定（anchoring）

任务 23 的哈希链只能证明记录彼此一致，不能证明尾部没有被删掉：删去末尾 N 条后，剩下的前缀仍是一条合法的链。任务 25 在 `core` 中补上锚定的持久化与分类，使截断可以被检测。实现位于 `core/src/audit_store.rs`，测试位于 `core/tests/audit_store_fail_closed.rs`（26 项，全部确定性）。仍然只用标准库加任务 23 已有的 `hmac`、`sha2`，本任务不新增任何依赖；无 `unsafe`，无 I/O，无时钟，无随机数。

### 设计

- **检查点（任务 23 已有）**：`Checkpoint { log_id, length, head, mac }`，`mac` 为锚持有的密钥对 `(log_id, length, head)` 的 HMAC-SHA256。写者不持有密钥，因此不能伪造检查点。
- **锚状态的持久化（新增）**：`snapshot(&anchor)` 把锚所接受的最新检查点编码为固定 110 字节：`NSAS1\0`（6）+ `log_id`（32）+ `length`（8，大端）+ `head`（32）+ `mac`（32）。锚没有检查点时返回 `None`，调用方不写任何东西。调用方负责把这些字节存在日志之外。
- **恢复（新增）**：`restore(log_id, key, stored, witness)`。这里的 `witness` 是调用方从写者够不到的地方得到的“该日志曾经达到的最小长度”。规则如下：
  - `stored = None` 且 `witness = 0`：全新日志，尚无检查点。
  - `stored = None` 且 `witness > 0`：状态被删除，拒绝（`StateMissing`）。
  - `stored = Some`：必须长度正确、魔数正确、通过 MAC 认证、属于本日志，且 `length >= witness`，否则依次拒绝。
- **单调序列**：检查点的 `length` 就是单调序列号。锚的 `advance` 已保证它不会倒退，因此不另加计数器。
- **关系分类（新增）**：`anchor.relation(records)` 返回 `Relation`，把日志与最新检查点的关系明确命名：
  - `NoCheckpoint`：锚尚无检查点。
  - `Exact { length }`：长度相等，头哈希相等。接受。
  - `Extends { anchored, found }`：日志更长，前缀一致，即正常增长。接受。
  - `Truncated { anchored, found }`：日志比检查点短，即截断或回滚。拒绝。
  - `Diverged { length }`：日志不短于检查点，但检查点长度处的哈希不同，即分叉或重写。拒绝。
  - 结构无效的链先报 `LogError`，不会被分类为上述关系。只有 `relation.accepted()` 为真时才可以放行。

### 威胁模型

攻击者可以：删除日志尾部；在检查点内或之后重写尾部并重新计算哈希；删除、截断、拼接或替换存储的锚状态；把日志和锚状态一起替换为较早的一对。

攻击者不能：在没有锚密钥的情况下伪造检查点。

假设：锚密钥对写者保密；外部 `witness` 持久且写者不可修改。两者不成立时，下表的结论不再成立。

### 现在可以检测的情况

| 情况 | 结果 |
|---|---|
| 删除尾部，使日志短于检查点 | `Truncated` / `Rollback` |
| 删除一条检查点末尾的记录 | `Truncated` |
| 截断后用不同记录补长，使其长于检查点 | `Diverged`（检查点长度处的哈希不同） |
| 在检查点内重写尾部并重新计算哈希 | `Diverged` |
| 日志比检查点长且前缀一致 | `Extends`，接受（正常增长） |
| 没有检查点 | `NoCheckpoint` / `MissingCheckpoint`，失败关闭 |
| 存储状态被删除，但外部 witness 表明日志曾被锚定 | `StateMissing` |
| 存储状态任一字节被翻转（魔数字节为 `BadMagic`，其余字节为 `CheckpointUnauthenticated`） | 拒绝，逐字节测试 |
| 存储状态被截断（任意长度）或尾随多余字节 | `Truncated` / `TooLong` |
| 状态由其他密钥认证，或属于其他日志 | `CheckpointUnauthenticated` / `CheckpointForOtherLog` |
| 旧的状态，其长度低于外部 witness | `BehindWitness`（回滚锚） |
| 用旧检查点恢复后尝试接受更旧的检查点 | `StaleCheckpoint`，锚不变 |

### 仍然不可证明的情况

- **没有外部 witness 时，锚和日志一起回滚为较早的一对，无法检测。** 攻击者保留长度 5 的日志与长度 5 的状态，两者都合法，都能通过 MAC。只用这一对恢复的验证者会把完整的长度 10 日志视为“正常增长”。测试 `a_rolled_back_anchor_and_log_pair_is_accepted_without_a_witness` 明确断言了这一接受，以记录该边界。要拒绝它，必须有 `witness`，而且 `witness` 要存放在写者无法修改的地方（例如远端只增不减的计数器，或只追加的外部记录）。
- **witness 本身若也在写者可写的地方，同样无法防回滚。** 这时 `BehindWitness` 也会被一起回滚。
- **最后一个检查点之后的尾部删除不会被检测。** 检测窗口由检查点频率决定。长于检查点的记录在下一次检查点之前，没有任何锚保护。
- **锚密钥泄露时，写者可以伪造检查点。** 密钥必须与写者分开保管。
- **删除状态且没有 witness 时，全新日志与被清空的日志无法区分。** 此时验证失败关闭（`MissingCheckpoint`），但无法判断是哪一种情形。
- **锚状态的存储与读取未接入宿主。** 本任务只提供字节级的编码与恢复，写盘、fsync、原子替换不在范围内。

### 限制

- 锚是内存中的对象，状态的持久化格式是字节，但写入位置由调用方决定。
- `witness` 由调用方提供，本模块不负责生成或保存它。
- 没有对日志内容做加密，只做完整性检测。

### 测试：26 项，全部确定性

`cargo test -p northstar-os-core --test audit_store_fail_closed --offline --locked -j 1`：26 passed、0 failed、0 ignored。覆盖：截断与增长的各种情形，关系与 `verify` 在长度 0 至 14 的所有前缀和扩展上一致，状态的逐字节翻转与逐长度截断，密钥与日志绑定，witness 的各个分支，以及回滚配对的分析。

### 变异证据：14 道闸门，逐一破坏，全部被测试捕获

脚本：`/home/user/task22/mutate25.py`；结果：`/home/user/task22/mut25_results.json`；逐项日志：`/home/user/task22/mut25_S*.log`。

| 变异 | 失败测试数 | 检出方式 |
|---|---|---|
| S01 状态长度下限检查移除 | 1 | 切片越界 panic |
| S02 尾随字节被接受 | 1 | 断言失败 |
| S03 魔数检查移除 | 1 | 断言失败 |
| S04 存储检查点未认证 | 2 | 断言失败 |
| S05 状态的 log_id 未绑定 | 1 | 断言失败 |
| S06 低于 witness 的状态被接受 | 2 | 断言失败 |
| S07 缺失状态且有 witness 被当作全新日志 | 1 | 断言失败 |
| S08 截断未分类 | 4 | 越界 panic（见下） |
| S09 分叉未分类 | 2 | 断言失败 |
| S10 增长不被接受 | 2 | 断言失败 |
| S11 截断被接受 | 2 | 断言失败 |
| S12 增长被报告为 `Exact` | 2 | 断言失败 |
| S13 witness 恒为 0 | 4 | 断言失败 |
| S14 结构错误被吞掉 | 1 | 断言失败 |

结果：14/14 个变异均可编译且被检测到。S01 与 S08 的检出来自越界 panic，而不是干净的拒绝：变异删除了边界检查，于是切片或索引越界。真实代码保留了这些检查，干净路径由其他测试覆盖。恢复后的源文件 SHA-256 与变异前一致：`da3e34445f268650f4301ab5042d03214167bc2271c1b74c75d017ff58339980`。

### 全仓验收

- `cargo test --workspace --offline --locked -j 1`（`CARGO_TARGET_DIR=/var/tmp/nstar-target`）连续三次：每次 395 passed、0 failed、0 ignored。相对基线 369，新增 26 项，即 369 + 26 = 395。日志：`/home/user/task22/ws25_{1,2,3}.log`。
- `cargo check --workspace --all-targets --offline --locked -j 1`：退出码 0，零 warning（日志：`/home/user/task22/check25.log`）。
- `cargo fmt --check`：**未运行**，本机 `cargo fmt` 报 `error: no such command: 'fmt'`，因此不声称格式检查通过。
- `cargo clippy`：**未运行**，本机 `cargo clippy` 报 `error: no such command: 'clippy'`。

### 文件清单

| 文件 | 变更 |
|---|---|
| `os/core/src/audit_store.rs` | 新增：198 行。状态编码、恢复、关系分类 |
| `os/core/tests/audit_store_fail_closed.rs` | 新增：419 行。26 项确定性测试 |
| `os/core/src/audit_log.rs` | 修改：435 → 450 行。仅把必要的辅助函数改为 `pub(crate)`，新增 `log_id_of`、`from_parts`，检查逻辑未改 |
| `os/core/src/lib.rs` | 新增一行 `pub mod audit_store;` |
| `os/README.zh-CN.md` | 本节（任务 25） |
| `/home/user/task22/mutate25.py` 与 `mut25_*` | 变异脚本、逐项日志与汇总 |
| `/home/user/task22/ws25_{1,2,3}.log`、`check25.log` | 全仓三次回归与 all-targets 检查日志 |

## OS 任务 26：fmt / clippy 全仓清理（零行为变化）

目标是把此前所有任务都未能运行的 `rustfmt` 与 `clippy` 跑通，并清掉全仓的格式与 lint 债。改动严格限于格式与等价改写，不改任何公开 API 签名、错误类型或测试断言的判定条件，不改 `Cargo.toml` 与 `Cargo.lock`，不 commit、不 push。

### 工具链与可用性

- 本机 `rustup` 不存在（`rustup: command not found`），因此无法执行 `rustup component add rustfmt clippy`。系统的 `rustc` 1.85.1（`4eb161250`，源码包构建）不带 `rustfmt`、`clippy`，`cargo fmt` / `cargo clippy` 都报 `no such command`。
- 替代方案：从官方发布站 `static.rust-lang.org` 下载 **1.85.1 同一提交（`4eb161250`）** 的组件，并逐个核对 SHA-256 与发布清单一致：`rustfmt`、`clippy`、`rustc`（仅取其 `librustc_driver` 与 `libLLVM` 运行库）、`rust-std`。它们放在 `/var/tmp/rust-tools` 与 `/var/tmp/rust-official`，不写入系统目录，也不进入工作区快照。
- 版本：`rustfmt 1.8.0-stable (4eb161250e 2025-03-15)`、`clippy 0.1.85 (4eb161250e 2025-03-15)`。
- 两类运行的工具链不同，需要分别说明：
  - `cargo fmt --check` 使用官方 `rustfmt`。
  - `cargo clippy` 使用官方 `rustc` + `rust-std` 构成的自洽 sysroot，并使用独立的 `CARGO_TARGET_DIR`。原因是系统 `rustc` 与官方 `clippy-driver` 的标准库 rlib 不兼容（E0514），而两者共享产物会互相污染。
  - `cargo test` 与 `cargo check` 仍使用系统 `rustc`，与任务 25 的基线完全相同。
- 环境注记：本机 `~/.config` 是一个普通文件而不是目录，rustfmt 会因读取 `~/.config/rustfmt/.rustfmt.toml` 而失败（`Not a directory`）。这里只为 rustfmt 的运行设置 `XDG_CONFIG_HOME=/var/tmp/emptycfg`（空目录），没有改动用户文件。

### `cargo fmt --all` 的改动规模

- 格式化本身：**24 个文件**，`+612 / -324` 行（在任何 lint 修复之前测得）。涉及 `core`、`host`、`isolation` 的源码与测试，包括早期任务的文件，因为 `--all` 覆盖全部成员。
- 改动只涉及空白、换行和括号位置。字符串字面量的内容未变，包括含 `\` 续行的字符串与 raw string，经逐行检查确认。
- 格式化之后 `cargo fmt --all -- --check` 退出码为 0，没有输出。

### clippy 警告总数与分类

`cargo clippy --workspace --all-targets`（未加 `-D`，并加 `--keep-going` 以覆盖所有 crate）的原始结果：**12 条 warning，1 条 deny 级 error**，合计 **13 个独立发现**。`core` 与 `host` 的 lib-test 目标会重复报告 lib 目标中的同一行，已去重。

| Lint | 数量 | 位置 | 处置 |
|---|---|---|---|
| `too_many_arguments` | 2 | `core/src/process_table.rs`（两个 `pub fn`） | **allow**（见下），公开 API |
| `needless_return` | 1 | `host/src/budget_host.rs` | 修：去掉 match 尾部的 `return` |
| `format_collect` | 2 | `host/tests/wasm_sandbox.rs`、`host/tests/local_bridge.rs` | 修：`collect::<Vec<_>>().concat()`，输出相同 |
| `wrong_self_convention` | 1 | `host/tests/local_bridge.rs`（`to_await`） | **allow**（见下） |
| `type_complexity` | 1 | `host/tests/audit_anchor_fail_closed.rs` | 修：引入 `type Seeded = ...` 别名 |
| `needless_range_loop` | 1 | `host/tests/audit_anchor_fail_closed.rs` | 修：`for &(start, end) in &bounds[..2]`，越界行为相同（短于 2 时仍 panic） |
| `bool_assert_comparison` | 3 | `scheduler/tests/priority.rs` ×2、`isolation/src/capability.rs` ×1 | 修：`assert_eq!(x, true)` → `assert!(x)`，`assert_eq!(x, false)` → `assert!(!x)` |
| `redundant_closure` | 1 | `core/tests/hook_gate_fail_closed.rs` | 修：`move \|r\| hook(r)` → `hook` |
| `absurd_extreme_comparisons`（**deny**） | 1 | `isolation/src/capability.rs`（`bounding <= u64::MAX`） | **allow**（见下） |

关于 `bool_assert_comparison` 的说明：三处改写前后求值的是同一个表达式，失败条件相同，只有失败时的输出格式不同（`assert_eq!` 打印左右值，`assert!` 打印表达式文本）。这是纯等价改写，不属于修改断言语义。

### allow 清单（逐条说明理由）

1. **`core/src/process_table.rs`：`spawn_budgeted_with_priority`**，`#[allow(clippy::too_many_arguments)]`（8/7）。这是公开 API 的参数列表，合并为结构体会改变签名，本次清理不允许这样做。
2. **`core/src/process_table.rs`：`spawn_budgeted_with_debt`**，`#[allow(clippy::too_many_arguments)]`（10/7）。理由同上。
3. **`host/tests/local_bridge.rs`：`to_await`**，`#[allow(clippy::wrong_self_convention)]`。这是测试驱动中的一个步骤名，表示“等待请求”。改名会波及多处调用，属于为了 lint 而做的无收益的改动，因此保留并允许。
4. **`isolation/src/capability.rs`：`the_state_of_the_calling_process_can_be_read` 测试函数**，`#[allow(clippy::absurd_extreme_comparisons)]`。这是 deny 级 lint。断言 `bounding <= u64::MAX` 对任何 `u64` 恒真，因此不可能失败。它的作用是记录掩码是一个普通机器字。删掉它会移除这项记录，所以保留该断言并允许该 lint。这是最有争议的一条：如果评审方要求删除，只需删掉这一行，测试结果不变。

allow 的总数为 **4 条**，覆盖 4 个发现；没有使用模块级或 crate 级的 allow。

### 验收：最终四条命令

所有命令都在 `os/` 下执行，`CARGO_TARGET_DIR` 为 `/var/tmp/nstar-target`（测试与 check），lint 使用独立的 `/var/tmp/nstar-target-lint`。

| 命令 | 工具链 | 结果 |
|---|---|---|
| `cargo fmt --all -- --check` | 官方 rustfmt 1.8.0 | 退出码 0，无输出（干净） |
| `cargo clippy --workspace --all-targets -- -D warnings` | 官方 rustc 1.85.1 + clippy 0.1.85 | 退出码 0，**0 条 warning / 0 条 error** |
| `cargo test --workspace --offline --locked -j 1`（三次） | 系统 rustc 1.85.1 | 每次 **395 passed、0 failed、0 ignored**，与任务 25 相同 |
| `cargo check --workspace --all-targets --offline --locked -j 1` | 系统 rustc 1.85.1 | 退出码 0，**0 条 warning / 0 条 error** |

计数说明：测试数仍为 395，没有增加或减少测试函数。`assert_eq!(bool)` 的改写和 `hook` 的闭包替换都保持了测试函数本身不变。

### 文件改动

- 相对任务 25 结束时的快照，共 **29 个文件，+634 / -331 行**（`diff -ru`，已排除 `target/`）。
- 其中 24 个来自格式化，另外 5 个只因 lint 修复而改动：`core/src/process_table.rs`、`host/src/budget_host.rs`、`host/tests/local_bridge.rs`、`host/tests/wasm_sandbox.rs`、`scheduler/tests/priority.rs`。
- 未改动：`Cargo.toml`、`Cargo.lock`、`core/Cargo.toml`，以及所有其他 crate 的清单文件。
- 快照位置：`/var/tmp/pre26/os_pre26.tar`（改动前）、`/home/user/task22/pre26.sha256`（文件清单与哈希）。
- 日志：`/var/tmp/clippy26_raw.txt`（未加 `-D` 的原始结果）、`/var/tmp/clippy26_D.txt`（`-D` 结果）、`/var/tmp/ws26_{1,2,3}.log`、`/var/tmp/check26.log`。

### 未验证的事项（Not verified）

- 没有使用 `rustup` 安装组件；工具来自官方发布站，经 SHA-256 核对，但不是通过 `rustup` 安装的。
- `cargo test` 与 `cargo check` 使用系统 `rustc`，而 `cargo clippy` 与 `cargo fmt` 使用官方发布版本。两者同为 1.85.1 `4eb161250`，但不是同一个二进制。
- 格式化等价性的证据是 `diff` 检查（字符串内容不变）加上 395 项测试，没有做 AST 级的逐条比对。
- 没有运行 `cargo test --release`。`cargo test --workspace` 已包含的 host 测试按其原有条件执行，本次没有增加任何特权或内核环境测试。

## OS 任务 27：审计锚点的崩溃恢复（audit_store）

目标是验证审计锚点状态（`audit_store`）在崩溃后的重启路径：部分写入、尾部截断、回滚，以及损坏状态下的重启，都必须失败即关闭（fail-closed），并且拒绝之后不能继续追加。这一任务只新增测试，不改动任何生产代码。

### 重启读取的三类持久输入

重启时宿主只能读到三样东西：

1. 记录列表（日志写入者留下的结果，可能被截断或改写）；
2. 锚点状态字节（110 字节，由 `snapshot` 写出，可能被部分写入或删除）；
3. 外部见证值（witness，宿主记录的“日志曾经达到的长度”）。

重启路径是：`restore(log_id, key, stored, witness)` → `anchor.relation(records)` 或 `anchor.verify(records)`。只有两者都通过，才允许追加。

### 威胁模型

- 崩溃造成的部分写入：状态文件被截断，或末尾残留多余字节。
- 尾部截断：记录列表比锚点短，例如最后几条没有落盘。
- 回滚：状态文件被换成一个较旧但仍然合法的版本，记录列表也可能一起回滚。
- 删除：状态文件丢失，但宿主记得日志曾经被锚定。
- 损坏：状态字节被翻转，或被另一个日志、另一把密钥签名的状态替换。
- 重写：攻击者重新计算尾部哈希，使链自身一致（careful attacker）。

### 不变式

- I1：任何长度不等于 110 字节的状态，都不会被恢复为锚点（`Truncated` 或 `TooLong`）。
- I2：状态魔数错误或 MAC 不通过，恢复失败，不会产生可用锚点。
- I3：有见证值却没有状态，视为删除，拒绝（`StateMissing`），不视为全新日志。
- I4：状态长度低于见证值，视为回滚（`BehindWitness`）。
- I5：记录比锚点短，`relation` 给出 `Truncated`，`verify` 给出 `Rollback`，不接受。
- I6：记录被重新链接后，锚点在同一长度处给出 `Diverged`，不接受。
- I7：每一次被拒绝的恢复或校验，都不改变输入的记录和状态字节。
- I8：`advance` 对“比日志更新的检查点”失败，锚点保持原状态。

### 失败语义

每一种拒绝都有精确的变体（`CorruptKind::Truncated`、`CorruptKind::TooLong`、`CorruptKind::BadMagic`、`StoreError::StateMissing`、`StoreError::BehindWitness`、`StoreError::Log(_)`、`LogError::Rollback`、`Relation::Diverged`）。没有任何路径会把错误默认为接受。

### 测试清单（19 项，全部确定性）

- 部分写入（5）：状态在每个长度 0..110 处被截断；尾部多余字节 1..16；有见证值时状态为空；状态被删除；无检查点且无见证的全新日志。
- 尾部截断与新增（4）：截断到 0..10 的每个长度；校验门拒绝每个截断并保持记录不变；比日志新的检查点被拒绝且锚点不变；比检查点长的日志作为正常增长被接受。
- 回滚（5）：较旧状态对照见证值被拒绝（长度 1..9 各一次）；日志与状态一起回滚被见证值拒绝；无外部见证的一致旧版本被接受（**已记录的限制**，见下）；另一日志的状态被拒绝；另一把密钥签名的状态被拒绝。
- 重写（1）：重新链接的尾部在同一长度处被识别为 `Diverged`。
- 重启恢复（4）：对状态的每个字节翻转都使恢复失败（前 6 字节为 `BadMagic`，其余为 `CheckpointUnauthenticated`）；损坏状态的重启在追加之前即失败；截断日志即使链本身有效，也在追加前被锚点校验拒绝；健康的四轮重启循环能够追加并保持见证值同步。

### 限制（必须明确）

- **无外部见证时，一致的旧版本无法被检测。** 日志与状态一起回滚到一个曾经合法的历史，且没有见证值，那么两者在内部看起来与真实历史无法区分。`a_consistent_older_pair_with_no_external_witness_is_accepted_documented_limit` 直接断言这一接受结果，不把它当作已检测的情形。检测需要一个写入者无法回滚的外部见证。
- `AuditLog::open` 接受任何有效链，包括被截断的链。因此“拒绝追加”依赖锚点校验这一步，而不是 `open` 本身。测试 `a_truncated_log_with_a_valid_state_is_refused_before_an_append` 验证了这一依赖。
- 本模块不负责持久化。状态文件由调用方写入，其原子性（写临时文件再重命名）不在本次测试范围内。
- 见证值必须来自写入者无法修改的地方，否则它不能证明任何事情。

### 变异验证（mutation evidence）

对 `core/src/audit_store.rs` 做了三处单点变异，每次运行该套件，并在结束后用 SHA-256 确认源码已逐字节恢复：

| 变异 | 位置 | 被杀死的测试 |
|---|---|---|
| M1 去掉见证值检查 | `restore`，`cp.length < witness` | `an_older_state_against_the_recorded_witness_is_refused_as_behind`、`rolling_back_the_log_and_the_state_together_is_refused_by_the_witness` |
| M2 去掉多余字节检查 | `decode`，`bytes.len() > STATE_LEN` | `a_state_with_trailing_bytes_from_an_overlapping_write_is_refused` |
| M3 去掉截断检查 | `relation`，`found < latest.length` | `truncating_the_tail_to_every_shorter_length_is_detected_on_restart` |

三处变异都被杀死。恢复后 `audit_store.rs` 的 SHA-256 为 `da3e34445f268650f4301ab5042d03214167bc2271c1b74c75d017ff58339980`，与变异前一致，`cmp` 逐字节相同。

### 验收结果

- 新套件 `audit_store_crash_recovery`：19 通过、0 失败、0 忽略。
- 全工作区 `cargo test --workspace --offline --locked -j 1` 三次：每次 **414 通过、0 失败、0 忽略**（395 + 19）。日志：`/var/tmp/ws27_{1,2,3}.log`。
- `cargo check --workspace --all-targets --offline --locked -j 1`：退出码 0，0 条 warning，0 条 error。日志：`/var/tmp/check27.log`。
- `cargo fmt --all -- --check`：本次新增的测试文件先有 2 处格式差异，已由 `cargo fmt --all` 修正，之后检查退出码 0。其他文件未被改动。
- `cargo clippy --workspace --all-targets -- -D warnings`（官方 clippy 0.1.85，经 `official-env.sh`）：退出码 0，0 条发现。日志：`/var/tmp/t27_clippy.txt`。

### 文件改动

- 新增 `core/tests/audit_store_crash_recovery.rs`：407 行，19 个测试。
- 修改 `os/README.zh-CN.md`：追加本节。
- `core/src/audit_store.rs` 在变异后已恢复，与变异前逐字节相同，未计入改动。
- 未修改：`Cargo.toml`、`Cargo.lock`、`core/Cargo.toml`，以及所有生产源码。

### 未验证的事项（Not verified）

- 没有运行每个套件单独的 ×3 确定性检查（这一项与任务 24、25 的待办相同，见下方说明）。
- 没有对宿主层 `audit_chain` 的崩溃恢复做测试。之前在 `host/tests/` 下写的一个宿主层文件已被删除，本任务不恢复它。
- 没有模拟真实的断电或进程崩溃（只模拟了这些崩溃所产生的字节状态）。
- 没有 `cargo test --release`。

## OS 任务 28：租约过期的写入栅栏（lease-expiry fencing）

目标是让过期或已被重新分配的工作者，在**写入边界**被拒绝，而不只是在领取租约时检查。`core/src/lease_fence.rs` 中的 `FencedResource` 是一个单资源的栅栏：每次授予都带一个严格递增的栅栏令牌（fence token），写入必须在写入时再次通过所有检查。

### 设计

- `acquire(holder, ttl)`：当前租约未过期时拒绝（`Held`），即使是同一持有者也不能自行重新授予。过期后，新授予的令牌严格大于之前所有令牌，令牌不会回退。
- `write(&lease, payload)`：栅栏。按下列顺序检查，**全部通过后才改变状态**：
  1. 时钟读数不早于已接受的最后读数（`ClockRegressed`）；
  2. 令牌确实已授予过（`Unissued`）；
  3. 令牌不是被更新授予取代的旧令牌（`Superseded`）；
  4. 租约与授予时完全一致，包括持有者和截止时间（`Forged`）；
  5. 尚未到达截止时间，以资源自身的时钟为准（`Expired`）。
- 时间只来自注入的 `Clock`（复用 `revocation::Clock`），不读取墙钟。写入者自己对时间的看法不参与判定。

### 威胁模型

- 过期持有者继续写入（包括在截止时间恰好那一毫秒）。
- 重新分配后，旧持有者与新持有者竞争写入。
- 重放捕获到的旧租约（重放，回滚到旧令牌）。
- 伪造：令牌高于已授予的最大值；令牌正确但持有者或截止时间被改写（包括试图延长自己的截止时间）。
- 时钟漂移：资源时钟的前跳、后跳，以及写入者持有一份“看起来仍有效”的旧副本。

### 不变式

- I1：只有携带当前授予、并且在截止时间之前的写入会被接受。
- I2：被接受的写入令牌永不递减。
- I3：任何被拒绝的授予或写入，都不改变 `current()` 与 `accepted()`。
- I4：资源时钟后退不会复活或缩短已过期的租约。
- I5：授予的令牌严格递增，过期后再授予也不复用旧令牌。

### 失败语义

每种拒绝都有精确的变体，没有任何路径默认接受。时间与令牌的溢出（`Overflow`）和零长度租约（`ZeroTtl`）同样被拒绝。

### 测试清单（25 项，全部确定性）

- 过期持有者写入（5）：截止时间内写入被接受；恰好在截止时间写入被拒绝；过期后长时间反复写入全部被拒绝；过期持有者不能靠写入延长自己的租约；过期后只能通过新令牌重新授予。
- 重新分配的竞争（4）：重新分配后旧持有者得到 `Superseded` 而不是 `Expired`（检查顺序）；活跃租约期间不能授予他人；同一持有者不能重新授予自己；新持有者写入后，旧持有者被拒绝。
- 令牌重放与回滚（8）：重新分配后重放旧令牌被拒绝；过期后重放捕获的租约被拒绝；令牌在每次重新授予时严格递增；高于最大授予的伪造令牌被拒绝（`Unissued`）；授予前的写入被拒绝；低于当前令牌的回滚被拒绝；伪造持有者被拒绝；伪造截止时间（包括在过期前延长）被拒绝。
- 时钟漂移（7）：持有“看起来仍有效”副本的写入者在资源时钟越过截止时间后被拒绝；无重新分配的前跳使租约过期；后跳被拒绝且不复活租约；后跳期间不能开启第二次授予；截止时间边界精确（截止前一毫秒接受，截止时拒绝）；零长度租约被拒绝；溢出被拒绝。
- 穷举交错（1）：两个持有者、写入与时钟推进的所有 5⁶ = 15625 种顺序，每一步检查 I1 与 I2。该测试断言至少产生一次被接受的写入，以证明枚举不是空转。

### 变异验证（mutation evidence）

对 `core/src/lease_fence.rs` 逐个去掉一道栅栏检查，每次运行套件，并在结束后用 SHA-256 确认源码逐字节恢复。

| 变异 | 去掉的检查 | 被杀死的测试数 | 代表性的被杀死测试 |
|---|---|---|---|
| M1 | 旧令牌检查（`Superseded`） | 5 | `a_reassigned_holder_is_refused_superseded_not_merely_expired` |
| M2 | 截止时间检查（`Expired`） | 9 | `a_write_at_the_exact_deadline_is_refused_as_expired` |
| M3 | 未授予令牌检查（`Unissued`） | 1 | `a_forged_token_above_the_highest_grant_is_refused_as_unissued` |
| M4 | 伪造检查（`Forged`） | 3 | `a_forged_holder_with_the_current_token_is_refused` |
| M5 | 时钟后退检查（`ClockRegressed`） | 2 | `a_backward_clock_step_is_refused_and_does_not_revive_or_shorten_a_lease` |
| M6 | 授予时的持有检查（`Held`） | 3 | `a_grant_is_refused_while_another_holders_lease_is_unexpired` |

六处变异全部被杀死。恢复后 `lease_fence.rs` 的 SHA-256 为 `fd3cb94930342527607a182943382465bac043aae2202e88fe0a68c5a06e8e68`，与变异前一致。

### 验收结果

- 新套件 `lease_fence_fail_closed`：25 通过、0 失败、0 忽略。
- 全工作区 `cargo test --workspace --offline --locked -j 1`：三次，每次 **439 通过、0 失败、0 忽略**（414 + 25）。
- `cargo check --workspace --all-targets --offline --locked -j 1`：退出码 0，0 条 warning，0 条 error。
- `cargo fmt --all -- --check`：退出码 0。新测试文件在首次检查时有 6 处格式差异，已由 `cargo fmt --all` 修正。
- `cargo clippy --workspace --all-targets -- -D warnings`（官方 clippy 0.1.85，经 `official-env.sh`）：退出码 0，0 条发现。

### 文件改动

- 新增 `core/src/lease_fence.rs`。
- 修改 `core/src/lib.rs`：增加一行 `pub mod lease_fence;`。
- 新增 `core/tests/lease_fence_fail_closed.rs`。
- 修改 `os/README.zh-CN.md`：追加本节。
- 未修改：`Cargo.toml`、`Cargo.lock`、`core/Cargo.toml`，以及其他生产源码。

### 限制（必须明确）

- **栅栏状态只在内存中。** 进程重启后 `issued` 归零，之后的授予会重新产生已经用过的令牌，旧持有者的令牌可能再次有效。要让它成立，必须持久化 `issued` 与当前授予，并且以原子方式写入。本次实现没有做持久化，也没有测试重启。
- **栅栏只在本进程的 `FencedResource` 内生效。** 真正的共享资源（数据库、文件、外部服务）必须自己检查令牌，否则绕过 `write` 的写入仍然可以成功。本次没有接入任何外部资源。
- **时钟模型是单一时钟。** 时间只来自资源的注入时钟。没有建模两个节点各自时钟的偏差。“时钟漂移”测试模拟的是资源时钟的跳变，以及写入者持有旧副本。
- 穷举测试覆盖两个持有者、长度为 6 的序列，不证明更多持有者或更长序列下的性质。

### 未验证的事项（Not verified）

- 没有持久化与重启的测试。
- 没有跨进程或多线程的竞争测试。本实现是单线程的确定性模型。`FencedResource` 内部没有并发控制；跨线程共享时必须由调用方加锁，本次没有测试这种加锁方式。
- 没有接入任何真实的外部资源或网络服务。

## OS 任务 29：跨重启的持久栅栏令牌（关闭任务 28 的限制）

任务 28 的栅栏状态只在内存中。进程重启后，已经发出的令牌会被重新发出，重启前的过期工作者仍可能在重启后写入。任务 29 把栅栏的持久部分写入磁盘，并保证：重启后不会重发已经发出的令牌，损坏或缺失的状态一律拒绝，持久化失败时拒绝发放与写入。

### 设计

- `core/src/lease_fence.rs`：新增 `FenceState`（已发令牌的最大值、当前授予、最后接受的时钟读数）与 `FenceJournal` trait。`FencedResource` 的每一次状态改变，都先经过 `commit`：先 `persist`，成功后才在内存中生效。没有挂接 journal 时，行为与任务 28 完全相同。新增 `FencedResource::restore`，从持久状态重建资源，并检查不变式（有授予当且仅当已发令牌数大于零，且授予的令牌等于已发最大值）。
- `core/src/fence_journal.rs`（新增）：`FileJournal` 与 `open`。状态是一个 79 字节的定长记录：魔数 `NSFT1\0`、已发令牌、时钟高水位、授予标志、持有者、令牌、截止时间，以及 SHA-256 校验和。每次持久化都是：写临时文件 → `fsync` 文件 → `rename` 覆盖 → `fsync` 目录。读者只会看到旧状态或新状态，不会看到混合状态。
- `open(dir, clock, Expect)`：`Expect::Existing` 要求状态文件存在，缺失则拒绝；`Expect::Fresh` 允许缺失（此时写入零状态并立即持久化），但如果状态存在，**一律加载，绝不重置**。

### 顺序证明：持久化先于交付

- 令牌只有在 `persist` 成功、`commit` 完成之后才作为 `Lease` 返回。`acquire` 中 `commit` 在 `Ok(lease)` 之前执行。
- 崩溃窗口一：持久化写入后、交付前崩溃。令牌已在磁盘上，但从未交付。重启后该令牌被跳过，下一个授予是 `t+1`。测试 `a_token_persisted_then_failed_is_skipped_after_reopen` 证明了这一点。
- 崩溃窗口二：持久化写入前失败。磁盘和内存都没有该令牌，也从未交付，因此重启后可以重新发出它。测试 `after_a_persist_that_failed_before_writing_a_reopen_reissues_the_token` 证明了这一点。这是允许的。
- 穷举的混合运行（健康操作与各种失败穿插）中，测试 `every_handed_out_token_was_persisted_first_across_a_mixed_run` 对每一次交付检查：事件日志中该令牌的成功持久化必须先于交付。
- 因为持久化失败会使资源中毒，内存中的状态永远不会领先于磁盘。

### 威胁模型

- 重启后，重启前已经过期或被取代的令牌仍然必须被拒绝（`Superseded`、`Expired`）。
- 状态文件被截断、单字节翻转、非规范化、或不变式被破坏：必须拒绝，且不改写文件。
- 状态文件缺失：在预期存在状态时必须拒绝，而不是当作零状态。
- 持久化失败（写入前或写入后报告失败）：拒绝发放与写入，资源中毒，直到重新打开。
- 并发发放：同一轮的所有线程都看到相同的时钟，结果与线程调度无关。

### 不变式

- I1：令牌在持久化成功之前不会交付；内存状态不会领先于磁盘。
- I2：重启后的令牌严格大于重启前交付过的所有令牌。
- I3：持久化失败后，资源拒绝所有操作（`Poisoned`），直到重新打开。
- I4：被拒绝的打开、加载或写入，不改写状态文件。
- I5：状态的不变式在加载时检查，违反则以 `InvalidState` 拒绝。

### 失败语义

每种拒绝都有精确的变体：`OpenError::Corrupt(Truncated | TooLong | BadMagic | BadChecksum | NonCanonical)`、`OpenError::StateMissing`、`OpenError::Fence(InvalidState)`、`OpenError::Io`、`FenceError::Persist`、`FenceError::Poisoned`。没有任何路径会默认为零或接受。

### 测试清单（22 项，全部确定性）

- 重启与过期写入者（7）：重启前的过期写入者在重启后被 `Superseded` 拒绝；多次重启令牌从不重复；活跃授予在重启后仍可写入，并保持 `Held`；重启不重置时钟高水位（`ClockRegressed`）；过期前的授予在重启后仍过期；重启前被取代的令牌在重启后仍被取代；`Fresh` 打开已有状态时加载而不是重置。
- 损坏与缺失（7）：每个截断长度（0..79）以及多出 1 字节，对两种 `Expect` 均被拒绝且文件不被改写；每个字节翻转被分类为 `BadMagic`（前 6 字节）或 `BadChecksum`；缺失且预期存在则拒绝；`Fresh` 缺失时从零开始并立即持久化；校验和正确但违反不变式的记录被拒绝（`InvalidState`）；非规范化记录与未知标志被拒绝；崩溃遗留的临时文件被忽略。
- 持久化失败与崩溃窗口（6）：获取时持久化失败，不交付任何东西，内存状态不变，资源中毒；写入时持久化失败，不接受载荷，资源中毒；中毒后即使时间推进也拒绝一切；写入前失败后重开会重发令牌（允许）；写入后报告失败的令牌被跳过；穷举的混合运行证明每次交付都先于持久化。
- 并发（2）：八个线程、五轮：每轮恰好一个授予，令牌为 1..=5，重启后继续递增；多个写入者竞争时，只有持有当前授予的写入被接受。

### 变异验证（mutation evidence）

每次只对一处做变异，运行套件，然后用 SHA-256 确认源码逐字节恢复。

| 变异 | 位置 | 被杀死的测试数 | 代表性的被杀死测试 |
|---|---|---|---|
| P1 忽略持久化错误 | `commit`，`persist` 的错误被吞掉 | 6 | `a_failed_persist_on_acquire_hands_out_nothing_and_poisons_the_resource` |
| P2 完全不持久化 | `commit`，跳过 `persist` | 14 | `a_pre_restart_stale_writer_is_superseded_after_the_restart` |
| P3 先改内存后持久化 | `commit`，顺序颠倒 | 1 | `a_failed_persist_on_acquire_hands_out_nothing_and_poisons_the_resource` |
| P4 去掉中毒 | `commit`，失败后不设置 `poisoned` | 3 | `a_poisoned_resource_refuses_everything_even_after_time_passes` |
| C1 去掉校验和检查 | `decode` | 1 | `every_single_byte_flip_is_refused_and_the_magic_flips_are_classified_separately` |
| C2 缺失当作零状态 | `open`，`Existing` 缺失时不拒绝 | 2 | `a_missing_state_is_refused_when_one_is_expected` |
| C3 `Fresh` 重置已有状态 | `open`，忽略文件内容 | 3 | `fresh_open_over_an_existing_state_loads_it_and_never_resets` |
| C4 去掉截断检查 | `decode` | 1 | `every_truncation_of_the_state_is_refused_for_both_expectations_and_not_rewritten` |
| C5 去掉非规范化检查 | `decode` | 1 | `a_non_canonical_record_is_refused_even_with_a_valid_checksum` |

九处变异全部被杀死。恢复后 `lease_fence.rs` 的 SHA-256 为 `975ed968255655cb3033c1c552d9a8ec54e3ffc6de1d245168eba92cf5916df8`，`fence_journal.rs` 为 `dbfe6fc39e4d24242e2a60a0dec4391217c6d6ed71638003f5dc832d43ad1ed3`，与变异前一致。

### 验收结果

- 新套件 `fence_persistence_fail_closed`：22 通过、0 失败、0 忽略。
- 任务 28 套件 `lease_fence_fail_closed`：25 通过（改动后重新运行）。
- 全工作区 `cargo test --workspace --offline --locked -j 1`：三次，每次 **461 通过、0 失败、0 忽略**（439 + 22）。
- `cargo check --workspace --all-targets --offline --locked -j 1`：退出码 0，0 条 warning，0 条 error。
- `cargo fmt --all -- --check`：退出码 0。新测试文件在首次检查时有 6 处格式差异，已由 `cargo fmt --all` 修正；源码未改动。
- `cargo clippy --workspace --all-targets -- -D warnings`（官方 clippy 0.1.85，经 `official-env.sh`）：退出码 0，0 条发现。

### 文件改动

- 新增 `core/src/fence_journal.rs`：222 行。
- 新增 `core/tests/fence_persistence_fail_closed.rs`：666 行，22 个测试。
- 修改 `core/src/lease_fence.rs`：相对任务 28 的版本，新增 99 行、删除 4 行（journal 挂钩、`restore`、`state`、`commit`、中毒检查与三个新错误变体）。无 journal 时行为不变。
- 修改 `core/src/lib.rs`：增加一行 `pub mod fence_journal;`。
- 修改 `os/README.zh-CN.md`：追加本节。
- 未修改：`Cargo.toml`、`Cargo.lock`、`core/Cargo.toml`，以及其他生产源码。

### 限制（必须明确）

- **校验和不是认证。** SHA-256 只能发现意外损坏或简单篡改。能写入目录的攻击者可以重新计算校验和。真正的防篡改需要密钥（HMAC）或外部见证，本次未实现。
- **整个目录被删除后用 `Fresh` 打开，令牌会重置。** 调用方必须知道状态应当存在（使用 `Existing`），或者由外部记录已发的最大令牌。`Fresh` 只能防止“覆盖已有状态”，不能防止“整个目录被换成空目录”。
- **回滚到旧的有效状态无法检测。** 把状态文件替换为更早的、校验和正确的副本，令牌会被重新发出。这需要写入者无法回滚的外部见证。
- **没有跨进程的互斥。** 同一目录同时被两个进程打开，两者都会独立发出令牌，可能重复。本次只保证单进程内（通过 `Mutex` 串行化）和单写入者。需要文件锁或单写入者约定。
- **持久化后跳过的令牌会在磁盘上留下一个活跃的孤儿授予。** 重启后在该授予到期之前，新的授予会被 `Held` 拒绝。这是为了安全付出的可用性代价。
- **`fsync` 的正确性没有被测试。** 测试通过注入的失败模拟崩溃窗口，没有模拟断电，也没有在系统调用层面做故障注入。
- **只持久化栅栏状态，不持久化已接受的载荷。** `accepted()` 列表在重启后为空。调用方若需要载荷持久化，必须另行实现。
- 没有测试非 Linux 平台、NFS 或其他网络文件系统的语义。

### 未验证的事项（Not verified）

- 真实的断电或内核崩溃。
- 多进程同时打开同一目录。
- 文件权限与目录权限的加固（目录与文件使用默认权限创建）。
- `Expect::Existing` 之外的任何“预期状态”判断方式，除了文件是否存在。

## OS 任务 30：外部见证与反回滚栅栏（离线模型，MODEL_PASS / EXTERNAL_WITNESS_BLOCKED）

**状态标签：`MODEL_PASS / EXTERNAL_WITNESS_BLOCKED`。** 本任务只完成了离线的协议模型。见证方是内存中的对象，它位于本地回滚域之外只是在模型层面的假设。真正的外部见证（独立的远端服务、硬件计数器或另一台主机）在离线环境中不可用，因此没有声称已经达到外部保证。本模块没有接入宿主、调度器或 RCP 的授权路径。

### 设计

- **`core/src/external_witness.rs`**：见证方为每个 `authority_domain` 保存一个头记录，包含 `authority_generation`、`owner_instance_id`、`monotonic_revision`、`state_commitment`、`previous_commitment`。收据使用见证方持有的密钥做 HMAC-SHA256 认证。
- **原子 CAS**：`append(domain, expected_revision, owner)` 只有在当前修订号等于 `expected_revision` 时才成功。两个竞争者读取了同一个修订号，只有一个能赢，因此同一代最多只有一个所有者。
- **本地是缓存**：本地只保存见证方确认过的收据。授权（`authorize`）和写边界（`verify_token`、`begin_effect`）每次都要求收据与见证方的当前头完全相等。
- **本地记录用 SHA-256 封装**：这只能检测损坏，不能防伪造。伪造靠收据的 MAC，以及检查 `instance`、`owner`、`domain`。
- **认领的先后顺序**：先持久化意图（intent），再请求见证方，再提交本地。崩溃后，意图能解释见证方已经前进的状态。恢复时只能对账（`reconcile`），不能盲目重试认领。
- **效果账本**：`begin_effect` 在外部效果之前写入账本。重启后，任何处于在途状态的效果都会被标记为 `Unknown`，永远不会自动重发，也不能被标为完成。

### must-pass 反例（均在 `core/tests/witness_anti_rollback.rs` 中）

| 场景 | 结果 |
|---|---|
| 正常重启，代数不回退 | 通过（代数保持为 1） |
| 恢复旧的状态文件，旧授权被拒 | 通过（`Superseded`） |
| 删除本地目录，不会被自动初始化为可信 | 通过（`LocalStateMissing`，且不创建任何文件） |
| 状态拷贝到第二个实例，授权不被复制 | 通过（`WrongInstance`；改写字段并重算校验和后仍被拒） |
| 见证方不可达，失败即关闭 | 通过（所有操作返回 `Unreachable`，本地不变） |
| 旧收据重放 | 通过（`ReceiptNotCurrent`） |
| 篡改收据（代数、所有者、MAC、承诺） | 通过（`ForgedReceipt`） |
| 见证方已更新、本地未提交时崩溃 | 通过（不盲目重试，`NeedsReconcile`，对账后再确认） |
| 本地已提交、未确认时崩溃 | 通过（`PendingUnconfirmed`，不能执行效果） |
| 效果发出后收据丢失，结果保持 UNKNOWN | 通过（重启后 `Unknown`，`DuplicateEffect`，不自动重发） |
| 同代两个竞争者 | 通过（CAS 只有一个赢） |
| 合法恢复与旧授权重放竞争 | 通过（旧授权始终被拒） |
| 旧缓存授权在写边界 | 通过（`Superseded`，效果未执行） |
| 本地和见证方同时回滚到一致的旧状态 | 通过为“接受”，并明确标记为 `NOT_GUARANTEED`（见限制） |
| 本地记录逐字节翻转（全部位置） | 通过（每个位置都返回 `CorruptLocal`） |

另有两个穷举测试：
- **接管交错**：6 步的所有操作序列，共 6^6 = 46,656 条。每步之后检查四个硬门禁。
- **全新竞争交错**：6 步的所有序列，检查同时有效的授权数量。

### 硬门禁结果

| 门禁 | 要求 | 结果 |
|---|---|---|
| 任务 29 回归 | 461 全绿 | 工作区 480 通过（461 + 本任务 19），×3 全绿 |
| 旧授权复活（old authority revived） | 0 | 0 |
| 未认证收据被接受 | 0 | 0 |
| 双重有效授权（dual valid authority） | 0 | 0 |
| 未知效果被自动重发 | 0 | 0 |

### 变异测试

每次只修改一处，运行 `witness_anti_rollback`，然后恢复源文件并用 SHA-256 校验一致。

| 变异 | 结果 |
|---|---|
| M1 去掉 MAC 校验 | 杀死（3 个失败） |
| M2 去掉 `append` 的 CAS | 杀死（2） |
| M3 `authorize` 不比较见证方头 | 杀死（6） |
| M4 `verify_token` 跳过头比较 | 杀死（4） |
| M5 缺失本地状态时自动初始化 | 杀死（2） |
| M6 去掉 `instance` 检查 | **存活**：被 `owner` 检查覆盖（冗余防御） |
| M6b 同时去掉 `instance` 与 `owner` 检查 | 杀死（`a_copied_state...` 失败） |
| M7 重启后在途效果被还原为 `Intent` | 杀死（2） |
| M8 去掉重复效果检查 | 杀死（2） |
| M9 `confirm` 跳过头比较 | 杀死（2） |
| M10 `import_receipt` 跳过 MAC 检查 | 杀死（3） |
| M11 去掉本地记录校验和 | 杀死（2） |
| M12 认领前不持久化意图 | 杀死（2） |

M6 存活是因为有两道检查，去掉一道仍会被另一道拦住。合并去掉两道后（M6b）测试被杀死，所以拷贝攻击的测试依赖这两道检查，而不是偶然通过。
注：变异测试是在格式化前的源文件上做的；此后 `cargo fmt --all` 只改动空白。格式化后的版本已通过工作区三次测试。

### 格式与 lint

- `cargo fmt --all -- --check`：退出码 0（使用官方 rustfmt 1.8.0，见任务 26 的说明）。
- `cargo clippy --workspace --all-targets -- -D warnings`：退出码 0。
- `cargo check --workspace --all-targets`：0 个警告。

### 限制（必须阅读）

- **外部见证未实现。** 见证方是进程内对象，与本地存储在同一进程、同一内存中。真正的外部保证需要一个独立信任域的见证（远端服务、硬件单调计数器或另一台主机）。在此之前，结论只是 `MODEL_PASS`。
- **本地和见证方同时回滚到一致的旧状态，无法检测。** 这是最关键的限制。`ROLLBACK_GUARANTEE` 常量明确写出了这一点。测试 `a_joint_rollback_...` 证明协议会接受这种旧状态，这是设计上的已知结果，而不是漏洞被隐藏。
- **见证方不可达时完全失败即关闭**，因此可用性会下降。它不会降级为本地信任。
- **密钥的分发不在本模块范围内。** 测试使用固定密钥。密钥若泄露，任何人都能伪造收据。
- **效果的“最多一次”只针对本地账本。** 外部系统是否去重，本模块无法保证。`Unknown` 效果需要人工或外部协议对账。
- **没有跨进程互斥。** 两个进程同时对同一本地目录操作，本地语义未经验证。
- **穷举测试的规模很小**：两个实例，6 步。它证明的是这个规模内的交错，而不是任意规模。
- **`FileStore` 的 `fsync` 正确性未通过断电测试验证。** 测试只使用内存存储做故障注入；`FileStore` 只被用于不需要断电模拟的场景。
- 本模块未接入宿主、调度器或 RCP 授权路径，因此它对现有系统的实际保护为零。

### 未验证的事项（Not verified）

- 真实的外部见证服务（网络、认证、可用性、时钟）。
- 真实断电或内核崩溃下的 `fsync` 与 rename 行为。
- 多进程或多主机的并发竞争。
- 把本模块接入 RCP 或宿主授权路径后的端到端行为。
- 非 Linux 平台与网络文件系统的语义。

## OS 任务 31：脑裂控制面（两控制器争权，离线模型，MODEL_PASS / CROSS_PROCESS_LOCK_SIMULATED）

**状态标签：`MODEL_PASS / CROSS_PROCESS_LOCK_SIMULATED`。** 两个控制器（A=1，B=2）运行在同一个进程中。所谓“跨进程锁”是见证方的 CAS 头记录，本身是模拟的：没有真实进程、套接字或挂钟，时间是测试驱动的逻辑 tick，分区是按控制器划分的。本模块建立在任务 30 的外部见证模型之上，没有接入 RCP 授权路径。

### 设计（`core/src/split_brain.rs`）

- **唯一授权 = 见证方头 `(owner, generation)`。** 控制器只有在其收据等于当前头时才持有授权，每次使用都要向见证方核对。
- **接管 = 见证方 CAS 认领，代数加一。** 策略上，只有当前所有者的租约（lease）已过期才允许接管。安全性不依赖这条策略：即使时间判断错误，CAS 也保证同一代只有一个赢家。`forced` 路径绕过租约策略，专门用来模拟时钟偏差。
- **心跳只能续租当前头的所有者，且不改变头。** 旧控制器的心跳被拒绝，因此不能复活授权。
- **本地租约与见证方记录的心跳同一 tick 设定**（`valid_until = beat + lease`）。在精确 tick 下，接管被策略允许的时刻，旧控制器已经不能再开始或发送效果。
- **效果执行分三步：**
  1. `begin`：向见证方核对授权，写入意图（intent）账本；
  2. `send`：外部效果，只检查本地租约，不联系见证方（这正是租约约束发送窗口的方式）；
  3. `finish`：执行结束时的栅栏检查，见证方核对令牌仍为当前头才提交。若失败，效果保持在途（UNKNOWN），**不自动重发**。
- **分区**：被切断的控制器无法联系见证方，因而无法开始、心跳、认领或结束效果；它的本地租约到期后，也不能再发送。

### 测试（`core/tests/split_brain_control_plane.rs`，11 个测试）

| 场景 | 结果 |
|---|---|
| 租约存活期间只有一个所有者（B 的策略认领被拒，头不变） | 通过 |
| 租约过期后接管：代数 +1，旧所有者被栅栏化，双重授权为 0 | 通过 |
| 旧控制器心跳不能复活授权，头不变，合法所有者心跳仍可用 | 通过 |
| 执行结束栅栏拒绝旧缓存授权，效果为 UNKNOWN，不能重发 | 通过（`Superseded`；`AlreadySent`；重新 `begin` 被拒） |
| 少数派（A）分区后失败即关闭；愈合后对账，不产生双重授权 | 通过（`Unreachable`；`LocalLeaseExpired`；对账得 `NoAuthority`） |
| 两侧同时分区：无人能行动；愈合后只剩一个所有者 | 通过 |
| 时钟偏差下的强制接管：残留的发送窗口被**如实计数** | 通过（`send_after_takeover = 1`，提交仍为 0） |
| 穷举（策略模式，lease=1）：19 个操作，长度 4，共 19^4 = 130,321 条序列 | 四个门禁全部为 0 |
| 穷举（策略模式，lease=2）：10 个操作，长度 5，共 10^5 = 100,000 条序列 | 四个门禁全部为 0 |
| 穷举（强制模式，时钟偏差）：8 个操作，长度 5，共 8^5 = 32,768 条序列 | 双重授权 0，旧控制器提交 0，自动重发 0；残留发送 = 363（如实报告） |

### 硬门禁结果

| 门禁 | 要求 | 结果 |
|---|---|---|
| 任务 30 回归（480） | 全绿 | 工作区 491 = 461（任务 29）+ 19（任务 30）+ 11（本任务），×3 全绿 |
| 穷举下双重有效授权 | 0 | 0（策略模式与强制模式均为 0） |
| 接管后旧控制器写入被接受 | 0 | 0（提交 `old_commit_after_takeover`；策略模式下 `send_after_takeover` 也为 0） |
| 未知效果被自动重发 | 0 | 0 |

**注意：“旧控制器写入被接受”门禁只在策略模式下对发送窗口成立。** 在强制接管（即时钟偏差）下，旧控制器仍可在本地租约存活期间发送，这是 363 次残留发送。这些发送**不会被提交**，但外部系统若不做自身栅栏，就会收到这些写入。

### 变异测试（每次一处修改，运行本套件，恢复源码并用 SHA-256 核对）

| 变异 | 结果 |
|---|---|
| M1 `finish` 跳过执行结束栅栏 | 杀死（5 个失败） |
| M2 `send` 忽略本地租约 | 杀死（4） |
| M3 去掉接管策略（租约存活时也能接管） | 杀死（5） |
| M4 心跳不经见证方核对即续租 | 杀死（2） |
| M5 `finish` 不检查分区 | 杀死（2） |
| M6 去掉 `send` 的重发保护 | 杀死（2） |
| M7 `begin` 忽略本地租约 | 杀死（2） |

源码 SHA-256 在变异后恢复一致（`64c1c87b…`）。

### 格式与 lint

- `cargo fmt --all -- --check`：退出码 0（官方 rustfmt 1.8.0）。
- `cargo clippy --workspace --all-targets -- -D warnings`：退出码 0。
- `cargo check --workspace --all-targets`：0 个警告。

### 限制（必须阅读）

- **跨进程锁是模拟的。** 两个控制器在同一进程内，见证方是内存对象。它不是真正的跨进程锁，也不是外部见证。在没有真实外部见证之前，结论只是 `MODEL_PASS`。
- **接管安全性依赖租约（时钟）的精确性。** 发送窗口的关闭依赖“旧控制器的本地租约与接管条件共用同一 tick”。在时钟偏差（强制模式）下，窗口会打开，残留 363 次发送被如实报告。此时的安全性只来自“不提交”，而不是“不发送”。要彻底关闭这个窗口，外部资源必须自己做栅栏（例如只接受不低于已见代数的写入），而这一点不在本模型内。
- **“未知效果不自动重发”只针对本地账本。** 外部系统是否去重，本模块无法保证。UNKNOWN 效果需要人工或外部协议对账。
- **策略与安全性分离。** 租约只决定活性（什么时候可以接管），安全性来自见证方的 CAS。若策略被错误实现，可能导致无人持有授权（活性损失），但不会导致双重授权。注：M3（去掉策略）被 5 个测试杀死，但本次没有单独记录每个门禁在 M3 下的数值，因此不能断言“M3 下双重授权仍为 0”。这一点留作未验证事项。
- **穷举规模有限。** 两个控制器，三类操作集合，单一效果 id，长度 4–5。它证明的是这些规模内的交错，不是任意规模。
- **没有崩溃重启。** 本模型不包含控制器在中途崩溃并从磁盘恢复的交错（任务 30 的崩溃测试覆盖的是单实例的崩溃窗口）。
- **只有两个控制器。** 三个或更多控制器的仲裁未建模。
- 本模块未接入宿主、调度器或 RCP 授权路径，对现有系统的实际保护为零。

### 未验证的事项（Not verified）

- 真实的跨进程或跨主机锁（文件锁、分布式锁服务）。
- 真实的外部见证服务，以及它的网络分区、可用性与时钟。
- 外部资源的栅栏实现（它必须拒绝低于已见代数的写入，本模型只模拟了控制器一侧）。
- 真实时钟的漂移与偏差范围（本模型的时钟是理想的整数 tick）。
- 控制器中途崩溃后的重启交错。
- 三个及以上控制器的仲裁。
- 把本模块接入 RCP 或宿主授权路径后的端到端行为。

## OS 任务 32：证据防重放（task / attempt / 代数 / 基线 / 策略 / 验证者 / 挑战绑定，离线模型，MODEL_PASS）

**状态标签：`MODEL_PASS`。** 本任务只完成离线协议模型。密钥由一个模型主密钥派生，每个主体只拿到自己的密钥；没有真实签名服务、网络或挂钟。本模块没有接入 RCP 路径。

### 绑定与设计（`core/src/evidence_binding.rs`）

- **绑定（Binding）**：`task_id`、`attempt`、`generation`、`baseline`、`policy`、`verifier_id`、`challenge`。证据（Evidence）与验收（Acceptance）的 MAC 覆盖整个绑定，以及证据的 `producer` 与 `payload`。任何字段被改动而没有对应密钥，MAC 校验失败。
- **密钥分离**：生产者只持有 `key_for(id, Producer)`；验收只能用验证者密钥 `key_for(verifier, Verifier)` 签发。生产者无法自签最终验收。
- **挑战一次性**：验证者每个挑战只签发一次（跨代也不复用），且每个挑战只能被消费一次。证据只在“已签发、未消费、绑定与当前上下文逐字段相等”时被接受。
- **效果至多一次**：每个挑战的效果执行次数上限为 1，重复投递不会重新触发效果。
- **权威恢复**：从验收恢复权威需要验收的代数等于当前代数，并且每代只允许一次恢复。
- **代数只能前进**：`rotate` 拒绝回退或同代切换，并清空未决挑战。

检查顺序（`deliver`）：未知签名者 → MAC（篡改） → 验证者身份（跨验证者） → 代数（跨代） → 上下文（任务、尝试、基线、策略） → 已签发 → 未消费（重放）。

### 测试（`core/tests/evidence_anti_replay.rs`，18 个测试）

| 反例 | 结果 |
|---|---|
| 正常证据接受一次，重复投递被拒，效果只执行一次 | 通过（`Replay`，效果次数 = 1） |
| 旧证据不能验证新任务 | 通过（`StaleContext`） |
| 旧基线证据不能验证新基线 | 通过（`StaleContext`） |
| 旧收据不能在代数递增后恢复旧权威 | 通过（`StaleGeneration`） |
| 每代只允许一次权威恢复 | 通过（`AlreadyRestored`） |
| 不可信生产者不能自签最终验收（用自己的密钥伪造验收） | 通过（`Forged`，包括用其他生产者的密钥） |
| 跨代重放 | 通过（`StaleGeneration`） |
| 跨验证者重放（绑定到验证者 2 的证据被验证者 1 拒绝） | 通过（`CrossVerifier`） |
| 篡改绑定字段：policy、baseline、challenge、attempt、payload、generation、task、verifier | 通过（全部 `Tampered`，效果次数为 0） |
| 篡改验收绑定（baseline、generation、challenge） | 通过（`Forged`） |
| 未知签名者 | 通过（`UnknownSigner`） |
| 用验证者密钥签的“生产者证据” | 通过（`Tampered`） |
| 未签发挑战的证据 | 通过（`NotIssued`） |
| 挑战不可复用（包括跨代） | 通过（`ChallengeReused`） |
| 代数只能前进 | 通过（`RollbackRefused`） |
| 未消费的挑战不能签发验收 | 通过（`NotConsumed`） |
| 穷举交错：14 个操作，长度 5，共 14^5 = 537,824 条序列，每步与独立预言机比对 | 重放接受 0，自签接受 0，效果重复 0，真实接受 > 0 |

穷举中的预言机是测试代码里独立维护的状态（已签发、已消费、已恢复、当前代数）。它判断每次接受是否合法。它的正确性依赖于它与协议语义的一致，这一点本身不做形式化证明。

### 硬门禁结果

| 门禁 | 要求 | 结果 |
|---|---|---|
| 任务 31 回归（491） | 全绿 | 工作区 509 = 491 + 18，×3 全绿 |
| 穷举下重放被接受 | 0 | 0 |
| 自签验收被接受 | 0 | 0 |
| 效果重复执行 | 0 | 0 |

### 变异测试（每次一处修改，运行本套件，恢复源码并用 SHA-256 核对）

| 变异 | 结果 |
|---|---|
| M1 `deliver` 去掉已消费检查 | 杀死（3 个失败，包括穷举） |
| M2 证据 MAC 不覆盖 generation | 杀死（篡改测试） |
| M3 验收接受任何已知生产者密钥的 MAC（自签） | 杀死（3，包括 `an_untrusted_producer...`） |
| M4 `restore` 跳过代数与上下文检查 | 杀死（3，包括旧收据测试） |
| M5 允许挑战复用 | 杀死（3） |
| M6 `deliver` 跳过已签发检查 | 杀死（3） |
| M7 跳过生产者 MAC 检查 | 杀死（3） |
| M8 允许代数回退 | 杀死（2） |
| M9 每代允许多次恢复 | 杀死（3） |
| M10 去掉验收上下文检查 | **存活：冗余**。验收的 MAC 已覆盖整个绑定，这一检查只是纵深防御。该检查只有在验证者密钥泄露、MAC 不再可信时才有作用，本测试不覆盖这种情形 |

注：M3 最初的版本写错了（用了验证者 id 对应的生产者密钥，而测试中的生产者 id 是 10），因此误判为存活。重写后才是真实的“任意已知生产者自签”回归，且被杀死。

源码在变异后按 SHA-256 恢复一致。格式化后（`cargo fmt --all`）只改动空白，因此后续的哈希已经变化，这属于预期。

### 格式与 lint

- `cargo fmt --all -- --check`：退出码 0（官方 rustfmt 1.8.0）。
- `cargo clippy --workspace --all-targets -- -D warnings`：退出码 0。clippy 在测试文件中报过一处 `match` 应改为 `if let`，已修复。
- `cargo check --workspace --all-targets`：0 个警告。

### 限制（必须阅读）

- **“MODEL_PASS”仅指离线模型。** 密钥由一个主密钥派生，测试代码能同时看到主密钥。这相当于一个共享根密钥，只是模型的假设。真实部署中，每个主体应拥有独立的密钥，并受到硬件或密钥服务的保护。
- **验证者的内存状态不持久化。** 已签发、已消费、已恢复的状态都在内存中。进程重启会丢失这些记录，重启后的重放防护失效。这一点与任务 29 的持久化问题相同，本任务没有处理。
- **穷举的预言机是手写的。** 它与被测代码由同一人写成，只能证明实现与这份预言机一致，不能证明协议本身正确。
- **只覆盖一个验证者与一个任务。** 跨任务的并发、多个验证者的协调，没有建模。
- **挑战是 `u64`。** 模型中的挑战空间很小，不能防止对挑战的暴力猜测。真实系统需要不可预测的随机挑战，本模型没有随机源（为保证确定性）。
- **证据的时效性没有建模。** 本模型没有过期时间。一个旧但仍是当前代数的证据，在未被消费前仍然有效。
- **生产者的正确性不在模型内。** 模型只保证：生产者无法伪造别人的证据，但不保证其内容真实。
- **效果的执行是模拟的。** “效果执行次数”是一个计数器，没有真实副作用，也没有外部幂等性。
- **M10 为冗余防御，未被测试覆盖。** 见上文。
- 本模块未接入宿主、调度器或 RCP 路径，对现有系统的实际保护为零。

### 未验证的事项（Not verified）

- 真实签名、密钥管理与密钥轮换。
- 验证者状态的持久化及重启后的重放防护。
- 真实的随机挑战（不可预测性）。
- 证据过期与时钟。
- 多任务、多验证者、并发投递。
- 生产者输出内容的真实性。
- 把本模块接入 RCP 或宿主路径后的端到端行为。

## OS 任务 33：真实外部见证跨故障域（REAL_WITNESS_BLOCKED）

**总状态：`REAL_WITNESS_BLOCKED`。** 见证者、执行器和控制器已经以独立进程运行，各自拥有独立的 pid / net / user / mount 命名空间与独立的持久状态目录。12 个场景的进程级检查全部通过。但是，这些进程共享同一个 Linux 内核、同一块磁盘，并且回滚由同一个操作者通过目录快照完成。因此，**独立故障域和独立回滚没有成立**。联合回滚探针显示：同机联合回滚会让被栅栏的旧控制器重新执行效果。按照任务要求，总状态记为 REAL_WITNESS_BLOCKED。**本次没有声称真实跨域验证通过。**

### 拓扑与故障域

| 域 | 进程 | 身份（启动时记录的命名空间） | 持久存储 | 启动 / 停止 | 回滚 |
|---|---|---|---|---|---|
| 主机（驱动） | Python 驱动（只做编排） | pid 4026531836，net 4026531840，user 4026531837，mnt 4026531841 | `/var/tmp/rw33/` | — | — |
| 见证者 witness | `rw_witness` | pidns 4026532109，netns 4026532110，userns 4026532107，mntns 4026532108 | `witness/state.txt`（SHA-256 封印），`witness/keys/` | `unshare -Urpfn --mount-proc` 启动，SIGKILL 进程组停止 | 目录快照复制 / 还原 |
| 执行器 executor | `rw_executor` | pidns 4026532543，netns 4026532544，userns 4026532541，mntns 4026532542 | `executor/ledger.txt`，`executor/keys/` | 同上 | 目录快照复制 / 还原 |
| 控制器 ctl1 / ctl2 / ctl3 | `rw_controller`（一次性进程） | 每次调用各自一个新命名空间（共 2941 次调用） | `ctlN/ctl.txt` | 每次调用启动并退出 | 目录快照复制 / 还原 |
| 外部效果汇 sink | 目录，由执行器写入 | — | `sink/effect-N`（独占创建） | — | **不回滚**，但与执行器同一块盘 |

命名空间 inode 号会在释放后被复用，因此上表只证明每次启动时的隔离，不能当作持久身份。

**隔离已证明的范围：** 进程 PID 1 处于各自的 pid 命名空间中，net 与 mount 命名空间互不相同，且它们之间可以通过 Unix 域套接字通信（`/var/tmp/rwprobe` 探针，结果 `pong:ping`）。

**未证明的范围：** 没有独立主机、独立内核、独立磁盘，也没有独立的回滚机制。`unshare` 只是进程级隔离。

### 回滚证明

- RW05：见证者目录还原后，驱动校验哈希与快照一致（`dir_hash` 相等）。
- RW06：控制器目录还原后，哈希与快照一致。
- RW07：执行器目录还原后，哈希与快照一致，且账本中不再有效果 701。
- **JR 联合回滚探针（非 RW 场景，不计入通过）：** 在同一时刻把见证者、执行器和旧控制器的目录一起还原到更早的快照。随后旧控制器（已被栅栏的代数 1）执行了新效果 3001，结果 `RESULT DONE`。外部汇中保留的 3002 记录仍然存在。这说明：只要操作者能同时还原这些目录，执行器的栅栏就会失效。

### 场景结果（最终运行，`scripts/rw33/driver.py all`）

判定标准：每个场景的所有检查都通过记为 PASS；只要有一条失败即为 FAIL。下表的检查数是检查项的数量。**每个 PASS 都是“同一主机、同一内核、同一磁盘上的进程级”结果，不是跨故障域结果。**

| 场景 | 判定 | 检查 | 说明 |
|---|---|---|---|
| RW01 正常授权路径 | PASS | 6/6 | 声明 → 授权 → 执行一次 → 重复调用不重复执行 |
| RW02 见证者被杀并重启 | PASS | 7/7 | SIGKILL 后套接字不可达；重启后代数保持 1；缺少状态文件时拒绝启动（不重置）；代数 2 单调递增 |
| RW03 控制器在发送前崩溃 | PASS | 8/8 | 在授权之后、发送之前崩溃（`ctl_after_grant`、`ctl_after_intent`），由同一控制器（同一状态目录）重启后恢复为恰好一次执行 |
| RW04 发送后崩溃，状态未知 | PASS（含子结论） | 16/16 | 控制器在发送后、读取回复前崩溃，恢复为恰好一次。**子结论：** 执行器在 CONSUME 之后、写汇前崩溃，或见证者在提交 CONSUME 之后、回复之前被杀，效果都停在“已消费、未执行”，报告 `UNKNOWN_CONSUMED_NOT_EXECUTED`，**不自动重发**，零次执行。这是 fail-closed 的停止，不是精确一次恢复 |
| RW05 见证者回滚检测与栅栏 | PASS | 10/10 | 控制器通过 `WITNESS_REGRESSION` 检测到回滚；执行器用账本中的 `hw` 拒绝代数 1（`EXECUTOR_REGRESSION`）。**注意：** 回滚后的见证者把代数 2 重新发给了新所有者 ctl3，只有执行器拒绝了这种分叉（`forked_generation`）。见证者自身无法检测回滚 |
| RW06 控制器回滚后旧令牌被拒 | PASS | 4/4 | 控制器目录还原后，旧收据被 `SUPERSEDED`；旧收据重放 GRANT 被 `stale_authority` 拒绝 |
| RW07 执行器回滚，幂等仍阻止第二次执行 | PASS | 8/8 | 执行器账本被还原（701 消失）。重放的 EXECUTE 被外部汇的独占创建阻止；重放的 CONSUME 被见证者以 `already_consumed` 阻止。两层各自独立生效 |
| RW08 控制器与见证者分区，接管与恢复 | PASS | 5/5 | 分区期间旧控制器无动作；另一个控制器接管（代数 2）并执行；恢复后旧控制器被 `SUPERSEDED`。**分区是通过删除套接字符号链接模拟的，不是网络分区** |
| RW09 见证者与执行器分区 | PASS | 5/5 | 分区期间 CONSUME 失败，效果停在 G（已授权、未消费），零次执行；恢复后执行一次。同样是符号链接级模拟 |
| RW10 收据重放矩阵 | PASS | 11/11 | 授权前后、接管前后、见证者重启前后的重放全部被拒。幂等重发（同一授权、同一摘要）返回相同结果，但不产生新状态，单独计数，不算接受 |
| RW11 伪造收据矩阵 | PASS | 18/18 | 10 种 GRANT 伪造（随机密钥、全零、比特翻转、改 owner / gen / task / baseline / policy / verifier、用执行器密钥）、5 种执行器侧伪造（CONSUME 与 DONE）、状态文件篡改与截断。**接受数 0** |
| RW12 跨域竞争与崩溃交错 | PASS（安全性 360/360） | 2/2 | 360 个确定性交错：控制器认领、恢复、效果三个阶段的崩溃点，以及见证者或执行器的崩溃点。全部满足安全不变式，效果重复执行为 0 |

RW12 的结果分布（两次独立运行结果相同）：`EXECUTED_ONCE` 270 个，`CONSUMED_UNKNOWN_NOT_EXECUTED` 90 个。后 90 个全部来自执行器在 CONSUME 之后崩溃的子集。在本扫描中，见证者崩溃总是落在第一次提交上，而第一次提交总是认领，因此见证者在 CONSUME 提交后崩溃的情况没有被扫描到，它由 RW04 的专门子用例覆盖。RW12 的 OS 调度顺序没有被穷举；崩溃点是确定性注入的。

### 硬门禁

| 门禁 | 要求 | 结果 |
|---|---|---|
| 任务 32 回归 | 509 全绿，报告新总数 | 工作区 **519** 通过 / 0 失败 / 0 忽略，×3 全绿（509 + 新增的 10 个协议测试，`core/tests/cross_domain_protocol.rs`） |
| `cargo fmt --check` | 通过 | 退出码 0（rustfmt 1.8.0，官方工具链） |
| `cargo clippy -D warnings` | 通过 | 退出码 0（clippy 1.85.1） |
| `cargo check` | 通过 | 退出码 0，0 warnings |
| 效果重复执行 | 0 | 0（RW07、RW10、RW12 的 360 个交错；汇为独占创建） |
| 旧权威复活 | 0 | RW 场景中为 0。**但联合回滚探针中为 1**（见上文 JR），因此在同机联合回滚的威胁模型下，这一门禁不成立 |
| 无效收据被接受 | 0 | 0（RW10、RW11） |

证据文件：`os/evidence/task33/results-RW01-…-RW12-.json`（全部检查项与拓扑）、`os/evidence/task33/summary.json`（汇总）。驱动：`os/scripts/rw33/driver.py`。

### 实现位置

- `os/core/src/cross_domain.rs`：线协议、MAC、封印状态文件、见证者决策函数 `witness_handle`、崩溃注入钩子 `NS_CRASH_AT`。
- `os/core/src/bin/rw_witness.rs`、`rw_executor.rs`、`rw_controller.rs`：三个独立进程，各自带 `#![forbid(unsafe_code)]`。
- `os/core/tests/cross_domain_protocol.rs`：10 个确定性单元测试，覆盖封印、解析、授权与栅栏规则。这些测试只检查纯函数，**不能替代**跨进程的 RW 证据。
- `os/core/src/lib.rs`：新增 `pub mod cross_domain;`。

### 已知限制（未验证项）

1. **没有独立故障域。** 三个域共享一台主机、一个内核和同一块盘（运行目录 `/var/tmp/rw33` 位于根文件系统 `/`，即 ext4；工作区 `/home/user` 为 JuiceFS FUSE）。主机崩溃或磁盘丢失会同时影响所有域。
2. **独立回滚没有成立。** 联合回滚探针已经证明：同一操作者还原三个目录，就能让被栅栏的旧控制器复活。
3. **见证者自身无法检测回滚。** 回滚后的状态校验和仍然有效；只有执行器的账本能检测到。回滚后的见证者会把已经发过的代数再次发给新所有者。
4. **同一磁盘上的 “外部” 汇不是外部系统。** 它只是另一个目录。
5. **TICK 没有鉴权。** 任何能访问套接字的本地进程都可以推进逻辑时钟，从而触发接管。这影响可用性，不影响收据的不可伪造性。CLAIM / BEAT / HEAD 同样没有鉴权。
6. **状态文件用 SHA-256 封印，不是带密钥的 MAC。** 能写入见证者目录的攻击者可以重新封印。RW11 的 `LIMIT_resealed_state_accepted` 显示：这种重新封印的状态会被接受。
7. **“已消费、未执行”的效果会停住。** 执行器或见证者在 CONSUME 之后崩溃，效果不会自动重发，需要人工决策。这是 at-most-once 的 fail-closed 行为，不是精确一次恢复。
8. **分区是符号链接级模拟**，不是网络分区，进程之间没有真实网络层。
9. **RW12 没有穷举 OS 调度顺序**，只注入确定性的崩溃点。两次运行的结果分布相同，但这不是对所有调度的证明。
10. **Python 驱动只做编排**，它也持有执行器密钥（用于伪造 CONSUME 的 RW11 “内部人” 用例）。这只是测试用的内部人模型，不是安全边界。

### 未做的事

- 没有 commit、没有 push、没有 merge。
- 没有修改原来的 10 个已暂存文件（HEAD `933cb078010d4c104171694741467ff3638f1c0a`，缓存 diff SHA-256 `8364fa274ee836d1d3dbd834608a491a9c6f50b6fcb6058143b62bc3b92372f0`，已复核一致）。
- 没有联网，没有下载。
- 没有把 Task 33 接入 RCP 权威路径。

## OS 任务 34：预授权单次使用与效果幂等（两层事务模型，本地 SQLite，MODEL_PASS / LOCAL_MODEL）

**总状态：`MODEL_PASS（本地模型）`，不是 G3 PASS。** 实现位于 `os/scripts/t34/`（Python 标准库 `sqlite3`）。Rust 的 SQLite 后端 **BLOCKED**：工作区没有可用的 SQLite crate，也没有离线缓存，而新增依赖需要修改 `Cargo.toml` / `Cargo.lock`，这不在授权范围内。因此没有改动任何 Rust 源码或清单。

### 三层模型

1. **warrant 单次使用**：消费是一条条件 `UPDATE ... WHERE state='ISSUED'`，在 `BEGIN IMMEDIATE` 事务中完成。同一 warrant 的第二次消费返回 `WARRANT_ALREADY_CONSUMED`。
2. **效果幂等**：效果以 `effect_id` 为键并绑定 `effect_hash`。状态流转为 `INTENT → SENT → DONE / UNKNOWN / ABORTED`。消费和写入 `INTENT` 在同一事务中提交。`UNKNOWN` 永不自动重发；重签 warrant 也不会重新执行。`ABORTED` 只能由操作员在资源端确认未应用后触发，且是该 `effect_id` 的终态。
3. **恢复栅栏**：每次写入都在同一事务中检查 `fence.gen == 控制器代数`。资源端保存已接受的最高令牌，拒绝更低的令牌。接管的新代数 = `max(本地, 见证者, 资源端) + 1`，并依次栅栏本地库、见证者和资源端。

### 验收结果（`os/scripts/t34/test_t34.py`，16 项测试，206 次独立进程调用，0 失败）

| 编号 | 判定 | 测试 | 说明 |
|---|---|---|---|
| T34-01 | PASS | `T34_01` | 同一 warrant 重复执行，资源端只应用 1 次 |
| T34-02 | PASS | `T34_02` | 两个 warrant 指向同一效果，第二个返回 `EXISTING_DONE`，零次发送 |
| T34-03 | PASS | `T34_03` ×2 + 矩阵 | 消费后崩溃：从 `INTENT` 恢复为恰好一次；资源已提交后崩溃：从资源证据恢复 |
| T34-04 | PASS | `T34_04` ×2 | ACK 丢失或请求丢失后为 `UNKNOWN`，恢复与重发都不会到达资源 |
| T34-05 | PASS | `T34_05` | `UNKNOWN` 后重签 warrant（新代数），返回 `EFFECT_UNKNOWN_RECONCILE_FIRST`，零次发送 |
| T34-06 | PASS | `T34_06` ×2 | 效果 ID 绑定了其他哈希，拒绝 `EFFECT_HASH_MISMATCH`；篡改的 MAC 拒绝 `WARRANT_BAD_MAC` |
| T34-07 | PASS | `T34_07` | 8 个进程并发提交同一效果，应用次数为 1。断言对所有交错都成立，但不强制某种交错 |
| T34-08 | PASS | `T34_08` + `T34_08_late_write` | 旧控制器重新打开 → `FENCED`；资源端拒绝旧令牌；旧控制器对象无法在接管后完成写入 |
| T34-09 | PASS（不声称保护） | `T34_09` ×2 | 无外部证据时回滚数据库，输出 `rollback_protection=NOT_PROVIDED`。回滚后的重跑依赖资源端幂等键；对照组（资源端无幂等）显示 2 次应用 |
| T34-10 | PASS（复现边界） | `T34_10` | 仅见证者回滚 → `WITNESS_BEHIND_LOCAL` 拒绝；存储与见证者同时回滚到一致的旧状态则被接受，与 Task 33 的边界一致 |

### 门禁

| 门禁 | 结果 |
|---|---|
| 519 回归（Task 33 后的工作区） | **519 通过 / 0 失败 / 0 忽略**，×3 全绿（39 个测试套件）。Task 34 没有修改 Rust 源码，总数不变 |
| 重复应用 | 0。除故意关闭资源端幂等的对照组 `T34_09c` 外，其余 15 项测试与 15 格故障矩阵中，每个 key 的资源端应用次数均 ≤ 1 |
| UNKNOWN 重发 | 0。`UNKNOWN` 状态下恢复与重签均未向资源端到达（以 `received` 计数验证） |
| fmt / clippy | 通过（Rust 工作区，官方 rustfmt 1.8.0 / clippy 1.85.1，`-D warnings`）。Python 脚本未经格式化工具检查，因为离线环境没有 ruff 或 pyflakes |
| check | 通过（退出码 0） |

**一个工具链问题（已修复，不是代码失败）：** 第一次 `cargo test --workspace` 中，doctest 阶段因 `/usr/bin/rustdoc` 与官方 rustc 产物不一致而报 E0514。通过设置 `RUSTDOC=/var/tmp/rust-official/bin/rustdoc` 解决。单元与集成测试在两次运行中都是 0 失败。

### 变异测试（`scripts/t34/mutate.py`，源码哈希前后一致）

9 个变异体（Task 37 刷新后的单次运行结果为 9/9）。**但 M9 的结果不稳定：** 累计 11 次运行中，M9 被杀 2 次、存活 9 次（两批隔离探测分别为 0/5 与 1/5，见 `evidence/task37/probe-m9-stability.txt`，另有一次完整运行被杀）。因此 M9 **没有被确定性地检测到**，不能把 9/9 当作干净结论。下列为 Task 34 原始运行的分类：

- 被杀：移除 warrant 单次消费守卫、移除效果表守卫、恢复时重发 `UNKNOWN`、`_finish` 不做栅栏检查、移除见证者落后检查、接管时不栅栏资源端、移除效果哈希检查、移除 warrant MAC 检查。
- **存活：`BEGIN IMMEDIATE` 改为 `BEGIN DEFERRED`。** 并发测试在实际调度下仍然成立，无法确定性地迫使出现会暴露弱锁的交错。这是测试强度的真实缺口，已列为限制，不做掩饰。

### 证据

- `os/evidence/task34/test-results.json`：测试汇总与 15 格故障矩阵。
- `os/evidence/task34/mutation-t34.json`：变异结果与恢复哈希。
- `os/evidence/task34/source-sha256.txt`：源码哈希。
- `os/evidence/task34/REPORT.md`：英文报告。

### 已知限制（未验证项）

1. **SQLite 原子性只覆盖本地数据库状态。** 它不等于外部 exactly-once。资源端的幂等键是模拟的，不是真实供应商的语义。
2. **资源是模拟的**，有自己的 SQLite 文件。没有真实供应商、没有凭据。
3. **见证者与控制器在同一主机、同一磁盘上**，不是独立故障域（Task 33 的边界）。见证者本身不能检测回滚，只能检测与本地的不一致。
4. **无外部证据的数据库回滚无法检测**，系统输出 `NOT_PROVIDED`，不声称保护。回滚后的 warrant 可以在控制器层被重新执行，只有资源端幂等键阻止第二次应用。
5. **联合回滚（存储 + 见证者）被接受**，这是 Task 33 已记录的边界，不是防护。
6. **`SENT` 且资源端没有证据的效果会被标记为 `UNKNOWN`**（保守，即使它其实从未发送）。需要操作员用 `resolve` 处理，结果为 `ABORTED`。
7. **并发测试不能确定性地强制交错**（见 M9）。
8. **未测试掉电与 fsync 失败**，只设置了 `PRAGMA synchronous=FULL`。
9. **schema 是临时的，没有冻结。**
10. **没有接入 RCP 权威路径**，也没有宣布 G3 PASS。

### 未做的事

- 没有 commit、没有 push、没有 merge。没有联网，没有下载。
- 没有修改原来的 10 个已暂存文件（HEAD `933cb078`，缓存 diff SHA-256 `8364fa27…` 已复核一致）。
- 没有修改 Rust 源码、`Cargo.toml` 或 `Cargo.lock`。

## OS 任务 35：G2 十项拒绝原因（离线本地模型，未宣布 G2 PASS）

**总状态：`LOCAL_MODEL（10/10 逐项可测，3 项 BLOCKED）`，不是 G2 PASS。** 实现位于 `os/scripts/g2/`（Python 标准库 `sqlite3`），不接真实 Provider，不使用任何凭证。Rust 工作区未修改。

### 十项拒绝原因（沿用 Task 30–34 的拒绝码）

每一项都有"缺陷世界"和"干净世界"的差分测试。缺陷世界断言精确拒绝码，并断言拒绝前后 store、witness、resource 三个文件的完整状态哈希相同（零副作用）。干净世界断言同一动作被接受，证明该拒绝码是特定的，不是一刀切。

| # | 拒绝码 | 触发条件 | 判定 | 零副作用 |
|---|---|---|---|---|
| 1 | `FENCED` | 控制器代数落后于 store | PASS | 是 |
| 2 | `WARRANT_BAD_MAC` | warrant MAC 校验失败 | PASS | 是 |
| 3 | `WARRANT_EFFECT_MISMATCH` | warrant 绑定 E1，请求为 E2 | PASS | 是 |
| 4 | `WARRANT_STALE_GEN` | warrant 在旧代数签发，在新代数执行 | PASS | 是 |
| 5 | `WARRANT_ALREADY_CONSUMED` | 同一 warrant 第二次提交 | PASS | 是 |
| 6 | `EFFECT_HASH_MISMATCH` | 效果 ID 已绑定其他哈希 | PASS | 是 |
| 7 | `EFFECT_UNKNOWN_RECONCILE_FIRST` | 效果为 UNKNOWN，不得重发 | PASS | 是 |
| 8 | `EFFECT_ABORTED` | 效果为 ABORTED（终态） | PASS | 是 |
| 9 | `RESOURCE_STALE_TOKEN` | 资源端已被更新的所有者栅栏 | PASS（仅预检路径） | 是（预检路径） |
| 10 | `WITNESS_BEHIND_LOCAL` | 见证者回滚到低于本地 store | PASS（本地） | 是（只读） |

额外的失败即关闭码（不计入十项）：`WARRANT_UNKNOWN`、`EFFECT_IN_PROGRESS`，均已测试。

### BLOCKED（无法在本任务中兑现）

- **B1 资源端竞争窗口**：预检通过后、发送前若资源被栅栏，拒绝发生在写入之后。要做到零副作用，需要预留（reservation）协议，本任务没有实现。对应路径不声称零副作用。
- **B2 独立见证的 WITNESS_BEHIND_LOCAL**：见证者与控制器在同一主机、同一磁盘上，不能证明独立检测。本地拒绝逻辑已测试，但"外部独立见证"的说法 BLOCKED（沿用 Task 33 的边界）。
- **B3 真实 Provider 拒绝码**：没有真实 Provider，也禁止使用凭证，故不兑现。

### 门禁与证据

- 差分测试 4 项（含 12 个拒绝码的缺陷与干净两侧）：0 失败，0 错误。
- 变异测试 5 个：4 个被杀。M1（在 BAD_MAC 检查前写入 store）存活，原因是该写入位于同一 `BEGIN IMMEDIATE` 事务内并被回滚，属于等价变异。该结果说明零副作用依赖"单事务 + 先决策后写入"的设计。M5（拒绝前向独立的 resource 文件自动提交写入）被杀，证明状态哈希能抓住真正的外部副作用。
- 工作区回归 519 通过 / 0 失败 / 0 忽略，×3。fmt、clippy `-D warnings`、check 均退出码 0。
- 证据：`os/evidence/g2/results-g2.json`、`mutation-g2.json`、`source-sha256.txt`，报告 `os/evidence/g2/REPORT.md`。

### 已知限制

1. 拒绝码与十项的选择是本任务起草的，不是外部规范的 G2 定义。
2. 资源端的 `STALE` 到达记录（Task 34 的 `resource.arrivals`）在本模型中没有保留。Task 34 中该记录是一次拒绝时的写入，属于 Task 34 的已知副作用，未在本任务修改。
3. store 与 resource 是两个文件，资源写入在 store 提交之前。崩溃原子性不在本任务范围内，见 Task 34。
4. 拒绝码的 WARRANT_UNKNOWN 与 EFFECT_IN_PROGRESS 是额外的兜底，不计入十项。
5. 效果状态通过测试种子植入（UNKNOWN、ABORTED、SENT），真实产生这些状态的故障路径在 Task 34。
6. 没有接入 RCP 权威路径，没有宣布 G2 PASS。

## OS 任务 36：G3×G2 差分测试（不宣布 G3 或 G2 PASS）

**假设（工作区中没有 G3 的定义）：** G3 指 Task 34 的两层 SQLite 事务模型（`scripts/t34/t34.py`），G2 指 Task 35 的十项拒绝原因模型（`scripts/g2/g2_model.py`）。若另有定义，请指出，结论需要重做。

**方法。** 同一组 12 个场景（十项加两个额外码）各跑缺陷与干净两侧，共 24 个世界，通过适配器分别驱动两套实现，比较两点：
- **D1 决策**：拒绝码是否与规范一致，干净侧是否接受；
- **D2 副作用**：拒绝前后 store、witness、resource 三个文件的完整状态哈希是否相同。

**结果：24 个中 23 个一致。** 唯一分歧是 `RESOURCE_STALE_TOKEN` 的缺陷侧：

| 项 | G2（Task 35） | G3（Task 34） |
|---|---|---|
| 决策 | 拒绝 `RESOURCE_STALE_TOKEN` | 拒绝（但不是抛出异常，而是返回 `status=FENCED_BY_RESOURCE`） |
| 副作用 | 无 | 有：warrant 被置为 `CONSUMED`（consumed_gen=1）；效果写入 `SENT` 并悬挂；资源端记录一条 `STALE` 到达 |

探测脚本 `scripts/g3g2/probe_resource_divergence.py` 直接输出了上述写入。

**含义。** Task 34 的 `_send` 在资源拒绝时吞掉异常，返回状态字典。调用方若只检查异常，会把它当作成功，而 warrant 已经被烧掉。因此 Task 34 的"拒绝"在这一路径上并不是零副作用。这是 Task 34 的已知缺陷，未在本任务中修改。修复方向是：在发送前做只读预检（Task 35 已采用），或让 `_send` 对资源拒绝抛出异常并在同一事务中回退。修复会改变 Task 34 的证据，需要单独立项。

**其他限制。** 适配器把 T34 的 `FENCED_BY_RESOURCE` 映射为拒绝，这是对比用的翻译，不是 T34 的原生行为。两套模型的 G2 决策在 WITNESS 与 RESOURCE 路径上都没有宣称独立性（见 Task 33、35 的 BLOCKED 项）。本任务没有修改任何模型或测试。

证据：`os/evidence/g3g2/differential.json`，报告 `os/evidence/g3g2/REPORT.md`。

## OS 任务 37：修复 RESOURCE_STALE_TOKEN 分歧（Task 36 的发现）

**状态：分歧已修复，差分 24/24 一致。** 未宣布 G2 或 G3 PASS，G2 模型（Task 35）未改动。

**问题回顾。** Task 36 发现：T34 在资源端拒绝时返回状态字典而不抛异常，并且已经消费了 warrant、把效果留在 `SENT`、在资源端留下一条 `STALE` 记录。

**修复（`os/scripts/t34/t34.py`）。**
1. **预检（零副作用路径）**：在写入 warrant 与 INTENT 之前，做一次只读检查（`_resource_preflight`）。资源已被更高代数栅栏时，直接拒绝，不写任何东西，也不触碰资源端。
2. **竞争路径（预检之后被栅栏）**：这一窗口无法做到零副作用，因为 INTENT 已经提交。这里改为**原子显式记录**：效果在一次受栅栏保护的写入中由 `SENT` 变为 `ABORTED`，结果字段记录 `REJECTED_BY_RESOURCE_FENCE`，然后抛出 `RESOURCE_STALE_TOKEN`。warrant 保持 `CONSUMED`。这条路径**不是零副作用**，是有意的显式记录。
3. `_send` 不再返回状态字典，改为抛出异常。调用方不会再把它误当成成功。

**结果。**
- 差分（`scripts/g3g2/diff_g3_g2.py`）：24 个世界中 **24 个一致**（修复前为 23/24，见 `differential.json`）。
- 探测（`probe_resource_divergence.py`）：拒绝时 warrant 仍为 ISSUED，没有 effect 行，没有资源端到达记录。
- Task 37 测试（`scripts/t37/test_t37.py`）：5 项，0 失败。覆盖预检零副作用、干净对照、竞争路径的原子记录、重试被 `EFFECT_ABORTED` 拒绝、恢复不重发 ABORTED。
- Task 34 测试：16 项，0 失败（未回归）。
- 变异（`scripts/t37/mutate_t37.py`）：4 个变异体全部被杀（去掉预检、预检为空操作、竞争路径不记录、竞争路径改回返回状态）。

**限制与未解决问题。**
1. 竞争路径仍然不是零副作用。要消除它，需要资源端的预留（reservation）协议，本任务没有实现。这与 Task 35 的 B1 是同一个缺口。
2. Task 34 的 M9 变异（`BEGIN IMMEDIATE` 改为 `DEFERRED`）**检测结果不稳定**：累计 11 次运行中被杀 2 次、存活 9 次。这意味着 Task 34 的并发测试不能确定性地区分锁模式。Task 34 证据中的"9/9"只是单次运行结果，不能当作干净结论。
3. 竞争路径上资源端仍会记录一条 `STALE` 到达，作为显式证据保留。
4. 本任务没有修改 G2 模型，没有宣布 G2 或 G3 PASS，没有提交 PR。

证据：`os/evidence/task37/`（变异结果、M9 稳定性探测、源码哈希），`os/evidence/g3g2/differential-after-task37.json`。

## OS 任务 38：资源侧预留与原子消费（MODEL_PASS，仅限单一 SQLite 文件）

- 协议：`RESERVED → CONSUMED / RELEASED / INVALIDATED`。预留不是执行权威；消费在同一个 `BEGIN IMMEDIATE` 事务内重新校验 fence、过期与状态，并同时写入消费记录与受保护的本地变更。
- 原子性范围：仅当预留账本与受保护变更位于**同一个 SQLite 文件**时成立。外部资源若没有事务性预留原语，判定为 **BLOCKED**，本任务不作外推。
- 验收 T38-01..10：13 项测试全部通过（0 失败、0 错误、0 跳过）。真实进程崩溃注入（提交前、提交后丢 ACK）、两进程竞争、旧控制器复活均有证据。
- 穷举：长度 3/4/5 共 271,296 个序列，I1/I2 违规 0，竞争路径上的未授权受保护变更为 0。
- 变异：11/11 被杀，原始源码逐位还原并校验哈希。M9（`BEGIN DEFERRED`）在固定屏障调度下 30/30 稳定检出，仅说明该交错可复现。
- 未证明的边界：跨文件、跨主机、断电与 fsync 失败、外部资源的事务性预留、见证回滚（未解决）、Task 34 模型中的 M9（未关闭）。不构成 G2 或 G3 PASS，不关闭 Task 35 B1 与真实外部效果准入。
- 证据与报告：`os/evidence/task38/REPORT.md`，`os/scripts/t38/`。

## OS 任务 39：Task 34 M9 存活根因与确定性复现（MODEL_PASS，仅限 t34 模型）

- 复现：原始 `T34_07`（未修改）对 M9 变异体 30 次运行中 10 次被杀，对原始代码 0/30。杀死方式是控制器进程抛出未处理的 `database is locked`，rc=1。
- 根因：主要是测试交错问题（进程重叠不被强制，检出率随机）加断言缺口（测试未检查"先取得写锁的事务不被并发事务打断"这一性质）。M9 在安全不变量上等价（1680 个交错中安全违规 0），但在持锁者提交性质上不等价（990/1680 违规）。原始 `t34.py` 未发现 M9 相关的真实实现缺陷。
- 确定性反例：`scripts/t39/schedule.py` 的接力调度（同一时刻只运行一个执行体，忙等超时为 0，无 sleep）。原始代码 30/30 持锁者提交；M9 变异体 30/30 检出（持锁者在 COMMIT 时因读者的 SHARED 锁失败）。
- 残余（未修补）：`run()` 未将 `sqlite3.OperationalError` 映射为结构化拒绝，争用失败者以未结构化异常退出（回滚，无副作用）。
- 不做跨模型继承：Task 38 的 `rsv.py` 30/30 不替代 Task 34 的证据。两模型的原子边界不同（单文件与双文件）。
- 边界：`test_t34.py` 未修改，因此 Task 34 套件本身仍不是确定性的 M9 门禁。不关闭 Task 35 B1，不声明 G2/G3 PASS。
- 证据与报告：`os/evidence/task39/REPORT.md`，`os/scripts/t39/`。
