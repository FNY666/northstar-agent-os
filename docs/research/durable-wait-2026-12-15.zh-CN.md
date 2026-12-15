# Durable wait 原语研究笔记（2026-12-15）

## 结论

Agent runtime 的等待不能实现为进程内 `sleep` 或轮询循环。崩溃后必须能回答：这个 run/step 在等什么、是否已经收到信号、定时器是否到期、重复信号是否与第一次相同。Northstar 的 `durable_wait.py` 把等待做成 append-only 的本地账本，提供 `create_wait()`、`wait_for_signal()`、`sleep_until()`、`signal()`（含 signal-with-start）、`cancel()`、`cancel_run()`、`poll()`、`expire()`、`list_active()`、`reconcile()`、`health()` 和 `recover()`；调用方释放 worker，由 supervisor 或下一次请求重新检查。

这一层刻意不实现调度器、分布式队列或 exactly-once 信号投递。它是单机、显式、可恢复的等待状态，和 `durable-run` 的其余部分保持相同边界。信号只是“某件事发生了”的证据；是否允许继续仍由调用方的授权与策略决定。

## 外部证据

- Temporal：Workflow 必须确定性，LLM/工具/外部 API 在 Activity；signal/timer/continue-as-new 是长等待与历史膨胀的一等原语。来源：<https://docs.temporal.io/develop/python/integrations/openai-agents>、<https://temporal.io/blog/of-course-you-can-build-dynamic-ai-agents-with-temporal>
- Temporal Continue-As-New：新 execution 从空历史开始，调用方必须显式传递最小状态，未处理 signal 在 continue 时会丢失，需先排空；community 讨论进一步说明，drain 期间新 signal 持续到达会让 workflow task 无法完成，服务端会拒绝本次完成或把 signal 带到下一 run。来源：<https://docs.temporal.io/design-patterns/continue-as-new>、<https://community.temporal.io/t/passing-signals-in-continueasnew/14968>
- iWF Continue-As-New 指南：建议在一个 workflow task 内排空所有已接收 signal，且先 join 子线程再排空 signal，避免 drain 期间的阻塞调用引入新 signal 丢失窗口。来源：<https://github.com/indeedeng/iwf/wiki/ContinueAsNew-in-Temporal-(or-Cadence)-workflow>
- DBOS：workflow、队列、定时器和人工等待建在 Postgres 上，数据库写入与 checkpoint 可原子提交；外部副作用仍需幂等键。来源：<https://www.dbos.dev/>
- LangGraph：checkpointer 保存线程级图状态，Store 保存跨线程偏好；生产用 PostgresSaver，内存 saver 重启即丢，检查点需要保留策略。来源：<https://docs.langchain.com/oss/python/langgraph/persistence>
- Microsoft Durable Task：Agent session 是 durable entity，支持数小时到数周的人工审批；entity state 上限 1 MB，流式 token 可能先于 durable commit，外部副作用不是 exactly-once。来源：<https://learn.microsoft.com/en-us/azure/durable-task/sdks/durable-agents-microsoft-agent-framework>
- OpenHands Software Agent SDK：事件溯源 + deterministic replay，单一可变 ConversationState，工具规格与执行器分离，暂停/恢复与审批是 runtime 能力。来源：<https://arxiv.org/abs/2511.03690v2>

这些系统的共同点不是“通知即授权”，而是把等待、唤醒和继续执行拆成不同的耐久事实。Northstar 采用同样的分层：signal 只改变等待状态，不携带、不存储、也不代替 approval token。

## 设计决策

### 为什么用独立 JSONL 账本

`EventStore` 的 run/step 事件已经能表达 `run.waiting` 和 `step.waiting`，但它的 payload 只保存 digest，不保存 signal 名称、截止时间或 payload；把这些字段塞进现有事件会改变 schema 或依赖 blob 旁路。新账本用 `northstar.durable-wait.v1` 的完整记录保存这些字段，避免让等待语义寄生在 checkpoint 或 transcript 中。未来可以把账本摘要映射为 `step.waiting`/`step.started` 事件，或把记录摘要写入 EventStore，而不是现在强行合并两套状态机。

### Sealed head 与历史承诺

每次追加后，writer 依次执行：ledger `fsync` → 目录 `fsync` → 临时 head 文件写入与 `fsync` → `renameat` 原子替换 `waits.head` → 目录 `fsync` → 重新读取并验证。head 的 schema 是 `northstar.durable-wait-head.v1`，绑定 `ledger_bytes`、`record_count` 和 `ledger_digest`（SHA-256）。

head 是恢复承诺：格式合法但被截短到旧 JSONL 前缀的历史会 fail-closed，不能被误认为“还有一个未决 wait”。head 与完整 JSONL 不是跨文件原子事务；它们的提交顺序只保证“没有 head 的字节不算已提交”，不保证 ledger 与 head 在任意掉电点同时可见。

### 身份与幂等

`wait_id = sha256(run_id \0 step_id \0 kind \0 signal_name \0 deadline_at)`（generation 0）。可选的 `generation` 为非负整数；大于 0 时在身份材料末尾追加 `generation:<n>`，从而为同一步骤的重复等待提供独立身份。generation 0 不加后缀，保持旧记录字节兼容。同一组参数重复创建是幂等的；同一步骤已有另一个 active wait 时拒绝（跨 generation 也一样），避免两个消费者都以为拥有同一个唤醒权。`signal` 只接受匹配的 signal 名称和 generation；重复 signal 只有 payload digest 相同才幂等，否则冲突。`cancel` 和 `timed_out` 都是终态，不能再转换。

### 时间与时钟

所有时间是非负整数 epoch 秒。timer 的 `deadline_at` 必须晚于 `created_at`；`signal`/`cancel` 的 `now` 早于 `created_at` 时拒绝，避免时钟回拨把终态写成过去。`poll()` 在 `now >= deadline_at` 时把 waiting 转成 timed_out；`expire()` 供 supervisor 周期扫描。没有使用 monotonic clock，因为跨进程恢复需要可比的时间；时钟同步仍是宿主责任。

### 文件安全与目录锚定

最终目录必须是当前用户所有、权限恰好 0700；ledger、head 和永久锁必须是 0600、单链接普通文件。所有文件通过逐组件打开的 directory FD 和 `O_NOFOLLOW` 访问，拒绝 symlink、FIFO、硬链接、错误属主、组/其他可读以及损坏 JSON。

目录锚定比“最终目录 0700”更强：从 `/` 开始逐级打开并校验每个祖先，要求属主是 root 或当前用户，且不能被其他用户 rename。组/其他可写但没有 sticky bit 的父目录会被拒绝；root 所有的 sticky `/tmp` 这类共享目录允许。最终目录的 `(st_dev, st_ino)` 绑定到 `WaitLedger` 实例，目录在两次操作之间被替换时 fail-closed。

永久锁文件内保存随机 generation token。仅比较 `(st_dev, st_ino)` 不够：本地文件系统在 `unlink` 后会立即复用 inode。新实例可以继承已有 token；已经持有 token 的实例看到空 token 或不同 token 时，判定锁被替换并拒绝。锁 token 在 `flock` 保护下初始化，两个进程同时首次打开时只有一个写入，另一个继承。

这些检查是协作式本机边界，不是对同 UID 持续篡改私有目录的防御。`O_NOFOLLOW` 不能阻止目录被 rename；祖先权限、实例 inode 绑定和锁 token 让跨用户或可观察的替换 fail-closed，但不能让被攻陷的同 UID 进程变得可信。ledger 根应放在宿主可信、agent 不可写的位置。

### 提交不确定、回滚与显式恢复

`WaitCommitUncertain` 表示追加可能已到达存储，但没有完整提交。writer 在能证明 head 尚未发布时回滚：

- 首次创建且尚未写 head：删除本次创建的 ledger（空文件或半写文件），下一次读取看到干净的空历史。
- 已有 ledger 且 head 未发布：把 ledger 截回上一提交的字节前缀，旧 head 仍然精确匹配。
- 无法回滚（例如 head rename 后验证失败）：保留现场，交给 `recover()`。

`recover()` 是显式修复，不是普通读取的一部分：

- head 存在且其承诺的前缀长度、记录数和摘要都匹配：`head.ledger_bytes` 之后的字节是未提交后缀，`ftruncate` 截断并 `fsync` 文件与目录；返回 `truncated_uncommitted`。
- ledger 为空且没有 head：删除空文件，返回 `removed_empty_ledger`。
- ledger 非空且没有 head：可能是首次 head 提交失败，也可能是 head 被删除；默认抛 `WaitUncommittedHistory`，只有调用方确认首次追加失败并显式传入 `allow_uncommitted_reset=True` 才删除，返回 `reset_uncommitted`。
- head 损坏、前缀与 head 不匹配、ledger 比 head 短：继续 fail-closed，不自动修复，必须从独立保留的副本恢复。
- 已完全匹配：返回 `unchanged`，不写任何字节。

`poll()` 在到期时会追加正常的 `timed_out` 转移；`reconcile()`、`list_active()` 不做状态转移。三者都不修复提交协议：不截断字节、不删除账本、不发布 head。`reconcile()` 是 `WaitCommitUncertain` 之后的严格比较操作：需要修复时先 `recover()`，再比较返回的 wait identity、payload 和状态与调用方原本意图是否一致。

`health()` 是给 supervisor 的只读边界诊断，不是 `recover()` 的替代品。它返回 `WaitLedgerHealth`：状态为 `empty`（没有账本或空的无 head 文件）、`ok`（账本与 head 完全匹配）、`uncommitted_tail`（head 已提交但尾部有未提交字节）或 `uncommitted_history`（非空但无 head，含义无法证明）；同时给出 ledger/committed 字节数、已提交记录数、当前 active wait 数、未提交后缀字节数和 head digest。它不追加、不截断、不删除、不发布 head；损坏、短于 head 或与 head 不匹配的历史继续抛 `WaitError`。`uncommitted_history` 只是“需要独立证据”的警告，不能据此自动重置。

`budget()` 把同一 committed boundary 转成 continue-as-new 的预警信号。Temporal 在 51,200 事件/50 MB 上限的 20%（10,240 事件/10 MB）开始警告；Northstar 使用更小的本地上限 10,000 条/64 MiB，但保留同样的两阶段信号：20% 为 `warning`，80% 为 `continue_as_new_suggested`，任一硬上限耗尽为 `at_limit`。`uncommitted_tail`/`uncommitted_history` 不算可继续状态，必须先显式恢复。预算只读，不执行 rollover；本切片另实现了第一阶段的 `continue_as_new()`，但它要求先排空 active waits，尚不携带 live wait 或 signal backlog。

### Generation：重复等待的显式身份

Restate 的 signal 可以被多次 resolve，每次 `await` 接收下一次 resolution；awakeable 则是一次性唯一 token。Northstar 的账本不实现信号队列，而是把每一轮等待做成独立记录。`generation` 字段让同一 run/step/signal 的第二轮等待拥有不同的 `wait_id`，避免第一轮已 signalled 的终态记录把第二轮误判为“已解决”。`signal`、`cancel`、`poll`、`reconcile` 都按 generation 精确匹配；`list_active` 和 `cancel_run` 覆盖所有 generation。`AgentLoop` 现在把 generation 绑定到该 step 已持久化的 durable wait 数（第一轮 0，第二轮 1），并把 `max_approval_rounds` 作为显式上限；默认仍为 1，多轮必须由宿主显式开启。

### 与 AgentLoop 的审批等待集成

`AgentLoop(..., wait_ledger=None)` 和 `AgentHarness(..., wait_ledger=None)` 保持向后兼容。高风险 action 抛 `ActionAwaitingApproval` 时，loop 先写 `step.awaiting_approval`，带可验证的 `wait_signal_name="approval"` marker，再创建空 payload 的 wait。

恢复时，marker 存在就必须 poll ledger：

- `waiting`：原样返回，不写 `loop.started`，不调用 action。
- `signalled`：允许重新调用原 `ActionGateway`；gateway 仍要完整校验 approval token、审批人、input digest、policy revision 和到期时间。
- `timed_out`/`cancelled`/`missing`/`corrupt`/`mismatch`：fail-closed 写 `loop.failed`。

创建 wait 时若遇到 `WaitCommitUncertain`，loop 调用一次 `recover()`，然后对同一 run/step/signal 做一次幂等重试；仍失败则写 `approval_wait_unavailable`。signal 不携带、不存储、也不代替 approval token。已 signal 后再次得到 `ActionAwaitingApproval` 时，如果 `max_approval_rounds` 允许，loop 用 generation=1 创建下一轮等待；否则在创建新 wait 之前写 `approval_rounds_exhausted`。默认 `max_approval_rounds=1`，保持“不确定的 provider 不能无限等待”的边界。

`AgentLoop.run()`/`resume()` 在完整执行期间持有 `<evidence>.execution.lock` 的 `flock`，防止两个恢复者同时消费同一个已 signal 的审批等待并重复执行高风险 action。证据 append 仍使用短锁 `<evidence>.lock`。这是协作式本机串行化，不是外部效果幂等保证；宿主绕过 `AgentLoop` 直接调用 action 时，锁不提供保护。

### 早到信号与 signal-with-start

Restate 的 external events 文档明确说，signal 可以在 invocation 开始等待之前或之后到达，并把每个 resolution 持久化到被接收；Temporal 的 Signal-With-Start 也把“启动/定位目标 + 投递信号”做成一个操作。当前 Northstar 的 `signal()` 对不存在的 wait 抛 `WaitNotFound`，因此审批 webhook 在 loop 创建 wait 之前到达时会丢失唤醒；如果 wait 没有 deadline，最坏情况是永久等待。

本切片已增加 `signal(..., deadline_at=..., create_if_missing=True)`：在锁内先写空 payload 的 waiting 记录，再写 signalled 转移；之后的 `wait_for_signal()` 用同一 identity 读取已 signalled 的 wait。`deadline_at` 参与 identity，因此调用方必须与 waiter 使用同一个 deadline；已有终态 wait 的 step 拒绝隐式重建，避免一个早到信号重置已经超时或取消的历史。它仍不授予执行权限：ActionGateway 仍要校验 approval token、审批人、input digest 和到期时间。当前 `AgentLoop` 仍要求创建时 `waiting`，已 signalled 的同 generation wait 会以 `approval_wait_already_resolved` fail-closed；generation 让不同轮次不会互相复用，但“在 waiter 创建前到达的当前轮信号”尚未接入 loop。要安全接入，需要宿主提供明确的轮次/attempt 选择，而不是让 loop 猜测早到信号属于哪一轮。需要补的测试包括早到信号后 waiter 直接返回 signalled、重复 signal 幂等、deadline 不匹配拒绝、已有终态历史拒绝、第二次追加失败后重试。

### WaitRef 与 runtime journal 绑定

`WaitRef`（`northstar.durable-wait-ref.v1`）是等待账本面向 journal 的不可变引用，包含 run、step、`wait_id`、generation、kind、signal name、deadline、`deadline_digest`、turn 和 attempt。它不复制 `WaitDecision` 的可变 status/payload，因此不能被当作“等待已经 signalled”或“允许执行”的证据；恢复仍要 `reconcile()` 后逐字段比较。`preview_wait()` 只派生引用，不写账本；`reference()` 只读最新记录，不触发 timeout 转移。

`WaitJournalBridge` 把顺序写死为：先追加 `step.waiting`（带 `wait_ref`），再创建同 identity 的 wait。journal 追加失败时账本完全不写；wait 创建失败时 marker 保留为证据，后续恢复必须 fail-closed，不能重新派发 action。只有可证明的 `WaitCommitUncertain` 才允许 `recover()` 后用同一 identity 重试一次。`RuntimeJournal.wait_ref()` 读回 marker，`resume_wait()` 用 `reconcile()` 做只读比较，缺失、step/generation/signal/deadline 任一不匹配都拒绝。checkpoint 可以携带同一引用，`verify_checkpoint_binding(..., expected_wait_ref=...)` 会拒绝被替换或伪造的引用。

这仍是单机绑定，不提供 dispatcher、租约协议、跨主机 fencing 或 exactly-once；也不把 runtime 的 retry `step.waiting` 自动变成 durable approval wait。runtime 的 `StepJournal` 协议只增加了可选 `wait_ref`，现有 retry/compaction 路径不传它，旧事件字节不变。

### Continue-As-New 第一阶段：关闭源账本，建立空目标

Temporal 的 Continue-As-New 会完成当前 Workflow Execution，并在同一个 Workflow ID 上原子启动一个新 execution；新 execution 从空历史开始，调用方必须显式传递最小状态，且应先排空未处理 signal。Northstar 的第一阶段刻意更窄：不启动调度器、不复制 live wait、不搬运 signal，只做“源账本关闭 + 目标空账本 + 双向 digest 绑定”。

`continue_as_new(destination, now, reason="")` 的前置条件是：

- 源 ledger 非空、head 存在且与 committed prefix 完全匹配；
- `len(raw) == head["ledger_bytes"]`，没有未提交后缀；
- 没有任何 `waiting` 记录，即 active wait 必须已经 signal、cancel 或 timeout；
- 目标必须是绝对路径，不能等于源目录，也不能位于源目录内；
- 目标必须是当前用户所有的 0700 空目录；不存在时逐组件用 `O_NOFOLLOW` 创建。

提交顺序：

1. 在目标目录写 `continuation.json`（`northstar.durable-wait-continuation.v1`），绑定 `source_head_digest`、`source_records`、`source_bytes`、`created_at`、`reason` 和 `manifest_digest`。写入使用临时文件 + `fsync` + `renameat` + 目录 `fsync` + 重读验证。
2. 在源目录写 `waits.continued`，额外绑定目标绝对路径，使用同样的原子写入协议。

这不是跨目录原子事务。目标写成功但 marker 未发布时，源仍然是权威账本，目标是一个带 manifest 的 orphan；调用方可以重试到另一个空目标，或先检查 `continued_to()`。marker 一旦发布（即使目录 `fsync` 结果不确定），源账本永久关闭：`_locked()` 检测到 marker 就抛 `WaitLedgerContinued`，所有变更操作都不能再写源；`health()`、`budget()`、`continued_to()` 保持只读。`continued_to()` 还会校验 marker 的 `source_head_digest`、`source_records`、`source_bytes` 与当前源 head 完全一致。marker 缺失、损坏、未知字段、非绝对目标、非法 digest、非法计数或 head 不匹配均 fail-closed；`_locked()` 只检查 marker 是否存在，所以 marker 损坏时源也不会被重新打开。

默认模式下目标 manifest 本身不是新的 wait 记录，也不创建 `waits.jsonl` 或 `waits.head`；`WaitLedger(destination)` 第一次写 wait 时才建立这些文件。`carry_active=True` 时目标会在 manifest 之前 seed `waits.jsonl`/`waits.head`，但仍然是一个正常的 `WaitLedger`，不是复制源历史的半成品。当前不验证 marker 指向的目标内容，也不把 marker 当作签名；它是本地可信文件系统上的提交证据，不是跨主机证明。

### Continue-As-New 第二阶段：携带 waiting/signalled 等待

Temporal 的 Continue-As-New 要求先排空 signal，且信号在 continue 期间到达时服务端会拒绝本次完成或把信号带到下一个 run；iWF 的实践进一步强调“在一个 workflow task 内排空 signal、先 join 子线程再排空 signal”。Northstar 的单机账本用显式重定向实现类似边界：源锁覆盖快照、目标 seed、manifest 和 marker，所有 signal 调用都必须先拿源锁，因此它们要么在快照前完成，要么在 marker 发布后看到 `WaitLedgerContinued`。

`continue_as_new(..., carry_active=True)` 的行为：

- 从源状态中取最新 `waiting`/`signalled` 记录，最多 `MAX_CARRIED_WAITS=64` 个；`timed_out`/`cancelled` 不复制，避免把已完成历史重新带回新账本。
- 每个 `signalled` 记录先重建一条空 payload 的 `waiting` 前置记录，再写原 `signalled` 记录；这样目标 `_derive()` 仍按“第一条 waiting、终态只能从 waiting 转移”的状态机重建，且保留原 payload、generation、deadline 和 source。
- 目标先 seed `waits.jsonl` 与 `waits.head`，再写 manifest；manifest 和源 marker 都绑定排序后的 `carried_wait_ids` 与 `destination_head_digest`。schema 升为 `northstar.durable-wait-continuation.v2`，读取器仍接受不带 carried 字段的 v1 marker。
- `continued_to()` 除校验源 head 外，还确认每个 carried wait 在源中仍存在且状态为 `waiting`/`signalled`；篡改列表或 digest 会 fail-closed。
- marker 发布后，源的所有变更操作抛 `WaitLedgerContinued`，异常携带目标绝对路径；调用方可用 `WaitLedger(error.destination)` 对目标重试 signal/poll/wait。一个 wait 仍只保留一次 observation，不构成多信号队列。

这不等于完整的 Temporal 语义：没有服务端信号重放、没有跨主机路由、没有自动 join 子任务/线程，也没有跨目录原子事务。它只保证单机本地账本在显式调用方协作下的源关闭与目标重定向。

### 边界

- 不做信号投递保证；信号是账本事实，不是消息队列。
- 不做定时器线程；调用方或 supervisor 负责在 `deadline_at` 之后调用 `poll()`/`expire()`。
- 不保存任意大 payload；上限 4 KiB，超出拒绝。
- 不自动恢复 run；恢复器读取 `list_active()` 后仍需结合 lease、transcript 和 checkpoint 决定是否继续。
- 单机、受信任本地 POSIX 文件系统；代码不主动识别或拒绝 NFS/CIFS/FUSE，跨主机需要数据库或真正的分布式协调层。
- 不提供跨文件事务、分布式锁、跨主机 fencing、调度器或 exactly-once；`waits.head` 与 `waits.jsonl` 的提交顺序只界定“哪些字节算已提交”。
- Continue-As-New 默认模式不携带 active waits；`carry_active=True` 只携带最多 64 个 waiting/signalled 记录，不搬运多信号队列、子任务线程或未处理外部事件，也不保证跨目录原子性；源 marker、目标 manifest 与目标 seed 是独立提交。
- 同 UID 且能持续改写私有目录的对手不在威胁模型内；ledger 根必须放在 agent 不可写的位置。

## 测试与验证

`components/northstar-durable-run/tests/test_durable_wait.py` 91 项，覆盖：

- 信号创建/轮询/幂等、错误 signal、重复创建与冲突、timer 到期、deadline 后 signal 拒绝、取消、未知 wait、重开恢复、active 排序、批量 expire、时钟回拨、非法形状。
- 权限、组可读、symlink 目录/文件/锁、FIFO、硬链接、缺失 POSIX 原语、有界锁超时。
- 短写、零进度、部分写、ledger/head/directory `fsync` 成功后报错、head rename 成功后报错、目录层级 fsync、密封 head、记录/字节预算。
- `recover()` 的未提交后缀截断、空账本清理、无 head 历史拒绝与显式重置、损坏/不匹配 head 拒绝、完全匹配不变。
- 共享可写父目录拒绝、sticky 共享目录允许、目录替换检测、锁 token 替换检测。
- 真实多进程 create/signal 竞争；signal-with-start 早到信号、重复 signal 幂等、deadline 不匹配拒绝、已有终态历史拒绝、第二次追加失败重试；cancel_run 批量取消、到期优先级和时钟回拨；health 的空账本/正常/未提交后缀/无 head 历史分类与不修改断言；generation 的多轮身份、跨 generation 活动冲突、按 generation 定位 signal-with-start、边界校验和旧记录兼容。
- budget 的空账本、20% 预警、80% continue-as-new 建议、硬上限、未提交后缀阻断建议和不写账本断言。
- continue-as-new 的成功轮转、源写拒绝、目标新账本可写、active wait 拒绝、未提交历史拒绝、空源拒绝、同目录/子目录拒绝、非空目标拒绝、marker 篡改/head 不匹配 fail-closed、marker 预发布失败后源仍可用、目标 manifest 目录 `fsync` 不确定时成为 orphan、marker 目录 `fsync` 不确定时源仍关闭、已轮转预算不再建议轮转。
- continue-as-new 的 waiting/signalled 携带、目标状态重建、异常目标重定向、64 个等待上限、非布尔 `carry_active` 拒绝、marker 中未知 carried wait 拒绝、旧 v1 marker 兼容、携带模式 manifest 失败后目标成为 seeded orphan 且源仍可写。
- 两个恢复者并发只能执行一次高风险 action（在 `test_awaiting_approval.py`）。
- `test_wait_journal.py` 10 项：WaitRef 往返与篡改拒绝、preview 只读、journal 记录/读回、turn/attempt 不匹配拒绝、checkpoint 引用验证、bridge 的 begin/resume、journal 失败不创建 wait、marker 无账本记录 fail-closed、过期 deadline 不写 marker、提交不确定恢复重试、checkpoint 缺失 wait 拒绝。

验证命令与结果：

```text
cd components/northstar-durable-run
PYTHONPATH=. python3 -m unittest \
  tests.test_durable_wait tests.test_awaiting_approval tests.test_agent_loop -v
Ran 121 tests ... OK

PYTHONPATH=. python3 -m unittest discover -s tests -p 'test_*.py'
Ran 659 tests ... OK
OK (skipped=11)

cd ../northstar-agent-runtime
PYTHONPATH=.:tests:../northstar-durable-run python3 -m unittest tests.test_runtime_step_journal
Ran 41 tests ... OK
```

`python3 tests/docbuild.py build` 与 `verify` 通过，`durable_wait` 已加入 durable-run 的公开 API manifest；`git diff --check` 无输出。
