# Runtime step journal 与 `--resume` 恢复架构（v1 设计稿）

> 状态：2026-12-13 更新；v1a、v1b、v1c、v1d 与 v1e 均已实现（v1d 为现代 MCP `subscriptions/listen` 长连接切片，v1e 为现代 HTTP 配置导入切片）。基线是 v0.9 的 run 级 durable journal（提交 `1c922746`）。本文定义 v1 的组件边界、事件模型、崩溃窗口、恢复算法和测试矩阵，并在第 16 节记录实施状态。

## 1. v1 要解决的问题

v0.9 已经能把一次 kernel run 映射成 `run.created`、`run.started`、`run.finished|failed`。这条历史能回答“这个 run 有没有开始、有没有结束”，但不能回答下面几个问题：

- 崩溃时正在执行第几个 turn，模型调用是否已经返回；
- 哪些工具已经授权、哪些已经真正开始执行、哪些已经返回结果；
- 一个 `tool.started` 后面没有 `tool.completed`，是工具没有执行，还是执行了但结果没来得及写；
- session transcript 里的 tool_result 与 durable journal 是否指向同一次工具效果；
- `--resume` 应该跳过哪些工具、重放哪些工具、拒绝哪些工具。

现有 runtime 的 `--resume` 只读 session transcript，`--resume-from` 只读 turn 边界 checkpoint。两者能恢复“对话状态”，但不能证明“工具效果状态”。`--allow-checkpoint-tool-replay` 让调用者显式承认工具可能被再次调用，却没有办法告诉调用者哪些工具其实已经完成。v1 要补的正是这一层：**让每个 turn 和每个 tool 都有可核对的 step 生命周期，并让 `--resume` 在 transcript、checkpoint、journal 三者之间做保守对账。**

v1 的目标如下。

| 目标 | 内容 |
| --- | --- |
| G1 稳定身份 | 每个 turn、tool call、重试 attempt 都有稳定 ID；同一逻辑 step 跨 resume 不换身份 |
| G2 显式生命周期 | authorized、started、completed、failed、denied、unknown 各有事件，不把未知状态写成成功或失败 |
| G3 保守恢复 | 已提交工具不重放；结果缺失时能从 transcript 或缓存补证；无法证明的变更型工具默认拒绝重试 |
| G4 确定性顺序 | 并行工具批次的事件顺序由 assistant 消息中的调用顺序决定，不由 handler 完成顺序决定 |
| G5 组件边界 | runtime 拥有 turn/tool 语义；durable-run 拥有事件、租约、幂等和结果缓存；kernel 只拥有进程事实 |
| G6 kernel 可接入 | guest 不能直接写宿主 journal；通过宿主持有的 socket 桥接，宿主写 run 级事实，runtime 只提交 step 声明 |

v1 明确不做下面这些事情。

- 不承诺端到端 exactly-once。durable journal 只能做到“从自己的记录里最多重放一次”；外部效果是否只发生一次，取决于接收方是否按 idempotency key 去重。没有去重接收方时，变更型工具的模糊状态必须拒绝，而不是猜。
- 不承诺模型输出可确定性重放。模型调用不是幂等效果，重试会产生新的 token、成本和不同的输出；journal 记录的是“这次尝试发生过”，不是“这次输出可以复现”。
- 不把 prompt、工具参数、工具输出全文写进事件。journal 是 digest-first 的效果账本，不是第二份 transcript。
- 不用 journal 替代 session transcript 或 checkpoint。三者各自回答不同问题，缺一不可。
- 不在 v1 做跨宿主租约、网络文件系统上的 fencing、分布式锁或跨机器 exactly-once。
- 不把 `durable_resume.py` 的 LangGraph 风格 `DurableRunner` 强行套到 runtime 主循环上。runtime 的循环不是预先声明的图，模型调用、工具批次和审批都是运行时决定的；v1 复用 `EventStore`、`LeaseManager`、`ToolEffectLedger` 这些原语，而不是让 runner 接管 `loop.py`。

## 2. 三件事实与一个写者

v1 的恢复逻辑建立在四个对象上。把它们混成一个“状态文件”会让崩溃窗口无法解释，所以这里先固定职责。

| 对象 | 回答的问题 | 权威内容 | 不能证明什么 |
| --- | --- | --- | --- |
| Session transcript | 模型看到了什么、工具返回了什么 | append-only JSONL、hash chain、tool_result、计数器 | 工具效果是否真的发生；synthetic result 不是效果证明 |
| Turn checkpoint | 哪个完整 turn 边界可以恢复、当时花了多少 | transcript_len/digest、turns/tool_calls/cost、lineage、graph hash | 边界之后正在执行的 step 状态 |
| Durable step journal | 哪些 step 被授权、开始、完成、失败或未知 | EventStore 事件、幂等键、blob、工具结果缓存 | 完整对话上下文；模型为什么这样回答 |
| Lease | 谁有资格继续写 | `LeaseManager` 的单写者租约、fencing token、心跳 | 跨宿主所有权；v1 只支持本机 POSIX 文件系统 |

一条恢复规则贯穿全文：**transcript 是对话状态，checkpoint 是完整 turn 的边界，journal 是效果账本，lease 是写者权威。** 恢复时不能只看其中一个。checkpoint 的 digest 证明 transcript 前缀没有变；journal 的 head 证明效果账本没有丢；lease 证明当前进程有资格继续写。

```mermaid
flowchart LR
    Loop[AgentRuntime loop] --> Session[(Session JSONL)]
    Loop --> Journal[(Durable step journal)]
    Loop --> Checkpoint[(Turn checkpoint)]
    Checkpoint -. transcript digest .-> Session
    Checkpoint -. journal sequence + head digest .-> Journal
    Resume[Resume planner] --> Session
    Resume --> Checkpoint
    Resume --> Journal
    Resume --> Lease[Lease + fencing]
```

### 2.1 组件边界

runtime 不应该在普通运行路径上强依赖 durable-run。v0.9 的 `kernel_journal.py` 已经证明可以用懒加载适配器保持这个边界；v1 继续沿用。

| 位置 | 职责 | 依赖方向 |
| --- | --- | --- |
| `components/northstar-agent-runtime/step_journal.py`（新增） | 定义 `StepJournal` 协议、事件 DTO、空实现和 socket 客户端 | 不导入 durable-run |
| `components/northstar-agent-runtime/loop.py` | 在 turn/tool 边界调用协议；不关心事件如何落盘 | 只依赖协议 |
| `components/northstar-durable-run/runtime_journal.py`（新增） | 把协议实现为 EventStore + LeaseManager + ToolEffectLedger | 依赖 durable-run 内部模块 |
| `components/northstar-durable-run/step_bridge.py`（新增） | 宿主侧 socket 接收器；校验帧、写 journal、维护 open-step 表 | 依赖 runtime_journal |
| `components/northstar-agent-runtime/kernel_run.py` | kernel run 的宿主包装；持有 run 级 lease，启动 bridge | 懒加载 durable-run |
| `components/northstar-durable-run/kernel_journal.py` | 保留 v0.9 API；内部抽成通用 `RunJournal` | 不依赖 runtime |

直接运行时，`loop.py` 通过 `step_journal.py` 的进程内实现调用 `runtime_journal.py`；kernel 运行时，`loop.py` 通过同一个协议走 socket，宿主 `kernel_run.py` 的 bridge 线程写 journal。`loop.py` 不需要知道自己在不在 kernel 里。

### 2.2 为什么不直接用 `DurableRunner`

`durable_resume.py` 解决的是图式工作流的 checkpoint、pending writes、`Command(resume=...)` 和中断恢复。它的前提是步骤在运行前已经声明，执行器可以在恢复时按图重放。runtime 的 turn 是模型决定的：下一步调用哪个工具、要不要并行、是否触发审批，都要等模型返回后才知道。把 loop 包进 `DurableRunner` 会产生两套状态机：一套管图，一套管 turn/tool，恢复时很难说哪套是权威。

v1 只复用 durable-run 的底层原语：

- `EventStore`：单 run 的 append-only 事件流、连续 sequence、幂等键、blob 引用；
- `LeaseManager`：单写者租约、TTL 心跳、fencing token；
- `ToolEffectLedger`：`tool.started/completed/failed` 的三态效果账本、结果缓存、重放；
- `BlobStore`：大 payload 的内容寻址存储。

`DurableRunner` 继续服务它原本的图式场景。runtime 的恢复规划器是一个新的 `RuntimeResumePlanner`，不冒充 `DurableRunner.resume()`。

### 2.3 实现挂点

设计需要落到现有 `loop.py` 的具体边界上。v1 不重写主循环，只在下面这些位置插入协议调用；每个调用点都必须能在 journal 不可用时决定“继续”还是“在花费前失败”。

| 位置 | 现有职责 | v1 新增动作 |
| --- | --- | --- |
| `AgentRuntime.run()` | 创建 `_RunState`、打开 session | 打开/恢复 journal，写 `run.started`，把 binding 放进 `session_start` |
| `_events()` turn 循环 | 预算、取消、生成、工具批次 | 写 turn `step.started`、`step.finished`；在 checkpoint 前完成 journal 写入 |
| `_generate()` / provider 重试路径 | 模型请求、重试、usage 记账 | 可重试错误写 `step.waiting`，重试写新的 `step.started` attempt |
| `_run_tool_batch()` | 选择串行或并行批次 | 按 assistant 顺序写 `step.planned`；并行批次维护 ordinal 缓冲 |
| `_authorize_tool()` | PreToolUse、权限门、hook | 批准后写工具 `step.started`；拒绝写 `step.cancelled outcome=denied` |
| `_dispatch()` | 授权后执行 handler、governed runner | 在 handler 前写 `tool.started`；handler 返回后写 `tool.completed` |
| `_finish_tool_result()` | 生成 ToolResultBlock/ToolCallReport | 写工具 `step.finished`/`step.failed`，记录 result digest |
| `_checkpoint()` | 构建 turn 边界 checkpoint | 把 journal head、step frontier、lease epoch 放进 `durable` 字段 |
| `_delegate()` | 启动子 agent | 创建子 run，写 `parent_run_id`/`parent_step_id`，先完成子 run 再写父结果 |
| `_close_run()` / 终态路径 | 写 ResultMessage、关闭 session | 写 `run.finished`/`run.failed`，释放租约和 bridge |

主要代码位置：

- [runtime loop.py](../../components/northstar-agent-runtime/loop.py)：`_events()`、`_generate()`、`_run_tool_batch()`、`_authorize_tool()`、`_dispatch()`、`_finish_tool_result()`、`_checkpoint()`。
- [checkpoints.py](../../components/northstar-agent-runtime/checkpoints.py)：`build()`、`select()`、`prepare_resume()`、`_checkpoint_key()`。
- [sessions.py](../../components/northstar-agent-runtime/sessions.py)：append-only JSONL、hash chain、`transcript()`、`resume_transcript()`。
- [shutdown_unwind.py](../../components/northstar-agent-runtime/shutdown_unwind.py)：悬空 tool_use 的 synthetic result。
- [durable_resume.py](../../components/northstar-agent-runtime/durable_resume.py)：通用图式恢复；v1 只参考其幂等/中断语义，不作为 loop 执行器。
- [kernel_run.py](../../components/northstar-agent-runtime/kernel_run.py)：kernel 包装、run 级 journal、宿主路径检查。
- [durable_contract.py](../../components/northstar-durable-run/durable_contract.py)：`RunContract`、`StepContract`、`EventContract`。
- [event_store.py](../../components/northstar-durable-run/event_store.py)：事件 append、sequence、幂等、状态派生。
- [tool_ledger.py](../../components/northstar-durable-run/tool_ledger.py)：三态效果账本、结果缓存、ambiguous 重试语义。
- [kernel_journal.py](../../components/northstar-durable-run/kernel_journal.py)：v0.9 run 级 journal、租约、fencing、lost 处理。

## 3. 身份模型

v1 的事件必须能跨进程、跨 resume、跨 fork 对上号。身份层级如下。

| 身份 | 作用域 | 生成规则 | 是否跨 resume 稳定 |
| --- | --- | --- | --- |
| `task_id` | 一个用户任务 | 调用者提供，或由 session/run 派生 | 是 |
| `thread_id` | 一条对话 lineage | 首个 session 的 id，fork 继承 | 是 |
| `run_id` | 一次执行尝试 | durable journal 的目录名和事件流身份 | 同一 session 的 `--resume` 复用；fork 新建 |
| `turn_id` | 一个 turn | `turn:<n>`，n 从 1 开始，resume 后继续父 lineage 的编号 | 是 |
| `tool_step_id` | 一个工具调用 | `tool:<turn>:<ordinal>:<call_id>` | 是 |
| `attempt` | 同一逻辑 step 的第几次尝试 | 从 1 开始，每次显式重试加 1 | 是，历史 attempt 保留 |
| `event_id` | 一条事件 | 宿主生成 UUID/ULID | 不要求跨重启相同 |
| `idempotency_key` | 一条事件的去重键 | 由 run/turn/tool/attempt/phase 确定性拼接 | 是 |

几条硬规则：

1. **`run_id` 不能复用于另一条执行 lineage。** 同一 session 的 `--resume` 是继续同一个 run，追加 `run.fenced` 后继续写；`--resume-from` 是 fork，必须新建 `run_id`，并把旧 run 写进 `parent_run_id`。把 fork 写进父 run 会让父历史的 step 集合和子历史的 step 集合混在一起，之后无法判断哪个分支完成了哪个工具。
2. **`step_id` 不包含 attempt。** 一个工具的逻辑身份在重试前后不变，attempt 放在 idempotency key 和 payload 里。这样恢复时可以把同一 step 的多次 attempt 读成一条链，而不是误认为多个不同工具。
3. **`call_id` 来自 provider，进入 journal 前要做字符规范化和长度检查。** `ToolEffectLedger` 要求 `[A-Za-z0-9_-]{1,128}`，不允许冒号；不符合的 call id 用 `sha256_<前 16 位>` 替换，原始 id 放在 payload 的 `call_id_raw_digest` 里，避免截断后碰撞。这里不能写成 `sha256:<...>`，因为冒号会破坏 `tool:<call_id>:...` 的幂等键解析。
4. **同一 run 内 `call_id` 必须唯一，规范化后也不能碰撞。** 重复的 call id 在进入 journal 前拒绝；`ToolEffectLedger` 的 effect 键只含 call_id，不能用 turn/ordinal 补救，否则两个工具会共享同一个 started/completed 状态。
5. **turn 编号在 resume 后继续，不重置。** 现有 runtime 已经用 `state.turns` 让 resumed run 继续父编号；journal 必须使用同一个编号，否则 `max_turns` 和 checkpoint 的计数器会对不上。
6. **fork 的 turn 编号从 checkpoint 的 `turns` 继续。** fork 是新的 session，但它继承 checkpoint 的已消耗计数；journal 的 `turn:<n>` 也从同一个 n 开始，父 run 中 checkpoint 之后的 turn 不属于子 run。

`step_id` 的构造示例：

```text
turn:3
tool:3:0:toolu_01ABC
tool:3:1:toolu_01DEF
```

如果 `tool:3:1:toolu_...` 超过 128 字符，使用：

```text
tool:3:1:sha256_9f2c1d7a4b6e8c0d
```

payload 中保留 `call_id_digest`，恢复时用 digest 与 transcript 中的原始 call id 对齐。

## 4. 事件词汇与映射

v1 不新增 durable event type。现有 `EventContract` 的 `step.*`、`tool.*`、`run.*`、`checkpoint.created` 已经够用；新增事件类型会让 v2 历史在旧 reader 上直接报错，也会逼着 v1 做一次不必要的 schema 升级。拒绝、未知、重放这些语义放在 payload 的 `outcome` 字段里，step 状态和 tool 账本仍然保持可推导。

### 4.1 事件表

| event_type | step_id | status | 写入时机 | 关键 payload |
| --- | --- | --- | --- | --- |
| `run.created` | `__run__` | planned | journal 打开、任何 turn 之前 | task/thread/run、deadline、scope |
| `run.started` | `__run__` | running | runtime 真正开始执行 | session_id、provider/model、policy revision |
| `run.fenced` | `__run__` | running | resume 取得租约后 | `reason=resume`、previous_owner、lease_epoch、resume_from |
| `run.finished` | `__run__` | finished | 正常终态 | result subtype、turns、tool_calls、cost |
| `run.failed` | `__run__` | failed | 失败或 lost | reason、error_class、open_steps |
| `run.cancelled` | `__run__` | cancelled | 宿主取消且已到治理边界 | reason、turns、tool_calls |
| `step.planned` | `tool:...` | planned | assistant 消息已持久化，工具尚未授权 | turn、ordinal、tool、input_digest |
| `step.started` | `turn:<n>` | running | 发起模型请求前 | transcript_len、input_digest、attempt |
| `step.started` | `tool:...` | running | 权限门批准后、handler 前 | policy decision、input_digest、attempt |
| `step.waiting` | `turn:<n>` | waiting | provider 可重试错误、审批等待、恢复等待 | reason、attempt、next_attempt |
| `step.finished` | `turn:<n>` | finished | 工具结果已持久化、checkpoint 之前 | assistant_digest、tool ids、result_digest、usage/cost |
| `step.finished` | `tool:...` | finished | 工具结果被接受 | result_digest、result_is_error、duration_ms |
| `step.failed` | `turn:<n>` / `tool:...` | failed | 终态失败，或恢复判定为 unknown | outcome、error_class、ambiguous |
| `step.cancelled` | `tool:...` / `turn:<n>` | cancelled | 权限拒绝、未执行、取消 | outcome=denied/not_executed、denial_source |
| `tool.started` | `tool:...` | running | handler 即将执行，effect 可能开始 | tool、attempt、idempotency_key |
| `tool.completed` | `tool:...` | finished | handler 返回，结果已可缓存 | result_digest、result_is_error、adopted |
| `tool.failed` | `tool:...` | failed | handler 抛异常，或恢复判定 effect 模糊 | error_class、ambiguous、outcome |
| `checkpoint.created` | `__run__` | running | session checkpoint 写完后 | checkpoint_id、record_index、transcript_digest、sequence_before |

### 4.2 语义映射

下面几组映射是 v1 的核心约定，实现时不能各自发明。

**授权不等于执行。** `step.started` 写在工具 step 上，表示权限门已经批准、当前策略允许这次调用；它不代表 handler 已经运行。真正的效果边界是 `tool.started`。两者之间的崩溃窗口是安全的：没有 effect，恢复时可以重新授权。这个区分让“授权后崩溃”和“执行中崩溃”不会都被写成同一个未知状态。

**拒绝不是失败。** 权限门拒绝、策略拒绝、未执行，都写 `step.cancelled`，`outcome=denied` 或 `outcome=not_executed`，不写 `tool.started`。这样 tool ledger 不会把一次没有发生的 effect 记成 `failed`，恢复时也不会把它当成可重试的失败尝试。

**工具返回错误结果仍是完成。** handler 正常返回一个 `ToolResult(is_error=True)`，写 `tool.completed` 和 `step.finished`，payload 里 `result_is_error=true`。文件不存在、命令退出码非零、网络 404 都是“效果已经发生并且有结果”，不是“效果未知”。只有 handler 抛异常、进程被杀、结果没有写回，才是 `tool.failed` 或 unknown。

**未知不是失败。** 崩溃发生在 `tool.started` 之后、`tool.completed|failed` 之前，恢复时写 `tool.failed`，但 payload 必须带 `ambiguous=true`、`outcome=unknown`，同时写 `step.failed outcome=unknown`。`tool.failed` 在这里表示“这次 attempt 没有拿到可信结果”，不表示“外部效果一定失败”。默认恢复不会因为看到 `failed` 就自动重试；它先看 `ambiguous`。

**turn 重试不是 turn 失败。** provider 的可重试错误写 `step.waiting`，payload `reason=provider_retry`、`attempt=k`，退避后再写 `step.started`。`waiting -> running` 是 durable contract 允许的转换，因此不需要新增事件类型。只有重试耗尽或不可重试错误才写 `step.failed`。

**resume 是 fencing，不是新 run。** 同一 session 的 `--resume` 取得过期租约后，写 `run.fenced`，payload `reason=resume`、`previous_owner`、`lease_epoch`、`resume_from`。`run.fenced` 在 `EventStore._apply_event` 里是 state-neutral 的，正好表达“写者换了，但 run 没有重新开始”。如果旧 run 已经被别的进程写成 `run.failed`，`--resume` 拒绝；要换分支，使用 `--resume-from` 新建子 run。`EventStore` 为了兼容允许 `run.fenced` 在任意状态出现，但 runtime journal 不能把这种宽松当成许可：写之前必须确认派生状态不是 finished/failed/cancelled，否则拒绝，避免在终态历史后面追加一条 fence。

### 4.3 payload 契约

所有 runtime step 事件使用同一个 payload 外壳，schema 为 `northstar.runtime-step.v1`。字段按需出现，未发生的字段不写空值。

```json
{
  "schema": "northstar.runtime-step.v1",
  "kind": "turn",
  "agent": "main",
  "turn": 3,
  "ordinal": 0,
  "call_id": "toolu_01ABC",
  "tool": "Read",
  "attempt": 1,
  "outcome": "started",
  "input_digest": "sha256:...",
  "result_digest": "sha256:...",
  "transcript_len": 42,
  "session_record_index": 17,
  "checkpoint_id": "run-123:12",
  "policy_revision": "policy-7",
  "permission_source": "allow:read_only",
  "error_class": "",
  "duration_ms": 12,
  "cost_usd": "0.001200",
  "usage": {
    "input_tokens": 1200,
    "output_tokens": 80
  }
}
```

字段规则：

- `input_digest` 和 `result_digest` 是规范化 JSON 的 SHA-256；原始内容只在策略允许时进入 `BlobStore`，默认不进入事件。
- `cost_usd` 用十进制字符串，不用浮点数。checkpoint 现有字段是 float，这是历史格式；journal 新字段不重复这个精度问题。
- `transcript_len` 和 `session_record_index` 是事件写入时 session 已经持久化的位置。恢复时用它们判断 journal 与 transcript 的先后关系。
- `checkpoint_id` 使用 `<run_id>:<record_index>`，与 `checkpoints._checkpoint_key` 的命名保持一致。
- `outcome` 的枚举固定为 `planned`、`authorized`、`started`、`finished`、`failed`、`denied`、`not_executed`、`unknown`、`replayed`。事件类型和 outcome 不是一对一：`step.failed` 可以是 `failed` 或 `unknown`，`step.finished` 可以是 `finished` 或 `replayed`。
- 不把原始 prompt、模型输出、工具参数、工具输出写进事件；需要审计正文时走 session transcript 或受控的 blob，不走 journal 默认字段。
- `step.planned` 的 `input_digest` 是 provider 原始参数；`step.started` 的 `input_digest` 是权限门和 hook 处理后实际要执行的 payload。两者不同是合法的输入改写，不是冲突，但 `step.started` 要带 `rewritten=true` 和改写来源的摘要，方便审计“模型要的参数”和“实际执行的参数”不是同一份。

每个 step payload 先写成 canonical JSON，放进 `EventStore.blob_store`，事件本身只带 `payload_digest` 和 `blob_ref`。读取事件时先校验 blob 的 SHA-256，再解析 JSON；缺失或损坏的 blob 是 fail-closed。payload 大小上限与 `BlobStore` 的 claim-check 阈值一致，超过上限的字段必须改成 digest，不能把 journal 变成无界存储。

### 4.4 顺序与幂等

`EventStore.append_event` 已经做了三件事：检查 event identity、检查 idempotency key、要求 sequence 连续。runtime journal 不能绕过它。

- 所有 append 走同一个写者线程/锁，sequence 由当前历史长度加一。
- runtime journal 的 append 包装器在写任何非 run 终态事件前检查派生 run 状态；`finished`/`failed`/`cancelled` 之后不再接受新的 step/tool/checkpoint 事件，只允许幂等重放已有事件。`EventStore` 对 `tool.*` 和 `run.fenced` 的状态中立不能被当成绕过终态检查的入口，否则终态事件就不再是最后一条。
- 幂等键格式固定：
  - run：`runtime:<run_id>:run:<phase>`
  - turn：`runtime:<run_id>:turn:<n>:<phase>:attempt-<k>`
  - tool step：`runtime:<run_id>:tool-step:<turn>:<ordinal>:<call_id>:<phase>:attempt-<k>`
  - tool effect：`tool:<call_id>:attempt-<k>:<phase>`，沿用 `ToolEffectLedger` 的既有格式，不改它的解析器
  - checkpoint：`runtime:<run_id>:checkpoint:<record_index>`
  - fence：`runtime:<run_id>:fence:<lease_epoch>`
- 所有幂等键拼完必须不超过 `EventContract` 的 256 字符上限。超长时把 `run_id`/`call_id` 替换为 `sha256_<前 16 位>`，原始值摘要放进 payload；禁止直接截断原字符串，截断会让两个不同的 run 或 call 得到同一个键。
- `tool.*` 事件和 `step.*` 事件使用不同的键前缀。`ToolEffectLedger.state_of()` 只读 `tool:<call_id>:` 前缀的 effect 事件，`step.*` 不参与 effect 状态；反过来，runtime 的恢复计划读 `step.*` 判断授权和结果语义。两条键空间不能混用，否则 ledger 会把一个 step 终态误当成 effect 终态。
- 重复提交时先按幂等键查历史：键相同且 canonical event 相同，直接返回已有事件；键相同但内容不同，报冲突；键不同但 event_id 相同，报冲突。
- `occurred_at` 是观察值，不参与确定性顺序。确定性只要求**事件 sequence 的顺序**可复现，不要求字节级相同的时间戳。

## 5. Turn 生命周期

turn 是模型请求、assistant 消息、工具批次和 checkpoint 的外层容器。它的状态机比工具简单，但必须覆盖 provider 重试和恢复等待。

```mermaid
stateDiagram-v2
    [*] --> Running: step.started
    Running --> Waiting: step.waiting (provider_retry / approval / recovery)
    Waiting --> Running: step.started (next attempt)
    Running --> Finished: step.finished (results + checkpoint)
    Running --> Failed: step.failed
    Running --> Cancelled: step.cancelled
    Waiting --> Failed: step.failed
    Waiting --> Cancelled: step.cancelled
    Finished --> [*]
    Failed --> [*]
    Cancelled --> [*]
```

一个完整 turn 的写入顺序如下。

1. `step.started`：turn 开始，payload 记录 `transcript_len`、provider/model、attempt=1。
2. provider 可重试错误：`step.waiting`，payload `reason=provider_retry`、`attempt=k`；退避后 `step.started`，attempt=k+1。
3. assistant 消息写入 session：不单独发事件。assistant 的持久化由 transcript 证明，turn 仍处于 running。
4. 如果 assistant 有工具调用：按 assistant 顺序写每个工具的 `step.planned`。
5. 工具批次执行，写工具事件。
6. 工具结果消息写入 session。
7. `step.finished`：payload 记录 `assistant_digest`、`tool_step_ids`、`tool_results_digest`、`transcript_len`、`session_record_index`、usage、cost。
8. `checkpoint.created`（journal 侧）和 session checkpoint 记录；checkpoint 引用第 7 步的 journal head。

第 7 步在第 8 步之前是刻意的。checkpoint 只能引用已经存在的 journal 事件，不能先写一个“未来会有这些事件”的边界。如果进程在第 7 步之后、第 8 步之前崩溃，恢复时 journal 已经有完整的 turn 终态，transcript 也有结果，可以补写一个恢复 checkpoint；反过来，如果 checkpoint 先写，崩溃后 checkpoint 会声称一个 journal 里不存在的 head，恢复只能拒绝。

没有工具调用的文本 turn 也走同样的 1、3、7、8 步。如果这个 turn 直接结束 run，则在 `step.finished` 后写 `run.finished`；checkpoint 是否写取决于 `--checkpoint-turns`，但 journal 的 turn 终态必须写。

如果工具批次因为 `error_max_tool_calls` 或 `error_cancelled` 停止，但工具结果已经持久化，turn 仍然写 `step.finished`，payload 记录 `run_stop=error_max_tool_calls|error_cancelled`，随后写 `run.failed`/`run.cancelled`。不要把已经完整提交的 turn 写成 `step.failed`；turn 终态描述的是这一轮是否完成，不是整个 run 的停止原因。

## 6. 工具生命周期与崩溃窗口

工具 step 有两条并行的状态线：`step.*` 表示 runtime 的授权和结果语义，`tool.*` 表示效果账本。两条线分开是为了让“授权了但没执行”和“执行了但不知道结果”可区分。

```mermaid
stateDiagram-v2
    [*] --> Planned: step.planned
    Planned --> Cancelled: step.cancelled (denied)
    Planned --> Authorized: step.started (gate allowed)
    Authorized --> EffectRunning: tool.started
    EffectRunning --> EffectCompleted: tool.completed
    EffectRunning --> EffectFailed: tool.failed (handler raised)
    EffectRunning --> Ambiguous: crash / lease lost
    EffectCompleted --> Finished: step.finished
    EffectFailed --> Failed: step.failed
    Ambiguous --> Failed: step.failed (outcome=unknown)
```

### 6.1 崩溃窗口表

下表是 v1 恢复算法的核心。每一行都对应一个真实的 `kill -9` 或断电窗口，测试必须能注入。

| 窗口 | journal 状态 | transcript 状态 | 默认恢复动作 |
| --- | --- | --- | --- |
| 写 `step.planned` 前 | 无工具事件 | assistant 可能有 tool_use | 重新生成或从 assistant 消息继续；没有 effect |
| `step.planned` 后、`step.started` 前 | planned | assistant 有 tool_use | 重新授权；没有 effect |
| `step.started` 后、`tool.started` 前 | authorized | assistant 有 tool_use | 重新授权；没有 effect，安全 |
| `tool.started` 后、handler 前 | started | assistant 有 tool_use | 模糊；读类工具可重试，变更型默认拒绝 |
| handler 执行中 | started | assistant 有 tool_use，通常无 result | 模糊；同上 |
| handler 返回后、`tool.completed` 前 | started | 可能已有 result，可能没有 | 有 result 则 adopt；无 result 则模糊 |
| `tool.completed` 后、session result 前 | completed | 无 result | 从 ledger 缓存/接收方重放结果；不可用则拒绝 |
| session result 后、checkpoint 前 | completed | 有 result | adopt 并补 checkpoint；不重跑 |
| checkpoint 后、下一 turn 前 | completed + checkpoint | 有 result | 直接跳过 |
| 并行批次部分完成 | 所有调用 started | 批次结果尚未写入 | 全部按模糊处理；按工具类别决定重试或拒绝 |
| 子 agent 执行中 | 父 step started，子 run 未终态 | 父 transcript 无结果 | 先恢复子 run；子模糊则父也模糊 |
| 租约过期/被接管 | 最后事件未终态 | 可能停在任意位置 | 取得租约后写 `run.fenced`，再按本表对账 |

这张表里最重要的两行是“handler 返回后、`tool.completed` 前”和“`tool.completed` 后、session result 前”。前者说明 transcript 是第二份证据：只要 result 已经持久化，journal 缺完成事件可以补；后者说明 journal 是第二份证据：只要 effect 已完成，即使 transcript 没写结果，也可以从缓存补。两边都没有时，才是真正的 unknown。

### 6.2 提交顺序

v1 采用“transcript 先、journal 后、checkpoint 最后”的提交顺序：

```text
handler returns
  -> session.append(tool_result)         # transcript 证据
  -> journal.append(tool.completed)      # effect 证据 + result digest
  -> journal.append(step.finished)       # step 语义
  -> session.append(checkpoint)          # 边界 + journal head
```

这个顺序允许两种修复：

- session 有可信 result、journal 有 `tool.started` 但没有 completed：journal 从 transcript adopt，写 `tool.completed` 时带 `adopted=true`。
- journal 有 completed、session 没有可信 result：从 `ToolEffectLedger` 的 sidecar 或 blob 读取结果，补写 transcript，再继续。

如果反过来先写 journal 再写 transcript，恢复仍然可以做，但 transcript 的缺失会更常见；当前顺序让 transcript 成为更早的证据，符合“模型看到的东西优先落盘”的既有语义。

checkpoint 最后写，因为它同时引用 transcript digest 和 journal head。它不能修复任何一方，只能证明两者在某个时刻一致。

### 6.3 工具结果缓存

`ToolEffectLedger` 的 sidecar 继续放在 `<journal_dir>/<run_id>/tool-results.json`，大结果走同目录的 `.blobs`。runtime 需要一个薄适配器，把 `ToolResultBlock` 的可重放部分序列化：

```json
{
  "tool_use_id": "toolu_01ABC",
  "content": "…",
  "is_error": false,
  "result_digest": "sha256:..."
}
```

以下内容不进入缓存：

- 被 `--redact-tool-output` 省略的输出正文；
- 被 defensive agent 改写的敏感内容；
- 工具报告中的 hook 细节、trace id、宿主路径等只对当前进程有意义的数据。

`result_digest` 的对象是 `ToolResultBlock` 的可重放投影：`tool_use_id`、规范化后的 `content`、`is_error`。`content` 是块列表时，按 `events.event_to_dict` 的序列化规则生成 canonical JSON；不能只对 `str(content)` 做哈希，否则同一个结果在不同 Python 对象表示下会得到不同 digest。

如果结果被 redacted，journal 只保留 digest，恢复时不能重放；`ToolEffectLedger.replay_result` 返回 miss，恢复必须拒绝，而不是把空结果塞回 transcript。

`ToolEffectLedger` 目前把“adopt 已完成结果”放在私有的 `_adopt_completed()` 里。v1b 需要把它提升为公开的 `adopt_completed(step_id, tool_call_id, attempt, result, expected_result_digest, now)`（或等价的恢复专用方法），因为恢复路径的结果来源是 transcript，而不是 ledger 自己的 handler。公开方法必须继续做三件事：校验 result digest 与 transcript 记录的 `expected_result_digest` 一致、写 `tool.completed adopted=true`、把结果写进 sidecar；任何一步失败都不能只打日志，digest 不一致必须拒绝。

现有的 `run_tool()` 把“写 `tool.started`、执行 handler、写 `tool.completed`、写缓存”封在一个调用里，无法满足 6.2 的提交顺序，也无法让并行批次按 ordinal 写完成事件。v1b 需要给 runtime 一个两阶段接口，而不是让 runtime 直接调用 `run_tool()`：

- `begin_effect(step_id, tool_call_id, idempotency_key) -> attempt`：只写 `tool.started`，不执行 handler，返回这次分配的 attempt；
- `complete_effect(tool_call_id, attempt, result, expected_result_digest)`：在 transcript 落盘后校验 digest、写缓存、写 `tool.completed`；
- `fail_effect(tool_call_id, attempt, error_class, ambiguous=False)`：写 `tool.failed`，不缓存结果。

`complete_effect()`/`fail_effect()` 必须带上 `begin_effect()` 返回的同一个 attempt，不能自己重新计数。否则一个 step 在重试后可能把 attempt 2 的结果写到 attempt 1 的事件上，`ToolEffectLedger.state_of()` 会看到错位的终态。两阶段接口的幂等键仍然使用 `tool:<call_id>:attempt-<k>:<phase>`。

`complete_effect()` 的内部顺序是“校验 digest -> 写结果缓存 -> 追加 `tool.completed`”。缓存失败时不写完成事件，让 journal 保持在 `tool.started`；此时 transcript 通常已经有结果，恢复可以走 adopt。缓存成功但事件追加失败时，sidecar 里会留下一个孤儿结果；恢复看到 `tool.started` + transcript result 时仍走 adopt，并用 digest 校验缓存，不会重复执行。

`run_tool()` 继续保留给不需要在 handler 和完成事件之间插入 transcript 的调用者；runtime 的恢复规划器也不直接调用 `run_tool()` 的自动重试逻辑，而是先做 `ResumePlan`，再决定 `begin_effect`/`complete_effect`/`fail_effect`。这样 effect 账本仍然是同一个，但写入时机由 runtime 的提交顺序控制。

### 6.4 并行批次

并行批次的事件顺序必须可复现，否则两个同样的 run 会产生不同的 journal，恢复测试也无法稳定断言。

v1 的规则如下。

1. assistant 消息持久化后，按调用顺序写所有 `step.planned`。
2. 主线程按调用顺序做权限门和 PreToolUse；每个通过的调用写 `step.started`，然后写 `tool.started`。所有 `tool.started` 都在任何 handler 启动前完成。
3. handler 并发执行，结果放进按 ordinal 索引的缓冲区。
4. 所有 handler 结束后，先把整批 tool_result 写成一条 transcript 消息。
5. transcript 落盘后，按 ordinal 顺序写 `tool.completed` / `tool.failed`，再写 `step.finished` / `step.failed`。
6. 最后写 turn 的 `step.finished` 和 checkpoint。

这个设计把“事件顺序”和“完成顺序”解耦。代价是：如果第一个 handler 很慢，第二个已经完成，但第二个的完成事件还没写，此时崩溃会让两个调用都处于 started 状态，恢复只能把它们都当成模糊。v1 接受这个保守代价，因为它换来了确定性和更简单的恢复逻辑。串行批次不需要缓冲，完成一个写一个，崩溃粒度更细。

`batch_is_parallel_safe` 已经限制只有纯只读、非变更的批次才能并行。恢复时，“读类工具可自动重试”应复用单个工具的 `is_parallel_safe_spec()` 分类，而不是要求 `batch_is_parallel_safe()`；后者对一个单独的工具返回 False。变更型工具即使并行安全，也不能自动重试。

## 7. Checkpoint 与 journal 的绑定

现有 checkpoint 只绑定 transcript 和计数器。v1 增加一个可选的 `durable` 对象，不改变现有字段的含义，也不要求旧 checkpoint 升级。

```json
{
  "durable": {
    "schema": "northstar.runtime-journal-binding.v1",
    "run_id": "run-123",
    "sequence": 42,
    "head_digest": "sha256:...",
    "last_turn": 3,
    "completed_tools": ["toolu_01ABC", "toolu_01DEF"],
    "ambiguous_tools": [],
    "lease_epoch": 7,
    "resume_epoch": 1
  }
}
```

字段语义：

- `sequence` 是 checkpoint 写入前的 journal head sequence；`head_digest` 是该事件 `to_dict()` 的 canonical JSON（UTF-8、key 排序、紧凑分隔符）的 SHA-256，格式为 `sha256:<hex>`。
- `last_turn` 是已经写了 `step.finished` 的最大 turn。
- `completed_tools` 和 `ambiguous_tools` 是 bounded 摘要，最多 256 项，使用与 `tool_step_id` 相同的规范化 call id；完整明细在 journal 里，checkpoint 只用于快速对账。
- `lease_epoch` 是写 checkpoint 时的租约 epoch；`resume_epoch` 是该 run 第几次 resume。
- `transcript_len`、`transcript_digest`、`turns`、`tool_calls`、`cost_usd` 继续使用现有字段，不重复。

`checkpoints.build()` 增加可选参数 `durable_binding`；`from_record()` 读取并校验它；`prepare_resume()` 增加 `expected_durable_binding` 检查。旧 checkpoint 没有 `durable` 时，只有在未启用 `--durable-dir` 的 legacy 模式下才能恢复；一旦启用了 durable，checkpoint 存在但缺少绑定就拒绝，不做静默降级。`--resume` 在没有 checkpoint（例如 `--checkpoint-turns 0`）时走 journal-only 模式，见 8.1。

session 侧扩展 `session_start`，并增加两类新记录。

- `session_start` 的 `init.data` 增加 `durable_binding`，记录 run_id、journal path、schema version、lease epoch 和 `step_journal`（true/false）。`step_journal=false` 的 session 不能走 v1 `ResumePlan`，只能按 legacy 逻辑或明确拒绝。
- 新增 `resume_plan` 记录，写在恢复开始、任何新 turn 之前。它记录 checkpoint_id、journal head、每个待处理工具的决策、ambiguous 工具列表、当前 policy revision 和 graph hash。工具决策以规范化后的 `tool_step_id` 为键，原始 call id 只作为 digest/审计字段；这个记录让审计者能看到“为什么这次 resume 跳过了某个工具”，而不是只看到最后结果。
- 新增 `tool_result_patch` 记录，用于“journal 已完成、transcript 只有 synthetic result”的场景。它不修改旧记录，只携带 `tool_use_id`、被替换的 synthetic 记录索引和 digest、journal 的 completed 事件 id、新的 result digest 和 result。`SessionStore.transcript()` 在内存中按 patch 替换 synthetic 结果，hash chain 仍然覆盖 patch 记录；patch 只能替换 synthetic，不能替换真实 result，找不到目标或 digest 不匹配就拒绝，同一个 synthetic 只能有一个有效 patch，重复 patch 视为冲突。

`resume_plan` 和 `tool_result_patch` 是控制记录，不进入 transcript 消息列表，也不改变 `transcript_len`；但它们在 JSONL 中有真实的 record index，checkpoint 的 `session_record_index` 仍然指向文件位置。追加控制记录不会改变旧 checkpoint 已经记录的索引，旧记录也不会被重写。

`checkpoint.transcript_digest` 和 `SessionStore.transcript(require_integrity=True)` 的链校验都基于原始 JSONL 记录，不基于 patch 后的有效 transcript。`tool_result_patch` 是恢复期的只读投影，不改变原始 digest；恢复顺序必须是先校验原始链和 checkpoint digest，再应用 patch。新 checkpoint 仍记录原始 digest，并把 patch 的 digest 写进 `resume_plan`。否则一次修补会让所有旧 checkpoint 的 digest 失配，append-only 历史反而变成不可验证。

`checkpoint.created` 在 session checkpoint 写完后追加，payload 记录 `checkpoint_id`、`record_index`、`transcript_digest`、`sequence_before`。它不改变 run 状态，只把“这个 checkpoint 已经落盘”写进 journal。即使这个事件缺失，session checkpoint 本身仍然有效；恢复时把它当成可选的 journal 证据，不把它当成 checkpoint 的前置条件。

## 8. `--resume` 恢复算法

v1 的恢复不是“读一个文件然后继续”，而是一个有明确拒绝点的对账流程。

```mermaid
flowchart TD
    A[Load session + verify hash chain] --> B[Select checkpoint + verify digest/graph]
    B --> C[Load journal + verify run identity]
    C --> D[Acquire lease / fence previous owner]
    D --> E[Build ResumePlan]
    E --> F{Conflict?}
    F -- yes --> G[Write run.failed + step unknown]
    G --> H[Return error_resume_conflict]
    F -- no --> I[Repair journal from transcript]
    I --> J[Re-authorize pending tools]
    J --> K[Replay / retry / skip]
    K --> L[Continue runtime loop]
```

### 8.1 输入与校验

恢复的输入是四样东西：session transcript、选中的 checkpoint、durable journal、当前策略/运行图。校验顺序不能乱，因为后面的检查依赖前面的结论。

1. **session 完整性**：沿用 `SessionStore.transcript(require_integrity=True)` 的 hash chain 校验；拒绝未封口、redacted、截断或链断裂的 transcript。`shutdown_unwind` 继续负责给悬空 tool_use 生成 synthetic result，但这些 result 不进入 journal 的完成判定。
2. **checkpoint 完整性**：`--resume` 存在 checkpoint 时，`checkpoints.select()` 按 lineage 选择；`prepare_resume()` 校验 transcript digest、graph hash、lineage 完整性和计数器。`--resume-from` 必须有一个选中的 checkpoint；`--resume-record` 指定旧边界时，仍然要求 `--allow-checkpoint-tool-replay`，因为 fork 会丢弃 checkpoint 之后的工具调用。

`--resume` 不截断 transcript。checkpoint 在这里只提供绑定和计数器基线，不能把 transcript 截回旧边界；尾部已经发生的 turn/tool 由 journal 事件补足。只有 `--resume-from` 才按 checkpoint 的 `transcript_len` 截断，并创建新的 session 和新的 run。
3. **journal 身份**：`run_id` 必须与 session 的 durable binding 一致；`task_id`、`thread_id`、`trace_id` 必须与 checkpoint 记录一致；事件 sequence 必须连续；schema version 必须是当前 reader 支持的版本。
4. **journal head**：有 checkpoint 时，`durable.sequence` 不能大于 journal 当前 head；该 sequence 对应事件的 canonical digest 必须等于 `head_digest`。journal head 大于 checkpoint 是允许的，因为 checkpoint 之后可能已经写了新事件；head 小于 checkpoint 则说明 journal 丢了事件，拒绝。没有 checkpoint 时，journal head 和 session 的 `durable_binding` 是唯一绑定；恢复计划记录 `binding=journal_only`，不能用它做 `--resume-from`。
5. **租约**：先取得 session transcript 的租约，再取得 journal 的 `LeaseManager` 写租约；任一租约活跃都直接拒绝，不抢占，也不写任何事件。顺序固定为先 session 后 journal，避免两个 resume 进程互相等待；journal 租约取得失败时释放已经拿到的 session 租约。journal 租约过期时可以取得，取得后写 `run.fenced`；终态 run 拒绝 `--resume`，`--resume-from` 另走 fork 流程。
6. **运行图**：当前 permission mode、policy revision、工具集合、graph hash 必须与 checkpoint 记录一致；不一致时拒绝，避免在另一个权限图下恢复旧工具。

如果启用了 `--durable-dir` 但 journal 不存在、schema 不认识、head 对不上、session 没有 durable binding，全部拒绝。legacy session 只能在未启用 durable 时按旧逻辑恢复；启用 durable 后不允许“journal 坏了就退回 transcript”。`--resume` 的 journal-only 模式仍然要求 session hash chain 完整、journal 的 run identity 与 session binding 一致；它只是没有 checkpoint 的 transcript digest 绑定，不是无证据恢复。

还有一个很小的启动窗口：journal 只有 `run.created`，还没有 `run.started`。恢复时先补 `run.started`（`planned -> running`），再写 `run.fenced` 和 step 事件；不能跳过 run.started 直接写 step，否则 run 状态仍是 planned，最后的 `run.finished` 会撞上非法的 `planned -> finished` 转换。

### 8.2 `ResumePlan`

对账的结果是一个 `ResumePlan`，它把每个待处理 step 归入下面几类之一。

| 决策 | 触发条件 | 动作 |
| --- | --- | --- |
| `skip` | journal completed，transcript 有可信 result 且 digest 匹配 | 不重跑，不重复写结果；若工具 `step.finished` 缺失，补写 `step.finished outcome=finished` |
| `adopt` | transcript 有可信 result，journal 有同 attempt 的 `tool.started` 或 ambiguous `tool.failed`，但没有 completed，且工具 step 还没有 `step.failed` 终态 | 补写 `tool.completed`，`adopted=true`；补 `step.finished outcome=finished` |
| `replay` | journal completed，transcript 没有可信 result（缺失或 synthetic） | 从 ledger sidecar/blob 读结果；缺失时追加 result，已有 synthetic 时写 `tool_result_patch`，不追加第二条 result；若工具 `step.finished` 缺失，补写 `step.finished outcome=replayed`；失败则拒绝 |
| `authorize` | step.planned 或 step.started，但没有 `tool.started` | 重新走当前权限门；允许则（仅 planned 时补 `step.started`）写 `tool.started` 后执行，拒绝则写 `step.cancelled outcome=denied`；没有 effect，安全 |
| `retry` | `tool.started` 没有 completed/failed，或 `tool.failed ambiguous=true`，且显式允许 | 未关闭的旧 attempt 先写 `tool.failed ambiguous=true`；已关闭的直接写新的 `tool.started` attempt+1 |
| `deny` | 待处理调用被当前策略拒绝 | 写 `step.cancelled outcome=denied`，生成错误结果；按 halt_on_denial 决定是否停止 |
| `regenerate` | turn.started 没有 assistant，或 assistant 没有持久化 | `step.waiting` -> `step.started`，重新请求模型 |
| `finish` | turn 有 assistant 和工具结果，但没有 `step.finished` | 补写 turn 终态和 checkpoint |
| `fail` | 变更型工具模糊且没有显式重试；journal/session 冲突 | 写 unknown/failed，run 终止 |

`skip` 和 `adopt` 的区别是证据来源：前者两边都有，后者只有 transcript。`replay` 是只有 journal 有；`authorize` 是只有授权、没有 effect；`retry` 是 effect 可能发生但调用者明确接受风险。

表中的“可信 result”排除了 `shutdown_unwind` 生成的 synthetic result。synthetic result 只证明父进程没有拿到结果，不能证明工具成功，也不能证明工具失败；它既不能触发 `skip`，也不能触发 `adopt`。遇到 synthetic result 时，恢复计划必须回到 journal 判断 effect 状态：只有 `step.started` 的调用可以安全重试，只有 `tool.started` 的调用按模糊处理。

### 8.3 工具对账细节

恢复时按 assistant 消息中的工具调用顺序遍历，而不是按 journal 事件顺序遍历。assistant 顺序是模型实际看到的顺序，journal 顺序可能因为并行批次和崩溃而缺失。每个调用做下面检查：

1. 在 transcript 中找对应的 tool_result。synthetic result 要单独标记，不能当成 completed。
2. 在 journal 中找 `tool.started/completed/failed` 和 `step.*`。同一个 `tool_step_id` 可能有多个 attempt；只看最后一个 attempt 的终态，历史 attempt 保留在事件里。
3. 如果 transcript result 和 journal completed 都有，比较 result_digest；不一致直接拒绝。这是防止 session 被改写或 journal 被拼接的关键检查。如果 journal completed 与 `step.failed` 终态并存，说明 journal 自相矛盾，也拒绝，不把 completed 当成更高优先级的真相。
4. 如果只有 transcript result，先看 journal 有没有同 attempt 的 `tool.started`。有，就写 `tool.completed adopted=true`，result_digest 用 transcript 的规范化结果重新计算；如果 journal 已有同 attempt 的非 ambiguous `tool.failed`，说明 transcript 与 journal 矛盾，拒绝；如果 journal 的 `tool.failed` 带 `ambiguous=true`，transcript result 正好可以解除模糊，按 adopt 处理，不拒绝。没有 `tool.started` 时，transcript 有结果但 journal 没有效果开始记录，说明 journal 缺了一段；这是 journal/session 冲突，默认拒绝，不把 transcript 的结果当成补写授权。如果工具 step 已经写了 `step.failed`（包括 outcome=unknown），它已经是终态，不能再补 `step.finished`；此时 transcript result 只能证明“上一个 attempt 有结果”，不能把失败 step 翻回完成，恢复必须拒绝或走新的 attempt/fork。
5. 如果只有 journal completed，尝试 `ToolEffectLedger.replay_result`；没有缓存就拒绝。不要为了“让对话继续”而编造空结果。transcript 没有 result 时追加一条真实 result；transcript 已有 synthetic result 时不能追加第二条同 `tool_use_id` 的结果，而是写 `tool_result_patch`，让 `transcript()` 在内存中把 synthetic 替换成 journal 结果。patch 必须记录 synthetic 的记录索引和 digest，校验失败就拒绝，不能覆盖真实 result。
6. 如果 journal 只有 `tool.started`，按工具类别处理：
   - 纯只读、非变更工具，且 `is_parallel_safe_spec()` 认可：可以自动重试，但仍要先写 `tool.failed ambiguous=true` 关闭旧 attempt，再写新的 `tool.started` attempt+1，并记录 `resume_retry_reason=read_only_ambiguous`。不关闭旧 attempt 会让它在 journal 里永远悬空，下一次恢复无法判断它是否已经被取代。
   - 变更型工具：默认 `fail`；只有 `--resume-retry-ambiguous` 且工具在 `--resume-retry-tool` 列表中，才允许 `retry`。重试前写 `tool.failed ambiguous=true`，让账本明确留下“上一次可能已发生”的记录。
   - 如果最后一个 attempt 已经是 `tool.failed ambiguous=true`、但 transcript 仍没有可信 result，按同样的重试/失败规则处理；它已经是一个关闭的模糊尝试，重试时直接写新的 `tool.started` attempt+1，不需要再补一条 ambiguous failed。
   - 既不是 `is_parallel_safe_spec()` 认可的纯只读工具，也不在显式 allowlist 里的工具，一律默认 `fail`。分类缺失、工具元数据读不到、名字看起来像只读，都不是重试许可。
7. 如果 journal 已经有 `step.cancelled`（denied/not_executed）或非 ambiguous 的 `step.failed`/`tool.failed`，这次调用已经 resolved；synthetic result 不能把它重新打开。transcript 只有 synthetic 时直接沿用原错误结果；transcript 有真实 result 时视为冲突拒绝。保持原错误结果，不重新授权、不自动重试；如果只有 `tool.failed` 而 `step.failed` 缺失，补写 `step.failed outcome=failed`。要重做只能 fork 或新的 run。
8. 如果 journal 只有 `step.started`，没有 `tool.started`：没有 effect，重新授权即可。这是最安全的恢复路径。
9. 如果 journal 只有 `step.planned`：重新授权；如果当前策略拒绝，写 `step.cancelled` 和错误结果。
10. 如果 journal 完全没有事件：说明 assistant 消息已经持久化但工具事件还没写；先补 `step.planned`，再按新调用重新授权。若 transcript 已有 result，说明 journal 缺了 `tool.started`，按 journal 缺口拒绝；正常崩溃不会出现这种组合，因为 `tool.started` 在 handler 之前同步写入。

transcript 中的 synthetic result 由 `shutdown_unwind` 生成，它表示“父进程没有拿到结果”。恢复时不能把它当成成功，也不能直接把它当成失败；它只能证明“没有可信结果”。如果工具是只读的，可以重试；如果是变更型的，走模糊拒绝路径。

### 8.4 turn 对账细节

turn 对账比工具简单，因为 turn 没有外部 effect，但有模型成本和 transcript 状态。

- journal 有 `step.finished`，transcript 有 assistant 和可信结果：检查 `step.finished` 的 `transcript_len` 是否不超过当前 transcript；不超过就 skip，超过就说明 journal 声称写了 transcript 里没有的内容，拒绝。如果工具结果是 synthetic，不能直接 skip；先按 8.3 对每个工具 replay/patch，无法重放就拒绝。
- journal 有 `step.started`，transcript 有 assistant 且所有工具都已 resolved：说明模型已经返回，只是 turn 终态没写；补写 `step.finished`，然后补 checkpoint。还有 ambiguous/未执行工具时，先走 8.3，不能先把 turn 标成 finished。
- journal 有 `step.started`，transcript 没有 assistant：模型可能正在请求或已经崩溃；写 `step.waiting reason=recovery`，再写 `step.started`，重新生成。模型调用不是幂等效果，重试可能产生新的成本，但不会重复外部工具效果。
- journal 有 `step.waiting`：说明上次在退避、审批或恢复等待；按 `reason` 决定继续等待还是重试。v1 不跨进程恢复“正在等待的人工审批”；审批必须重新发起，并写新的 `step.started` 或 `step.cancelled`。
- journal 有 `step.failed` 且 outcome=unknown：turn 已经不可继续，默认终止；`--resume-from` 可以回到更早的 checkpoint 重做。

### 8.5 同一 session 的 `--resume`

`--resume` 继续同一个 session 文件和同一个 journal run。流程如下。

1. 读取 session、checkpoint 和 journal；先取得 session 租约，再取得 journal 租约。任一租约活跃就拒绝；journal 租约过期时写 `run.fenced`（如果只有 `run.created`，先补 `run.started`）。租约没拿到之前不构建、也不写 `resume_plan`。
2. `unwind` 悬空工具调用，得到 `ResumePlan`。
3. 写 `resume_plan` session 记录。
4. 按 plan 修复 journal、补 transcript、重新授权、重试或拒绝。
5. 从 transcript 尾部继续，不截断到 checkpoint；turn 编号、预算、工具计数以 checkpoint 为基线，再用 journal 的 `step.finished`/`tool.*` 事件补足尾部。旧 checkpoint 的计数不能直接当成当前计数，否则 checkpoint 之后已经花掉的 turn 和工具会逃过 `max_turns`/`max_tool_calls`。
6. 正常结束时写 `run.finished`；失败时写 `run.failed`，payload 带 `reason=resume_conflict` 或 `reason=lost`。

`--resume` 不截断 session，也不重写父记录。它只追加 synthetic result、resume_plan、`tool_result_patch`、修复结果和新 turn。append-only 的性质不能破坏。

v1 的 `--resume` 只处理**未终态 run 的崩溃恢复**。已经写 `run.finished` 的 run 不做原地续写，因为 `run.finished` 是终态，继续追加 step 事件会让事件历史自相矛盾。需要继续一个已完成的 session 时，调用者应启动新的 run（新的 `--run-id`，`parent_run_id` 指向旧 run）；这是“会话续写”，不是“崩溃恢复”，不纳入 v1 的验收。已经 `run.failed`/`cancelled` 的 run 也不做原地恢复；要重做就 `--resume-from` 一个 checkpoint，或者新建 run。未启用 durable 时，现有 `--resume` 行为不变。

### 8.6 `--resume-from` 的 fork

`--resume-from` 继续现有语义：从 checkpoint 复制一个前缀，创建一个新 session。durable 层也必须 fork，而不是写父 journal。

1. 选中 checkpoint，校验 digest 和 graph hash。
2. 检查父 journal 租约和父 session 租约：任一仍然活跃时拒绝 fork；只有父 run 已经停止、两个租约都过期时才允许。这样可以避免 fork 一个正在写的历史。
3. 必须提供新的 `--run-id`；缺失就是配置错误，不自动生成，也不允许复用父 run_id。这样调用者能明确知道子 run 写进了哪个目录，审计时也不会把自动生成的名字当成父 run。
4. 创建子 journal：`run.created` 的 payload 带 `parent_run_id`、`parent_checkpoint_id`、`parent_sequence`、`parent_head_digest`、`resume_from_session`。这里的 sequence/digest 取 checkpoint 的 `durable` 绑定，不是父 journal 的当前 head；checkpoint 之后父 run 的事件不属于子 run。
5. 子 journal 只继承 checkpoint 之前的 step 摘要；checkpoint 之后的父事件不复制。子 run 的 `turn:<n>` 从 checkpoint 的 `turns` 继续，父 run 的尾部工具调用不会被子 run 看到。
6. 如果 checkpoint 之后父 transcript 里还有工具调用，仍然要求 `--allow-checkpoint-tool-replay`。durable journal 能告诉调用者哪些调用已经完成，但不能替调用者决定是否接受重放风险。
7. 如果 checkpoint 前缀本身含 synthetic result，fork 不能把它当成真实结果带进子 run；按 8.3 的规则用父 journal 的 completed 结果写 `tool_result_patch`，没有可重放结果就拒绝。`--resume-from` 不因为“换了一个新 run”就获得编造结果的许可。

fork 的父子关系是 lineage，不是同一个事件流。父 journal 只读，子 journal 独立租约、独立终态。这样即使子 run 失败，父历史仍然完整。

### 8.7 子 agent 的恢复顺序

子 agent 是一个嵌套 run，不是父 run 里的一串普通 step。v1 采用“父 step + 子 run”的层级：

- 父 delegation 工具写 `step.planned`、`step.started`；子 run 创建时 `parent_run_id=父 run_id`、`parent_step_id=父 delegation step_id`。
- 子 run 有独立的 journal 目录、租约和终态；子 run 的 turn/tool step 只在子 journal 里。
- 子 run 正常结束，父写 `tool.completed`，payload 带 `child_run_id`、`child_result_digest`；子 run 失败，父写 `tool.failed` 或 `step.failed`。
- 恢复时先递归恢复子 run，再恢复父 run。子 run 的 `ResumePlan` 与顶层算法相同；子 run 无法恢复时，父 delegation step 保持 ambiguous，父 run 默认拒绝继续。
- 父子租约的顺序固定为“先子后父”或“先父后子”，不能交叉持有导致死锁。v1 选择先取得父租约，再按需取得子租约；子 run 完成后释放子租约，父继续。实现时必须为这个顺序写并发测试。
- 父 run 恢复前要检查已知子 run 的租约；子 run 仍活跃时拒绝父恢复，不把父 run 标成 lost。父 run 的 `run.failed` 不能覆盖一个仍在写的子 run。

## 9. CLI 兼容与新增参数

v1 不改变现有参数在没有 durable 时的行为。`--resume`、`--resume-from`、`--resume-record`、`--checkpoint-turns` 和 `--allow-checkpoint-tool-replay` 继续工作；只有显式启用 durable，才进入新的对账路径。

| 参数 | 行为 |
| --- | --- |
| `--durable-dir DIR` | 新增；普通 runtime 的 run/step journal 根目录；必须在 workspace 之外；fresh run 要求 `--run-id` |
| `--kernel-durable-dir DIR` | 保留 v0.9；kernel run 的宿主 journal 根目录；要求 `--kernel`；fresh run 要求 `--run-id`；启用 step bridge |
| `--run-id ID` | 已有参数；durable 模式下作为 journal 身份；同一 session 的 `--resume` 从 binding 读取，不要求重复传；`--resume-from` 要求新的 ID |
| `--durable-lease-seconds N` | 新增；默认 60；必须大于心跳间隔 |
| `--no-step-journal` | 新增；kernel 只写 v0.9 run 级事件，不启动 bridge；用于兼容旧 runtime checkout |
| `--resume-retry-ambiguous` | 新增；允许重试 `tool.started` 后无终态的工具；默认关闭 |
| `--resume-retry-tool NAME` | 新增，可重复；把允许重试的变更型工具限定在名单内；隐含 `--resume-retry-ambiguous` |
| `--require-step-journal` | 新增；kernel 或普通 run 必须成功写 step journal，否则在花费前失败；默认在启用 durable 时即为 true |

参数约束：

- `--durable-dir` 和 `--kernel-durable-dir` 互斥；如果指向同一个目录，也只允许一个入口，避免双重租约。
- `--durable-dir`/`--kernel-durable-dir` 与 `--no-session-lease` 互斥。durable 模式必须有 session lease；否则两个 resume 进程可能同时追加同一个 transcript，journal 的单写者租约也保护不了 transcript。
- `--durable-dir` 与 `--resume-from` 同时使用时，必须提供新的 `--run-id`；不能用父 run_id。`--resume` 从 checkpoint/session binding 读取父 run_id，不要求重复传。
- `--resume` 遇到 durable 终态 run 返回 `error_resume_conflict`，不会静默退回 transcript-only；legacy 模式没有 durable binding，仍按旧行为继续终态 session。这个区别必须写进错误信息和文档，不能让调用者以为同一个 session 在两种模式下语义相同。
- `--resume-retry-tool` 只能与 `--resume` 或 `--resume-from` 一起使用。
- `--no-step-journal` 只影响 kernel 的 step bridge，不影响 run 级事件；普通 runtime 没有这个开关，普通 runtime 的 `--durable-dir` 总是同时写 run 和 step。`--no-step-journal` 与 `--require-step-journal` 同时出现是配置错误。
- 使用 `--no-step-journal` 的 kernel run 只有 run 级事件，没有 step 事件；对这类 run 执行 `--resume` 返回 `error_resume_conflict`，不把 run 级历史当成 step 证据。未启用 durable 的 legacy 恢复仍可按旧逻辑使用，但那不是 v1 的 step journal 恢复。
- 退出码新增 `error_resume_conflict=10`（journal/session/checkpoint 冲突、活跃租约、终态 run、模糊工具默认拒绝）和 `error_durable_unavailable=11`（journal I/O、租约、bridge、blob 不可用）。现有 0–9 不变。

使用示例：

```sh
# 普通 run，启用 durable step journal
northstar run --prompt "..." \
  --session-dir .northstar/sessions \
  --durable-dir /var/lib/northstar/runs \
  --run-id task-123

# 同一 session 继续；run_id 从 checkpoint binding 读取
northstar run --resume task-123 \
  --session-dir .northstar/sessions \
  --durable-dir /var/lib/northstar/runs

# 从旧 checkpoint fork；新 run_id，父 journal 只读
northstar run --resume-from task-123 --resume-record 12 \
  --session-dir .northstar/sessions \
  --durable-dir /var/lib/northstar/runs \
  --run-id task-123-fork-1 \
  --allow-checkpoint-tool-replay

# kernel run：宿主 bridge 写 run 级事实和 step 事件
northstar run --kernel --prompt "..." \
  --kernel-durable-dir /var/lib/northstar/kernel-runs \
  --run-id task-124
```

## 10. Kernel 的 socket bridge

kernel 场景和普通 runtime 的差别在于写者位置。v0.9 已经明确拒绝把 journal 放在 guest 可写的 workspace 里；v1 不能退回到“guest 写文件、宿主事后读”的方案，因为 guest 可以篡改自己的 journal。

```mermaid
flowchart LR
    subgraph Host
        KR[kernel_run.py] --> RJ[RuntimeJournal + Lease]
        BR[StepBridge thread] --> RJ
    end
    subgraph Guest
        RT[AgentRuntime loop] --> SC[StepJournal socket client]
    end
    SC <-->|socketpair fd| BR
```

### 10.1 传输

宿主在提交 kernel 进程前创建 `socketpair(AF_UNIX, SOCK_SEQPACKET)`，把子进程一侧的 fd 通过 `--durable-event-fd N` 或环境变量 `NORTHSTAR_DURABLE_FD` 传进去。fd 不落在文件系统上，guest 没有路径可以替换；L/I/T 启动器必须显式保留这个 fd，并在 `exec` 前清掉 close-on-exec。

Linux 上优先用 `SOCK_SEQPACKET`，一帧一个消息边界；如果运行环境不支持，bridge 可以退回 `SOCK_STREAM`，在帧前加 4 字节大端长度。两条路径的 JSON schema 和 ack 语义相同，不能因为传输不同就放松校验。socket bridge 是 Linux kernel 路径的实现选择，不是 runtime 的通用要求；非 Linux 平台走进程内直接 journal，不需要伪造一个 kernel。

每一帧是一个 JSON 对象，最大 64 KiB：

```json
{
  "v": 1,
  "token": "per-run-random",
  "event": "tool.started",
  "step_id": "tool:3:0:toolu_01ABC",
  "turn": 3,
  "ordinal": 0,
  "call_id": "toolu_01ABC",
  "attempt": 1,
  "payload": {
    "schema": "northstar.runtime-step.v1",
    "tool": "Read",
    "input_digest": "sha256:..."
  }
}
```

宿主 bridge 做下面检查，任何一项失败都关闭连接并让 runtime 失败：

- 帧长度、UTF-8、JSON 对象、schema version、token；
- `event` 只能是 `step.*` 或 `tool.*`，不能是 `run.*`；run 生命周期由宿主写；
- `step_id`、turn、ordinal、call_id、attempt 的格式和单调性；
- 同一个 step 不允许跳过 planned/authorized 直接 completed；顺序错误拒绝；
- 每个 turn 的工具数量、事件速率、payload 大小有上限；
- 只有 `fsync` 成功后才回 ack；runtime 收到 ack 才继续。

如果 runtime 在 `tool.started` 后崩溃，socket EOF 会被 bridge 观察到。bridge 遍历自己维护的 open-step 表，为每个未终态 step 写 `tool.failed ambiguous=true` 和 `step.failed outcome=unknown`，再写 `run.failed reason=runtime_disconnected`。这样即使 guest 没有机会写终态，宿主仍然能留下可解释的 step 级 lost。

bridge 线程和 `kernel_run.py` 主线程共享同一个 `RuntimeJournal` 写锁。`EventStore.append_event()` 是“读历史、检查幂等、追加”的组合操作，两个线程并发调用会看到同一个 sequence；run 级事件和 step 事件必须串行写入。子进程退出时的顺序固定为：停止读取新帧 -> 排空 socket -> 关闭 bridge -> 把 open step 标成 unknown -> 写 `run.finished`/`run.failed`。这样终态事件一定是该 run 的最后一条事件，不会出现 run 已结束但 bridge 还在追加 step 的竞态。

### 10.2 信任边界

guest runtime 是工具的执行者，宿主无法独立证明任意工具效果真的发生。bridge 能保证的是：

- guest 不能直接写 journal 文件、lease 或 blob；
- guest 不能伪造其他 run 的事件，不能改 run 生命周期；
- 事件必须符合格式、顺序和上限；
- 宿主观察到的进程退出、超时、信号仍然是 run 终态的事实来源。

guest 仍然可以在自己的 run 里谎报工具结果。这和不使用 durable 时它返回一个错误的 tool_result 是同一个信任问题；bridge 不把“runtime 声称”升级成“宿主证明”。文档和审计输出必须保持这个区分。

### 10.3 与 v0.9 的兼容

`KernelRunJournal` 的公开 API 保留，内部抽成 `RunJournal`：

- `open()` 继续用于 fresh 模式；终态历史重复提交返回已有结果；未完成历史在无 resume 时写 `run.failed reason=lost`。
- 新增 `open(mode="resume")`：只在租约过期、历史未终态时写 `run.fenced reason=resume`；终态历史拒绝。
- 新增 `append_step()`：只接受 runtime step 事件；run 级事件仍由 `kernel_run.py` 写。
- `--kernel-durable-dir` 默认启用 bridge；`--no-step-journal` 回到 v0.9 行为。
- 旧 runtime checkout 不认识 `--durable-event-fd` 时，bridge 启动失败；如果调用者没有传 `--no-step-journal`，在花费前报 `error_durable_unavailable`，不静默退回 run 级。
- v0.9 中“一次 kernel run 恰好写 3 条事件”的测试在 v1 里要显式加 `--no-step-journal`，否则会看到 step 事件。这是有意的默认行为变化：调用者既然请求 durable，就应该得到完整 step 历史；需要旧的最小历史时，用显式开关，而不是让实现偷偷只写 run 级。
- `kernel_run.py` 现有 `--kernel-durable-dir` 参数校验要求任何模式都提供 `--run-id`；v1 必须把这条校验改成 fresh 模式要求，resume 模式从 session binding 解析 run_id，否则第 9 节的 CLI 约定无法落地。

kernel 的 `--resume` 与普通 run 使用同一个 session transcript 和宿主 journal，但有一个额外边界：如果 bridge 已经观察到 guest 退出并写了 `run.failed reason=runtime_disconnected`，这个 run 是终态，不能原地 resume；调用者必须用 `--resume-from` 加新的 `--run-id`。只有宿主在写终态前崩溃、租约过期而 journal 仍未终态时，新的宿主进程才能 `open(mode="resume")` 并重新接上 bridge。v1d 的测试要覆盖这两种情况，不能把“guest 退出”误当成“宿主可以接管”；也不能因为 bridge 能写 unknown，就宣称 kernel 崩溃可以无损原地恢复。

## 11. 安全、审计与隐私

### 11.1 路径与权限

- journal 根目录必须在 workspace 之外；`kernel_run.py` 已有 `_is_under` 检查，普通 runtime 也要做同样的检查。
- `DIR/<run_id>` 的 run_id 必须通过 durable contract 的 ID 规则：非空、无空白、无 `/`、无 `\`、长度不超过 128；还要额外拒绝 `.`、`..` 和任何解析后不在根目录下的路径。
- 目录创建为 0700，事件/lease/blob 文件为 0600；写入使用同目录临时文件、`fsync`、`os.replace`，避免读者看到半截 JSON。
- 拒绝符号链接和 `..` 穿越；`Path.resolve()` 后再次确认仍在根目录下。
- 同一根目录可以并行承载多个 run；每个 run 独立 `events.jsonl`、lease、blob、tool-results sidecar，不能混写。
- `session_start` 的 `durable_binding.journal_path` 只作为提示；恢复时必须重新解析，并确认它位于本次传入的 `--durable-dir`/`--kernel-durable-dir` 根目录下。不能直接信任 session 里的路径打开文件，否则一个被篡改的 session 可以把 journal 指到任意位置。

### 11.2 租约与 fencing

- 使用 `LeaseManager` 的单写者租约；TTL 默认 60 秒，心跳间隔为 TTL 的三分之一。
- 每次 append 前检查 fencing token；旧持有者的 append 必须失败。
- 活跃租约不抢占；`--resume` 遇到活跃租约直接返回 `error_resume_conflict`。
- 终态历史重复提交直接返回已有结果，不重新执行；这是 v0.9 已经建立的幂等语义。
- 租约只在本机 POSIX 文件系统上有意义。NFS、SMB、对象存储挂载不承诺 `flock` 和 `fsync` 语义；v1 不宣称跨宿主。

租约丢失不只是 journal 写入问题。旧进程在 handler 执行期间失去 journal 或 session 租约后，可能仍然能完成外部效果；它不能继续把结果写进 transcript 或 journal。runtime 必须在 handler 前后和 session append 之前检查 fencing：handler 前失租就不开始，handler 后或写 transcript 前失租就不写 `tool_result`、`tool.completed`/`step.finished`，让新写者看到 `tool.started` 并按 ambiguous 处理。长工具依赖后台心跳维持租约；心跳停止超过 TTL 时，宁可把 step 标成 unknown，也不能让旧进程和新进程同时写同一个 transcript。

### 11.3 审计与隐私

- journal 事件、session transcript、checkpoint 三者的 digest 和 sequence 要能互相引用；`resume_plan` 记录每个决策。
- `run.fenced` 记录 previous_owner、lease_epoch 和 resume 原因；`run.failed` 记录 open_steps 和 ambiguous 数量。
- 默认不写原始 prompt、工具参数、工具输出；只写 digest、计数、策略来源、错误类别。
- 工具结果缓存遵循 `--redact-tool-output` 和 defensive agent 的改写结果；被 redacted 的结果不可重放，恢复必须拒绝。
- blob 使用内容寻址和哈希校验；缺失或损坏的 blob 是 fail-closed，不返回空结果。
- journal 是本地明文文件，不宣称加密；需要加密的部署由调用者提供加密文件系统或后续版本增加封装。目录权限和内容脱敏是调用者的责任，v0.9 的限制继续有效。

## 12. 测试矩阵

v1 的测试重点不是“正常路径能跑”，而是“每个崩溃窗口都能解释”。下表是验收范围，不要求一次实现完。

| 层 | 用例 | 断言 |
| --- | --- | --- |
| 身份 | turn/tool/attempt ID 稳定；call_id 规范化；超长 ID | 同一逻辑 step 跨 resume 不变；不同 attempt 可区分 |
| 事件 | 每个事件类型/状态转换；非法转换；幂等键冲突 | 事件顺序合法；重复 append 不产生第二条；冲突报错 |
| turn | 正常 turn；provider 重试；最终失败；取消 | `started -> waiting -> started -> finished` 可重放；失败/取消终态明确 |
| tool | 授权、拒绝、返回错误结果、handler 抛异常 | denied 不产生 `tool.started`；错误结果仍是 completed |
| 崩溃 | 6.1 表中每个窗口，使用 `SimulatedCrash`/SIGKILL | 恢复动作与表一致；unknown 不写成 success/failed |
| 恢复 | clean resume；无 checkpoint 的 journal-only resume；悬空 tool_use；completed 跳过；只有 transcript；只有 journal；journal completed + synthetic result；两边冲突 | 不重跑已完成工具；journal-only 仍校验 session 链和 binding；synthetic 用 `tool_result_patch` 替换而不是追加第二条结果；缺证据时拒绝；digest 不一致拒绝 |
| 重试 | 只读 ambiguous 自动重试；变更型默认拒绝；显式 allowlist 重试；已明确 `tool.failed`/`step.failed` 不自动重试 | 默认 exit 10；显式重试写新 attempt 和 ambiguous 记录；失败终态要重试只能 fork |
| 并行 | 相同批次、不同完成延迟；部分完成崩溃 | 事件 sequence 与调用顺序一致；部分完成全部按模糊处理 |
| checkpoint | 正常绑定；旧 checkpoint 无 durable；head 丢失；head 超前；digest 不匹配 | 绑定通过/拒绝明确；旧格式仅在 legacy 模式可用 |
| fork | `--resume-from` 新 run；父 journal 只读；父租约活跃；丢弃尾部工具 | 子 run 独立；父历史不变；活跃父租约拒绝；重放确认仍生效 |
| 子 agent | 子 run 正常/失败/模糊；父子租约顺序 | 先恢复子 run；子模糊时父不继续；无死锁 |
| kernel bridge | 真实 scripted kernel run；guest 写 journal 被拒；EOF；超大帧；伪造 run 事件 | 宿主写 run 事件；step 事件落盘；EOF 写 unknown；非法帧拒绝 |
| 安全 | 路径穿越、symlink、世界可读、blob 损坏、redacted 结果 | 全部 fail-closed；权限 0700/0600；不泄露正文 |
| 兼容 | 旧 session 无 journal；v0.9 run 级 journal；`--no-step-journal` | legacy 行为不变；v0.9 历史可读；没有静默降级 |
| 文档 | 新架构文档链接；docbuild verify | 所有内部链接存在；API 页面无漂移 |

崩溃注入至少覆盖以下 site：

```text
before-step-planned:<tool>
after-step-planned:<tool>
after-step-started:<tool>
before-tool-started:<tool>
after-tool-started:<tool>
before-tool-completed:<tool>
after-tool-completed:<tool>
before-session-result:<tool>
after-session-result:<tool>
before-checkpoint:<turn>
after-checkpoint:<turn>
```

测试辅助代码可以复用 `tool_ledger.SimulatedCrash` 的思路：`BaseException` 直接穿透普通异常处理，模拟 `kill -9`，不写任何终态事件。真实的 SIGKILL 测试只放在 kernel/进程级测试里，避免拖慢全量 runtime 测试。

## 13. 分阶段实施

v1 分成四段，每段都可以独立合并、独立回滚。没有前一段的验收，不进入下一段。

| 阶段 | 范围 | 主要文件 | 验收 |
| --- | --- | --- | --- |
| v1a | 事件模型、身份、直接 journal、turn 事件、checkpoint 绑定 | `step_journal.py`、`runtime_journal.py`、`loop.py`、`checkpoints.py`、`cli.py` | 普通 run 写出 run/turn 事件；checkpoint 能引用 journal head；无 durable 时行为不变 |
| v1b | 工具 step、ToolEffectLedger 适配、并行确定性、崩溃 unknown | `runtime_journal.py`、`loop.py`、`tool_ledger.py`（小扩展） | 每个工具事件可重放；并行事件顺序确定；崩溃窗口测试通过 |
| v1c | `ResumePlan`、同 session resume、fork、CLI 参数、退出码、handler-free 修复、输入/contract 连续性、内容绑定幂等键 | 新 `resume_planner.py`、`checkpoints.py`、`loop.py`、`cli.py` | 默认 fail-closed；`skip` 零重跑，`finish`/`adopt`/`replay` 只做无 handler 修复；参数、工具名、schema/kind/mutability 或授权/效果 digest 不一致时拒绝；`authorize`/`retry` 仍拒绝；fork 不改父历史；显式重试参数已接入，执行留待下一恢复切片 |
| v1d | kernel socket bridge、子 agent 层级、v0.9 API 兼容 | `step_bridge.py`、`kernel_run.py`、`kernel_journal.py`、`loop.py` | 真实 kernel run 写出 step 事件；guest 不能写 journal；子 run 可恢复 |

依赖关系：v1a 是所有后续阶段的前提；v1b 依赖 v1a；v1c 依赖 v1b；v1d 可以在 v1b 后并行开发，但合并前需要 v1c 的恢复测试作为回归。

v1 不包含的后续项：

- 跨宿主 lease/fencing 和远程 journal 复制；
- 事件历史压缩、归档和 GC 策略；
- 每个并行工具完成即写事件的低延迟模式；
- 对模型输出做确定性重放；
- 把 journal 加密或做成不可抵赖的签名日志。

## 14. 已定决策与开放问题

### 14.1 已定决策

1. **不新增 event type。** 授权、拒绝、未知、重放都用现有 `step.*`/`tool.*` 加 payload outcome 表达；避免 v2 历史在旧 reader 上失败。
2. **`run.fenced` 作为 resume 标记。** 它是 state-neutral 的，语义就是“新写者接管租约”，不需要新增 `run.resumed`。
3. **同一 session 的 `--resume` 复用 run；`--resume-from` 新建子 run。** 前者追加 `run.fenced`，后者写 `parent_run_id`；两者不混。
4. **transcript 先、journal 后、checkpoint 最后。** 两边可以互相 adopt；checkpoint 只证明一致，不负责修复。
5. **并行批次按调用顺序缓冲写入。** 确定性优先于崩溃粒度；v1 接受“部分完成全部按模糊处理”的代价。
6. **默认 fail-closed。** 变更型工具在 `tool.started` 后没有终态时，默认拒绝；只有显式 allowlist 才重试。
7. **普通 runtime 直接写 journal；kernel 通过宿主 socket 桥接。** guest 永远不直接写宿主 journal。
8. **复用 `EventStore`、`LeaseManager`、`ToolEffectLedger`，不复用 `DurableRunner` 作为 loop 执行器。**

### 14.2 开放问题

- **工具幂等元数据。** v1 计划复用现有 `kind=read`/`is_mutating` 分类，不按工具名猜。是否需要在 `ToolSpec` 增加显式 `idempotent` 字段，留到 v1b 评审。
- **checkpoint 摘要大小。** `completed_tools`/`ambiguous_tools` 上限 256；如果长任务超过上限，checkpoint 只保留计数和 journal head，恢复时回查 journal。这个上限是否足够，需要长轨迹测试。
- **子 agent 租约顺序。** 当前建议父先、子后；如果未来支持子 agent 独立进程，需要重新评估死锁和超时。
- **审批等待的跨进程恢复。** v1 不恢复“正在等待人工审批”的内存状态；审批必须重新发起。是否要把它建模成可持久化的 `step.waiting` 状态，留到审批网关版本。
- **journal 保留策略。** v1 不删除历史；每个 run 一个目录，长期运行需要 GC。GC 不能删除仍有 checkpoint 引用或未终态的历史。
- **终态会话续写。** 已完成的 run 如何在不伪造 `run.finished` 的前提下继续同一个 session，需要单独的 continuation run 设计；v1 只做未终态恢复，不把聊天续写混进崩溃恢复。
- **跨宿主。** v1 明确只支持本机 POSIX 文件系统；跨宿主需要单独的分布式租约和事件复制设计，不能把本地 `flock` 包装成分布式锁。

## 15. 验收标准

v1 进入实现阶段前，至少满足下面条件。

- 普通 run 在启用 durable 后写出完整的 run/turn/tool 事件链，事件 sequence 连续，幂等键可重放。
- checkpoint 同时绑定 transcript digest 和 journal head；旧 checkpoint 在没有 durable 时仍可恢复。
- 6.1 表中的每个崩溃窗口都有自动化测试；未知状态不会写成成功或普通失败。
- `--resume` 对已完成工具零重跑；只有 transcript 结果时能 adopt；只有 journal 结果时能 replay；两边冲突时拒绝。
- 变更型工具在模糊状态下默认返回 `error_resume_conflict`；显式 allowlist 重试会留下新的 attempt 和 ambiguous 记录。
- `--resume-from` 创建独立子 run，父 journal 不被修改，父租约活跃时拒绝。
- kernel 真实 scripted run 通过宿主 bridge 写出 step 事件；guest 无法直接写 journal；socket EOF 能把 open step 标成 unknown。
- 路径、权限、redaction、blob 损坏、租约 fencing 都有 fail-closed 测试。
- `make test` 和 `python3 tests/docbuild.py verify` 通过；新增文档的内部链接全部有效。

## 16. 实施状态

2026-12-11 已落地 v1a：`components/northstar-agent-runtime/step_journal.py` 定义 loop 侧的 `StepJournal` 协议、`JournalBinding` 和 `NullStepJournal`；`components/northstar-durable-run/runtime_journal.py` 用 `EventStore`、`LeaseManager` 和后台心跳实现直接写者。runtime 在 resume/checkpoint/evidence 预检和 run span 创建之后、session claim 之前打开 fresh journal，先写 `run.created`、`run.started`，每轮生成前写 `step.started`，文本轮或工具轮完成后写 `step.finished`，生成失败写 `step.failed`，收尾写 `run.finished`/`run.failed`/`run.cancelled` 并释放租约。journal 打开失败会关闭 writer 并结束 span；durable 模式拒绝 `run(resume=...)`，未闭合 turn 在收尾时写成 `outcome=unknown`。

checkpoint 增加可选 `durable` 绑定，记录 checkpoint 落盘前的 journal head sequence 和 canonical digest；`session_start` 的 `init.data` 增加 `durable_binding`，包含 run id、journal path、schema、lease epoch、sequence、head digest 和 `step_journal` 标志。旧 checkpoint 没有 `durable` 时仍可读取；一旦调用方传入 `expected_durable_binding`，没有绑定的旧 checkpoint 会被拒绝。

CLI 新增 `--durable-dir DIR` 和 `--durable-lease-seconds N`（默认 60）。fresh run 要求 `--run-id`；`--durable-dir` 与 `--kernel-durable-dir`、`--no-session-lease`、`--kernel` 互斥；v1a 明确拒绝 `--durable-dir` 与 `--resume`/`--resume-from` 同用，避免把“尚未实现的恢复”或 kernel bridge 误报为已支持。`runtime_journal` 懒加载优先使用已安装模块，再回退到源码 checkout 的 sibling 目录。

最终复跑（2026-12-11）：runtime 全量 29,855 passed、25 skipped、1,585 subtests；durable-run 全量 510 passed、37 skipped、285 subtests；新增 runtime journal/checkpoint 测试 13 项，runtime journal 单元测试 8 项。实际 scripted durable run 的事件序列为 `run.created`、`run.started`、`step.started`、`step.finished`、`checkpoint.created`、`run.finished`，checkpoint 的 `head_digest` 与 journal 第 4 条事件一致；docbuild 覆盖 1,914 个模块、186 个 Markdown 文件。

v1a 仍不写 `tool.*` 事件、不实现 `ResumePlan`/`run.fenced`、不实现 kernel socket bridge；这些分别属于 v1b、v1c、v1d。当前 journal 是单宿主本地文件，租约是本地 `flock`，跨宿主和远程复制不在 v1a 范围内。

2026-12-11 已落地 v1b：`step_journal.py` 新增 `ToolStep` 与 `make_tool_step()`，工具身份为 `tool:<turn>:<ordinal>:<normalized_call_id>`，最长 128 字符；provider 的非法或超长 call id 用 `sha256_<前 16 位>` 规范化，原始值只以 `sha256:<hex>` 摘要写入 payload。`StepJournal`/`NullStepJournal` 增加 `tool_planned`、`tool_authorized`、`tool_effect_started`、`tool_cancelled`、`tool_completed`、`tool_failed`；同一 run 内规范化 call id 重复时在 handler 前拒绝。

`ToolEffectLedger` 增加两阶段 `begin_effect()`/`complete_effect()`/`fail_effect()`，并公开 `adopt_completed()`；`run_tool()` 的旧调用语义保留。`RuntimeJournal` 构造独立账本 `<journal_dir>/<run_id>/tool-results.json`，把账本事件适配为 `tool.started/completed/failed`，工具 step 事件幂等键超过 256 字符时用摘要替换 run_id/call_id，而不是截断；checkpoint binding 汇总 `completed_tools` 与 `ambiguous_tools`。

runtime 的工具顺序为：assistant 持久化后按 ordinal 写 `step.planned`；授权后写工具 `step.started`；进入 governed runner 的 executor 时写 `tool.started`；session 写入 tool result 后按 ordinal 写 `tool.completed/failed` 和 `step.finished/failed`；拒绝或未执行写 `step.cancelled`，不产生 `tool.started`。handler 抛异常写 `tool.failed` + `step.failed`；`ToolResult.error` 仍是 completed，payload 带 `result_is_error=true`。并行只读批次使用 gate/release 屏障，主线程在所有 handler 启动前按 ordinal 写全部 `tool.started`，完成事件也按 ordinal 缓冲写入；journal 写入失败时设置 abort 标志，任何 handler 都不会产生副作用，run 以配置错误结束。委派工具在子 run 启动前写授权/效果事件。provider retry 在退避前写 `step.waiting reason=provider_retry`，重试成功后写新的 attempt 的 `step.started`。

v1b 仍不实现 `ResumePlan`/`run.fenced`、跨进程恢复、kernel socket bridge 或模糊工具自动重试；这些分别属于 v1c/v1d。当前没有创建提交，也没有推送。

2026-12-12 已落地 v1c：新增 `components/northstar-agent-runtime/resume_planner.py`，把 transcript 中的工具调用与 journal 快照逐项分类为 `skip`、`adopt`、`replay`、`finish`、`authorize`、`retry`、`fail` 或 `conflict`，并记录 `completed_turns`、`transcript_turns`、`tool_calls`、`resume_epoch` 和 `fenced`。`ResumePlan.safe_to_resume` 仍只在没有冲突且全部决策为 `skip` 时为真；新增的 `can_resume` 在没有冲突且全部决策属于 `skip`/`finish`/`adopt`/`replay` 时为真。runtime 使用 `can_resume`，但仍要求 `completed_turns == transcript_turns`。planner 还拒绝 journal-only 工具 step、孤立 tool_result、未完成 turn、turn `transcript_len` 超出 transcript、completed/failed 并存和 attempt 不一致。

本切片把 runtime 从“只允许 skip”扩展到 handler-free 修复，任何修复分支都不调用 `_dispatch` 或工具 handler：

- `finish`：journal 已有 `tool.completed` 或 `tool.failed`，但缺少对应 `step.finished`/`step.failed`。runtime 先校验 terminal event 的 attempt 和 result digest，再补写终态；`tool.completed` 的 `result_is_error` 仍表示“工具返回了错误结果”，不是 handler 异常。
- `adopt`：journal 有 open `tool.started`，transcript 有真实 result（排除 synthetic）。runtime 通过 `ToolEffectLedger.adopt_completed()` 写 `tool.completed adopted=true`，再用 transcript 的规范化 digest 补 `step.finished adopted=true`。
- `replay`：journal completed、transcript 缺失或只有 synthetic result。runtime 从 ledger sidecar/blob 读取结果；没有 result 时追加真实 `tool_result`，已有 synthetic 时写 `tool_result_patch` 在内存中替换，不追加第二条同 `tool_use_id` 的结果。工具 `step.finished` 缺失时补写 `outcome=replayed`，已有则校验 digest 后保留。

`sessions.py` 的 `RECORD_TYPES` 增加 `tool_result_patch`（共 17 种）。patch 记录 `synthetic_record_index`、`synthetic_digest` 和 `result_digest`；`transcript_from_records()` 只在记录索引、`tool_use_id`、synthetic digest 和重放 digest 全部匹配时替换对应 block，否则抛 `ResumeRefusedError`，不会覆盖真实 result，也不会制造第二条同 `tool_use_id` 的结果。

`authorize` 和 `retry` 仍是冲突：前者需要重新授权并执行 handler，后者需要调用者显式接受副作用风险，二者都不属于本切片的无副作用修复。`--resume-retry-ambiguous` 和 `--resume-retry-tool` 仍只参与 planner 分类，不执行重试。

同 session 的 `--resume` 现在走 durable 路径：CLI 从最新 `session_start.data.durable_binding` 推导 run id，允许省略重复的 `--run-id`；`RuntimeConfig.durable_resume` 打开已有 journal。`run()` 的顺序固定为先 session lease、后 journal lease，`RuntimeJournal.resume_run()` 在租约过期或已释放时取得新 fencing token，补写缺失的 `run.started`，并追加 state-neutral 的 `run.fenced`，payload 记录 `previous_owner`、`previous_lease_epoch`、`lease_epoch`、`resume_epoch` 和 `resume_from`。终态 run 和活跃租约都在写 transcript 前拒绝。

恢复对账先校验 `session_start` 的 binding，再校验最新 checkpoint 的 `durable` binding：sequence 必须仍存在于 journal 快照中，canonical digest 必须与该事件一致；checkpoint 可以落后于 journal head，但不能指向已丢失或被改写的事件。对账通过后写一条 `resume_plan` session 记录，按 assistant 调用顺序应用 `skip`/`finish`/`adopt`/`replay` 修复，再恢复 turn 计数和工具计数，并继续写新的 `turn:<n>` 事件；journal 中的未完成 turn、journal-only 工具 step 和孤立 result 都会被拒绝。修复顺序保证先落 transcript/session，再写 journal；如果两步之间崩溃，下一次恢复仍可从 journal 重放。冲突时写 `run.failed reason=resume_conflict`，不写 result 或 session_end，CLI 返回 10。

`--resume-from` 的 durable fork 使用新 run id 和独立子 journal：`RuntimeJournal.for_runtime(parent_run_id=...)` 把父 run 写入 `run.created`，payload 另带 `parent_checkpoint_id`、`parent_sequence`、`parent_head_digest` 和 `resume_from_session`；父 journal 只读，子 run 不复制父 run 的尾部事件。fork 前校验父 session lease、父 journal lease 和 checkpoint binding 对应的父 journal 事件；父历史不一致时拒绝。新增 `verify_checkpoint_binding()` 只读校验函数，不创建目录、不取得租约、不追加事件。

CLI 新增 `--resume-retry-ambiguous` 和可重复的 `--resume-retry-tool`（后者隐含前者），并移除 v1a 对 `--durable-dir` 与 `--resume`/`--resume-from` 的全局拒绝；fresh run 或 durable fork 仍要求显式新 `--run-id`，same-session resume 从 binding 推导。退出码新增 `error_resume_conflict=10`，保留 `error_durable_unavailable=11` 给后续 journal I/O 细分。`--durable-dir` 仍与 `--kernel` 互斥，kernel bridge 属于 v1d。

v1c 的测试覆盖：planner 25 项；runtime step journal 集成 27 项，包含 clean turn resume、已完成工具零重跑、finish/adopt/replay 三种修复、synthetic patch、checkpoint 摘要不匹配拒绝、悬空 `tool.started` 默认拒绝且 handler 零调用、终态 run 拒绝、活跃 journal lease 拒绝、fork 父绑定与父历史不变；sessions 覆盖 `tool_result_patch` 替换与 digest 不匹配拒绝；CLI 覆盖无 binding 时退出 10、same-session resume 推导 run id 并出现 `run.fenced`、fork 写出父绑定；durable-run 的 runtime journal 23 项，覆盖新原语与只读 checkpoint binding 校验。最终全量数字为 runtime 29,906 passed / 25 skipped / 1,585 subtests，durable-run 531 passed / 37 skipped / 285 subtests；完整记录见 `docs/current-status.md` 的 v1c 修复切片。

2026-12-12 追加 v1c 连续性加固切片：恢复分类不再只看事件类型、attempt 和 result digest，而是在任何 `skip`/`finish`/`adopt`/`replay` 之前先校验 transcript 与 journal 是否描述同一个调用。`ToolCall.input_digest` 由 canonical `digest_arguments()` 生成；`step.planned.input_digest` 必须与它一致。journal payload 的 `tool` 名称必须与 transcript 当前工具名一致；存在 `tool_kind`、`tool_is_mutating`、`tool_schema_digest` 时，必须与当前 `ToolSpec` 的 kind、mutability 和 canonical schema digest 一致。缺失字段按旧 journal 兼容，新 journal 由 `_prepare_journal_tool_steps()` 在 `step.planned` 写入，并在 `step.started` 和 `tool.started` 重复记录；`tool.started` 还记录 post-hook `input_digest`，使授权证据、效果证据和工具契约三者可以互相核对。`step.started.input_digest` 与 `tool.started.input_digest` 同时存在时必须一致；权限 hook 合法改写参数时允许 `step.planned` 与 `step.started` 不同，但授权证据与效果证据不能互相矛盾。任何不匹配都产生 `conflict`，runtime 写 `run.failed reason=resume_conflict`，handler 零调用。

`RuntimeJournal` 的副作用幂等键改为内容绑定：`tool:` + `sha256(run_id + "\n" + step_id + "\n" + post-hook input_digest)`。`tool_effect_started()` 和 `tool_adopted()` 共用这把键；同一 step、同一参数重试稳定复用，参数变化得到不同键，不能静默复用旧操作。`_resolve_effect_input_digest()` 在显式 digest、已记录 `tool.started` digest、`step.started` digest 之间做一致性校验，旧 journal 缺少 digest 时拒绝生成未绑定键。ledger 事件自身的 `tool:<call_id>:attempt-<n>:<phase>` 键保持不变，兼容既有 replay 与测试。

新增测试：planner 31 项，覆盖参数变化、工具名变化、schema/kind/mutability 变化和授权/效果 digest 不一致；runtime step journal 28 项，增加输入漂移端到端拒绝且 handler 零调用；durable runtime journal 27 项，覆盖内容绑定键、不同输入不同键、授权 digest 不一致拒绝和 adopt 复用 recorded key。`authorize`/`retry` 仍 fail-closed，`--resume-retry-*` 仍只参与 planner 分类；本切片不执行任何工具 handler。跨宿主租约、工具 schema 热更新治理和审批 token 重放仍属于后续 v1d/v1e 范围。当前未创建提交，也未推送。

2026-12-12 追加 v1c 显式执行切片：`authorize` 与 `retry` 不再默认 fail-closed，但只有在“单个尾部未完成 assistant turn”内才允许执行。`ResumePlan` 新增 `pending_turn`、`pending_turn_attempt` 和 `requires_execution`；`can_resume` 接受 `skip`/`finish`/`adopt`/`replay`/`authorize`/`retry`。planner 只把满足 `turn:N` 有 `step.started`、无 `step.finished`，且 `N == transcript assistant turns`、`completed_turns + 1 == transcript_turns` 的尾部 turn 记为 pending；更早的未完成 turn、pending turn 之外的 `authorize`/`retry`、pending turn 没有工具调用都是冲突。`ResumeDecision` 新增 `approval_id`、`approver_id`、`approval_expires_at`、`allow_ambiguous_retry` 和 `journal_step_started`，用于把审批证据与已有授权事件区分开。

新增 `components/northstar-agent-runtime/resume_approval.py`：`northstar.resume-approval.v1` 审批对象绑定 `approval_id`、`approver_id`、`run_id`、`step_id`、`call_id`、`tool_name`、canonical `input_digest`、`expires_at` 和 `allow_ambiguous_retry`。token 格式为 `nrv1.<base64url(payload)>.<base64url(HMAC-SHA256)>`，签名使用宿主提供的至少 16 字节 secret；验证顺序是格式/签名、schema、过期、剩余有效期、run/step/call/tool 身份，任何失败都抛 `ResumeApprovalError`，由 runtime 转成 `ResumeConflictError`，绝不降级为“没有审批”。secret 最短 16 字节，token 最大 16 KiB，审批有效期最长 7 天；token 本身不写入 session 或 journal，消费记录只保存 `approval_id`、`approval_digest`、审批人、post-hook `input_digest`、过期时间和消费时间。

runtime 的顺序是：`_load_resume_approvals()` 在构建 plan 前验证每个 token 的签名、运行身份、过期和重放；planner 根据工具 mutability、retry allowlist、`--resume-retry-ambiguous` 和审批的 `allow_ambiguous_retry` 生成决策；`_validate_resume_approvals()` 要求每个 token 恰好被一个 `authorize`/`retry` 决策使用，且 step/call/tool 完全匹配；`_execute_resume_pending()` 先由 `_resume_result_layout()` 预检每个待执行调用的 synthetic 结果容器（唯一 transcript 块、唯一持久化记录、不跨消息、未重复写 unwind），再恢复 pending turn 的工具 step，写 `resume_execution` start，只 dispatch 该 turn 的显式决策；`_enforce_resume_approval()` 在权限 hook 之后、任何 handler/journal effect 之前，用实际 post-hook payload 的 `digest_arguments(payload)` 再次校验，并先写 `resume_approval_consumed` 再启动效果。只读 `authorize` 可以不带 token；变更型 `authorize`、任何 ambiguous `retry`、以及变更型 `retry` 都需要 token，变更型 retry 还要求 `allow_ambiguous_retry=true`。

执行完成后，runtime 用真实结果逐块替换 shutdown unwind 留下的 synthetic `tool_result`（按每条调用自己的 synthetic 记录写 `tool_result_patch`，不追加第二条同 `tool_use_id` 的结果；已持久化的 unwind 记录不会重复写入），flush 工具结果，补写 `turn.finished`，然后才进入新的 generation。若执行失败，写 `resume_execution phase=failed`，不会伪造成功。`sessions.py` 的 `RECORD_TYPES` 增至 19 种，新增 `resume_approval_consumed` 和 `resume_execution`。

retry 的 journal 语义单独处理：新增 `StepJournal.tool_retry_started()` 和 `RuntimeJournal.tool_retry_started()`。它先把旧 attempt 以 `ambiguous=True` 关闭（只影响 effect ledger），保持 step 仍为 open，再 begin 新 attempt，追加 state-neutral 的 `resume.tool_retry_started`；事件 payload 记录 `previous_attempt`、新 `attempt`、post-hook `input_digest` 和审批字段。旧 attempt 不写 `step.failed`，否则 step 会变成终态，后续 `step.finished` 会触发 `failed -> finished` 非法转换。`event_store._apply_event()` 和 `durable_contract._EVENT_STATUS_BY_TYPE` 都把该事件视为与 `tool.*` 同级的 ledger 事件。

CLI 不把 secret 或 token 作为命令行值：`--resume-approval-secret-file PATH` 读取 HMAC key，可重复的 `--resume-approval-token-file PATH` 每个非空行读取一个 token。二者都要求 durable `--resume`，不接受 `--resume-from`（fork 是新子 run，没有待消费的审批）；只有 token 文件没有 secret 文件是 usage error，secret 文件不可读或少于 16 字节是 configuration error，且发生在打开 session 之前。

测试覆盖：planner 38 项，新增只读 retry 需显式 flag、变更型 retry 需签名审批、审批 `allow_ambiguous_retry` 绑定、审批工具不匹配、变更型 authorize 需审批、pending turn 字段；新增 `tests/test_resume_approval.py` 8 项（15 subtests），覆盖签名/验证、篡改、错误 secret、过期、run/step/call/tool 身份、有效期上限、畸形 token 和非法审批字段；runtime step journal 39 项，新增审批 token 配置校验、只读 authorize 执行并 patch synthetic、变更型 authorize 无审批拒绝、签名审批消费与 journal 绑定、只读 retry、变更型 retry、过期 token、消费后重放、post-hook 改写拒绝，以及 pending turn 中已完成兄弟调用不被误写 `step.cancelled`。runtime 全量、durable-run 全量和 docbuild 结果见 `docs/current-status.md` 的显式执行切片记录。

v1c 效果语义加固切片（2026-12-12）：durable retry 的底层语义是 at-least-once，而不是 exactly-once。v1c 显式执行切片允许在签名审批下重试变更型工具，但如果该工具的效果本身不可重复（发消息、转账、追加日志），一次 ambiguous `tool.started` 之后的自动重试可能把同一个外部效果执行两次。审批只能证明“操作者同意承担风险”，不能证明“外部系统会去重”。因此本切片把“重复一次调用意味着什么”提升为工具契约，而不是继续用 `is_mutating` 一个布尔值推断。

新增 `tool_effects.py`，定义封闭词汇 `read_only`、`idempotent`、`at_most_once` 和声明值 `auto`。`resolve_effect_semantics()` 的默认规则与并行调度器一致：只有非变更的 `kind=read` 工具在 `auto` 下解析为 `read_only`；变更工具、委派工具、非 `read` 的 `exec`/`edit`/`network`/`other` 工具、以及缺失 spec 的未知工具一律解析为 `at_most_once`。`ToolSpec` 新增 `side_effect_semantics` 字段（默认 `auto`），在构造时校验；`ToolSpec.effect_semantics` 返回解析后的值，`as_dict()` 同时报告声明值和有效值。`ToolContext` 新增 `effect_semantics`、`idempotency_key` 和 `attempt`，并保留 `bind_attempt()` 作为 runtime 在 journal 开启效果后写入 attempt 的窄接口；`ToolContext` 仍是 frozen dataclass。

`idempotent` 不是提示，而是 handler 必须履行的一项契约：runtime 通过 `ToolContext.idempotency_key` 下发 `tool:` + `sha256(run_id + "\n" + step_id + "\n" + post-hook input_digest)`，handler 必须把它作为幂等头或等价字段传给外部接收方，接收方必须对同一个键返回第一次的结果。该公式与 `northstar-durable-run` 的 `RuntimeJournal._effect_key()` 完全一致；`runtime_journal` 在 `tool_effect_started()`/`tool_retry_started()` 中校验调用方提供的 `tool_idempotency_key` 必须等于 journal 自己计算的内容绑定键，未知 `tool_side_effect` 值直接拒绝。这样 runtime 交给 handler 的键、ledger 记录的键和审计看到的键是同一个值，跨组件不会各算各的。

planner 的 retry 规则改为正向证据：`at_most_once` 工具在 ambiguous 失败或未终态效果上一律 `fail`，即使有签名审批、`--resume-retry-ambiguous` 和 retry allowlist 也不放行；`idempotent` 工具只有在 journal 的 `tool_side_effect` 明确记录为 `idempotent` 时才允许进入原有的“retry flag + retry allowlist + 签名审批 + `allow_ambiguous_retry`”路径；只有当前 registry 声明为 `idempotent`、但 journal 没有记录（旧 journal 或工具被重新声明）时，planner 拒绝并提示 “journal does not record idempotent effect semantics”。`read_only` 工具不要求 journal 正向证据，因为当前契约已经保证重复观察无副作用。`ResumeDecision` 新增 `effect_semantics`，执行决策在 `resume_plan`/`resume_execution` 中可见。

runtime 在三个位置 fail-closed：`_tool_contract_payload()` 把有效语义写入 `step.planned`、`step.started` 和 `tool.started`；`_enforce_resume_approval()` 在消费审批之前再次检查 `decision.effect_semantics` 与当前 spec 一致，并拒绝 `at_most_once` 的 retry；`_journal_tool_effect_started()` 把 `tool_idempotency_key` 写入效果事件。串行和并行批处理都在 handler 启动前把 attempt 绑定到 `ToolContext`，并下发给 handler；没有 durable step 的普通 run 不伪造键，保持空值而不是生成一个 resume 无法复现的值。`RuntimeJournal.tool_retry_started()` 在 durable 层再次拒绝 `at_most_once`，且该检查发生在关闭旧 attempt 之前，避免“先写坏账本再拒绝”。

测试覆盖：新增 `tests/test_tool_effects.py` 13 项，覆盖默认语义、非 `read` 的 kind 仍为 at-most-once、委派、显式 idempotent、非法声明、registry decorator、幂等键稳定性/敏感性/空身份拒绝，以及与 durable `RuntimeJournal._effect_key()` 的交叉一致性。planner 42 项，新增 at-most-once 即使有审批也拒绝、idempotent 但 journal 无正向证据拒绝、journal 语义与当前契约不一致报 conflict、authorize 决策记录有效语义。runtime step journal 新增 at-most-once retry 在 handler 前拒绝且不消费审批、idempotent retry 复用同一个内容绑定键并让 handler 看到 attempt=2/effect_semantics=idempotent。durable-run runtime journal 33 项，新增 `tool.started` 记录语义与键、at-most-once retry 在关闭旧 attempt 前拒绝、idempotent retry 两次 `tool.started` 使用同一键、外部键或未知语义拒绝、非法 retry 键不关闭旧 attempt、idempotent retry 必须有旧 `tool.started` 的正向证据。

限制：本切片没有新增 CLI 的“把某个 MCP 工具声明为 idempotent”开关，也没有改变 MCP 传输。MCP 工具仍是 `at_most_once`；只有当 MCP 传输能够携带并让接收方履行 `ToolContext.idempotency_key` 时，才应声明为 `idempotent`。`Write` 的 `mode=append` 仍是 at-most-once；`mode=write` 也没有在本切片中声明为 idempotent，因为 handler 尚未消费幂等键。下一步可以把幂等键接入具体的 HTTP/MCP 接收方，或在 kernel bridge 切片中把 guest 的工具效果继续限制在宿主 journal 的 at-most-once 边界内。

**v1c 受信任 MCP 注解切片（2026-12-13）：** 上一段留下的“MCP 工具仍是 at_most_once”现在有了一个显式、默认关闭的出口。MCP 规范要求客户端把不受信任服务器的工具注解视为不可信；注解默认值也是悲观的（`readOnlyHint=false`、`destructiveHint=true`、`idempotentHint=false`、`openWorldHint=true`）。因此不能从服务器自报的 `readOnlyHint` 自动推断“可跳过审批”或“可安全重试”。本切片新增可重复的 `--mcp-trust-server NAME`：只有操作者在本次 run 中明确点名的服务器，其注解才参与效果语义映射；未点名或空注解保持 `at_most_once`，未知信任名在启动任何服务器之前就是配置错误。

映射函数 `mcp_effect_semantics()` 的规则很短，但每个分支都对应一个可验证的边界。未信任、无注解或非对象注解时返回 `at_most_once`。受信任且 `readOnlyHint is True` 时返回 `read_only`，两种协议代际都适用，因为重复一次读取不需要传输层去重键；但同一服务器若同时显式声明 `destructiveHint: True`，这个自相矛盾的组合退回 `at_most_once`，不按更宽松的提示解释。受信任且 `idempotentHint is True` 时，只有 modern 代际才返回 `idempotent`；legacy 代际无法携带幂等键，返回 `idempotent` 等于宣称一个传输层无法履行的契约，所以仍是 `at_most_once`。`readOnlyHint` 优先于 `idempotentHint`，避免一个既声明只读又声明幂等的工具被误归入需要审批的变更路径。

效果语义与权限可变性继续分离。受信任的 `readOnlyHint` 只改变 `ToolSpec.side_effect_semantics`，`kind` 仍是 `other`、`is_mutating` 仍是 `True`，所以 `--allow-tool`、三层权限门、hooks 和审计都没有放宽。这个选择是刻意的：只读远程工具仍可能读取操作者没有批准暴露的数据，“不修改状态”不等于“无需授权”。反过来，planner 的 `_is_read_only()` 从 `is_parallel_safe_spec()` 改为 `resolve_effect_semantics(spec) == READ_ONLY`，让受信任的只读 MCP 工具可以走只读 retry 路径；它仍然必须先通过原权限门，且 `idempotent` 变更工具仍需要签名审批、`allow_ambiguous_retry` 和 journal 中正向的 `idempotent` 记录。

工具级信任是服务器级信任的窄化形式：`--mcp-trust-tool SERVER/TOOL` 只让指定工具的注解参与映射，同一服务器上的其他工具继续 `at_most_once`。之所以用 `SERVER/TOOL` 而不是本地注册名 `mcp__server__tool`，是因为服务器名和工具名都允许双下划线，按 `__` 反拆会产生歧义；`/` 在两者中都不合法，格式因此无歧义。服务器名和格式在任何进程启动前校验，工具是否存在则在 `tools/list` 之后、注册任何 `ToolSpec` 之前校验，避免拼写错误静默扩大信任。服务器级和工具级信任是并集：`--mcp-trust-server demo` 仍然覆盖 `demo` 的全部工具。

幂等键的传输路径是 `ToolContext.idempotency_key` → MCP handler → `call_tool(idempotency_key=...)` → `params._meta["io.northstar/idempotency-key"]`。`_params()` 先复制调用方提供的 `_meta`，再合并协议元数据，因此幂等键和调用方的命名空间字段都会保留，而协议保留键仍以客户端生成的值为准，调用方不能伪造 `protocolVersion` 或 `clientInfo`。初始调用携带运行时的基础键；MRTR 的每一轮追问都是新的 `tools/call`，而不是对初始请求的透明重放，所以 bare retry 和带 `inputResponses` 的 retry 分别携带 `base:mrtr:N`（`N` 从 1 递增）。这样，一个按幂等键去重的服务器不会把追问轮误判为初始轮的重复请求、永远返回缓存的 `input_required`；反过来，如果服务器在返回 `input_required` 之前已经做了部分工作，它仍必须让那部分工作可重复，客户端不能替它制造 exactly-once。legacy 客户端在发送前直接返回错误，不静默丢弃键。

幂等键载体由 `--mcp-idempotency-key-carrier meta|param` 显式选择，默认 `meta`，即 Northstar 的命名空间扩展 `params._meta["io.northstar/idempotency-key"]`。`param` 使用 SEP-3182 草案的顶层 `params.idempotencyKey`；该 PR 未合并、不是现行 MCP 标准，因此绝不会根据服务器自述自动切换，严格服务器也可能拒绝这个未知顶层参数。`attach_mcp_idempotency_key()` 只接受这两个值，未知值在客户端构造时拒绝；`param` 模式仍保留 `_params()` 合并出的协议 `_meta`，两者互不覆盖。初始调用、bare retry 和带 `inputResponses` 的 retry 都走同一个附加函数，所以 `base:mrtr:N` 在两种载体下语义一致。legacy 代际仍然在发送前拒绝键，不会因为选择了 `param` 就退化成静默丢弃。接收方必须按同一个键原子去重并返回第一次结果；载体只是线格式，不创造 exactly-once。

接收方契约没有被传输层自动保证：服务器必须按同一个键原子去重并返回第一次的结果，且在自己的保留窗口内保存该记录。Northstar 能做的是把内容绑定键稳定地送到接收方；它不能替一个没有去重表的服务器制造 exactly-once。`run --dry-run` 的 stance 增加 `trust=off`、`trust_tools=off`、`idempotency_key=meta|param` 或逗号分隔的名单，CI 日志因此能看出本次 run 是否给了任何服务器或工具注解权力，以及键会出现在哪一种线格式里。TypeScript SDK 同步新增 `mcp.trustServers`、`mcp.trustTools` 和 `mcp.idempotencyKeyCarrier`，分别编译为重复的 `--mcp-trust-server NAME`、`--mcp-trust-tool SERVER/TOOL` 与 `--mcp-idempotency-key-carrier meta|param`，不新增第二套策略。测试覆盖映射的未信任/只读/幂等/legacy/空注解分支、受信任只读仍为 mutating、工具级信任不波及同服务器其他工具、`SERVER/TOOL` 解析拒绝歧义格式、`meta`/`param` 两种载体、未知载体拒绝、`param` 与协议 `_meta` 合并、MRTR 两种载体下的轮次键、handler 只在 `idempotent` 上下文传键、`_params` 保留键且协议键不可覆盖、legacy 拒绝键、CLI 信任名单与未知名拒绝、dry-run 校验、连接后未知工具拒绝，以及 planner 对“只读但权限上仍 mutating”的 spec 允许无审批 retry。

**v1c MCP 接收端幂等参考切片（2026-12-13）：** 客户端已经把内容绑定键送到两种线载体，但“发送成功”不能证明接收方真的去重。最新检索发现两个必须写进设计的边界。第一，SEP-3182 的 GitHub 页面元数据仍显示 `State: merged`，时间线却记录 maintainer 在 2026-08-23 以 AI-generated PR 为由关闭；这个矛盾说明 `params.idempotencyKey` 不能当成现行 MCP 标准，Northstar 只能把它保留为显式 opt-in。第二，`mcp-request-idempotency-reference` 的评论指出 MCP SDK 2.0.0 会静默丢弃未声明的 `params.idempotencyKey`，参考实现因此 pin 在 `<2.0.0`；这正好说明“请求发出去了”与“服务端看到了键”是两件事，必须用线级测试证明，而不能只看客户端返回值。

本切片新增 `components/northstar-agent-runtime/mcp_idempotency.py`，它是接收端参考账本，不是客户端功能，也不是生产级 exactly-once 服务。`IdempotencyLedger.reserve()` 在 dispatch 之前用 SQLite `BEGIN IMMEDIATE` 原子占位，主键为 `(scope, tool, key)`；`scope` 必须由服务端从已认证的租户/主体/工作区上下文派生，不能让模型传入。参数用递归排序的紧凑 JSON 规范化后做 SHA-256 指纹；同一个键配不同指纹直接返回 `conflict`，不会重放旧结果。占位成功返回 `new`，同键同指纹的并发请求返回 `in_flight`，已完成记录返回 `replay` 和第一次的 JSON 结果。每次占位还带独立 `claim_id`，`complete()`/`abandon()`/`mark_outcome_unknown()` 必须匹配这一代认领，旧 worker 不能覆盖新 worker 的同键记录。`complete()` 对同一结果幂等，重复调用不会改写；`abandon()` 只允许在确定尚未产生外部效果时释放占位；`mark_outcome_unknown()` 用于“可能已经产生副作用但结果不确定”的失败，后续请求返回 `outcome_unknown`，而不是盲目重试；外部状态对账完成后，`resolve_outcome_unknown()` 把该记录转成可重放的 `completed` 结果，重复解析同一结果幂等，不同结果拒绝。重启后的 worker 可以把 `in_flight` 认领转成 `outcome_unknown`，避免孤儿占位永久拒绝服务。记录带 24 小时默认 TTL，`purge_expired()` 只清理已终态记录；`in_progress` 记录不会因为 TTL 到期而被自动删除，否则慢 handler 可能被第二个执行追上。到期后已完成的键可以开始新操作，这是保留窗口，不是永久去重承诺。

参考账本的边界写得很明确：它使用单个 SQLite 文件和短写事务，适合本地参考实现与测试；多实例部署必须换成共享数据库，并提供等价的原子占位语义。`mcp_idempotency.py` 不被 `mcp_client` 导入，不会改变客户端行为；服务器作者可以选择使用它，但必须自己负责认证、授权、参数业务含义和下游供应商的幂等键。它也不解决“本地账本与外部系统没有共同事务”的问题：外部效果成功而本地回执失败时，仍需要供应商键或对账 API，不能仅靠本地 receipt 假装 exactly-once。

`tests/fixtures/mcp_idempotent_server.py` 是线级验证的另一半。它是一个 modern-only MCP stdio 服务器，`create_note` 在 handler 前读取 `params.idempotencyKey` 或 `params._meta["io.northstar/idempotency-key"]`，调用参考账本 reserve，再决定是否创建 note；同一键同一 body 的第二次调用返回 `replayed: true` 且不追加第二条 effect，同一键不同 body 在 handler 前被拒绝。测试同时覆盖 `param` 与 `meta` 两种载体，并断言 wire log 中键确实到达 `tools/call`，从而避免 SDK 静默丢弃造成的假阳性。新增 `tests/test_mcp_idempotency.py` 27 项：规范化、并发、冲突、in-flight、outcome-unknown 恢复与对账完成、TTL 不驱逐执行中认领、旧 claim 不能覆盖新 claim、持久化、非法输入、结果上限，以及两条真实 stdio 线级路径。

**v1c 现代 MCP Streamable HTTP 切片（2026-12-13）：** 联网核对 2026-07-28 规范后，HTTP 传输被实现为与 stdio 不同的现代-only 路径，而不是给旧会话传输加一个开关。新 `mcp_http.py` 只做线级原语：每个 JSON-RPC 消息一个 POST；`Accept: application/json, text/event-stream`；`MCP-Protocol-Version`、`Mcp-Method`、`Mcp-Name` 与 body 一致；没有 `initialize`、`Mcp-Session-Id`、GET 流或 `Last-Event-ID`；请求级 SSE 可以携带通知，但必须以匹配 id 的最终 JSON-RPC 响应结束。`McpHttpClient` 复用 `McpStdioClient` 的 `_admit_tools()`、工具定义钉扎、效果语义、MRTR 和输出清洗，因此 HTTP 没有长出一套更弱的准入路径。

网络安全是这一层的核心，不是文档脚注。远程端点必须 HTTPS，明文 HTTP 只接受字面量 loopback 或 `localhost`；URL 拒绝 userinfo、fragment 和非 http(s) scheme；解析结果中任何私网、回环、链路本地或保留地址都会拒绝整个主机，不能从 split DNS 里挑一个“看起来安全”的答案。解析后把 socket 固定到已验证 IP，TLS 仍用原 hostname 做 SNI 和证书校验，降低 DNS rebinding 的 TOCTOU；不跟随重定向；响应体上限 1 MiB、SSE 上限 256 个事件、响应头上限 64 个且单值 8 KiB。一个看起来像公网域名、却解析到 loopback 的主机也被拒绝，避免把本地服务当成远程开发端点。连接失败与“已连接后发送失败”分开标记：前者可以安全报告，后者在 `tools/call` 上属于未知外部结果。

`x-mcp-header` 按规范实现为工具准入的一部分。只允许沿 `properties` 链静态可达的 string/integer/boolean 属性；`items`、组合、条件、`$ref`、`$defs`、`additionalProperties` 或任何其他位置的注解都会使该工具无效。非法工具只从该服务器的 `tools/list` 结果中剔除，并记录 `mcp.header_schema_rejected`，不会拖垮整个服务器。头名必须满足 HTTP token 且大小写不敏感唯一；整数必须在 JavaScript 安全整数范围内；布尔转小写；非安全 ASCII 使用 `=?base64?{Base64}?=`，恰好匹配 sentinel 的普通值也要编码。`Mcp-Name` 走同一套编码规则。

幂等键的 HTTP 出口保持显式。`params._meta` 与 `params.idempotencyKey` 继续由 `--mcp-idempotency-key-carrier` 选择；`--mcp-idempotency-key-header` 额外发送非标准 `Idempotency-Key` 头，默认关闭。MCP 规范不定义该头，只有接收端实现了原子去重才有意义，所以不能因为“有 HTTP 头”就宣称 exactly-once。`tools/call` 的 HTTP 5xx 没有 JSON-RPC error、响应体读取失败或发送后连接中断都走 `_McpCallOutcomeUnknown`，触发隔离并要求下游对账；4xx/5xx 中带合法 JSON-RPC error 的响应仍按服务器明确拒绝处理。200 响应若不是有效 JSON-RPC、Content-Type 不受支持、没有匹配的响应 id、同时/缺失 result 与 error，或 result 不是对象，也按未知外部结果隔离：服务器可能已经执行了调用，不能把解析失败误当成安全失败。`Mcp-Param-*`、`Mcp-Session-Id`、`Idempotency-Key` 等传输管理头由客户端生成，调用方自定义头不能覆盖。

CLI 增加 `--mcp-http NAME=URL`、`--mcp-http-bearer-env NAME=ENV` 和 `--mcp-idempotency-key-header`。HTTP 服务器要求 `--mcp-network allowed` 和 `--mcp-protocol auto|modern`；bearer token 只从环境变量读取，避免进入 argv；HTTP 与 stdio/config/plugin 服务器名冲突会在启动前拒绝；dry-run 会列出 `http:NAME=URL` 和 `idempotency_header=off|on`，但不会解析 DNS 或建立连接。在 v1c 切片当时配置导入器仍只导入 stdio；v1e 已扩展为 stdio + 现代 HTTP（见下文），但网络 opt-in、SSRF 与工具准入边界不变。

**v1d 现代 MCP `subscriptions/listen` 切片（2026-12-13）：** 上一段留下的“HTTP 没有长连接变更通知”现在补上。现代协议没有 `initialize`，HTTP 客户端在 `connect()` 中先调用 `server/discover`，读取 `supportedVersions` 与 `capabilities.tools.listChanged`；只有服务器声明支持工具列表变更时才打开 `subscriptions/listen`。这不是可选优化：服务器不得发送客户端未请求的通知，客户端也不能在没有能力证据时假设存在长连接。

`mcp_http.py` 新增 `HttpPostStream` 与 `http_post_stream()`，把“发送一次 POST、拿到一个可能永不结束的 SSE 响应”与“读取一个有界 body”分开。读取器忽略 SSE 注释、`event:`、`id:` 和未知字段，按 `data:` 行拼接事件，单行/单事件上限 1 MiB；非 SSE 响应仍被有界读取，供调用方解析 JSON-RPC error。`McpHttpClient.subscribe_list_changed()` 同步等待并校验 `notifications/subscriptions/acknowledged`，确认 `_meta["io.modelcontextprotocol/subscriptionId"]` 等于请求 id、`jsonrpc` 为 2.0、且 `notifications.toolsListChanged` 为真；确认后才启动 daemon 读取线程。服务器优雅拒绝该类型时关闭流、记录 `mcp.subscription_declined`，不让整个服务器连接失败，符合规范“客户端应优雅处理未接受的通知类型”。

读取线程只处理该订阅的帧。`notifications/tools/list_changed` 必须带正确订阅 id，通过后设置现有 `_pending_list_changed`，下一次 `call_tool()` 先 `refresh_tools()`，工具定义漂移仍按既有钉扎逻辑隔离。优雅完成结果 `resultType: "complete"` 带相同订阅 id，清空订阅并把工具表面标记为待刷新；异常 EOF、畸形帧、错误 id、未请求通知或读取失败调用 `_quarantine(..., event_type="mcp.subscription_lost")`，后续调用被拒绝，直到显式 `re_admit()`。关闭 HTTP 流就是取消订阅，不发送 `notifications/cancelled` POST；没有自动重连，也没有 `Last-Event-ID` 断点续传，因为现代协议删除了恢复机制，自动重连只会产生重复通知和不确定基线。

`refresh_tools()` 新增 `_filter_refresh_tools()` 传输钩子。stdio 默认原样返回；HTTP 在刷新时重新执行与 `connect()` 相同的 `x-mcp-header` 准入，避免本就被排除的非法工具在每次刷新时被误判为“新增工具”并触发假隔离。这个钩子保持 `_admit_tools()` 仍是唯一的准入实现，没有为 HTTP 长连接复制一套更弱的工具校验。

测试使用真实 loopback HTTP 夹具，覆盖 `server/discover`、确认、通知、优雅完成、拒绝订阅、错误确认、订阅错误响应、异常断流和客户端关闭；断言订阅 POST 的 `Mcp-Method`/`MCP-Protocol-Version`/`_meta`、通知后重新 `tools/list`、优雅关闭不隔离、异常关闭隔离，以及关闭流不发送取消通知。限制：当前只订阅 `toolsListChanged`；`promptsListChanged`、`resourcesListChanged` 与 `resourceSubscriptions` 尚未接入 agent runtime；没有自动重连、OAuth/CIMD 或任务扩展。长连接目前是单进程 daemon 线程，适合本 runtime；多实例/高吞吐场景需要事件循环或专用连接池，而不是复制这个线程模型。研究来源与完整规范链接见 [`docs/research/mcp-subscriptions-2026-12-13.zh-CN.md`](../research/mcp-subscriptions-2026-12-13.zh-CN.md)。

**v1e 现代 MCP HTTP 配置导入切片（2026-12-13）：** `--mcp-config` 原先只接受 stdio，远程条目会明确拒绝并提示使用 `--mcp-http`。这一版把便携 `.mcp.json` 的现代远程条目接入同一条网络边界，但不把“配置文件存在”当成网络授权。导入器只做静态解析：`type: http`、`streamable-http`、`streamable_http`、`streamablehttp` 与裸 `url` 归一为 `transport: http`；`type: sse` 单服务器拒绝，因为 2024-11-05 HTTP+SSE 已弃用，不能用一个“兼容”开关把旧会话语义带回来。stdio 仍要求 `command`，HTTP 仍要求 `url`；同一服务器同时出现 `command` 与 `url`、未知类型、缺少两者都是文件级错误。

URL 在导入期只检查语法与策略可判定部分：允许 http/https，远程明文 http 拒绝，字面量 loopback/localhost 例外；拒绝 userinfo、fragment、非 ASCII path/query 和非法端口。导入器不解析 DNS，也不建立连接；真正的 SSRF 检查发生在 `HttpEndpoint.parse()`，它会拒绝私网、回环、链路本地、保留地址和混合 DNS，并把已验证 IP 固定到 socket。这个分层避免 `mcp list` 或 `--dry-run` 意外触发 DNS 查询，也避免导入阶段与连接阶段使用不同的安全判定。

`headers` 只接受字符串到字符串的映射，最多 32 个、单值最多 4096 字符；支持 `${NAME}` 与 `${NAME:-default}`，但拒绝缺失变量、残留 `${input:...}`/`${env:...}`、保留的传输管理头、非法 token/控制字符和大小写重复。展开后的头由 `clean_http_headers()` 统一复核，避免配置导入器与 HTTP 传输层各有一套规则。`ImportedServer.safe_url` 与 `redact_http_url()` 保留 scheme/host/port/path，把 query 显示为 `?[redacted]`；报告与 `mcp list` 只输出 header 名，不输出值。这样 dry-run 可以说明“连到哪里、带哪些头”，但不会把 `?token=` 或 `Authorization` 写进日志。

导入的 HTTP 目标与 `--mcp-http` 在 CLI 中合并，服务器名冲突在启动前拒绝。`--mcp-network allowed` 与 `--mcp-protocol auto|modern` 仍是必需项；bearer 环境变量和 `Authorization` header 同时存在时拒绝，因为两者代表不同的凭据来源，静默让其中一个覆盖另一个会掩盖配置错误。`--mcp-config` 与 agent-definition 同时使用时也在启动前拒绝，避免 definition 固定的工具子集被配置文件绕过。`_mcp_launch()` 返回 `(stdio, http, launch, report)`，stdio 的 launch 保留 `env`/`cwd`，HTTP 的 launch 保留 `headers`；`_connect_mcp_clients()` 只把已展开的头传给 `McpHttpClient`，不再从原始配置对象二次读取。

配置中的 `oauth`/`oauthClientId`、`tools`、`sandboxEnabled`/`sandbox`/`dev`/`envFile`/`inputs` 被识别但拒绝该服务器，而不是静默忽略。OAuth 2.1/CIMD 需要授权服务器发现、资源指示器、PKCE、令牌存储与刷新；`tools` 选择需要与 `--mcp-tools` 和工具钉扎合并；编辑器 `${input:...}` 需要交互式提示。把这些字段“尽量猜一个默认值”会让配置看起来生效、实际权限却不同，因此本切片选择明确失败。`autoApprove`/`alwaysAllow` 非空仍是文件级错误。

测试覆盖现代 HTTP 导入、裸 URL/别名、SSE 拒绝、stdio/HTTP 字段混用、远程明文/userinfo/fragment/端口、头部展开与残留占位符、OAuth/tools/envFile 拒绝、`mcp list` 脱敏和 schema v2；HTTP 线级测试另外证明导入的 header 真的到达请求，以及 `.mcp.json` 可以走完整 CLI 连接路径。限制：OAuth/CIMD、编辑器输入提示、`tools` 选择、`sandbox`/`envFile` 语义未实现；HTTP+SSE 不导入；配置导入不启动进程、不读网络，真正的网络访问仍由 `HttpEndpoint.parse()` 和 `McpHttpClient` 把关。

**v1f 现代 MCP OAuth 2.1/CIMD 显式授权切片（2026-12-13）：** 前面的 HTTP 传输只解决“怎么把 JSON-RPC 发到 HTTPS 端点”，没有解决“谁授权这次访问”。本切片把授权做成独立的显式步骤，而不是给 `--mcp-http` 加一个自动浏览器开关。`mcp_oauth.py` 的边界是：`mcp auth` 是唯一交互入口；正常 `run` 只读取或刷新已存在的令牌；没有令牌就失败并提示显式授权；`--dry-run`、`mcp list`、日志和 `argv` 都不出现令牌。

发现链严格按 MCP 2026-07-28 的授权配置执行。客户端先发一个无凭据的现代 `server/discover` 探针，只接受 401/403 的 Bearer `WWW-Authenticate` challenge；200 表示端点未要求授权，不能把 OAuth 配置强加给开放端点，其他状态一律失败。challenge 的 `resource_metadata` 指向 RFC 9728 受保护资源元数据；若没有 challenge，则按资源路径的 well-known 优先级探测。受保护资源元数据中的 `resource` 必须与 MCP 端点精确相等，`authorization_servers` 必须非空；`--mcp-oauth-issuer` 只能从该列表中选择，不能把一个未声明的 issuer 塞进来。授权服务器元数据同时尝试 RFC 8414 与 OIDC Discovery，返回的 `issuer` 必须与构造 well-known URL 的 issuer 精确相等，否则整份文档作废。元数据必须声明 `code_challenge_methods_supported` 包含 `S256`、支持 `response_type=code` 和 `authorization_code`；缺少任何一项都在创建回调服务器之前拒绝。

客户端注册优先使用 CIMD。`client_id` 是 HTTPS URL，必须含非 `/` 的 path、无 userinfo/fragment/query、无点路径段；授权服务器元数据必须显式声明 `client_id_metadata_document_supported: true`。CIMD 文档必须由该 URL 直接提供，文档中的 `client_id` 必须与 URL 精确相等，必须有 `client_name` 和包含目标回调的 `redirect_uris`，`token_endpoint_auth_method` 必须是 `none`，不得出现 `client_secret`、`client_secret_expires_at` 或 JWKS。本切片不发布 CIMD 文档，也不实现 DCR；MCP 2026-07-28 已把 DCR 标为兼容/弃用路径，静默创建注册会变成另一个授权决定。预注册公共客户端仍可作为显式回退；预注册机密客户端可在 `mcp auth` 中用 `--client-secret-env` 读取初始交换 secret，运行期再用 `--mcp-oauth-secret-env` 读取刷新 secret；CIMD 与任何 secret 选项互斥。

授权码流程使用 43–128 字符的 unreserved PKCE verifier 和 S256 challenge；state 用 `secrets.token_urlsafe(32)`，回调只监听 `http` loopback（IPv4 或 IPv6），路径和注册 query 参数必须匹配。回调先做常量时间的 state 比较，再校验 `iss`；如果授权服务器声明 `authorization_response_iss_parameter_supported: true`，缺失 `iss` 直接失败，存在但与记录的 issuer 不等也失败。授权 URL 和 token 请求都带 RFC 8707 `resource`，值就是受保护资源元数据中已校验的 MCP 端点；token 请求带 `code_verifier`、`redirect_uri`、`client_id`，机密客户端才使用 Basic secret（RFC 6749 form-encode 后 base64）。回调错误、超时、缺失 code、state/iss 不匹配都不会被当成成功；token 端点返回 OAuth error 时解析 `error`/`error_description`，不会把 400 响应当成令牌。

令牌存储按 issuer、client id、resource 三元组哈希成文件名，目录 0700、记录 0600、`.lock` 0600，写入使用同目录临时文件、`fchmod`、`fsync`、`os.replace` 和目录 `fsync`。读取前检查根目录不是 symlink、不是组/其他可访问，记录不是 symlink、不是组/其他可读；绑定不匹配就拒绝。refresh token 轮换时保存新 refresh token；服务器没有返回新 refresh token 时保留旧的，避免丢掉唯一的刷新路径。运行期 `McpOAuthSession` 在每次请求前取 access token，过期则持锁刷新并原子替换；没有 refresh token 或刷新失败时抛 `OAuthAuthorizationRequired`，`McpHttpClient` 把它转成带服务器名的 `McpError`，绝不自动打开浏览器或重试工具调用。

CLI 的 `--mcp-oauth NAME=CLIENT_ID`、`--mcp-oauth-issuer NAME=ISSUER`、`--mcp-oauth-secret-env NAME=ENV`、`--mcp-oauth-token-store PATH` 只接受显式声明；客户端 id 可以是预注册值或 CIMD URL，issuer 必须通过同一套 URL 校验。OAuth、bearer 环境变量和 `Authorization` header 三者互斥；CIMD 与 client secret 互斥；dry-run 只打印 `oauth=NAME`、`oauth_secret=NAME`，不打印 client id、环境变量内容或令牌。`McpHttpClient` 对 401 提示运行 `northstar mcp auth`，对 403 提示 scope 不足；两者都不会自动重试。配置导入器仍然拒绝 `oauth`/`oauthClientId` 字段，因为仓库文件不能替操作者选择授权流程；需要 OAuth 的服务器必须在命令行显式组合 `--mcp-http`、`--mcp-oauth` 和 `mcp auth`。

测试使用真实 loopback HTTP 夹具，而不是只 mock 函数：夹具提供 401 challenge、RFC 9728/RFC 8414 元数据、授权码回调和 token 端点，测试断言 `resource` 同时出现在授权 URL 与 token 表单、PKCE S256、state/iss、令牌不进入 announce 文本，以及 `McpHttpClient` 的第一个 `server/discover` 确实带 `Authorization: Bearer`。限制：本切片不实现 DCR、`private_key_jwt`、DPoP/sender-constrained token、CIMD 文档托管、动态 scope 升级、浏览器以外的原生 deep-link 回调，也不把 OAuth 字段导入 `.mcp.json`；loopback HTTP 仅用于本地开发和测试。研究来源与完整规范链接见 [`docs/research/mcp-oauth-cimd-2026-12-13.zh-CN.md`](../research/mcp-oauth-cimd-2026-12-13.zh-CN.md)。

**v1g EdDSA DPoP 发送者约束令牌切片（2026-12-13）：** 这一层解决的是“令牌被复制后仍然可以被别人使用”的问题，而不是再增加一种 bearer 变体。`mcp auth --dpop` 和运行期 `--mcp-oauth-dpop NAME` 都是显式开关；没有开关时，上一节的 Bearer 路径逐字节保持兼容。开启 DPoP 后，授权服务器元数据的 `dpop_signing_alg_values_supported` 必须包含 `EdDSA`，否则在创建回调服务器和打开浏览器之前失败，绝不静默降级。

密钥是本切片新增的第二份持久状态。`OAuthTokenStore` 在同一个 0700 根目录下，用 `(issuer, client_id)` 的哈希生成独立的 `dpop-*.json`，文件 0600，内容包含 schema、算法、32 字节 Ed25519 seed、公钥和 RFC 7638 `jkt`。读取时重新推导公钥并校验 `jkt`，拒绝 symlink、组/其他可读、超长或损坏记录；`load_or_create_dpop_key()` 在锁内完成“读取或生成”，避免两个 `mcp auth` 同时生成不同密钥。令牌记录只保存 `dpop_jkt`，不保存私钥；`load()` 扫描 token 文件时明确跳过 `dpop-*.json`，否则密钥文件会被误当成令牌记录。`DpopKey` 的 `repr` 不包含 seed。

授权码交换和刷新都在 token endpoint 上带新的 `DPoP` proof。proof 的 JOSE header 是 `typ=dpop+jwt`、`alg=EdDSA`、`jwk`（仅 `kty=OKP`、`crv=Ed25519`、`x`），payload 至少含 `jti`、`htm=POST`、`htu`（去掉 query/fragment 的 token endpoint）和 `iat`；`ath` 只在资源请求上出现。`dpop_jkt` 作为可选参数加入授权 URL，让授权服务器可以把授权码和公钥绑定。token endpoint 返回 `400 use_dpop_nonce` 且带 `DPoP-Nonce` 时，客户端只重试一次，第二次失败就报告错误；token 响应必须是 `token_type=DPoP`，返回 Bearer 视为降级攻击并拒绝。

运行期 `McpOAuthSession` 在每次请求前调用 `authorization_headers("POST", endpoint)`，为每个 MCP 消息生成新的 proof；`Authorization` 使用 `DPoP <token>`，不是 Bearer。`McpHttpClient` 只在 proof header 存在时走带响应头的 `http_request()` 路径，把 `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name` 交给传输层管理，避免被 `http_request()` 的保留头检查误拒。资源服务器返回 `401 use_dpop_nonce` 时，`_post_message()` 记录 nonce、重新生成 proof 并重试一次；长连接 `subscriptions/listen` 的打开阶段由 `_open_subscription_stream()` 做同样的单次 nonce 重试，第二次请求使用新 nonce 和新 proof。`invalid_dpop_proof`、`invalid_token` 或第二次 nonce challenge 都不重试、不换 Bearer。nonce 只保存在进程内存，不写盘，避免重启后使用过期值。

CLI 的 `--mcp-oauth-dpop NAME` 必须匹配一个已有的 `--mcp-oauth NAME=CLIENT_ID`，重复或未知名称在启动前拒绝；dry-run 只打印 `oauth_dpop=NAME`，不读取密钥或令牌。`mcp auth --json` 只增加布尔 `dpop` 字段。测试使用真实 loopback 夹具验证完整授权码链路、token endpoint 与资源 endpoint 的两级 nonce 重试、`subscriptions/listen` 长连接的独立 nonce 重试、proof 签名/`ath`/`jti`/`htu`、密钥 0600 和 symlink/权限拒绝、Bearer 降级拒绝，以及 invalid proof 不重试。限制：本切片只实现 EdDSA；ES256/RS256、DPoP 服务器端验证、HSM/OS keychain、跨主机密钥同步不在范围内。研究来源与完整规范链接见 [`docs/research/mcp-dpop-2026-12-13.zh-CN.md`](../research/mcp-dpop-2026-12-13.zh-CN.md)。

**v1h MCP Tasks 长任务与持久句柄切片（2026-12-13）：** 这一层解决的是“工具调用比一次请求活得久”的问题。MCP 2026-07-28 把实验性的 Tasks 移出核心协议，变成官方扩展 `io.modelcontextprotocol/tasks`（SEP-2663）；新扩展删除了阻塞式 `tasks/result` 和 `tasks/list`，改为 `tools/call` 返回 `resultType: "task"` 的 `CreateTaskResult`，客户端用 `tasks/get` 轮询，用 `tasks/update` 递交中途输入，用 `tasks/cancel` 请求协作式取消。Northstar 只在操作者显式传入 `--mcp-tasks` 且协议代际为 modern 时才声明该扩展；`--mcp-protocol legacy` 在配置阶段就被拒绝，自动协商回退到 legacy 时也不会发送扩展能力，服务器若仍返回 task，客户端按“未协商的异步结果”隔离，而不是把未完成工作当成功。

任务句柄的解析与策略分离在 `mcp_tasks.py`：`TaskState.from_create_result()` 校验 `resultType=task`，`TaskState.from_poll_result()` 要求 `resultType=complete`；两者都要求非空且无控制字符的 `taskId`、五个状态之一、`createdAt`/`lastUpdatedAt`、必填的 `ttlMs`，并对 `completed`/`failed`/`input_required` 的状态专属字段做严格匹配，拒绝“完成但没有 result”“失败但没有 error”这类会掩盖未完成工作的形状。`pollIntervalMs` 缺失时用 1000 ms，越界值被夹到 10–30000 ms；任务 ID 上限 512 字符，状态消息和错误消息上限 4000 字符。错误只报告字段名，不回声字段值，避免把服务器控制的文本变成异常通道。

`McpStdioClient.call_tool()` 在 modern 且 `allow_tasks` 时把 `extensions: {io.modelcontextprotocol/tasks: {}}` 放进每次请求的 `clientCapabilities`。收到 task 后，非终态句柄先写入 `TaskHandleStore`，然后进入 `_poll_task()`：按 `pollIntervalMs` 睡眠，调用 `tasks/get`，直到 `completed`/`failed`/`cancelled`，或达到 `--mcp-task-poll-timeout-ms`（默认 300000，100–3600000）或 `--mcp-task-max-polls`（默认 600，1–10000）。完成任务的 `result` 回到原有结果管线，`isError`、`outputSchema`/`structuredContent` 校验、内容扁平化、provenance 和 defensive sanitizer 全部继续生效；失败和取消变成受治理错误，任务 ID 不进入模型可见文本。

`input_required` 不绕过审批。`_poll_task()` 把 `inputRequests` 交给 `mcp_elicitation.decode_input_requests()` 和 `resolve_requests()`，与普通 MRTR 使用同一个 elicitor；没有 `--mcp-elicit` 时每个请求都被 decline，客户端随后发送 `tasks/cancel`，绝不猜答案。接受的答案通过 `tasks/update` 递交，服务器必须以 `resultType: "complete"` 确认；同一 `inputRequests` 的哈希在一次调用内只回答一次，重复提问直接失败。恶意或畸形的任务状态会隔离服务器，和输出校验失败同一级别。`tasks/update` 的确认缺失、`tasks/get` 的传输失败都保留句柄，返回“仍在等待、可用同一幂等键恢复”的错误。

持久化只保存“还能继续问服务器”的最小游标，不保存结果、错误或输入请求。`TaskHandleStore` 用 `server + tool + idempotency key` 的 SHA-256 作为键，原文幂等键不落盘；目录 0700，`handles.json` 0600，同目录临时文件 + `fchmod` + `fsync` + `os.replace` 原子替换。只保存非终态且 `ttlMs` 非零的任务；终态在返回结果前删除。后续同一幂等键的调用先加载句柄，直接轮询 `tasks/get`，不再发送 `tools/call`，这是客户端崩溃或有界轮询窗口之后可以恢复的关键。损坏的句柄文件、组/其他可读的文件或目录、symlink 目录在产生第二次副作用之前 fail closed；空 `inputRequests` 直接取消任务，避免轮询空转。限制：进程若在服务器创建任务之后、句柄写入之前崩溃，重试仍可能重复执行；持久句柄缩小窗口，但不能替代接收端按幂等键去重。

CLI 新增 `--mcp-tasks`、`--mcp-task-store PATH`（绝对路径，默认 `$XDG_STATE_HOME/northstar/mcp-tasks`）、`--mcp-task-poll-timeout-ms`、`--mcp-task-max-polls`；dry-run 只打印 `tasks=on/off` 和轮询上限，不创建目录。SDK 的 `mcp.tasks`、`mcp.taskStore`、`mcp.taskPollTimeoutMs`、`mcp.taskMaxPolls` 与 CLI 同名校验：后三者必须显式配合 `tasks: true`，相对路径和 legacy 组合在进程启动前拒绝。测试使用真实 stdio 夹具，覆盖能力声明、两次轮询完成、立即完成、`input_required` 接受/拒绝/重复、失败/取消、畸形结果隔离、轮询错误保留句柄、跨进程恢复跳过 `tools/call`、不同幂等键创建不同任务、0600/0700 权限、损坏存储 fail closed、CLI dry-run 与边界校验。研究来源与完整规范链接见 [`docs/research/mcp-tasks-2026-12-13.zh-CN.md`](../research/mcp-tasks-2026-12-13.zh-CN.md)。

**v1i MCP Tasks 通知与 HTTP 任务路由切片（2026-12-15）：** v1h 只做了轮询，留下两个可验证的协议缺口。第一个是 Streamable HTTP 的任务路由：`tasks/get`、`tasks/update`、`tasks/cancel` 必须把 `params.taskId` 镜像到 `Mcp-Name`，否则网关只能解析 body 才能把同一任务的后续请求送回持有状态的实例。`mcp_http._NAME_HEADER_SOURCES` 现在覆盖这三个方法，`mirror_headers()` 继续在 source 缺失、空值或非字符串时失败；测试同时断言 `Mcp-Method` 仍是方法名。

第二个是 `notifications/tasks`。规范要求客户端用 `subscriptions/listen` 的 `notifications.taskIds` 订阅，服务器在 `notifications/subscriptions/acknowledged` 的同一字段返回接受的子集；每个任务通知必须带 `_meta.io.modelcontextprotocol/subscriptionId`，并与订阅和 taskId 同时匹配。`TaskState.from_notification()` 接受完整 `DetailedTask` 快照但不要求 `resultType`，复用 `tasks/get` 的状态专属字段校验。

实现刻意没有把任务通知塞进现有的单订阅状态机。`McpHttpClient` 为任务维护第二组独立字段：stream、thread、stop event、subscription id 和 task id；工具列表订阅仍使用原来的 `_subscription_*`。一个客户端同时最多订阅一个任务，避免在未实现 multiplexer 的情况下把多个 taskId 和 toolsListChanged 混进同一条流；并发任务中未订阅的那些继续走 `tasks/get`。stdio 客户端没有后台 stdout reader，因此本切片不为它伪造通知支持，轮询仍是唯一路径。

`_poll_task()` 在每次循环开头和睡眠之后各消费一次通知。只有 `lastUpdatedAt` 不倒退、且不会用旧快照覆盖终态的通知才进入缓存；收到终态后直接返回，跳过下一次 `tasks/get`。非终态通知不会结束轮询，因为服务器仍是任务状态的权威，通知只是延迟优化。服务器拒绝 taskIds、确认缺失、错误订阅 ID、错误 taskId、畸形通知或流异常都只记录 `mcp.task_subscription_declined` / `mcp.task_subscription_lost` 审计事件并回退轮询，不隔离主服务器；任务通知是 Beta 扩展的可选能力，不能让它把一条本来可用的同步连接变成不可用。

测试用真实 loopback HTTP 夹具：`tools/call` 返回 `resultType=task`，第二条 `subscriptions/listen` 流确认 `taskIds=["task-1"]` 后推送完整 `notifications/tasks`，断言结果直接完成且请求日志里没有 `tasks/get`；第二个用例让服务器返回空 taskIds，断言客户端回退到 `tasks/get` 并仍完成。限制：不实现服务端 Tasks 参考实现、通知重连、`Last-Event-ID`、跨版本 wire 兼容承诺或多任务并发订阅；任务通知不改变句柄 TTL、审批和取消语义。

## 17. Durable wait 与 runtime journal 的四层关系（2026-12-15）

等待不是一种事件，也不是一个线程。它至少涉及四层，每层回答不同的问题：

```text
WaitLedger          等待控制面：这个 run/step 在等什么、是否已唤醒、何时到期
RuntimeJournal      事实层：run/step/tool 事件、checkpoint binding、lease/fencing
Supervisor          活性层：谁还活着、租约是否过期、何时扫描到期等待
Queue/Dispatcher    投递层：谁在何时拿到可执行工作
```

这四层不能互相替代：

- `WaitLedger` 只保存等待状态，不调度、不投递、不决定授权。`signal` 是“某件事发生了”的 observation，不是 approval token，也不是继续执行的许可。
- `RuntimeJournal` 是 run 历史的唯一写者；wait 记录是另一套状态机，不能塞进 `step.waiting` 的 payload 就当作已经绑定。
- `Supervisor` 只决定“现在该不该看这个等待”，不决定“这个等待是否允许执行”。
- `Queue/Dispatcher` 只决定“谁来执行”，不能绕过 `ActionGateway` 的审批、策略和幂等校验。

### `step.waiting` 的正式绑定设计

当前 runtime 的 retry `step.waiting` 仍只用于 provider retry/recovery，payload 是 `reason`、`attempt`、`next_attempt`，没有 durable wait 引用。宿主侧桥接已经实现以下顺序：

1. 高风险 action 返回“等待审批”时，先由 journal 写 `step.waiting`，payload 增加 `wait_ref`：`schema`、`wait_id`、`signal_name`、`deadline_digest`，并绑定当前 attempt。
2. 再创建 `WaitLedger` 记录（空 payload，signal 名称固定为 `approval`）。两步不是跨文件事务；先写 journal marker、后创建 wait，崩溃在中间时恢复必须 fail-closed，而不是重新派发 action。
3. 恢复时读取 checkpoint，取出 `wait_ref`，打开同一个 `WaitLedger`，先用 `reconcile()` 做只读比较；只有此前确实收到 `WaitCommitUncertain` 时才先调用 `recover()`。比较 `wait_id`、signal 名称和 deadline，任何不匹配都写 `step.failed`。
4. `waiting` 状态释放 worker，不写 `step.started`、不调用 action。`signalled` 才允许写新的 attempt 的 `step.started`，随后仍要经过 `ActionGateway` 的完整授权校验；signal 本身不改变授权。
5. checkpoint 同时绑定 journal sequence 和 `wait_id`/wait digest。checkpoint 引用了账本中不存在的 wait，或账本中的 wait 与 checkpoint 的 run/step/deadline 不一致，都 fail-closed。

### 当前实现状态

`components/northstar-durable-run/durable_wait.py` 已实现等待账本、sealed head、显式 `recover()`、祖先目录校验、锁 token、generation 和 signal-with-start（早到信号在 waiter 创建 wait 前落账，但尚未绑定到 AgentLoop 的 attempt）；`AgentLoop(..., wait_ledger=...)` 已实现 `step.awaiting_approval` marker、恢复前 wait gate、`WaitCommitUncertain` 后的一次恢复重试、多轮 approval generation 和跨进程执行锁。该路径属于 durable-run 的 AgentLoop，不是 runtime 的 `step_journal.py`。

`components/northstar-durable-run/wait_journal.py` 新增 `WaitRef`（`northstar.durable-wait-ref.v1`）和 `WaitJournalBridge`：先写 `step.waiting` 的 `wait_ref`，再创建同 identity 的 wait；`RuntimeJournal.wait_ref()` 读回引用，`resume_wait()` 用 `reconcile()` 只读比较，`checkpoint_created(..., wait_ref=...)` 和 `verify_checkpoint_binding(..., expected_wait_ref=...)` 提供 checkpoint 绑定。journal 追加失败不会创建 wait；marker 存在但账本缺失时 fail-closed；可证明的 `WaitCommitUncertain` 才允许恢复后同一 identity 重试一次。

`WaitLedger.continue_as_new()` 增加了账本生命周期边界。默认模式要求源账本已排空 active waits、没有未提交后缀，目标必须是另一个空的 0700 目录；`carry_active=True` 则把最多 64 个最新 `waiting`/`signalled` 记录 seed 到目标，`timed_out`/`cancelled` 历史不复制。每个 `signalled` 记录会先重建 `waiting` 前置记录，保证目标状态机可重建。默认模式先写目标 `continuation.json`，再写源 `waits.continued`；携带模式先 seed 目标 `waits.jsonl`/`waits.head`，再写 manifest 和 marker。marker 绑定源 head、记录/字节数、目标路径、manifest digest、`carried_wait_ids` 和目标 head digest。marker 一旦提交，源的所有变更操作都抛带 `destination` 的 `WaitLedgerContinued`，只读的 `health()`、`budget()`、`continued_to()` 仍可用。这些提交不是跨目录事务，不能把“目标已有 manifest”误当成“源已经关闭”；携带的也不是多信号队列、子任务线程或任意进程状态。

`components/northstar-agent-runtime/step_journal.py` 的 Protocol 已增加可选 `wait_ref`，但 runtime 的 retry/compaction 路径不传它，审批等待跨进程恢复仍未接入 runtime loop。因此当前不能宣称 runtime 层已经具备端到端 durable approval wait，也不能宣称跨主机等待或分布式唤醒。
