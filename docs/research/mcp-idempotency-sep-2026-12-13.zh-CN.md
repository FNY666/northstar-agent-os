# MCP 幂等键、注解信任与写安全（2026-12-13 检索笔记）

> 用途：为 Northstar 的 MCP 效果语义与 durable retry 下一刀提供依据。只记录可公开验证的来源与要点，不代表 Northstar 已实现。

## 来源

1. MCP 2026-07-28 Tools 规范
   - https://modelcontextprotocol.io/specification/2026-07-28/server/tools
   - 关键原文：客户端 **MUST** 把工具注解视为不可信，除非它们来自受信任服务器。
   - `tools/call` 的 `params` 只有 `name`、`arguments`，MRTR 重试额外带 `inputResponses`、`requestState`；规范没有定义通用幂等键。
2. MCP 2026-07-28 `_meta` 规范
   - https://modelcontextprotocol.io/specification/2026-07-28/basic/index
   - `_meta` 键可带反向 DNS 前缀；`io.modelcontextprotocol/*`、`dev.mcp/*` 等前缀保留给 MCP；第三方扩展应使用自己的 vendor 前缀。
3. SEP-3182: Request Idempotency（PR #3182）
   - https://github.com/modelcontextprotocol/modelcontextprotocol/pull/3182
   - 提议在 `tools/call` 的 `params` 上增加可选的 `idempotencyKey`（与 `arguments` 同级），并增加 `tools.idempotency` capability。
   - 语义：同一个 key + 同一 arguments 的重复调用最多执行一次并返回第一次结果；同一个 key + 不同 arguments 必须拒绝；新 key 是新的写。
   - MRTR continuation 被明确排除在 SEP 范围之外；initial request 与每个 continuation 是独立调用，不能安全地共用一个 key。
   - 作者明确说“why not `_meta`”：当前多个 SDK/框架会丢弃 `_meta`，所以希望独立字段；但尚未形成最终规范。PR 在 2026-08-23 被关闭/未合并，不能把 `idempotencyKey` 当成现行 MCP 标准。
4. MCP Write Safety (MWS) 规范
   - https://github.com/isokron-ai/mcp-write-safety/blob/main/spec/mws.md
   - 明确说 MCP 规范没有定义幂等键 carrier；实现必须在工具参数或 `_meta` 字段中声明键的位置。
   - MWS-RETRY-2 要求：同一个 key + 同一 arguments 最多应用一次，并在能确定时返回第一次结果；不同 key 视为新写；同一个 key + 不同 arguments 必须拒绝。
   - 测试覆盖串行重试、并发重叠重试、响应丢失、重启后重试；键的存储必须跨实例共享，且有保留窗口。
5. MCP 工具注解博客（2026-03-16）
   - https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/
   - 注解是 hint，不是 contract；默认值悲观；`readOnlyHint` 可用于跳过确认，`idempotentHint` 可用于安全重试，但都只在信任服务器时才有意义。
6. `mcp-idempotent` 代理
   - https://github.com/krish-shahh/mcp-idempotent
   - 透明代理，按 tool + canonical arguments + run-scoped id 派生 key；也接受 `params._meta["idempotency-key"]` 的显式键。
   - 只缓存成功完成；传输级失败会释放 key；store 必须支持原子 reserve，并支持内存/Redis。
   - 说明 `idempotentHint` 只是静态声明，不是 enforcement；MCP 没有普通 `tools/call` 的幂等机制。
7. Swytchcode《MCP Went Stateless. So Where Do Idempotency Keys Live Now?》
   - https://www.swytchcode.com/content/mcp-stateless-idempotency
   - 2026-07-28 移除 session 后，协议层没有请求去重语义；JSON-RPC request id 不能安全用于去重。
   - 幂等键可放在客户端、工具 handler 或执行层；客户端是唯一知道“这次是重试”的组件，所以客户端应传稳定键，执行层负责自己发起的重试。
   - MRTR 是规范允许的 replay：handler 在返回 `input_required` 之前做的工作必须可重复；副作用应放在拿到全部输入之后。
8. OpenAI Agents SDK HITL
   - https://openai.github.io/openai-agents-python/human_in_the_loop/
   - 审批不等于 exactly-once；有外部副作用的工具必须使用稳定幂等键，接收方原子去重；目标端不支持幂等时先对账，不能盲目重放。

## 对 Northstar 的直接含义

- 当前 `params._meta["io.northstar/idempotency-key"]` 符合 `_meta` 命名规则，但不是 MCP 标准；只能与明确支持该键的服务器配合。
- SEP-3182 的 `params.idempotencyKey` 更接近未来标准，但 PR 未合并，不能假装它是现行协议。可以在客户端支持“可配置键载体”，默认仍用带 vendor 前缀的 `_meta`，并显式声明兼容模式。
- 原实现把同一个 key 贯穿 MRTR 的 initial 和 continuation；SEP-3182 明确说每个 MRTR round 是独立调用，key 应分别生成。如果第一次调用返回 `input_required`，continuation 可能才是产生副作用的那一轮，继续沿用 initial 的 key 可能让服务器把两轮误认为同一个操作，也可能让第一次的部分工作无法去重。本轮已改为 `base:mrtr:N`。
- 注解信任原先只有 per-server；更细的 per-tool 信任可以降低“信任整个服务器”的授权面。MCP 注解本身是 per-tool，因此 per-tool 信任在语义上更精确。本轮已实现 `--mcp-trust-tool SERVER/TOOL`。
- 若服务器不支持幂等，`idempotentHint` 不应自动提升为 `idempotent`；当前实现只在操作员显式信任服务器时提升，仍然需要文档强调接收端必须实现去重。
- 下一步候选：
  1. 把幂等键载体从硬编码 `_meta` 改成显式、可配置的兼容策略（`_meta` / `params.idempotencyKey`），并让 MRTR 每轮使用独立键。
  2. 增加 per-tool 注解信任（已落地为 `--mcp-trust-tool SERVER/TOOL`），保留 per-server 作为便捷但更宽的授权。
  3. 增加服务器端幂等参考实现/代理，验证 key 的原子 reserve、冲突拒绝和保留窗口。
  4. 增加审计记录，把“本次 run 信任了哪些服务器/工具、注解摘要是什么”写入 session/evidence，便于事后复核。

## 本轮落地选择（2026-12-13）

先修正了 MRTR 幂等键的作用域：初始调用使用运行时基础键，每个 `input_required` 追问轮使用 `base:mrtr:N`。原因是 SEP-3182 明确把 MRTR continuation 排除在请求幂等范围之外，而一个按 key 去重的服务器若看到重复的初始键，可能永远返回缓存的 `input_required`。这不是把 MRTR 变成 exactly-once；服务器在返回 `input_required` 之前做的工作仍必须可重复，客户端只能保证每一轮是一个可区分的新请求。

同时把注解信任从服务器级扩展到工具级：`--mcp-trust-server NAME` 仍然信任整台服务器，`--mcp-trust-tool SERVER/TOOL` 只信任指定工具。`SERVER/TOOL` 用斜杠分隔，因为服务器名和工具名都允许双下划线，按本地注册名 `mcp__server__tool` 反拆会有歧义。服务器名和格式在启动前校验，工具是否存在在 `tools/list` 之后、注册任何 spec 之前校验。TypeScript SDK 同步暴露 `mcp.trustTools`。

本轮后续又加入了显式、可配置的载体选择：`--mcp-idempotency-key-carrier meta|param`，默认 `meta`；`param` 使用 SEP-3182 草案的顶层 `params.idempotencyKey`。它不会被自动选择，也不会因为服务器自述而切换；严格服务器拒绝未知顶层参数时，操作者可以退回 `meta`。没有实现 `tools.idempotency` capability 协商，因为 SEP-3182 尚未成为现行规范，且当前 `server/discover` 没有可信的“已实现去重”信号。下一步仍可做服务器端幂等参考实现，验证原子 reserve、冲突拒绝和保留窗口。

## 2026-12-13 追加检索：参考实现与服务端去重

### SEP-3182 当前状态存在矛盾，不能当成稳定标准

GitHub 页面元数据写 `State: merged`，但时间线明确记录 maintainer `localden` 在 2026-08-23 以 “AI-generated PR with no disclosure or context” 为由 `closed`，作者随后追问。这个矛盾本身说明：不能把 `params.idempotencyKey` 或 `tools.idempotency` 当成现行 MCP 规范。Northstar 的 `param` 载体因此只能是显式 opt-in，不能自动启用，也不能在文档中宣称“支持 SEP-3182 标准”。

PR 评论中有一个关键设计点：MRTR 的 initial request 与每个 continuation 是独立 `tools/call`，每个 round 应使用独立 key；SEP 明确把 MRTR continuation 排除在等价规则之外，因为当前等价规则只比较 tool name 和 `arguments`，不包含 `inputResponses`/`requestState`。这与 Northstar 已实现的 `base:mrtr:N` 一致。

### 参考实现：去重必须在 dispatch 之前

`abluva/mcp-request-idempotency-reference`（Glama 页面与 GitHub 仓库）演示了 SEP-3182 的协议级机制：

- `idempotencyKey` 是 `tools/call` 的 `params` 字段，与 `arguments` 平级，不嵌套在 `arguments` 里。
- 去重发生在服务端 dispatch 之前，tool handler 本身不写幂等逻辑；同一 key + 同一 arguments 返回第一次结果，同一 key + 不同 arguments 拒绝。
- 参考实现使用进程内 dict，没有淘汰；作者明确说生产环境必须换成跨实例共享的 store。
- 评论指出 SDK `mcp==2.0.0` 的 `CallToolRequestParams` 不再允许 extra fields，发送 `params.idempotencyKey` 会被静默丢弃，导致 demo 看起来工作但实际不去重；参考实现因此 pin `mcp>=1.9.0,<2.0.0`。这说明“发送了 key”不等于“接收方真的看到了 key”，客户端无法仅凭发送成功证明去重生效。
- 评论要求验证：同 key 并发重复请求只能有一个成功，另一个作为 in-progress 拒绝或等待重放；保留窗口过期后 key 不再命中；冲突在 handler 之前被拒绝。

来源：
- https://github.com/modelcontextprotocol/modelcontextprotocol/pull/3182
- https://glama.ai/mcp/servers/abluva/mcp-request-idempotency-reference
- https://github.com/abluva/mcp-request-idempotency-reference

### 服务端/执行层的责任边界

Swytchcode 的文章把 key 的位置分为 client、tool handler、execution layer 三处：

- client 是唯一知道“这次是重试”的组件，所以跨 transport failure 的稳定 key 必须由 client 提供；Northstar 的 `ToolContext.idempotency_key` 符合这一点。
- tool handler 自己建 store 需要跨实例共享，并定义“同一个请求”的指纹；相同金额、相同客户的两次真实退款可能指纹相同，不能只靠参数哈希判断意图。
- execution layer 只保护它自己发起的重试；client 超时后重新发起的 `tools/call` 对它来说是全新请求，除非 client 把 key 传下来。
- MRTR 的 `input_required` 是规范允许的 replay；handler 在返回它之前做的工作必须可重复，副作用应放在拿到全部输入之后。

来源：https://www.swytchcode.com/content/mcp-stateless-idempotency

### 对下一刀的直接含义

客户端侧的载体选择已经完成，但还缺一个可验证的接收端。仅增加 `param` 载体无法证明服务器真的去重；MCP SDK 2.0.0 的静默丢弃更说明需要“可观察的回执/能力信号”，而不是只看请求是否发出。最稳妥的下一刀是一个 Northstar 自带的、仅用于受控 MCP 服务器的幂等参考实现或代理：

1. 在 dispatch 之前按 `(tool, key)` 原子 reserve，保存 canonical arguments 指纹与状态；
2. 同 key + 同指纹返回第一次结果；同 key + 不同指纹在 handler 之前拒绝；并发重复返回 in-progress 或等待；
3. store 跨进程/重启可恢复，带 TTL 与保留窗口；过期 key 不再命中；
4. 提供测试夹具证明 `params.idempotencyKey` 确实到达 dispatch，而不是被 SDK 静默丢弃；
5. 保持默认关闭，只有操作者显式启用，避免把参考实现误当成生产级 exactly-once 服务。

### 应用级 receipt：本地事务与外部副作用必须分开处理

Agents UI 的《Reliable MCP Tools: Idempotency, Timeouts, and Lost Responses》把 MCP 幂等实现成一个应用级契约，而不是假设协议自带重试保证。它要求：

- key 必须在第一次 dispatch 之前持久化；超时只说明调用方没有观察到结果，不说明操作没有发生。
- `BEGIN IMMEDIATE` 在查询前取得 SQLite 写事务，让并发写入串行化；同 key 同参数返回 receipt，同 key 不同参数拒绝，in-flight 请求在有限时间内等待或返回状态句柄。
- 如果业务行和 receipt 在同一个数据库，必须放在同一个事务里；如果外部系统与本地数据库没有共同事务，本地 receipt 不能关闭“外部成功、本地失败”的窗口，必须使用供应商支持的幂等键或按 operation ID 对账，不能自动重试一个 `outcome_unknown`。
- 结果应返回 `status`、`operation_id`、`resource_id`、`replayed` 等应用字段；这些不是 MCP 保留字段，应放进工具自己的 output schema。保留窗口要写进工具说明，过期后同一个 key 可以被当作新操作，也可以用 tombstone 拒绝迟到请求。
- 超时、取消和重试要区分“调用方停止等待”“worker 停止执行”“外部效果已提交”；没有确认外部状态时，只能报告 `outcome_unknown`。

来源：https://agents-ui.com/blog/mcp-tool-retries-idempotency-timeouts/

### 4-tuple 作用域：不要只用 token + client key

Khoa Phan 的文章指出，生产 MCP 里最常见的错误是只用 `(token_id, client_key)` 做唯一键：一个工作流把同一个 correlation UUID 传给多个工具，第二个工具会被误判为第一个工具的重复请求，服务器直接重放旧结果而不执行新工具。推荐的完整作用域是 `(tenant_id, token_id, tool_name, client_key)`，并在 claim 前对参数做递归排序、紧凑序列化和 SHA-256，保存为 `args_sha256`：

- 同 4-tuple + 同 digest + `completed`：原样重放第一次结果；
- 同 4-tuple + 同 digest + `in_progress`：返回 `IDEMPOTENCY_IN_FLIGHT` 和 `Retry-After`，不和第一个执行竞争；
- 同 4-tuple + 不同 digest：`409 IDEMPOTENCY_PAYLOAD_MISMATCH`，绝不静默重放旧 receipt；
- 用 SQLite WAL 的复合主键或 Postgres 的 `INSERT ... ON CONFLICT DO NOTHING` 做原子 claim，而不是 `SELECT` 后 `INSERT`；
- 记录 `expires_at` 并做有界清理；只在确定尚未发生外部变更时删除 `in_progress`，否则应保留为 unknown 并走供应商键或对账；
- 金额等数值应在哈希前规范为整数最小单位，避免 `19.0` 与 `19` 造成虚假冲突。

来源：https://khoaphan.dev/writing/mcp-idempotency-key-scoping/

### 本轮对 Northstar 的取舍

Northstar 的参考账本采用 `(scope, tool, key)` 而不是固定 4-tuple，因为租户和主体的具体字段由部署方的认证模型决定；模块文档明确要求 `scope` 由服务端从已认证上下文派生，不能由模型传入。这样既保留“工具名必须进键”的结论，也不把某个租户/令牌 schema 强加给所有服务器。参考账本只做应用级 receipt，不假装拥有外部系统的事务；`mark_outcome_unknown()` 和 TTL 是刻意保留的失败出口。
