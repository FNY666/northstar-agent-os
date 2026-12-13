# MCP 工具注解与 durable retry 信任边界（检索笔记）

> 时间：2026-12-12。用途：为 Northstar 的“受信任 MCP 注解 → 效果语义”切片提供依据。以下只记录可公开验证的来源与要点，不代表 Northstar 已实现全部建议。

## 来源

1. MCP Blog, *Tool Annotations as Risk Vocabulary: What Hints Can and Can't Do*, 2026-03-16
   - https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/
2. MCP Specification, Tools（2025-06-18 版本）
   - https://modelcontextprotocol.io/specification/2025-06-18/server/tools
3. Temporal Blog, *What is idempotency? And why it matters for durable systems*
   - https://temporal.io/blog/idempotency-and-durable-execution
4. OpenAI Agents SDK, *Human-in-the-loop*
   - https://openai.github.io/openai-agents-python/human_in_the_loop/

## 关键结论

### MCP 注解

- `ToolAnnotations` 的四个字段及默认值：
  - `readOnlyHint?: boolean`，默认 `false`
  - `destructiveHint?: boolean`，默认 `true`
  - `idempotentHint?: boolean`，默认 `false`
  - `openWorldHint?: boolean`，默认 `true`
- 规范明确：注解只是 **hint**，不是保证；客户端 **MUST** 把来自不受信任服务器的注解当作不可信。
- 默认是悲观的：无注解的工具应被视为非只读、可能破坏、非幂等、开放世界。
- `readOnlyHint: true` 的客户端行为可以是“跳过确认”；`idempotentHint: true` 的行为可以是“失败后安全重试”；但这两个行为只有在信任服务器时才有意义。
- 注解不能替代沙箱、网络控制或权限门；“只读”不等于“无数据暴露风险”。
- 因此 Northstar 的策略：默认所有 MCP 工具 `at_most_once`；只有显式 `--mcp-trust-server NAME` 才允许注解影响效果语义；权限 mutability 不因注解放宽。

### Temporal / durable execution

- Activity 默认是 at-least-once；Temporal 建议 Activity 幂等，或至少重复执行不产生意外副作用。
- 幂等键应跨重试保持不变；常用 `workflowRunId + activityId`，并在接收方用唯一约束/操作表原子去重。
- 没有接收方去重时，不能把“本地完成标记”当成外部效果已完成的证明。

### OpenAI Agents SDK HITL

- 审批流：工具调用需要审批时暂停，返回 `interruptions`；用 `RunState` 持久化，批准/拒绝后恢复。
- 审批状态包含待执行工具、参数和决定；反序列化不认证提交者，生产环境必须由服务端认证审批人、校验待审批项、原子消费请求，防止并发/重放。
- **审批不等于 exactly-once**：工具可能已经执行但结果未保存；有外部副作用的工具必须使用稳定幂等键，由目标端原子去重；目标端不支持幂等时要先做权威对账，结果不确定就记录 unknown，不能自动重放。

## 对 Northstar 的直接映射

- MCP `readOnlyHint`（受信任、显式信任）→ `read_only` 效果语义；仍保留 `is_mutating=True` 以要求 `--allow-tool`，因为只读远程工具仍可能读取敏感数据。
- MCP `idempotentHint`（受信任且 modern 协议）→ `idempotent`；runtime 通过 `params._meta["io.northstar/idempotency-key"]` 下发内容绑定键；服务端必须按该键去重。legacy 协议无法安全携带该字段，因此保持 `at_most_once`。
- 默认（未信任/无注解）→ `at_most_once`，与现有 fail-closed 规则一致。
- planner 的只读判定改为使用效果语义，而不是仅看 `is_mutating`；这样受信任的只读 MCP 工具可以走只读重试路径，但仍需通过原权限门。
