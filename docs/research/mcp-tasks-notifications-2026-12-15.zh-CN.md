# MCP Tasks 通知与 HTTP 路由研究笔记（2026-12-15）

## 结论

MCP 2026-07-28 的 Tasks 扩展在轮询之外定义了 `notifications/tasks` 推送：服务器可通过 `subscriptions/listen` 流发送完整任务状态，客户端不必每次 `tasks/get`。当前 Northstar 的 v1h 只实现轮询；下一刀应优先补齐两件线协议合规点：

1. Streamable HTTP 的 `tasks/get`、`tasks/update`、`tasks/cancel` 必须把 `params.taskId` 镜像到 `Mcp-Name`，而不是空值或工具名，否则负载均衡器无法把同一任务路由到持有状态的实例。
2. 客户端应能用 `subscriptions/listen` 的 `notifications.taskIds` 订阅任务状态，并在 `notifications/subscriptions/acknowledged` 中校验服务器接受的任务 ID 子集；完整任务通知可跳过下一次 `tasks/get`，但仍需保留轮询作为默认/回退路径。

## 权威来源

- Tasks 扩展概览：<https://modelcontextprotocol.io/extensions/tasks/overview>
- Tasks 稳定规范（2026-07-28）：<https://raw.githubusercontent.com/modelcontextprotocol/ext-tasks/main/specification/2026-07-28/tasks.md>
- Tasks 稳定 JSON Schema：<https://raw.githubusercontent.com/modelcontextprotocol/ext-tasks/main/schema/2026-07-28/schema.json>
- ext-tasks 仓库：<https://github.com/modelcontextprotocol/ext-tasks>
- MCP 2026-07-28 发布说明：<https://blog.modelcontextprotocol.io/posts/2026-07-28/>
- TypeScript SDK 扩展通知问题（已关闭为 Tasks 实现重复项）：<https://github.com/modelcontextprotocol/typescript-sdk/issues/2569>
- MCP Apps 概览：<https://modelcontextprotocol.io/extensions/apps/overview>

## 线协议要点

### 任务状态通知

规范定义：

```json
{
  "jsonrpc": "2.0",
  "method": "notifications/tasks",
  "params": {
    "taskId": "786512e2-9e0d-44bd-8f29-789f320fe840",
    "status": "completed",
    "createdAt": "2025-11-25T10:30:00Z",
    "lastUpdatedAt": "2025-11-25T10:50:00Z",
    "ttlMs": 60000,
    "pollIntervalMs": 5000,
    "result": { "content": [{ "type": "text", "text": "done" }] }
  }
}
```

- `params` 是完整 `DetailedTask`，与 `tasks/get` 结果同形；终态带 `result` 或 `error`，`input_required` 带 `inputRequests`。
- 客户端通过 `subscriptions/listen` 的 `params.notifications.taskIds` 申请订阅；服务器在 `notifications/subscriptions/acknowledged` 的 `params.notifications.taskIds` 返回接受的子集。
- 如果客户端未声明 `io.modelcontextprotocol/tasks` 扩展却请求任务通知，服务器 MUST 返回 JSON-RPC `-32021`（Missing Required Client Capability）。
- `notifications/progress` 和 `notifications/message` 不得用于任务订阅流。
- 每个订阅流通知的 `params._meta["io.modelcontextprotocol/subscriptionId"]` 必须是打开该流的 JSON-RPC ID。

### HTTP 路由头

规范原文：当 `tasks/get`、`tasks/update`、`tasks/cancel` 经 Streamable HTTP 发送时，客户端 MUST 把 `Mcp-Name` 设为 `params.taskId`；`Mcp-Method` 仍为方法名。目的是让中间层按任务 ID 路由到持有任务状态的实例。

### 错误语义

- `failed` 只用于 JSON-RPC 执行错误；工具级 `isError: true` 仍应进入 `completed`，错误在 `result` 中。
- `tasks/update` 是最终一致的：ack 可能先于可观察状态更新；客户端 SHOULD 记录已回答的 `inputRequests` 键，避免重复回答。
- `tasks/cancel` 是协作式的：ack 不保证任务真的停止或最终进入 `cancelled`。
- 未知/过期 taskId：`tasks/get` MUST `-32602`；`tasks/update`/`tasks/cancel` SHOULD `-32602`。

## 与当前 Northstar 实现的差距

- `mcp_http._NAME_HEADER_SOURCES` 当前只覆盖 `tools/call`、`resources/read`、`prompts/get`；Tasks 三个方法没有 `Mcp-Name`，本轮已补。
- `McpStdioClient` 的 `subscriptions/listen` 只申请 `toolsListChanged`，没有 `taskIds`；`_subscription_id` 是单值，HTTP 客户端也只维护一个长连接。
- 任务轮询没有消费 `notifications/tasks`；即使服务器推送，客户端仍会按 `pollIntervalMs` 发 `tasks/get`。
- 若要完整实现通知，需要把订阅过滤器与订阅 ID 从单值扩展为可组合状态，或明确只允许一个任务订阅流并与工具列表订阅合并/重开。这里存在真实的架构取舍，不能只加一个通知分支。

## 社区信号

- TypeScript SDK issue #2569（2026-07-28 提交）指出官方 SDK 的 `SubscriptionFilterSchema` 是封闭对象，扩展通知无法通过解析；维护者 2026-09-28 回复：Tasks 扩展定义了 `subscriptions/listen` 的 `taskIds` 字段，支持它属于 Tasks 实现（#2189 / PR #2782），该 issue 关闭为重复项。说明官方 SDK 在 2026-09 仍处于实现中，Northstar 自己实现线协议是有价值的。
- FastMCP 4.x 已支持后台任务与 `subscriptions/listen`，可作为生态兼容性参考。
- MCP Apps 是另一个官方扩展，使用沙箱 iframe + postMessage；与 runtime 的长期 UI/工具互操作有关，但不是本轮 durable runtime 的最高优先级。

## 下一步候选

1. **Tasks HTTP 路由头 + 通知订阅最小实现**：先补 MUST 级路由头；通知先支持“任务创建后打开/合并一个任务订阅流”，对不支持/拒绝的服务器回退轮询，并保留超时与持久句柄语义。
2. **服务端 Tasks 参考实现**：用现有幂等账本做持久任务、`tasks/get/update/cancel` 和 `subscriptions/listen taskIds`，作为互操作夹具与参考实现。
3. **MCP Apps 的 host 侧安全桥**：iframe 沙箱、CSP、postMessage 权限模型；价值高但超出当前 runtime 的 CLI 形态。

## 实施状态（2026-12-15，v1i）

- `mcp_http._NAME_HEADER_SOURCES` 已覆盖 `tasks/get`、`tasks/update`、`tasks/cancel`，空或非字符串 taskId 在 `mirror_headers()` 中拒绝；`tests/test_mcp_http.py` 覆盖三个方法与拒绝路径。
- `TaskState.from_notification()` 已实现，通知快照不要求 `resultType`，但复用五状态、时间戳、`ttlMs` 和状态专属字段校验。
- `McpHttpClient` 已实现单任务、独立 HTTP `subscriptions/listen` 流：申请 `notifications.taskIds`，校验 ack 的订阅 ID 与接受子集，消费 `notifications/tasks`，按 `lastUpdatedAt` 防倒退、终态防旧快照覆盖；终态直接完成，不再发 `tasks/get`。拒绝、畸形或断流只审计并回退轮询。
- stdio 仍只轮询；不伪造后台 stdout reader。并发多个任务时只加速最近一个，其余回退轮询。
- 测试：`test_mcp_http` 2 项真实 loopback 通知/回退用例，`test_mcp_tasks` 1 项解析用例；MCP 定向 428 passed。
