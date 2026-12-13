# MCP 2026-07-28：`subscriptions/listen` 长连接研究笔记

检索日期：2026-12-13。目标是把现代 Streamable HTTP 的服务器主动变更通知接入 Northstar Agent Runtime，而不是恢复已删除的 GET 流或旧式 `resources/subscribe`。

## 官方规范

- Streamable HTTP：<https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http>
- Subscriptions：<https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions>
- Discovery：<https://modelcontextprotocol.io/specification/2026-07-28/server/discover>
- Client registration（CIMD）：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration>

## 传输规则

- `subscriptions/listen` 是一个 JSON-RPC **请求**，通过一次 POST 发出；服务器以 `text/event-stream` 响应，并保持该响应流打开。它不是 GET 流，也不存在独立的订阅端点。
- 2026-07-28 删除了 HTTP GET 监听流、协议级会话、`Last-Event-ID` 恢复和旧的 `resources/subscribe` RPC。关闭 SSE 响应流就是 HTTP 传输上的取消信号；客户端不应再发送 `notifications/cancelled` 来表示 HTTP 订阅取消。
- 请求携带 `MCP-Protocol-Version`、`Mcp-Method: subscriptions/listen` 和通常的 `_meta`。`Mcp-Name` 不适用于该请求。
- `params.notifications` 是过滤条件：`toolsListChanged`、`promptsListChanged`、`resourcesListChanged` 为布尔值，`resourceSubscriptions` 为 URI 数组。服务器**不得**发送客户端未明确请求的通知类型。
- 服务器必须先发送 `notifications/subscriptions/acknowledged`，其 `_meta["io.modelcontextprotocol/subscriptionId"]` 等于 `subscriptions/listen` 的 JSON-RPC id。后续每个通知都带同一个订阅 id；客户端据此做多路分解。确认中的 `notifications` 是服务器实际接受的子集，客户端应优雅处理被省略的类型。
- 服务器主动优雅结束时，应发送原请求的完成结果，例如 `resultType: "complete"`，并带相同的订阅 id，然后关闭流。没有完成结果的 EOF 是异常断开，客户端可以将其视为重连触发，但规范不提供断点续传。
- 流上只应出现该订阅明确请求的变更通知；请求级的 `notifications/progress`、`notifications/message` 仍然只属于原来的请求响应流。SSE 注释行（例如 `: keepalive`）必须被忽略，不能当成畸形输入。
- 服务器可以周期性发送注释行保活；客户端应允许长时间静默，同时仍能被本地关闭操作打断。

## 发现与能力

现代协议没有 `initialize` 握手；服务器必须实现 `server/discover`。该请求返回 `supportedVersions`、`capabilities`、可选的 `_meta["io.modelcontextprotocol/serverInfo"]` 和 `instructions`。`serverInfo` 是自报信息，不能用于安全决策。

`tools.listChanged` 能力表示服务器会为工具列表变更发出通知。HTTP 客户端在连接时先调用 `server/discover`，只在能力为真时打开 `subscriptions/listen`；否则正常 `tools/list`，不建立长连接。这样既符合“通知必须显式请求”，也避免对不支持订阅的服务器盲目开流。

## 认证边界

`subscriptions/listen` 复用与普通请求相同的 HTTP 认证头（本实现是显式 bearer token 或调用方提供的自定义头）。本切片没有实现 OAuth/CIMD；OAuth 需要受保护资源元数据发现、授权服务器选择、PKCE、浏览器回调和令牌存储，不能用一个“假装有 OAuth”的开关替代。CIMD 的官方优先级是预注册信息优先，其次在授权服务器通过 `client_id_metadata_document_supported` 声明支持时使用 HTTPS 客户端元数据文档，最后才回退到已弃用的动态客户端注册。

## Northstar 的实现选择

- `mcp_http.py` 新增 `HttpPostStream` 和 `http_post_stream()`：保留 HTTP 响应体用于增量 SSE 读取；注释、`event:`、`id:` 和未知字段被忽略，`data:` 行按 SSE 规则拼接；单行和单事件有 1 MiB 上限；非 SSE 响应仍读取为有界 body，供调用方解析 JSON-RPC error。
- `McpHttpClient.connect()` 在 `server/discover` 后读取 `capabilities.tools.listChanged`；为真时打开 `subscriptions/listen`，先同步等待并校验 acknowledgment，再启动 daemon 读取线程。这样 `connect()` 不会在订阅未确认时就把服务器标记为可通知。
- 确认中的 `toolsListChanged` 为假时视为服务器优雅拒绝该类型：关闭流、记录 `mcp.subscription_declined`，但不让整个服务器连接失败；这与规范“客户端应优雅处理不支持类型”一致。
- `notifications/tools/list_changed` 必须带正确订阅 id；通过后只设置现有 `_pending_list_changed`，下一次 `call_tool()` 会先 `refresh_tools()`，如果工具定义漂移则按既有钉扎逻辑隔离。
- 优雅完成结果会清空订阅并设置 `_pending_list_changed = True`，因为即使服务器正常关闭，工具表面也可能已经改变；不会隔离。异常 EOF、畸形帧、错误 id、未请求的通知类型或读取失败会调用 `_quarantine(..., event_type="mcp.subscription_lost")`，后续调用被拒绝，直到显式 `re_admit()`。
- 客户端关闭时直接关闭 SSE 流，不发送 `notifications/cancelled` POST；不实现自动重连或 `Last-Event-ID` 恢复，因为规范没有断点续传，自动重连会产生重复通知和不确定的工具基线。重连需要新的 `subscriptions/listen`，并应在重新准入/重新列工具之后进行。
- `refresh_tools()` 新增传输钩子 `_filter_refresh_tools()`；HTTP 在刷新时重新执行与 `connect()` 相同的 `x-mcp-header` 准入，避免一个本就被排除的非法工具在每次刷新时被误判为“新增工具”并触发假隔离。

## 测试与限制

- 线级夹具使用真实 loopback `ThreadingHTTPServer`，覆盖 `server/discover`、确认帧、通知、优雅完成、拒绝订阅、错误确认、订阅错误响应、异常断流和客户端关闭。
- 测试验证订阅 POST 的头、`_meta`、过滤条件、通知后重新 `tools/list`、优雅关闭不隔离、异常关闭隔离，以及关闭流不发送取消通知。
- 限制：只订阅 `toolsListChanged`；`resourcesListChanged`/`promptsListChanged`/`resourceSubscriptions` 尚未暴露到 agent runtime。没有自动重连、没有事件重放、没有 OAuth/CIMD、没有任务扩展。长连接是单进程后台线程，适合当前 runtime；多实例/高吞吐场景需要事件循环或专用连接池，而不是复制这个线程模型。
