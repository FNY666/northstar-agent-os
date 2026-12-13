# MCP Streamable HTTP 2026-07-28 研究笔记（2026-12-13）

## 结论先行

2026-07-28 的 Streamable HTTP 不是 2025 年“会话 + GET SSE”的增量版本，而是**无状态、每请求一个 POST**的新传输。Northstar 不应把旧的 `Mcp-Session-Id` 或 GET 流带进新实现。

关键要求：

- 每个 JSON-RPC 消息一个 HTTP POST；不再有 `initialize` 握手和协议级会话。
- `Accept` 必须同时声明 `application/json` 与 `text/event-stream`。
- 每个 POST 必须带 `MCP-Protocol-Version`，其值必须与 `params._meta["io.modelcontextprotocol/protocolVersion"]` 一致。
- 所有请求必须带 `Mcp-Method`；`tools/call`、`resources/read`、`prompts/get` 还必须带 `Mcp-Name`，值分别来自 `params.name` 或 `params.uri`。
- 服务器可以返回单个 JSON，或一个 request-scoped SSE 流；SSE 中可以有进度通知，最终以 JSON-RPC 响应结束。
- 不再支持 `Last-Event-ID`、独立 GET 流、`Mcp-Session-Id`、DELETE 终止会话。
- 通知 POST 成功返回 `202 Accepted`，无 body。
- 取消是关闭对应的 SSE 响应流，不是发 `notifications/cancelled`。
- `x-mcp-header` 是**客户端 MUST 支持**的扩展：工具 `inputSchema` 中 primitive 属性可标注 `x-mcp-header`，客户端必须把调用参数镜像成 `Mcp-Param-{name}`；注解不合法时只剔除该工具，不能拖垮整个服务器。
- 头值必须按 RFC 9110 安全字符规则编码；不安全时使用 `=?base64?{Base64}?=`，且普通值若恰好匹配 sentinel 也要编码。

来源：

- https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
- https://modelcontextprotocol.io/specification/2026-07-28/server/tools
- https://blog.modelcontextprotocol.io/posts/2026-07-28/
- https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices

## 安全与实现判断

- 远程端点必须 HTTPS；仅 loopback 允许明文 HTTP 用于开发。
- 必须拒绝 userinfo、fragment、非 http(s) scheme。
- 私网、loopback、link-local、保留地址应拒绝；不能只做字符串检查，必须解析 IP。
- 为降低 DNS rebinding 的 TOCTOU，解析一次后把 socket 连接到已验证 IP；TLS 仍用原 hostname 做 SNI 与证书校验。
- 不跟随重定向；3xx 直接拒绝。
- 限制 body、SSE 事件数、头数量和头长度。
- `Mcp-Param-*` 只允许 string/integer/boolean；number、数组、组合关键字、`$ref` 下的注解都应拒绝。
- 整数必须在 JavaScript safe integer 范围（−2^53+1 到 2^53−1）。
- `x-mcp-header` 名称必须匹配 HTTP token，且大小写不敏感唯一。
- 官方要求注解只能沿 `properties` 链静态可达；`items`、组合、条件、`$ref`、`$defs`、`additionalProperties` 或其他位置出现注解都必须让该工具无效。
- 服务器在 header 与 body 不一致时应返回 HTTP 400 + JSON-RPC `-32020 HeaderMismatch`；客户端 SHOULD 重新 `tools/list` 后重试。本轮客户端把 `-32020` 当普通服务器拒绝，不自动重试，因为工具定义钉扎下 schema 漂移会触发隔离，重试只有在操作员重新准入后才有意义。

## 幂等

- MCP 2026-07-28 **没有**定义幂等键、重试安全或 request-id 语义。
- `Idempotency-Key` 是 HTTP 生态的草案/非标准头（IETF draft-ietf-httpapi-idempotency-key-header；MDN 标注 Experimental/Non-standard），不是 MCP 标准。
- 只能在显式 opt-in 下发送；接收方必须自己原子去重，否则头发了也没有保护。
- 客户端级超时后不能盲目重试；HTTP 5xx/连接中断发生在 `tools/call` 之后时，外部结果应视为 unknown，沿用现有 quarantine/distrust 路径。200 响应若不是有效 JSON-RPC、Content-Type 不受支持、没有匹配 id 或 result 不是对象，同样属于“请求已发出但结果不可证明”，不能降级成普通错误。
- MRTR 每一轮仍是新的 `tools/call`，继续使用独立的 round key。

来源：

- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Idempotency-Key
- https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header
- https://www.swytchcode.com/content/mcp-stateless-idempotency

## 本轮实现边界

- 只实现 modern 2026-07-28；不实现已弃用的 2024-11-05 HTTP+SSE。
- 本笔记记录时只实现了 request-scoped SSE 的 `tools/call`；长连接 `subscriptions/listen` 已在 v1d 切片补上，规范与实现边界见 [`mcp-subscriptions-2026-12-13.zh-CN.md`](mcp-subscriptions-2026-12-13.zh-CN.md)。
- 不做 OAuth；CLI 提供 `--mcp-http-bearer-env NAME=ENV`，从环境变量读取静态 bearer token，避免把秘密放进 argv。
- 不自动重试；HTTP 5xx/连接中断在工具调用后仍按 unknown outcome 处理。
