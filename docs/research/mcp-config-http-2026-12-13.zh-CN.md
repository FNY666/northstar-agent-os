# MCP 配置导入与远程 HTTP 研究笔记（2026-12-13）

## 结论先行

本轮把 MCP 配置导入器从“只读 stdio”推进到“读 stdio + 现代 Streamable HTTP”，但只导入 **2026-07-28 的现代 HTTP**。已弃用的 2024-11-05 HTTP+SSE 继续拒绝；OAuth/CIMD、编辑器输入提示、编辑器沙箱字段和工具选择字段也不静默忽略，而是明确拒绝该服务器或整个文件。

这个选择把“生态兼容”和“宿主安全边界”分开：配置文件可以决定**连接什么**，不能决定**放宽什么**。网络仍必须由操作员显式 `--mcp-network allowed`，DNS/私网/重定向检查仍由 `mcp_http.HttpEndpoint` 在连接时完成，工具仍默认 mutating-by-default，审批列表仍被拒绝。

## 官方规范要点

- 2026-07-28 发布说明：<https://blog.modelcontextprotocol.io/posts/2026-07-28/>
- 变更日志：<https://modelcontextprotocol.io/specification/2026-07-28/changelog>
- Streamable HTTP：<https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http>
- 授权：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>

关键事实：

1. **`server/discover` 是服务器必须实现、客户端可选调用的 RPC。** 服务器必须用它公布支持的协议版本、能力和身份；客户端可以在任何请求之前调用，也可以不调用。当前 Northstar HTTP 客户端仍先调用它，因为需要版本和能力来决定是否打开 `subscriptions/listen`；这比“完全乐观地发第一个请求”更保守，但不是规范强制所有客户端都必须调用。
2. **现代 Streamable HTTP 没有 `initialize`、没有 `Mcp-Session-Id`、没有 GET 流、没有 `Last-Event-ID`。** 每个 JSON-RPC 消息都是一个独立 POST；响应可以是 JSON，也可以是请求级 SSE；长连接变更通知只来自 `subscriptions/listen`。
3. **`Mcp-Method` 和 `Mcp-Name` 是必需的路由头。** `Mcp-Name` 的值来自 `tools/call` 的 `params.name`、`resources/read` 的 `params.uri` 或 `prompts/get` 的 `params.name`；不安全的值使用 Base64 sentinel。
4. **列表结果带 `ttlMs`/`cacheScope`，通知带订阅 id。** `subscriptions/listen` 的第一帧必须是 `notifications/subscriptions/acknowledged`；后续通知必须带同一个 `io.modelcontextprotocol/subscriptionId`；服务器优雅结束时发送 `resultType: "complete"`。关闭响应流就是取消。
5. **HTTP+SSE 已弃用。** 新实现不应再采用；Northstar 不为它做静默降级。
6. **授权是可选的，但一旦实现就必须遵守 OAuth 2.1、RFC 9728、RFC 8707、RFC 9207 等要求。** 2026-07-28 继续把 DCR 标为向后兼容，推荐 CIMD；这不是本轮能安全半实现的功能，因此配置中的 OAuth 字段被明确拒绝。

## 配置生态观察

参考：

- VS Code MCP 配置参考：<https://code.visualstudio.com/docs/agents/reference/mcp-configuration>
- Claude Code MCP 快速开始：<https://code.claude.com/docs/en/mcp-quickstart>

常见形状：

```json
{
  "mcpServers": {
    "local": {
      "type": "stdio",
      "command": "python3",
      "args": ["server.py"]
    },
    "remote": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {"Authorization": "Bearer ${MCP_TOKEN}"}
    }
  }
}
```

观察：

- Claude Code、Cursor、VS Code 都使用 `.mcp.json` 或各自的 dialect；VS Code 还使用 `.vscode/mcp.json` 的 `servers` 表。
- `type: "http"` 是 2026 的现代 Streamable HTTP 拼写；旧 `type: "sse"` 表示已弃用的 HTTP+SSE。
- `headers` 是认证/路由配置的常见位置。VS Code 文档明确建议不要把字面量凭据写进共享文件，使用环境变量引用。
- 便携格式使用 `${NAME}` / `${NAME:-default}`；编辑器管理的格式还会出现 `${env:NAME}`、`${input:...}`、`envFile`、`inputs`、`sandbox` 等字段。这些字段不属于本运行时的可移植子集，不能猜。
- 远程配置还可能包含 `oauth` / `oauthClientId` 或 `tools` 选择；前者需要完整 OAuth/CIMD 流程，后者会改变暴露的工具集合，二者都不应被静默忽略。

## 本轮实现选择

### 只导入现代 HTTP

- `type: "http"`、`streamable-http`、`streamable_http`、`streamablehttp` 和裸 `url` 都归一为 `transport="http"`。
- `type: "sse"` 产生**单服务器拒绝**，提示改用现代 HTTP；同文件的 stdio 服务器仍可导入。
- HTTP 与 stdio 字段不能混用：HTTP 不能带 `command`/`args`/`env`/`cwd`，stdio 不能带 `url`/`headers`；同时出现 `command` 和 `url` 是文件级错误。
- 未知 `type`、缺少 `command` 或 `url` 是文件级错误；导入器不猜测。

### 头部与 URL

- `headers` 必须是字符串到字符串的对象，最多 32 个，单值最多 4096 字符。
- 值支持 `${NAME}` / `${NAME:-default}`，从操作员环境展开；缺失变量是错误，不会变成空 token。
- 展开后仍含 `${...}`（例如 `${input:token}`、`${env:TOKEN}`）会被拒绝，避免把编辑器占位符当字面量发出去。
- 头部名/值、保留头（`Content-Type`、`MCP-*`、`Idempotency-Key` 等）和大小由 `mcp_http.clean_http_headers()` 统一检查；配置文件不能覆盖传输管理头。
- URL 在导入阶段只做语法、scheme、userinfo、fragment、端口、ASCII 路径/query 和 loopback/HTTPS 规则检查；**不解析 DNS、不连接**。真正的 SSRF/私网/混合 DNS 检查仍在 `HttpEndpoint.parse()`。
- `mcp list` 和 `--dry-run` 只显示脱敏 URL：保留 scheme/host/port/path，query 显示为 `?[redacted]`；报告只列 header 名，不列值。

### 明确拒绝的配置能力

- `oauth` / `oauthClientId`：拒绝该服务器，提示使用 header 或 `--mcp-http-bearer-env`。完整 OAuth/CIMD 需要浏览器/回调/令牌存储，不能半实现。
- `tools`：拒绝该服务器，因为静默忽略会暴露比文件作者预期更多的工具。
- `sandboxEnabled` / `sandbox` / `dev` / `envFile` / `inputs`：编辑器语义不迁移；拒绝而不是假装支持。
- `autoApprove` / `alwaysAllow`：沿用既有规则，非空即文件级错误；仓库文件不能替操作员批准工具。

### 运行时边界

- 导入的 HTTP 服务器仍要求 `--mcp-network allowed` 和 `--mcp-protocol auto|modern`。
- `--mcp-http-bearer-env NAME=ENV` 对导入和 `--mcp-http` 声明的服务器都有效；同一服务器同时给 bearer env 和 `Authorization` header 会拒绝，避免两个凭据源静默覆盖。
- 导入只产生目标记录，不启动进程、不读网络；`mcp list` 是只读 CI 检查，`--dry-run` 不连接。
- `MCP_IMPORT_VERSION` 升为 `northstar.mcp-import.v2`，因为报告新增 `transport`、`url`、`headers` 字段。

## 未实现与下一步

- 完整 OAuth 2.1 / CIMD / RFC 9728 / RFC 8707 流程。
- `promptsListChanged`、`resourcesListChanged`、`resourceSubscriptions`；当前 runtime 还没有 prompt/resource 消费路径。
- 订阅自动重连和事件重放；规范没有断点续传，重连必须重新发现、重新准入、重新订阅。
- HeaderMismatch 的可控重试；schema 漂移时应隔离并让操作员重新准入，而不是自动重试。
- 已弃用的 2024-11-05 HTTP+SSE 和 2025 会话传输。

## 参考链接

- 2026-07-28 发布说明：<https://blog.modelcontextprotocol.io/posts/2026-07-28/>
- 变更日志：<https://modelcontextprotocol.io/specification/2026-07-28/changelog>
- Streamable HTTP：<https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http>
- 授权：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>
- VS Code MCP 配置：<https://code.visualstudio.com/docs/agents/reference/mcp-configuration>
- Claude Code MCP：<https://code.claude.com/docs/en/mcp-quickstart>
