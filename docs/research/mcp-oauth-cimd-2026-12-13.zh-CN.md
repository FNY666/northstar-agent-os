# MCP OAuth 2.1 / CIMD 显式授权研究笔记（2026-12-13）

## 结论

Northstar 的 OAuth 切片只实现 **现代 HTTP MCP** 的显式授权码流程，不把“配置了 URL”自动升级为“可以开浏览器、读令牌、刷新令牌”。默认不落盘；`northstar mcp auth` 是唯一会发起交互授权的入口，令牌存入 0600 文件，运行期只读/刷新，不在 argv、dry-run 或日志中输出令牌。

## 官方规范来源

- MCP 2026-07-28 Authorization：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>
- MCP 2026-07-28 Client Registration：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration>
- MCP 2026-07-28 Authorization Server Discovery：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery>
- MCP 2026-07-28 Authorization Security：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations>
- MCP 2026-07-28 changelog：<https://modelcontextprotocol.io/specification/2026-07-28/changelog>
- OAuth 2.1 draft-ietf-oauth-v2-1-13：<https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-13>
- CIMD draft-ietf-oauth-client-id-metadata-document-03：<https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03>
- RFC 9728（Protected Resource Metadata）：<https://www.rfc-editor.org/rfc/rfc9728.html>
- RFC 8414（Authorization Server Metadata）：<https://www.rfc-editor.org/rfc/rfc8414.html>
- RFC 8707（Resource Indicators）：<https://www.rfc-editor.org/rfc/rfc8707.html>
- RFC 9207（issuer in authorization response）：<https://www.rfc-editor.org/rfc/rfc9207.html>
- RFC 7636（PKCE）：<https://www.rfc-editor.org/rfc/rfc7636.html>
- RFC 9700（OAuth Security BCP）：<https://www.rfc-editor.org/rfc/rfc9700.html>

## MCP 2026-07-28 关键要求

- 授权基于 OAuth 2.1 draft、RFC 6750、RFC 8414、RFC 7591（已弃用兼容）、RFC 8707、RFC 9728、RFC 9207、CIMD draft-00、OIDC Discovery。
- MCP 服务器 MUST 实现 RFC 9728 Protected Resource Metadata，至少提供一个 `authorization_servers`。
- 客户端 MUST 使用 Protected Resource Metadata 发现授权服务器；MUST 同时支持 RFC 8414 与 OIDC Discovery。AS metadata 的 `issuer` 必须与用于构造 well-known URL 的 issuer 完全相同，否则不得使用。
- 注册优先级：已有 pre-registration → CIMD（AS 声明 `client_id_metadata_document_supported`）→ DCR（仅兼容，已弃用）→ 提示用户输入。CIMD 是 MCP 的首选新注册方式。
- CIMD `client_id` 是 HTTPS URL，必须含非 `/` 的 path；文档至少包含 `client_id`、`client_name`、`redirect_uris`；`client_id` 必须与 URL 精确字符串匹配；文档不得含 `client_secret`，CIMD 不能使用共享对称密钥；`redirect_uris` 必须精确匹配（loopback 端口例外按 RFC 9700）。
- 授权请求和令牌请求都必须带 RFC 8707 `resource`，值为 MCP 服务器的 canonical URI。
- 客户端 MUST 使用 `Authorization: Bearer`，不得把 access token 放 query；无效/过期令牌返回 401；scope 不足返回 403 + `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."`。
- 客户端 MUST 实现 PKCE，必须验证 AS metadata 的 `code_challenge_methods_supported` 包含 `S256`；缺失就拒绝。OIDC Discovery 也必须包含该字段。
- 授权响应中的 `iss`：AS 声明 `authorization_response_iss_parameter_supported=true` 时，`iss` 缺失或与记录 issuer 不等都必须拒绝；未声明但出现 `iss` 时也要精确比较。错误响应同样适用，issuer 不匹配时不得展示 error/description/uri。
- 公共客户端刷新令牌必须轮换或 sender-constrained；本切片支持 refresh_token 轮换，不实现 DPoP。
- 所有 AS endpoint 必须 HTTPS；redirect URI 必须是 loopback 或 HTTPS。生产禁止远程明文 HTTP；本实现只对 loopback 开发端点保留 HTTP 例外。
- 安全：token 存储保密、短生命周期、issuer 绑定、resource/audience 绑定、禁止 token passthrough、禁止 open redirect、禁止把 code/token 放 URI query（授权响应除外）。

## 本切片设计

- 新模块 `mcp_oauth.py`：
  - `probe_oauth_challenge()` 发送无凭据的 `server/discover`，读取 401/403 的 `WWW-Authenticate`；不产生外部效果。
  - `parse_www_authenticate()` 支持带引号逗号/转义、scope、resource_metadata。
  - `discover_oauth()` 校验 PRM `resource` 精确等于 MCP endpoint；按 RFC 9728 路径优先级找 metadata；选择显式 `--issuer` 或第一个 AS；按 RFC 8414/OIDC 顺序找 AS metadata，校验 issuer 精确匹配。
  - `OAuthClient` 生成 state + PKCE S256（43–128 unreserved verifier），loopback 回调只监听 127.0.0.1，校验 state、`iss`、error/code；授权 URL 与 token 请求都带 `resource`。
  - `OAuthTokenStore` 使用 `$XDG_STATE_HOME/northstar/mcp-oauth`（默认），目录 0700、文件 0600、原子替换、拒绝 symlink/组或其他用户可读；记录按 issuer + client_id + resource 绑定。
  - `McpOAuthSession` 运行期只读/刷新，不启动浏览器；无 token 或 refresh 失败抛 `OAuthAuthorizationRequired`，提示显式运行 `northstar mcp auth`。
  - `northstar mcp auth` 是唯一交互入口：`--server NAME=URL`、`--client-id`、`--redirect-uri`、可选 `--issuer`/`--scope`/`--client-secret-env`/`--token-store`/`--no-browser`。
- `mcp_http.py` 新增 `http_request`/`http_get`/`http_post_form`，复用 DNS 固定、HTTPS/loopback、禁止重定向、1 MiB body、头数量/长度上限；返回响应头以解析 `WWW-Authenticate`。
- `McpHttpClient` 新增 `oauth_session`，每个请求前从 token store 取/刷新 token，设置 `Authorization: Bearer`；token 不进 URL、不写日志。401/403 不自动重试工具调用，避免在未知效果下重复授权。
- DCR 不实现，遇到没有 CIMD 且没有 pre-registration 的 AS 明确报错，不静默创建注册。
- CIMD 文档由操作者托管；本切片不替用户发布公网 metadata，也不把本地文件伪装成 CIMD。CIMD 的 `client_id` 必须能由 AS 通过 HTTPS 拉取。
