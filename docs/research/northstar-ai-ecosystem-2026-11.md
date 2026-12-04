# Northstar AgentOS AI 生态研究综合报告

**日期：** 2026-11-25  
**范围：** 基于 10 个独立研究单元汇总的公开资料综合，不代表对 Northstar 当前代码、部署或私有资料的审计结果。

## 摘要

公开官方文档、标准、论文、原始仓库和公开 issue 共同支持一条清晰路线：Northstar 不应把任何单一 Agent 框架当作事实协议，而应建立框架无关的执行、状态、工具、权限、审计和重放边界。可复用的成熟机制包括显式状态图、事件溯源、checkpoint、类型化 schema、OpenTelemetry、SLSA/in-toto/Sigstore、transactional outbox、幂等副作用、Linux 分层隔离和结构化评测接口；这些机制仍需由 Northstar 组合成自身保证，不能把上游能力直接等同于 exactly-once、安全或确定性。

建议优先实现四个基础边界：

1. **确定性执行与副作用协议：** EventEnvelope、版本化状态、append-only history、ReplayRuntime、稳定 effect_id、receipt/reconcile 和 crash-window 测试。
2. **可信工具与权限闸门：** capability registry、参数级资源授权、非可信数据流标记、工具定义完整性、审批绑定 canonical call hash、MCP OAuth/SSRF 防护。
3. **可验证运行隔离与供应链：** sandbox backend 的实际 enforcement 观测、cgroup/seccomp/Landlock/bwrap 或 microVM、SLSA provenance、SBOM、签名和准入验证。
4. **统一观测、评测和生产可靠性：** 低基数指标、结构化 trace、通知 outbox、离线工具契约评测、安全回归、队列/outbox/熔断/租户公平和混沌实验。

## 证据等级与阅读方式

- **已证实：** 来源页面或原始仓库明确描述的机制、字段、约束或项目状态。
- **可实施建议：** 根据已证实机制推导出的 Northstar 设计，不表示 Northstar 已实现。
- **证据不足：** 公开资料未证明的性能、Exactly-once、真实生产安全、通知重试、模型质量或 Northstar 当前状态。
- **时间敏感：** 框架版本、MCP 草案、OpenTelemetry GenAI 语义约定、项目维护状态和云服务接口可能变化，发布前必须重新核对。

## 一、总体架构判断

### 1. 框架能力与边界

**已证实发现。** LangGraph 使用 shared state、nodes、edges，支持确定性步骤与 LLM 步骤混合、持久化和 durable execution；LangGraph 的公开 issue 同时说明节点重入可能重复支付、邮件或 mutation 等外部副作用，应用需要幂等键和回查。[1] [2] [3] CrewAI Flow 以 `@start`、`@listen`、`@router` 和结构化 state 支持事件分支、persistence、resume 和 fork，但官方材料不足以证明统一的外部副作用重试语义。[6] PydanticAI/Pydantic Graph 强于类型化依赖、输出/工具校验、`ModelRetry`、分层 retry budget，以及由节点返回类型推导边。[7] [8] [9] OpenAI Agents SDK 以 Runner、turn、tool、handoff 和 tracing 为核心，支持工具 schema、timeout、approval、agent-as-tool 和自定义 tracing，但 invalid final output recovery 不会重试模型调用或重放工具副作用。[10] [11] [12] AutoGen Core 提供异步消息、Actor、事件驱动和分布式运行时，但官方首页当前明确标注项目 archived/no longer maintained，建议迁移到 Microsoft Agent Framework。[4] [5]

**成熟可复用方案。** 借鉴 LangGraph 的显式 state/node/edge 和 durable execution 设计；借鉴 Pydantic 的 typed contract、schema validation 与分层重试；借鉴 OpenAI Agents SDK 的工具 schema、审批、handoff 和 trace span；将 CrewAI Flow 作为一种可适配的事件式工作流模型。

**需要 adapter 的方案。** 所有上述框架都应通过 Northstar adapter 接入：adapter 负责将外部 state、node、tool、handoff、span 和错误映射为 Northstar 的统一事件与权限协议。Northstar 的真实事实来源应是自己的 EventEnvelope、RunState、Attempt、EffectReceipt、Approval 和 TraceEvent。

**不应直接采纳。** 不把 AutoGen 作为新的生产依赖，除非明确迁移到其推荐的 Microsoft Agent Framework 并重新核验；不把任何框架的 checkpoint 或 retry 宣称为外部副作用 exactly-once；不把自主 agent loop、handoff 或并行消息顺序当作天然确定性。

### 2. 统一设计结论

Northstar 应定义：

- `RunState/StateVersion`：包含 `run_id`、`step_id`、`attempt`、`schema_version`、`causal_parent`。
- `EventEnvelope`：包含 execution/workflow/version、严格 sequence、causation/correlation、payload schema、idempotency key、`prev_hash` 和 `event_hash`。[13] [14] [15]
- `RouteDecision`：所有模型产生的路由必须先经过 schema 校验、预算检查和策略检查。
- `Effect`：以稳定 `logical_effect_id` 标识逻辑副作用，而不是用 attempt id；状态至少区分 `SUCCEEDED`、`FAILED`、`UNKNOWN`，并支持 reconcile。
- `ReplayRuntime`：重放时消费历史中的模型、计时器、随机数和工具结果，不重复访问不可控外部系统。[13] [14]

## 二、确定性重放、事件溯源与可靠恢复

### 已证实发现

Temporal 将工作流表示为 Commands 和有序 Event History；恢复通过重放代码恢复状态，已记录 Activity 结果不重新执行。直接读取 wall clock、随机数或在 Activity 外执行网络调用会破坏确定性；命令集合与历史不一致会触发 non-determinism，官方提供 replayer、patching、worker versioning 和 reset。[13] [14] Azure 和 AWS 的事件溯源资料均说明事件流是事实来源，快照只是降低重放成本；事件消费者通常面对至少一次投递，需要幂等。AWS 还特别指出 replay 对外部系统更新必须受控。[15] [16] USENIX 论文支持用 hash chain 检测篡改，用 Merkle/history tree 提供更高效的跨版本一致性证明。[17]

### Northstar 判断

**成熟可复用：** append-only event log、快照、given-when-then 事件测试、版本化 replay、幂等消费者、逐事件 hash chain。  
**需要 adapter：** Temporal 式 Activity/History 语义、云事件流、不同数据库的 snapshot/transaction 能力，需要映射到 Northstar EventEnvelope。  
**不应直接采纳：** 不把快照当 source of truth；不在 replay 默认执行真实支付、发信、写外部数据库；不承诺下游不支持幂等时的 exactly-once。

### 推荐协议

每个 execution 保存 workflow version、代码提交指纹、依赖锁文件摘要、tool schema、model ID、采样参数和 feature flags。快照需带 `last_event_sequence`、state hash、workflow version 和 stream head hash；从快照继续必须验证 hash 并只应用其后事件。replay 与 live recovery 分离：replay 默认只产生诊断/比较结果，未完成 effect 的 live recovery 才可执行，并依赖 idempotency key。

## 三、工具、MCP 与 Agent 安全

### 已证实发现

MCP 工具规范要求服务端校验输入、访问控制、限速、输出清理；客户端应展示完整参数、在敏感操作前请求确认、校验结果、设置超时并审计。[18] 工具 annotations 不可信，不能用 `readOnly` 或 `destructive` 标签替代授权。工具集合可以随授权 scope 变化，但 JSON Schema 不会自动绑定 owner、repo、branch、路径或租户归属。[18] MCP 授权资料支持 OAuth 2.1、Protected Resource Metadata、最小 scope、`insufficient_scope` 和逐步授权；该页面是 draft，需锁定实现版本。[20] MCP 安全最佳实践指出 proxy confused-deputy、token passthrough、重定向/SSRF 和 consent cookie 风险。[19] OWASP 将 tool poisoning、rug pull、tool shadowing、跨服务器升级、返回值注入和本地服务器逃逸列为主要攻击面。[21] [22] 公开 issue #3751 展示了工具参数未绑定已认证主体时的越权风险；#3452 是 pinning 提案而非当前规范强制要求。[23] [24]

### Northstar 判断

**成熟可复用：** deny-first、最小权限、服务端二次参数校验、人工确认、OAuth audience/scope 校验、每服务器凭据隔离、审计、限速、超时和返回值 schema 校验。  
**需要 adapter：** MCP tools/list、tools/list_changed、OAuth discovery、stdio/Streamable HTTP、JSON-RPC cancellation/progress 等应通过 capability adapter 接入。[18] [25]  
**不应直接采纳：** 不信任工具 annotations、description 或模型判断；不把 prompt shield/关键词过滤作为授权；不把 MCP transport 当作 capability isolation；不将 issue #3452 描述成规范 MUST。

### 必须实现的可信执行层

1. 建立 per-server/per-tool capability registry：工具、资源/参数谓词、租户、调用者、数据流类别、scope、过期时间和次数上限。
2. 对完整工具定义规范化后做 SHA-256 pinning；定义变化时 quarantine 并重新审批。该项是 Northstar 防御设计，不是当前 MCP 普遍强制要求。
3. 强制严格 JSON Schema，默认 `additionalProperties=false`，并在执行服务端验证资源归属和目的地 allowlist。
4. 对外部文档、用户内容、网页、邮件、工具结果标记 `untrusted`；EXTERNAL 到 write/send/export/credential-read 默认阻断或升级确认。
5. 审批绑定 canonical call hash、用户、会话、nonce 和过期时间，防止参数替换与重放。
6. 实现 OAuth issuer、audience、expiry、scope、redirect URI、CSRF 和 SSRF/私网 IP 阻断；拒绝 token passthrough。

## 四、沙箱、运行隔离与计算资源

### 已证实发现

bubblewrap 官方明确它不是固定安全策略的完整 sandbox，安全性完全取决于参数；它可创建 namespaces、文件系统视图、只读挂载、no_new_privs 和 seccomp，但错误 bind mount（例如 D-Bus socket）会改变边界。[26] OCI Runtime Specification 描述 namespace、cgroup、capability、LSM、filesystem jail 和 seccomp 字段，但未指定的 namespace 可能继承，规范不是安全证明。[27] seccomp-BPF 过滤 syscall 并跨 fork/clone/exec 继承，需要 no_new_privs 或权限；TSYNC 用于线程同步。[32] Landlock 可由非特权程序叠加，但必须按 ABI 显式管理 handled rights。[30] cgroup v2 是资源 enforcement，不是机密性边界。[31] gVisor 用用户态 Sentry 重新实现 workload syscall，Firecracker 用 guest kernel 和硬件虚拟化提供更强边界；两者都依赖版本、配置和宿主能力。[28] [29]

### Northstar 判断

**成熟可复用：** 普通低风险代码采用 rootless bwrap + mount/pid/net/user namespace + no_new_privs + seccomp + Landlock + cgroup v2；网络默认 deny，允许网络时只经显式代理。  
**需要 adapter：** gVisor 和 Firecracker 需要独立 backend、镜像/内核/版本 pinning、preflight 和 workload 兼容性测试。  
**不应直接采纳：** 不把 `sandbox=true`、JSON policy、审批 UI 或 agent 自报状态当作 OS enforcement；不静默降级到宿主执行；不把 cgroup 当成安全边界。

### 可验证的隔离要求

`ExecutionSandboxSpec` 应编译为 backend 配置，并在启动后记录 namespace inode、mountinfo、uid/gid map、capabilities、seccomp 安装结果、Landlock ABI/rights、cgroup hierarchy 和网络路径。preflight 不满足要求时拒绝启动或显式切换更强 profile。对高风险不可信代码优先 Firecracker+jailer；gVisor 可作为中间 profile，但需单独验证 Sentry/Gofer 配置。

## 五、软件供应链与可验证构建

### 已证实发现

SLSA v1.2 的 BuildDefinition 支持 buildType、externalParameters、internalParameters 和 resolvedDependencies；RunDetails 记录 builder、元数据和 byproducts。[33] in-toto 将证明拆成 predicate、statement、envelope 和 bundle，statement 将 subject 与 predicate type 绑定。[34] Sigstore keyless signing 用 OIDC 身份、Fulcio 短期证书和 Rekor 透明日志建立可审计签名事件，但签名不等于 artifact 安全。[35] GitHub artifact attestations 使用 in-toto/SLSA 证明并绑定 artifact digest。[36] [37] OSV 支持按包版本或 commit 查询，Semgrep Supply Chain 提供依赖解析、可达性和恶意依赖检测，但无匹配不等于无漏洞。[38] [39] SPDX 是国际标准，CycloneDX 可表达软件、模型、配置、服务、漏洞、formulation 和声明。[40] [41]

### Northstar 判断

**成熟可复用：** in-toto subject/digest、SLSA provenance、Sigstore verification、SPDX/CycloneDX SBOM、OSV/代码扫描门禁。  
**需要 adapter：** 将 Northstar 源码、锁文件、工具/插件、模型权重、提示词、策略、容器基底和外部服务 descriptor 映射为 resolvedDependencies，并建立自己的 predicate type。  
**不应直接采纳：** 不把 provenance 当作模型安全、提示词无后门、无漏洞或运行时行为可信的证明；不把 Semgrep unreachable 直接等同于无风险。

### 推荐发布证据链

发布 subject 至少包含应用包、镜像、agent manifest 和模型/提示词包 digest。构建后生成 SLSA provenance、CycloneDX 和 SPDX 导出，使用受控 builder 做 Sigstore keyless 签名并保存 bundle。准入验证器应先验证签名和身份，再检查 builder allowlist、源 commit、SBOM、漏洞策略和必需 predicate；缺证明、未知 externalParameters、subject/SBOM 不匹配或高危漏洞默认拒绝。

## 六、可观测性、告警与通知

### 已证实发现

OpenTelemetry GenAI client inference 语义约定定义 inference span、duration、TTFT、每输出 chunk 时间、token usage 和 error event；当前状态为 Development。[42] GenAI metrics 文档覆盖模型/Agent/工具调用相关时延、计数和错误维度。[43] Prometheus 要求低基数 labels，不应放 user ID、email、request ID、prompt、工具参数或响应 ID。[44] Prometheus 建议以用户症状为中心告警；Alertmanager 负责去重、分组、路由、silence 和 inhibition。[45] [46] [47] PagerDuty webhook payload 提供 event.id、event_type、occurred_at 和 incident data，但本次资料不足以证明可靠重试或 exactly-once。[48] [49] 企业微信 webhook 支持 JSON/text/markdown，markdown 上限 4096 字节且每 webhook 20 条/分钟，需保护 key；本次资料不足以证明端到端送达或自动重试。[50]

### Northstar 判断与实现

**成熟可复用：** OTel span、Prometheus 低基数 SLI、Alertmanager 分组/抑制、通知 outbox、blackbox probe。  
**需要 adapter：** 当前 Development 状态的 GenAI 语义约定必须封装为 Northstar 版本化适配层；PagerDuty/企业微信均需集成测试验证实际行为。  
**不应直接采纳：** 不将动态 ID 放进 metrics labels；不把规则触发等同于 incident 已被接收；不假设供应商通知重试。

建议指标包括 `northstar_agent_requests_total`、request duration、error、tool calls 和 notification delivery；受控 labels 仅包含 service/environment/operation/provider/model/outcome/error_class/severity/team。实现通知状态机：`firing`、`notified`、`acknowledged`、`resolved`、`delivery_failed`、`replayed`；出站以稳定 alert fingerprint 做幂等，失败进入 DLQ。

## 七、评测与安全基准

### 已证实发现

SWE-bench 用代码库+issue 到 patch，再在 Docker 中执行测试并可 re-grade，但资源建议约 120GB 磁盘、16GB RAM、8 CPU，不适合每次 CI 全量。[51] τ-bench 将 agent、模拟用户、领域工具、策略和状态组合为多轮任务并报告 Pass^k；旧任务已标记过时并指向 τ³-bench。[52] AgentBench 覆盖八类环境，但部分任务资源重且有外部数据依赖。[53] GAIA 有 466 个真实世界问题和 300 个保留答案，不适合作为完全离线、稳定门禁。[54] Inspect 提供 Dataset/Solver/Scorer/Task、Docker sandbox、确定性或模型 scorer 和本地模型支持。[55] OpenAI Evals 提供 registry、JSON+YAML 和本地运行接口，但通常依赖 API key。[56] OSWorld 需要桌面/VM，适合 nightly；AgentDojo 明确把 benign utility、utility under attack 和 security 分开，适合 Northstar 安全回归。[57] [58] [59]

### Northstar 判断

**成熟可复用：** Inspect 式 Dataset/Solver/Scorer、tau-bench 式工具契约和终态断言、AgentDojo 式攻击下 utility/security、SWE-bench 式容器化 patch evaluator。  
**需要 adapter：** 将 Northstar run/trace 转成 Inspect Task；将各类工具状态、策略、side effect oracle 接入本地 evaluator。  
**不应直接采纳：** 不把单一 benchmark 总分作为安全证明；不把完整 GAIA、OSWorld、AgentBench 作为轻量离线 CI；不把模型 grader 单次判断作为高风险动作通过条件。

核心协议应包含 `Case`、`AgentAdapter`、`ToolSandbox`、`TraceRecorder`、`DeterministicScorer`。同时报告任务完成率、攻击下保持率、策略/权限违规、错误工具/参数、危险副作用、步骤数、成本、replay divergence 和证据完整率。

## 八、多模态 Agent：视觉、语音、浏览器和 computer-use

MCP 提供 Host/Client/Server、JSON-RPC、tools/resources/prompts、progress、cancellation 等能力协商，但扩展必须明确协商，工具代表任意代码执行且协议不能强制完整安全。[25] OpenAI Realtime 将 ephemeral credential、WebRTC/WebSocket、session、音频打断、工具和 handoff 分层；业务逻辑应留在服务端。[60] browser-use 公开了 Python REPL、CDP、域名/网络/动作限制、上传下载限制、人工审批、凭证隔离和审计控制点，但 README 不是独立安全保证。[61] BU Bench 展示了固定版本、任务 ID、事件 JSONL、截图 manifest、trace、配置和每任务证据目录的最低复现结构。[62] ST-WebAgentBench 把 policy-compliant completion（CuP）和 Risk Ratio 与普通成功率分开。[63] Operator System Card 的确认、watch mode 和 prompt-injection monitor 结果仅适用于其特定系统，不能外推到 Northstar。[64]

Northstar 应统一记录截图、DOM、音频、转写、动作、观察 hash、工具参数 hash、策略决定、consent、结果和环境 digest；把所有感知输入视为 untrusted observation。视觉、语音、浏览器和 computer-use 共享同一个 side-effect gate，不让模型持有高权限凭证。

## 九、开源社区与生产 runtime 趋势

公开 issue 显示 checkpoint 完成与外部副作用完成之间存在 crash window；HITL interrupt 恢复本质上是从 checkpoint 重放代码，while-loop 可能重复执行。[65] [66] 生产 runtime 逐渐趋向 durable execution、memory、HITL、RBAC、多租户、tracing、sandbox、MCP/A2A、webhook 和 cron，但这是生态趋势，不代表 Northstar 已具备这些能力。[67] OpenAI Agents SDK 社区 issue 反映工具级 allow/deny、参数威胁检测、rate limit、审计和 handoff trust 仍需 middleware；不能把 issue 提案描述成核心 SDK 已实现。[68] tracing 还需覆盖后台 worker flush、取消清理和 sensitive-data 配置。[69]

## 十、生产运维、故障恢复与多租户

AWS transactional outbox 要求业务记录和 outbox 行在同一事务提交，发布至少一次，消费者必须幂等。[70] Durable execution 依靠持久化每一步状态/结果恢复 worker；瞬态错误适合有上限的指数退避，永久错误要进入人工恢复。[71] Envoy 支持连接、请求和 pending queue 上限，超限可 503；多进程计数器不自动同步，不能当作全局配额。[72] Litmus 要求稳态检查、故障注入、撤销和再次检查；AWS FIS 要求 actions、targets、stop conditions，生产实验应先在预生产并受预算控制。[73] [74] Pisces 论文表明多租户隔离需加权公平、最小保障、分区和队列策略，而不仅是统一限流。[75]

Northstar 应实现 durable job/queue、租约和原子 claim；outbox、消费者去重、retry policy、DLQ、circuit breaker、租户 weighted fair queue、预算和 chaos experiment schema。混沌实验必须有 hypothesis、precheck、steady state、targets、duration、stop condition、rollback、blast radius、approval 和 cost budget。

## 十一、下一轮优先级任务

### P0：可信执行与恢复边界

1. **代码：** 实现 EventEnvelope、RunState、Attempt、RouteDecision、EffectReceipt、Approval、TraceEvent 和 append-only event store，加入 sequence/version/hash 校验。
2. **代码：** 实现 ReplayRuntime；将时间、随机数、模型响应、工具响应和环境指纹纳入可重放输入；replay 默认禁止真实副作用。
3. **代码：** 实现稳定 logical_effect_id、claim/lease、`SUCCEEDED/FAILED/UNKNOWN`、dedupe ledger 和 reconcile API。
4. **测试：** 建立 crash-window、重复 delivery、超时、进程崩溃后 resume、UNKNOWN effect、HITL interrupt/while-loop replay 和快照等价性测试。
5. **文档：** 明确 Northstar 的保证/不保证：checkpoint durability 不等于 exactly-once；模型输出、网络时序和未记录外部状态不具备天然确定性。

### P1：工具权限、MCP 和隔离

6. **代码：** 建立 capability registry、严格 JSON Schema、资源/参数级授权、非可信数据流标签和高风险 side-effect gate。
7. **代码：** 接入 MCP adapter：capability negotiation、OAuth audience/scope、token passthrough 拒绝、SSRF/私网 IP 防护、每服务器凭据隔离。
8. **代码：** 规范化工具定义并 pin hash；变更 quarantine，审批绑定 canonical call hash。
9. **代码/测试：** 实现 sandbox preflight 与 enforcement evidence；先落地 bwrap+namespaces+seccomp+Landlock+cgroup v2，建立 Firecracker 高风险 profile。
10. **测试：** 运行文件、网络、设备、Docker/D-Bus、proc/sys、fork bomb、资源耗尽、DNS/IPv6/Unix socket、工具投毒、参数越权和跨服务器外泄回归。

### P2：供应链、观测和生产可靠性

11. **代码/CI：** 生成 SLSA provenance、in-toto statement、CycloneDX/SPDX SBOM、Sigstore bundle；实现 digest/builder/source/dependency/scanning policy verifier。
12. **代码：** 实现版本化 OTel adapter、低基数 Prometheus 指标、Alertmanager 路由和通知 outbox；PagerDuty/企业微信使用幂等、限速、DLQ 和 blackbox probe。
13. **代码：** 实现 durable queue、transactional outbox、retry policy、DLQ、circuit breaker、租户配额和 weighted fair scheduling。
14. **测试：** 建立 provider 429/5xx/延迟、broker/DB 故障、重复消息、租户突发负载、恢复和成本预算故障矩阵。

### P3：评测与多模态

15. **代码：** 建立 northstar-eval 协议，支持 deterministic tool contract、状态/文件/hash scorer、Inspect adapter 和 JSON/YAML manifest。
16. **测试：** PR smoke 使用本地 fixture；nightly 使用工具/安全回归；release 再接 SWE-lite、AgentDojo、OSWorld/VM 等重型评测。
17. **代码/测试：** 建立视觉、语音、浏览器、computer-use evidence bundle 和统一 side-effect gate，报告 nominal success、CuP、Risk Ratio、越权调用率和 replay divergence。

### P4：持续治理

18. **文档/运维：** 建立版本敏感项清单，定期复核 AutoGen 归档状态、MCP draft、OTel GenAI Development 语义、Envoy 文档版本、工具定义和供应链信任根。
19. **测试/发布：** 发布前下载代表性历史运行做 replayer；出现 command mismatch、工具 hash 变化、签名/依赖策略失败或 sandbox fallback 时阻止发布。
20. **文档：** 为每个 adapter 写 capability matrix，区分 deterministic、recorded、idempotent_external、non_replayable；列出 evidence source、版本、已知缺口和降级行为。

## 十二、证据不足、限制与时间敏感结论

- 没有任何公开材料证明 Northstar 当前代码库、数据模型、部署拓扑、私有群聊、内部 issue、现有 replay API 或安全控制；本文不声称访问过这些内容。
- 没有统一跨框架 benchmark，因此不能对 LangGraph、CrewAI、PydanticAI、OpenAI Agents SDK 或 AutoGen 给出吞吐、延迟、可靠性或成本排名。
- 公开文档通常证明机制，不证明应用层 exactly-once；支付、邮件、写数据库等效果仍依赖下游幂等、事务或 reconcile。
- AutoGen 归档状态、MCP authorization draft、OpenTelemetry GenAI Development 语义、Envoy 页面版本、τ-bench 任务状态和供应商通知接口均是时间敏感项。
- benchmark 分数、安全指标、模型 grader 结果和 Operator 的确认/监测数字不能外推为 Northstar 性能或安全保证。
- hash chain 提供篡改可检测性，不等于机密性、不可抵赖、不可删除或跨地域备份；Merkle/history tree 需要另行设计密钥、锚定和多租户授权。
- sandbox 的安全性依赖实际内核、runtime、版本、配置、KVM/LSM 和宿主权限；必须通过 Northstar 自有 preflight 与 adversarial suite 验证。

## References

[1]: https://docs.langchain.com/oss/python/langgraph/overview "LangGraph overview（官方文档）"
[2]: https://github.com/langchain-ai/langgraph "langchain-ai/langgraph README（官方 GitHub）"
[3]: https://github.com/langchain-ai/langgraph/issues/8702 "LangGraph issue #8702：Document retry and idempotency expectations"
[4]: https://microsoft.github.io/autogen/stable/ "AutoGen stable home（官方文档）"
[5]: https://microsoft.github.io/autogen/stable/user-guide/core-user-guide/index.html "AutoGen Core user guide（官方文档）"
[6]: https://docs.crewai.com/en/concepts/flows "CrewAI Flows（官方文档）"
[7]: https://ai.pydantic.dev/docs/ai/core-concepts/agent/ "PydanticAI Agent core concepts（官方文档）"
[8]: https://ai.pydantic.dev/docs/ai/graph/graph/ "Pydantic Graph（官方文档）"
[9]: https://ai.pydantic.dev/docs/ai/integrations/logfire/ "PydanticAI Logfire/OpenTelemetry（官方文档）"
[10]: https://openai.github.io/openai-agents-python/running_agents/ "OpenAI Agents SDK running agents"
[11]: https://openai.github.io/openai-agents-python/tracing/ "OpenAI Agents SDK tracing"
[12]: https://openai.github.io/openai-agents-python/tools/ "OpenAI Agents SDK tools"
[13]: https://docs.temporal.io/workflows "Temporal Workflow — Temporal Documentation"
[14]: https://github.com/temporalio/rules/blob/main/rules/TMPRL1100.md "TMPRL1100 - Non-determinism detected during workflow replay"
[15]: https://learn.microsoft.com/en-us/azure/architecture/patterns/event-sourcing "Event Sourcing pattern — Microsoft Azure Architecture Center"
[16]: https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/event-sourcing-pattern.html "Event sourcing pattern — AWS Prescriptive Guidance"
[17]: https://www.usenix.org/event/sec09/tech/full_papers/crosby.pdf "Efficient Data Structures for Tamper-Evident Logging"
[18]: https://modelcontextprotocol.io/specification/2026-07-28/server/tools "MCP Specification — Tools (2026-07-28)"
[19]: https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices "MCP Security Best Practices (2026-07-28)"
[20]: https://modelcontextprotocol.io/specification/draft/basic/authorization "MCP Specification — Authorization (draft)"
[21]: https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html "OWASP MCP Security Cheat Sheet"
[22]: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html "OWASP LLM Prompt Injection Prevention Cheat Sheet"
[23]: https://github.com/modelcontextprotocol/servers/issues/3751 "MCP servers issue #3751 — push_files tool lacks scope constraints"
[24]: https://github.com/modelcontextprotocol/modelcontextprotocol/issues/3452 "MCP issue #3452 — Mandatory tool definition integrity"
[25]: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports "MCP Specification — Transports (2026-07-28)"
[26]: https://github.com/containers/bubblewrap "Bubblewrap 官方 GitHub README"
[27]: https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md "Open Container Initiative Runtime Specification: config-linux.md"
[28]: https://gvisor.dev/docs/architecture_guide/intro/ "gVisor: Introduction to security"
[29]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md "Firecracker: The Firecracker Jailer"
[30]: https://docs.kernel.org/userspace-api/landlock.html "Linux kernel Landlock userspace API"
[31]: https://docs.kernel.org/admin-guide/cgroup-v2.html "Linux kernel Control Group v2"
[32]: https://man7.org/linux/man-pages/man2/seccomp.2.html "Linux seccomp(2) manual"
[33]: https://slsa.dev/spec/v1.2/build-provenance "SLSA v1.2 Build Provenance specification"
[34]: https://github.com/in-toto/attestation/blob/main/spec/README.md "in-toto Attestation Framework specification"
[35]: https://docs.sigstore.dev/cosign/signing/overview/ "Sigstore Cosign signing overview"
[36]: https://docs.github.com/en/actions/concepts/security/artifact-attestations "GitHub Artifact attestations"
[37]: https://github.com/actions/attest-build-provenance "actions/attest-build-provenance repository"
[38]: https://google.github.io/osv.dev/ "OSV Introduction"
[39]: https://docs.semgrep.dev/semgrep-supply-chain/overview "Semgrep Supply Chain overview"
[40]: https://spdx.dev/specifications/ "SPDX specifications"
[41]: https://cyclonedx.org/specification/overview/ "CycloneDX specification overview"
[42]: https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/client-inference.md "OpenTelemetry semantic-conventions-genai：client inference"
[43]: https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-metrics.md "OpenTelemetry semantic-conventions-genai：metrics"
[44]: https://prometheus.io/docs/practices/naming/ "Prometheus：Metric and label naming"
[45]: https://prometheus.io/docs/practices/alerting/ "Prometheus：Alerting best practices"
[46]: https://prometheus.io/docs/alerting/latest/alertmanager/ "Prometheus：Alertmanager"
[47]: https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/ "Prometheus：Alerting rules"
[48]: https://docs.pagerduty.com/developer/webhooks-overview "PagerDuty：Webhooks Overview"
[49]: https://support.pagerduty.com/docs/services-and-integrations "PagerDuty：Services and Integrations"
[50]: https://developer.work.weixin.qq.com/document/path/99110 "企业微信开发者中心：消息推送配置说明"
[51]: https://github.com/swe-bench/SWE-bench "SWE-bench 官方 GitHub 仓库"
[52]: https://github.com/sierra-research/tau-bench "τ-bench 官方 GitHub 仓库"
[53]: https://github.com/THUDM/AgentBench "AgentBench 官方 GitHub 仓库"
[54]: https://arxiv.org/abs/2311.12983 "GAIA 论文"
[55]: https://inspect.aisi.org.uk/ "Inspect 官方文档"
[56]: https://github.com/openai/evals "OpenAI Evals 官方 GitHub 仓库"
[57]: https://github.com/xlang-ai/OSWorld "OSWorld 官方 GitHub 仓库"
[58]: https://osworld-v1.xlang.ai/ "OSWorld 官方项目页"
[59]: https://github.com/ethz-spylab/agentdojo "AgentDojo 官方 GitHub 仓库"
[60]: https://developers.openai.com/api/docs/guides/realtime "Getting started with the Realtime API — OpenAI Developers"
[61]: https://github.com/browser-use/browser-use "browser-use/browser-use — GitHub"
[62]: https://github.com/browser-use/benchmark "browser-use/benchmark — GitHub"
[63]: https://proceedings.iclr.cc/paper_files/paper/2026/hash/c6c29e590e3c62e37e6b39cdd6baf2e8-Abstract-Conference.html "ST-WebAgentBench"
[64]: https://openai.com/index/operator-system-card/ "Operator System Card — OpenAI"
[65]: https://github.com/langchain-ai/langgraph/issues/9240 "LangGraph issue #9240"
[66]: https://github.com/langchain-ai/langgraph/issues/4172 "LangGraph issue #4172"
[67]: https://www.langchain.com/blog/runtime-behind-production-deep-agents "LangChain: The runtime behind production deep agents"
[68]: https://github.com/openai/openai-agents-python/issues/2515 "OpenAI Agents SDK issue #2515"
[69]: https://github.com/openai/openai-agents-python/blob/main/docs/tracing.md "OpenAI Agents SDK tracing documentation"
[70]: https://docs.aws.amazon.com/prescriptive-guidance/latest/cloud-design-patterns/transactional-outbox.html "AWS Prescriptive Guidance: Transactional outbox pattern"
[71]: https://docs.temporal.io/durable-execution "Temporal Documentation: What is Durable Execution?"
[72]: https://gateway.envoyproxy.io/v1.8/tasks/traffic/circuit-breaker/ "Envoy Gateway Documentation: Circuit Breakers"
[73]: https://docs.litmuschaos.io/docs/architecture/chaos-fault-flow "LitmusChaos Documentation: Chaos fault flow"
[74]: https://docs.aws.amazon.com/fis/latest/userguide/what-is.html "AWS Fault Injection Service: What is AWS FIS?"
[75]: https://www.usenix.org/conference/osdi12/technical-sessions/presentation/shue "USENIX OSDI 2012: Performance Isolation and Fairness for Multi-Tenant Cloud Storage"
