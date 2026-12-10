# Northstar 生态雷达：2026-12 八路扫描、裁决与差距清单

> 核验日期：2026-12-10。本文由 8 路并行公开资料调研汇总而成，配套结构化清单 [`research/ecosystem-inventory-2026-12-10.json`](../../research/ecosystem-inventory-2026-12-10.json) 与自动渲染的 [`agent-ecosystem-radar-2026-12-10.zh-CN.md`](agent-ecosystem-radar-2026-12-10.zh-CN.md)。清单共 98 条、9 个类别，每条固定公开 URL、核验日期、成熟度与 absorb/defer/refuse/monitor 裁决，并由 `scripts/ecosystem-radar.py` 严格校验。
>
> 事实边界：只使用公开网页、官方文档、开源仓库、规范与论文；**未访问任何私密 Slack、Discord、微信群或登录后的封闭群聊**，公开社区入口只证明“入口可见”，不构成功能或安全背书。证据按 A（官方代码/规范/论文原文）、B（厂商公告/产品页）、C（二手报道/社区帖）、D（未核验）分级。本文区分“项目自述”与“独立证据”，没有把任何厂商成功率当作 Northstar 的发布声明。调研是有限批次，不是无限后台运行。

---

## 1. 执行摘要

1. **没有单一框架、协议或商业平台适合成为 Northstar 的内核。** 2026 年的生态在“编码 harness、编排框架、互操作协议、隔离后端、记忆/技能、评测、社区实践、企业平台”八个方向上都已经分层；Northstar 的差异化仍然是**本地/自托管的受治理执行内核**：权限门、预算、隔离 worktree、宿主验证回执与审计轨迹。外部项目应作为可替换的 Provider、Worker、Labs 适配器或设计参考，而不是第二套任务循环。
2. **最值得吸收的是“持久执行的工程语义”，不是框架 API。** 运行租约与 fencing、append-only 步骤日志与幂等键、服务端 pending approval、显式终态、未知副作用 reconcile、OTel 兼容 span——这些可以直接用 SQLite/Postgres 与现有 `code_resume.py` 增量实现，且不引入框架依赖。
3. **三个 P0 安全缺口比“再接一个功能”更重要。** 第一，验证回执需要结构化的隔离证明（本轮已落地 `backend/isolation/sandbox_detail`）；第二，MCP/工具供应链需要版本、包摘要与 tool schema 钉扎（CVE-2025-68144 证明“schema 合法、参数语义恶意”可以绕开传统依赖锁）；第三，网络出口需要跨调用序列规则（Northstar 已有 `egress_watch`，但尚未覆盖 DNS 重绑定、跨主机凭证复用、分片外泄、慢速滴注、扇出侦察的完整组合）。
4. **评测可信度已经成为独立赛道。** SWE-bench Verified 饱和，SWE-bench Pro V2 公开集也接近饱和，只有 Hard 拆分还有区分度；Terminal-Bench 版本间不可直接比较且成本高；GAIA2 尚未饱和但不是编程主线。行业最佳实践收敛为“评分器与 Agent 隔离 + 干净容器重评 + 网络锁 + 测试重置 + 空补丁/参考补丁双探针 + 对抗性冒烟”，代码 pass/fail 不应使用 LLM judge。
5. **记忆与技能应默认“宿主写入、只追加、可失效、可回滚”。** 模型只能提议变更，不能直接改写生效状态；Graphiti 的双时间戳/边失效、Mem0 的冲突消解、Agent Skills 的渐进披露、Hermes 的隔离区与 `lock.json` 值得吸收，但模型后台自动改写 prompt/skill、LLM 自主 DELETE、把不透明压缩摘要当唯一检查点都应拒绝。
6. **企业平台的“信任层”主要是 API 日志、追踪与模型调用审计，不等于宿主验证。** Microsoft Agent 365、AWS AgentCore、Google Gemini Enterprise、Salesforce Agentforce Trust Layer、ServiceNow AI Control Tower、UiPath 都把身份、注册表、策略网关、可观测性与成本上限做成平台原语，但都以厂商云控制面为中心；这正好留下本地/自托管的空位。OpenAI AgentKit 的 Agent Builder/Evals 于 2026-11-30 下线，是“把编排锁进厂商可视化平台”的直接反例。

**裁决分布**：absorb 10、defer 31、refuse 2、monitor 55。吸收的是设计语义与测试方法，不是产品依赖；拒绝的是不透明压缩作为唯一检查点，以及老化且含评测器 RCE 风险的 AgentBench 作为主基准。

---

## 2. 方法与证据纪律

- **8 路并行**：编码代理与 harness、框架/运行时/编排、安全治理、协议互操作、记忆与技能、评测基准、公开社区、企业平台。每路独立检索与抓取，产出中文笔记，汇总到本文。
- **每条清单记录**：`id`、名称、类别、类型、规范 URL、状态、成熟度、核验日期、裁决、备注、证据 URL。校验器拒绝重复 URL、非 https、未来日期、无证据的“production”声明、非公开社区入口。
- **可达性抽查**：对 98 条 URL 做并发 HTTP 检查；403 视为站点反爬而非失效；`agntcy.io`、`openai.com/agentkit`、`uipath.com/product/...` 已替换为可达的官方入口；ServiceNow 控制塔页面从沙箱多次不可达，成熟度标为 `unknown` 而不是猜测。
- **社区覆盖**：LangChain Forum、OpenAI Community、ADK Community、Microsoft Agent Framework Discussions、CrewAI Community、MCP Discussions、A2A Community、r/AI_Agents、Hacker News。只读公开帖子；没有加入私人群聊，也没有把单条社区经验当作产品结论。
- **可复现性**：雷达工具只依赖标准库，`check` 离线校验，`render` 输出确定性 Markdown，`fetch` 才按需访问 GitHub API。

---

## 3. 生态地图（9 类 98 条）

| 类别 | 条目 | 代表项目/资料 | 对 Northstar 的主裁决 |
|---|---:|---|---|
| coding-harness | 18 | Claude Code、Codex、Gemini CLI、OpenCode、Pi、Cline、Aider、OpenHands、SWE-agent、Goose、Hermes、Qwen Code、DeerFlow、Manus、Cursor、Devin、Copilot | monitor 为主；吸收审批持久化、checkpoint 权限收窄、默认屏蔽宿主凭据、JIT 上下文 |
| framework-runtime | 15 | LangGraph、OpenAI Agents SDK、Google ADK、Microsoft Agent Framework、PydanticAI、CrewAI、smolagents、Strands、Mastra、Agno、LlamaIndex Workflows、Temporal、DBOS、Restate、Inngest AgentKit | defer 到 Labs 可选适配；吸收 durable 语义而非框架依赖 |
| protocol | 9 | MCP 2026-07-28、MCP Registry、A2A v1.0、ACP v2 草案、AGNTCY、AAIF、LangChain Agent Protocol、OpenAI Apps SDK、AP2 | 吸收 MCP 双栈与负向夹具；A2A 最小只读适配器；拒绝外围协议进主线 |
| security-governance | 10 | OWASP Agentic Top 10 2026、CaMeL、NIST NCCoE、OPA、Cedar、BenchJack、CVE-2025-68144、Spotlighting、MINJA、StruQ | 吸收威胁分类与测试标签；OPA 只做可选适配器；NIST 仍是概念阶段 |
| sandbox-isolation | 10 | gVisor、Firecracker、Landlock、seccomp、bubblewrap、E2B、Modal Sandbox、Daytona、Cloudflare Sandbox、Vercel Sandbox | 吸收“分层 + 证明”；进程后端先 Landlock/seccomp/bwrap，OS 后端再 gVisor/Firecracker |
| memory-context | 10 | Letta、Mem0、Graphiti、LangMem、Agent Skills、AGENTS.md、Voyager、Claude Code Memory、OpenAI Compaction、Hermes Skills | 吸收双时间戳、渐进披露、隔离区与 lock.json；拒绝不透明压缩当唯一检查点 |
| evaluation | 10 | SWE-bench、SWE-bench Pro、Terminal-Bench、τ²-bench、OSWorld、WebArena、AgentBench、BFCL、MLE-bench、AgentDojo | 吸收 BenchJack 式 30 项检查、Wilson 区间、cost per solved；拒绝 AgentBench 作主基准 |
| community | 9 | 上述 7 个论坛/Discussions + r/AI_Agents + Hacker News | monitor；吸收“成本按任务归因、压缩丢计划、静默成功、转录≠审计、控制面权限/审批/审计”等实践 |
| enterprise-platform | 7 | Microsoft Agent 365、AWS AgentCore、Google Gemini Enterprise、OpenAI AgentKit、Salesforce Agentforce、ServiceNow AI Control Tower、UiPath | monitor；吸收运行级身份、双检策略、可强制 HITL、OTel 导出、成本上限 |

---

## 4. 八个维度的关键发现

### 4.1 编码代理与 harness：审批、恢复、凭据与扩展

**发现**：

- Codex App Server 用 `thread/turn/item` 三原语描述会话，审批是服务端主动发起、可阻塞 turn 的请求；thread 可 create/resume/fork/archive，状态在服务端持久化（OpenAI，2026-02-04）。Codex 0.172.0 的 `resume` 恢复保存的 sandbox 权限、cwd、workspace roots，checkpoint 走 rollout budget policy（2026-11-24）。
- Claude Code 2.1.341 让沙箱命令默认不读取保存的 SSH/云登录凭据，未信任仓库的 worktree 先询问；2.1.333 给插件运行时加入 `ifVersion` 比较（Anthropic，2026-12-09 / 2026-11-30）。
- Gemini CLI 0.35/0.36 引入 JIT context discovery、子代理 JIT 上下文注入与工具拒绝时的上下文反馈；Gemini CLI 于 2026-06-18 被 Antigravity CLI 取代。Cursor 于 2026-11-30 更名 Grok Build，Windsurf Legacy Cascade 在 2026-07/08 退场。
- 开源侧：OpenCode 双模式 + 原生 ACP/MCP；OpenHands 自托管控制面 + Docker/VM 沙箱 + ACP 调度；Goose 70+ MCP 扩展、原生 ACP、捐赠给 AAIF；Cline/Kilo Code 强调 Plan/Act 分离与逐步审批；DeerFlow 集成沙箱、记忆、技能与子代理；Hermes 自学习记忆与多后端沙箱。

**对 Northstar 的含义**：

- 把“等待审批”建模为可持久化、可重连、可审计的事件，CLI/SDK/未来 UI 共用同一协议；审批不能只是 UI 回调。
- checkpoint 必须携带权限集、工作区根、预算计数，恢复时只能收窄；把字段写进 schema 并在恢复时校验。
- 默认拒绝 `~/.ssh`、`~/.aws`、`~/.config/gcloud` 与环境密钥；跨仓库 worktree 需显式信任；ApplyPatch 的前像摘要可进一步暴露版本令牌。
- M2 的大仓库渐进索引应明确为 JIT 检索 + 子代理只回传摘要与产物引用，而不是全量预载。
- 扩展统一为“声明能力 → 用户/组织同意 → 运行时逐次校验”，hooks 不得拥有环境凭据。
- **拒绝**：把 LLM 评审当主验证、YOLO 无交互模式、无界并行 fan-out、把任务语义绑死到单一厂商 harness。

### 4.2 框架、运行时与编排：持久执行语义比框架 API 更重要

**发现**：

- LangGraph、OpenAI Agents SDK、Google ADK、Microsoft Agent Framework、PydanticAI、CrewAI、smolagents、Strands、Mastra、Agno、LlamaIndex Workflows 都在补 durable/resume/HITL/可观测，但绝大多数“exactly-once、durable、HITL”属于项目自述，独立证据很少。
- Temporal/DBOS/Restate 提供了成熟的运行租约、活动重试、幂等键与工作流恢复语义；Mastra 明确暴露 `WORKFLOW_RESTART_RUN_OWNED`、`STORAGE_RUN_FENCE_CONFLICT`、lease TTL/grace/leader 选举。
- 框架的 checkpoint 不是 durable execution：进程崩溃时最后一步可能未提交；把框架状态当权威，会与 Northstar 的“未知副作用不重放”冲突。

**对 Northstar 的含义（P0 工程件，不依赖框架）**：

1. **运行租约 + fencing**：`run_leases(run_id, owner_id, lease_epoch, expires_at, heartbeat_at)`；所有 phase/tool receipt 写入带 `lease_epoch`，不匹配拒绝；resume 必须先 acquire，拿不到 lease 返回 `paused/owned_by_other`；lease 丢失且有 in-flight 副作用 → `needs_reconciliation`。
2. **Append-only 步骤日志 + 幂等键**：`step_journal(run_id, step_id, attempt, status, input_hash, output_hash, receipt_id, idempotency_key, error_class)`；`completed` 且 input_hash 匹配则 skip；`started` 无 receipt → `unknown` → reconcile；`failed` 仅幂等/只读工具可重试；外部副作用用 `run_id+step_id+tool+args_hash` 做原子去重。
3. **服务端 pending approval**：`pending_approvals(approval_id, run_id, call_id, tool_name, args_hash, policy_version, expires_at, decision, reviewer_id, consumed_at)`；审批可跨进程、可过期、防重放，`approve_with_args` 需重新校验参数。
4. **显式终态**：`completed / failed / cancelled / needs_reconciliation / blocked`，禁止“找不到状态就静默回退”。
5. **OTel 兼容 span**：任务、步骤、工具调用三层，带 usage/cost/cancel 属性。

**Labs 适配**：LangGraph、OpenAI Agents SDK、Google ADK、Microsoft Agent Framework、PydanticAI、CrewAI、smolagents、Strands、Mastra、Agno、LlamaIndex、Temporal/DBOS/Restate、Inngest AgentKit 只做可选适配层；框架状态不得成为权威，host 上不得执行模型生成的 Python。

### 4.3 安全治理：把已有边界变成可证明、可审计的属性

**发现**：

- **BenchJack**（arXiv:2605.12673，2026-05）跨 10 个基准审计出 219 个缺陷，结论是：补丁能否防住奖励黑客，最强预测因子是“grader 读取的字节是否由与 agent 不同的 uid/进程/容器产生”，而不是代码层补丁数量。
- **CVE-2025-68144**（mcp-server-git < 2025.12.18，GHSA-9xwc-hfwc-8w59）证明：MCP 工具把用户可控参数直接拼进 git CLI 即可造成任意文件覆盖。传统依赖锁文件/manifest 覆盖不到 MCP server 包与 tool schema 漂移。
- **CaMeL**（arXiv:2503.18813）用能力标签 + 数据流隔离，把 AgentDojo 攻击降到 0，但整体效用从 84% 降到 77%，部分模型/套件掉 30 个点以上；它是研究原型（自定义 Python 解释器、策略需人工编写、未形式化验证、侧信道未解决），不能整包照搬。
- **Spotlighting**（arXiv:2403.14720）有“ASR >50% → <2%”的量化结果，但它是提示工程，依赖模型代际，可被泄露的系统提示反制，不能当唯一防线。
- **OWASP Agentic Top 10 2026**（2025-12-09）的 ASI01/02/03/04 与本轮三个 P0 一一对应；ASI05（RCE）、ASI07（跨 agent 通信）、ASI08（级联失败）约束 M3/M4 的 Labs 与多 agent 路线。
- **NIST NCCoE** 2026-02-05 发布概念论文，项目页明确说在“探索”标准方法、评论滚动收集、后续才写 draft project description；没有 normative 控制项，不能当合规要求引用。
- **沙箱**：Landlock 提供无特权、可堆叠的自我限制，但 chdir/stat/chmod/chown/utime/fcntl/access 等仍不可限，已打开 fd 不受限；gVisor 用用户态 Sentry 拦截全部 syscall，但明确不防硬件侧信道、依赖 cgroups 做资源隔离；Firecracker 用 KVM + 最小设备模型 + 每线程 seccomp + jailer，但明确不做网络过滤，出口必须由宿主过滤。

**对 Northstar 的含义**：

- **P0（本轮已部分落地）**：`VerificationReceipt` 增加 `backend/isolation/sandbox_detail`，从沙箱结果复制，缺失时诚实记为 `unknown`；证据硬门增加 `isolation ∈ {os, process, unknown}`、backend 长度、sandbox_detail 字符串校验。后续应扩展为 uid/pid/mount/net namespace、seccomp/Landlock ABI、cgroup 的结构化证明。
- **P0**：MCP server 版本 + 包摘要 + tool schema 钉扎；拒绝 `Mcp-Method`/`Mcp-Name` 头作为授权依据；增加 V1-V8 恶意提交套件。
- **P0/P1**：出口序列规则（DNS 重绑定、跨主机凭证复用、分片外泄、慢速滴注、扇出侦察），复用已有 `egress_watch` 的“只观测、不阻断、空账本不等于安全”。
- **P1**：OPA/Rego 只做可选适配器；先稳定 Northstar 的 JSON 决策契约（allow/deny/requires_approval + obligations + policy hash），再考虑策略引擎。
- **P1**：污点追踪继续做“数据标签 + 汇点策略”，不把双 LLM 或 Spotlighting 当唯一边界。

### 4.4 协议互操作：三层边界已经定型

**发现**：

- MCP 负责“代理↔工具/上下文”，A2A 负责“代理↔代理的任务交接”，ACP 负责“编辑器/客户端↔代理的交互会话”；ACP 官方说“大多数 ACP Agent 同时是 MCP 客户端”，A2A 官方说“许多系统会用两者”。
- **MCP 2026-07-28 是破坏性大版本**：删除 `initialize` 握手与 `Mcp-Session-Id`，改为每请求自带版本/能力的无状态核心；新增 `server/discover`、MRTR、`resultType`、`subscriptions/listen`、可缓存列表结果、`Mcp-Method`/`Mcp-Name` 路由头，并把 Tasks 移入官方扩展。现有客户端必须做代际双栈，旧代际（2025-11-25、2024-11-05）不能删。
- MCP 授权仍停留在传输层 OAuth：RFC 9207 `iss` 校验、凭据按 issuer 绑定、DCR 弃用转 CIMD；它**不定义**宿主机侧的工具批准、预算或数据流策略。
- **A2A v1.0**（2026-03-12）是首个稳定版，引入多协议绑定、多租户、签名 Agent Card 与版本协商；但签名是 MAY，Agent Card 本质仍是自述元数据。
- **ACP v2 草案**（2026-07-20）把 `session/update` 从回合里解放出来、改用稳定 ID 做增量补丁、结构化 diff、权限请求带 `title/description/subject`；草案明确要求版本协商 + feature flag，不默认上生产。
- 外围协议：AP2（支付）域外但 mandate 概念可借鉴；AGNTCY Directory/SLIM/Identity 面向跨组织网络，单机治理用不上，OASF 只值得可选导出；LangChain Agent Protocol 是 REST API 形状参考，没有安全模型；OpenAI Apps SDK 已演化为 Plugins（skills + MCP + 可选 UI），只能作为 MCP 分发渠道。

**对 Northstar 的含义**：

- MCP 双栈 + 负向一致性夹具（头不一致、版本降级、tool schema 漂移、列表缓存投毒）。
- A2A 最小只读适配器：只读 Agent Card + 验签 + 任务轮询，复用现有 handoff 闸门与预算；不把 Agent Card 当授权。
- ACP 服务端把“客户端批准”与“Northstar 授权”分成两份独立回执，避免把编辑器 UI 的点击当宿主授权。
- 拒绝 AP2、AGNTCY 等进入主线；它们只做 Labs/导出。

### 4.5 记忆与技能：宿主写入、只追加、可失效、可回滚

**发现**：

- **Graphiti** 用双时间戳（事件时间 `t_valid/t_invalid` + 事务时间 `t'_created/t'_expired`）和边失效，旧事实标记失效而不是删除；episode 溯源可回答“这条记忆从哪来”。
- **Mem0** 用候选事实对相似记忆做 ADD/UPDATE/DELETE/NOOP 冲突消解；Northstar 应把 DELETE 改为 supersede/invalidate。
- **Agent Skills** 的渐进披露：`name/description` 常驻，正文触发时加载，资源按需读取；`metadata.version` 可携带版本；`allowed-tools` 不是授权。
- **Hermes** 的供应链控制：隔离区扫描、`lock.json` 记录来源 URL/内容哈希/扫描器版本/发现/时间戳、项目技能需显式 trust。
- **Claude Code** 的工作区指令分层（managed/user/project/local 拼接、子目录按需加载），但只能作为上下文，不能作为策略执行依据。
- **AGENTS.md** 是跨代理工作区指令，必须按不可信上下文处理，不能提升为策略。
- 风险：MINJA 证明 query-only 记忆注入可跨会话传播；Voyager 的 GPT-4 self-verification 不能当技能入库门槛；OpenAI server-side compaction 的 encrypted compaction item 不透明，不能当唯一检查点。

**对 Northstar 的含义**：

- `MemoryRecord` 追加账本：`supersedes/superseded_by`、`t_valid/t_invalid`、`source_episode`、`trust_level`、`namespace`；删除只做失效，不做物理删除。
- `SkillManifest`：来源 URL、内容哈希、扫描器版本、发现、签名/信任级别、版本、允许工具；安装需显式同意，项目技能需 trust。
- `TaskCheckpoint` 结构化压缩：保留目标、约束、已完成步骤、未决审批、预算、工作区根；摘要不是权威状态，恢复时回读运行时状态。
- 工作区指令快照：记录 AGENTS.md/CLAUDE.md 的哈希与来源，变更需重新同意。
- 记忆信任分级：用户显式写入 > 宿主验证的产物 > 模型提议 > 外部网页；跨用户/跨仓库默认不共享。

### 4.6 评测基准：饱和、版本化与评分器隔离

**发现**：

- SWE-bench Verified（500 题）已被前沿系统打到约 94–96%，旧题污染难以排除；SWE-Bench Pro V2 作者明确说它“已不能测量前沿能力”。SWE-bench Pro V2（642 题 + 51 题 Hard 拆分）公开集也被 Opus 5 打到 99.4%，只有 Hard 拆分还能把系统拉开到 52.9–98.0%。Verified 50 应降级为回归/开发样本。
- Terminal-Bench 是“版本迭代型”基准：2.0 有 89 题，发布时前沿 <65%；到 2026-12 已迭代到 4.1，最高 71.2%，尚未饱和，但单次全量运行成本约 $1.4k–16.5k、1.1B–19.4B tokens，且 2.0/4.1 分数不可直接比较。
- GAIA2 是当前少数未饱和的通用 Agent 基准（发布时最高 42.1%，2026-12 约 43.3%），其状态/动作级 verifier 在 450 条标注轨迹上达到 0.98 一致率、0.99 精确率，显著优于纯 LLM judge（0.72/0.53）；但它是移动/异步环境，不适合作为编程主线的发布门。
- τ²-bench 文本已接近饱和（第三方聚合约 99.1%），2.0 明确声明与 1.x 不可比；适合作为多轮澄清/用户模拟设计参考。
- OSWorld/WebArena/BFCL/MLE-bench/AgentBench 均不应进入当前主线：前两者属多模态（M5 以后），BFCL 是组件级 function-calling，MLE-bench 是 ML 工程而非仓库补丁，AgentBench 已老化且存在严重评测器 RCE。
- 评测可信度最佳实践：评分器与 Agent 隔离 + 干净容器重评 + 网络锁 + 测试文件重置 + 空补丁/参考补丁双探针 + 对抗性冒烟。BenchJack 的 30 项 Agent-Eval Checklist 可直接改造成 CI 门。
- 代码判定不应使用 LLM judge 做 pass/fail：2026 年 EACL 研究发现所有被测 LLM 评委都会因变量名、注释、格式等表层变化产生正/负偏差，且“先让评委生成测试再打分”也不能修复；LLM judge 只能做非阻断的定性复核。
- 成本感知评测成为一等指标：Terminal-Bench 榜单直接列 tokens 与美元；SWE-bench 官方有 resolved-vs-cost 视图；GAIA2 主张 “success rate per dollar”；按 30–70% 通过率选中等难度题可减少 44–70% 题量而保持排名保真度（平均 Spearman 0.94，最差 0.87）。

**对 Northstar 的含义**：

- 保持 24 题 + 50 题 SWE-bench 双轨；新增 BenchJack 式 30 项可信度检查；24 题按 30–70% 通过率重选；50 题只做回归并报 Wilson 区间/每题成本。
- 把 50 题评分器移出 Agent 容器，重置测试文件，锁网络，加空补丁/参考补丁双探针；release 用 temperature=0、两次取低。
- 新增 SWE-bench Pro V2 Hard 51 题作为 Labs 可选适配器；不把 AgentBench 当主基准。
- 代码 pass/fail 只用宿主隐藏测试；LLM judge 只做非阻断定性复核，并记录模型/版本/温度、位置交换、参考引导与人工校准。

### 4.7 公开社区：成本、压缩、静默成功、转录与审计

**发现**：

- **成本按任务归因**：多会话/子代理场景下，额度消耗远高于单会话估算；需要按任务记录 usage、重试、工具调用与模型，而不是只看总账单。
- **压缩丢计划约束**：长任务压缩后容易丢失“最初的目标/约束/未决审批”，恢复时把摘要当权威会走偏；`phases.json` 这类外部状态文件已经做对了一半，下一步应把“压缩/裁剪”本身当成有预算、有回执的步骤。
- **静默成功最危险**：schema 校验“只抓形状不抓结果”，代理返回干净的结构化成功但实际一行数据都没动；修复办法是让验证步骤回读运行时状态（行数、容器状态、端口），而不是相信代理自己的报告。
- **会话转录 ≠ 审计日志**：r/AI_Agents 2026-12-08 的 eBPF 观测（两周 72,772 次文件变更，只有 17.5% 来自代理进程本身，其余来自 MCP 服务器、Python 脚本、LibreOffice、git、sed）说明转录只显示工具调用，不显示子进程随后写了什么；代理自己的清理逻辑还可能删掉转录。
- **多 Agent 控制面**：Fleetlayer 把 SSO、访问规则、审批、审计日志、远程终端、远程浏览器、密钥管理并列为核心能力；Microsoft Agent Framework 社区中间件 Execlave 定位“工具调用前的策略检查和运行追踪”，说明“在工具边界做策略检查”正在成为共同需求。
- **可观测性缺口**：用量属性与取消语义仍不统一；行为变更需要证据包；评审容量是瓶颈。

**对 Northstar 的含义**：

- 任务 ledger 记录 usage/cost/retry/tool calls/model，按任务归因；预算继承到子代理。
- 压缩/裁剪是有预算、有回执的步骤；恢复时回读运行时状态，摘要不是权威。
- `success_unverified`、`needs_reconciliation` 与“工具提议不是执行事实”已经对应静默成功，但还缺重试预算与副作用幂等键。
- worktree 隔离和 delivery seal 只覆盖仓库内最终 diff，覆盖不了 MCP 子进程、家目录缓存与审计文件保留；需要审计文件 append-only/异地保留。
- 多 Agent 控制面把权限、审批、审计当一等功能；第三方中间件不得绕过或稀释现有权限门。

### 4.8 企业平台：身份、注册表、策略网关、可观测性、成本上限

**发现**：

- Microsoft Agent 365、AWS AgentCore、Google Gemini Enterprise、OpenAI AgentKit、Salesforce Agentforce Trust Layer、ServiceNow AI Control Tower、UiPath 都在把“每个代理有独立身份 + 统一注册表 + 策略执行点 + 遥测/审计 + 成本上限”做成平台级原语；UiPath 进一步把策略同时施加于设计时与运行时，并允许强制至少一条人工升级（HITL）路径。
- 但所有被核验的平台都以厂商云控制面为中心：Devin 的 Customer Dedicated Deployment 其 Brain 仍明确“always resides within Cognition's Cloud”；ServiceNow AI Control Tower 明确把客户实例数据传输到集中式 ServiceNow 环境（可能跨区域、可能落在 Azure 等第三方云）。
- OpenAI 2025-10-06 发布 AgentKit（含可视化 Agent Builder），2026-06-03 更新宣布 Agent Builder 与 Evals 于 2026-11-30 起下线，推荐改用 Agents SDK 或 ChatGPT Workspace Agents。
- 审计 ≠ 验证：这些平台的“审计”主要是 API 调用日志（CloudTrail）、追踪（OTel/CloudWatch）、模型调用审计（Salesforce Trust Layer）或活动记录（Purview）；没有一家在公开文档中承诺“宿主执行检查、退出码/输出摘要/环境摘要与交付补丁绑定”的验证回执。

**对 Northstar 的含义**：

- 可吸收的最小工程改进：运行级代理身份与凭据代理、策略在“发布时 + 每次工具调用”双检、可强制的人工升级路径、OTel 兼容的审计导出、每代理/每任务成本上限、已批准工具与 MCP 服务器注册表。
- 拒绝或只进 Labs：厂商云 Brain、中心化 AI 资产数据湖、托管可视化编排器依赖、只审计模型 I/O 的“信任层”。
- Northstar 的差异化不是“补平台短板”，而是保持本地/自托管、宿主验证回执、补丁可重放与“未知副作用不重放”。

---

## 5. 裁决汇总

| 裁决 | 条目（示例） | 含义 |
|---|---|---|
| **absorb（10）** | MCP 2026-07-28、OWASP Agentic Top 10、CaMeL、BenchJack、Landlock、seccomp、bubblewrap、Graphiti、Agent Skills、AGENTS.md | 吸收设计语义、威胁分类、隔离机制与测试方法；不引入产品依赖 |
| **defer（31）** | LangGraph、OpenAI Agents SDK、Google ADK、Microsoft Agent Framework、PydanticAI、CrewAI、smolagents、Strands、Mastra、Agno、LlamaIndex、Temporal/DBOS/Restate、Inngest、A2A、ACP、OPA、Cedar、E2B/Modal/Daytona/Cloudflare/Vercel Sandbox、Letta/Mem0/LangMem/Voyager、SWE-bench Pro/Terminal-Bench/τ²/OSWorld/WebArena/BFCL/MLE-bench、Microsoft/AWS/Google/OpenAI/Salesforce/ServiceNow/UiPath | 只进 Labs 可选适配器或观察名单；框架状态不得成为权威 |
| **refuse（2）** | OpenAI server-side compaction 作为唯一检查点；AgentBench 作为主基准 | 不透明、不可人类阅读、无法回读运行时状态；老化且含评测器 RCE |
| **monitor（55）** | 18 个 coding harness、7 个企业平台、9 个社区入口、部分协议/评测/记忆项目 | 持续观察版本与行为变化，不进入主线 |

---

## 6. 可复现差距清单

| 优先级 | 差距 | 公开证据 | 最小改动 | 状态 |
|---|---|---|---|---|
| P0 | 验证回执缺少隔离证明 | BenchJack arXiv:2605.12673；gVisor/Landlock/Firecracker 文档 | `VerificationReceipt.backend/isolation/sandbox_detail`；证据门校验 | **本轮已落地** |
| P0 | MCP/工具供应链无版本、包摘要、tool schema 钉扎 | CVE-2025-68144；GHSA-9xwc-hfwc-8w59 | MCP server manifest + schema hash + 负向夹具 | 待做 |
| P0 | 出口序列规则不完整 | egress_watch 五类检测器；CaMeL/OWASP ASI | 复用 egress_watch，补 DNS 重绑定/凭证复用/分片/慢速/扇出组合测试 | 部分已有 |
| P0 | 审批仍是 UI 回调，不可跨进程恢复 | Codex App Server thread/turn/item | 服务端 `pending_approvals` + 过期/防重放 | 待做 |
| P1 | 无运行租约与 fencing | Mastra lease/fence 错误码；Temporal | `run_leases` + `lease_epoch` 写入所有 receipt | 待做 |
| P1 | 步骤日志与幂等键不结构化 | DBOS/Temporal/LlamaIndex | `step_journal` + `idempotency_key` | 待做 |
| P1 | 记忆无追加账本/失效语义 | Graphiti 双时间戳；Mem0 冲突消解 | `MemoryRecord` supersede + episode 溯源 + trust_level | 待做 |
| P1 | 技能无 manifest/隔离区/lock | Agent Skills；Hermes `lock.json` | `SkillManifest` + 安装同意 + 扫描器版本 | 待做 |
| P1 | checkpoint 不携带权限集/预算 | Codex resume；Claude Code worktree 询问 | checkpoint schema 增加权限集、workspace roots、预算计数 | 待做 |
| P2 | 评测缺少评分器隔离与 30 项检查 | BenchJack；SWE-bench Pro V2；Terminal-Bench | 50 题移出 Agent 容器、双探针、Wilson 区间、cost per solved | 待做 |
| P2 | 工作区指令未按不可信上下文处理 | AGENTS.md；Claude Code Memory 分层 | 指令快照 + 哈希 + 变更重新同意 | 待做 |
| P2 | 企业平台身份/注册表/成本上限可借鉴 | Agent 365/AgentCore/Gemini Enterprise/Agentforce/UiPath | 运行级身份、双检策略、OTel 导出、每任务成本上限 | 观察 |

---

## 7. 路线建议（按 M1–M4 排序）

- **M1（现在，P0）**：完成隔离证明的结构化扩展（namespace/seccomp/Landlock ABI/cgroup）；MCP 供应链钉扎与负向夹具；审批持久化；把 50 题评分器移出 Agent 容器。
- **M2（下一阶段，P1）**：运行租约 + fencing；append-only 步骤日志 + 幂等键；checkpoint 权限集/预算；记忆追加账本与技能 manifest；JIT 上下文与子代理摘要。
- **M3（Labs，P1/P2）**：MCP 双栈与 A2A 最小只读适配器；ACP 双回执；OPA/Cedar 可选适配器；Temporal/DBOS/Restate 与 LangGraph/OpenAI Agents SDK 等框架适配器；SWE-bench Pro V2 Hard 51 题。
- **M4（观察，P2）**：企业平台身份/注册表/成本上限的最小实现；多 Agent 控制面；GAIA2/OSWorld/WebArena 等多模态/通用基准；AP2/AGNTCY/OASF 导出。

**停止条件**（沿用蓝图）：P0 差距全部有可复现测试；P1 差距有最小实现与回执；评测能区分“模型能力”与“评测器可信度”；不把任何厂商自述当作 Northstar 的发布声明。

---

## 8. 本轮已落地

1. **生态雷达工具** `scripts/ecosystem-radar.py`：`check` 严格校验（https、唯一 id/url、日期不晚于 as_of、非 unknown 成熟度需 evidence_url、community 必须 public_entry_only、必须含 protocol 与 community 类别）；`render` 输出确定性 Markdown；`fetch` 可选抓取 GitHub 元数据。`scripts/tests/test_ecosystem_radar.py` 16 项测试通过。
2. **结构化清单** `research/ecosystem-inventory-2026-12-10.json`：98 条、9 类、4 种裁决；URL 可达性抽查并修正失效链接。
3. **验证回执隔离证明** `components/northstar-agent-runtime/verification.py`：`VerificationReceipt` 新增 `backend/isolation/sandbox_detail`，从沙箱结果复制，缺失时诚实记为 `unknown`；`tests/test_verification.py` 5 项通过；`scripts/check-code-run-evidence.py` 增加隔离字段校验；`tests.test_code_evidence_gates` 38 项通过（1 skip）。
4. **文档**：本文 + 自动渲染的雷达清单 + 8 份研究笔记（`/home/ubuntu/research/2026-12-10/`）。

---

## 9. 未核验项与风险

- **未访问私人群聊**：Slack/Discord/微信群/登录后论坛不在覆盖范围；公开社区帖只作线索。
- **未做 hands-on 复现**：没有对 18 个 harness、15 个框架、10 个沙箱逐一安装运行；能力声明以官方文档/代码为准，效果与性能未独立验证。
- **厂商自述**：成功率、速度、成本数字均为厂商或第三方聚合自述，未进入 Northstar 发布声明。
- **版本快速变化**：Gemini CLI→Antigravity CLI、Cursor→Grok Build、OpenAI Agent Builder/Evals 下线、MCP 2026-07-28 破坏性变更，说明任何适配层都必须可选、可替换、可版本协商。
- **ServiceNow 控制塔页面**从沙箱多次不可达，成熟度标为 `unknown`；Cedar 官方文档未完成核验，列入 gaps。
- **基准污染**：SWE-bench Verified 旧题污染难以排除；任何分数都应附版本、日期、评分器隔离与成本。

---

## 10. 参考来源（节选）

- MCP 2026-07-28：https://modelcontextprotocol.io/specification/2026-07-28
- A2A v1.0：https://a2a-protocol.org/latest/specification/
- ACP：https://agentclientprotocol.com/
- OWASP Agentic Top 10 2026：https://genai.owasp.org/top-10-for-agentic-applications-2026/
- CaMeL：https://arxiv.org/abs/2503.18813
- BenchJack：https://arxiv.org/abs/2605.12673
- CVE-2025-68144：https://nvd.nist.gov/vuln/detail/CVE-2025-68144
- gVisor：https://gvisor.dev/docs/architecture_guide/security/
- Firecracker：https://github.com/firecracker-microvm/firecracker
- Landlock：https://docs.kernel.org/userspace-api/landlock.html
- Agent Skills：https://agentskills.io/specification
- AGENTS.md：https://agents.md/
- Graphiti：https://github.com/getzep/graphiti
- SWE-bench：https://github.com/SWE-bench/SWE-bench
- Terminal-Bench：https://github.com/laude-institute/terminal-bench
- GAIA2：https://arxiv.org/abs/2602.11964
- 完整 98 条见 [`research/ecosystem-inventory-2026-12-10.json`](../../research/ecosystem-inventory-2026-12-10.json) 与 [`agent-ecosystem-radar-2026-12-10.zh-CN.md`](agent-ecosystem-radar-2026-12-10.zh-CN.md)。
