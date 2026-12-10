# Northstar 生态雷达（自动渲染）

> 清单版本：`northstar.ecosystem-inventory.v1`｜核验基准日：2026-12-10
> 本页由 `scripts/ecosystem-radar.py render` 从结构化清单生成，请勿手工编辑；修改清单后重新渲染。
> 条目只证明“公开入口存在且在某日被核验”，不证明项目安全、生产就绪或社区观点。

## 汇总

- 条目总数：98
- 按类别：coding-harness 18，framework-runtime 15，protocol 9，security-governance 10，sandbox-isolation 10，memory-context 10，evaluation 10，community 9，enterprise-platform 7
- 按裁决：absorb 10，defer 31，refuse 2，monitor 55
- 按成熟度：production 53，preview 16，research 18，unknown 11

## coding-harness

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Aider | repo | active | production | monitor | 2026-12-10 | [Aider](https://github.com/Aider-AI/aider) / [证据](https://github.com/Aider-AI/aider/releases) | 经典终端结对编程；repo map 与编辑格式是早期参考。 |
| Google Antigravity | site | active | production | monitor | 2026-12-10 | [Google Antigravity](https://antigravity.google) / [证据](https://antigravity.google/docs) | 平台型 IDE/CLI/SDK，多模型；未见公开的权限门基准。 |
| Anthropic Claude Code | docs | active | production | monitor | 2026-12-10 | [Anthropic Claude Code](https://code.claude.com/docs/en/overview) / [证据](https://code.claude.com/docs/en/changelog) | 官方文档与 changelog 显示 hooks、子代理、沙箱与 compaction 已产品化。 |
| Cline | repo | active | production | monitor | 2026-12-10 | [Cline](https://github.com/cline/cline) / [证据](https://github.com/cline/cline/releases) | CLI 2.0 与并行代理；issue #15783 暴露压缩成本问题。 |
| OpenAI Codex CLI | repo | active | production | monitor | 2026-12-10 | [OpenAI Codex CLI](https://github.com/openai/codex) / [证据](https://learn.chatgpt.com/docs/changelog?type=codex-cli) | App Server JSON-RPC、thread/turn/item 与可阻塞审批是主要架构参考。 |
| GitHub Copilot | site | active | production | monitor | 2026-12-10 | [GitHub Copilot](https://github.com/features/copilot) / [证据](https://docs.github.com/en/copilot) | IDE/云端/CLI 多面；分层审批与 agent attribution 可参考。 |
| Cursor | site | active | production | monitor | 2026-12-10 | [Cursor](https://cursor.com) / [证据](https://cursor.com/docs) | IDE+CLI+Cloud Agents；权限三模式与 hooks 事件较多。 |
| DeerFlow | repo | active | preview | monitor | 2026-12-10 | [DeerFlow](https://github.com/bytedance/deer-flow) / [证据](https://github.com/bytedance/deer-flow/releases) | 研究型多步代理；其编排思路只作 Labs 参考。 |
| Devin | site | active | production | monitor | 2026-12-10 | [Devin](https://devin.ai) / [证据](https://docs.devin.ai) | 云端代理；plan-first 与 approval cards 是产品化参考。 |
| Google Gemini CLI | repo | active | production | monitor | 2026-12-10 | [Google Gemini CLI](https://github.com/google-gemini/gemini-cli) / [证据](https://github.com/google-gemini/gemini-cli/releases) | 2026-06 起并入 Antigravity CLI；JIT 上下文与扩展同意模型值得参考。 |
| Goose | repo | active | production | defer | 2026-12-10 | [Goose](https://github.com/aaif-goose/goose) / [证据](https://github.com/aaif-goose/goose/releases) | ACP 接入面与审批组合；不应把其运行时移入依赖图。 |
| Hermes Agent | repo | active | preview | defer | 2026-12-10 | [Hermes Agent](https://github.com/NousResearch/hermes-agent) / [证据](https://hermes-agent.nousresearch.com/docs) | 跨会话记忆/技能、子代理；自动改写技能必须拒绝为默认。 |
| Manus | site | active | production | monitor | 2026-12-10 | [Manus](https://manus.im) / [证据](https://manus.im/blog) | 通用云代理；本地受治理运行时与其托管形态是不同赛道。 |
| OpenCode | repo | active | production | defer | 2026-12-10 | [OpenCode](https://github.com/anomalyco/opencode) / [证据](https://github.com/anomalyco/opencode/releases) | 开源 coding agent；事件流与可替换 loop 适合做黑盒对照。 |
| OpenHands Software Agent SDK | repo | active | production | defer | 2026-12-10 | [OpenHands Software Agent SDK](https://github.com/OpenHands/software-agent-sdk) / [证据](https://github.com/OpenHands/software-agent-sdk/releases) | Python SDK/Agent Server/REST/WebSocket；与编程路径重叠，可做黑盒对照。 |
| Pi (pi-mono) | repo | active | preview | defer | 2026-12-10 | [Pi (pi-mono)](https://github.com/earendil-works/pi) / [证据](https://github.com/earendil-works/pi/releases) | 最小 harness，CLI/RPC/SDK 三面；适合对照事件模型。 |
| Qwen Code | repo | active | production | monitor | 2026-12-10 | [Qwen Code](https://github.com/QwenLM/qwen-code) / [证据](https://github.com/QwenLM/qwen-code/releases) | 开源 CLI；多模型与 headless 模式可作兼容性样本。 |
| SWE-agent | repo | active | production | monitor | 2026-12-10 | [SWE-agent](https://github.com/SWE-agent/SWE-agent) / [证据](https://github.com/SWE-agent/SWE-agent/releases) | SWE-bench 常用 scaffold；其 mini 版本强调最小 loop。 |

## framework-runtime

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Agno | repo | active | production | monitor | 2026-12-10 | [Agno](https://github.com/agno-agi/agno) / [证据](https://github.com/agno-agi/agno/releases) | 高性能多代理运行时；只作能力对照。 |
| CrewAI | repo | active | production | defer | 2026-12-10 | [CrewAI](https://github.com/crewAIInc/crewAI) / [证据](https://github.com/crewAIInc/crewAI/releases) | Crews/Flows 与事件驱动；社区可靠性讨论有参考价值。 |
| DBOS Transact | repo | active | preview | defer | 2026-12-10 | [DBOS Transact](https://github.com/dbos-inc/dbos-transact-py) / [证据](https://github.com/dbos-inc/dbos-transact-py/releases) | 基于数据库的 durable execution；轻量恢复参考。 |
| Google Agent Development Kit | repo | active | production | defer | 2026-12-10 | [Google Agent Development Kit](https://github.com/google/adk-python) / [证据](https://github.com/google/adk-python/releases) | 多语言、工作流、MCP/A2A、评估；可作适配器实验。 |
| Inngest AgentKit | repo | active | preview | monitor | 2026-12-10 | [Inngest AgentKit](https://github.com/inngest/agent-kit) / [证据](https://github.com/inngest/agent-kit/releases) | 事件驱动代理工作流；托管倾向较强。 |
| LangGraph | repo | active | production | defer | 2026-12-10 | [LangGraph](https://github.com/langchain-ai/langgraph) / [证据](https://github.com/langchain-ai/langgraph/releases) | 有状态图/检查点/time-travel；作为可选编排层而非内核。 |
| LlamaIndex Workflows | repo | active | production | monitor | 2026-12-10 | [LlamaIndex Workflows](https://github.com/run-llama/llama_index) / [证据](https://github.com/run-llama/llama_index/releases) | 事件驱动工作流；与 RAG 生态耦合较深。 |
| Mastra | repo | active | production | monitor | 2026-12-10 | [Mastra](https://github.com/mastra-ai/mastra) / [证据](https://github.com/mastra-ai/mastra/releases) | TypeScript 代理框架；工作流与可观测性值得对照。 |
| Microsoft Agent Framework | repo | active | production | defer | 2026-12-10 | [Microsoft Agent Framework](https://github.com/microsoft/agent-framework) / [证据](https://github.com/microsoft/agent-framework/releases) | AutoGen 后续方向；middleware 与 OpenTelemetry 可参考。 |
| OpenAI Agents SDK | repo | active | production | defer | 2026-12-10 | [OpenAI Agents SDK](https://github.com/openai/openai-agents-python) / [证据](https://github.com/openai/openai-agents-python/releases) | handoff/guardrails/人工审批；guardrail 不是宿主授权。 |
| PydanticAI | repo | active | production | defer | 2026-12-10 | [PydanticAI](https://github.com/pydantic/pydantic-ai) / [证据](https://github.com/pydantic/pydantic-ai/releases) | 类型化工具与结果；适合作为类型契约参考。 |
| Restate | repo | active | production | monitor | 2026-12-10 | [Restate](https://github.com/restatedev/restate) / [证据](https://github.com/restatedev/restate/releases) | durable execution + 服务编排；与事件溯源可对照。 |
| smolagents | repo | active | production | monitor | 2026-12-10 | [smolagents](https://github.com/huggingface/smolagents) / [证据](https://github.com/huggingface/smolagents/releases) | 极简代码代理；适合对照最小工具集。 |
| Strands Agents | repo | active | production | monitor | 2026-12-10 | [Strands Agents](https://github.com/strands-agents/sdk-python) / [证据](https://github.com/strands-agents/sdk-python/releases) | 模型无关、工具优先；关注其多代理原语。 |
| Temporal | repo | active | production | defer | 2026-12-10 | [Temporal](https://github.com/temporalio/temporal) / [证据](https://github.com/temporalio/temporal/releases) | 持久化执行的事实标准；可借鉴 lease/重放语义。 |

## protocol

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Agent2Agent (A2A) v1.0 | spec | active | production | defer | 2026-12-10 | [Agent2Agent (A2A) v1.0](https://a2a-protocol.org/latest/specification) / [证据](https://a2a-protocol.org/latest/specification) | v1.0 签名 Agent Card 为 MAY；任务交接不能替代宿主授权。 |
| Agentic AI Foundation (AAIF) | site | active | preview | monitor | 2026-12-10 | [Agentic AI Foundation (AAIF)](https://aaif.io) / [证据](https://aaif.io/projects) | 托管 AGENTS.md 与 Goose 等项目；不是协议运行时。 |
| Agent Client Protocol (ACP) | spec | active | preview | defer | 2026-12-10 | [Agent Client Protocol (ACP)](https://agentclientprotocol.com) / [证据](https://agentclientprotocol.com/protocol/overview) | 编辑器-代理会话协议；v2 草案要求版本协商与 feature flag。 |
| AGNTCY | site | active | preview | monitor | 2026-12-10 | [AGNTCY](https://www.agntcy.org) / [证据](https://docs.agncty.io) | 跨组织目录/身份/消息网络；单机治理暂不需要。 |
| Agent Payments Protocol (AP2) | site | active | preview | monitor | 2026-12-10 | [Agent Payments Protocol (AP2)](https://ap2-protocol.org) / [证据](https://ap2-protocol.org/specification) | 支付授权 mandate；域外，仅作概念参考。 |
| LangChain Agent Protocol | repo | active | preview | monitor | 2026-12-10 | [LangChain Agent Protocol](https://github.com/langchain-ai/agent-protocol) / [证据](https://github.com/langchain-ai/agent-protocol) | REST 形状参考，无安全模型；不进入路线。 |
| MCP Registry | site | active | preview | defer | 2026-12-10 | [MCP Registry](https://registry.modelcontextprotocol.io) / [证据](https://modelcontextprotocol.io/registry) | 包名+版本+摘要锁定；登记不等于安全背书。 |
| Model Context Protocol 2026-07-28 | spec | active | production | absorb | 2026-12-10 | [Model Context Protocol 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) / [证据](https://modelcontextprotocol.io/specification/changelog) | 无状态核心、每请求元数据；Northstar stdio 客户端需对齐代际矩阵。 |
| OpenAI Apps SDK / Plugins | docs | active | production | monitor | 2026-12-10 | [OpenAI Apps SDK / Plugins](https://developers.openai.com/apps-sdk) / [证据](https://developers.openai.com/apps-sdk) | 已演化为 Plugins（skills+MCP+可选 UI）；只作分发渠道参考。 |

## security-governance

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| BenchJack | research | active | research | absorb | 2026-12-10 | [BenchJack](https://arxiv.org/abs/2605.12673) / [证据](https://arxiv.org/abs/2605.12673) | 10 基准 219 缺陷；评测红队清单直接用于 Northstar。 |
| CaMeL (Google DeepMind) | research | active | research | absorb | 2026-12-10 | [CaMeL (Google DeepMind)](https://arxiv.org/abs/2503.18813) / [证据](https://arxiv.org/abs/2503.18813) | 能力标签+数据流隔离；AgentDojo 77% 安全完成，作设计参考。 |
| Cedar | site | active | production | monitor | 2026-12-10 | [Cedar](https://www.cedarpolicy.com) / [证据](https://docs.cedarpolicy.com) | 授权策略语言；未逐页核验，暂只观察。 |
| CVE-2025-68144 (mcp-server-git) | site | active | unknown | monitor | 2026-12-10 | [CVE-2025-68144 (mcp-server-git)](https://nvd.nist.gov/vuln/detail/CVE-2025-68144) | mcp-server-git 参数注入链；作为供应链回归样本。 |
| MINJA memory injection | research | active | research | defer | 2026-12-10 | [MINJA memory injection](https://arxiv.org/abs/2503.03704) / [证据](https://arxiv.org/abs/2503.03704) | query-only 记忆注入；Northstar 记忆必须带 provenance。 |
| NIST Agent Identity and Authorization | site | active | research | monitor | 2026-12-10 | [NIST Agent Identity and Authorization](https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization) / [证据](https://www.nccoe.nist.gov/projects/software-and-ai-agent-identity-and-authorization) | 预规范项目；作设计输入，非合规标准。 |
| Open Policy Agent | site | active | production | defer | 2026-12-10 | [Open Policy Agent](https://www.openpolicyagent.org) / [证据](https://www.openpolicyagent.org/docs/latest) | 策略引擎；可作可选适配器，不替代执行点。 |
| OWASP Agentic Applications Top 10 2026 | site | active | research | absorb | 2026-12-10 | [OWASP Agentic Applications Top 10 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026) / [证据](https://genai.owasp.org/top-10-for-agentic-applications-2026) | ASI01-ASI10 威胁分类；用于测试标签而非合规声明。 |
| Spotlighting | research | active | research | defer | 2026-12-10 | [Spotlighting](https://arxiv.org/abs/2403.14720) / [证据](https://arxiv.org/abs/2403.14720) | 数据标记降低注入成功率；只作 Labs 纵深。 |
| StruQ | research | active | research | monitor | 2026-12-10 | [StruQ](https://arxiv.org/abs/2403.14774) / [证据](https://arxiv.org/abs/2403.14774) | 结构化查询/训练型防御；未核验，暂不结论。 |

## sandbox-isolation

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| bubblewrap | repo | active | production | absorb | 2026-12-10 | [bubblewrap](https://github.com/containers/bubblewrap) / [证据](https://github.com/containers/bubblewrap/releases) | bwrap 命名空间；Northstar 默认 OS 隔离后端。 |
| Cloudflare Sandbox SDK | docs | active | preview | monitor | 2026-12-10 | [Cloudflare Sandbox SDK](https://developers.cloudflare.com/sandbox) / [证据](https://developers.cloudflare.com/sandbox) | 每容器 microVM + Durable Objects；边缘执行参考。 |
| Daytona | site | active | production | monitor | 2026-12-10 | [Daytona](https://www.daytona.io) / [证据](https://www.daytona.io/docs) | 容器+VM 暂停/分叉；环境管理参考。 |
| E2B | site | active | production | monitor | 2026-12-10 | [E2B](https://e2b.dev) / [证据](https://e2b.dev/docs) | 托管 microVM 沙箱；远程 Worker 参考。 |
| Firecracker | repo | active | production | defer | 2026-12-10 | [Firecracker](https://github.com/firecracker-microvm/firecracker) / [证据](https://github.com/firecracker-microvm/firecracker/releases) | microVM；远程 Worker 强隔离候选。 |
| gVisor | docs | active | production | defer | 2026-12-10 | [gVisor](https://gvisor.dev/docs/architecture_guide/security) / [证据](https://gvisor.dev/docs/architecture_guide/security) | 用户态内核；强隔离 Labs 候选。 |
| Linux Landlock | docs | active | production | absorb | 2026-12-10 | [Linux Landlock](https://docs.kernel.org/userspace-api/landlock.html) / [证据](https://docs.kernel.org/userspace-api/landlock.html) | 无特权路径限制；process 后端第一层。 |
| Modal Sandboxes | docs | active | production | monitor | 2026-12-10 | [Modal Sandboxes](https://modal.com/docs/guide/sandbox) / [证据](https://modal.com/docs/guide/sandbox) | gVisor/VM 沙箱与快照；托管方案参考。 |
| Linux seccomp | docs | active | production | absorb | 2026-12-10 | [Linux seccomp](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html) / [证据](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html) | 系统调用过滤；Northstar 已有纯 Python BPF 汇编器。 |
| Vercel Sandbox | docs | active | preview | monitor | 2026-12-10 | [Vercel Sandbox](https://vercel.com/docs/vercel-sandbox) / [证据](https://vercel.com/docs/vercel-sandbox) | Firecracker microVM；托管执行参考。 |

## memory-context

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Agent Skills specification | spec | active | preview | absorb | 2026-12-10 | [Agent Skills specification](https://agentskills.io/specification) / [证据](https://agentskills.io/specification) | SKILL.md 最小格式与 metadata；allowed-tools 不是授权。 |
| AGENTS.md | site | active | production | absorb | 2026-12-10 | [AGENTS.md](https://agents.md) / [证据](https://agents.md) | 跨代理工作区指令；按不可信上下文处理。 |
| Claude Code memory | docs | active | production | monitor | 2026-12-10 | [Claude Code memory](https://code.claude.com/docs/en/memory) / [证据](https://code.claude.com/docs/en/memory) | CLAUDE.md 分层与 auto memory；context 非 enforced config。 |
| Zep Graphiti | repo | active | production | absorb | 2026-12-10 | [Zep Graphiti](https://github.com/getzep/graphiti) / [证据](https://github.com/getzep/graphiti/releases) | 双时间戳+边失效+episode 溯源；MemoryRecord 蓝图。 |
| Hermes Skills | docs | active | preview | defer | 2026-12-10 | [Hermes Skills](https://hermes-agent.nousresearch.com/docs/user-guide/features/skills) / [证据](https://hermes-agent.nousresearch.com/docs/user-guide/features/skills) | quarantine+lock.json 可学；agent 可改任意 skill 必须拒绝。 |
| LangMem | repo | active | preview | defer | 2026-12-10 | [LangMem](https://github.com/langchain-ai/langmem) / [证据](https://github.com/langchain-ai/langmem/releases) | 语义/情景/程序记忆与 namespace；prompt optimizer 只进 Labs。 |
| Letta / MemGPT | repo | active | production | defer | 2026-12-10 | [Letta / MemGPT](https://github.com/letta-ai/letta) / [证据](https://github.com/letta-ai/letta/releases) | memory blocks；缺版本/溯源，不能充当审计记录。 |
| Mem0 | repo | active | production | defer | 2026-12-10 | [Mem0](https://github.com/mem0ai/mem0) / [证据](https://github.com/mem0ai/mem0/releases) | 抽取+冲突消解；DELETE 应改为 supersede。 |
| OpenAI server-side compaction | docs | active | production | refuse | 2026-12-10 | [OpenAI server-side compaction](https://developers.openai.com/api/docs/guides/compaction) / [证据](https://developers.openai.com/api/docs/guides/compaction) | 不透明加密 compaction item 不能作为唯一检查点。 |
| Voyager | research | active | research | defer | 2026-12-10 | [Voyager](https://arxiv.org/abs/2305.16291) / [证据](https://arxiv.org/abs/2305.16291) | 技能库+自验证；自验证不能作为入库证据。 |

## evaluation

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| AgentBench | repo | active | research | refuse | 2026-12-10 | [AgentBench](https://github.com/THUDM/AgentBench) / [证据](https://github.com/THUDM/AgentBench/releases) | 老化且含 eval RCE 风险，不作为主基准。 |
| AgentDojo | repo | active | research | defer | 2026-12-10 | [AgentDojo](https://github.com/ethz-spylab/agentdojo) / [证据](https://github.com/ethz-spylab/agentdojo/releases) | 提示注入动态评测；Labs 适配候选。 |
| Berkeley Function Calling Leaderboard | repo | active | research | monitor | 2026-12-10 | [Berkeley Function Calling Leaderboard](https://github.com/ShishirPatil/gorilla) / [证据](https://gorilla.cs.berkeley.edu/leaderboard.html) | 函数调用组件级；只做工具 schema 测试。 |
| MLE-bench | repo | active | research | monitor | 2026-12-10 | [MLE-bench](https://github.com/openai/mle-bench) / [证据](https://github.com/openai/mle-bench/releases) | ML 工程独立 track；不进编程主线。 |
| OSWorld | repo | active | research | monitor | 2026-12-10 | [OSWorld](https://github.com/xlang-ai/OSWorld) / [证据](https://github.com/xlang-ai/OSWorld/releases) | 桌面/多模态；M5 以后。 |
| SWE-bench | repo | active | research | defer | 2026-12-10 | [SWE-bench](https://github.com/SWE-bench/SWE-bench) / [证据](https://www.swebench.com) | Verified 已饱和，保留 50 题作回归。 |
| SWE-bench Pro | site | active | research | defer | 2026-12-10 | [SWE-bench Pro](https://scale.com/leaderboard/swe_bench_pro_public) / [证据](https://scale.com/research/swe-bench-pro) | 更难、干净容器重放；Labs 小样本候选。 |
| tau2-bench | repo | active | research | defer | 2026-12-10 | [tau2-bench](https://github.com/sierra-research/tau2-bench) / [证据](https://github.com/sierra-research/tau2-bench/releases) | 多轮双控/澄清；非编程，只作研究。 |
| Terminal-Bench | repo | active | research | defer | 2026-12-10 | [Terminal-Bench](https://github.com/laude-institute/terminal-bench) / [证据](https://github.com/laude-institute/terminal-bench/releases) | 终端长任务；成本列与容器状态判定可借鉴。 |
| WebArena | repo | active | research | monitor | 2026-12-10 | [WebArena](https://github.com/web-arena-x/webarena) / [证据](https://github.com/web-arena-x/webarena/releases) | Web 环境；LLM judge 可信度承压。 |

## community

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A2A Community | community | active | unknown | monitor | 2026-12-10 | [A2A Community](https://a2a-protocol.org/latest/community) | A2A 公开社区入口。 |
| Google ADK Community | community | active | unknown | monitor | 2026-12-10 | [Google ADK Community](https://adk.dev/community) | ADK 社区入口与公开邮件组。 |
| CrewAI Community | community | active | unknown | monitor | 2026-12-10 | [CrewAI Community](https://community.crewai.com) | 公开论坛；可靠性方法论讨论。 |
| Hacker News | community | active | unknown | monitor | 2026-12-10 | [Hacker News](https://news.ycombinator.com) | 公开 HN；成本与评审瓶颈讨论。 |
| LangChain Forum | community | active | unknown | monitor | 2026-12-10 | [LangChain Forum](https://forum.langchain.com) | 公开论坛；讨论成本、可靠性与变更证据。 |
| MCP Discussions | community | active | unknown | monitor | 2026-12-10 | [MCP Discussions](https://github.com/modelcontextprotocol/modelcontextprotocol/discussions) | MCP 工作组记录；Progressive Disclosure 在研。 |
| Microsoft Agent Framework Discussions | community | active | unknown | monitor | 2026-12-10 | [Microsoft Agent Framework Discussions](https://github.com/microsoft/agent-framework/discussions) | 公开 Discussions；追踪可观测性契约问题。 |
| OpenAI Developer Community | community | active | unknown | monitor | 2026-12-10 | [OpenAI Developer Community](https://community.openai.com) | Agents SDK/Codex 分类；公开功能请求。 |
| r/AI_Agents | community | active | unknown | monitor | 2026-12-10 | [r/AI_Agents](https://www.reddit.com/r/AI_Agents) | 公开 subreddit；可靠性/审计痛点样本。 |

## enterprise-platform

| 项目 | 类型 | 状态 | 成熟度 | 裁决 | 核验日 | 来源 | 说明 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| AWS Bedrock AgentCore | site | active | production | monitor | 2026-12-10 | [AWS Bedrock AgentCore](https://aws.amazon.com/bedrock/agentcore) / [证据](https://docs.aws.amazon.com/bedrock-agentcore) | 托管运行时/网关/身份；强隔离参考。 |
| Google Gemini Enterprise | site | active | production | monitor | 2026-12-10 | [Google Gemini Enterprise](https://cloud.google.com/gemini-enterprise) / [证据](https://cloud.google.com/gemini-enterprise/docs) | 企业代理平台；治理与数据边界参考。 |
| Microsoft Agent 365 | site | active | production | monitor | 2026-12-10 | [Microsoft Agent 365](https://www.microsoft.com/en-us/microsoft-365/agent-365) / [证据](https://learn.microsoft.com/en-us/microsoft-365/agent-365) | 企业代理控制面；身份/审计参考。 |
| OpenAI AgentKit | site | active | production | monitor | 2026-12-10 | [OpenAI AgentKit](https://openai.com/index/introducing-agentkit) / [证据](https://platform.openai.com/docs/guides/agentkit) | Agent Builder/Apps SDK 组合；托管可视化编排参考。 |
| Salesforce Agentforce | site | active | production | monitor | 2026-12-10 | [Salesforce Agentforce](https://www.salesforce.com/agentforce) / [证据](https://www.salesforce.com/agentforce) | Einstein Trust Layer；模型调用层治理样板。 |
| ServiceNow AI Control Tower | site | active | unknown | monitor | 2026-12-10 | [ServiceNow AI Control Tower](https://www.servicenow.com/products/ai-control-tower.html) / [证据](https://docs.servicenow.com) | AI 资产盘点+风险合规；中心化数据汇聚冲突。 站点从沙箱多次不可达，成熟度未核验。 |
| UiPath agentic automation | site | active | production | monitor | 2026-12-10 | [UiPath agentic automation](https://www.uipath.com/platform/agentic-automation) / [证据](https://docs.uipath.com) | 设计时+运行时双重策略；治理样板。 |

## 口径

- `absorb` 表示有可复现证据支持进入产品路线；`defer` 表示排入后续里程碑；`refuse` 表示与治理边界冲突；`monitor` 表示只观察、不承诺。
- `community` 条目全部标记 `public_entry_only=true`：入口公开可见，不等于已加入、读取群消息或获得维护者背书。
- 成熟度 `production` 只表示项目方自述或独立资料支持其可生产使用，不是 Northstar 的兼容性或安全结论。
