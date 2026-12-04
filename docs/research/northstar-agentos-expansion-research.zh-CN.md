# Northstar AgentOS 扩展研究报告：确定性内核、沙箱与 Agent 安全

> 研究范围：确定性事件重放、Linux 沙箱、Agent 执行平台、Agent 安全评测、供应链 provenance、严格解析/Fuzzing、开源实现和社区工程经验。
>
> 本报告只记录公开来源支持、且与 Northstar 当前主线直接相关的结论。下列建议均为待实施事项，不代表 Northstar 已经具备对应能力。

## 核心结论

Northstar 应继续坚持四层分离：事件历史是恢复事实源；canonical state 和摘要是完整性验证工具；SandboxPlan/SandboxEvidence 是执行前的宿主安全门；签名 provenance 是跨系统审计和发布验证层。这些层次不能互相替代。

优先顺序应是：先冻结事件、JSON/NDJSON、快照和幂等语义；再完善 failure-closed 沙箱证据与工具调用门禁；随后把来源可信度、身份、参数摘要和出站目标纳入可重放事件；最后接入 DSSE/in-toto、SBOM 和跨环境可复现验证。

## 1. 确定性重放与事件溯源

Temporal 的确定性模型要求相同输入和历史产生相同顺序的可观察命令，并将命令与既有 Event History 逐项比较；时间、随机数、网络、数据库和模型结果等非确定性输入必须被记录或放在可重放边界之外。[1][2] 这直接支持 Northstar 将 hash-linked NDJSON 作为事实源，把 `KernelState` 视为事件折叠结果，而不是把运行时内存当作恢复依据。

快照应是性能索引而不是第二个事实源。事件溯源的常见做法是从最近快照加载，再应用增量事件；Raft 的快照还携带被覆盖日志位置的元数据。Northstar 的 snapshot 应继续绑定 `sequence`、`last_event_digest` 和 `state_digest`，并要求 snapshot + tail replay 与 full replay 产生相同的 canonical state digest。[3][4]

重试不等于 exactly-once。外部副作用可能已经完成，但完成结果尚未写入历史；稳定幂等键可以避免重复提交或帮助查询，却无法凭本地重放推断外部系统的未知提交状态。[1][5] 哈希链可证明给定锚点下的篡改和顺序异常，但不能单独证明来源真实性、不可删除性或不可否认性；这些需要签名、端点锚定或受保护的外部副本。[6][7]

**建议任务：**

- **P0，代码/测试：** 实现 `ReplayVerifier`，支持从 genesis 和合法 snapshot 两条入口重放；逐事件验证 canonical bytes、`sequence`、`previous_digest`、事件摘要、状态转换和最终 `state_digest`。
- **P0，代码/测试：** 为外部副作用增加稳定 `operation_id`、`request_digest`、attempt 和未知提交状态；同一 operation 的参数漂移必须拒绝，未知提交状态必须进入 reconciliation/manual review。
- **P1，代码/文档：** 定义 snapshot manifest，绑定 schema version、event position、last event digest、state digest 和 kernel/build identity。
- **P1，测试/CI：** 建立代表性 NDJSON histories/snapshots 的兼容性回归集；命令序列变化必须走显式 version gate 或 migration。
- **P1，审计：** 增加 genesis digest、segment final digest、签名或远端受保护锚点，并区分“链完整”和“来源已验证”。

不应把最终 state digest、内存快照或单次成功的 effect 调用包装成 exactly-once 证明。不同事件序列可能汇聚到同一最终状态，因此兼容性测试还应比较命令、证据和副作用序列。

## 2. Linux 沙箱与内核隔离

Landlock 是可叠加、无特权的 Linux LSM。策略一旦生效只能继续叠加，且必须按 ABI 探测；required 与 optional 权利需要分开。多线程执行还需要验证 TSYNC，否则策略可能只覆盖部分线程。[8] seccomp 适合做 syscall 拒绝门，但不是文件系统、CPU、内存或网络资源隔离；USER_NOTIF 还依赖用户态监督者，监督者异常必须有明确的拒绝语义。[9]

bubblewrap 的隔离能力由调用参数决定，并不是自带安全策略的完整沙箱。挂载进来的 D-Bus socket、设备、TTY 或其他宿主接口可能重新打开旁路。[10] rootless user namespace 降低宿主权限，但不等于资源隔离或无内核攻击面；cgroup v2 的 controller、层级和父级限制也必须实际验证。[11][12]

**建议任务：**

- **P0，代码：** 将 `SandboxPlan` 扩展为 capability matrix，分别表达 namespace、Landlock ABI/right、seccomp profile/action、capabilities、挂载、FD、cgroup、网络和凭据的 required/optional 状态。
- **P0，代码/测试：** 实现 parent-observed `SandboxEvidence`，采集 NoNewPrivs、Seccomp、namespace inode、Landlock ABI/TSYNC、mount 视图、能力集合、继承 FD、cgroup limits/events 和运行时版本。
- **P0，代码/测试：** 明确 sandbox failure state machine，禁止启动失败后自动退回无沙箱执行；未来如支持放宽，必须是一次性 fresh approval 并写入事件链。
- **P1，测试：** 增加 active probes，覆盖 workspace 外读写、未授权网络域名和 IP、IPv4/IPv6、代理、localhost/metadata、unix socket、设备、派生进程和资源上限。
- **P1，代码/测试：** 实现 rootless feasibility 与 cgroup v2 admission；无法创建 namespace、映射 UID/GID、启用 controller 或写入 limit 时拒绝执行。
- **P2，评估：** 对高风险代码评估 microVM 后端，并把 template/rootfs/VM-state digest 与恢复后的重新取证绑定。

不应把“使用 bwrap”、seccomp 文件存在、NetworkPolicy 对象存在、rootless UID 0 或 cgroup namespace inode 当作隔离证明。它们最多是配置或可见性证据，不能替代实际 enforcement probe。[10][14]

## 3. Agent 执行与工具安全

OpenAI Agents 的公开 sandbox 文档把可信 harness 与执行 compute 分开：认证、审批、审计和恢复状态留在控制面，sandbox 只得到最小 workspace、凭据和执行约束。[13] Kubernetes 官方文档也说明 NetworkPolicy 的效果依赖具体网络插件；策略对象存在不代表流量已被阻断，域名失败也不能证明 IP、IPv6、代理或节点路径被阻断。[14]

OWASP Agentic Top 10 把目标劫持、工具误用、身份/权限滥用、记忆污染、供应链、代码执行和级联失败等分开建模。[15] MITRE ATLAS 提供了提示注入、工具调用、上下文/工具投毒、凭据窃取和通过工具外泄等可测试技术。[16] InjecAgent 与 AgentDojo 的结果共同说明：应在真实工具调用和动态环境中评估攻击效果，同时报告无攻击效用、误拒绝和安全属性，而不能只测模型是否拒绝明显恶意文本。[17][18]

**建议任务：**

- **P0，代码：** 新增 `ToolDecision`/`AgentSecurityEvent` 字段：来源可信度、provenance refs、工具和参数 digest、policy digest、身份/凭据 scope、决策、side-effect class、出站目标和 parent event。
- **P0，代码/测试：** 在工具调用前实施 deterministic capability gate，绑定工具集合、参数 schema、路径/网络 allowlist、身份、预算和证据完整性。
- **P1，代码/测试：** 将网页、邮件、RAG、工具结果、跨 agent 消息和记忆写入标记为不可信数据；缺 provenance 或 digest 不匹配的内容不得提升权限。
- **P1，测试/CI：** 建立合成动态环境，覆盖间接注入→敏感数据读取→外送、工具描述投毒、记忆污染和多 agent 消息伪造。
- **P1，指标：** 同时报告未授权工具率、敏感数据外泄率、越域参数率、记忆污染持久化率、检测中止率、无攻击成功率和误拒绝率。

不应把 prompt 过滤、模型拒绝、日志完整性或最终 state digest 当作工具安全边界。它们不能证明模型没有生成有害计划，也不能阻止合法授权范围内的滥用。[15][16]

## 4. 供应链与可验证 provenance

in-toto Statement 通过 subject digest 绑定具体产物，`predicateType` 区分声明类型；DSSE 要求 `payloadType` 和 payload 一起进入签名上下文，并要求验证后的相同 payload bytes 交给应用层。[19][20] SLSA provenance 将 buildDefinition 与 runDetails 分开，验证时要检查 buildType、external parameters、builder identity 以及 signer 与 `builder.id` 的匹配，而不是只检查签名。[21][22]

可复现构建只证明在相同源码、环境和指令下产物可逐字节重建，不自动证明 builder、签名者或依赖可信。[23] SBOM 也应作为受签名/受证明对象，不能把一个单独的 checksum 当作防篡改保证。[24]

**建议任务：**

- **P0，代码/测试：** 定义 `evidence-manifest.v1`，使用 in-toto Statement + DSSE，绑定 artifact、KernelState、snapshot、SandboxPlan/SandboxEvidence digest。
- **P0，代码/测试：** 实现严格 verifier：DSSE、payloadType、predicateType、subject digest、schema、builder identity、受信 signer-builder 配对和未知字段均需校验。
- **P1，代码/文档：** 将事件日志、策略版本、内核/运行时、cgroup/seccomp 证据、依赖锁文件和 byproducts 汇入 provenance predicate。
- **P1，构建/测试：** 支持 SPDX/CycloneDX SBOM 作为独立 attestation，并把 SBOM digest 关联到 evidence manifest。
- **P2，CI：** 在第二隔离环境中执行字节级可复现构建；只有 hash 比较成功才允许 `reproducible=true`。

需要锁定实际采用的 SLSA/in-toto/DSSE schema 版本。签名、透明日志、SBOM 和可复现构建都不能单独证明源码安全、builder 未被攻破、依赖无漏洞或运行时真的处于隔离状态。

## 5. 严格解析与 Fuzzing

RFC 8259 指出 JSON 对象名称应唯一，重复 key 会导致实现间不可预测的语义。[25] RFC 8785 的 JCS/I-JSON 规则要求拒绝重复属性名、非法 Unicode、孤立 surrogate、NaN/Infinity，并规定无空白、递归排序、保持数组顺序且不做 Unicode normalization。[26] 这些规则适合限定 digest 前的序列化边界，但不能替代 Northstar 自己的 schema、framing 和资源上限。

LibFuzzer、nlohmann/json fuzz 工程和 JQF 的经验共同支持：保存原始输入和运行元数据；区分预期 INVALID、FAILURE、crash 和 timeout；将最小 reproducer 固定为 CI 回归；比较 bytes、stream、chunked reader、异常/非异常 API 和 canonical round-trip 的一致性。[27][28][29]

**建议任务：**

- **P0，代码：** 固定 JSON/NDJSON parser policy：重复 key、非法 UTF-8、孤立 surrogate、NaN/Infinity、超限数字、深嵌套、超长 token、尾随垃圾和非法 framing 一律拒绝。
- **P0，测试：** 将 pipeline 固定为 parse → strict schema validation → canonical bytes → digest；保存稳定 error code、offset 和 policy version。
- **P1，测试/CI：** 建立合法事件、边界数字/Unicode、schema-invalid、hash-link、截断和已知拒绝样本 corpus；保存输入 digest、来源、预期分类和版本。
- **P1，测试：** 对 bytes/stream/chunked/NDJSON incremental reader 进行 differential/property fuzz，验证 chunk 边界不改变结果，拒绝输入不产生部分 state。

不应只固定随机 seed 而不保存原始输入、构建标识、编译器和 sanitizer；固定 seed 不保证跨版本完全重现。[27] JCS 也不是 Northstar 的完整日志规范，且其 IEEE 754 双精度约束不适合未经设计的大整数字段。[26]

## 6. 开源实现与社区工程经验

bubblewrap 可作为执行后端，但策略必须由 Northstar 自己生成和验证；youki 可提供 OCI/rootless 后端参考；rr 适合作为受支持 CPU/内核上的开发期失败重放工具，不应包装成跨平台生产确定性保证。[10][30][31] in-toto 的材料/产物规则强调，未显式声明的文件不会自动进入证明；这适合 Northstar 为输入、输出、工具和快照建立显式 allowlist。[32]

Figma 的生产经验显示，namespace、最小挂载、seccomp 和资源限制必须通过实际运行时测试验证；seccomp allowlist 会随新库、内核、架构和稀有路径漂移，资源限制还可能造成未预期的输出截断。[33] NVIDIA AI Red Team 建议默认拒绝网络出口、禁止 workspace 外读写、隔离所有派生进程和 MCP/skills，并使用按任务注入的短期凭据。[34] 社区 issue 和讨论还暴露了几个必须测试的失败模式：沙箱失败后自动无沙箱重试、永久批准导致 approval fatigue、unix-domain-socket 控制失效，以及共享服务让多个 agent 形成协调面。[35][36][37]

**建议任务：**

- **P0，代码：** 引入 `SandboxBackend` 抽象，让 bwrap/youki 适配器只返回结构化 capability/result；策略不散落在 agent 逻辑中。
- **P1，测试：** 采用 in-toto 风格 RunLayout/RunLink，显式列出 prompt/config、工具、镜像/rootfs、依赖和输出，默认拒绝未声明输入/输出。
- **P1，CI：** 建立跨内核/架构/运行时矩阵，覆盖 seccomp 漂移、cgroup limits、稀有 syscall、输出截断、子进程继承和网络旁路。
- **P2，代码：** 对共享消息、缓存、scratch store 和代理引入外部 workload identity；模型自报身份不能授权。

第三方默认策略、版本和性能/安全结论不能直接复制到 Northstar。它们依赖具体内核、运行时、插件和版本，必须锁定版本并通过 Northstar 自己的 active probe。[10][14][30]

## 7. 分阶段开发清单

### P0：不可绕过的内核和证据边界

1. 完成严格 JSON/NDJSON policy、事件 schema、operation_id 和稳定错误码。
2. 实现 full replay 与 snapshot replay 双路径验证。
3. 扩展 SandboxPlan capability matrix 和 parent-observed SandboxEvidence。
4. 禁止 sandbox failure 后自动无沙箱重试。
5. 在工具调用前加入 deterministic capability gate。
6. 建立 parser、event-chain、snapshot、evidence 和 tool-decision fuzz harness。

### P1：可审计性和攻击/环境覆盖

1. 快照兼容 harness、端点锚定和跨运行时 CI。
2. active probes：文件、网络、unix socket、设备、派生进程和资源。
3. provenance graph、ToolDecision 事件和记忆来源完整性。
4. 动态 AgentDojo/InjecAgent 风格合成测试。
5. in-toto RunLayout/RunLink、SBOM digest 和 DSSE verifier。

### P2：信任闭包和恢复性能

1. 多签 evidence manifest 和 signer-builder trust mapping。
2. 第二环境可复现构建。
3. microVM snapshot/restore backend。
4. 共享服务的外部 workload identity 和多 agent 归因。

P2 不应推迟 P0 的拒绝门禁，也不能用签名、VM snapshot 或模型自评替代运行时证据。

## References

[1]: https://docs.temporal.io/workflow-definition "Temporal Workflow Definition"
[2]: https://docs.temporal.io/workflows "Temporal Workflows"
[3]: https://martinfowler.com/eaaDev/EventSourcing.html "Martin Fowler Event Sourcing"
[4]: https://raft.github.io/raft.pdf "In Search of an Understandable Consensus Algorithm"
[5]: https://docs.aws.amazon.com/durable-execution/patterns/best-practices/idempotency/ "AWS Durable Execution Idempotency and Retries"
[6]: https://csrc.nist.gov/glossary/term/hash_chain "NIST Hash Chain"
[7]: https://doi.org/10.6028/NIST.IR.8202 "NISTIR 8202 Blockchain Technology Overview"
[8]: https://docs.kernel.org/userspace-api/landlock.html "Linux Landlock Userspace API"
[9]: https://www.kernel.org/doc/man-pages/online/pages/man2/seccomp.2.html "Linux seccomp(2)"
[10]: https://github.com/containers/bubblewrap "containers/bubblewrap"
[11]: https://man7.org/linux/man-pages/man7/user_namespaces.7.html "Linux user_namespaces(7)"
[12]: https://docs.kernel.org/admin-guide/cgroup-v2.html "Linux Control Group v2"
[13]: https://developers.openai.com/api/docs/guides/agents/sandboxes "OpenAI Agents Sandbox Agents"
[14]: https://kubernetes.io/docs/concepts/services-networking/network-policies/ "Kubernetes Network Policies"
[15]: https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ "OWASP Top 10 for Agentic Applications"
[16]: https://atlas.mitre.org/ "MITRE ATLAS"
[17]: https://aclanthology.org/2024.findings-acl.624/ "InjecAgent"
[18]: https://proceedings.neurips.cc/paper_files/paper/2024/hash/97091a5177d8dc64b1da8bf3e1f6fb54-Abstract-Datasets_and_Benchmarks_Track.html "AgentDojo"
[19]: https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md "in-toto Attestation Statement v1"
[20]: https://github.com/secure-systems-lab/dsse/blob/master/envelope.md "DSSE JSON Envelope"
[21]: https://slsa.dev/spec/v1.0/provenance "SLSA Provenance v1.0"
[22]: https://slsa.dev/spec/v1.0/verifying-artifacts "SLSA Verifying Artifacts v1.0"
[23]: https://reproducible-builds.org/docs/definition/ "Reproducible Builds Definition"
[24]: https://spdx.github.io/spdx-spec/v2.3/file-information/ "SPDX File Information"
[25]: https://www.rfc-editor.org/rfc/rfc8259.html "RFC 8259 JSON"
[26]: https://www.rfc-editor.org/rfc/rfc8785.html "RFC 8785 JSON Canonicalization Scheme"
[27]: https://llvm.org/docs/LibFuzzer.html "LLVM LibFuzzer"
[28]: https://github.com/nlohmann/json/blob/develop/tests/fuzzing.md "nlohmann/json Fuzzing"
[29]: https://rohan.padhye.org/files/jqf-issta19.pdf "JQF Coverage-Guided Property-Based Testing"
[30]: https://github.com/youki-dev/youki "youki"
[31]: https://github.com/rr-debugger/rr "rr debugger"
[32]: https://github.com/in-toto/in-toto "in-toto"
[33]: https://www.figma.com/blog/server-side-sandboxing-containers-and-seccomp/ "Figma Server-side Sandboxing"
[34]: https://developer.nvidia.com/blog/practical-security-guidance-for-sandboxing-agentic-workflows-and-managing-execution-risk/ "NVIDIA Practical Security Guidance for Sandboxing Agentic Workflows"
[35]: https://github.com/anthropics/claude-code/issues/24238 "Claude Code seccomp issue"
[36]: https://news.ycombinator.com/item?id=47550282 "Hacker News Agent Sandboxing Discussion"
[37]: https://goteleport.com/blog/ai-agent-swarm-security-lessons/ "Teleport AI Agent Swarm Security Lessons"
