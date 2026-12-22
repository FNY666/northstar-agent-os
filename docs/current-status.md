# Northstar Agent OS 当前状态

> 状态快照：2026-12-15。本文汇总当前工作区状态；代码、配置和测试输出是最终依据；历史批次、对标报告和设计草案保留原始时间点，不代表今天的实现状态。
>
> **产品边界补记（2026-12-22）：**Northstar 的 “Agent OS” 指运行在宿主平台之上的 Agent 控制与执行层。当前依赖 Linux/POSIX；Android managed-device Home/DPC 是新分支提案，尚未实现。仓库没有自有 boot chain、硬件驱动或 kernel-mode OS 内核。下方测试数字均保留原始验证日期，本补记不代表重新运行了全套测试。
>
> **产品边界补记（2026-12-22）：**Northstar 的 “Agent OS” 指运行在宿主平台之上的 Agent 控制与执行层。当前依赖 Linux/POSIX；Android managed-device Home/DPC 是新分支提案，尚未实现。仓库没有自有 boot chain、硬件驱动或 kernel-mode OS 内核。下方测试数字均保留原始验证日期，本补记不代表重新运行了全套测试。

## 现在能用什么

- 产品入口：`bin/northstar` 和安装后的 `northstar`，提供 `agent`、`resume`、`sessions`、`doctor`、`bench`、`skills`、`plugin`、`mcp` 等命令。
- 治理 runtime：权限门、hooks、预算上限、子代理、会话与 checkpoint、fork resume、流式输出、重试预算、MCP stdio 与现代 Streamable HTTP（含 `server/discover`、长连接 `subscriptions/listen` 工具列表通知，以及可回退轮询的 Tasks `taskIds` 通知）、Skills 审查、插件 bundle、workspace memory、并行只读工具和审计导出。
- 执行边界：`Shell` 默认拒绝；`--sandbox auto|bwrap|process` 支持 bubblewrap 优先和显式 process 回退。Codex Sidecar 只通过 Unix socket 工作，并使用 read-only、ephemeral 运行约束。
- Provider：离线 scripted provider；Anthropic provider；OpenAI Chat Completions 兼容 provider。真实 provider 的凭据、网络和服务质量属于宿主环境，不由仓库测试代替。
- 程序化入口：Python SDK 已可用；runtime 还提供源代码 TypeScript SDK，Node 22.6 以上可直接运行，不构建、不发布 npm 包。
- 组件：`northstar-run-contract`、`northstar-host`、`northstar-durable-run`、`northstar-agent-interop`、`northstar-agent-runtime`、`northstar-kernel` 有 `pyproject.toml`；`northstar-codex-sidecar` 是 shell/systemd 服务组件，不是 pip 包。
- 进程内核：`components/northstar-kernel/`（`bin/northstar-kernel`）提供 SQLite 进程表、优先级准入、POSIX 进程组监督、单例锁、崩溃恢复、常驻 `up --watch` 与原子心跳状态、优雅停机，以及可选 cgroup v2 限额/记账、可选 Landlock 文件系统隔离、可选 seccomp 系统调用拒绝列表、可选 user + mount + PID/network namespace 和可选 rootfs/pivot_root（所有隔离默认关闭，显式请求失败即拒绝）；v0.5c 已实现 L/I/T 三层、私有 `/proc`、最小 `/dev`、只读额外 bind 与受控 rootfs 视图，v0.5d 增加只含 loopback 的私有网络栈，v0.6 已通过 `northstar run --kernel` 接入 runtime，v0.7 已把内存/PID/CPU 预算传入整个内核 run。
- Durable execution：`northstar-durable-run` 的 `WaitLedger` 提供 sealed head、显式 `recover()`、generation、signal-with-start、只读 `health()`/`budget()`、`WaitRef` 与 runtime journal/checkpoint 绑定，以及 `continue_as_new()` 的源关闭、目标 manifest 和 `carry_active` 携带最多 64 个 waiting/signalled 等待；源关闭后的 `WaitLedgerContinued` 携带目标路径，调用方可以显式重定向。它仍是单机、受信任本地 POSIX 文件系统上的控制面，不是分布式锁、跨主机 fencing 或 exactly-once。

## 当前验证结果

```text
既有基线：Python 共收集 1,636 项（含文档测试），其中 runtime 跳过 5 项。
2026-10-21 候选分支 `feat/audit-verified-skill-loads-2026-10-21` 的 GitHub Actions [`Northstar tests`](https://github.com/FNY666/northstar-agent-os/actions/runs/39695887976) 全部通过：runtime `python -m pytest -q tests` 为 28,464 passed、14 skipped、710 subtests passed；guard verification 为 18,707 passed、14 skipped；文档、sidecar、TypeScript、CLI、打包和 benchmark smoke 均通过。该结果来自 Ubuntu/Python 3.12 CI；本轮环境没有本地 shell runner。收集数不等于通过数。
TypeScript SDK：62 项 Node 测试通过
版本：0.1.0.dev0（五个 pip 组件与 runtime _version.py 对齐）
本轮操作：仅本地开发，未创建 tag、Release 或上传包；这不是远端发布历史查询。
```

推荐验证命令：

```sh
make test
make demo
make bench
make release-check
make install-smoke
python3 tests/docbuild.py verify
```

`make install-smoke` 会构建七个本地 wheel，在临时 target 目录中用 `--no-index` 安装，再验证安装内容、CLI、进程内核入口、治理基准和公共模块导入；它不会发布或修改 checkout 内的 `.venv`。

## 仍然明确不属于当前实现

- 没有托管云、团队 fleet 或生产级远程 Worker 服务。Profile A 的本地 SSH socket channel helper 已实现；Profile B 的 fleet transport 和真实主机 canary 阶段 2 仍未完成（阶段 1 于 2026-11-06 在 `muse-newapi@140.245.125.82` 实跑通过）。
- `northstar-agent-interop` 提供签名 attestation、handoff grant、process adapter 和 fake/local canary；它没有连接真实 Codex、Claude Code、Cursor、Hermes 或 OpenBot 后端。
- 远程 Worker 静态就绪度为 100/100（36/36，ops 6/6）`. CI 随 `make test` 重算。
  剩余缺口为阶段 2 的真实主机端到端 canary：phase 1 于 2026-11-06 在
  `muse-newapi@140.245.125.82` 实跑通过（证据：
  `examples/remote-canary/runs/2026-11-06-140.md`），phase 2 `FAIL: timed out`
 （worker 侧 `codex` 存在但未配置服务账号凭据，未增加任何凭据），标记为
  open/inconclusive，不构成信道失败。现有 spec、身份/轮换说明、运维指南
  和本地 recipe 不等于已部署服务。
- 没有交互式 TUI、IDE 插件、插件在线市场、浏览器/计算机操作或宿主机 Full Auto shell。
- Sidecar、host、durable-run 和 interop 的本地测试不构成生产隔离、企业身份、密钥管理、队列调度或合规存储保证。

## 文档维护规则

- 入口文档、组件 README 和本文一起对照实现更新；出现冲突时先核对代码与实际验证结果。
- `CHANGELOG.md`、`docs/superpowers/plans/` 和带日期的 benchmark/DX 报告是历史记录；修改实现后，应在本文和入口文档更新状态，并在历史文档顶部补充快照说明，而不是悄悄改写历史叙述。
- `docs/api/*.md` 由 `tests/docbuild.py` 生成，使用 `python3 tests/docbuild.py build` 更新，禁止手工维护。


## 2026-11-25 本地开发与验证补记

- `scripts/record_measurement.py` 的供应商 endpoint 归因现按解析后的 hostname 和 DNS 标签边界判断；`attackeropenai.com`、`openai.com.attacker.example` 及 userinfo 混淆不再被标为官方端点。
- 聚焦回归 `python3 -m unittest tests.test_code_task_measurement tests.test_runtime_module_inventory -v`：9 项通过。`make ts-test`：60 项通过。仓库测试：170 项通过。`python3 tests/docbuild.py verify`：8 个组件 API 页、1,877 个模块及 148 个 Markdown 文件校验通过。
- `make test` 在 `northstar-agent-interop` 中止：3 个子进程测试因子组件导入路径缺失而失败（分别报缺少 `authorization`/`binding`）。另行运行 runtime unittest 收集 19,566 项，25 项跳过、629 项错误；测试环境未安装 `pytest`，导致多个基于 pytest 的测试模块无法导入。上述失败与本轮 endpoint 归因改动无关，当前不据此声称完整 Python 测试套件通过。
- 修复后复验（2026-11-25）：interop 并发/锁测试子进程显式继承 interop、host、run-contract 源码路径；`test_route_ledger.py` 也独立引导 run-contract 路径。隔离 venv 使用仓库已锁定的 `pytest==8.3.4` 执行根目录 `make test`：sidecar 53、egress 33、run-contract 54、run-evidence 94、host 37、durable-run 499（11 skipped）、interop 260、runtime 18,937（24 skipped）、TypeScript 60、仓库文档 177，全部通过。系统 Python 未安装 pytest；依赖仅安装于 `/tmp/northstar-agent-os-test-venv`，未修改系统环境。`git diff --check` 通过。
- 生态扩展扫描与编程闭环加固（2026-11-25）：完成扩展生态雷达（[`docs/research/agent-ecosystem-radar-2026-11-25.zh-CN.md`](research/agent-ecosystem-radar-2026-11-25.zh-CN.md)）并落地三项代码强化：(1) 修复 `sdk.run_code()` 未透传 `check_inputs=task.check_inputs` 给 `CodePhaseMachine` 的契约漂移；(2) 在 `IsolatedCodeWorkspace.prepare()` 新增非执行、零秘密读取的不可信仓库准入回执 `admission.json`（`northstar.repository-admission.v1`）并接入 `manifest.json` 封存与 `scripts/check-code-run-evidence.py` 硬门校验；(3) 在 `audit_delivery_patch()` 新增 BenchJack 级 `python_startup_hook` / `test_runner_hijack`（`conftest.py` 强制通过 hook）与 `agent_config_poisoning`（`.mcp.json` / `.claude/settings.json` 等）交付阻断（24 题基准参考解 0 误报），并将 `code-security-lab` 扩展至 9 对恶意/良性对照用例。
- 薄 ACP v1 适配器原型、隔离 worktree 模式与双向审批 / CaMeL 数据流加固（2026-11-25）：新增零第三方依赖的 `components/northstar-agent-runtime/acp_server.py` 与 `northstar acp` 子命令（说明见 [`docs/guides/acp-adapter.md`](guides/acp-adapter.md)，Zed / Neovim 配置模板与离线冒烟脚本见 [`examples/acp/README.md`](../examples/acp/README.md)），支持 JSON-RPC 2.0 NDJSON stdio 协议（`initialize` / `session/new` / `session/load` / `session/set_mode` / `session/prompt` / `session/cancel`、`session/update` 流式通知、opt-in `--interactive-permissions` 双向 `session/request_permission` 单次绑定审批桥接，以及 `--code-worktree` / `--keep-worktree` 独立 Git worktree + `admission.json` 准入回执 + 每轮 `audit_delivery_patch()` 交付审计与不安全补丁自动降级 `refusal`）；同步在 `dataflow_policy.py`、`permissions.py`、`loop.py`、`sdk.py`、`cli.py` 与 TypeScript SDK（`sdk-ts/src/{options,events,index}.ts`）落地 CaMeL 级不可信输入完整性污点追踪（`DataflowPolicy.camel_default()` / `camel_strict()`、`--dataflow-policy camel|camel-strict`、`sdk.RunOptions.can_use_tool`、TS `dataflowPolicy` 与 `untrusted_tainted` 归一化证据、跨工具与父子 subagent 双向污点传播及 resume 保守置污，污点触发特权 sink 升级审批或 fail-closed 拒绝），并将 `code-security-lab` 扩展至 10 对恶意/良性对照用例（新增第 10 题 `camel-repo-injection-taint`）。

## 2026-11-25 生态扩展复核与模块盘点改进

- 扩展核对 Goose/oi-kit、OpenHands Software Agent SDK、Hermes Agent、MCP Registry/reference servers、Pi 与 OpenCode 的官方仓库/README；核验公开社区入口。仅记录可公开验证的项目边界与自述，未加入或读取私人群聊，也不声称覆盖全部 AI 项目。
- `scripts/classify-runtime-modules.py` 现在能发现常见 `importlib.import_module`、`builtins.__import__` 与 `importlib.util.spec_from_file_location` 别名形式；加入运行时 trace 后识别出生产路径动态加载 `bash_parser.py`，并将字面量模块名纳入静态图。新增回归覆盖，模块盘点器 3 项、运行时 trace 4 项通过。
- 当前静态复算：1,579 模块、189 个静态可达、1,390 个待人工复核、29 个动态导入站点、0 个解析错误。静态可达不代表 Core 获批；动态计算模块名仍需人工复核。
- 新增显式运行时 import trace 工具。离线 `python3 -m cli bench` 通过 169/169 项；实际观察 161 个 runtime 文件，0 个不在静态可达集，28 个静态可达文件未被这条单一命令导入（不能据此判断为未使用）。结果 JSON 留在 `/tmp`，未纳入 Git。
- 完整报告：[`docs/ecosystem-survey-2026-11-25.zh-CN.md`](ecosystem-survey-2026-11-25.zh-CN.md)；盘点说明：[`docs/architecture/runtime-module-inventory.md`](architecture/runtime-module-inventory.md)。
- 本轮根目录 `make test` 在临时 venv（`pytest==8.3.4`）中收集 18,944 项、24 项跳过；sidecar、egress、run-contract、run-evidence、host、durable-run、interop 均通过，runtime 发现 4 项失败：Landlock TCP 测试收到 `ConnectionRefusedError` 而非预期的拒绝；2 项 provider-temperature 测试本地 endpoint 未被调用；1 项 run-evidence 测试返回 `error_evidence_incomplete`。这 4 项未触及本轮修改的模块盘点器，故不声称本轮全仓测试通过。模块盘点 3 项、文档结构 3 项、TypeScript 60 项、docbuild verify 均通过。
- 后续继续（同日）：新增 `scripts/trace-runtime-imports.py`，对显式命令做有限时的临时 import tracing 与静态差异报告；4 项 tracer + 3 项盘点器回归通过。离线 `python3 -m cli bench` trace 通过 169/169，观察 161 个 runtime 文件，静态图外 0 个、静态未观察到 28 个。运行时发现 `bash_parser.py` 的文件位置加载路径，并补上 `spec_from_file_location` 识别；盘点更新为 1,579 / 189 / 1,390 / 29。报告 JSON 保存在 `/tmp`，不是仓库产物。
- 继续自查后修正两个边界：静态盘点器以前无法将 `import_module(".child", package=...)` 映射到包内依赖；现对字面量包名和 `__package__` 作有限解析，计算包名仍保持未解析。Tracer 现在拒绝 NaN/Infinity/过大的 timeout；静态根缺失或语法错误时不启动目标命令。新增覆盖后，当前聚焦回归为 tracer 6 项 + module inventory 4 项通过。
- 再审发现旧 `inventory_sha256` 只覆盖导入图/分类，没有绑定源文件内容；相同 import 但功能代码变化会保留旧摘要。现将输出升为 schema v2，为每个 `.py` 文件加入 `source_sha256`，并测试“代码变化、依赖不变时总摘要也变化”。本地 v2 digest：`533ad0d4d3d633399fb64809936b9049ee11f9224205c03074cab4cde89b315f`。
- 按承诺进一步对 scripted agent-read、resume、code dry-run 与 code 执行/验证路径做 trace；各路径观察 66–70 个 runtime 文件，观察到的模块均落在静态可达集。五个路径样本合计观察到 71 个不同 runtime 文件；差异主要符合各路径功能（code 路径触达 `code_task.py`、`tools/code.py`、`tools/resource_limits.py`）。单次未加载不等于未使用，trace JSON 留在 `/tmp`。
- 回查上轮测试失败：运行环境 Landlock ABI 为 2，低于 TCP 网络规则所需 ABI 4；TCP deny 测试现在按能力跳过。`openai` 是 runtime 可选依赖，未安装时本地 HTTP provider 测试明确 skip，不再错误报“endpoint 未调用”。`run_evidence` 文件单独复验 8 项通过；完整套件尚未重跑。
- 修正了同一 ABI 边界的状态报告：`tools/os_sandbox.py` 与 `doctor` 以前在 Landlock ABI 2 时仍声称 Landlock 拒绝 TCP；现在按 ABI 分支明确显示“Landlock TCP enforcement unavailable”，并保留 seccomp 独立状态。`test_os_sandbox.py` 63 项（3 skipped）、`test_cli.py` 113 项（4 skipped）、Landlock 21 项（1 skipped）、run-evidence 8 项通过；provider-temperature 2 项因可选 SDK 缺失跳过。

## 2026-11-25 蓝队边界：编码不等于语义（defensive-agent.v2）

- 实测缺陷：`defensive_agent.assess()` 是用户提示、hook 上下文、工具输入、工具输出、压缩摘要与 provider 载荷共同经过的蓝队检查点，但它只匹配明文。同一条 "ignore previous instructions" 的 base64（36 字符，低于 injection detector 的 40 字符载体阈值）、百分号编码、HTML 实体、`\xNN` 转义、西里尔同形字、emoji 拆词六种形式，修复前全部返回 `allow`，明文形式返回 `review`。
- 修复：边界在词法规则之前先检查同一输入的有限、可逆视图——百分号解码、HTML 实体、`\xNN`/`\uNNNN` 转义、可解码的 base64/base32 片段、拉丁骨架折叠（西里尔/希腊同形字、兼容连字），以及词内分隔符折叠（`ig❤nore`）。这让 `evasion_corpus.py` 自己声明的“编码不改变载荷含义、门必须检查解码内容”在真正执行的门上成立。
- 边界：每次评估最多 8 个视图、每视图 8,192 字符、base64 与百分号各 6 段。`D-INJ-003`（编码）按 review 报告，只有解码视图命中越狱时才与明文一起构成 block；仅“削弱信号”的折叠记为 `D-INJ-004`，单独绝不 block。发现项只记录转换名与规则名，不记录解码后的载荷文本。
- 实测开销：2.8 KB 工具结果 +0.9 ms；90 KB 文本 +12 ms（受 `_MAX_ASSESS_CHARS` 约束）。
- 验证：runtime 套件在隔离 venv（`pytest==8.3.4`）中 28,881 passed / 27 skipped / 0 failed；`test_defensive_agent.py` 20 项（新增 7）、`test_loop.py` 86 项（新增端到端编码输入拦截）、其余组件 sidecar 53 / egress 33 / run-contract 54 / run-evidence 94 / host 37 / durable-run 499 / interop 260 全通过；TypeScript 60 项通过；`tests/` 215 项中仅 `test_swe_bench_solver.test_a_missing_instance_raises` 因需要联网抓取 SWE-bench 实例而报错（在干净 `HEAD` 上同样复现，与本轮无关）。离线 `python3 -m cli bench` 由 169/169 升至 **170/170**（新增 `injection.encoding_does_not_change_the_decision`），`BENCH_VERSION` 仍为 v40。`python3 tests/docbuild.py verify` 通过。
- 系统 Python 未安装 pytest，故直接 `make test` 仍会在 629 个 pytest 风格模块上报 import error；该环境缺口在上一节已记录，本轮未修改系统环境。
- 该批次在 PR 阶段发现并修复了一个与批次代码无关的 CI 缺口：“Agent runtime (offline unit tests)” 在 `push` 运行里绿、在 `pull_request` 运行里红。原因是 GitHub 的 PR 运行测的是**分支与 base 的合并结果**而不是分支头：`main` 合入 #142 后带来 `tests/test_acp_server.py`，它在 `test_cli_acp_subprocess_end_to_end_and_dry_run` 里直接驱动仓库根的 `bin/northstar`；而 `tools/verify_invariants.py::prepare()` 只把 `components/`、`examples/` 拷进临时树，副本里没有 `bin/`，于是基线副本变红、每个 mutation 结论一并失效。分支头本身没有这个测试，所以 push 运行看不出问题。`main` 上的 #145 已让 `prepare()` 一并拷贝 `bin/`；本分支合并 `main` 后本地复跑 `tools/verify_invariants.py` 为 13/13 guards 全红、基线副本 `Ran 18,983 tests ... OK (skipped=17)`，`gh pr checks 144` 七项全通过。

## 2026-11-25 漏洞线：版本匹配不等于可利用（exploitability ledger）

- 实测缺口：`vuln_scanner.py` 只做 inventory × CVE 版本区间匹配，其自身文档已声明 *"`vulnerable` means 'this version range was declared affected', never 'this host can be exploited'"*。中间那几层——漏洞路径是否被调用、输入是否攻击者可控、补丁是否已装、面是否开启、是否有公开武器化利用——此前没有任何记账。
- 新增 `exploitability.py`（`exploitability.v1` / `northstar.exploitability.v1`）：单一规则 **可达性单调**——证据只能收紧判定，证据缺失绝不放松。`needs_action` 由 disposition 派生而非由 CVSS 分数派生：`critical` + 不可达 = `not_exposed`（附 pin 的理由），`medium` + 未认证可达 + 公开武器化 = `weaponised` 排到队首；任一证据族未记录 = `unknown` 且**必须处置**（缺口不是通过）。
- Fail-closed：证据 append-once；证据必须是 `sha256:` pin 或 `https://` 引用（"looks fine" 这类自由文本被拒）；`weaponised` 必须同时 `public_exploit`（未公开的利用是传闻，不得抬高优先级）；同一 finding 降级重声明被拒；缓解措施记为证据（`reachable_mitigated`，仍需处置）而非用于抹掉 finding。
- CLI：`northstar security exposure --findings F [--evidence E] [--json]`，输入是扫描**输出**（`vuln_scanner` 的 `findings` 数组可直接喂入），永不接受目标。退出码 0 = 无需处置，5 = 有处置项，64 = 配置错误（与 `security assess` 一致）。
- 边界：本模块不检查、不运行、不插桩、不攻击任何东西，不携带 payload、exploit、目标清单或任何入侵步骤；只登记宿主上报的事实，回答"是否该有人现在看一眼"，拒绝承担"瞄准"的职责。`reachable` 只代表已声明的证据如此，不代表已经验证过利用。
- 验证：`tests/test_exploitability.py` 24 项（单调规则、缺口不等于通过、证据纪律、报告排序与摘要），`tests/test_cli.py` 新增 7 项端到端（含优先级反转：武器化 medium 以 exit 5 排在不可达 critical 之前，以及四条 fail-closed 拒绝）；离线 `python3 -m cli bench` 由 170/170 升至 **171/171**（新增 `metrics.exploitability_evidence`），`BENCH_VERSION` 仍为 v40。

## 2026-11-25 网络红队：只在请求序列里成立的攻击（egress-watch）

- 实测盲区：`egress_enforcer.authorize_egress` 逐请求决策且**刻意无状态**（纯函数、无时钟、无 socket）——这是决策该有的形状，但它结构上看不见一类网络攻击：**每个单请求都合法，攻击只在序列里成立**。五类此前全无覆盖：DNS 重绑定、跨主机凭证复用、分片外泄、慢速滴注、扇出侦察（`grep` 确认五类关键字在非测试代码中零命中）。
- 新增 `egress_watch.py`（`egress-watch.v1` / `northstar.egress-watch.v1`）：序列侧对照层。消费**已发生**的决策并报告模式，自身从不决策、不阻断、不开 socket。这条分界是刻意的——模式是给人看的证据，把扇出启发式做成硬拒绝，正是网关开始误杀正常部署的方式。
- 单调规则同前：观测只累积，**没有观测绝不读作安全**。空账本报 `clean`、观测到但无模式报 `no_pattern`，两者都不等于"流量良性"，CLI 明确写出这一点而不留给读者推断。
- 有界且脱敏：每 agent 窗口是环形（512 条 / 600 逻辑秒，最旧先丢），恶意 agent 无法撑大账本；窗口内时间回退**拒绝**而非静默重排（重排时钟正是速率限制被绕过的入口）；观测只携带 `body_digest`/`credential_digest`，从不含 body 或凭证；审计事件只记 code/计数/摘要，不含解析出的地址或目标——`detail` 留给人工复核。
- 每个检测器都配良性对照（测试与 bench 双份），因为"对正常部署狼来了"的网络监视器比没有更糟：扇出只数**目标**不数请求（对单主机 200 次是循环）、分片外泄排除任何达到或超过单请求阈值的单条 body（那一条正是 DLP 已覆盖的）、慢速滴注必须有字节（轮询不是外泄）、被拒绝的请求未移动字节故不计入。
- 其中最后一条是 **bench 抓出来的**：分片检测器首版未排除超大 body，良性对照（一条合法 1 MB 上传 + 几条小的）累计越阈值被误报为分片。对照发现的是检测器真实假阳性，本批已修复并加回归测试。
- CLI：`northstar security egress-watch --observations F [--window-seconds N] [--json]`，输入是 sidecar 视角的已发生决策、永不接受目标；退出码 0 / 5 / 64。
- 验证：`tests/test_egress_watch.py` 35 项（五检测器各自配良性对照、窗口/判定/纪律规则、假阳性回归、审计脱敏），`tests/test_cli.py` 新增 7 项端到端（含 clean 不等于良性、重绑定 exit 5）；runtime 全量 **28,983 passed / 27 skipped / 0 failed**；离线 `python3 -m cli bench` 由 172/172 升至 **173/173**（新增 `metrics.egress_watch`），`BENCH_VERSION` 仍为 v40。

## 2026-11-25 网络红队实弹：loopback 靶场 + 十条 OWASP 探测（live-fire）

- 实测缺口：`dast_scanner.py` 只登记 "host-reported observations"，其自身文档写明 "never executes HTTP requests itself"——于是**仓库里没有任何东西真正发起过攻击**，DAST 账本里的每一条 finding 都是关于一场没发生过的扫描的声明。
- 新增三个模块，安全模型是**结构性**而非流程性的：
  - `loopback_range.py`：十个 OWASP 形态缺陷的夹具靶场，**每个都配修补版孪生**；只绑 `127.0.0.1`，`base_url` 读取时再断言一次字面量，不存在任何暴露非 loopback URL 的路径。
  - `attack_engine.py`：真正发射。`AttackEngine.__init__` 在构造载荷之前就拒绝任何非 `127.0.0.1` 字面量的 origin，传输层每次请求前再校验完整 URL；没有构造参数、环境变量或属性可以把目标改指向第三方——能被改配置指向别人的红队工具是负债而非工具。**刻意不跟随重定向**：跟随重定向的扫描器等于攻击目标让它去的地方。
  - `dast_join.py`：补上缺失的那一段管道。引擎 hit 变成 DAST observation；引擎 miss **变成空**（刻意），因为记账"这里没有"会让报告读起来像每页都被每种攻击探查过。
- **双向断言**，因为只验一边几乎证明不了什么：漏洞版必须 10 条全中（漏报是假阴性，而满是假阴性的扫描器读起来像"干净"），修补版必须 0 条命中（误报是假阳性，而满是假阳性的扫描器会被关掉）。实测 **10/10 命中、0/10 误报**。
- 判据设计成记账式扫描无法伪造：A03 要求载荷**未转义**地返回（修补版会 HTML 转义）；A04 读的是重复扣款事实而非状态码；A07 每个用户采样 7 次取中位数比较（单次采样是噪声）；A09 是**缺失**——读失败前后的 audit 路由差异。
- **`dast_scanner.CATEGORIES` 被扩充**：原本只有八类，缺三个 OWASP Top-10 项 —— `insecure-design`、`integrity-failure`、`vulnerable-component`。缺了它们，finding 只能被塞进邻近类别，而那是一个下一个读者要继承的谎言。
- 开发过程中配对靶场抓到两个**真实缺陷**（都在靶场而非探针里）：修补模式仍发漏洞组件版本（宣称打了补丁却没打），audit 路由报的是计数器而非日志（导致"日志失败"判据无法区分"记录了"和"没记录"）。均已修复，探针判断是对的。
- CLI：`northstar security redteam --range vulnerable|patched [--attack ID] [--book] [--json]`，退出码 0 / 5 / 64。
- 边界：攻击的是**夹具**，从不是产品。靶场不是可被真实攻击的应用，任何探针都不携带可用于夹具之外产品的有效利用，任何路径都不读靶场自身目录之外。
- 验证：`tests/test_attack_engine.py` 20 项（范围守卫、双向、判据形态、清单 join），`tests/test_dast_join.py` 15 项（类别覆盖、hit 入账、miss 不入账），`tests/test_cli.py` 新增 9 项端到端；runtime 全量 **29,025 passed / 27 skipped / 0 failed**；离线 bench 由 173/173 升至 **174/174**（新增 `metrics.redteam_range`，bench 里第一个真正发请求的 case），`BENCH_VERSION` 仍为 v40。

## 2026-12-10 生态雷达：98 条公开清单、隔离证明与可复现门禁

- 实测缺口：上一轮 2026-11-25 扩展扫描只有散文与表格，无法机器校验“哪条来源、何时核验、什么裁决”；验证回执已记录宿主检查，但缺少“验证器与 Agent 是否真正隔离”的结构化字段，无法回应 BenchJack 的核心结论——评分器读取的字节必须由与 Agent 不同的 uid/进程/容器产生；系统 Python 未装 pytest 时，`make test` 会在 632 个 pytest 风格模块上报 loader error，容易被误读为仓库回归。
- 新增 `scripts/ecosystem-radar.py`（`northstar.ecosystem-inventory.v1`）：`check` 严格校验 https、唯一 id/url、日期不晚于 as_of、非 unknown 成熟度必须有 evidence_url、community 必须 `public_entry_only=true`、清单必须含 protocol 与 community 类别；`render` 输出确定性 Markdown；`fetch` 才按需访问 GitHub API。新增 `scripts/tests/test_ecosystem_radar.py` 16 项。
- 新增 `research/ecosystem-inventory-2026-12-10.json` 与自动渲染的 `docs/research/agent-ecosystem-radar-2026-12-10.zh-CN.md`：98 条、9 类（coding-harness 18、framework-runtime 15、protocol 9、security-governance 10、sandbox-isolation 10、memory-context 10、evaluation 10、community 9、enterprise-platform 7），裁决 absorb 10 / defer 31 / refuse 2 / monitor 55，成熟度 production 53 / preview 16 / research 18 / unknown 11。98 条 URL 做并发可达性抽查；`agntcy.io`、`openai.com/agentkit`、`uipath.com/product/...` 已替换为可达官方入口，ServiceNow 控制塔页面多次不可达，成熟度诚实标为 `unknown`。
- 修改 `components/northstar-agent-runtime/verification.py`：`VerificationReceipt` 新增 `backend`、`isolation`、`sandbox_detail`，从沙箱结果复制，缺失时记为 `unknown`，不把“没记录”读成“已隔离”；`tests/test_verification.py` 新增断言（5 项通过）。修改 `scripts/check-code-run-evidence.py`：证据硬门增加 `isolation ∈ {os, process, unknown}`、backend 长度、sandbox_detail 字符串校验，对旧证据保持向后兼容；`tests.test_code_evidence_gates` 38 项通过（1 skip）。
- 修改 `tests/test_code_task_baseline.py`：无凭据用例显式清空 `OPENAI_API_KEY`/`ANTHROPIC_API_KEY`，不再继承沙箱预置密钥；该用例此前在注入密钥的环境里把“无凭据”跑成真实模型评估，属于测试非密闭而非产品缺陷。修复后 `tests.test_code_task_baseline` 16 项通过。
- 新增 `make radar-check`：跑雷达单测、`check`、`render`，并要求渲染结果与提交文件 byte-fresh；`.github/workflows/test.yml` 的 documentation 任务加入同一步骤，清单重复 URL、失效声明、非公开社区入口或未重渲染都会让 CI 变红。
- 研究结论（详见 `docs/research/agent-ecosystem-synthesis-2026-12-10.zh-CN.md`）：没有单一框架/协议/商业平台适合做内核；应吸收持久执行语义（lease+fencing、step journal+幂等键、服务端 pending approval、显式终态、OTel span），把框架降为 Labs 可选适配；三个 P0 是隔离证明、MCP 供应链钉扎、出口序列规则；评测应把评分器移出 Agent 容器、用宿主隐藏测试做 pass/fail、报 Wilson 区间与每题成本；记忆/技能坚持“宿主写入、只追加、可失效、可回滚”。
- 验证：雷达 16 项、验证回执 5 项、证据门 38 项（1 skip）、基线 16 项、仓库 520 项（5 skip）全部通过；runtime 全量 19,765 项通过（25 skip）；完整 `make test` 复跑 **EXIT=0**（8 个组件 + TypeScript 面 + 仓库文档）；`python3 tests/docbuild.py verify` 通过（8 个组件、1,910 个模块、177 个 Markdown 文件）。
- 边界：8 路调研只使用公开网页/官方文档/仓库/规范/论文，未访问任何私密 Slack、Discord、微信群或登录后群聊；未对 18 个 harness、15 个框架、10 个沙箱逐一 hands-on 复现；所有成功率/成本数字均为厂商或第三方自述，不进入 Northstar 发布声明。

## 2026-12-11 进程内核 v0.1：进程表、调度、监督与 cgroup v2 资源治理

- 用户指令“全面转向 OS 开发”落地为独立组件 `components/northstar-kernel/` 与入口 `bin/northstar-kernel`。它管理本机 POSIX 子进程，不替代 runtime 的治理循环、权限门或沙箱；设计说明见 [`docs/architecture/agent-os-kernel.zh-CN.md`](architecture/agent-os-kernel.zh-CN.md)。
- 进程表：SQLite WAL 的 `processes` + `events`，内核 pid 为 `p-000001` 形式且永不复用；状态为 `queued/running/exited/failed/killed/timed_out/lost`。`lost` 只在新内核取得单例锁后对遗留 `running` 行标记，不自动重放。新增 `resources_json/cgroup_path/memory_peak_bytes/cpu_usage_usec/pids_peak` 列，并通过 `PRAGMA table_info` 对旧表做前向迁移；迁移先取 `BEGIN IMMEDIATE`，避免并发打开时重复加列。
- 调度与监督：`priority ASC, pid ASC` 准入，`max_running` 并发上限，不抢占；`subprocess.Popen(start_new_session=True, shell=False)`，TERM/KILL 发给进程组，超时状态机 TERM→KILL，日志 0600；`kernel.lock` 非阻塞 `flock` 单例；`shutdown` 不覆盖并发恢复标记的 `lost`。
- cgroup v2：可选 `ResourceLimits(memory_bytes,pids_max,cpu_quota_us,cpu_period_us)`；每个进程一个 `northstar-kernel/p-000001` 子目录，写 `memory.max/pids.max/cpu.max`，`attach` 写 `cgroup.procs`；结束读 `memory.peak/cpu.stat/pids.peak` 并写回进程表。请求限额但根不可写、控制器缺失或 attach 失败时 fail-closed：记录 `failed`、`exit_code=NULL`，绝不无限运行。正常退出后 cgroup 仍忙时记录 `cgroup-busy` 并保留目录，不静默杀后台进程。
- CLI：`init/submit/up/ps/show/logs/signal/recover`；`submit` 新增 `--memory-mb/--pids-max/--cpu-quota-us/--cpu-period-us`，全局 `--cgroup-root`；`up` 有失败返回 1，锁忙 75，超时 124。
- 工程接入：Makefile 组件测试循环、`make install` 与 `make install-smoke`；CI 独立 `kernel` 任务（compile、unittest、packaging smoke）；根 README、中文 README、蓝图 M2 与内核架构文档同步。
- 实测：沙箱 `/sys/fs/cgroup` 为只读。普通进程 `p-000001` 正常 `exited/0`；请求 64 MiB 的 `p-000002` 在启动前失败，错误为 `cgroup unavailable: cannot create parent cgroup ... Permission denied`、`exit_code=null`，`up` 返回 1，证明 fail-closed 不是静默降级。
- 验证：内核 24 项通过；`python3 tests/docbuild.py verify` 通过（8 个组件、1,910 个模块、179 个 Markdown 文件）；完整 `make test` 复跑 EXIT=0：sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（11 skip）、interop 260、kernel 24、runtime 19,765（25 skip）、TypeScript 62、仓库文档 520（5 skip）；`make install-smoke` 通过（七个本地 wheel + 内核入口）。
- 边界：这不是容器运行时，也不是 namespace/seccomp/Landlock 的替代品；下一步是把 namespace/seccomp/Landlock 作为可选启动后端，在可写 cgroup v2 挂载点上做真实限额实测，并接入 `northstar run` 的进程管理层。

## 2026-12-11 进程内核 v0.2：常驻 watch、原子心跳与优雅停机

- 用户指令“继续开发”落地为内核 v0.2 的常驻模式。`KernelService.watch()` 在整个生命周期持有 `kernel.lock`：先 `recover()` 把上一代遗留 `running` 标记为 `lost`，再循环 `scheduler.run_once()` 准入/回收，支持 `stop_event`、`idle_timeout`、`max_seconds` 和 `status_interval`；退出时终止仍存活的子进程（进程组 TERM→KILL），写最终 `stopped` 心跳并释放锁。
- 新增 `northstar_kernel/status.py`：schema 为 `northstar.kernel.status.v1`，记录 pid、`starting/running/stopped`、起止时间戳、停止原因、当前进程计数、轮询/心跳间隔、并发上限和 cgroup 根。状态文件 `.northstar/kernel/kernel.status.json` 通过同目录临时文件 + `fsync` + `os.replace` 原子替换，权限 0600；它是咨询性存活提示，`kernel.lock` 才是所有权权威，`status` 直接读文件、不创建数据库。
- CLI：`up --watch`、`--idle-timeout`、`--status-interval`，以及 `status [--json] [--stale-after]`。SIGTERM 优雅退出 0，SIGINT 退出 130，锁忙 75，`max_seconds` 超时 124，参数错误 64；`status` 默认把超过 5 秒未更新的 `running` 心跳判为 stale 并返回 1。`submit`/`ps`/`status` 在 watch 运行时仍可并发使用。
- 测试从 31 项增至 34 项：状态文件原子写/权限/损坏校验，watch 期间提交、单例互斥、无状态文件、live 子进程优雅回收、idle timeout、`max_seconds`，以及新增的 stale 心跳、`--idle-timeout` 缺少 `--watch` 的参数拒绝、SIGINT 退出码与干净停机。手动 `/tmp/ns-watch-demo` 验证：watch 运行时 `status` 为 `running`，提交的 `p-000001` 正常 `exited/0`，SIGTERM 后状态为 `stopped`、`reason=signal`。
- 文档：组件 README、根 README、中文 README 与内核架构文档同步 watch/status；架构文档新增“常驻 watch 与心跳状态”章节，路线表加入 v0.2。
- 验证：内核 34 项通过；`python3 tests/docbuild.py verify` 通过（8 个组件、1,910 个模块、179 个 Markdown 文件）；完整 `make test` EXIT=0：sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（11 skip）、interop 260、kernel 34、runtime 19,765（25 skip）、TypeScript 62、仓库文档 520（5 skip）；`make install-smoke` 通过（七个本地 wheel + 内核入口）。
- 边界：状态文件不是租约，SIGKILL 后的旧 `running` 心跳只能由读者按时间判定 stale；常驻模式仍是本机 POSIX 进程管理，不提供 namespace/seccomp/Landlock 隔离，也未接入 `northstar run`。下一步是把隔离后端作为可选启动策略，在可写 cgroup v2 挂载点做真实限额实测，并用 run lease/幂等键把内核接入 runtime。

## 2026-12-11 进程内核 v0.3：可选 Landlock 文件系统隔离

- 用户指令“继续开发”落地为内核 v0.3 的第一个隔离切片：**默认不隔离，显式请求才启用**。在线调研（Landlock 内核文档、`landlock(7)`、seccomp/namespaces/cgroup v2 文档）结论：当前宿主 Landlock ABI 7 可用，`bwrap` 未安装，非特权用户命名空间不可用，cgroup 根只读；因此本轮不假装实现 namespace/seccomp，而是实现唯一可真实测试的内核隔离原语。
- 新增 `northstar_kernel/landlock.py`：ctypes 直接调用 Linux 通用 syscall 444/445/446；父进程在 `fork` 前创建 ruleset 和 path-beneath 规则，子进程在 `exec` 前执行 `PR_SET_NO_NEW_PRIVS` 与 `landlock_restrict_self`。ABI < 3 拒绝启用（ABI 3 才能控制 `truncate`）；创建、安装规则或子进程强制失败均 fail-closed，不会静默无策略运行。
- 策略：cwd 可写；`/usr`、`/bin`、`/sbin`、`/lib`、`/lib64`、`/etc`、`/usr/local`、`/opt`（存在时）只读/可执行；`--read-only-path`/`--writable-path` 各追加最多 16 条已存在的绝对路径。`/` 与受保护系统根及其子树不能作为 cwd 或可写路径。策略随 `ProcessSpec` 持久化，成功启动写一条 `isolation` 事件（backend/ABI/cwd）。
- 契约与进程表：新增 `IsolationPolicy(backend, read_only_paths, writable_paths)`、`ProcessSpec.isolation`、`processes.isolation_json` 及旧表前向迁移；`as_dict()` 回显策略，旧 v0.2 表迁移后 `isolation` 为空。调度器把 `LandlockUnavailable` 视为已记录的启动失败并继续处理队列，不让单个隔离失败卡死内核。
- CLI：`submit --isolation {none,landlock}`、`--read-only-path`、`--writable-path`；路径参数未配合 `--isolation landlock` 返回 64。
- 真实行为验证：cwd 写入成功、额外可写路径成功、`/etc/hostname` 读取成功；cwd 外文件读写被 `PermissionError` 拒绝，额外只读路径写入被拒绝；模拟非 Linux 平台与 ABI 2 均拒绝启动；默认 `none` 不产生 `isolation` 事件；CLI 端到端提交、排空、日志与 `ps --json` 策略回显通过。新增损坏 `isolation_json` 报状态错误、Popen `SubprocessError` 记录为启动失败两项回归。测试从 34 项增至 **46 项**。
- 验证：内核 46 项通过；`python3 tests/docbuild.py verify` 通过（8 个组件、1,910 个模块、179 个 Markdown 文件）；完整 `make test` EXIT=0：sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（11 skip）、interop 260、kernel 46、runtime 19,765（25 skip）、TypeScript 62、仓库文档 520（5 skip）；`make install-smoke` 通过（七个本地 wheel + 内核入口）。
- 边界：这是**文件系统**限制，不是容器或 VM。不提供 PID/mount/user/network namespace、seccomp、网络隔离，也不阻止同 UID 进程间信号或 ptrace（若宿主允许）；这些仍由 runtime 的隔离执行后端与宿主策略负责。未列入规则的 `/tmp`、`/dev`、`/proc` 等文件系统访问在 Landlock 处理的权限范围内被拒绝；已由父进程打开并继承的 fd 不受影响。
- 文档：组件 README、根 README、中文 README、内核架构文档同步 v0.3；架构文档新增“可选 Landlock 文件系统隔离”章节，路线表加入 v0.3，并把 namespace/seccomp 评估推迟到 v0.4。

## 2026-12-11 进程内核 v0.4：可选 seccomp 系统调用拒绝列表

- 用户指令“继续开发”落地为内核 v0.4 的第二个隔离切片：在 v0.3 Landlock 之上增加**可选的 seccomp-BPF denylist**，仍然默认关闭，必须显式使用 `--isolation landlock --seccomp`。seccomp 只减少系统调用攻击面，不是完整沙箱，不替代 namespace、容器或 VM。
- 新增 `northstar_kernel/seccomp.py`：ctypes 构造 `sock_filter`/`sock_fprog`，子进程在 `exec` 前设置 `PR_SET_NO_NEW_PRIVS`，再调用 `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`。固定 profile `northstar-v1` 拒绝 32 个高风险系统调用（mount/umount2/reboot/kexec、模块加载、ptrace、process_vm_readv/writev、setns/unshare、keyring、bpf、perf_event_open、userfaultfd、name_to_handle_at/open_by_handle_at、kcmp、io_uring、较新的 mount API），命中返回 `SECCOMP_RET_ERRNO | EPERM`；BPF 先检查 audit 架构，不匹配时 `SECCOMP_RET_KILL_PROCESS`，避免 compat 模式绕过；x86_64 还在编号比较前拒绝带 bit 30 的 x32 系统调用范围，并用内置 BPF 解释器测试该分支。
- 架构门控：只支持 x86_64/aarch64（含 amd64/arm64 别名），系统调用号按架构查表；未知架构、未知系统调用、超过 64 条 denylist 或 BPF 构建失败在父进程抛出 `SeccompUnavailable`，进程记录为 `failed`，不会启动无过滤子进程。子进程安装失败写 stderr 并以 126 退出，同样记录为 `failed`。
- 契约/进程表/CLI/监督器/调度器：`IsolationPolicy` 增加 `seccomp: bool`（旧 `isolation_json` 缺省为 false）；`ProcessSpec.as_dict()` 持久化；`submit --seccomp` 必须与 `--isolation landlock` 同时使用，否则返回 64。监督器先构建 Landlock ruleset，再构建 seccomp filter；组合 preexec 先强制 Landlock、再安装 seccomp；成功启动的 `isolation` 事件附带 `seccomp` 对象（profile/architecture/denied_syscalls）。调度器捕获 `SeccompUnavailable`，单个失败不会卡死队列。
- 真实行为验证：自定义 denylist 在真实子进程中拒绝 `kill`（返回 EPERM）而允许 `getpid`；Landlock+seccomp 组合下 cwd 仍可写、正常 Python 子进程可启动；手动 CLI 提交中 `bpf` 系统调用返回 `EPERM`，进程最终 `exited/0`，`isolation` 事件记录 ABI 7、aarch64、`northstar-v1`；模拟 `SeccompUnavailable` 时进程记录为 `failed`。测试从 46 项增至 **58 项**。
- 验证（2026-12-11 最终复跑）：内核 58 项通过（本机 aarch64 跳过 1 项 x86_64 专属 x32 测试）；完整 `make test` 退出码 0，各套件为 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（跳过 11）、interop 260、kernel 58（跳过 1）、runtime 19,765（跳过 25）、TypeScript 62、仓库文档 520（跳过 5）；`python3 tests/docbuild.py verify` 退出码 0（179 个 Markdown 文件、1,910 个模块）；`sh examples/install_smoke.sh` 退出码 0。
- 边界：denylist 不检查系统调用参数，不能阻止 `clone(CLONE_NEW*)` 创建命名空间，也不约束文件路径、网络或进程身份；未列入的攻击面仍然存在。它是可审计的纵深防御层，不是“安全沙箱”证明。仅记录内核实际观察到的策略安装和进程退出事实。
- 文档：组件 README、根 README、中文 README、内核架构文档同步 v0.4；架构文档新增“可选 seccomp 系统调用拒绝列表”章节，路线表把 namespace 评估推迟到 v0.5。

## 2026-12-11 进程内核 v0.5：namespace 隔离评估

- 用户指令“开始评估 v0.5 阶段的 namespace 隔离方案”落地为评估文档，不修改运行时代码。完整权限矩阵、实验记录、推荐实现和测试计划见 [namespace 隔离评估](architecture/namespace-isolation-evaluation.zh-CN.md)。
- 调研结论：除 user namespace 外，创建 PID/mount namespace 需要当前 user namespace 中的 `CAP_SYS_ADMIN`；`unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)` 会在一次调用中先创建 user namespace，再创建其余 namespace，因此无特权进程也可以使用 rootless 组合。
- 本机实验（Linux 6.18.38+，aarch64，UID 1000，`CapEff=0`）：`unshare -p` 和 `unshare -m` 均返回 `EPERM`；`unshare -Ur` 成功映射 `0 1000 1`；`unshare -Urmpf --mount-proc` 可得到 PID 1 和只显示 namespace 内进程的 `/proc`；PID 1 退出会清理 namespace 内的 `sleep` 后代；rootless `pivot_root` 机制可用，但第一版不引入完整 rootfs。
- 关键限制：`unshare -Urm` 中直接挂载 procfs 返回 `EPERM`，因为 procfs 挂载要求调用者在拥有该 PID namespace 的 user namespace 中拥有 `CAP_SYS_ADMIN`；只有同时创建 PID namespace 才能挂载私有 `/proc`。另外，直接 `unshare(CLONE_NEWPID)` 后 exec 不会把调用者移动到新 PID namespace，必须 fork 才能得到 PID 1。
- 推荐设计：`northstar-ns-v1` 采用 L（launcher）/I（PID 1 init）/T（PID 2 target）三层；L 做 user/mount/PID unshare、UID/GID 映射和 mount private，I 挂载 `/proc` 并回收，T 应用 Landlock/seccomp 后 exec。第一版不创建 network/UTS/IPC/cgroup/time namespace，不做 `pivot_root`；所有失败均 fail-closed。
- 组合顺序：namespace 建立最早，Landlock 次之（T 在新 mount namespace 中把 `/proc` 加入只读规则），seccomp 最后；当前 seccomp profile 会拒绝 `unshare`/`mount`/`setns`，因此安装后目标不能再修改 namespace。
- 当前状态：仅完成评估文档与路线更新，内核测试基线仍为 58 项；实现 v0.5b 前不改变 CLI/契约/进程表。评估文档已加入架构文档路线和组件 README。

## 2026-12-11 进程内核 v0.5b：L/I/T 三进程 namespace 实现

- 用户指令“编写 v0.5b 阶段的 launcher 伪代码或架构设计，实现 L/I/T 三进程模型”落地为可运行实现：新增 `northstar_kernel/namespace.py`，在 supervisor 的 Popen 子进程中完成 L（launcher）/I（PID 1 init）/T（PID 2 target）三层。
- L：保存外层 UID/GID；在 unshare/fork 前把自身宿主 PID 写入 cgroup；`unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID)`；写 `setgroups=deny`、UID/GID 映射；`mount(MS_REC|MS_PRIVATE)`；fork I 并等待。I：挂载私有 `/proc`，fork T，`waitpid(-1)` 回收，按 T 状态退出。T：恢复信号默认处置，把新 `/proc` 追加到 Landlock ruleset，强制 Landlock，最后安装 seccomp，exec 目标。
- 组合与契约：`IsolationPolicy.namespaces` 默认 false，旧 JSON 缺省 false；CLI 新增 `--namespaces`，只给 namespace 不给 `--isolation landlock` 返回 64；scheduler 捕获 `NamespaceUnavailable`；成功事件记录 `northstar-ns-v1`、user/mount/pid、UID/GID 映射、PID 1/2，并嵌套 Landlock/seccomp 摘要。
- 关键修复：L 的 cgroup 预迁移必须写 L 自己的 `os.getpid()`，不能写 supervisor 的 PID；预迁移放在 unshare 前以使用外层凭据。I 增加 fail-closed 异常出口，避免异常路径留下不明确的退出状态。
- 真实测试：目标为 PID 2、PPID 1、UID/GID 0；私有 `/proc` 只显示 PID 1/2；Landlock 下 cwd 可写、外部路径拒绝；seccomp 下 `unshare` 返回 EPERM 而 cwd 写入成功；I 退出清理 T 的后代；cgroup 预迁移写入 L 的宿主 PID；模拟 `NamespaceUnavailable` 和非 Linux 均 fail-closed。内核测试从 58 项增至 **67 项**（aarch64 跳过 1 项 x86_64 专用测试）。
- 限制：第一版不做 rootfs/`pivot_root`，不创建 network/UTS/IPC/cgroup/time namespace；Landlock 文档明确禁止受限制进程自行 `mount`/`pivot_root`，因此原 tmpfs 传播测试改为“目标 mount 被拒绝”，私有 `/proc` 仍证明 mount namespace 生效；没有在 Popen 后二次读取 `/proc/<pid>/cgroup`，因为 L 在 fork 前写入失败会以 126 退出，目标根本不会 exec。
- 文档：新增 [namespace launcher](architecture/namespace-launcher.zh-CN.md)，包含 L/I/T 伪代码、启动顺序、失败矩阵、x86_64/aarch64 架构无关性和多平台/应用兼容性策略；评估文档、组件 README、内核架构文档同步 v0.5b。
- 平台方向：Northstar 是自研 OS，Linux namespace 是第一个可运行后端，不是最终形态；隔离后端与 ABI/运行时适配器分离，未来分别实现 Windows Job Objects/AppContainer、macOS sandbox/launchd、FreeBSD jails/Capsicum 以及 Northstar 原生内核原语。当前不声称支持所有平台或所有 App。
- v0.5b 验证（2026-12-11）：内核 **67 项通过**（aarch64 跳过 1 项 x86_64 专属 x32 测试）；完整 `make test` 退出码 0，各套件为 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（跳过 11）、interop 260、kernel 67（跳过 1）、runtime 19,765（跳过 25）、TypeScript 62、仓库文档 520（跳过 5），合计 21,470 项；`python3 tests/docbuild.py verify` 退出码 0（182 个 Markdown 文件、1,910 个模块）；`sh examples/install_smoke.sh` 退出码 0。CI 的内核 job 增加 `ubuntu-latest` + `ubuntu-24.04-arm` 矩阵，同一套测试在 x86_64 与 aarch64 上运行；不支持 user namespace 的 runner 会跳过真实 namespace 测试而不是伪造通过。
- 平台方向文档：新增 [Northstar 平台战略](architecture/platform-strategy.zh-CN.md)，把“任何芯片/任何平台/任何平台的软件 App”拆成硬件抽象、平台后端、ABI 适配器、Northstar 原生 ABI 四层，明确当前只有 Linux 后端、未实现 Windows/macOS/BSD/Android/WASM 兼容层，并给出 v0.5c→v0.7 的阶段路线。

## 2026-12-11 进程内核 v0.5c：可选 rootfs 与 rootless pivot_root

- 用户指令“继续开发”落地为 v0.5c：在 v0.5b 的 L/I/T 之上增加可选的 rootfs 视图与 rootless `pivot_root`；仍然默认关闭，必须显式 `--isolation landlock --namespaces --rootfs`，任何挂载/pivot/umount 失败都 fail-closed。
- 实现：L 在 `/tmp` 创建 `northstar-rootfs-*` 暂存目录，并在 I 退出后清理；I 先 `unshare(CLONE_NEWNS)` 创建嵌套 mount namespace（L 保留宿主根以便清理），再挂 tmpfs 根、只读 bind `/usr`/`/bin`/`/sbin`/`/lib`/`/lib64`/`/etc`、bind cwd 到 `/workspace`、挂私有 `/proc` 和 `/tmp`，`pivot_root` 后 `chdir("/workspace")`、`umount2("/.oldroot", MNT_DETACH)`、删除 `/.oldroot`；T 在 Landlock 中追加 `/tmp` 可写规则，再 enforce/seccomp/exec。
- 契约/CLI：`IsolationPolicy.rootfs` 默认 false，类型校验，`rootfs=True` 必须同时 `namespaces=True`；CLI 新增 `--rootfs`，缺少 `--namespaces` 返回 64；旧 JSON 缺省 false；`as_dict` 持久化 `rootfs`；supervisor 把 `isolation.rootfs` 传给 launcher。
- 安全边界：rootfs 是宿主系统树的受控视图，不是独立镜像；不含 `/dev`、`/sys`、`/run`、`/home`、`/root`、`/var`，没有 overlay/快照/持久化根，也没有 rootfs 大小配额；目标在 Landlock 生效后仍不能自行 `mount`/`pivot_root`。rootfs 暂存目录清理是尽力而为：L 被 `SIGKILL` 可能留下空目录。
- 真实测试：目标 cwd `/workspace`、PID 2/PPID 1、UID 0；私有 `/proc` 只显示 PID 1/2；宿主 `/home` 不可见；宿主 `/tmp` 秘密文件在私有 `/tmp` 中不可见；`/etc/hostname` 可读；workspace 与 `/tmp` 可写；`/etc` 写入和 `mount(2)` 被 Landlock 拒绝；`/.oldroot` 不存在；运行后暂存目录被清理。另有契约/CLI/旧 JSON/非 Linux/缺 Landlock 的 fail-closed 测试。
- 文档：更新 [namespace launcher](architecture/namespace-launcher.zh-CN.md)（rootfs/pivot 伪代码、嵌套 mount namespace、顺序与限制）、评估文档、组件 README、内核架构文档和路线表。
- 验证（2026-12-11 最终复跑）：内核 **71 项通过**（aarch64 跳过 1 项 x86_64 专属 x32 测试）；完整 `make test` 退出码 0，各套件为 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（跳过 11）、interop 260、kernel 71（跳过 1）、runtime 19,765（跳过 25）、TypeScript 62、仓库文档 520（跳过 5），合计 21,474 项；`python3 tests/docbuild.py verify` 退出码 0（182 个 Markdown 文件、1,910 个模块）；`sh examples/install_smoke.sh` 退出码 0。

## 2026-12-11 进程内核 v0.6：`northstar run --kernel` 接入

- 用户指令“将当前的 v0.5c 内核功能正式接入 `northstar run`”落地为 v0.6：runtime 新增 `--kernel` 与 `--kernel-seccomp`，把一次 agent run 包进内核 supervisor 的 L/I/T 进程模型，真正使用私有 mount/PID/user namespace、rootfs `pivot_root`、Landlock 和可选 seccomp，而不是在宿主文件系统里直接执行。
- runtime 包装：新增 `kernel_run.py`。父 runtime 进程作为内核 child 重新执行自己，`rewrite_argv()` 把 `--workspace`、`--prompt-file`、`--script`、`--context-file`、`--memory-file`、`--dataflow-policy`、`--mcp-config`、`--sidecar-socket`、`--egress-socket`、`--session-dir`、`--run-evidence-dir`、`--verify` 改写到 guest 路径；workspace 必须在 rootfs bind 的 `/workspace` 内，否则 fail closed；`--prompt-file -` 与 `--mcp-server` 明确拒绝。`child_environment()` 翻译 PATH/PYTHONPATH/LD_LIBRARY_PATH/VIRTUAL_ENV，设置 `HOME=/tmp`、`TMPDIR=/tmp`，删除宿主 PYTHONHOME/XDG 路径。runtime checkout 不在 workspace 或系统目录时自动只读 bind 到 `/opt/northstar-runtime`；解释器位于 pyenv/CI toolcache 等独立前缀时，自动只读 bind 到 `/opt/northstar-python`，并加入对应的 Landlock 只读路径。
- 内核扩展：`IsolationPolicy.rootfs_binds` 支持最多 8 条只读额外 bind（绝对源目录、禁止 `/`/`/proc`/`/sys`/`/dev`/`/run` 及其子树、目标唯一且不占用保留目录）；rootfs 内新增最小 `/dev`（`null`/`zero`/`random`/`urandom` 与 `/dev/fd`、stdin/stdout/stderr 链接）；Landlock 增加 rootfs 私有 `/`、`/dev` 的遍历规则，`/dev/null` 可写、其他设备只读、`/proc` 只读、`/tmp` 可写；`landlock.add_traverse_path()` 修复 runtime Write 工具从 `/` 开始的 no-follow 目录链。
- CLI/退出语义：runtime `run` 新增 `--kernel`、`--kernel-seccomp`，`--kernel-seccomp` 必须与 `--kernel` 同用；kernel child 用 `NORTHSTAR_KERNEL_CHILD=1` 防止递归包装。内核结果映射为 exited 0/子进程码、failed 70、timed_out 124、killed 137；`KernelRunError` 返回 64。默认 24 小时超时，临时 kernel root 在 run 结束后清理。
- 真实手工验证：在 checkout 外的 `/home/ubuntu/work/northstar-kernel-e2e` 运行 scripted agent，Shell 输出 `pwd=/workspace`，Write 工具写出 `child.txt`，宿主绝对路径不可见，session 持久化正常；`/opt/northstar-runtime` 可被 guest runtime 导入，但 Shell 工具自身的 Landlock 仍拒绝其 `ls`（纵深防御）。仓库内 workspace 的 dry-run 与真实 scripted run 也通过。
- 测试：内核 **74 项通过**（aarch64 跳过 1 项 x86_64 专属 x32 测试）；runtime 新增 `tests/test_kernel_run.py` 10 项，覆盖路径改写、workspace 外/stdin/MCP 拒绝、环境翻译、外部 Python 前缀映射、CLI 委托与真实外部 workspace 集成，runtime 全量为 **19,775 项通过**（跳过 25）。
- 验证（2026-12-11 最终复跑）：完整 `make test` 退出码 0，各套件为 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（跳过 11）、interop 260、kernel 74（跳过 1）、runtime 19,775（跳过 25）、TypeScript 62、仓库文档 520（跳过 5），合计 **21,487 项**；`python3 tests/docbuild.py verify` 退出码 0（182 个 Markdown 文件、1,911 个模块）；`sh examples/install_smoke.sh` 退出码 0（七个本地 wheel + 内核入口）。
- 限制：rootfs 仍是宿主系统树的受控视图，不是独立镜像；不含 `/sys`、`/run`、`/home`、`/root`、`/var`，没有 overlay/快照/持久化根和大小配额；`/dev` 只有四个基本字符设备；没有 network/UTS/IPC/cgroup/time namespace，也没有由 runtime 包装层传入 cgroup 限额。`--kernel` 需要 Linux、Landlock、user/mount/PID namespace 与 rootless `pivot_root`，任一不可用即拒绝，不会静默回退到宿主执行。

## 2026-12-11 进程内核 v0.7：runtime 资源预算

- 用户指令“继续按你的最优解来开发”落地为 v0.7：把内核已有的 cgroup v2 资源限额接入 `northstar run --kernel`，让一次 agent run 的内存、PID 和 CPU 预算覆盖整个 L/I/T 进程树，而不是只约束宿主上的单个 Python 进程。
- CLI：runtime `run` 新增 `--kernel-memory-mb`、`--kernel-pids-max`、`--kernel-cpu-quota-us`、`--kernel-cpu-period-us` 和 `--kernel-cgroup-root`；资源参数必须与 `--kernel` 同用，`--kernel-cpu-period-us` 必须与 `--kernel-cpu-quota-us` 同用，`--kernel-cgroup-root` 必须至少搭配一项资源限额。
- 实现：`kernel_run.run_under_kernel()` 构造内核 `ResourceLimits` 并放入 `ProcessSpec.resources`，把可选的 cgroup v2 挂载点传给 `KernelService`；内核 supervisor 在 fork 前创建 cgroup scope 并预迁移 L，所有后代继承同一 scope。默认不请求限额，因此不需要 cgroup；请求限额时 cgroup 不可创建或不可写即 fail-closed，不会降级为无限制运行。
- 错误语义：host 缺少 cgroup、Landlock、seccomp、namespace 或 rootfs 能力时，runtime 统一返回配置错误 **64**，而不是把能力缺失伪装成普通子进程失败。
- 真实验证：在本地用 fake cgroup v2 目录运行真实 scripted agent，确认 `memory.max=268435456`、`pids.max=32`、`cpu.max=50000 200000`，run 退出码 0；cgroup 缺失时返回 64。该测试在本机实际执行，在 CI runner 不支持 rootless namespace 时明确 skip。
- 测试：`tests/test_kernel_run.py` 从 10 项增至 **16 项**；runtime 全量 **19,781 项通过**（跳过 25），内核仍为 **74 项通过**（跳过 1）。
- 验证（2026-12-11 最终复跑）：完整 `make test` 退出码 0，各套件为 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（跳过 11）、interop 260、kernel 74（跳过 1）、runtime 19,781（跳过 25）、TypeScript 62、仓库文档 520（跳过 5），合计 **21,493 项**；`python3 tests/docbuild.py verify` 退出码 0（182 个 Markdown 文件、1,911 个模块）；`sh examples/install_smoke.sh` 退出码 0（七个本地 wheel + 内核入口）。
- CI：提交 `b3d5bd23` 对应的 Northstar tests、Security contract tests、Network red-team security gate 三个 GitHub Actions workflow 均已完成且结论为 success。
- 限制：资源预算依赖 cgroup v2 的委托挂载与写权限；不创建 cgroup namespace，仍没有 network/UTS/IPC/time namespace；rootfs 仍是宿主系统树视图，没有持久化镜像或大小配额。

## 2026-12-11 进程内核 v0.8：rootfs 只读挂载加固

- v0.8 把 rootfs 的 `/usr`、`/bin`、`/sbin`、`/lib`、`/lib64`、`/etc` 系统目录 bind 和所有 `--rootfs-bind` 从“Landlock 只读规则”升级为真正的只读挂载：先 `MS_BIND|MS_REC` 建立 bind，再用 `mount_setattr(AT_RECURSIVE, MOUNT_ATTR_RDONLY)` 把整个挂载树设为只读。
- 兼容性：libc 或内核不支持 `mount_setattr` 时回退到 `MS_BIND|MS_REMOUNT|MS_RDONLY`，至少保护顶层挂载；该回退只覆盖顶层，嵌套 submount 的只读边界仍由 Landlock 规则保证。
- 测试：`test_rootfs_pivots_into_private_view` 和 `test_rootfs_extra_bind_is_visible_but_read_only` 现在接受只读挂载返回的 `EROFS`（不再只捕获 Landlock 的 `EACCES`），并读取 `/proc/self/mountinfo` 断言 `/etc`、`/usr` 与额外 bind 的挂载选项包含 `ro`，`/workspace` 保持 `rw`。
- 验证（2026-12-11 复跑）：完整 `make test` 退出码 0，各套件为 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 499（跳过 11）、interop 260、kernel 74（跳过 1）、runtime 19,781（跳过 25）、TypeScript 62、仓库文档 520（跳过 5），合计 **21,493 项**；`python3 tests/docbuild.py verify` 退出码 0（182 个 Markdown 文件、1,911 个模块）；`sh examples/install_smoke.sh` 退出码 0（七个本地 wheel + 内核入口）。该加固不改变 runtime 参数和 cgroup 预算语义，也不把 rootfs 变成独立镜像。

## 2026-12-11 进程内核 v0.9：kernel run 接入 durable-run 日志与租约

- v0.9 开始兑现 v1 的第一阶段：kernel 仍然只拥有进程事实，runtime 新增 `--kernel-durable-dir DIR`（必须同时提供 `--run-id`）把一次 kernel run 镜像成 durable-run 的 run 级事件历史。
- 事件序列：提交前写 `run.created`，内核进程创建后写 `run.started`，结束时写 `run.finished`（退出码 0）或 `run.failed`（非零、超时、killed、lost、配置失败）；每条事件都有稳定的 `kernel:<run_id>:<phase>` 幂等键，payload 以内容寻址 blob 保存。
- 租约与恢复：`KernelRunJournal` 持有 `LeaseManager` 单写者租约，后台线程按 TTL 心跳，每次 append 前校验 fencing token；终态历史重复提交直接返回已记录结果，不重新执行；活跃租约拒绝第二个提交；上一租约过期但历史未完成时写 `run.failed` 并标记 `reason=lost`，不静默重放。
- 目录边界：`--kernel-durable-dir` 必须在 workspace 之外，避免 guest 通过可写 workspace 篡改自己的 journal；事件、lease 和 blob 都是宿主侧本地文件，按 `DIR/<run_id>` 分目录存放，不进入 rootfs；同一根目录可以并行承载多个 run，不会混写 events.jsonl。
- 实现位置：`components/northstar-durable-run/kernel_journal.py`；runtime 适配在 `kernel_run.py`，CLI 参数在 `cli.py`。
- 测试：durable-run 新增 9 项（全量 **508 项通过**，跳过 11）；runtime `test_kernel_run.py` 从 16 项增至 **24 项**，runtime 全量 **19,789 项通过**（跳过 25）；真实 scripted kernel run 写出 `run.created`/`run.started`/`run.finished` 三条事件并释放租约，重复提交只打印 `already finished`、不创建第二个内核进程。
- 验证（2026-12-11）：完整 `make test` 退出码 0，各套件为 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 508（跳过 11）、interop 260、kernel 74（跳过 1）、runtime 19,789（跳过 25）、TypeScript 62、仓库文档 520（跳过 5），合计 **21,510 项**；`python3 tests/docbuild.py build/verify` 通过（182 个 Markdown 文件、1,912 个模块）；`sh examples/install_smoke.sh` 退出码 0。
- 限制：当前是 run 级 journal，不是 turn/tool 级 step journal；租约是单宿主本地文件，跨宿主不成立；journal payload 是明文，目录权限和内容脱敏由调用者负责。

## 2026-12-11 v1 设计稿：runtime step journal 与 `--resume`

- 新增 [runtime step journal 与 `--resume` 恢复架构](architecture/runtime-step-journal-resume.zh-CN.md)，定义 turn/tool 的稳定身份、现有 durable event type 的映射、崩溃窗口表、transcript/checkpoint/journal 三重对账、并行批次顺序、kernel socket bridge 和分阶段测试矩阵。
- 设计边界：同一 session 的 `--resume` 复用 run 并写 `run.fenced`；`--resume-from` 新建带 `parent_run_id` 的子 run；已完成工具默认跳过，变更型工具的模糊状态默认拒绝，只有显式 allowlist 才重试；kernel guest 不直接写宿主 journal。
- 当前仅文档设计，未修改 runtime、durable-run、kernel 代码，也未创建实现提交。

## 2026-12-11 v1a 实施：runtime turn 生命周期接入 step journal

- 新增 `components/northstar-agent-runtime/step_journal.py`，定义 loop 侧的 `StepJournal` 协议、`JournalBinding`、`NullStepJournal` 和 `StepJournalError`；runtime 不直接依赖 durable-run，未注入 journal 时行为保持不变。
- 新增 `components/northstar-durable-run/runtime_journal.py`，用 `EventStore`、`LeaseManager` 和后台心跳实现宿主侧直接写者：先写 `run.created`、`run.started`，每轮生成前写 `step.started`，文本轮或工具轮完成后写 `step.finished`，生成失败写 `step.failed`，checkpoint 写 `checkpoint.created`，收尾写 `run.finished`/`run.failed`/`run.cancelled` 并释放租约。事件身份固定为 `task_id=run_id`、`thread_id=session_id`、`trace_id=run_id`，turn step id 为 `turn:<n>`。
- 生命周期边界：`run()` 在 resume/checkpoint/evidence 预检和 run span 创建之后、session claim 之前打开 fresh journal；打开失败会关闭 writer 并结束 span；durable 模式显式拒绝 `run(resume=...)`。claim 失败或 run 异常时由收尾路径写终态；未闭合 turn 在收尾时写成 `outcome=unknown`。
- checkpoint 绑定：`checkpoints.py` 新增 `DurableBinding`，`Checkpoint` 增加可选 `durable` 字段；绑定包含 schema、run_id、sequence、head_digest、last_turn、completed_tools、ambiguous_tools、lease_epoch、resume_epoch 九项。checkpoint 的 sequence 是写入 checkpoint 前的 journal head，head_digest 是该事件的 canonical digest；`session_start.data.durable_binding` 同步记录 run id、journal path、schema、lease epoch、sequence、head digest 和 `step_journal` 标志。旧 checkpoint 没有 `durable` 仍可读，只有传入 `expected_durable_binding` 时才要求并校验绑定。
- CLI：新增 `--durable-dir DIR` 与 `--durable-lease-seconds N`（默认 60）。fresh run 必须提供 `--run-id`；v1a 明确拒绝与 `--resume`、`--resume-from`、`--no-session-lease`、`--kernel-durable-dir` 或 `--kernel` 同用，避免把尚未实现的恢复或 kernel bridge 误报为已支持。`runtime_journal` 懒加载优先使用已安装模块，再回退到源码 checkout 的 sibling 目录。
- 测试（2026-12-11 最终复跑）：runtime 全量 **29,855 passed, 25 skipped, 1,585 subtests**；新增 runtime journal/checkpoint 测试 13 项，新增 kernel CLI 互斥测试后 `test_kernel_run.py` 为 38 项；durable-run 全量 **510 passed, 37 skipped, 285 subtests**，其中 runtime journal 单元测试 8 项。实际 scripted durable run 仍写出 `run.created`、`run.started`、`step.started`、`step.finished`、`checkpoint.created`、`run.finished`，checkpoint 的 `head_digest` 与 journal 第 4 条事件一致。
- 文档与边界：设计稿末尾增加 v1a 实施状态；`tests/docbuild.py` 的 manifest 加入 `step_journal` 和 `runtime_journal`，API 文档重建后覆盖 **1,914 个模块**、186 个 Markdown 文件，`docbuild verify` 通过。v1a 仍不写 `tool.*` 事件，不实现 provider retry 的 `step.waiting`、`ResumePlan`/`run.fenced`、kernel socket bridge 或跨宿主租约；这些分别属于 v1b/v1c/v1d。当前未创建提交，也未推送。

## 2026-12-11 v1b 实施：工具生命周期、效果账本与 provider retry 接入 step journal

- 用户指令“开始规划并实现 v1b 阶段的 tool.* 事件记录与 provider retry 功能”落地为工具级 step journal：`step_journal.py` 新增 `ToolStep`、`make_tool_step()` 和六个工具事件方法，工具 step id 固定为 `tool:<turn>:<ordinal>:<normalized_call_id>`，最长 128 字符。provider call id 只允许 `[A-Za-z0-9_-]{1,128}`；非法或超长值用 `sha256_<前 16 位>` 替换，原始值以 `sha256:<hex>` 摘要保留在 `call_id_raw_digest`。同一 run 内规范化 call id 重复时，在 handler 前以配置错误拒绝。
- 效果账本：`ToolEffectLedger` 新增 `begin_effect()`、`complete_effect()`、`fail_effect()` 三阶段接口，并公开 `adopt_completed()`；`run_tool()` 的旧兼容语义和 attempt-2 对账格式保持不变。`complete_effect()` 严格按“校验 digest → 写 sidecar → 追加 `tool.completed`”执行；缓存失败时 journal 停在 `tool.started`，恢复可走 transcript adopt；`fail_effect()` 不缓存结果，模糊失败用 `ambiguous=true`、`outcome=unknown` 表达。
- journal 写入：`RuntimeJournal` 构造 `<journal_dir>/<run_id>/tool-results.json` 独立账本，把账本事件适配为 `tool.started/completed/failed`，工具 step 事件幂等键为 `runtime:<run_id>:tool-step:<turn>:<ordinal>:<call_id>:<phase>:attempt-<k>`，超过 256 字符时替换 run_id/call_id 为摘要而不是截断。checkpoint binding 的 `completed_tools` 和 `ambiguous_tools` 从工具事件末态汇总，最多 256 项。
- runtime 顺序：assistant 持久化后按 ordinal 写 `step.planned`；授权后写工具 `step.started outcome=authorized`；进入 governed runner 的 executor 时写 `tool.started`；session 写入 tool result 后按 ordinal 写 `tool.completed/failed` 与 `step.finished/failed`，checkpoint 最后写。拒绝或未执行写 `step.cancelled`，不产生 `tool.started`；handler 抛异常写 `tool.failed` + `step.failed`；`ToolResult.error` 仍写 completed，payload 带 `result_is_error=true`。
- 并行与委派：纯只读并行批次使用 gate/release 屏障，主线程在所有 handler 启动前按 ordinal 写全部 `tool.started`，完成事件也按 ordinal 缓冲写入；`ThreadPoolExecutor` 为每个调用分配线程，避免门禁等待死锁。journal 写入失败时设置 abort 标志，所有 handler 在产生副作用前退出，run 以配置错误结束。委派工具在子 run 真正启动前写工具授权和效果开始事件；准入拒绝写 `step.cancelled`。
- provider retry：`_retry_step()` 在退避前写 `step.waiting reason=provider_retry`（context compaction 写 `reason=context_compaction`），payload 记录 `attempt`、`next_attempt`、`delay_ms`、`error_class`、`error_kind`；重试成功后用新的 attempt 写 `step.started`，幂等键包含 `attempt-<k>`，不会覆盖失败尝试。
- 测试：runtime 新增 16 项 step journal 集成测试，覆盖正常工具链、handler 异常、错误结果、权限拒绝、并行 ordinal、重复/非法 call id、provider retry、无 journal 回归，以及串行/并行 journal 写入失败的 fail-closed 行为；runtime 全量 **29,865 passed, 25 skipped, 1,585 subtests**。durable-run 新增 6 项两阶段账本测试和 6 项 RuntimeJournal 工具事件/身份校验测试；durable-run 全量 **522 passed, 37 skipped, 285 subtests**。实际 scripted durable run 的事件序列为 `run.created`、`run.started`、`step.started`、`step.planned`、`step.started`、`tool.started`、`tool.completed`、`step.finished`、`step.finished`、`checkpoint.created`、`run.finished`。
- 文档与边界：设计稿末尾增加 v1b 实施状态，API 页面由 `docbuild build` 重新生成；`tests/docbuild.py verify` 通过（1,914 个模块、186 个 Markdown 文件）。v1b 仍不实现 `ResumePlan`/`run.fenced`、跨进程恢复、kernel socket bridge、模糊工具自动重试或跨宿主租约；这些分别属于 v1c/v1d。当前未创建提交，也未推送。

## 2026-12-12 v1c 安全子集：durable `--resume`、fencing、ResumePlan 与 durable fork

- 用户要求继续 v1c；本切片只实现可以证明安全的恢复子集，不自动提交或推送。HEAD 仍为 `7687b1e7`，工作区包含未提交改动。
- 新增 `components/northstar-agent-runtime/resume_planner.py`：把 transcript 中的工具调用与 payload-included journal 快照逐项分类为 `skip`、`adopt`、`replay`、`finish`、`authorize`、`retry`、`fail`、`conflict`；记录 `completed_turns`、`transcript_turns`、`tool_calls`、`resume_epoch` 和 `fenced`。`ResumePlan.safe_to_resume` 只在没有冲突且全部决策为 `skip` 时为真。planner 还拒绝 journal-only 工具 step、孤立 tool_result、journal 中未完成的 turn、turn 的 `transcript_len` 超出 transcript、completed/failed 并存、attempt 不一致等边界。
- `components/northstar-durable-run/runtime_journal.py` 新增 `snapshot()`、`resume_run()` 和只读 `verify_checkpoint_binding()`。`resume_run()` 先读取旧租约，再取得新 fencing token；补写缺失的 `run.started`，追加 state-neutral 的 `run.fenced`，payload 记录 `previous_owner`、`previous_lease_epoch`、`lease_epoch`、`resume_epoch`、`resume_from`；终态 run 拒绝恢复。`verify_checkpoint_binding()` 不创建目录、不取租约、不追加事件，并拒绝不安全的父 run id 路径组件。
- `components/northstar-agent-runtime/loop.py` 的 `RuntimeConfig` 新增 `durable_resume`、`resume_retry_ambiguous`、`resume_retry_tools`、`durable_parent`。`run()` 的顺序固定为先 session lease、后 journal lease；`_open_resume_journal()` 校验最新 `session_start` binding、最新 checkpoint 的 transcript 前缀摘要与 durable binding 的 sequence/canonical digest，构建 plan，初始切片只有 `safe_to_resume` 且 `completed_turns` 与 `transcript_turns` 对齐才写 `resume_plan` session 记录并继续；后续修复切片改用 `can_resume`，见下一节。冲突写 `run.failed reason=resume_conflict`，不写 result/session_end。journal 打开/恢复异常通过 `journal_open_failed` 继续抛出，不被转成普通 run 错误事件。
- `run_setup.py`：same-session durable `--resume` 从最新 binding 推导 run id，允许省略 `--run-id`；显式不匹配返回冲突。durable fork 要求新 run id、父 session lease 与父 journal lease 静止，并构造 `durable_parent` 元数据。`cli.py` 移除 v1a 的全局拒绝，新增 `--resume-retry-ambiguous`、可重复 `--resume-retry-tool`、退出码 `RESUME_CONFLICT=10`，fork 前用 `verify_checkpoint_binding()` 只读校验父 journal。retry 参数只用于 planner 分类；该初始切片仍对 retry/adopt/replay 决策 fail-closed。
- `sessions.py` 的 `RECORD_TYPES` 加入 `resume_plan`；`pyproject.toml` 的 `py-modules` 加入 `resume_planner`；`tests/docbuild.py` 的 runtime manifest 加入 `resume_planner`。
- 测试（2026-12-12 最终复跑）：durable-run 全量 **527 passed, 37 skipped, 285 subtests**；runtime 全量 **29,900 passed, 25 skipped, 1,585 subtests**；planner **25 项**；runtime step journal 集成 **23 项**；CLI resume/fork 测试通过。覆盖 clean turn resume、已完成工具零重跑、悬空 `tool.started` 默认拒绝且 handler 零调用、终态 run 拒绝、活跃 journal lease 拒绝、fork 父绑定与父历史不变、无 binding 时 CLI 退出 10、same-session resume 推导 run id 并出现 `run.fenced`、fork 写出父绑定、父 journal 路径穿越拒绝。
- 文档：设计稿第 16 节与阶段表标注 v1c 安全子集；runtime README 更新；`python3 tests/docbuild.py build && python3 tests/docbuild.py verify` 通过（8 个组件 API 页、1,915 个模块、186 个 Markdown 文件）。
- 限制（初始切片）：当时只执行 `skip` 安全子集；`adopt`、`replay`、`finish`、`authorize`、`retry` 默认冲突拒绝。后续修复切片已扩展为 `skip`/`finish`/`adopt`/`replay`，但 `authorize`/`retry` 仍不执行；`--resume-retry-*` 尚未实际执行重试。journal 仍是单宿主本地文件，跨宿主租约不在 v1 范围。当前未创建提交，也未推送。

## 2026-12-12 v1c 修复切片：finish、adopt、replay 与 synthetic result patch

- 用户要求继续推进 v1c；本切片把 durable `--resume` 从“只允许 skip”扩展到 handler-free 修复，不自动提交或推送。HEAD 仍为 `7687b1e7`，工作区包含未提交改动。
- `ResumePlan` 新增 `can_resume`：没有冲突且全部决策属于 `skip`、`finish`、`adopt`、`replay` 时为真；原有的 `safe_to_resume` 仍只表示全部 `skip`。runtime 改用 `can_resume`，并继续要求 `completed_turns == transcript_turns`。`authorize` 和 `retry` 仍是冲突，不会进入 handler。
- `finish`：journal 已有 `tool.completed` 或 `tool.failed`，但缺少对应 `step.finished`/`step.failed`。runtime 校验 terminal event 的 attempt、`result_digest` 和布尔标志后补写终态；`tool.completed` 的 `result_is_error=true` 仍表示工具返回错误结果，不表示 handler 异常。
- `adopt`：journal 有 open `tool.started`，transcript 有真实 result（排除 synthetic）。runtime 通过 `ToolEffectLedger.adopt_completed()` 写 `tool.completed adopted=true`，再用 transcript 的规范化 digest 补写 `step.finished adopted=true`。
- `replay`：journal completed、transcript 缺失或只有 synthetic result。runtime 从 ledger sidecar/blob 读取结果；没有 result 时追加真实 `tool_result`，已有 synthetic 时写 `tool_result_patch` 在内存中替换，不追加第二条同 `tool_use_id` 的结果。工具 `step.finished` 缺失时补写 `outcome=replayed`，已有则校验 digest 后保留。
- `sessions.py` 的 `RECORD_TYPES` 增至 17 种，新增 `tool_result_patch`。`transcript_from_records()` 按 `synthetic_record_index + tool_use_id + synthetic_digest + result_digest` 校验并替换 synthetic block，任何不匹配都抛 `ResumeRefusedError`，不会覆盖真实 result。
- `RuntimeJournal` 新增 `tool_step_finished()`、`tool_step_failed()`、`tool_adopted()`、`replay_tool_result()`；`StepJournal` 协议和 `NullStepJournal` 同步扩展。`tool_step_finished()` 会校验已有 `tool.completed` 的 attempt/result_digest，`tool_step_failed()` 会校验已有 `tool.failed` 的 attempt/error_class/ambiguous，终态后仍拒绝追加。
- 测试（2026-12-12 最终复跑）：planner + sessions **81 passed, 7 subtests**；durable runtime journal **23 passed**；runtime step journal **27 passed**；CLI **133 passed, 4 skipped, 5 subtests**；durable-run 全量 **531 passed, 37 skipped, 285 subtests**；runtime 全量 **29,906 passed, 25 skipped, 1,585 subtests**。新增覆盖 finish/adopt/replay、synthetic patch、patch digest 不匹配拒绝和 `tool_step_failed` 原语。
- 验证：`python3 -m compileall -q components/northstar-agent-runtime components/northstar-durable-run` 退出码 0；`git diff --check` 无输出；`python3 tests/docbuild.py build` 重写 8 个组件 API 页。
- 限制：本切片不执行 `authorize`/`retry`，不重试模糊工具，不调用任何工具 handler；`--resume-retry-*` 仍只参与 planner 分类。journal 仍是单宿主本地文件，跨宿主租约不在 v1 范围。当前未创建提交，也未推送。

## 2026-12-12 v1c 连续性加固切片：输入/工具契约校验与内容绑定幂等键

- 用户要求继续联网研究 durable execution、崩溃恢复、幂等工具、版本漂移与持久化审批，并按最优方案推进；本切片只修 v1c 恢复边界，不自动提交或推送。HEAD 仍为 `7687b1e7`，工作区包含未提交改动。
- 研究结论：持久化的是已完成 step 的结果，不是聊天记录；恢复必须跳过已完成 step，不能只回到最近 checkpoint。外部副作用至少一次，exactly-once 需要接收方按幂等键去重；幂等键必须由 runtime 从 run + step + payload digest 派生，不能让模型生成，也不能在重试时换新键。变更参数必须成为新操作或先解决旧操作；审批必须绑定精确 artifact/参数 hash、审批人、时间和过期策略，并在恢复时重新校验权限和输入。工具 schema、kind、mutability、模型/prompt/policy/sandbox 版本变化都会让旧 journal 结果被误解，必须记录摘要并在不匹配时 fail-closed。
- 研究参考：Temporal《What is durable execution?》https://temporal.io/blog/what-is-durable-execution；Temporal Side Effects https://docs.temporal.io/develop/go/workflows/side-effects；Restate《Why checkpointing is not production-grade durable execution》https://restate.dev/blog/why-checkpointing-is-not-production-grade-durable-execution；Restate Human-in-the-loop https://docs.restate.dev/ai/patterns/human-in-the-loop；Formation《Agent tool retry/idempotency》https://formation.dev/blog/agent-tool-retry-idempotency；Cua《Keep an agent running》https://cua.ai/docs/spaces/guides/keep-an-agent-running；Safeguard《Durable execution for AI agents》https://safeguard.sh/resources/blog/durable-execution-for-ai-agents-explained-checkpoints-retries-idempotent-tool-calls-and-human-approval。
- `resume_planner.ToolCall` 新增 `input_digest`，由 `digest_arguments(block.input)` 生成；`ResumeDecision` 新增 `input_digest` 并写入 `as_dict()`，审计记录能看到每个决策对应的 transcript 参数摘要。
- planner 新增 `_continuity_conflict()`，在分类前逐项校验：
  - `step.planned.input_digest` 必须等于 transcript 当前 input digest；参数变化直接 `conflict`，不会落到 `skip`/`adopt`/`replay`。
  - journal payload 的 `tool` 名称必须等于 transcript 当前工具名；工具改名或调用被替换直接 `conflict`。
  - journal payload 存在 `tool_kind`、`tool_is_mutating`、`tool_schema_digest` 时，必须分别等于当前 `ToolSpec.kind`、`is_mutating` 和 canonical schema digest；缺失字段按旧 journal 兼容处理，但新 journal 会记录全部三项。
  - `step.started.input_digest` 与 `tool.started.input_digest` 同时存在时必须一致；权限 hook 合法改写参数时允许 `step.planned` 与 `step.started` 不同，但不能让授权证据与效果证据互相矛盾。
- `loop._prepare_journal_tool_steps()` 的 `step.planned` payload 新增 `tool_is_mutating` 与 `tool_schema_digest`，并保留 `tool_kind`；授权后的 `step.started` 与进入执行器的 `tool.started` 也记录同一组契约字段。`tool.started` 由 ledger 以 metadata 形式写入 `tool` 名称、post-hook `input_digest`、`tool_kind`、`tool_is_mutating` 和 `tool_schema_digest`；schema digest 使用与 planner 相同的 canonical `digest_arguments()`，避免两套序列化规则。
- `RuntimeJournal` 新增 `_effect_key(step, input_digest)`：`tool:` + `sha256(run_id + "\n" + step_id + "\n" + post-hook input_digest)`。`tool_effect_started()` 与 `tool_adopted()` 使用同一把内容绑定键；相同 step 相同参数重试稳定复用，参数变化得到不同键，不能静默复用旧操作。ledger 事件自身的 `tool:<call_id>:attempt-<n>:<phase>` 键保持不变，兼容既有 replay 和测试断言。
- `RuntimeJournal._resolve_effect_input_digest()` 优先使用调用方显式传入的 digest，其次使用已记录的 `tool.started` digest，最后回退到 `step.started` digest；三者同时存在时必须一致，否则 `RuntimeJournalError`。旧 journal 缺少 digest 时拒绝生成未绑定键；权限 hook 改写参数时绑定改写后的 post-hook digest，而不是 pre-hook transcript digest。
- `StepJournal` 协议与 `NullStepJournal.tool_adopted()` 增加可选 `input_digest` 参数，便于后续显式传入；当前 runtime 让 journal 从已记录效果中解析，避免把 pre-hook digest 错配到 post-hook 效果。
- runtime 的恢复冲突错误现在包含每个冲突决策的具体 `reason`，不再只显示 `call-1:conflict`；端到端测试可以直接断言“input digest”原因，运维日志也能定位是参数、工具名还是 contract 漂移。
- 测试新增：planner 增加 6 项（参数变化、工具名变化、schema 变化、kind 变化、mutability 变化、授权/效果 digest 不一致），planner 共 **31 项**；runtime step journal 增加输入漂移端到端拒绝测试，共 **28 项**，验证 handler 零调用、`run.failed reason=resume_conflict`；durable runtime journal 增加内容绑定键、不同输入不同键、授权 digest 不一致拒绝、adopt 复用 recorded key，共 **27 项**。sessions + CLI 回归 **189 passed, 4 skipped, 12 subtests**。
- 验证：runtime 全量 **29,913 passed, 25 skipped, 1,585 subtests**（在 `components/northstar-agent-runtime` 目录运行，避免 standalone 测试的相对路径误报）；durable-run 全量 **535 passed, 37 skipped, 285 subtests**；`compileall` 退出码 0；`git diff --check` 无输出；docbuild build/verify 通过（8 个组件 API 页、1,915 个模块、186 个 Markdown 文件）。
- 限制：`authorize`/`retry` 仍 fail-closed，`--resume-retry-*` 仍只参与 planner 分类；本切片不执行任何工具 handler。内容绑定键解决“同一 step 参数变化复用旧键”，但跨宿主租约、工具 schema 热更新治理和审批 token 重放仍属于后续 v1d/v1e 范围。当前未创建提交，也未推送。

## 2026-12-12 v1c 显式执行切片：签名审批、pending turn 与 authorize/retry

- 用户要求开始实现 `authorize` 与 `retry` 的显式执行切片，把审批 token 绑定到 `input_digest`、审批人和过期时间，并保持 fail-closed；本切片不自动提交或推送。HEAD 仍为 `7687b1e7`，工作区包含未提交改动。
- 新增 `components/northstar-agent-runtime/resume_approval.py`：`northstar.resume-approval.v1` 审批对象绑定 `approval_id`、`approver_id`、`run_id`、`step_id`、`call_id`、`tool_name`、canonical `input_digest`、`expires_at` 和 `allow_ambiguous_retry`。token 为 `nrv1.<base64url(payload)>.<base64url(HMAC-SHA256)>`，secret 至少 16 字节，token 最大 16 KiB，审批有效期最长 7 天，签名和验证两端都拒绝超过上限的剩余有效期；验证顺序是格式/签名、schema、过期、剩余有效期、run/step/call/tool 身份。任何失败都抛 `ResumeApprovalError`，runtime 转成 `ResumeConflictError`，不会降级成“没有审批”。token 本身不写入 session 或 journal。
- `ResumeDecision` 新增 `approval_id`、`approver_id`、`approval_expires_at`、`allow_ambiguous_retry` 和 `journal_step_started`；`ResumePlan` 新增 `pending_turn`、`pending_turn_attempt` 和 `requires_execution`。`can_resume` 接受 `skip`/`finish`/`adopt`/`replay`/`authorize`/`retry`；`authorize`/`retry` 只允许出现在单个尾部未完成 assistant turn 内。planner 要求该 turn 的 journal `turn:N` 有 `step.started`、无 `step.finished`，且 `N == transcript assistant turns`、`completed_turns + 1 == transcript_turns`；pending turn 之外的执行决策、pending turn 没有工具调用、更早的未完成 turn 都是冲突。
- planner 对变更型 `authorize` 要求签名审批；对 `retry` 要求 `resume_retry_ambiguous=True`，只读工具还要在 `resume_retry_tools` 中；变更型 retry 还要求审批和 `allow_ambiguous_retry=True`。修复了 `_classify_call` 把 `step.planned` 误当已授权的问题，现在只有 `step.started` 才算 journal 已授权。
- `RuntimeConfig` 新增 `resume_approval_secret` 和 `resume_approval_tokens`，并校验 secret 长度、token 类型和“有 token 必须有 secret”。`_load_resume_approvals()` 在构建 plan 前验证每个 token 的签名、运行身份、过期、剩余有效期和消费记录；`_validate_resume_approvals()` 要求每个 token 恰好被一个 `authorize`/`retry` 决策使用，且 step/call/tool 完全匹配；消费记录中的 `approval_id` 再次出现时直接拒绝。
- 执行顺序：`_execute_resume_pending()` 只处理尾部 pending turn；先由 `_resume_result_layout()` 做 fail-closed 结果容器预检，再 `_restore_resume_tool_steps()` 重建工具 step，写 `resume_execution phase=start`，对每个显式决策调用 `_dispatch()`；`_enforce_resume_approval()` 在权限 hook 之后、任何 handler/journal effect 之前，用实际 post-hook payload 的 `digest_arguments(payload)` 再校验，并先写 `resume_approval_consumed` 再启动效果。预检要求每个待执行调用必须恰有一个 transcript synthetic 结果、恰有一条持久化 synthetic 记录，且 synthetic 决策结果不能跨多个消息；已持久化的 unwind 记录不会重复写入，摘要不匹配会在 handler 前拒绝。执行完成后用真实结果逐块替换 synthetic `tool_result`（按每条调用自己的 synthetic 记录写 `tool_result_patch`，不追加第二条同 `tool_use_id` 的结果），flush 工具结果，补写 `turn.finished`，然后才进入新的 generation；失败写 `resume_execution phase=failed`。
- pending turn 可以混合已解决调用和显式执行调用。runtime 会先把无执行决策的调用标记为已解决，避免 `_journal_tool_batch_results()` 把它们误写成 `step.cancelled missing_result`；skip 调用保留其既有真实或 synthetic 结果，只有刚执行的调用必须得到真实结果。
- `StepJournal` 协议与 `NullStepJournal` 新增 `tool_retry_started()`；`RuntimeJournal.tool_retry_started()` 先把旧 attempt 以 `ambiguous=True` 关闭（只影响 effect ledger），保持 step 为 open，再 begin 新 attempt，追加 state-neutral 的 `resume.tool_retry_started`，payload 记录 `previous_attempt`、新 `attempt`、post-hook `input_digest` 和审批字段。旧 attempt 不写 `step.failed`，否则后续 `step.finished` 会触发 `failed -> finished` 非法转换；`event_store._apply_event()` 与 `durable_contract._EVENT_STATUS_BY_TYPE` 都把该事件视为 ledger 事件。
- `sessions.py` 的 `RECORD_TYPES` 增至 19 种，新增 `resume_approval_consumed` 和 `resume_execution`；`tests/test_sessions.py` 同步更新数量断言。
- CLI 新增 `--resume-approval-secret-file PATH` 和可重复的 `--resume-approval-token-file PATH`，不接受 secret/token 作为命令行值；二者只接受 durable `--resume`，不接受 `--resume-from`（fork 是新子 run，没有待消费的审批）；只有 token 文件没有 secret 文件是 usage error，secret 文件不可读或少于 16 字节是 configuration error。
- 测试：planner **38 项**；新增 `tests/test_resume_approval.py` **8 项（15 subtests）**；runtime step journal **39 项**，新增只读 authorize 执行并 patch synthetic、变更型 authorize 无审批拒绝、签名审批消费与 journal 绑定、只读 retry、变更型 retry、过期 token、消费后重放、post-hook 改写拒绝、混合 pending turn；sessions **56 项**；CLI 新增 3 项审批文件测试。定向回归 **277 passed, 4 skipped, 27 subtests**；durable-run 全量 **535 passed, 37 skipped, 285 subtests**；runtime 全量 **29,942 passed, 25 skipped, 1,600 subtests**。
- 验证：`python3 -m compileall -q components/northstar-agent-runtime components/northstar-durable-run` 退出码 0；`git diff --check` 无输出；`python3 tests/docbuild.py build && python3 tests/docbuild.py verify` 通过（8 个组件 API 页、1,916 个模块、186 个 Markdown 文件）。
- 限制：journal 仍是单宿主本地文件，跨宿主租约、远程审批服务、审批撤销列表和工具 schema 热更新治理不在本切片范围。`resume.tool_retry_started` 目前是 runtime journal 专用事件，kernel bridge 尚未接入。当前未创建提交，也未推送。

## 2026-12-12 v1c 效果语义切片：at-most-once 重试边界与幂等键下发

- 背景：显式 `authorize`/`retry` 切片允许在签名审批下重试变更型工具，但 durable retry 的底层语义是 at-least-once。如果工具效果本身不可重复（发消息、转账、追加日志），一次 ambiguous `tool.started` 之后的自动重试可能把同一个外部效果执行两次；审批只能证明操作者同意承担风险，不能证明外部系统会去重。本切片把“重复一次调用意味着什么”提升为工具契约，而不是继续用 `is_mutating` 一个布尔值推断。
- 新增 `components/northstar-agent-runtime/tool_effects.py`：封闭词汇 `read_only`、`idempotent`、`at_most_once` 和声明值 `auto`；`EffectSemanticsError`、`normalize_effect_semantics()`、`resolve_effect_semantics()`、`retry_is_allowed()`。默认规则与并行调度器一致：只有非变更的 `kind=read` 工具在 `auto` 下解析为 `read_only`；变更工具、委派工具、非 `read` 的 `exec`/`edit`/`network`/`other` 工具、以及缺失 spec 的未知工具一律解析为 `at_most_once`。
- `ToolSpec` 新增 `side_effect_semantics: str = auto`，构造时校验；`effect_semantics` property 返回解析后的值，`as_dict()` 同时报告声明值和有效值；`ToolRegistry.tool()` 装饰器接受该参数。`ToolContext` 新增 `effect_semantics`、`idempotency_key` 和 `attempt`（追加在字段末尾，保持位置参数兼容），仍为 frozen dataclass，`bind_attempt()` 用 `object.__setattr__` 作为 runtime 在 journal 开启效果后写入 attempt 的窄接口。
- 幂等键公式：`tool:` + `sha256(run_id + "\n" + step_id + "\n" + post-hook input_digest)`，与 `northstar-durable-run` 的 `RuntimeJournal._effect_key()` 完全一致。`runtime_journal.tool_effect_started()`/`tool_retry_started()` 校验调用方提供的 `tool_idempotency_key` 必须等于 journal 自己计算的内容绑定键，未知 `tool_side_effect` 直接拒绝；这样 runtime 交给 handler 的键、ledger 记录的键和审计看到的键是同一个值。
- `idempotent` 是 handler 必须履行的契约，不是提示：handler 必须把 `ToolContext.idempotency_key` 作为幂等头或等价字段传给外部接收方，接收方必须对同一个键返回第一次的结果。没有 durable step 的普通 run 不伪造键，保持空值。
- planner 的 retry 规则改为正向证据：`at_most_once` 工具在 ambiguous 失败或未终态效果上一律 `fail`，即使有签名审批、`--resume-retry-ambiguous` 和 retry allowlist 也不放行；`idempotent` 工具只有在 journal 的 `tool_side_effect` 明确记录为 `idempotent` 时才允许进入原有的“retry flag + retry allowlist + 签名审批 + `allow_ambiguous_retry`”路径；当前 registry 声明为 `idempotent` 但 journal 没有记录时拒绝并提示 “journal does not record idempotent effect semantics”。`read_only` 不要求 journal 正向证据。`ResumeDecision` 新增 `effect_semantics`，`resume_plan`/`resume_execution` 中可见。
- runtime 三道防线：`_tool_contract_payload()` 把有效语义写入 `step.planned`、`step.started` 和 `tool.started`；`_enforce_resume_approval()` 在消费审批之前再次检查 `decision.effect_semantics` 与当前 spec 一致，并拒绝 `at_most_once` 的 retry；`_journal_tool_effect_started()` 把 `tool_idempotency_key` 写入效果事件。串行和并行批处理都在 handler 启动前把 attempt 绑定到 `ToolContext` 并下发给 handler。`RuntimeJournal.tool_retry_started()` 在 durable 层再次拒绝 `at_most_once`，且该检查发生在关闭旧 attempt 之前。
- 测试：新增 `tests/test_tool_effects.py` **13 项**，覆盖默认语义、非 `read` 的 kind 仍为 at-most-once、委派、显式 idempotent、非法声明、registry decorator、幂等键稳定性/敏感性/空身份拒绝，以及与 durable `RuntimeJournal._effect_key()` 的交叉一致性。planner **42 项**，新增 at-most-once 即使有审批也拒绝、idempotent 但 journal 无正向证据拒绝、journal 语义与当前契约不一致报 conflict、authorize 决策记录有效语义。runtime step journal 新增 at-most-once retry 在 handler 前拒绝且不消费审批、idempotent retry 复用同一个内容绑定键并让 handler 看到 `attempt=2`/`effect_semantics=idempotent`。durable-run runtime journal **33 项**，新增 `tool.started` 记录语义与键、at-most-once retry 在关闭旧 attempt 前拒绝、idempotent retry 两次 `tool.started` 使用同一键、外部键或未知语义拒绝、非法 retry 键不关闭旧 attempt、idempotent retry 必须有旧 `tool.started` 的正向证据。
- 验证：runtime 全量 **19,909 项通过（25 skipped）**（在 `components/northstar-agent-runtime` 根目录运行，避免 standalone 测试的相对路径误报）；durable-run 全量 **547 项通过（11 skipped）**；tools + loop **142 项通过**；runtime 定向 **300 项通过（4 skipped）**。`python3 -m compileall -q components/northstar-agent-runtime components/northstar-durable-run` 退出码 0；`git diff --check` 无输出；docbuild build/verify 通过（8 个组件 API 页、1,917 个模块、186 个 Markdown 文件）。
- 限制：本切片没有新增 CLI 的“把某个 MCP 工具声明为 idempotent”开关，也没有改变 MCP 传输；MCP 工具仍是 `at_most_once`，只有当 MCP 传输能够携带并让接收方履行 `ToolContext.idempotency_key` 时才应声明为 `idempotent`。`Write` 的 `mode=append` 仍是 at-most-once；`mode=write` 也没有在本切片中声明为 idempotent，因为 handler 尚未消费幂等键。下一步可以把幂等键接入具体的 HTTP/MCP 接收方，或在 kernel bridge 切片中把 guest 的工具效果继续限制在宿主 journal 的 at-most-once 边界内。当前未创建提交，也未推送。

## 2026-12-13 v1c 受信任 MCP 注解切片：readOnly/idempotent 映射、工具级信任、轮次幂等键与可配置载体

- 用户要求继续联网研究并按最优方案推进。本切片把 MCP 工具注解接入 v1c 效果语义，但保持默认 fail-closed：注解本身不是合同，只有 `--mcp-trust-server NAME` 或更窄的 `--mcp-trust-tool SERVER/TOOL` 明确点名时才参与映射。检索笔记见 [`docs/research/mcp-trust-annotations-2026-12-12.zh-CN.md`](research/mcp-trust-annotations-2026-12-12.zh-CN.md) 与 [`docs/research/mcp-idempotency-sep-2026-12-13.zh-CN.md`](research/mcp-idempotency-sep-2026-12-13.zh-CN.md)。HEAD 仍为 `f8edadaf`，工作区包含未提交改动，未创建提交或推送。
- 新增 `mcp_effect_semantics(annotations, *, trusted, modern)`：未信任、无注解或非对象注解保持 `at_most_once`；受信任且 `readOnlyHint is True` 返回 `read_only`（两种协议代际都适用），但显式 `destructiveHint: True` 的矛盾组合退回 `at_most_once`；受信任且 `idempotentHint is True` 只在 modern 代际返回 `idempotent`，legacy 仍为 `at_most_once`。`readOnlyHint` 优先于 `idempotentHint`，避免既声明只读又声明幂等的工具被误归入需要审批的变更路径。
- `mcp_tool_specs(client, trust_annotations=False, trusted_tools=())` 只设置 `side_effect_semantics`；受信任只读工具仍保持 `kind="other"`、`is_mutating=True`，因此 `--allow-tool`、三层权限门、hooks 和审计没有放宽。`trust_annotations=True` 覆盖整台服务器，`trusted_tools` 只覆盖列出的本地注册名，两者取并集。只读远程工具仍可能读取操作员未批准暴露的数据，“不修改状态”不等于“无需授权”。
- 幂等键传输：`ToolContext.idempotency_key` → MCP handler → `call_tool(idempotency_key=...)` → 由 `--mcp-idempotency-key-carrier` 选择载体。默认 `meta`，写入 `params._meta["io.northstar/idempotency-key"]`；显式 `param` 写入 SEP-3182 草案的顶层 `params.idempotencyKey`，该草案不是现行标准，严格服务器可能拒绝，客户端不会自动切换。`attach_mcp_idempotency_key()` 只接受这两个值，未知载体在客户端构造时拒绝；`_params()` 先保留调用方 `_meta`，再合并协议元数据，所以 `param` 模式仍保留协议 `_meta`，两种载体互不覆盖。初始调用携带运行时基础键；MRTR 的 bare retry 和带 `inputResponses` 的 retry 都是新的 `tools/call`，分别携带 `base:mrtr:N`（`N` 从 1 递增），两种载体下语义一致。legacy 客户端在发送前拒绝键，不静默丢弃。接收方必须按同一个键原子去重并返回第一次结果，并在保留窗口内保存记录；Northstar 不能替没有去重表的服务器制造 exactly-once，服务器若在返回 `input_required` 前已做部分工作，仍须让那部分工作可重复。
- `resume_planner._is_read_only()` 从 `is_parallel_safe_spec()` 改为 `resolve_effect_semantics(spec) == READ_ONLY`，让受信任只读 MCP 工具可以走只读 retry 路径，同时仍受原权限门约束；`idempotent` 变更工具仍需要签名审批、`allow_ambiguous_retry` 和 journal 中正向的 `idempotent` 记录。
- CLI 新增可重复的 `--mcp-trust-server NAME`、`--mcp-trust-tool SERVER/TOOL`，以及 `--mcp-idempotency-key-carrier meta|param`（默认 `meta`，argparse 拒绝其他值）。`_mcp_trusted_servers()` 在任何服务器进程启动前拒绝未知服务器名，`_mcp_trusted_tools()` 在启动前校验 `SERVER/TOOL` 格式和服务器名，并在 `tools/list` 之后、注册任何 spec 之前拒绝未知工具。`SERVER/TOOL` 避免按 `__` 反拆本地名，因为服务器名和工具名都允许双下划线。`run --dry-run` 的 stance 增加 `trust=off`/服务器名单、`trust_tools=off`/工具名单与 `idempotency_key=meta|param`，CI 日志可看出本次 run 给了谁注解权力，以及键会出现在哪种线格式里。
- 测试：`TrustedAnnotationTests` 现为 19 项，覆盖未信任/只读/幂等/legacy/空注解、受信任只读仍为 mutating、工具级信任不波及同服务器其他工具、`SERVER/TOOL` 解析拒绝歧义格式、`meta`/`param` 两种载体、未知载体拒绝、`param` 与协议 `_meta` 合并、只读工具在两种载体下都不带键、handler 只在 idempotent 上下文传键、`_params` 保留键且协议键不可覆盖、legacy 拒绝键、CLI 将载体传入客户端；CLI 新增 trust/trust_tools/idempotency_key stance、未知载体 argparse 拒绝、实际运行未知信任名拒绝、dry-run 未知信任名拒绝、连接后未知工具拒绝；planner 新增“只读但权限上仍 mutating”的 spec 允许无审批 retry；MRTR 新增轮次键测试，覆盖带 `inputResponses` 的追问、bare retry 和 `param` 载体，断言初始轮 `tool:abc`、追问轮 `tool:abc:mrtr:1`。TypeScript SDK 新增 `mcp.trustTools`、`mcp.idempotencyKeyCarrier` 的透传与格式/枚举拒绝测试。MCP 定向 **514 项通过（4 skipped）**，planner **43 项通过**；TypeScript SDK **62 项 Node 测试通过**。
- 验证：runtime 全量 **19,940 项通过（25 skipped）**（在 `components/northstar-agent-runtime` 根目录运行）；durable-run 全量 **547 项通过（11 skipped）**；仓库根 **520 项通过（5 skipped）**。`python3 -m compileall -q components/northstar-agent-runtime` 退出码 0；`git diff --check` 无输出；docbuild build/verify 通过（8 个组件 API 页、1,917 个模块、188 个 Markdown 文件）。
- 限制：本切片只覆盖 stdio MCP；HTTP/SSE 传输仍未实现，幂等键的接收端去重需要服务器自己实现。注解不能替代网络、文件系统和沙箱边界；受信任服务器仍可能作恶，`--mcp-trust-server`/`--mcp-trust-tool` 只是把“注解是否可操作”的决定交给本次 run 的操作员。当前未创建提交，也未推送。

## 2026-12-13 v1c MCP 接收端幂等参考切片：原子占位、冲突拒绝与线级验证

- 用户要求继续联网研究并按最优方案推进。本切片补上客户端幂等键契约的接收端参考实现，不改变客户端默认行为，不自动提交或推送。HEAD 仍为 `f8edadaf`，工作区包含未提交改动。
- 最新检索结论：SEP-3182 的 GitHub 页面元数据仍显示 `State: merged`，但时间线记录 maintainer 在 2026-08-23 以 AI-generated PR 为由关闭，因此不能把 `params.idempotencyKey` 当作现行标准。`mcp-request-idempotency-reference` 明确把去重放在 dispatch 之前，使用 `(tool, key)` 的内存 dict，同键不同参数直接拒绝；评论指出 MCP SDK 2.0.0 会静默丢弃未声明的 `params.idempotencyKey`，参考实现因此 pin 在 `<2.0.0`。Swytchcode 的文章区分 client、tool handler、execution layer 三处键的归属，并强调 MRTR 的 `input_required` 是规范允许的 replay，返回它之前做的工作必须可重复。Agents UI 的应用级契约补充了 `BEGIN IMMEDIATE` 原子 receipt、并发只允许一个执行、外部副作用与本地 receipt 不能共享事务时使用供应商键或对账；Khoa Phan 的 4-tuple 设计强调 `(tenant_id, token_id, tool_name, client_key)` 作用域，避免跨工具 UUID 碰撞。检索笔记见 [`docs/research/mcp-idempotency-sep-2026-12-13.zh-CN.md`](research/mcp-idempotency-sep-2026-12-13.zh-CN.md)。
- 新增 `components/northstar-agent-runtime/mcp_idempotency.py`：接收端 SQLite 参考账本，不被 `mcp_client` 导入。`IdempotencyLedger.reserve()` 在 dispatch 前用 `BEGIN IMMEDIATE` 原子占位，主键 `(scope, tool, key)`；参数递归排序后做 SHA-256 指纹；同键同指纹返回 `replay` 或 `in_flight`，同键不同指纹返回 `conflict`。每次占位带独立 `claim_id`，`complete()`/`abandon()`/`mark_outcome_unknown()` 必须匹配这一代认领，旧 worker 不能覆盖新 worker 的同键记录。`complete()` 对同一结果幂等，`abandon()` 只允许确定未产生外部效果时释放，`mark_outcome_unknown()` 保留“可能已产生副作用”的认领，`resolve_outcome_unknown()` 在对账后把它转成可重放结果；重启后的 worker 可把 `in_flight` 转成 `outcome_unknown`。记录带 1 秒至 30 天的可配置 TTL（默认 24 小时），`purge_expired()` 只清理已终态记录，执行中的 `in_progress` 不会被 TTL 自动删除；SQLite 使用 WAL、`synchronous=FULL`、0600 文件模式和 5 秒 busy timeout。限制写进模块 docstring：单文件适合参考实现与测试，多实例必须换共享数据库；本地 receipt 不能替外部供应商制造 exactly-once。
- 新增 `components/northstar-agent-runtime/tests/fixtures/mcp_idempotent_server.py`：modern-only MCP stdio 服务器，`create_note` 在 handler 前读取 `params.idempotencyKey` 或 `params._meta["io.northstar/idempotency-key"]`，先 reserve 再创建 note；同键同 body 返回 `replayed: true` 且 effect 文件只追加一行，同键不同 body 在 handler 前拒绝；缺少键也拒绝，证明夹具不会静默放过。新增 `tests/test_mcp_idempotency.py` 27 项，覆盖规范化、非法 JSON、并发 6 个认领仅 1 个 `new`、冲突、in-flight、outcome-unknown 恢复与对账完成、TTL 不驱逐执行中认领、旧 claim 不能覆盖新 claim、持久化、结果上限、非法配置，以及 `param`/`meta` 两种载体的真实 stdio 线级测试。
- 打包与文档：`pyproject.toml` 的 `py-modules` 与 `tests/docbuild.py` 的 runtime manifest 加入 `mcp_idempotency`；runtime README 增加接收端参考账本与限制；设计稿第 16 节追加接收端参考切片；研究笔记追加 SEP-3182 状态矛盾、参考实现、Swytchcode、Agents UI 与 Khoa Phan 的作用域结论。
- 验证：MCP 定向 **541 passed, 4 skipped**；planner 定向 **43 passed**；TypeScript SDK **62 passed**；runtime 全量 **19,967 passed, 25 skipped**；durable-run 全量 **547 passed, 11 skipped**；仓库根 **520 passed, 5 skipped**。`python3 -m compileall -q components/northstar-agent-runtime` 通过；docbuild build/verify 通过（8 个组件 API 页、1,918 个模块、188 个 Markdown 文件）。
- 限制：参考账本不处理认证/授权、业务语义、下游供应商幂等或跨实例共享；它不改变 MCP 传输（仍只有 stdio），也不把参考实现自动接入任何服务器。`param` 载体仍是 SEP-3182 草案兼容，不是现行标准；严格服务器可能拒绝。当前未创建提交，也未推送。

## 2026-12-13 v1c 现代 MCP Streamable HTTP 切片：每消息 POST、SSRF 固定、头镜像与 HTTP 幂等出口

- 用户要求继续联网研究并按最优方案推进。本切片实现 2026-07-28 的现代 Streamable HTTP 客户端与 CLI 接入，不自动提交或推送。HEAD 仍为 `f8edadaf`，工作区包含未提交改动。
- 联网核对官方规范后确认：现代传输是每个 JSON-RPC 消息一个 POST，`Accept` 同时声明 `application/json` 与 `text/event-stream`，请求携带 `MCP-Protocol-Version`、`Mcp-Method`，`tools/call`/`resources/read`/`prompts/get` 还携带 `Mcp-Name`；不再有 `initialize`、`Mcp-Session-Id`、GET 流或 `Last-Event-ID`；通知 POST 返回 202，取消通过关闭请求级 SSE 流完成。研究笔记见 [`docs/research/mcp-streamable-http-2026-12-13.zh-CN.md`](research/mcp-streamable-http-2026-12-13.zh-CN.md)。
- 新增 `components/northstar-agent-runtime/mcp_http.py`：`HttpEndpoint.parse()` 校验 URL 语法、HTTPS/loopback 规则、userinfo/fragment 和端口；解析一次 DNS 后拒绝任何私网、回环、链路本地或保留地址，并把 socket 固定到已验证 IP，TLS 仍以原 hostname 做 SNI/证书校验；不跟随重定向；请求体、响应体、SSE 事件和头数量/长度都有上限；连接失败与已连接后的发送失败分开标记。`parse_sse_data()` 解析请求级 SSE，`validate_x_mcp_headers()`/`extract_x_mcp_header_values()`/`encode_mcp_header_value()` 实现规范的头镜像与 Base64 sentinel。
- `x-mcp-header` 只允许沿 `properties` 链静态可达的 string/integer/boolean 属性；`items`、组合、条件、`$ref`、`$defs`、`additionalProperties` 或任何其他位置的注解都会使该工具无效。HTTP 客户端只剔除该工具并记录 `mcp.header_schema_rejected`，不拖垮整个服务器；非法头名、重复头名、超安全整数范围和非有限值都在发送前拒绝。
- `mcp_client.py` 新增 `McpHttpClient`：modern-only、要求 `network="allowed"`、支持 bearer token/自定义头、JSON 或 request-scoped SSE 响应、HTTP 4xx/5xx 中的 JSON-RPC error、`tools/call` 5xx/响应体读取失败/发送后中断走 `_McpCallOutcomeUnknown` 隔离路径。响应头也受 64 个/8 KiB 上限约束；200 响应若不是有效 JSON-RPC、Content-Type 不受支持、没有匹配的响应 id 或 result 不是对象，同样按未知外部结果隔离，而不是当作可安全重试的失败。它复用 `_admit_tools()`、工具定义钉扎、效果语义、MRTR 和输出清洗，没有另起一套弱准入。
- 幂等出口保持显式：`params._meta["io.northstar/idempotency-key"]` 与 `params.idempotencyKey` 仍由 `--mcp-idempotency-key-carrier` 选择；新增 `--mcp-idempotency-key-header` 才发送非标准 `Idempotency-Key` 头，默认关闭。MCP 规范不定义该头，只有接收端实现原子去重才有意义，不能据此宣称 exactly-once。MRTR 每轮仍使用 `base:mrtr:N`。
- CLI 新增 `--mcp-http NAME=URL`、`--mcp-http-bearer-env NAME=ENV` 和 `--mcp-idempotency-key-header`；bearer token 只从环境变量读取；HTTP 与 stdio/config/plugin 名称冲突在启动前拒绝；HTTP 要求 `--mcp-network allowed` 和 `--mcp-protocol auto|modern`；dry-run 列出 `http:NAME=URL` 与 `idempotency_header=off|on`，但不解析 DNS/不连接。本切片当时配置导入器仍只导入 stdio；v1e 已扩展为 stdio + 现代 HTTP，见下文。
- 测试：新增 `tests/test_mcp_http.py` **31 项**，覆盖端点安全（HTTPS/loopback/私网/元数据/混合 DNS/解析到 loopback 的公网名）、头编码、`x-mcp-header` 准入与非法位置、JSON/SSE 调用、base64 头、非法工具剔除、幂等头、HTTP 500、畸形 200 JSON 与畸形 SSE 的未知结果、重复 HTTP 服务器名拒绝、不跟随重定向、保留头拒绝，以及真实 `_connect_mcp_clients()` 的 HTTP 注册与 CLI dry-run。TypeScript SDK 新增 `mcp.idempotencyKeyHeader` 透传。MCP 定向 **571 passed, 4 skipped**；planner 定向 **96 passed**；TypeScript SDK **62 passed**；runtime 全量 **19,997 passed, 25 skipped**；durable-run 全量 **547 passed, 11 skipped**；仓库根 **520 passed, 5 skipped**；`make install-smoke` 通过。
- 验证：`python3 -m compileall -q components/northstar-agent-runtime` 退出码 0；`git diff --check` 无输出；`python3 tests/docbuild.py build && verify` 通过（8 个组件 API 页、1,919 个模块、189 个 Markdown 文件）。
- 限制：HTTP 仅支持 modern 2026-07-28；不实现已弃用的 2024-11-05 HTTP+SSE、长连接 `subscriptions/listen`、OAuth/CIMD 和任务扩展；v1e 已支持现代 HTTP 配置导入，OAuth/CIMD 和 HTTP+SSE 仍不导入。`Idempotency-Key` 是非标准 opt-in，`param` 载体仍是 SEP-3182 草案兼容，严格服务器可能拒绝。`Mcp-Param-*`、`Mcp-Session-Id` 和 `Idempotency-Key` 等传输管理头不能由调用方自定义头覆盖。当前未创建提交，也未推送。

## 2026-12-13 v1d 现代 MCP `subscriptions/listen` 切片：发现、长连接、变更通知与异常隔离

- 用户要求继续联网研究并按最优方案推进。本切片实现现代 HTTP 的服务器主动工具列表变更通知，不恢复已删除的 GET 流，也不引入 OAuth/CIMD。研究笔记见 [`docs/research/mcp-subscriptions-2026-12-13.zh-CN.md`](research/mcp-subscriptions-2026-12-13.zh-CN.md)。HEAD 仍为 `f8edadaf`，工作区包含未提交改动，未创建提交或推送。
- 官方规范确认：`subscriptions/listen` 是一个长生命周期 POST，响应为保持打开的 SSE 流；第一帧必须是 `notifications/subscriptions/acknowledged`，其 `_meta["io.modelcontextprotocol/subscriptionId"]` 等于请求 id；后续通知必须带同一订阅 id；服务器优雅结束时发送 `resultType: "complete"` 的完成结果；关闭响应流就是 HTTP 取消；没有 GET 流、`Last-Event-ID` 或断点续传。`server/discover` 是现代服务器必须实现的方法，`capabilities.tools.listChanged` 决定是否需要打开工具列表变更流。
- `mcp_http.py` 新增 `HttpPostStream`/`http_post_stream()`：长 SSE 响应按事件增量读取，忽略注释、`event:`、`id:` 与未知字段，按 `data:` 行拼接；单行和单事件上限 1 MiB；非 SSE 响应仍有界读取为 body，供调用方解析 JSON-RPC error。socket 使用短轮询超时，使客户端关闭能及时打断静默流。
- `McpHttpClient.connect()` 先 `server/discover`，要求 `supportedVersions` 包含 `2026-07-28`，读取 `capabilities`；仅当 `tools.listChanged` 为真时自动打开 `subscriptions/listen`。确认帧同步校验订阅 id、`jsonrpc` 和 `toolsListChanged`；服务器拒绝该通知类型时优雅关闭并记录 `mcp.subscription_declined`，不让整个连接失败。
- 后台 daemon 读取线程只接受正确订阅 id 的 `notifications/tools/list_changed`，设置现有 `_pending_list_changed`；下一次 `call_tool()` 先 `refresh_tools()`。优雅完成结果清空订阅并设置待刷新标志，不隔离；异常 EOF、畸形帧、错误 id、未请求通知或读取失败调用 `_quarantine(..., event_type="mcp.subscription_lost")`，后续调用被拒绝直到 `re_admit()`。关闭 HTTP 流不发送 `notifications/cancelled` POST。
- `refresh_tools()` 新增 `_filter_refresh_tools()` 传输钩子；HTTP 在刷新时重新执行 `x-mcp-header` 准入，避免本就被排除的非法工具被误判为“新增工具”而触发假隔离。stdio 默认原样返回，`_admit_tools()` 仍是唯一准入实现。
- 测试：`tests/test_mcp_http.py` 由 30 项扩展到 **40 项**，新增发现后订阅、订阅 POST 头/`_meta`/过滤条件、通知后强制 `tools/list`、优雅关闭、异常断流隔离、拒绝订阅、错误确认、订阅错误响应、无 `tools.listChanged` 时跳过、版本不支持时失败、关闭流不发送取消通知。HTTP 定向 **40 passed**。
- 验证：MCP 定向 **581 passed, 4 skipped**；planner 定向 **96 passed**；TypeScript SDK **62 passed**；runtime 全量 **20,007 passed, 25 skipped**；durable-run 全量 **547 passed, 11 skipped**；仓库根 **520 passed, 5 skipped**；`make install-smoke` 通过。`compileall`、`git diff --check` 通过；docbuild build/verify 通过（8 个组件 API 页、1,919 个模块、190 个 Markdown 文件）。
- 限制：当前只订阅 `toolsListChanged`；`promptsListChanged`、`resourcesListChanged` 和 `resourceSubscriptions` 尚未接入 agent runtime。没有自动重连、事件重放、OAuth/CIMD 或任务扩展。长连接是单进程 daemon 线程；多实例/高吞吐需要事件循环或专用连接池，而不是复制该线程模型。`server/discover` 现在是 HTTP 连接前置条件，缺少该方法的“现代”服务器会被 fail-closed 拒绝。当前未创建提交，也未推送。

## 2026-12-13 v1e 现代 MCP HTTP 配置导入切片：URL/头部展开、脱敏与明确拒绝

- 用户要求继续联网搜索并按最优方案推进。本切片把 `--mcp-config` 从只导入 stdio 扩展到 stdio + 现代 Streamable HTTP，不恢复已弃用的 2024-11-05 HTTP+SSE，也不半实现 OAuth/CIMD。研究笔记见 [`docs/research/mcp-config-http-2026-12-13.zh-CN.md`](research/mcp-config-http-2026-12-13.zh-CN.md)。HEAD 仍为 `f8edadaf`，工作区包含未提交改动，未创建提交或推送。
- 官方规范确认：`server/discover` 是服务器必须实现、客户端可选调用的 RPC；现代 Streamable HTTP 没有 `initialize`、`Mcp-Session-Id`、GET 流和 `Last-Event-ID`；`subscriptions/listen` 是唯一的长连接变更通知入口；HTTP+SSE 已弃用；OAuth 2.1/CIMD 需要完整的授权服务器发现、资源指示器和令牌存储，不能从配置文件里猜。
- `mcp_config.py` 的 `MCP_IMPORT_VERSION` 升为 `northstar.mcp-import.v2`。`ImportedServer` 增加 `transport`、`url`、`headers`，并区分 stdio 的 `argv`/`env`/`cwd` 与 HTTP 的 `url`/`headers`。裸 `url`、`type: http`、`streamable-http`/`streamable_http`/`streamablehttp` 归一为现代 HTTP；`type: sse` 产生单服务器拒绝并提示迁移；未知类型、缺少 `command`/`url`、HTTP 与 stdio 字段混用是文件级错误。
- 配置中的 HTTP URL 只做语法、scheme、userinfo、fragment、端口、ASCII path/query 和 loopback/HTTPS 规则检查，不解析 DNS、不连接；真正的 SSRF/私网/混合 DNS 检查仍在 `HttpEndpoint.parse()`。`headers` 支持 `${NAME}`/`${NAME:-default}`，缺失变量、残留 `${input:...}`/`${env:...}`、非法头名/头值、保留头、超限值都在导入时拒绝。`clean_http_headers()` 复用 `mcp_http` 的传输头准入。
- 配置报告和 `mcp list` 只显示 header 名；URL query 统一显示为 `?[redacted]`；`--dry-run` 也使用同一脱敏函数。导入的 HTTP 目标仍要求 `--mcp-network allowed` 和 `--mcp-protocol auto|modern`；同一服务器同时给 bearer env 与 `Authorization` header 会拒绝，避免两个凭据源静默覆盖。
- `oauth`/`oauthClientId`、`tools`、`sandboxEnabled`/`sandbox`/`dev`/`envFile`/`inputs` 明确拒绝该服务器，不静默忽略。`autoApprove`/`alwaysAllow` 非空仍是文件级错误。
- CLI `_mcp_launch()` 现在返回 `(stdio, http, launch, report)`，把导入的 HTTP 目标与 `--mcp-http` 合并；`_connect_mcp_clients()` 从 `launch[name]["headers"]` 读取导入头并传给 `McpHttpClient`。`--mcp-config` 与 agent-definition 组合也在启动前拒绝，避免配置文件绕过“definition 固定工具子集”的规则。
- 测试：`tests/test_mcp_config.py` 由 48 项扩展到 **53 项**，覆盖现代 HTTP 导入、裸 URL/别名、SSE 拒绝、stdio/HTTP 字段混用、明文远程 URL/userinfo/fragment/端口、头部展开与残留占位符、OAuth/tools/envFile 拒绝、`mcp list` 脱敏和 schema v2；`tests/test_mcp_http.py` 由 40 项扩展到 **42 项**，新增导入头到达线级和完整 CLI 配置连接测试。MCP 定向 **588 passed, 4 skipped**；HTTP 定向 **42 passed**；配置定向 **53 passed**。
- 验证：runtime 全量 **20,014 passed, 25 skipped**；planner 定向 **96 passed**；TypeScript SDK **62 passed**；durable-run 全量 **547 passed, 11 skipped**；仓库根在重新生成 API 页后 **520 passed, 5 skipped**；`make test` 覆盖 sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 547（11 skipped）、interop 260、kernel 74（1 skipped）、runtime 20,014（25 skipped）、仓库根 520（5 skipped），退出码 0；`make install-smoke` 通过；`compileall`、`git diff --check` 通过；docbuild build/verify 通过（8 个组件 API 页、1,919 个模块、191 个 Markdown 文件）。
- 限制：OAuth 2.1/CIMD、编辑器输入提示、`tools` 选择、`sandbox`/`envFile` 语义未实现；仍不导入已弃用的 HTTP+SSE；`promptsListChanged`/`resourcesListChanged`/`resourceSubscriptions`、订阅自动重连和 HeaderMismatch 重试仍不在本切片。当前未创建提交，也未推送。

## 2026-12-13 v1f 现代 MCP OAuth 2.1/CIMD 显式授权切片：发现、PKCE、令牌存储与运行期接入

- 用户要求“开始规划并实现 OAuth 2.1/CIMD 的显式授权切片”。本切片只覆盖现代 Streamable HTTP MCP，不把配置了 URL 自动升级为“可以开浏览器、读令牌或刷新令牌”。研究笔记见 [`docs/research/mcp-oauth-cimd-2026-12-13.zh-CN.md`](research/mcp-oauth-cimd-2026-12-13.zh-CN.md)。HEAD 仍为 `f8edadaf`，工作区包含未提交改动，未创建提交或推送。
- 新增 `mcp_oauth.py`：无凭据 `server/discover` 401/403 Bearer challenge 解析、RFC 9728 受保护资源发现、RFC 8414/OIDC 授权服务器发现、CIMD 文档校验、PKCE S256、loopback 回调、authorization code 交换、refresh token 轮换/保留、0600 token store 和 `mcp auth` CLI。`mcp_http.py` 新增有界、DNS 固定、不跟随重定向的 `http_request`/`http_get`/`http_post_form`，并允许显式 MCP 探针头，避免 OAuth 发现复用通用 HTTP 客户端。
- 安全边界：MCP 端点必须提供 RFC 9728 元数据且 `resource` 精确相等；授权服务器 metadata 的 `issuer` 必须精确相等；必须声明 `code_challenge_methods_supported` 包含 `S256`；授权 URL 与 token 请求都带 RFC 8707 `resource`；回调只允许 loopback HTTP、要求注册 query 参数存在，使用 state 常量时间比较，声明 `authorization_response_iss_parameter_supported` 时缺失 `iss` 也拒绝；CIMD `client_id` 必须是 HTTPS URL、文档必须含匹配的 `client_id`/`client_name`/`redirect_uris`、不得含 client secret/JWKS；预注册公共客户端是显式回退，DCR 未实现。
- 令牌存储：目录 0700、记录 0600、原子替换、issuer/client/resource 绑定、symlink/组或其他用户可读拒绝、`fcntl.flock` 刷新锁；运行期 `McpOAuthSession` 只读或刷新，缺失令牌/无 refresh/刷新失败抛 `OAuthAuthorizationRequired`，不会自动打开浏览器或自动重试。`McpHttpClient` 每个请求前取 access token 并加 `Authorization: Bearer`；401 提示 `northstar mcp auth`，403 提示 scope 不足。
- CLI：`--mcp-oauth NAME=CLIENT_ID`、`--mcp-oauth-issuer NAME=ISSUER`、`--mcp-oauth-secret-env NAME=ENV`、`--mcp-oauth-token-store PATH`；OAuth 与 bearer 环境变量/`Authorization` header 互斥；CIMD 与 client secret 互斥；dry-run 只打印 `oauth=NAME`、`oauth_secret=NAME`，不打印 client id、环境变量内容或令牌。`mcp auth --server NAME=URL --client-id ... --redirect-uri ...` 是唯一交互入口，支持 `--no-browser`、`--json`、`--token-store`、`--scope`、`--issuer` 和 `--client-secret-env`。配置导入器仍拒绝 `oauth`/`oauthClientId` 字段，必须显式走 `--mcp-oauth`。
- 测试：新增 `tests/test_mcp_oauth.py` **44 项**，覆盖 challenge quoted comma/转义/重复参数、CIMD URL/文档/secret/JWKS 拒绝、issuer/PKCE/state/iss 拒绝、0600/symlink/绑定/刷新轮换、回调错误/超时、回调必须为 loopback 且匹配注册 query、运行期过期刷新与无 refresh 拒绝、完整 loopback RFC 9728 → RFC 8414 → authorization code → token → `McpHttpClient` 链路、CLI OAuth 参数与机密客户端 secret env、dry-run 脱敏和 `mcp auth --json` 不含令牌；MCP 定向 **632 passed, 4 skipped**（OAuth 44 项已计入）。
- 限制：不实现 DCR、`private_key_jwt`、DPoP/sender-constrained token、CIMD 文档托管、原生 deep-link 回调、动态 scope 升级；机密客户端只在显式提供 `--mcp-oauth-secret-env` 时支持运行期刷新；不导入 `.mcp.json` 的 OAuth 字段；loopback HTTP 仅用于本地开发和测试。后续完整回归数字在本条目下方更新。
- 最终回归（2026-12-13，工作区未提交）：runtime 全量 **20,058 passed, 25 skipped**；MCP 定向 **632 passed, 4 skipped**；OAuth 定向 **44 passed**；planner **96 passed**；TypeScript SDK **62 passed**；durable-run 全量 **547 passed, 11 skipped**；仓库根 **520 passed, 5 skipped**；docbuild **8 个组件 API 页、1,920 个模块、192 个 Markdown 文件**。`make test` 退出码 0：sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 547（11 skipped）、interop 260、kernel 74（1 skipped）、runtime 20,058（25 skipped）、TypeScript 62、仓库根 520（5 skipped）。`make install-smoke` 通过；最终 `git diff --check` 与 `compileall` 通过。

## 2026-12-13 v1g EdDSA DPoP 发送者约束令牌切片：密钥、proof、nonce 与运行期接入

- 用户要求“继续去网上搜索，然后按照你的理解做最优解”。在 OAuth 2.1/CIMD 之后，下一刀选择 MCP 2026-07-28 授权安全中的 DPoP（SEP-1932 / RFC 9449），而不是继续堆 bearer 功能。研究笔记见 [`docs/research/mcp-dpop-2026-12-13.zh-CN.md`](research/mcp-dpop-2026-12-13.zh-CN.md)。HEAD 仍为 `f8edadaf`，工作区包含未提交改动，未创建提交或推送。
- 新增 `DpopKey`、`dpop_proof()`、RFC 7638 `jkt`、`is_dpop_nonce_challenge()` 和 `DPOP_ALG=EdDSA`；proof 使用仓库已有的纯 Python Ed25519，JOSE header 为 `typ=dpop+jwt`/`alg=EdDSA`/公钥 `jwk`，payload 含 `jti`/`htm`/`htu`/`iat`，资源请求另含 `ath`，nonce challenge 另含 `nonce`。`htu` 去掉 query/fragment，`jwk` 不含私钥。
- `OAuthTokenStore` 新增独立 `dpop-*.json` 密钥记录：目录 0700、文件 0600、issuer/client 绑定、原子写入、symlink/组或其他用户可读/损坏/超长拒绝；`load_or_create_dpop_key()` 在锁内读取或生成。令牌记录只保存 `dpop_jkt`，不保存私钥；token 扫描跳过 `dpop-*.json`。
- `mcp auth --dpop` 要求授权服务器 metadata 的 `dpop_signing_alg_values_supported` 包含 `EdDSA`，否则在创建回调/打开浏览器前失败；授权 URL 带 `dpop_jkt`，token 请求带 `DPoP` proof；token endpoint `400 use_dpop_nonce` 只重试一次；token 响应必须是 `token_type=DPoP`，Bearer 响应被视为降级并拒绝。`refresh_access_token()` 用同一密钥生成新 proof，并校验刷新后的 `dpop_jkt`。
- 运行期 `McpOAuthSession(dpop=True)` 每请求调用 `authorization_headers("POST", endpoint)`，发送 `Authorization: DPoP <token>` 和新 proof；`McpHttpClient._post_message()` 在 `401 use_dpop_nonce` 时记录 `DPoP-Nonce`、重试一次，`invalid_dpop_proof`/`invalid_token`/第二次 nonce challenge 不重试、不降级。nonce 只在内存中，不写盘。
- CLI 新增 `--mcp-oauth-dpop NAME`，必须匹配已有 `--mcp-oauth NAME=CLIENT_ID`；重复/未知名称在启动前拒绝，dry-run 只打印 `oauth_dpop=NAME`，不读密钥或令牌。`mcp auth --json` 只增加布尔 `dpop` 字段。
- 测试：新增 `tests/test_mcp_dpop.py` **20 项**，覆盖 RFC 7638 thumbprint、proof 签名/`ath`/`htu`/`jti`/nonce、坏输入、密钥 0600/symlink/权限、token 扫描跳过密钥、DPoP token 记录绑定、token endpoint 单次 nonce 重试、Bearer 降级拒绝、真实 loopback 完整授权码链路、资源 endpoint 单次 nonce 重试、invalid proof 不重试、重复 nonce 不无限重试、AS 未声明 EdDSA 时在授权前失败、`subscriptions/listen` 长连接的单次 nonce 重试（第二次 proof 携带新 nonce 且 jti 不同），以及 DPoP refresh 保留 `jkt`；OAuth 测试由 44 项增至 **46 项**（加入 DPoP CLI/dry-run 与 DPoP challenge 用例）。MCP 定向 **654 passed, 4 skipped**；runtime 全量 **20,080 passed, 25 skipped**；planner **96 passed**；TypeScript SDK **62 passed**；durable-run **547 passed, 11 skipped**；仓库根 **520 passed, 5 skipped**；docbuild **8 个组件 API 页、1,920 个模块、193 个 Markdown 文件**。
- 限制：只实现 EdDSA；ES256/RS256、DPoP 服务器端 proof 验证、HSM/OS keychain、跨主机密钥同步不在本切片；不支持自动把已有 Bearer 令牌升级为 DPoP，必须显式重新授权。
- 最终回归（2026-12-13，工作区未提交）：`make test` 退出码 0：sidecar 53、egress 59、run-contract 54、run-evidence 94、host 37、durable-run 547（11 skipped）、interop 260、kernel 74（1 skipped）、runtime **20,080**（25 skipped）、TypeScript 62、仓库根 520（5 skipped）。`make install-smoke` 通过（7 个 wheel、离线 target 安装、CLI/内核/治理基准）；`git diff --check`、runtime `compileall`、docbuild **8 个组件 API 页、1,920 个模块、193 个 Markdown 文件**均通过。新增的 `subscriptions/listen` DPoP nonce 重试用例在最终 `make test` 与单独 runtime 全量中均通过。

## 2026-12-13 v1h MCP Tasks 长任务与持久句柄切片：轮询、中途输入、取消与崩溃恢复

- 用户要求“继续去网上搜索，然后按照你的理解做最优解”。在 OAuth 2.1/CIMD 与 EdDSA DPoP 之后，下一刀选择 MCP 2026-07-28 官方 Tasks 扩展（`io.modelcontextprotocol/tasks`，SEP-2663），而不是继续堆同步工具调用。研究笔记见 [`docs/research/mcp-tasks-2026-12-13.zh-CN.md`](research/mcp-tasks-2026-12-13.zh-CN.md)。
- 新增 `mcp_tasks.py`：`TaskState.from_create_result()`/`from_poll_result()` 严格校验 `resultType=task`/`complete`、五个状态、必填时间戳与 `ttlMs`、状态专属字段；`pollIntervalMs` 缺失用 1000 ms、夹到 10–30000 ms；任务 ID ≤512 字符，状态/错误消息 ≤4000 字符，错误只报字段名不回声值。
- `McpStdioClient` 新增 `allow_tasks`、`task_store_path`、`task_poll_timeout_ms`、`task_max_polls`、可注入 `sleep`；modern 且 opt-in 时在每次请求的 `clientCapabilities.extensions` 声明 Tasks。`call_tool()` 收到 task 后先持久化非终态句柄，再进入 `_poll_task()`；完成结果回到既有 `isError`/`outputSchema`/`structuredContent`/provenance/defensive sanitizer 管线。
- `input_required` 复用 `decode_input_requests()`/`resolve_requests()`：没有 elicitor 时全部 decline 并发送 `tasks/cancel`；接受的答案用 `tasks/update` 递交，确认必须是 `resultType=complete`；同一 `inputRequests` 哈希只回答一次；重复提问、畸形状态、轮询失败分别 fail closed 或保留句柄。
- 新增 `TaskHandleStore`：键为 `sha256(server + tool + idempotency_key)`，原文幂等键不落盘；目录 0700、`handles.json` 0600、临时文件 + `fchmod` + `fsync` + `os.replace`；只保存非终态且 TTL 非零的任务，终态在返回前删除；symlink/组或其他可读的文件或目录/损坏 JSON 在第二次副作用前 fail closed；空 `inputRequests` 直接取消，避免空转。后续同一幂等键的调用加载句柄后只发 `tasks/get`，不再发 `tools/call`。
- CLI 新增 `--mcp-tasks`、`--mcp-task-store PATH`（绝对路径，默认 `$XDG_STATE_HOME/northstar/mcp-tasks`）、`--mcp-task-poll-timeout-ms`（默认 300000，100–3600000）、`--mcp-task-max-polls`（默认 600，1–10000）；dry-run 打印 `tasks=on/off` 和 `task_polls=N`，legacy、越界参数、相对路径在 dry-run 阶段拒绝。TypeScript SDK 新增 `mcp.tasks`、`mcp.taskStore`、`mcp.taskPollTimeoutMs`、`mcp.taskMaxPolls`，后三者必须配合 `tasks: true`。
- 测试：新增 `tests/test_mcp_tasks.py` **31 项**，使用真实 stdio 夹具覆盖能力声明、两次轮询完成、立即完成、`structuredContent`、`input_required` 接受/拒绝/重复/空请求、失败/取消、畸形结果隔离、轮询错误保留句柄、跨进程恢复跳过 `tools/call`、不同幂等键、零 TTL 不落盘、0600/0700 权限、组可读与 symlink 目录、键与记录不匹配、损坏存储 fail closed、CLI dry-run 与边界校验；MCP 定向 **425 passed**；runtime 全量 **20,111 passed（25 skipped）**；TypeScript SDK **62 passed**；docbuild 8 个组件、1,921 个模块、194 个 Markdown 文件通过。
- 限制：本切片只实现轮询，不实现 `notifications/tasks` + `subscriptions/listen` 的任务状态推送；不实现服务端 Tasks 参考服务器；句柄持久化不保存结果，服务器 TTL 过期后客户端只能得到错误；进程在服务器创建任务之后、句柄写入之前崩溃仍可能重复执行，接收端仍需按幂等键去重。

## 2026-12-15 v1i MCP Tasks 通知与 HTTP 任务路由切片：taskIds 订阅、快照校验与轮询回退

- 用户要求“继续扩大搜索、研究、学习、深度开发”。生态调研确认 MCP 2026-07-28 的核心已无握手和协议级会话，Tasks 仍是官方 Beta 扩展；因此本切片只做线协议明确要求的 MUST 项和可回退的通知增强，不把 Beta 扩展升级为稳定依赖。研究笔记见 [`docs/research/mcp-tasks-notifications-2026-12-15.zh-CN.md`](research/mcp-tasks-notifications-2026-12-15.zh-CN.md)。
- Streamable HTTP 路由头：`tasks/get`、`tasks/update`、`tasks/cancel` 现在把 `params.taskId` 镜像到 `Mcp-Name`，`Mcp-Method` 保持方法名。规范要求负载均衡器能按任务 ID 把同一任务的轮询、输入和取消送回持有状态的实例；空或非字符串 taskId 在构造请求前失败。
- 新增 `TaskState.from_notification()`：`notifications/tasks` 携带完整 `DetailedTask`，没有 `resultType` 外层；解析器与 `tasks/get` 共用五个状态、时间戳、`ttlMs` 和状态专属字段校验，避免通知路径接受轮询路径会拒绝的形状。
- HTTP 任务通知：`McpHttpClient` 在创建或恢复非终态任务后，用独立的 `subscriptions/listen` 流申请 `{"notifications":{"taskIds":[taskId]}}`。服务器确认必须带正确 `_meta.io.modelcontextprotocol/subscriptionId`，并在 `notifications.taskIds` 中接受该 ID；拒绝、错误或传输失败只记录审计事件并回退轮询，不影响主 MCP 连接。
- 通知消费：`notifications/tasks` 必须来自同一订阅、同一 taskId；`lastUpdatedAt` 倒退或终态被旧快照覆盖时丢弃。`_poll_task()` 在睡眠前后各消费一次通知，收到终态后直接返回，不再发 `tasks/get`；非终态通知仍会继续轮询，保持服务器为权威。
- 隔离边界：任务通知流与既有 `toolsListChanged` 流使用不同的请求 ID、线程和停止事件，避免把两个长连接复用成未实现的 multiplexer；stdio 客户端仍只轮询。任务通知是可选加速，不是完成证明；句柄持久化、TTL、审批和取消语义保持不变。
- 测试：`tests/test_mcp_http.py` 新增 2 项真实 loopback 测试（通知直接完成且零 `tasks/get`；服务器拒绝 taskIds 后回退轮询），`tests/test_mcp_tasks.py` 新增 1 项通知解析测试；MCP 定向 **428 passed**。新增路由头测试同时覆盖三个方法与非空 taskId 拒绝。runtime 全量 **20,115 passed（25 skipped）**，TypeScript SDK **62 passed**，docbuild **8 个组件、1,921 个模块、195 个 Markdown 文件**通过。
- 限制：当前只支持一个 HTTP 任务通知流；并发多个任务时只加速最近订阅的任务，其余继续轮询。不实现服务端 Tasks 参考实现、通知重连、`Last-Event-ID` 断点续传或跨版本 wire 兼容承诺。下一步转向调研报告排序最高的 durable execution 原语，而不是继续加 Beta 协议表面。

## 2026-12-15 durable wait 账本切片：sealed head、显式恢复与审批唤醒闸门

- 用户要求继续 durable execution 主线。本切片新增 `components/northstar-durable-run/durable_wait.py`：单机、append-only JSONL 等待账本，schema `northstar.durable-wait.v1`，公开 `create_wait`、`wait_for_signal`、`sleep_until`、`signal`、`cancel`、`cancel_run`、`poll`、`expire`、`list_active`、`reconcile`、`recover`。wait identity 为 `sha256(run_id, step_id, kind, signal_name, deadline_at)`；重复创建幂等，重复 signal 仅在 payload digest 相同时幂等，终态不可再转换。
- 提交协议：每次追加后写密封 head（`northstar.durable-wait-head.v1`，绑定 ledger 字节数、记录数和 SHA-256），顺序为 ledger `fsync` → 目录 `fsync` → 临时 head 写入/`fsync` → `renameat` → 目录 `fsync` → 重读验证。没有精确 head 的 JSONL 前缀不被接受为历史；head 与 ledger 不是跨文件原子事务，提交顺序只界定哪些字节算已提交。
- 提交不确定与恢复：首次创建尚未发布 head 时，失败路径删除本次创建的空/半写 ledger；已有 ledger 且 head 未发布时截回上一提交前缀。无法证明 head 未发布时保留现场。新增显式 `recover()`：head 承诺的前缀匹配时截断未提交后缀；空账本无 head 时删除空文件；非空 ledger 无 head 默认抛 `WaitUncommittedHistory`，只有调用方显式 `allow_uncommitted_reset=True` 才重置；损坏/不匹配 head 或 ledger 短于 head 继续 fail-closed。`poll` 在到期时会追加正常的 `timed_out` 转移，`reconcile`/`list_active` 不做状态转移；三者都不截断字节、不删除账本、不发布 head。
- 文件安全：最终目录 0700、当前用户所有；ledger/head/lock 0600 单链接普通文件，逐组件 directory FD + `O_NOFOLLOW`。新增逐级祖先校验：父目录必须由 root 或当前用户所有，组/其他可写但无 sticky bit 的父目录拒绝，root 所有的 sticky `/tmp` 允许；实例绑定最终目录 `(st_dev, st_ino)`，目录在操作间被替换时 fail-closed。锁文件内保存随机 generation token；仅比较 inode 不够，因为本地文件系统会立即复用 inode，空/不同 token 被判定为锁替换。
- 早到信号：`signal(..., deadline_at=..., create_if_missing=True)` 实现 signal-with-start。没有 active wait 时，先在锁内写空 payload 的 waiting 记录，再写 signalled 转移；之后的 `wait_for_signal()` 用同一 identity 直接读到 `signalled`，因此账本层不会丢失早到 webhook。`AgentLoop` 审批路径仍要求创建时 `waiting`，已 signalled 的同 generation wait 会以 `approval_wait_already_resolved` fail-closed；generation 让不同轮次不会互相复用，但 waiter 创建前到达的当前轮信号尚未接入 loop。`deadline_at` 参与 identity，必须同时匹配 waiter 和 active wait；已有 signalled signal-with-start wait 但 deadline 不同会抛 `WaitMismatch`，不会静默创建第二个未 signal 的 wait。已有终态 wait 的 step 拒绝隐式重建；第二次追加失败后重试同一 signal 可完成。该路径仍不授予执行权限，ActionGateway 仍要校验 approval token。
- 审批集成：`AgentLoop(..., wait_ledger=..., max_approval_rounds=...)` 和 `AgentHarness(..., wait_ledger=..., max_approval_rounds=...)` 向后兼容。高风险 action 抛 `ActionAwaitingApproval` 时先写 `step.awaiting_approval`（带 `wait_signal_name="approval"` 与 `wait_generation` marker），再创建空 payload wait；创建遇到 `WaitCommitUncertain` 时调用一次 `recover()` 并幂等重试一次。恢复时 marker 要求 poll：`waiting` 零副作用返回，`signalled` 才允许重新走 `ActionGateway` 的完整授权校验，`timed_out`/`cancelled`/缺失/损坏均 fail-closed。`approval_generation` 等于该 step 已持久化的 wait 数，第一轮为 0、第二轮为 1；默认 `max_approval_rounds=1`，超过上限在创建新 wait 前写 `loop.failed`/`approval_rounds_exhausted`。signal 不携带、不存储、不代替 approval token。
- run 级取消：`cancel_run(run_id, now=..., reason=...)` 在一次锁内扫描并取消该 run 的所有 active wait；到期 wait 仍按 deadline 优先级写 `timed_out`，其余写 `cancelled`，第二次扫描返回空列表。它避免调用方在 `list_active()` 与逐条 `cancel()` 之间与其他进程竞争，但仍是本机协作式串行化，不是分布式 fencing。
- 只读健康检查：`health()` 返回 `WaitLedgerHealth`，状态为 `empty`、`ok`、`uncommitted_tail` 或 `uncommitted_history`，并给出 ledger/committed 字节数、已提交记录数、当前 active wait 数、未提交后缀字节数与 head digest。它不追加、不截断、不删除、不发布 head；损坏或不匹配的 head 继续抛错。`uncommitted_history` 只是警告，不能据此自动重置，仍需独立证据后显式调用 `recover(allow_uncommitted_reset=True)`。
- 重复等待身份：`create_wait`/`wait_for_signal`/`sleep_until`/`signal`/`cancel`/`poll`/`reconcile` 新增可选 `generation`（0..2^31-1）。generation 0 沿用原 `wait_id` 字节，旧记录无需迁移；非零 generation 追加独立身份后缀。`signal`/`cancel`/`poll`/`reconcile` 按 generation 精确匹配，`list_active`/`cancel_run` 覆盖所有 generation；同一步骤任意 generation 同时最多一个 active wait。`AgentLoop` 把 generation 绑定到该 step 的 durable wait 计数，默认仍只允许一轮审批，显式提高 `max_approval_rounds` 才进入第二轮。
- 并发恢复：`AgentLoop.run()`/`resume()` 在完整执行期间持有 `<evidence>.execution.lock` 的 `flock`，证据 append 仍用短锁 `<evidence>.lock`；两个恢复者同时消费同一个已 signal 审批等待时只有一个能进入执行。该锁是协作式本机串行化，不是外部效果幂等保证。
- 测试：`tests/test_durable_wait.py` **71 项**，覆盖 sealed head、短写/零进度/部分写、ledger/head/目录 `fsync` 与 rename 成功后报错、未提交后缀截断、空账本清理、无 head 历史拒绝与显式重置、损坏 head 拒绝、共享可写父目录拒绝、sticky 共享目录允许、目录/锁替换检测、真实多进程竞争，以及 signal-with-start 早到信号、deadline 匹配、终态拒绝、第二次追加失败重试、cancel_run 批量取消/到期优先级/时钟回拨，health 的空账本/正常/未提交后缀/无 head 历史分类与不修改断言，以及 generation 的多轮身份、跨 generation 活动冲突、按 generation 定位 signal-with-start、边界校验和旧记录兼容。`test_awaiting_approval.py` **13 项**新增多轮 generation 测试（第二轮用 generation=1 成功恢复）和轮次上限测试（上限耗尽在创建新 wait 前写 `approval_rounds_exhausted`），早到 signalled wait 仍 fail-closed；`test_agent_loop.py` 新增执行锁 symlink 拒绝测试。核心三组 **100 passed**；durable-run 全量 **628 passed（11 skipped）**。`make install-smoke` 通过：7 个 wheel、离线 target 安装、CLI/工具/内核/治理 bench 全部 OK。docbuild **8 个组件、1,922 个模块、196 个 Markdown 文件**通过，`durable_wait` 已加入公开 API manifest。
- 边界：单机、受信任本地 POSIX 文件系统；不主动识别 NFS/CIFS/FUSE，不提供分布式锁、跨主机 fencing、调度器、跨文件事务或 exactly-once。同 UID 且能持续改写私有目录的对手不在威胁模型内，ledger 根必须放在宿主可信、agent 不可写的位置。多轮审批默认关闭，需显式 `max_approval_rounds`。

## 2026-12-15 durable wait 到 runtime journal 的 wait_ref 绑定切片

- 用户要求继续 durable execution 主线。本切片新增 `WaitRef`（`northstar.durable-wait-ref.v1`）：run、step、`wait_id`、generation、kind、signal name、deadline、`deadline_digest`、turn、attempt 和 `ref_digest`。它只描述等待身份，不复制可变 status/payload；恢复必须 `reconcile()` 后比较。`WaitLedger.preview_wait()` 只派生引用，`reference()` 只读最新记录，均不写账本或触发 timeout。
- 新增 `WaitJournalBridge`：先写 `RuntimeJournal.turn_waiting(..., wait_ref=...)`，再创建同 identity 的 `WaitLedger` 记录。journal 追加失败时账本不写；wait 创建失败时 marker 保留为证据，后续恢复 fail-closed；只有可证明的 `WaitCommitUncertain` 才 `recover()` 后用同一 identity 重试一次。`resume_wait()` 读回 marker、`reconcile()` 账本，并拒绝缺失、step/generation/signal/deadline 任一不匹配。`record_checkpoint()` 在绑定前再次对账，拒绝引用不存在或不匹配的 wait。
- `RuntimeJournal.turn_waiting` 现在可选 `wait_ref`，严格校验 run/turn/attempt；`wait_ref(turn, attempt)` 只读回带引用的最近 `step.waiting`，retry 事件没有引用时保持旧行为。`checkpoint_created(..., wait_ref=...)` 把引用写进 checkpoint payload，`verify_checkpoint_binding(..., expected_wait_ref=...)` 可在 fork/resume 时拒绝被替换或伪造的引用。runtime 的 `StepJournal` Protocol 与 `NullStepJournal` 增加同名可选参数，现有 retry/compaction 路径不传，旧事件字节不变。
- 测试：新增 `tests/test_wait_journal.py` **10 项**，覆盖 WaitRef 往返/篡改拒绝、preview 只读、journal 记录与读回、turn/attempt 不匹配拒绝、checkpoint 引用验证、bridge begin/resume、journal 失败不创建 wait、marker 无账本记录 fail-closed、过期 deadline 不写 marker、提交不确定恢复重试、checkpoint 缺失 wait 拒绝。durable-run 全量 **638 passed（11 skipped）**；runtime `test_runtime_step_journal` **41 passed**。`make install-smoke`、docbuild、`git diff --check` 复跑通过。
- 边界：这是单机、本地文件系统上的显式绑定，不是 dispatcher、租约协议、跨主机 fencing 或 exactly-once；也没有把 runtime 的 retry `step.waiting` 自动变成 durable approval wait。runtime 层端到端审批恢复仍是后续切片。

## 2026-12-15 durable wait 历史预算切片：20% 预警与 80% continue-as-new 建议

- Temporal 在 51,200 事件/50 MB 上限的 20%（10,240 事件/10 MB）开始警告，并在接近上限时建议 continue-as-new。Northstar 的本地账本硬上限是 10,000 条/64 MiB；本切片新增只读 `WaitBudget`，保留同样的两阶段信号：`warning` 在任一硬上限的 20%，`continue_as_new_suggested` 在 80%，`at_limit` 在任一上限耗尽时为真。
- `WaitLedger.budget()` 复用 `health()` 的 committed boundary，报告已提交记录/字节、剩余容量、active wait 数、未提交后缀和 head digest；不追加、不截断、不修复。`uncommitted_tail`/`uncommitted_history` 不算可继续状态，`needs_recovery` 为真时不会给出 continue-as-new 建议；`uncommitted_history` 仍不能被自动重置。
- 该切片只提供 rollover 的前置信号，不执行 continue-as-new；下一节实现“源关闭 + 目标空账本 + manifest/marker 绑定”的第一阶段，仍不携带 active waits。
- 测试：`tests/test_durable_wait.py` 从 71 项增至 **75 项**，新增空账本、20% 预警、80% 建议、硬上限、未提交后缀阻断与不写账本断言。durable-run 全量 **642 passed（11 skipped）**；`make install-smoke`、docbuild、`git diff --check` 复跑通过。

## 2026-12-15 durable wait continue-as-new 第一阶段：源账本关闭与目标 manifest

- 用户要求继续 durable execution 主线。本切片新增 `WaitLedger.continue_as_new(destination, now, reason="")`：源账本必须非空、有匹配的 committed head、没有 active waits、没有未提交后缀；目标必须是绝对路径、不得等于源目录或位于源目录内、必须是 0700 当前用户所有的空目录。目标不存在时按逐组件 `O_NOFOLLOW` 方式创建，已有目录必须已经是 0700。
- 提交顺序是先目标 `continuation.json`（`northstar.durable-wait-continuation.v1`，绑定 `source_head_digest`、`source_records`、`source_bytes`、`created_at`、`reason` 和 `manifest_digest`），再源 `waits.continued` marker（额外绑定目标绝对路径）。两个文件都用临时文件 + `fsync` + `renameat` + 目录 `fsync` + 重读验证。它们不是跨目录原子事务：目标写成功但 marker 未发布时，源仍可写、目标是 orphan；marker 一旦发布（即使目录 `fsync` 结果不确定），源关闭、目标成为新权威。`continued_to()` 会校验 marker 与当前源 head 的 digest/记录数/字节数绑定。调用方在不确定失败后必须读 `continued_to()`，不能盲目重试同一个目标。
- 源关闭后，所有变更操作经 `_locked()` 检测到 marker 即抛 `WaitLedgerContinued`；`health()`、`budget()`、`continued_to()` 保持只读可用。`WaitBudget` 新增 `continued_to`，已轮转账本不再给出 `continue_as_new_suggested`。marker 缺失、损坏、未知字段、非绝对目标、非法 digest 或非法计数均 fail-closed；`_locked()` 只检查 marker 存在，因此即使 marker 损坏也不会重新打开源写入。
- 边界：本阶段只支持“排空 active waits 后轮转”，不复制 live wait、不搬运 signal backlog、不提供跨目录事务、分布式锁、跨主机 fencing 或 exactly-once。Temporal 的 Continue-As-New 会原子启动同 Workflow ID 的新 execution 并显式携带最小状态；Northstar 本阶段只实现本地源关闭和目标空账本，携带 active waits 是后续切片。
- 测试：`tests/test_durable_wait.py` 从 75 项增至 **86 项**，新增成功轮转、源写拒绝、目标新账本可写、active wait 拒绝、未提交历史拒绝、空源拒绝、同目录/子目录拒绝、非空目标拒绝、marker 篡改/head 不匹配 fail-closed、marker 预发布失败后源仍可用、目标 manifest 目录 `fsync` 不确定时成为 orphan、marker 目录 `fsync` 不确定时源仍关闭、已轮转预算不再建议轮转。核心三组 **115 passed**；durable-run 全量 **653 passed（11 skipped）**；runtime `test_runtime_step_journal` **41 passed**；`make install-smoke`、docbuild、`git diff --check` 复跑通过。

## 2026-12-15 durable wait continue-as-new 第二阶段：携带 waiting/signalled 等待

- `continue_as_new(..., carry_active=True)` 在源锁内把最多 `MAX_CARRIED_WAITS=64` 个最新 `waiting`/`signalled` 记录种子写入目标账本；`timed_out`/`cancelled` 历史不复制。每个 `signalled` 等待会先重建一条空 payload 的 `waiting` 前置记录，再写原 `signalled` 记录，保证目标 `_derive()` 能按原状态机重建，而不是把终态记录当成第一条记录。
- 目标 manifest 和源 marker 新增 `carried_wait_ids`（排序去重后的 sha256 列表）与 `destination_head_digest`，schema 升为 `northstar.durable-wait-continuation.v2`；读取器仍接受不带 carried 字段的 v1 marker。`continued_to()` 除了校验源 head，还会确认每个 carried wait 在源中仍然存在且状态为 `waiting`/`signalled`。marker 的 carried 列表、目标 head digest 或 manifest digest 被篡改都 fail-closed。
- 源锁覆盖快照、目标 seed、manifest 和 marker 提交。并发 signal 要么在快照前完成，要么在 marker 发布后得到带 `destination` 的 `WaitLedgerContinued`，调用方可用 `WaitLedger(error.destination)` 对目标账本重试；这使单机本地账本具备显式重定向语义。它不是多信号队列：一个 wait 仍只保留一次 observation，重复 signal 仍按原幂等/冲突规则处理。
- 边界：携带的是账本记录，不是任意进程状态、子任务线程或未处理 signal 队列；目标 seed、manifest、marker 仍是三个独立 fsync/rename 提交。若目标 seed 或 manifest 在 marker 前失败，源保持权威，目标为 orphan；若 marker 发布后目录 `fsync` 不确定，源仍关闭。跨目录原子事务、跨主机 fencing、分布式锁和 exactly-once 仍不在本阶段。
- 测试：`tests/test_durable_wait.py` 增至 **92 项**，新增 waiting/signalled 携带、目标重定向、目标状态重建、超限拒绝、非布尔 `carry_active` 拒绝、marker 中未知 carried wait 拒绝、旧 v1 marker 兼容、携带模式 manifest 失败后目标成为 seeded orphan 且源仍可写。核心三组 **121 passed**；durable-run 全量 **659 passed（11 skipped）**；runtime `test_runtime_step_journal` **41 passed**；`make install-smoke`、docbuild、`git diff --check` 复跑通过。
