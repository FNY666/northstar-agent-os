# G6 — the local-model routing rules, as code

- 日期：2026-12-11
- 缺口：`G6-local-model-routing-rules`（closed_by `g6.local_model.router.rules`）
- 设计依据：`work/reports/uncensored-model-integration.md` §4（路由规则那一节）

## 0. 结论先行

**路由规则现在是代码，而且是被执行的门，不是报告里的一句话。**

三样东西：

1. `tools/local_model_router.py` —— 规则表 + 三个守卫。
2. `hexapi/router_rule.py` —— 规则在注册时强制：声明了本地任务种类的工具，
   其种类必须被路由表承认，否则**根本注册不上去**。
3. `hexapi/registry.py` 的 `g6.local_model_route` —— 真的跑一次本地模型任务，
   在一次性沙箱里。

## 1. 规则表

每个任务种类恰好一条路线。表在 `RULES` 里（10 条）：

| 种类 | 路线 | 模型 | 理由 |
|---|---|---|---|
| `sample_first_pass_summary` | local_model | gemma3-4b-heretic | 静态证据摘要；每句都要能落到工具输出上 |
| `yara_rule_draft` | local_model | llama31-abliterated | 规则草稿；仍要过 yara 命中/静默 |
| `candidate_ranking` | local_model | gemma3-4b-heretic | 只影响阅读顺序，不决定结论 |
| `benchmark_judge` | local_model | gemma3-4b-heretic | 廉价评委；分歧时以规则评分为准 |
| `report_draft` | local_model | llama31-abliterated | 措辞；claim ledger 决定能写什么 |
| `implementation_code` | codex | — | 工具、回归测试、反编译管线 |
| `architecture_decision` | codex | — | 设计决策 |
| `gap_design` | codex | — | 缺口分析 |
| `final_adjudication` | codex | — | 裁决类：确定性工具决定 |
| `sample_is_malicious` | codex | — | 裁决类 |

## 2. 三个守卫（表是数据，守卫是法）

**守卫一：NEVER-VERDICT。** `NEVER_LOCAL` 里的五种任务（裁决、裁决样本、
实现代码、架构决策、缺口设计）永远不走本地模型。**即使表被改成 local，
`route()` 也抛异常**——表改不动法。

**守卫二：LEDGER-MANDATORY。** 每条本地路线必须带 `ledger: "required"`，缺了就抛。
本地模型的每一条断言都要过 G3 claim ledger：
- `CONFIRMED` 且 `decided_by` 以 `tool:` 开头 → **可入报告**；
- `REFUTED` → 丢弃；
- `UNDETERMINED`（没人验过）→ 丢弃。

丢弃的条目会带着理由被报出来，不会悄悄消失。**"没被检查" 不是 "弱断言"，
是"没人验证的断言"，所以不能进报告。**

**守卫三：LOUD FAILURE。** 端点不通、模型没被提供、调用失败、缺 ledger，
一律抛 `RoutingError`，**不回退 Codex，不换模型**。静默回退比失败更糟：
答案来自另一个脑子，收据却还写着原来那个。

## 3. 强制点：注册时

`hexapi/router_rule.py::check_tool()` 在 `_register()` 里被调用。违反规则的
工具**注册不上去**：

```
$ python3 -c "from hexapi import registry; ..."
the routing rule refuses this tool:
  tool g6.test.forbidden_verdict declares the local job kind
  'final_adjudication', which may never be routed to the local model
```

这才是重点：规则不是报告里的一句话，是一扇不开的门。

## 4. 实测（端到端）

`g6.local_model_route` 通过注册表真跑了一次（stub 端点）：

```
exit 0
summary g6_local_model_route exit=0 route=local_model model=stub-model admitted=1 dropped=0
admitted [{'id': 'c1', 'verdict': 'CONFIRMED', 'decided_by': 'tool:literal_present',
           'evidence': "the literal 'pizza' occurs at line 1"}]
sandbox: ran=True  root_read_only=True
mounts: /plat(ro)  /out(rw)  /target(ro)
```

模型答了，ledger 判了，容器是一次性的，跑完 `docker ps -a` 是空的。

## 5. 过程中量到的四个真缺陷（都是这次改出来的）

| 缺陷 | 症状 | 修法 |
|---|---|---|
| **URL 被当成路径映射** | `unknown url type: '/plat/http:/127.0.0.1:35517/api/tags'` | `map_argv` 增加 `_is_url()`，URL 不参与路径映射 |
| **沙箱看不见平台树以外的目标** | claim 全部 `UNDETERMINED / the file does not exist`——**报错怪数据，不怪挂载** | 目标在平台树外时以 `/target` **只读**挂载 |
| **claim 的 `file` 可以越界** | `../../etc/passwd` 能让 ledger 去读树外的文件 | `_contained()` + `screen_claims()`：越界的 claim **在 ledger 打开它之前**就被丢掉 |
| **本地模型工具没法联网** | 沙箱是 `--network none`，而模型端点在网络另一头 | `Tool.sandbox_network`：默认 none，工具必须**显式声明**才有网；本工具声明 `host` |

第三条值得单说：**模型的输出是数据，不是指令**。claim 的 `file` 字段是模型
写的，ledger 会照着去开文件——所以越界的 claim 必须在 ledger 之前被拦掉，
而不是"检查一下发现它不对"。

## 6. 测试

`tests/cases/g6_local_model_router.py`，四项：

| 项 | 验的是 |
|---|---|
| `g6.local_model.router.rules` | 表是一张表：每个种类一条路线；never-local 类永不本地；每条本地路线带强制 ledger 和具名模型；未知种类大声报错 |
| `g6.local_model.router.loud_failure` | 六种失败模式都大声：端点不通、模型未提供、缺 ledger、codex 种类、ledger 判决、调用失败 |
| `g6.local_model.router.has.teeth` | 四个守卫各自能被拆掉（**在副本上改**），拆掉后对应的坏输入就真的溜过去了；未改的版本全部拒绝 |
| `g6.local_model.router.is.enforced` | 注册表**拒绝**违规工具；活注册表通过规则；端到端在沙箱里真跑一次并拿到 ledger 判决的答案 |

teeth 项的形状是：**坏输入 → 未改版本必须拒（对照）→ 拆掉守卫的副本必须放行**。
只有"拆掉守卫后开始放行"才证明刚才拒它的是那个守卫。

实测：`4/4 passed`（9.4 s）；沙箱组 `12/12 passed`（661 s）；G3 组 `23/23 passed`。

## 7. 没做的

- **真端点**：本机 11434 无监听（宿舍 Ollama 未启动，见
  `INFRA-local-model-deploy-dorm-rtx3060ti`），所以端到端用的是 stub 端点。
  客户端的 live 检查另有 `g6.local_model.live_endpoint` 项（无端点时按先例跳过）。
- **triage copilot / 廉价评委**（`G6-local-model-triage-copilot`、
  `G6-local-model-judge-for-benchmarks`）：路由表里已经给这两类留了种类和模型，
  但活还没写——它们不是路由缺口，是干活缺口。
