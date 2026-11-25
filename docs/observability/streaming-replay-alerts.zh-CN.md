# Streaming Replay 结构化日志与告警规则

本文定义 `streaming_replay_poc.py` 及后续生产化 streaming replay adapter 的观测契约。目标是在不破坏统一 failure-closed 语义的前提下，让运维区分解析错误、完整性错误、anchor/cache 变化和资源退化。

## 设计边界

Prometheus 规则只消费 exporter 已报告的指标，不会自动捕获 Python 异常，也不会自行读取事件日志。runtime 或宿主 adapter 必须在捕获 `StreamingReplayError` 后，同时：

1. 以结构化日志记录完整上下文；
2. 按 `exception.reason` 增加对应 counter；
3. 保持 replay 拒绝，不因为监控失败而继续 fold 或执行 effect。

事件日志内容、`run_id`、事件路径、snapshot digest 和异常原文不得作为 Prometheus label。它们应留在受控结构化日志中；metrics 只使用低基数维度。

## 结构化日志契约

建议每次拒绝输出一条 JSON 日志：

```json
{
  "event": "streaming_replay_rejected",
  "component": "northstar-agent-runtime",
  "mode": "full",
  "reason": "duplicate_json_key",
  "failure_closed": true,
  "run_id_digest": "sha256:…",
  "event_sequence": 17,
  "line_number": 17,
  "anchor_sequence": 50000,
  "cache_action": "not_consulted",
  "error_class": "StreamingReplayError"
}
```

字段要求：

- `reason` 使用稳定枚举，不使用异常 message 解析：`invalid_utf8`、`duplicate_json_key`、`json_syntax_error`、`json_value_error`、`invalid_envelope`、`non_canonical_json`、`digest_mismatch`、`empty_line`、`line_too_large`。
- `failure_closed` 对拒绝路径固定为 `true`。
- `run_id_digest` 可用于关联同一 run，但避免输出原始 run identity。
- `line_number`、`event_sequence`、`anchor_sequence` 可选；不存在时不要用 `0` 伪造。
- `cache_action` 使用 `hit`、`miss`、`invalidated`、`not_consulted`、`not_applicable`。

## Metrics 契约

Prometheus exporter 应提供以下低基数指标：

```text
northstar_replay_attempts_total{component,mode}
northstar_replay_failures_total{component,mode,reason}
northstar_replay_events_total{component,mode}
northstar_replay_cache_lookups_total{component,result}
northstar_replay_cache_invalidations_total{component,cause}
northstar_replay_duration_seconds_bucket{component,mode,le}
northstar_replay_active{component,mode}
```

推荐 `mode` 值为 `full`、`tail`、`streaming_full`、`streaming_tail`；部署中应固定集合，避免把任意命令参数变成 label。

`reason` 只允许上述固定枚举。未知 reason 必须归入 `unknown`，并额外产生结构化日志，不能动态创建任意 label。

cache `result` 只允许：

- `hit`：已验证 prefix digest 被安全复用；
- `miss`：没有可复用的已验证 prefix；
- `invalidated`：anchor、日志 fingerprint 或完整性状态变化导致旧 cache 不再适用；
- `bypass`：full replay 或无 snapshot 场景。

cache `cause` 建议值：`anchor_changed`、`log_changed`、`integrity_rejection`、`process_restart`、`manual_flush`。

## 告警分级

### Critical：完整性或安全边界信号

以下 reason 在 5 分钟内出现一次即可触发立即告警：

- `invalid_utf8`
- `duplicate_json_key`
- `invalid_envelope`
- `digest_mismatch`
- `non_canonical_json`

它们可能代表日志传输损坏、错误 writer、存储篡改或攻击尝试。系统应保持 failure-closed，并检查日志原件、文件权限、sidecar/worker 状态和最近部署。

### Warning：可恢复解析或性能问题

以下情况适合 warning：

- `json_syntax_error`、`json_value_error`、`empty_line`、`line_too_large` 在 5 分钟内达到 5 次并持续 5 分钟；
- 5 分钟 replay failure ratio 超过 1%，且至少有 20 次尝试；
- prefix cache invalidation 发生；
- 15 分钟 cache miss ratio 超过 20%，且至少有 50 次 lookup；
- replay P95 超过 5 秒并持续 10 分钟；
- runtime RSS 超过 512 MiB 并持续 10 分钟。

### Critical：可用性和资源退化

以下情况升级为 critical：

- replay failure ratio 超过 5%，持续 5 分钟；
- replay P95 超过 15 秒，持续 5 分钟；
- runtime RSS 超过 1 GiB，持续 5 分钟。

资源阈值不是内核隔离替代品。cgroup/memory.max 仍必须由可信宿主 adapter 执行；Prometheus 只负责发现退化并触发运维动作。

## 告警抑制和路由

建议 Alertmanager 路由：

- `category=replay-integrity`：立即进入 on-call；不与普通 parse warning 合并抑制；
- `category=replay-availability`：进入 runtime/on-call；可按 `component,mode` 分组；
- `category=replay-cache`：进入平台 warning 通道；同一 component 的连续 invalidation 可在 15 分钟内分组；
- `category=replay-performance` 与 `category=replay-memory`：进入 worker/platform 通道；memory critical 应优先于 latency warning。

不要使用“同一 run 只告警一次”的抑制规则，因为日志篡改可能涉及多个 run；应使用短时间窗口、component 和 instance 维度控制噪声。

## Grafana 面板

建议至少创建以下面板：

1. **Replay failure ratio**：按 `mode` 绘制 `northstar:replay_failure_ratio_5m`，并叠加 1%/5% 阈值线；
2. **Failure reasons**：按 `reason` 的 5 分钟 increase 堆叠图；
3. **Cache health**：hit/miss/invalidation rate，以及 15 分钟 miss ratio；
4. **Replay latency**：full/tail 的 P50、P95、P99；
5. **Memory and active replay**：RSS、`northstar_replay_active`、事件吞吐；
6. **Structured rejection logs**：按 `reason`、`failure_closed`、`cache_action` 查询日志，并链接到事件日志审计页面。

## 配置文件

Prometheus recording/alerting rules 位于：

[`examples/observability/prometheus/northstar-streaming-replay-alerts.yml`](../../examples/observability/prometheus/northstar-streaming-replay-alerts.yml)

该文件是可审查的规则模板，不会自动安装 exporter，也不代表当前 runtime 已经提供全部指标。接入前应使用目标 Prometheus 版本的 `promtool check rules` 校验，并通过 synthetic metrics 验证 critical/warning 路由。
