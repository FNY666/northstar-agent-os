# Streaming Replay 告警端到端通知

这条链路分为四层：Prometheus 评估 [Northstar replay rules](../../examples/observability/prometheus/northstar-streaming-replay-alerts.yml)，Alertmanager 按 labels 分组和路由，PagerDuty 通过原生 receiver 接收，企业微信通过受控 webhook bridge 转换消息格式。

Prometheus 官方说明 Alertmanager 支持 `webhook`、`pagerduty` 等 receiver；Alertmanager 的 route 负责 `group_by`、`group_wait`、`group_interval` 和 `repeat_interval`，因此通知去重、批量和重复发送应在 Alertmanager 配置中完成。[1]

## 1. PagerDuty：原生 Events API v2 receiver

在 PagerDuty 中为 Northstar runtime service 添加 **Events API v2** integration，或使用 Event Orchestration 的 Global Orchestration Key。不要把 integration key 提交到 Git；通过 Secret Manager、Kubernetes Secret 或部署流水线渲染到 Alertmanager 配置。

PagerDuty 官方特别区分 Events API v2 和旧 Prometheus/Events API v1：如果 Alertmanager 使用 `routing_key`，PagerDuty 对应 integration 必须是 Events API v2；旧类型使用 `service_key`。本文选择 v2。[2]

示例 receiver：

```yaml
receivers:
  - name: northstar-replay-pagerduty
    pagerduty_configs:
      - routing_key: "RENDER_FROM_SECRET_MANAGER"
        send_resolved: true
        severity: '{{ if eq .CommonLabels.severity "critical" }}critical{{ else }}warning{{ end }}'
        class: '{{ .CommonLabels.category }}'
        component: '{{ .CommonLabels.component }}'
        group: '{{ .CommonLabels.alertname }}'
        client: "northstar-alertmanager"
        client_url: "https://alertmanager.example.internal"
```

`send_resolved: true` 保持默认的恢复通知行为。`class`、`component`、`group` 让 PagerDuty 事件保留 Northstar 的 `category`、runtime component 和 alert name；不要把 `reason` 拼进无限变化的 incident key。对于 `duplicate_json_key`、`digest_mismatch` 等完整性告警，建议固定以 `alertname + component + mode + category` 分组，让同一故障合并到一个 incident。

## 2. 企业微信：Alertmanager webhook bridge

Alertmanager 的通用 webhook body 是 Alertmanager 自己的 JSON；企业微信机器人要求另一种 JSON，例如：

```json
{
  "msgtype": "markdown",
  "markdown": {
    "content": "# Northstar Replay 告警\n> reason: **duplicate_json_key**"
  }
}
```

因此不要把 Alertmanager webhook URL 直接指向企业微信机器人 URL。应部署一个内部 bridge：

```text
Alertmanager
  → HTTPS/mTLS 或 Bearer-auth webhook
  → replay-alert-bridge
  → HTTPS 企业微信机器人 webhook
  → 企业微信群
```

企业微信开发者文档要求向机器人 webhook 发起 HTTP POST，支持 `text`、`markdown` 和 `markdown_v2` 等消息类型，并提醒必须保护 webhook 地址；markdown 内容有 4096 字节限制。[3]

bridge 至少应实现以下逻辑：

1. 验证 Alertmanager 来源身份，使用 mTLS、网络策略和短期 Bearer token，不能只依赖隐藏 URL；
2. 只允许固定的 `alertname`、`severity`、`category`、`reason` 和 `component` 值；
3. 对 `reason`、异常文本和 URL 做 markdown 转义；
4. 将内容限制在企业微信 markdown 的字节上限内，超出部分放到受控 runbook 链接；
5. 使用 Alertmanager alert `fingerprint` 做幂等键，避免 bridge 重试造成重复消息；
6. 对企业微信 429、5xx 使用有上限的指数退避；
7. 对 `resolved` 状态发送恢复消息，但不要把恢复消息误判为新的 incident；
8. bridge 自己暴露投递成功、失败、重试和限流 metrics，并记录结构化失败日志；
9. 企业微信 webhook secret 只从 Secret Manager 注入，不能写入仓库、Grafana annotation 或普通日志。

Alertmanager receiver 示例：

```yaml
receivers:
  - name: northstar-replay-wecom
    webhook_configs:
      - url: "https://replay-alert-bridge.monitoring.svc.cluster.local/v1/alertmanager"
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials: "RENDER_FROM_SECRET_MANAGER"
```

## 3. 推荐路由

推荐将 critical integrity/availability/memory 告警同时发送 PagerDuty 和企业微信，将 warning 只发送企业微信或平台通知组：

```yaml
route:
  receiver: northstar-replay-wecom
  group_by: [alertname, service, category, severity, component]
  group_wait: 15s
  group_interval: 5m
  repeat_interval: 4h
  routes:
    - matchers:
        - service="northstar-agent-runtime"
        - category=~"replay-integrity|replay-availability|replay-memory"
        - severity="critical"
      receiver: northstar-replay-pagerduty
      continue: true
    - matchers:
        - service="northstar-agent-runtime"
        - category=~"replay-parse|replay-cache|replay-performance|replay-memory"
      receiver: northstar-replay-wecom
```

`continue: true` 很重要：它允许 critical route 发送 PagerDuty 后继续匹配企业微信 route。Alertmanager 官方文档说明 route 参数可继承，子 route 的 `continue` 决定匹配后是否继续遍历后续 sibling routes。[1]

建议的 inhibition：同一 `component + mode` 下，critical replay alert 可以抑制对应 warning，但不能抑制另一条完整性 critical alert。不要按 `run_id` 做 Prometheus grouping label，因为它会产生高基数时间序列；run identity 应保留在结构化日志和 PagerDuty/bridge 的受控详情中。

完整示例位于 [`alertmanager-northstar-replay.yml.example`](../../examples/observability/alertmanager-northstar-replay.yml.example)。

## 4. Secret 与部署方式

生产部署应把以下值放入 Secret Manager：

```text
PAGERDUTY_ROUTING_KEY
WECOM_BOT_WEBHOOK_URL
ALERTMANAGER_TO_BRIDGE_BEARER_TOKEN
BRIDGE_MTLS_CLIENT_CERTIFICATE
BRIDGE_MTLS_PRIVATE_KEY
```

推荐的流水线顺序是：

```text
promtool check rules
  → amtool check-config
  → render secrets into a temporary config
  → Alertmanager config reload
  → synthetic firing alert
  → verify PagerDuty incident
  → verify WeCom message
  → synthetic resolved alert
  → verify incident resolved and recovery message
```

临时渲染文件必须使用最小权限，并在 reload 后删除。不要用命令行参数传 webhook secret，因为命令行可能出现在进程列表或诊断输出中。

## 5. 端到端验收

### 验证 rules 和 Alertmanager 配置

```bash
promtool check rules \
  examples/observability/prometheus/northstar-streaming-replay-alerts.yml

amtool check-config /etc/alertmanager/alertmanager.yml
```

当前仓库开发 sandbox 未预装 `promtool`；生产 CI 必须使用与目标 Alertmanager 版本匹配的二进制执行这两步。

### 触发一条 synthetic critical alert

仓库提供了默认 dry-run 的测试脚本：

[`examples/observability/synthetic_replay_alert.py`](../../examples/observability/synthetic_replay_alert.py)

先查看不会发出网络请求的 payload：

```bash
python3 examples/observability/synthetic_replay_alert.py
```

确认 Alertmanager 地址、PagerDuty service 和企业微信群配置无误后，再显式启用 live 模式。`--resolve` 会在 Alertmanager 可见性检查后提交 resolved 事件：

```bash
python3 examples/observability/synthetic_replay_alert.py \
  --alertmanager-url https://alertmanager.example.internal \
  --live \
  --resolve \
  --wait-seconds 45
```

脚本返回成功只证明 Alertmanager 接收并能通过 API 查询到 synthetic alert；它不会把 Alertmanager 的 HTTP 成功误报成 PagerDuty 或企业微信已送达。脚本会输出 correlation ID 和人工验收清单，供 PagerDuty incident、企业微信消息及恢复事件关联检查。

也可以用固定 correlation ID 重复跑同一测试：

```bash
python3 examples/observability/synthetic_replay_alert.py \
  --alertmanager-url https://alertmanager.example.internal \
  --live \
  --correlation-id delivery-canary-001
```

```bash
curl -X POST http://alertmanager.example.internal/api/v2/alerts \
  -H 'Content-Type: application/json' \
  -d '[
    {
      "labels": {
        "alertname": "NorthstarReplayIntegrityRejection",
        "service": "northstar-agent-runtime",
        "component": "replay",
        "mode": "streaming_tail",
        "category": "replay-integrity",
        "severity": "critical",
        "reason": "duplicate_json_key"
      },
      "annotations": {
        "summary": "Synthetic Northstar replay integrity alert",
        "description": "delivery test; not a real event-log incident",
        "runbook": "https://example.internal/runbooks/replay"
      }
    }
  ]'
```

随后检查：

- Alertmanager `/api/v2/alerts` 和 UI 显示 `firing`；
- PagerDuty 出现对应 service incident，且 `severity=critical`；
- 企业微信群收到 markdown 消息；
- Alertmanager、bridge、PagerDuty event 和企业微信响应日志可用同一 `alertname/component/mode` 关联；
- synthetic alert 清除后 PagerDuty incident resolved，企业微信收到恢复消息；
- 重发相同 fingerprint 不产生重复群消息。

### 故障演练矩阵

至少验证四类失败：

- PagerDuty 返回 4xx：bridge/Alertmanager 不应无限重试，应保留明确错误并触发通知投递失败告警；
- 企业微信返回 429：bridge 应退避并最终给出投递失败 metrics；
- bridge 不可达：Alertmanager 应显示 receiver delivery failure，PagerDuty 路由不应被连带阻断；
- replay 原始 `digest_mismatch`：runtime 必须继续 failure-closed，同时 PagerDuty 与企业微信都收到告警。

## References

[1]: https://prometheus.io/docs/alerting/latest/configuration/ "Prometheus Alertmanager configuration"
[2]: https://www.pagerduty.com/docs/guides/prometheus-integration-guide/ "PagerDuty Prometheus integration guide"
[3]: https://developer.work.weixin.qq.com/document/path/91770 "企业微信消息推送配置说明"
