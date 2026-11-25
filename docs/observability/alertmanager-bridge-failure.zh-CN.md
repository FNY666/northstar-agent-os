# 企业微信 webhook bridge 故障时的 Alertmanager 策略

## 结论

不要把 `repeat_interval` 当作 webhook 短期重试参数。Alertmanager 的 webhook receiver 支持单请求 `timeout`；请求超时后会失败并允许通知流程重试，但配置文件没有一个可精确控制“重试 N 次、每次间隔 X 秒”的 webhook 参数。[1]

因此生产链路应分成两层：Alertmanager 负责短期通知失败处理、分组和后续重复通知；webhook bridge 负责持久化入队、企业微信 API 重试、幂等和熔断。对于 replay integrity 的 critical 告警，PagerDuty 必须配置为独立 receiver，不能依赖企业微信 bridge 成功。

## 推荐 Alertmanager 配置

```yaml
global:
  resolve_timeout: 5m

route:
  receiver: northstar-replay-wecom
  group_by: [alertname, service, category, severity, component]
  group_wait: 15s
  group_interval: 5m
  repeat_interval: 1h
  routes:
    # critical 告警走 PagerDuty，并继续匹配企业微信 route。
    - matchers:
        - service="northstar-agent-runtime"
        - category=~"replay-integrity|replay-availability|replay-memory"
        - severity="critical"
      receiver: northstar-replay-pagerduty
      continue: true

    # 同一 critical 告警同时尝试企业微信 bridge；warning 也走这里。
    - matchers:
        - service="northstar-agent-runtime"
        - category=~"replay-integrity|replay-availability|replay-memory|replay-parse|replay-cache|replay-performance"
      receiver: northstar-replay-wecom

receivers:
  - name: northstar-replay-pagerduty
    pagerduty_configs:
      - routing_key: "RENDER_FROM_SECRET_MANAGER"
        send_resolved: true
        severity: '{{ if eq .CommonLabels.severity "critical" }}critical{{ else }}warning{{ end }}'
        class: '{{ .CommonLabels.category }}'
        component: '{{ .CommonLabels.component }}'
        group: '{{ .CommonLabels.alertname }}'

  - name: northstar-replay-wecom
    webhook_configs:
      - url: "https://replay-alert-bridge.monitoring.svc.cluster.local/v1/alertmanager"
        send_resolved: true
        timeout: 8s
        http_config:
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/secrets/replay-bridge.token
```

Alertmanager 官方文档说明，`webhook_configs.timeout` 到期会让请求失败并允许重试；如果 timeout 大于 `group_interval`，超出的部分不会生效。[1] 这里将 bridge 请求限制为 8 秒，避免一个故障 bridge 长时间占住 Alertmanager 通知上下文。`group_wait`、`group_interval` 和 `repeat_interval` 分别控制首次分组等待、已有分组的更新通知间隔和后续重复通知，不能替代 bridge 内部队列。[1]

`continue: true` 确保 critical 告警在匹配 PagerDuty 后继续匹配企业微信 route。这样 bridge 挂掉时，PagerDuty 仍能独立收到 critical incident。PagerDuty 官方文档说明 Alertmanager 可以使用 `pagerduty_configs`，并支持 resolved 通知；使用 `routing_key` 时，PagerDuty integration 必须是 Events API v2 类型。[2]

## bridge 必须如何处理超时和宕机

Alertmanager webhook 的成功条件应当是 bridge 已经把消息可靠写入本地磁盘队列、数据库或高可用消息队列，而不是企业微信 API 已经返回成功。bridge 在完成 durable enqueue 后立即返回 2xx；之后由异步 worker 投递企业微信。

如果 bridge 返回 5xx、连接被拒绝或在 8 秒内没有响应，Alertmanager 将这次通知视为失败。bridge 恢复后，Alertmanager 的后续通知或内部重试会再次触达它。不要依赖精确的重试次数，因为不同 Alertmanager 版本和通知上下文可能有不同的 notifier 行为；应通过 Alertmanager 自身的 notification error metrics 和 bridge metrics 观察结果。

bridge 内部建议使用以下策略：

- 连接/超时/5xx：指数退避加 jitter，例如 1s、2s、4s、8s、16s，设置总时限；
- 企业微信 429：读取服务端允许的等待信息；没有明确值时使用带上限的退避，不要忙等；
- 4xx 参数或鉴权错误：不要无限重试，进入 dead-letter queue 并立即产生 bridge 配置告警；
- 每条消息使用 Alertmanager alert `fingerprint` 加状态作为幂等键；
- bridge 重启后从 durable queue 恢复未完成投递；
- 企业微信连续失败时打开 circuit breaker，但不能丢弃队列中的 critical 消息；
- 队列必须有 `outbox_depth`、`oldest_message_age`、`delivery_attempts_total`、`delivery_failures_total` 和 `circuit_breaker_open` metrics。

企业微信官方文档要求向机器人 webhook 发 HTTP POST，并特别提醒保护 webhook 地址；文本和 markdown 内容有大小限制。[3] 因此 webhook URL 应从 Secret Manager 注入，bridge 应对消息做长度限制和 markdown 转义。

## “挂掉”与“网络超时”的行为

### bridge 进程挂掉

Alertmanager 连接失败，企业微信 route 的发送失败。PagerDuty route 不受影响。Alertmanager 继续保留 firing 状态；恢复后，后续通知会重新进入 bridge。bridge 启动时应先恢复 durable queue，再接受新的 2xx 请求。

### bridge 进程存活但网络超时

Alertmanager 在 8 秒 timeout 后结束该请求。bridge 可能实际上已经收到请求但响应丢失，所以 bridge 必须使用 fingerprint 幂等，否则 Alertmanager 重试可能造成企业微信群重复消息。bridge 应在接收请求后尽快持久化并返回 2xx，避免把企业微信 API 延迟暴露给 Alertmanager。

### 企业微信 API 挂掉

Alertmanager 认为 bridge 已成功，如果 bridge 在入队后返回 2xx；后续可靠性完全由 bridge outbox、重试和 dead-letter queue 负责。此时不能等待 Alertmanager repeat_interval 来补偿每一次企业微信 API 失败。

## 静默和抑制策略

不要为了 bridge 故障而静默所有 replay 告警。这样会把“通知渠道坏了”变成“系统看起来没有问题”，尤其会隐藏 `digest_mismatch` 和 `duplicate_json_key` 等完整性信号。

推荐做法是：

1. bridge 自身产生 `NorthstarReplayAlertBridgeDown`、`NorthstarReplayAlertBridgeQueueStuck` 和 `NorthstarReplayAlertBridgeDeliveryFailure` 告警；
2. 这些 bridge 健康告警直接走 PagerDuty 或备用 email/SMS，不经过企业微信 bridge；
3. 不使用 bridge-down 告警去抑制 replay integrity 告警；
4. 仅在计划维护窗口创建有时限的 silence，并限制到明确的 `instance`、`component` 和维护标签；
5. silence 必须带 owner、ticket、开始时间和结束时间；
6. maintenance 结束后执行 synthetic alert，确认 PagerDuty、bridge 和企业微信恢复。

可以用 inhibition 降低同一故障的 warning 噪声，但不要抑制另一个 critical integrity alert：

```yaml
inhibit_rules:
  - source_matchers:
      - service="northstar-agent-runtime"
      - severity="critical"
    target_matchers:
      - service="northstar-agent-runtime"
      - severity="warning"
    equal: [component, mode]
```

这个 inhibition 只压低相同 component/mode 下的 warning，不是静默，也不应覆盖 PagerDuty critical route。

## 验收和故障演练

使用仓库中的 synthetic alert 脚本：

```bash
python3 examples/observability/synthetic_replay_alert.py \
  --alertmanager-url https://alertmanager.example.internal \
  --live \
  --resolve \
  --wait-seconds 45
```

然后依次演练：

- bridge DNS 或服务停止：PagerDuty critical incident 仍必须创建；
- bridge 连接延迟超过 8 秒：Alertmanager webhook delivery error 可见，bridge 不产生重复消息；
- bridge 恢复：队列消息最终送达企业微信；
- 企业微信返回 429/5xx：bridge outbox 增长、重试和最终恢复可观测；
- synthetic resolved：PagerDuty incident 变为 resolved，企业微信收到恢复消息；
- 相同 fingerprint 重试：企业微信群不出现无界重复消息。

## References

[1]: https://prometheus.io/docs/alerting/latest/configuration/ "Prometheus Alertmanager configuration"
[2]: https://www.pagerduty.com/docs/guides/prometheus-integration-guide/ "PagerDuty Prometheus integration guide"
[3]: https://developer.work.weixin.qq.com/document/path/91770 "企业微信消息推送配置说明"
