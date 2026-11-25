# Alertmanager 故障处理与 Outbox 重试混沌工程演练方案

## 目标

验证 Northstar replay 告警链路在 Alertmanager、webhook bridge、企业微信 API 和持久化 outbox 出现故障时，仍满足以下安全与可靠性目标：

- replay integrity critical 告警不会因为企业微信 bridge 故障而静默丢失；
- PagerDuty 独立通知路径不依赖企业微信 bridge；
- bridge 只在消息可靠写入 durable outbox 后返回 2xx；
- bridge 重试具有上限、退避、jitter 和幂等，不造成无界重复消息；
- bridge 重启后能够恢复未完成消息；
- resolved 通知不会被错误当成新的 firing incident；
- queue、delivery failure、circuit breaker 和 Alertmanager notification failure 都可观测；
- 故障恢复后不会产生不可控的通知风暴。

本方案默认在 staging 或隔离 canary 环境执行。生产执行必须有明确变更窗口、值班负责人和人工终止权限。

## 系统边界

```text
Prometheus rules
      |
      v
Alertmanager
  |             \
  |              +--> PagerDuty Events API v2
  v
webhook bridge
  |
  +--> durable outbox
          |
          v
      retry worker
          |
          v
      企业微信 webhook
```

PagerDuty critical route 与企业微信 route 必须使用 `continue: true` 并行匹配。企业微信 bridge 不是 critical 告警的唯一出口。

相关配置和运行约定：

- [Alertmanager delivery 配置](../../examples/observability/alertmanager-northstar-replay.yml.example)
- [Alertmanager bridge 故障策略](./alertmanager-bridge-failure.zh-CN.md)
- [synthetic replay alert 脚本](../../examples/observability/synthetic_replay_alert.py)
- [Prometheus replay 告警规则](../../examples/observability/prometheus/northstar-streaming-replay-alerts.yml)

## Steady state

演练开始前连续观察至少 15 分钟，并记录基线。没有 firing replay integrity alert 时，系统应满足：

```text
northstar_replay_failures_total        无新增完整性失败
northstar_replay_cache_invalidations_total  无异常突增
northstar_replay_alert_bridge_outbox_depth  稳定且接近零
northstar_replay_alert_bridge_oldest_age_seconds  < 30s
northstar_replay_alert_bridge_delivery_failures_total  无持续增长
northstar_replay_alert_bridge_circuit_breaker_open  0
northstar_replay_alert_bridge_inflight  在正常范围
Alertmanager notification failures  无持续增长
PagerDuty unresolved synthetic incidents  0
企业微信群 synthetic recovery messages  正常可见
```

建议使用 bridge 自身的低基数 metrics：

```text
northstar_replay_alert_bridge_requests_total{status}
northstar_replay_alert_bridge_enqueue_total{result}
northstar_replay_alert_bridge_outbox_depth
northstar_replay_alert_bridge_oldest_age_seconds
northstar_replay_alert_bridge_delivery_attempts_total{result}
northstar_replay_alert_bridge_delivery_failures_total{reason}
northstar_replay_alert_bridge_retries_total{reason}
northstar_replay_alert_bridge_circuit_breaker_open
northstar_replay_alert_bridge_deduplicated_total
northstar_replay_alert_bridge_dead_letters_total{reason}
northstar_replay_alert_bridge_delivery_latency_seconds_bucket
```

不得将 `run_id`、Alertmanager fingerprint、原始 webhook URL 或异常原文作为 metrics label。

## 安全边界和终止条件

任何一个终止条件满足时立即停止故障注入，恢复 bridge/Alertmanager，并由值班负责人确认队列和 PagerDuty 状态：

- PagerDuty critical synthetic incident 未在 2 分钟内创建；
- durable outbox 出现消息丢失、非法删除或无法解释的数量下降；
- 出现非 synthetic 的生产告警且没有明确 owner；
- queue oldest age 超过 10 分钟，或 critical 消息无法确认；
- dead-letter queue 增长且没有可回放副本；
- Alertmanager、bridge 或 worker CPU/memory 达到 80% 以上并持续 5 分钟；
- 企业微信或 PagerDuty 出现明显通知风暴；
- 任何 replay integrity 告警被 silence、inhibit 或错误路由到空 receiver；
- 发现 webhook secret、PagerDuty routing key 或用户隐私数据出现在日志中。

生产环境禁止直接删除 outbox 数据、删除 Alertmanager notification state、禁用 PagerDuty route 或使用真实非 synthetic alert 作为注入对象。

## 通用演练步骤

每个场景遵循相同流程：

1. 记录演练编号、环境、时间窗口、负责人和当前 outbox watermark；
2. 使用固定 `correlation_id` 触发 synthetic critical alert；
3. 确认 Alertmanager、PagerDuty 和 bridge 均观察到同一 fingerprint；
4. 注入单一故障，不叠加第二种故障，除非场景明确要求；
5. 观察 Alertmanager、bridge、outbox、PagerDuty 和企业微信指标/日志；
6. 等待恢复条件满足；
7. 发送 resolved synthetic alert；
8. 检查 PagerDuty resolved、企业微信恢复消息和 outbox 清空；
9. 导出演练时间线、通知数量、重试次数、最大 queue age 和重复消息数；
10. 由负责人决定通过、失败或需要重演。

## 场景一：Alertmanager 无法访问 bridge

### 假设

Alertmanager 到 bridge 的 DNS、TCP 或 TLS 连接失败时，Alertmanager 会将 webhook 通知视为失败；PagerDuty critical 通道仍能收到告警，且 Alertmanager 不会因为 bridge route 失败而丢弃 firing 状态。

### 注入

在 staging 中任选一种：

- NetworkPolicy 临时拒绝 Alertmanager → bridge 的流量；
- 将 bridge service 端口切换到不存在的 endpoint；
- 使用 Toxiproxy 返回 connection refused；
- 暂停 bridge Deployment 的所有 pod，但保留 PagerDuty 网络路径。

不要修改生产 webhook secret，也不要同时阻断 PagerDuty。

### 观察

- Alertmanager webhook delivery failure 增长；
- PagerDuty incident 在 2 分钟内创建；
- synthetic alert 仍处于 firing；
- bridge outbox 不应因为未收到请求而伪造 enqueue 成功；
- 之后 bridge 恢复时，是否收到 Alertmanager 后续通知；
- 恢复期间是否出现重复 WeCom 消息。

### 通过条件

- PagerDuty critical incident 创建成功；
- bridge 恢复后消息最终进入 outbox 并送达企业微信；
- 相同 fingerprint 不产生不可控重复；
- outbox oldest age 在恢复后 5 分钟内回到 30 秒以内；
- resolved 事件最终同步到 PagerDuty 和企业微信。

## 场景二：bridge 接收请求但响应超时

### 假设

bridge 已经接收到 webhook，但在 Alertmanager 的 8 秒 timeout 内没有响应。重试可能造成同一请求重复到达，因此 fingerprint 幂等必须生效。

### 注入

bridge 增加可控延迟：

```text
first request: sleep 12s before HTTP response
subsequent request: normal response
```

同时在 bridge 日志中记录 request fingerprint，但不得记录 secret 或完整 alert body。

### 观察

- Alertmanager 是否在 8 秒左右报告 timeout；
- bridge 是否只产生一个 durable outbox item；
- 重复请求是否计入 `deduplicated_total`；
- WeCom 最终是否只收到一条 firing 消息；
- PagerDuty 是否保持单一 incident，而不是重复 incident。

### 通过条件

- timeout 请求不会导致消息丢失；
- outbox 使用 fingerprint + status 做幂等；
- 发送端最多出现预期的 Alertmanager retry，但 WeCom 最终消息不重复；
- bridge 超时恢复后没有持续积压。

## 场景三：企业微信 API 返回 429

### 假设

企业微信限流时，bridge 不应向 Alertmanager 返回永久成功，也不应忙等重试。消息必须停留在 outbox，带有有限退避和 jitter。

### 注入

在 bridge 的 egress proxy 或测试 adapter 中将企业微信响应固定为 429，并可选提供 Retry-After。

### 观察

- `delivery_failures_total{reason="rate_limited"}` 增长；
- outbox depth 和 oldest age 增长但消息不丢失；
- retry delay 符合策略，没有高频 tight loop；
- circuit breaker 按设计打开；
- PagerDuty critical 路径不受影响；
- Alertmanager 不因 bridge 内部 429 被错误标记为已成功送达。

### 通过条件

- bridge 不超过设定的最大 retry rate；
- 429 期间不生成大量重复 WeCom 消息；
- 恢复 2xx 后队列按顺序或按优先级排空；
- critical 消息优先于普通 warning；
- DLQ 不增长，或每条 DLQ 消息都有可审计原因和回放入口。

## 场景四：企业微信 API 返回 5xx 或 TLS failure

### 假设

永久性或暂时性下游错误会被区分。5xx、连接重置和 TLS handshake failure 可重试；鉴权错误、非法 payload 等 4xx 不应无限重试。

### 注入

按顺序演练：

1. 连续 5 次 503 后恢复 200；
2. TLS certificate mismatch；
3. 401/403 invalid credential；
4. 400 invalid payload。

### 通过条件

- 503 场景经过有限退避后恢复；
- TLS/401/403/400 被分类到正确 reason；
- 不可重试错误进入 DLQ 并触发 bridge 配置告警；
- DLQ 消息不会自动无限回放；
- 更换 credential 或修复 payload 后可以人工安全 replay。

## 场景五：bridge worker 崩溃与重启

### 假设

worker 在 outbox 入队后、发送前或收到企业微信 2xx 前崩溃时，重启可以恢复未完成消息，不产生消息丢失或无限重复。

### 注入

在三个 checkpoint 强制终止 worker：

- durable enqueue 前；
- durable enqueue 后、delivery attempt 前；
- 收到 2xx 后、写入 delivery success 前。

只允许 kill synthetic worker pod，不允许删除 outbox volume。

### 观察

- outbox journal 是否满足事务边界；
- 重启后未完成 item 是否被扫描；
- attempt number 是否单调增加；
- 2xx 后崩溃是否由 fingerprint 去重；
- 恢复后 outbox depth 和 oldest age 是否回落。

### 通过条件

- enqueue 前崩溃不会产生已确认消息；
- enqueue 后崩溃不会丢失消息；
- 2xx 后崩溃最多造成 bridge 内部重复尝试，不造成用户侧无界重复；
- worker 重启不需要人工编辑 outbox 文件；
- crash recovery 完成后状态可审计。

## 场景六：PagerDuty 独立路径验证

### 假设

企业微信 bridge 完全不可用时，critical replay alert 仍可触发 PagerDuty incident；企业微信恢复通知失败不能影响 PagerDuty resolved。

### 注入

1. 阻断 bridge；
2. 保持 Alertmanager → PagerDuty 网络正常；
3. 触发 `category=replay-integrity`, `severity=critical` synthetic alert；
4. 验证 PagerDuty incident；
5. 恢复 bridge，再发送 resolved。

### 通过条件

- PagerDuty 在目标时间内创建 incident；
- incident 的 `class`、`component`、`group` 对应 Northstar labels；
- bridge 恢复后企业微信收到 firing/recovery；
- PagerDuty 只产生一个 incident 并正确 resolved。

## 场景七：恢复后的通知风暴与静默误配

### 假设

长时间 bridge 故障恢复时，Alertmanager group/repeat、bridge outbox replay 和 resolved 消息不会造成通知风暴；计划 silence 不会掩盖 integrity critical。

### 注入

- 让 bridge 停止 15 分钟；
- 期间触发 20 条同类 synthetic alerts 和 2 条不同 component alerts；
- 恢复 bridge；
- 同时创建一个只匹配某个 canary instance、5 分钟到期的 maintenance silence；
- 检查 critical integrity alert 是否仍绕过错误的 warning silence。

### 通过条件

- Alertmanager 按 `alertname/service/category/severity/component` 分组；
- bridge 以 fingerprint 去重；
- 恢复后消息速率受控；
- silence 只影响明确匹配范围和时间窗口；
- 未发生全局 replay 静默；
- warning 可以被同 component/mode 的 critical inhibition 降噪，但另一个 critical integrity alert 不被抑制。

## 结果记录模板

每次演练保存以下字段：

```json
{
  "experiment_id": "replay-alert-chaos-YYYYMMDD-001",
  "environment": "staging-canary",
  "fault": "wecom_api_429",
  "correlation_id": "delivery-canary-001",
  "injected_at": "RFC3339",
  "recovered_at": "RFC3339",
  "pagerduty_created": true,
  "wecom_delivery_confirmed": true,
  "alertmanager_delivery_errors": 0,
  "outbox_max_depth": 0,
  "outbox_max_oldest_age_seconds": 0,
  "deduplicated_messages": 0,
  "dead_letters": 0,
  "duplicate_user_visible_messages": 0,
  "abort_triggered": false,
  "verdict": "pass"
}
```

## 发布前检查清单

```text
[ ] Prometheus rules 已用目标版本 promtool 校验
[ ] Alertmanager config 已用 amtool 校验
[ ] PagerDuty Events API v2 routing_key 已从 secret 注入
[ ] bridge Bearer/mTLS 凭据已从 secret 注入
[ ] bridge outbox 使用持久卷或高可用存储
[ ] outbox 有备份和恢复演练记录
[ ] fingerprint 幂等测试通过
[ ] 4xx 不重试、429/5xx 有界重试已验证
[ ] PagerDuty 独立 critical route 已验证
[ ] 企业微信 firing/resolved synthetic 已验证
[ ] silence 有 owner、ticket 和过期时间
[ ] abort owner 和回滚命令已在值班频道确认
```
