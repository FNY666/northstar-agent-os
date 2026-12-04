# Northstar AgentOS 下一迭代规划：确定性执行内核重放与状态快照

## 1. 迭代目标

本迭代把当前 `DeterministicKernel` 的“从头扫描哈希链并派生状态”扩展为可恢复、可审计、可增量验证的重放与状态快照能力：

```text
append-only event log
        │
        ├─ full replay（事实源，始终可用）
        ├─ verified snapshot（性能优化，不是事实源）
        └─ tail replay（从已验证快照之后继续折叠）
```

目标不是删除历史事件，也不是让快照替代日志；目标是在不降低 fail-closed 边界的前提下，缩短长 run 恢复时间，并让 operator 可以回答：

- 快照代表事件流的哪一个精确 sequence？
- 快照绑定的事件 digest 是什么？
- 快照之后是否存在连续、完整、未篡改的增量？
- 从头 replay 与从快照 replay 是否得到字节一致的状态？
- 崩溃、截断、旧 schema、快照损坏时是否暂停而不是猜测？

## 2. 当前基础与缺口

当前 prototype 已有：

- `run.created → step.planned → step.started → step.completed/failed` 状态折叠；
- 每个事件包含连续 sequence、`previous_digest` 和自身 digest；
- `SandboxPlan` / `SandboxEvidence` 在步骤执行前形成门禁；
- 已完成 effect 按状态重放，未完成 effect 抛出 `RecoveryRequired`；
- 单进程 append、fsync 和完整日志扫描。

当前缺口：

1. `replay()` 每次从第一个事件开始，长 run 成本线性增长。
2. 没有快照 schema、快照文件原子写入和快照头 digest。
3. 没有验证“快照对应的日志 prefix 仍未变化”。
4. 没有 tail replay；不能在快照后只验证新增事件。
5. 没有事件 schema migration/upcaster；未来字段变化会破坏旧 run。
6. 没有并发 writer/fencing 保护；快照和追加之间存在竞态边界。
7. 没有明确的 snapshot retention、GC、损坏恢复和人工复核策略。

## 3. 设计不变量

### 3.1 事件日志仍是唯一事实源

- 快照不可单独产生 `COMPLETED`、`FAILED` 或任何资源/安全结论。
- 删除或丢失事件日志时，只有快照不得恢复运行；必须 `SnapshotError` / `ManualReviewRequired`。
- 快照中的 `last_event_digest` 必须等于事件日志对应 sequence 的 digest。
- 快照之后的每个事件必须从 `previous_digest` 接上，sequence 必须连续。

### 3.2 快照必须自证完整

快照固定包含：

```json
{
  "schema": "northstar.kernel-snapshot.v1",
  "run_id": "run-1",
  "sequence": 42,
  "last_event_digest": "sha256:...",
  "state": {"...": "..."},
  "state_digest": "sha256:...",
  "snapshot_digest": "sha256:..."
}
```

`state_digest` 对 canonical state 计算；`snapshot_digest` 对移除自身摘要后的完整 envelope 计算。未知字段、缺失字段、错误 schema、NaN、错误 digest 均拒绝。

### 3.3 恢复顺序固定

```text
1. 读取 snapshot 文件
2. 验证 snapshot schema / snapshot_digest / state_digest
3. 读取日志并确认 run_id
4. 确认 sequence=0 或 sequence<=日志长度
5. 找到 sequence 对应事件并确认 last_event_digest
6. 从 snapshot.sequence+1 开始 tail replay
7. 对 tail 逐事件验证 sequence、previous_digest、自身 digest 和状态转换
8. 输出最终 state
```

任一步失败都不能退回“从损坏快照继续”或静默从头修复。可以由 operator 明确选择 `full_replay()`，但默认 `restore()` 必须报告快照损坏原因。

### 3.4 快照创建是性能操作，不改变状态

- 创建快照前必须完成一次从当前可信状态派生的 replay/fold。
- 快照 sequence 只能等于当前日志尾部，不能提前写入。
- 快照写入使用同目录临时文件、flush、fsync、atomic rename；失败时保留旧快照。
- 快照创建失败不能追加“成功”事件，也不能改变 run 状态。

## 4. API 规划

建议新增模块：

```text
components/northstar-agent-runtime/tools/kernel_snapshot.py
components/northstar-agent-runtime/tests/test_kernel_snapshot.py
```

Phase A 已实现上述纯函数模块；它不读取或写入事件文件，不改变当前内核状态机，也不提供恢复捷径。

建议接口：

```python
@dataclass(frozen=True)
class KernelSnapshot:
    run_id: str
    sequence: int
    last_event_digest: str
    state: KernelState
    state_digest: str
    snapshot_digest: str

class SnapshotError(KernelError): ...
class SnapshotStale(SnapshotError): ...
class SnapshotCorrupt(SnapshotError): ...

class DeterministicKernel:
    def full_replay(self, run_id: str) -> KernelState: ...
    def create_snapshot(self, run_id: str) -> KernelSnapshot: ...
    def restore(self, run_id: str) -> KernelState: ...
    def restore_from(self, run_id: str, snapshot: KernelSnapshot) -> KernelState: ...
    def inspect_snapshot(self, run_id: str) -> KernelSnapshot: ...
}
```

`replay()` 继续保留并明确为 `full_replay()` 的兼容别名；不能让调用者误以为它一定使用快照。

## 5. 状态序列化规范

当前 `KernelState` 使用 dataclass，下一步需要提供严格的 JSON 形状：

```json
{
  "run_id": "run-1",
  "status": "running",
  "sequence": 42,
  "steps": {
    "step-1": "completed"
  },
  "completed_results": {
    "step-1": {"exit_code": 0}
  },
  "plan_digests": {
    "step-1": "sha256:..."
  }
}
```

要求：

- 使用 `sort_keys=True`、固定 separators、`allow_nan=False`；
- dataclass 中的 mapping 在输出前按 key 排序；
- 结果必须是 JSON 值，不能写入 callable、Path、异常对象、secret 或原始 stdout；
- snapshot 只保存已验证的状态摘要和必要的幂等结果，不复制整个事件 payload；
- 大结果沿用 claim-check/digest 引用，不把无限增长内容塞进 snapshot。

## 6. 事件 schema 与迁移

### v1 保持兼容

现有 `northstar.kernel-event.v1` 不做破坏性改变。新增字段必须通过版本升级和显式 upcaster：

```text
stored v1 event
  → upcast v1 → current in-memory event
  → validate state transition
```

不能通过 `dict.get(default)` 静默吸收会影响安全语义的缺失字段。

### snapshot schema 独立版本

快照 schema 与事件 schema 分开：

```text
northstar.kernel-event.v1
northstar.kernel-snapshot.v1
```

未来 snapshot v2 可以从 v1 迁移，但迁移后的状态必须重新通过 state digest 校验；不能只改 schema 字段名而保留旧 digest。

## 7. 并发与一致性策略

第一阶段保持 single-host，但要明确写入顺序：

```text
writer lock
  → read and validate current tail
  → append event + fsync
  → release writer lock

snapshot lock
  → acquire same writer lock
  → full fold current history
  → write snapshot temp + fsync + rename
  → release writer lock
```

快照不能在无锁状态下读取“sequence=42”，随后日志被另一个 writer 追加到 43，再把 42 的状态当作当前尾部。若不想在第一版引入锁，至少要求 snapshot 对应历史 prefix，并将 snapshot 标记为非最新；生产恢复仍必须 tail replay。

跨主机保证不在本迭代承诺。需要跨主机时再引入 durable store、租约和 fencing token；不能把本地文件锁宣传为分布式锁。

## 8. 恢复和故障语义

| 故障 | 处理 |
|---|---|
| snapshot 不存在 | full replay，可选择创建新快照 |
| snapshot JSON 损坏 | `SnapshotCorrupt`，默认暂停 |
| snapshot digest 错误 | `SnapshotCorrupt`，默认暂停 |
| state digest 错误 | `SnapshotCorrupt`，默认暂停 |
| run_id 不匹配 | 拒绝恢复 |
| snapshot sequence 大于日志长度 | `SnapshotStale`，拒绝 |
| prefix event digest 不匹配 | `SnapshotStale`/`EventIntegrityError`，拒绝 |
| tail sequence 跳号 | `EventIntegrityError`，拒绝 |
| tail previous digest 不匹配 | `EventIntegrityError`，拒绝 |
| 日志截断但 snapshot 恰好可读 | 仍拒绝，日志是事实源 |
| effect 为 started、没有 completed | 恢复 state 后保持 `RecoveryRequired` |
| 快照写入中进程崩溃 | 旧快照仍有效；临时文件可清理 |
| 磁盘只读/已满 | 保留旧快照，不改变运行日志状态 |

## 9. 测试矩阵

### 正常路径

- 空快照不可恢复；
- run 创建后创建 snapshot；
- 多个 step 完成后创建 snapshot；
- snapshot + tail replay 与 full replay 返回完全相同的 canonical state；
- 连续创建 snapshot 覆盖旧 snapshot；
- 没有 snapshot 时 full replay 正常。

### 完整性

- snapshot_digest 被修改；
- state_digest 被修改；
- state 被修改但 digest 未改；
- last_event_digest 被修改；
- snapshot sequence 被修改；
- 未知字段、缺失字段、错误 schema、NaN、非 JSON 结果。

### 事件尾部

- snapshot 后追加合法事件；
- snapshot 后 sequence 跳号；
- snapshot 后 previous digest 断链；
- snapshot 对应事件被修改；
- snapshot 对应事件被删除；
- 日志尾部半行、空行、非法 UTF-8、非法 JSON。

### 崩溃与原子性

- 临时文件写完前崩溃；
- fsync 后 rename 前崩溃；
- rename 后新快照不可读；
- 快照创建并发追加；
- 两个恢复者同时读取同一 run；
- 磁盘满和权限不足。

### 安全边界

- snapshot 不能绕过 SandboxEvidence gate；
- snapshot 不能把 `started` 推进为 `completed`；
- snapshot 不得包含 token、secret、prompt、stdout 原文；
- snapshot 中的 plan/evidence digest 必须仍然可关联到事件记录。

## 10. 分阶段实施清单

### Phase A：纯函数和 schema（已完成）

- [x] 实现 canonical state serialization；
- [x] 实现 snapshot digest/state digest；
- [x] 实现严格 schema validator；
- [x] 通过内存状态 fixture 固定摘要和篡改检测合同；
- [x] 增加 500 轮合法状态性质测试、300 轮快照突变测试和 500 轮任意 JSON 输入测试；
- [ ] 用真实事件列表完成 full/tail fold（属于 Phase C）。

### Phase B：本地原子快照、确定性重放与执行沙箱

详细设计见：[Phase B：确定性事件日志重放与执行沙箱](./phase-b-deterministic-replay-and-sandboxing.zh-CN.md)。

- [ ] 实现 `create_snapshot()`；
- [ ] 实现临时文件 + fsync + rename；
- [ ] 实现 `inspect_snapshot()`；
- [ ] 加入损坏和旧快照测试。

### Phase C：增量恢复

- [ ] 实现 `restore()` 的 prefix anchor 校验；
- [ ] 实现 tail replay；
- [ ] 对比 full replay 和 snapshot replay 的 canonical digest；
- [ ] 未完成 effect 继续返回 `RecoveryRequired`。

### Phase D：并发与故障演练

- [ ] single-host writer lock；
- [ ] snapshot/append 竞态测试；
- [ ] SIGKILL 和磁盘故障模拟；
- [ ] 将 snapshot integrity 纳入 canary/rollout 报告。

### Phase E：生产集成门禁

- [ ] snapshot 与 SandboxEvidence/plan digest 关联；
- [ ] snapshot digest 加入最终 evidence manifest；
- [ ] snapshot 损坏时 rollout 进入 `PAUSED`；
- [ ] 迁移和回滚 runbook；
- [ ] 完成 Linux worker 实测后才允许启用增量恢复。

## 11. 本迭代不做的事情

- 不删除或压缩事件源日志；
- 不把 snapshot 当作独立恢复事实源；
- 不自动修复被篡改的日志或快照；
- 不在没有 receiver 的情况下重做 started effect；
- 不引入跨主机分布式一致性承诺；
- 不把 snapshot digest 当作外部签名，签名封存属于后续 provenance 迭代；
- 不因为 snapshot 可读就跳过沙箱证据、策略摘要或独立验证。

## 12. 完成定义

本迭代只有在以下条件同时满足时才算完成：

1. 从头 full replay 和 snapshot + tail replay 对所有正常 fixture 产生完全相同的 canonical state digest。
2. snapshot、prefix、tail 任一篡改都会被识别，且默认暂停。
3. 原子写入失败不会破坏上一份有效 snapshot。
4. `started` 无 `completed` 的步骤不会因 snapshot 恢复而自动重做。
5. snapshot 不携带敏感原文，不绕过 SandboxEvidence gate。
6. schema version、migration、错误码和 runbook 已固定。
7. 通过 SIGKILL、截断、并发追加和磁盘故障测试后，才提交生产启用建议。

最终状态应保持：

```text
事件日志 = 唯一事实源
快照 = 可验证性能索引
full replay = 基线真相
snapshot replay = 经过锚点校验的优化路径
损坏/不确定 = PAUSED / MANUAL_REVIEW
```
