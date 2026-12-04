# Northstar AgentOS Phase B 设计规范：确定性事件日志重放与执行沙箱

## 1. 文档状态

- **状态**：Draft（设计评审稿）
- **目标分支**：`feat/deterministic-sandbox-kernel-prototype`
- **前置阶段**：Phase A 状态 canonical JSON、`state_digest`、`snapshot_digest` 和严格解析已完成
- **实现范围**：单主机、标准库优先、事件日志仍是唯一事实源
- **非目标**：跨主机 exactly-once、通用容器运行时、自动修复损坏日志、把进程成功退出当作沙箱证明

本文把 Phase B 定义为一个可验证的本地恢复闭环：事件日志提供事实，重放器验证事实并折叠状态，执行适配器只在已验证沙箱证据满足策略后运行 effect，完成或失败结果再以哈希链事件持久化。快照是性能索引，不改变这一事实关系。

```text
validated event log
        │
        ├── full replay ───────────────┐
        ├── verified snapshot anchor ──┤── deterministic KernelState
        └── tail replay ───────────────┘
                         │
                  SandboxPlan
                         │
              host sandbox adapter
                         │
                  SandboxEvidence
                         │
              step.started / completed
```

## 2. 设计目标与不变量

### 2.1 目标

Phase B 必须实现以下能力：

1. 从头验证并重放一个 run 的完整事件日志，得到唯一的 `KernelState`。
2. 验证已保存快照与日志 prefix 的锚点关系，再从快照之后执行 tail replay。
3. 在执行 effect 之前验证 `SandboxPlan` 与宿主返回的 `SandboxEvidence`，将 plan/evidence digest 绑定到事件。
4. 对崩溃、截断、乱序、篡改、旧 schema、缺失证据和未完成 effect 采取 fail-closed 处理。
5. 使 full replay 与 snapshot + tail replay 在 canonical state 和 digest 上完全一致。
6. 限制日志行、payload、argv、结果和快照状态的大小，避免恢复路径被无界输入拖垮。

### 2.2 不变量

- 事件日志是唯一事实源；快照不能单独产生完成、失败或安全结论。
- 每个事件具有连续 `sequence`、`previous_digest` 和自身 `digest`；任何断链都拒绝恢复。
- replay 不读取墙上时钟、不生成随机值、不调用模型、不执行 effect。
- `step.started` 只能在 plan 已记录且 sandbox evidence 已验证后写入。
- `step.completed` 必须包含可 canonicalize 的结果、结果摘要、plan digest 和 evidence digest。
- `started` 而没有 `completed` 或 `failed` 的步骤不能自动重做，必须进入 `RecoveryRequired`。
- 快照的 `run_id`、`sequence`、`state_digest` 和 `last_event_digest` 必须与对应日志 prefix 一致。
- 任意不确定性均转换为明确错误并暂停：不能通过默认字段、降级 backend 或“从看起来可读的状态继续”来恢复。

## 3. 术语和组件

| 术语 | 定义 |
|---|---|
| event log | append-only、UTF-8、newline-delimited JSON（NDJSON）事件流 |
| full replay | 从 sequence 1 开始验证整个日志并折叠状态 |
| tail replay | 在已验证 snapshot anchor 后验证新增事件并折叠状态 |
| anchor | `(run_id, sequence, last_event_digest, state_digest)` 四元组 |
| effect | 可能产生外部副作用的步骤执行 |
| effect receiver | 负责通过幂等 key 对外部 effect 进行查询、确认或补偿的组件 |
| SandboxPlan | 内核根据策略生成的、供宿主适配器执行的约束数据 |
| SandboxEvidence | 宿主适配器返回的、证明实际边界和资源约束的结构化证据 |
| paused | 由于完整性、安全或恢复不确定性而禁止继续执行的状态 |

核心职责分离如下：

- `DeterministicKernel`：事件追加、链验证、状态转换、执行前门禁；不直接实现 bwrap、OCI、cgroup 或 seccomp。
- `ReplayEngine`：只读验证事件并输出状态；不能调用 effect 或写事件。
- `SnapshotStore`：读取和原子保存 snapshot；不把 snapshot 提升为事实源。
- `SandboxAdapter`：将可信 `SandboxPlan` 翻译为宿主执行请求，并产生 `SandboxEvidence`；不能自行改变 plan。
- `verify_evidence`：验证证据不弱于 plan；验证失败必须拒绝执行。
- `EffectReceiver`：处理已开始但无完成记录的 effect reconciliation；不能由 replay 隐式重跑。

## 4. 事件日志合同

### 4.1 事件 envelope

每一行必须是一个 JSON object，不能有空行、前导 BOM、尾随字段或跨行 JSON：

```json
{
  "schema": "northstar.kernel-event.v1",
  "run_id": "run-2026-0001",
  "sequence": 4,
  "kind": "step.completed",
  "payload": {
    "step_id": "build",
    "action_key": "pep517.build",
    "result": {"exit_code": 0},
    "result_digest": "sha256:...",
    "plan_digest": "sha256:...",
    "evidence_digest": "sha256:..."
  },
  "previous_digest": "sha256:...",
  "digest": "sha256:..."
}
```

`digest` 计算输入是删除 `digest` 后的完整 envelope，使用 Phase A 相同的 canonical JSON 规则：`ensure_ascii=False`、`sort_keys=True`、固定 separators、`allow_nan=False`。摘要格式固定为 `sha256:` 加 64 位小写十六进制字符。

v1 的未知字段、缺失字段、错误类型、非 JSON 值、NaN/Infinity、非法 UTF-8、超过 `_MAX_EVENT_BYTES` 的行全部拒绝。新增安全相关字段必须升级 schema 或通过显式 upcaster 处理，不能用 `dict.get(default)` 静默补齐。

### 4.2 事件序列与状态转换

合法最小序列为：

```text
run.created
  → step.planned
  → step.started
  → step.completed | step.failed
```

约束：

- 第一条事件必须是 `run.created`，其 `sequence=1` 且 `previous_digest=""`。
- 全部事件的 `sequence` 必须从 1 连续递增。
- 所有事件的 `run_id` 必须一致。
- `step.planned` 只能出现一次，并记录 `plan_digest`。
- `step.started` 只能作用于 `planned` step，并记录匹配的 `plan_digest` 和已验证 `evidence_digest`。
- `step.completed` 或 `step.failed` 只能作用于 `started` step，且只能终结一次。
- `step.completed` 的 `result` 必须可 canonicalize；原始 stdout、secret、token 和无限增长数据不得直接写入 payload。
- 一个 step 的 `completed_results` 只能由其合法 `step.completed` 事件产生。

当前原型的 `KernelState.status` 保持为明确的受限值。若未来引入 `paused`、`recovery_required` 等控制面状态，必须通过 schema 和状态迁移显式定义，不能由 replay 根据异常猜测出一个成功状态。

### 4.3 事件读取与边界

读取器必须：

1. 以 UTF-8 严格读取，不替换非法字节。
2. 按行读取并限制单行大小；拒绝空行和超过上限的行。
3. 使用严格 JSON 解析；拒绝顶层数组、标量、重复 key（实现时应使用 `object_pairs_hook` 检测重复 key）。
4. 先验证 envelope schema 和字段集合，再验证摘要链，最后执行状态转换。
5. 将所有输入错误归一到 `EventIntegrityError` 或其明确子类，不泄漏未分类异常。
6. 对日志尾部半行、追加过程中可见的截断行、权限错误和 I/O 错误默认暂停；不得把它们当作正常 EOF。

## 5. ReplayEngine 设计

### 5.1 接口

建议引入只读接口，具体命名可在实现阶段调整：

```python
class ReplayEngine:
    def full_replay(self, run_id: str) -> ReplayResult: ...
    def replay_from_anchor(
        self, run_id: str, snapshot: KernelSnapshot
    ) -> ReplayResult: ...

@dataclass(frozen=True)
class ReplayResult:
    state: KernelState
    last_sequence: int
    last_event_digest: str
    state_digest: str
    recovery_required_steps: tuple[str, ...]
```

`ReplayResult` 只包含从日志事实派生的值，不携带可执行 callback、未验证 payload 或宿主句柄。

### 5.2 full replay 算法

```text
1. 打开日志并记录读取边界
2. 严格解析每一行
3. 验证 schema、run_id、sequence、previous_digest 和 digest
4. 将事件交给纯状态折叠器
5. 验证事件类型与当前状态转换合法
6. 计算最终 canonical state 和 state_digest
7. 对 started 无终结事件的 step 标记 RecoveryRequired
8. 返回状态、尾部 sequence、尾部 event digest 和 state digest
```

full replay 不执行 `effect()`，不触发 sandbox，不写 snapshot，不追加事件。它可以由恢复器、审计器和测试独立调用。

### 5.3 snapshot + tail replay 算法

```text
1. 读取 snapshot
2. 严格验证 snapshot schema、state_digest、snapshot_digest
3. 验证 snapshot.run_id 与请求 run_id 一致
4. 读取日志并确认存在 snapshot.sequence 对应的 prefix
5. 确认 anchor.last_event_digest 等于该事件 digest
6. 从 snapshot.sequence + 1 开始逐事件验证链和状态转换
7. 将 tail fold 到 snapshot.state
8. 比较结果与 full replay 的 state_digest（实现/测试阶段必须执行）
9. 任意不一致返回 SnapshotStale 或 EventIntegrityError，并暂停
```

优化实现可以只读取 prefix 的摘要索引，但第一版不得跳过 anchor 验证。若无法证明 prefix 完整，必须拒绝 tail replay，而不是退回使用 snapshot 中的状态。

### 5.4 读取边界和并发

Phase B 的最小交付保持 single-host：

- append 与 snapshot/restore 使用同一个 writer lock；
- 创建 snapshot 前读取并验证当前完整日志；
- snapshot 只允许对应已验证的当前尾部或显式标记为历史 anchor；
- restore 期间若日志发生变化，必须通过尾部 digest/sequence 检测并重试或暂停；
- 不把本地文件锁宣传为跨主机 fencing；
- 多 writer、跨主机租约和分布式存储留给后续阶段。

## 6. SnapshotStore 与原子性

Phase B 允许实现本地 snapshot store，但其安全语义必须明确：

```text
same-directory temp file
  → write canonical JSON
  → flush
  → fsync(temp)
  → atomic rename(temp, snapshot)
  → fsync(parent directory)
```

要求：

- temp 文件与目标文件必须位于同一目录，确保 rename 原子性边界。
- 新 snapshot 写入或 fsync 失败时保留旧 snapshot，不追加成功事件，不改变 kernel state。
- rename 前进程崩溃时旧 snapshot 仍可用；启动时只能清理带有受控前缀的 temp 文件。
- 读取 snapshot 必须通过 `snapshot_from_dict()`，不能直接信任文件内容。
- 不存在 snapshot 是正常情况，可以 full replay；存在但损坏则默认 `SnapshotCorrupt` 并暂停。
- snapshot 文件权限和目录权限应在宿主部署规范中固定；本规范不把权限检查替代 digest 校验。

## 7. 执行沙箱合同

### 7.1 执行前状态机

一个可执行 step 的严格顺序为：

```text
planned
  │
  ├─ validate recorded plan digest
  ├─ construct/verify SandboxPlan
  ├─ host adapter launches with readonly/rootless/network-none policy
  ├─ collect cgroup v2 + seccomp + backend evidence
  ├─ verify_evidence(plan, evidence)
  ├─ append step.started with plan/evidence digest
  ├─ execute effect exactly once from kernel perspective
  └─ append step.completed or step.failed
```

`step.started` 必须在 effect 之前持久化；如果 started 已持久化而进程随后崩溃，恢复时不能再次直接执行 effect。

### 7.2 SandboxPlan

`SandboxPlan` 是数据合同，不是执行授权。宿主适配器必须至少实现并报告：

- rootless；
- workspace read-only；
- `network=none`；
- 要求的 seccomp 模式；
- cgroup v2 memory/pids/CPU 限制；
- bounded argv、cwd 和允许的环境变量名；
- backend 和 runtime digest。

适配器不得把 `process` backend 的成功退出当作 OS 隔离。若 plan 要求 OS isolation，只有证据合同允许的 bwrap、OCI、gVisor 或 microVM 等 backend 才可通过。

### 7.3 SandboxEvidence

执行前必须使用独立验证器验证 evidence：

- `plan_digest` 必须完全匹配记录的 plan；
- backend 必须在 allowlist；
- `rootless=true`、`workspace_readonly=true`；
- network mode 必须不弱于 plan；
- required seccomp 必须已加载；
- cgroup 必须被证明启用；
- effective memory/pids/CPU 限制不得弱于 plan；
- `descendant_pids=0`；
- evidence 自身 digest 必须正确；
- 缺失、类型错误、未知字段、非法 digest 或矛盾字段全部拒绝。

证据只证明宿主报告的事实，不能单独证明内核或硬件绝对安全。最终安全结论必须保留 backend、runtime、seccomp、cgroup 和 evidence digest 供审计关联。

### 7.4 Effect 结果与幂等性

Phase B 不承诺跨系统 exactly-once。内核只能承诺：

- effect 之前 durable `step.started`；
- effect 成功后 durable `step.completed`；
- effect 抛出异常后 durable `step.failed`（若失败事件自身无法写入，恢复必须暂停）；
- `step.started` 无终结事件时返回 `RecoveryRequired`；
- `EffectReceiver` 必须使用稳定的 `(run_id, step_id, action_key)` 或显式 idempotency key 查询外部事实；
- 在 receiver 未确认前，不得自动重跑可能有副作用的 effect。

## 8. 错误与恢复语义

| 场景 | 结果 | 是否允许继续执行 |
|---|---|---:|
| 无 snapshot | full replay | 是，若 full replay 成功 |
| snapshot JSON/摘要损坏 | `SnapshotCorrupt` | 否，需 operator 选择 full replay |
| snapshot run_id/sequence 不匹配 | `SnapshotStale` | 否 |
| anchor event 缺失或 digest 不匹配 | `SnapshotStale` / `EventIntegrityError` | 否 |
| sequence 跳号或 previous digest 断链 | `EventIntegrityError` | 否 |
| 非法 UTF-8、空行、半行、重复 key | `EventIntegrityError` | 否 |
| 事件 schema 未知或迁移失败 | `EventIntegrityError` | 否 |
| plan digest 不匹配 | `KernelError` | 否 |
| evidence 缺失/变弱/摘要错误 | `KernelError` | 否 |
| effect 已 started 但无终结 | `RecoveryRequired` | 否，先 reconciliation |
| completed step 再次请求 | 返回已记录 result | 是，但不重复 effect |
| snapshot temp 写入失败 | 保留旧 snapshot | 不影响已有日志状态 |
| 日志读取权限/I/O 错误 | `EventIntegrityError` | 否 |
| cgroup/seccomp 证据不完整 | evidence refusal | 否 |

错误对象应携带稳定的错误类别和安全相关字段（run_id、sequence、step_id、日志行号），但不得携带 secret、完整 stdout 或 token。错误消息不能成为恢复逻辑的唯一判据。

## 9. Schema migration 策略

- `northstar.kernel-event.v1` 与 `northstar.kernel-snapshot.v1` 独立版本化。
- v1 事件必须保持可回放；新增字段不能在旧解析器中静默忽略。
- upcaster 必须是纯函数、版本显式、可测试、不能执行 effect。
- upcast 后的事件要重新通过 schema、digest 语义和状态转换验证。
- 若历史 digest 是按旧 envelope 计算，不能直接用新字段重算后声称链完整；必须保留旧 digest 语义或定义明确的迁移边界。
- 无法确定旧字段安全语义时拒绝迁移并进入 manual review。

## 10. 测试与验证计划

### 10.1 Replay 正常路径

- 空日志、单 run、多个 planned/started/completed/failed step；
- full replay 重复运行输出字节一致；
- snapshot + tail replay 与 full replay 的 state、state digest、tail digest 完全一致；
- completed step 重放不执行 effect；
- started 未终结返回 `RecoveryRequired`；
- snapshot 不存在时自动走 full replay；
- 多个 snapshot anchor 的选择和旧 snapshot 保留。

### 10.2 日志完整性

- 修改任意 payload、sequence、run_id、previous_digest、digest；
- 删除首行、中间行、尾行；
- 插入重复事件、未知事件、重复 JSON key、空行和半行；
- 非法 UTF-8、NaN、Infinity、超大 payload、超长 argv；
- 变更 Unicode 的字节表示并确认 canonical 规则不产生隐式规范化。

### 10.3 快照原子性

- write、flush、fsync、rename 各阶段注入失败；
- rename 前 SIGKILL；
- 新 snapshot 损坏而旧 snapshot 有效；
- snapshot 对应事件被修改、删除或日志被截断；
- 并发 append 与 snapshot；
- 只读目录、磁盘满、权限不足。

### 10.4 沙箱门禁

- 缺失 evidence、错误 plan digest、错误 evidence digest；
- process backend、network 变宽、非 rootless、可写 workspace；
- seccomp 未加载、cgroup 未启用、effective 限制弱于 plan；
- descendant process 存活；
- effect 抛异常、完成事件写入失败、进程在 started 后崩溃；
- 不同执行 backend 的 evidence 互换必须被拒绝。

### 10.5 性质与模糊测试

沿用 Phase A 固定 seed 的标准库 fuzz harness，并新增：

- 随机合法事件序列生成器：验证 full replay 的幂等性；
- 随机单点日志突变：验证只能成功或明确拒绝，不能产生不同但“看似合法”的状态；
- snapshot anchor 随机选择与 tail 组合：验证 digest 等价；
- 随机 evidence 字段突变：验证任何变弱或摘要不一致都 fail-closed；
- 固定上限下的深层嵌套、大结果和超长文本 bounded behavior；
- 每个 fuzz 测试记录 seed、轮数和失败输入摘要，失败 artifact 不包含敏感原文。

## 11. 可观测性与审计输出

每次 replay、restore、sandbox refusal 和 reconciliation 至少记录：

- `run_id`、请求模式（full/tail/restore）；
- 起止 sequence 和 event digest；
- snapshot digest、state digest；
- 错误类别和触发位置；
- plan/evidence/runtime/seccomp/cgroup digest；
- 是否进入 `PAUSED`、`MANUAL_REVIEW` 或 `RecoveryRequired`。

禁止记录完整命令行中的 secret、环境变量值、token、prompt、stdout 原文和任意未裁剪的 effect result。审计记录本身应使用结构化 canonical JSON，并采用独立的访问控制。

## 12. 实施分解

### B0：纯 replay 骨架

- [x] 抽出只读事件验证器和状态 fold；
- [x] 实现 `ReplayEngine.full_replay()` 与 `replay_from_anchor()`，禁止写日志、执行 effect 或启动沙箱；
- [x] 验证 snapshot anchor、tail sequence、plan/evidence 绑定和 result digest；
- [x] 增加 full/tail digest 等价性、篡改和 `RecoveryRequired` 回归测试；
- 保持现有 `DeterministicKernel.state()` 行为兼容；
- 增加完整错误分类、重复 key 检测和边界限制；
- full replay 与现有测试对齐。

### B1：本地 SnapshotStore

- 实现 `create_snapshot()`、`inspect_snapshot()` 和严格读取；
- 使用同目录 temp + flush + fsync + atomic rename；
- 增加损坏、截断、权限和崩溃注入测试；
- snapshot 仍只能作为性能索引。

### B2：anchor 校验与 tail replay

- 实现 prefix anchor 校验；
- 从 `sequence + 1` 验证 tail；
- 对比 full replay 与 tail replay 的 canonical digest；
- 增加日志追加竞态检测和 writer lock。

### B3：执行沙箱闭环

- [x] 实现 `IsolationPolicy` capability matrix 和稳定 policy digest；
- [x] 实现 `ExecutionSandboxPlan`，绑定基础 `SandboxPlan` 与隔离策略；
- [x] 实现 `admit_execution()`，在执行前验证 policy/evidence/backend/capability digest；
- [x] 对 required capability 缺失、弱 backend、未知字段和 digest 篡改执行 fail-closed；
- [ ] 定义 `SandboxAdapter` 最小接口；
- [ ] 将 admission receipt 与 started/completed 事件原子关联；
- 保持 cgroup v2、seccomp、rootless、readonly 和 network-none 的 fail-closed 合同。

### B4：恢复与生产门禁

- 接入 `EffectReceiver` reconciliation；
- started 未终结时进入 `RecoveryRequired`；
- snapshot/log integrity failure 进入 `PAUSED`；
- 完成 Linux worker、SIGKILL、截断、磁盘和并发演练后，才评估启用 tail replay。

## 13. 完成定义

Phase B 只有在以下条件全部满足时才可标记完成：

1. full replay 能验证所有允许的 v1 事件并稳定产生 canonical state digest。
2. snapshot + tail replay 在所有正常 fixture 和 fuzz fixture 中与 full replay 完全一致。
3. 任意日志链、anchor、snapshot 或 evidence 篡改都被拒绝，且默认不执行 effect。
4. 原子 snapshot 写入失败不破坏上一份有效 snapshot。
5. `started` 无终结记录时不会自动重跑 effect，并能通过 receiver 明确 reconciliation。
6. 沙箱执行只有在 plan/evidence digest 匹配且所有安全约束满足时才会开始。
7. 日志、快照、事件结果和错误输出不泄露 secret 或无限增长原文。
8. 错误类别、schema migration、锁范围、测试 seed 和恢复 runbook 已固定。
9. 经过 SIGKILL、日志截断、并发追加、权限/磁盘故障和真实 Linux worker 证据测试。

最终安全姿态：

```text
事件日志 = 唯一事实源
full replay = 基线真相
snapshot + tail replay = 经过 anchor 验证的性能路径
SandboxEvidence = 执行前必要但非充分的宿主事实
不完整/不确定 = refuse / PAUSED / MANUAL_REVIEW
```
