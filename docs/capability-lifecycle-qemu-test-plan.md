# Capability lifecycle 独立 QEMU 模式与 harness 测试方案

## 目标与边界

本方案为 capability credential lifecycle / lease & revocation hardening 增加一个独立的 QEMU BIOS 测试模式。测试只验证内核 capability 安全边界，不扩展网络、UI、产品功能，也不改变 syscall ABI 22–29。

“lease”沿用当前内核语义。它由 `remaining_uses`、task budget 和 `expires_at_step` 共同约束。当前没有墙钟租约字段，因此测试不引入墙钟计时器，也不把逻辑步数宣称为墙钟到期。

测试必须由两个真实 CPL3 task 经 `int 0x80` 调用现有 ABI 完成。内核 seed 只能建立测试所需的初始 capability 和 task，不能在用户 task 执行期间直写 capability 状态、调用测试 reset/drain 后门，或跳过 CPL3。

## 独立模式接口

新增构建变量：

```text
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST=1
```

新增 rust cfg：

```text
northstar_agent_contract_lifecycle_test
```

该变量与以下 runtime test mode 互斥：

```text
NORTHSTAR_AGENT_CONTRACT_TEST
NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_TEST
NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_TEST
```

`build.rs` 需要完成四件事：

1. 校验变量值只能是 `0` 或 `1`。
2. 将 lifecycle mode 纳入 `runtime_test_build` 和互斥检查。
3. 为该模式选择独立的用户汇编源文件，并输出 `cargo:rustc-cfg=northstar_agent_contract_lifecycle_test`。
4. 注册 `rerun-if-env-changed`、`rerun-if-changed` 和 `rustc-check-cfg`。

推荐新增文件：

```text
kernel/northstar-kernel-x86_64/src/user_task_a_agent_contract_lifecycle.S
kernel/northstar-kernel-x86_64/src/user_tasks_agent_contract_lifecycle.S
kernel/northstar-kernel-x86_64/tests/run-agent-contract-lifecycle-qemu.sh
```

如果当前 `build.sh` 负责独立 BIOS 组装，也必须同步加入 lifecycle 分支。Cargo 构建和 `build.sh` 构建必须选择同一组用户汇编，避免本地与 CI 运行不同 binary。

## Kernel seed 约定

lifecycle seed 只创建 task 和 capability，不执行用户路径的生命周期操作。建议固定以下句柄和关系：

| Handle | Owner | Parent | Uses | Expiry | 用途 |
|---:|---:|---:|---:|---|---|
| 1 | task 2 | none | 2 | none | parent，允许一次 delegate 后保留一次授权 |
| 2 | task 3 | 1 | 2 | none | child，供 task 3 继续 delegate |
| 3 | task 2 | 2 | 1 | none | sibling/control 对照之外的 one-shot child |
| 4 | task 2 | none | unlimited | none | sibling/control capability |
| 5 | task 2 | none | 1 | none | revoke/delete 重复终态对照 |

seed 必须检查每个返回 handle 的确切值。seed 完成后输出：

```text
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_SEED_OK handles=1,2,3,4,5 parent=1 child=2 grandchild_slot=3 control=4 terminal=5 uses=bounded trap=int80
```

这里的 `grandchild_slot=3` 表示预留给真实 delegate 返回的孙级 capability，不表示内核已经伪造创建孙级 capability。用户 task 必须通过 ABI 创建它。

## 两个 CPL3 task 的确定性交错

调度顺序必须显式确定。推荐让 task 3 先运行，完成 child delegate、child consume 和 parent revoke 前的检查；随后 task 2 运行，完成 grandchild delegate、精确耗尽、wrong-holder、父级 revoke/delete 和 sibling 对照；最后再次调度 task 3，验证 parent revoke/delete 后的 child/grandchild fail-closed。

如果现有调度器只保证 round-robin，汇编中应使用现有 `YieldSelf` 或已有同步 syscall 建立阶段边界。测试脚本不能依赖 QEMU 时序猜测。每次阶段结束都用现有 report syscall 输出内部 marker，内核只负责根据 report code 输出对应的静态文本。

### 阶段 A：task 3 创建 child 使用权

task 3 经 ABI 28 delegate：

```text
parent=1
owner=task 3
rights=READ
remaining_uses=2
```

预期：成功返回 child handle 2。父级 uses 从 2 变为 1。child owner、parent、rights、uses 必须准确匹配。

随后 task 3 用 handle 2 delegate 孙级 capability：

```text
parent=2
owner=task 2
rights=READ
remaining_uses=1
```

预期：成功返回 handle 3。child 作为父级的 delegate 配额减少一次。该操作必须来自 CPL3 task 3，不能由 kernel 预置 handle 3。

### 阶段 B：uses 与 budget 精确边界

task 2 使用 handle 3 一次。第一次 consume 必须成功，并同时扣减该 capability 的最后一个 finite use 以及 task budget 的一步。

紧接着 task 2 再次 consume handle 3。预期返回既有 exhausted 错误 ABI 映射，并追加 `CapabilityExhausted` denied audit event。第二次尝试不能扣减 budget，也不能改变 capability 表或 lineage。

另用 handle 4 验证 budget 边界：

1. 设置或使用已有 task budget，使剩余 step 正好为 1。
2. consume handle 4 一次，预期成功并将剩余 budget 变为 0。
3. 再次 consume handle 4，预期返回 `BudgetExceeded`。
4. capability uses 必须保持不变，第二次拒绝不能追加 capability 状态变化。

如果现有 ABI 不能由 CPL3 设置 budget，则使用 seed 的既有预算配置，并在 marker 中报告实际剩余值；不得新增测试专用预算 syscall。

### 阶段 C：wrong-holder 与衰减拒绝

task 3 尝试使用 owner 为 task 2 的 handle 3。预期返回 `PermissionDenied`，AuditReason 为 `NoAuthority`，uses、budget、holder 和 lineage 全部不变。

task 3 再以 wrong-holder 身份 delegate handle 3。预期同样拒绝，不创建 child，不扣减 parent uses。

分别执行以下 delegate 请求：

| 请求 | 预期 |
|---|---|
| child uses 等于 parent 剩余 uses | 成功 |
| child uses 小于 parent 剩余 uses | 成功 |
| child uses 大于 parent 剩余 uses | `PermissionDenied` |
| child uses 为 0 | `InvalidCapability` |
| revoked parent | `PermissionDenied` / `CapabilityRevoked` |
| exhausted parent | `PermissionDenied` / `CapabilityExhausted` |
| deleted parent | `CapabilityNotFound` / `CapabilityDeleted` |
| wrong-holder | `PermissionDenied` / `NoAuthority` |

失败 delegate 前后必须比较 capability table、lineage、parent remaining uses、child handle counter、budget、tombstone 和 audit integrity。

### 阶段 D：父级 revoke 级联

task 2 通过 ABI 23 请求 revoke handle 1。该入口保持既有 root-admin 权限策略。如果普通 CPL3 不具备 revoke 权限，则由真实 CPL3 task 先验证越权拒绝，再由内核已有 root 控制路径在明确阶段边界执行一次 revoke。该 root 操作不能伪造 child/grandchild 结果。

revoke 后，task 3 通过 ABI 24 consume handle 2，并通过 ABI 28 delegate handle 2。两次都必须 fail-closed。task 2 对 handle 3 的 consume/delegate 也必须 fail-closed。handle 4 作为 sibling/control 必须仍可成功 consume。

应检查：

- parent、child、grandchild 均为 revoked 或对应 lineage 终态。
- sibling/control 未被级联影响。
- revoke 后没有 uses、budget 或 lineage 的隐式修复。
- 重复 revoke 返回稳定错误，不产生第二次成功状态转移。
- 普通 denied audit event 的 sequence 连续，integrity chain 有效。

### 阶段 E：父级 delete 级联

在独立 boot 的最后阶段，由 root 控制路径删除另一个父级 subtree。该 subtree 必须包含真实 CPL3 创建的 child 和 grandchild。

task 3 随后通过 ABI 24 consume child 和 ABI 28 delegate child；task 2 通过 ABI 24 consume grandchild。预期全部返回 `CapabilityNotFound`，且 `was_deleted` 分类为 `CapabilityDeleted`。

再次调用 ABI 30 delete child、ABI 30 delete grandchild 和 ABI 30 delete parent，预期返回稳定的 deleted/not-found 错误。任何重复 delete 都不能改变 tombstone ring、capability table、budget 或 audit integrity。

control capability 必须仍能成功使用。该对照用于证明级联范围只覆盖 parent lineage，不会误伤 sibling。

## 推荐 machine-readable markers

所有 marker 必须在真实 ABI 调用和断言成功后才输出。marker 文本应保持固定字段顺序，方便 harness 使用 `grep -F` 检查。

```text
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_OK actor=3 parent=1 child=2 grandchild=3 depth=3 uses_attenuated=1 lineage=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_USES_OK parent_last_success=1 next_denied=1 exhausted_reason=CapabilityExhausted no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_BUDGET_OK last_success=1 next_denied=1 budget_reason=BudgetExceeded no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_OK consume_denied=1 delegate_denied=1 reason=NoAuthority no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_OK parent=1 child=2 grandchild=3 consume_denied=1 delegate_denied=1 sibling_control=1 repeated_revoke=1 cascade=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_OK parent=5 child=6 grandchild=7 consume_denied=1 delegate_denied=1 repeated_delete=1 sibling_control=1 tombstones=3 cascade=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_CAPABILITY_LIFECYCLE_OK tasks=2,3 delegate_depth=3 uses=exact budget=exact wrong_holder=1 revoke_cascade=1 delete_cascade=1 sibling_control=1 terminal_repeat=1 audit_integrity=1 trap=int80
```

若 handle 编号因 seed 调整发生变化，marker 必须打印真实返回值，harness 不应硬编码未经 seed 校验的编号。

当前实现已额外完成 budget 边界的真实 CPL3 覆盖：task 3 通过 ABI 26 将剩余 step 置为 1，使用 control capability 2 消耗最后一个允许步骤，随后再次 consume 返回 `BudgetExceeded`（ABI -4），且 capability uses 不变。其后续 attenuation 覆盖使用 lifecycle-only seed 的 parent 2 uses：task 3 先以 `remaining_uses=0` 请求，断言 `InvalidCapability`（ABI -4）且无副作用；再以 `remaining_uses=1` 小于 parent 剩余 2 的请求成功生成 handle 10；随后以 2 大于 parent 剩余 1 的请求断言 `PermissionDenied` 且 parent 仍保持 1；最后以 1 等于 parent 剩余 1 的请求成功生成 handle 11。task 3 随后对不属于自己的 handle 10 执行 delegate 与 consume，二者均断言 `PermissionDenied` 且无副作用；task 2 在 handle 10 exhausted 后再尝试 delegate，断言稳定 `PermissionDenied` 且不创建 child；task 3 对 revoked descendant handle 6 与 deleted descendant handle 8 的 delegate 与 consume 均断言既有拒绝分类且无副作用。普通 agent-contract seed 仍保持 parent 1 use。harness 要求 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_BUDGET_OK`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ZERO_DENIED`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ATTENUATION_DENIED`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_EQUAL_OK`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_DELEGATE_OK`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EXHAUSTED_DELEGATE_DENIED`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKED_DELEGATE_DENIED` 与 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETED_DELEGATE_DENIED` marker。
当前实现已额外完成 budget 边界的真实 CPL3 覆盖：task 3 通过 ABI 26 将剩余 step 置为 1，使用 control capability 2 消耗最后一个允许步骤，随后再次 consume 返回 `BudgetExceeded`（ABI -4），且 capability uses 不变。其后续 attenuation 覆盖使用 lifecycle-only seed 的 parent 2 uses：task 3 先以 `remaining_uses=0` 请求，断言 `InvalidCapability`（ABI -4）且无副作用；再以 `remaining_uses=1` 小于 parent 剩余 2 的请求成功生成 handle 10；随后以 2 大于 parent 剩余 1 的请求断言 `PermissionDenied` 且 parent 仍保持 1；最后以 1 等于 parent 剩余 1 的请求成功生成 handle 11。task 3 随后对不属于自己的 handle 10 执行 delegate 与 consume，二者均断言 `PermissionDenied` 且无副作用；task 2 在 handle 10 exhausted 后再尝试 delegate，断言稳定 `PermissionDenied` 且不创建 child；task 3 对 revoked descendant handle 6 与 deleted descendant handle 8 的 delegate 与 consume 均断言既有拒绝分类且无副作用。普通 agent-contract seed 仍保持 parent 1 use。harness 要求 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_BUDGET_OK`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ZERO_DENIED`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ATTENUATION_DENIED`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_EQUAL_OK`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_DELEGATE_OK`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EXHAUSTED_DELEGATE_DENIED`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKED_DELEGATE_DENIED` 与 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETED_DELEGATE_DENIED` marker。

equal child handle 11 随后由目标 holder task 2 通过 ABI 24 成功消费最后一次使用，并立即再次消费得到稳定的 `PermissionDenied` exhausted 拒绝；harness 同时要求 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EQUAL_CHILD_CONSUME_OK` 与 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EQUAL_CHILD_EXHAUSTED_DENIED`，从而证明 equal attenuation 不仅创建成功，且其 uses 终态不可复活。

阶段 D 的首个真实增量已接入：task 3 完成 delegate 矩阵后显式 yield，task 2 完成 handle 10/11 的既有成功与 exhausted 检查，再通过 report 同步点进入 root 控制路径，由内核 root dispatch 撤销真实 CPL3 创建链上的 parent handle 9；随后 task 3 恢复并经 ABI 24/28 验证 parent 9 及其 child/grandchild 的 consume/delegate 均以 revoked fail-closed，harness 要求 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ROOT_REVOKE_OK` 与 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_CASCADE_CPL3_OK`。该交错不依赖 QEMU 时序猜测，且 root revoke 发生在 child 使用成功之后。
阶段 D 的首个真实增量已接入：task 3 完成 delegate 矩阵后显式 yield，task 2 完成 handle 10/11 的既有成功与 exhausted 检查，再通过 report 同步点进入 root 控制路径，由内核 root dispatch 撤销真实 CPL3 创建链上的 parent handle 9；随后 task 3 恢复并经 ABI 24/28 验证 parent 9 及其 child/grandchild 的 consume/delegate 均以 revoked fail-closed，harness 要求 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ROOT_REVOKE_OK` 与 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_CASCADE_CPL3_OK`。该交错不依赖 QEMU 时序猜测，且 root revoke 发生在 child 使用成功之后。随后同一 root 控制路径再次 revoke handle 9，必须稳定返回 `PermissionDenied` 且不发生第二次状态转移，marker 为 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REPEAT_ROOT_REVOKE_DENIED`。
阶段 E 的首个真实增量已接入：task 3 经 ABI 28 从未撤销的 control parent 2 创建 child 12；task 2 在完成阶段 D 后通过 root dispatch 删除 parent 2，随后重复 delete 稳定返回 `CapabilityNotFound/CapabilityDeleted`；task 3 恢复后经 ABI 24/28 验证 parent 2 与 child 12 均为 deleted/not-found 且无副作用。harness 要求 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_SUBTREE_READY`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ROOT_DELETE_OK`、`NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REPEAT_ROOT_DELETE_DENIED` 与 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_CASCADE_CPL3_OK`。之所以使用独立 parent 2，是因为既有语义明确禁止删除已 revoked 的 parent 9；该选择保持 revoked/deleted 不可逆终态，不改变错误分类。
重复 delete 进一步覆盖已删除 child handle 12 与 parent handle 2，二者均稳定返回 `CapabilityNotFound`，不改变 tombstone 或 lineage；marker 的 `child=12` 字段由 harness 固定核对。

## harness 行为

`run-agent-contract-lifecycle-qemu.sh` 应遵循现有 QEMU harness 风格：

1. `set -euo pipefail`。
2. 创建临时目录，并在 `trap` 中清理 image、serial 和临时 build 输出。
3. 用独立的 `NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST=1` 构建 BIOS image。
4. 启动 QEMU BIOS，并将 serial 输出保存到临时文件。
5. 等待 QEMU 退出，不使用固定 sleep 代替退出等待。
6. 要求 debug-exit status 为 33；其他退出码直接失败。
7. 输出完整 serial 内容。
8. 逐行检查 required markers。marker 缺失时打印具体缺失项并退出 1。
9. 检查失败 marker、`NORTHSTAR_KERNEL_FAIL`、`NORTHSTAR_USER_FAULT`、panic 和 timeout 文本。
10. 检查生命周期 marker 只出现一次，避免重复打印掩盖失败路径。

推荐 shell 片段：

```sh
required_markers='NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_OK ...
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_USES_OK ...
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_BUDGET_OK ...
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_OK ...
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_OK ...
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_OK ...
NORTHSTAR_AGENT_CONTRACT_CAPABILITY_LIFECYCLE_OK ...'

while IFS= read -r marker; do
  [ -z "$marker" ] && continue
  grep -Fqx "$marker" "$SERIAL" || {
    echo "missing marker: $marker" >&2
    exit 1
  }
done <<EOF
$required_markers
EOF
```

脚本必须单独检查 `NORTHSTAR_AGENT_CONTRACT_SEED_OK` 或 lifecycle seed marker，确保运行的是独立模式，而不是普通 agent-contract image。

## native suite 接入

在 `tests/run-native-suite.sh` 中：

```sh
QEMU_TESTS=(
  ...
  run-agent-contract-qemu.sh
  run-agent-contract-lifecycle-qemu.sh
  run-agent-contract-audit-full-qemu.sh
  run-agent-contract-audit-integrity-tamper-qemu.sh
)
```

现有 cleanup 必须清理 lifecycle 专用环境变量和临时目录。加入新 launcher 后，同步更新 `test-qemu-exit-contract.py` 的 launcher 计数。当前场景数增加一个时，launcher 计数也应按仓库脚本实际统计结果增加一个，不能手工写死旧值。

## Core 对照要求

QEMU 只覆盖真实可达路径。完整差分仍由 core reference oracle 提供。oracle 至少逐步比较：

- delegate depth、parent、rights、uses 和 lineage。
- consume 最后一次成功与紧接拒绝。
- task budget 最后一次成功与紧接拒绝。
- revoked、deleted、exhausted 的终态和重复操作。
- wrong-holder 的 outcome、reason、actor 和 target。
- parent cascade 与 sibling/control 对照。
- capability table、tombstone、audit count、sequence 和 integrity tag。

每个 denied 操作允许追加一条既有 audit event。AuditFull 和 integrity-invalid 仍优先于普通 capability reason，并保持 ledger 零副作用。

## 验收命令

实现后按以下顺序执行：

```sh
cd /tmp/northstar-native-integration/kernel/northstar-kernel-core
cargo test

cd ../northstar-kernel-x86_64
RUSTFLAGS=-Dwarnings cargo check --target x86_64-unknown-none --release
bash tests/run-agent-contract-qemu.sh
bash tests/run-agent-contract-lifecycle-qemu.sh
bash tests/run-agent-contract-audit-full-qemu.sh
bash tests/run-agent-contract-audit-integrity-tamper-qemu.sh
bash tests/run-native-suite.sh

git diff --check
```

预期结果包括：core 全部通过，裸机检查无 warning，普通 agent-contract 通过，独立 lifecycle marker 全部出现，AuditFull 与 tamper 对照通过，native acceptance 的 QEMU 场景数比当前基线增加一个，且失败数为零。

## 失败定位规则

- 缺 seed marker：构建模式或 seed cfg 错误。
- 缺 lifecycle marker：CPL3 汇编未走到对应断言，或 report code 与内核 marker dispatch 不一致。
- ABI 返回值错误：先核对错误码映射，再核对调用前后 capability 快照。
- marker 存在但 audit integrity 失败：不得接受 marker；必须以 ledger 校验失败为准。
- sibling/control 失败：优先检查级联遍历是否误清除非后代 slot。
- 重复 revoke/delete 成功：终态错误分类或 dispatch 审计映射回退。
- native 场景数量不变：新 launcher 未进入 `QEMU_TESTS` 或退出契约计数未更新。

## 未覆盖边界

该模式验证单核、确定性交错下的 CPL3 ABI 生命周期。它不证明真 SMP/跨 CPU 并发、物理内存或 DMA 直接篡改、墙钟租约、以及 integrity tag 的密码学强度。
