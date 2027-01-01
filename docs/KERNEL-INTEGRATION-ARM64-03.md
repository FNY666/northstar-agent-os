# KERNEL-INTEGRATION-ARM64-03：能力令牌最小闭环与证据门

## 范围与架构边界

本片实现一个共享、架构无关的能力令牌最小闭环：签发、缩权委托、对象绑定鉴权、合法使用，以及无权/伪造/跨对象/跨持有者/扩权/父吊销后的 fail-closed 拒绝。不可撤销动作没有执行器；本片只增加内存证据链和一次性确认凭据预留接口。

底层硬件 `unsafe` 仍集中在 `northstar-arch`。`northstar-kernel-core/src/agent_contract.rs`、`evidence.rs` 和 ARM64 boot 服务逻辑没有 unsafe 构造；ARM64 service crate 使用 `#![deny(unsafe_code)]`，两个裸机 ABI 导出属性是链接所需的局部 lint 例外。安全接口只接受不透明令牌和已绑定对象摘要，不暴露物理指针或任意物理内存访问。

## 能力闭环

新增 `consume_capability_for_resource`：令牌的 `resource` 必须与调用对象一致，检查发生在预算扣减和 one-shot 使用次数扣减之前。共享 `minimal_capability_closed_loop()` 覆盖：

1. 默认任务无权，伪造 raw handle 被拒绝；
2. 令牌只绑定签发对象 `0x100`，对 `0x200` 的调用被拒绝且预算摘要不变；
3. 子令牌错误持有者使用被拒绝；
4. 子级申请 `READ|INVOKE` 超过父级 `READ` 子集被拒绝；
5. `READ` 子集的两级委托和合法对象使用成功；
6. 父令牌撤销后子/孙令牌同步失效。

## 内存证据链与确认凭据

新增 `kernel/northstar-kernel-core/src/evidence.rs`：

- 每条记录绑定 action digest、pre-state digest、确认凭据 digest、前一条 digest 和序列号；
- 可逆动作可直接追加证据；
- 不可逆动作只能先 `reserve_irreversible`，再用同一 action/pre-state 的一次性 token `commit_irreversible`；
- 当前接口只提交证据记录，不执行不可逆动作；
- 参数篡改、前置状态 TOCTOU、跳过确认、确认重放、链篡改均拒绝，拒绝路径不改变链摘要；
- 后续落盘接口应在不改变内存链语义的前提下增加持久化 sink。

## ARM64 QEMU 原始串口输出

命令：

```sh
NORTHSTAR_ARM64_SERIAL=/tmp/arm64-03-final.serial \
NORTHSTAR_ARM64_QEMU_TIMEOUT=4s \
sh kernel/northstar-arm64-boot/run-qemu.sh
```

实际输出：

```text
QEMU_EXIT=124
Northstar ARM64 boot OK
NORTHSTAR_ARM64_CAPABILITY_MINIMAL_OK default_no_authority=1 forged=1 object_bound=1 delegation_subset=1 escalation_denied=1 parent_revoke=1 zero_effect_denials=1 irreversible_closed=1
NORTHSTAR_ARM64_EVIDENCE_GATE_OK skip=1 replay=1 parameter_tamper=1 chain_tamper=1 state_hash_unchanged=1
Northstar ARM64 GICv2 timer+uart ready
ARM64 TIMER tick=1
ARM64 TIMER tick=2
ARM64 TIMER tick=3
ARM64 TIMER tick=4
ARM64 TIMER tick=5
ARM64 UART RX byte=69
ARM64 TIMER tick=6
...
ARM64 TIMER tick=38
```

`124` 是外层 timeout，因为内核继续处理中断并进入 WFI，不是启动失败。脚本强制检查能力闭环标记、证据门标记、timer tick 和 UART RX 标记。

## x86_64 QEMU 与 native 对齐

x86_64 agent-contract QEMU：

```sh
NORTHSTAR_QEMU_TIMEOUT=90s \
bash kernel/northstar-kernel-x86_64/tests/run-agent-contract-qemu.sh
```

结果：通过。串口关键证据包括：

```text
NORTHSTAR_AGENT_CONTRACT_REVOKE_CONCURRENCY_OK ... no_use_after_revoke=1
NORTHSTAR_AGENT_CONTRACT_CAPABILITY_DIFFERENTIAL_OK valid=1 invalid=1 deleted=1 revoked=1 expired=1 exhausted=1 wrong_holder=1 lineage=1 no_side_effect_denials=1
NORTHSTAR_AGENT_CONTRACT_DIFFERENTIAL_DEEPENED_OK ... no_state_change_on_denial=1
NORTHSTAR_AGENT_CONTRACT_HANDLE_BOUNDARY_OK ... no_side_effect_denials=1
NORTHSTAR_AGENT_CONTRACT_OK ... delegation_matrix=complete consume_matrix=complete delegation_fail_closed=1
QEMU agent-contract int 0x80 trap test passed
```

这套 x86_64 QEMU 场景与 ARM64 启动时调用的同一 `northstar-kernel-core` 纯 safe-Rust 语义保持对齐；x86_64 QEMU 还覆盖已有 syscall/audit/生命周期路径。

完整 x86_64 native acceptance：

```text
34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios
```

## 测试结果

共享 core：

```sh
cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml
```

结果：`52 passed; 0 failed`，doc tests `0 passed; 0 failed`。

ARM64：

```sh
cargo check --manifest-path kernel/northstar-arm64-boot/Cargo.toml \
  --target aarch64-unknown-none
cargo build --release \
  --manifest-path kernel/northstar-arm64-boot/Cargo.toml \
  --target aarch64-unknown-none
```

均通过。

本片安全边界门：

```sh
tools/check-unsafe-security-boundary.sh
```

输出：

```text
agent_contract.rs: unsafe_blocks=0
 evidence.rs: unsafe_blocks=0
 arm64 main.rs: unsafe_blocks=0
UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0
```

`cargo clippy --all-targets -- -D warnings` 在基线已有问题处失败，包括旧的 unusual-byte-groupings、collapsible-if、too-many-arguments 和 needless-range-loop；本片未把这些历史 lint 改动混入能力闭环。普通 cargo test、交叉构建、QEMU 和 native acceptance 均通过。

## unsafe / TCB 统计

统计口径为仓库当前 `kernel/**/*.rs`、排除 target 生成物：

- 全 kernel：23,050 行非空 Rust；486 个 unsafe 构造，2.11%；含 `unsafe` 关键词的行 504 行，2.19%；低于长期 5%数字，但其中既有 x86 裸机驱动/入口尚未迁移到 HAL；
- `northstar-arch` HAL：194 行非空，16 个 unsafe 构造，8.25%；这是本片允许的硬件 TCB；
- 本片 security core（`agent_contract.rs` + `evidence.rs`）：1,265 行非空，0 个 unsafe 构造，0.00%；
- ARM64 service main：71 行非空，0 个 unsafe 构造，0.00%；
- 本片非 HAL 安全面门禁：0 个 unsafe 构造，检查脚本通过。

因此，本片新增安全语义的可信计算基是 safe Rust core + 明确的 `northstar-arch` 硬件边界；全仓 HAL 迁移仍是后续工作，不能把当前全仓 2.11%统计误报为“所有 unsafe 已经位于 HAL”。

## 未打开的出口

本片没有新增不可撤销执行器，也没有新增确认后自动执行路径。`commit_irreversible` 只追加内存证据记录，后续必须经过独立审查、持久化 sink、确认凭据防重放和执行前二次校验后，才能讨论真实不可撤销动作。
