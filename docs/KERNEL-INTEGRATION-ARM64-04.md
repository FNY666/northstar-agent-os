# KERNEL-INTEGRATION-ARM64-04：证据链持久化接口与代际撤销

## 本片范围

本片继续使用同一份 `northstar-kernel-core`，不修改 `main` 分支，不修改现有 x86_64 kernel `main.rs`，不做整分支合并。不可撤销动作出口仍关闭：新增接口只允许把已完成二次核验的证据记录提交给持久化 sink，不执行动作本身。

## 证据链落盘接口

`evidence.rs` 新增 `EvidenceSink`：

```rust
pub trait EvidenceSink {
    fn persist(&mut self, record: EvidenceRecord) -> Result<(), EvidenceError>;
}
```

`EvidenceChain::append_reversible_persisted` 和 `commit_irreversible_persisted` 先完成：

1. 当前链完整性校验；
2. 容量校验；
3. action digest、pre-state digest 和确认凭据/Nonce 的再次核验；
4. 计算完整的下一条链记录；
5. 调用 sink 持久化；
6. sink 成功后才更新内存链。

sink 拒绝时，内存 digest、记录数量和 pending confirmation 均保持不变。持久化接口没有执行器，因此不会触发不可撤销动作。

证据记录现在显式包含 `confirmation_nonce`，并把 nonce 纳入记录 digest。写入前的 TOCTOU 校验同时绑定 action digest、pre-state digest、confirmation proof 和 nonce。

## 代际级联吊销

`CapabilityRecord` 新增：

- `generation`：根令牌为 0，每次委托递增一代；
- `revoked_generation`：级联撤销时，整棵后代树写入同一个撤销代际号。

父令牌撤销会递归设置所有后代的 `revoked` 和 `revoked_generation`。消费路径同时检查两个字段。共享 capability oracle 验证 child generation 为 1、grandchild generation 为 2，父撤销后孙令牌拒绝调用。

拒绝调用前后使用 `AgentContract::state_digest()` 比较安全状态快照：父撤销后的后代调用失败不会改变预算、剩余使用次数、代际字段或其他能力状态。

## Confirmation Nonce 防重放

确认 token 现在由不可伪造的内部 `nonce + proof` 构成。预留接口支持显式 nonce：

```rust
reserve_irreversible_with_nonce(action_digest, pre_state_digest, nonce)
```

约束如下：

- nonce 为 0 直接拒绝；
- pending token 必须与 action/pre-state/nonce/proof 全部匹配；
- 同一 token 第二次提交返回 `ConfirmationRequired`，不会再次写入；
- 已写入链的 nonce 再次申请返回 `ConfirmationReplay`；
- nonce 和 proof 都进入证据记录与哈希链。

## 测试结果

最终 core 命令：

```sh
cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml
```

结果：`54 passed, 0 failed`；doc tests `0 passed, 0 failed`。

新增/强化测试包括：

- sink 拒绝时持久化 append 原子性和零状态变化；
- 持久化不可逆提交绑定 action/pre-state/nonce；
- 同一 token 重放拒绝；
- 已消费 nonce 重用拒绝；
- 父撤销后的代际字段和后代拒绝调用；
- 撤销后拒绝调用的状态快照 digest 不变。

双架构最终门必须同时满足：

- ARM64 `cargo check`、release build、QEMU 能力/证据/timer/UART marker 全部通过；
- x86_64 agent-contract QEMU 通过；
- x86_64 native acceptance 保持 `34 passed, 0 failed`；
- `tools/check-unsafe-security-boundary.sh` 返回 `non_hal_security_surface=0`。

## unsafe 统计口径

沿用第三片统计并在最终验证后重新计数：全 kernel 报告 unsafe 绝对数量、非空源码行数和占比；本片新增/修改的非 HAL 安全面必须保持 0 个 unsafe 构造。历史 x86 裸机 unsafe 和既有 clippy `-D warnings` lint 不在本片扩大修复范围内，只报告事实。
