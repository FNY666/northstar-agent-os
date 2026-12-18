# `DeleteCapability` 恶意 CPL3 Fuzzing 方案

## 目标

验证非 root CPL3 task 无法通过 `Syscall::DeleteCapability` 删除任意 capability，包括有效 handle、已删除 handle、parent/child lineage handle、边界数值和随机伪造 handle。测试同时验证越权调用不会改变 capability lineage 状态。

## 当前实现

`kernel/northstar-kernel-core/src/lib.rs` 的测试模块包含确定性 property-fuzz：

- 使用固定种子 xorshift64* 生成 200 组 `(caller, raw_handle)` 输入；
- caller 在两个不同的 untrusted CPL3 task 间交替；
- handle 覆盖 `0`、`1`、`2`、`u32::MAX`、随机值和有效 parent/child handle；
- 每一次调用均通过真实 `Kernel::dispatch(SyscallContext::from_kernel_current_task(...), Syscall::DeleteCapability { ... })`，不绕过 syscall 授权层；
- 每次恶意调用必须返回 `KernelError::PermissionDenied`；
- fuzz 结束后 root 删除 parent，child 必须仍能消费，证明攻击序列没有改变 lineage；
- capability 审计记录必须将调用记录为 denied，不得出现成功删除。

固定种子使 CI 可复现；后续可将种子作为环境变量输入，并保存触发失败的最小序列。

## 安全不变量

1. 只有 `ROOT_TASK_ID` 且 principal 带有 `AGENT_CONTRACT_ADMIN` 才能删除 capability。
2. handle 来自 CPL3 syscall 参数，不能改变 caller identity 或 principal capability 集合。
3. `delete` 只移除目标 record；它不递归 revoke descendants。
4. 未授权删除失败时，parent 和 child lineage record 均保持原状态。
5. root 删除 parent 后，既有 child 仍可用；这与 `revoke` 的递归失效语义保持可区分。

## 分层验证

- **core property-fuzz**：快速覆盖授权、边界 handle 和状态不变量；每次提交运行。
- **x86_64 ABI**：在真实 CPL3 `int 0x80` contract 场景中保留 parent-delete/child-survive 与 revoke-descendant 对照。
- **QEMU 扩展方向**：增加用户态随机 syscall 序列生成器，限制为 `SYS_DELETE_CAPABILITY=29`、`SYS_CONSUME_CAPABILITY=24`、`SYS_DELEGATE_CAPABILITY=28`，检查串口 marker、退出码和 kernel fail-closed 行为。
- **失败诊断**：报告固定 seed、iteration、caller task、raw handle 和此前操作序列，便于重放。

## Audit exhaustion 独立 fuzz case

另有独立测试 `delete_capability_audit_exhaustion_fuzz_transitions_to_audit_full`：在保留 root、task 创建和启动审计记录后，持续使用随机 handle 发起非特权 DeleteCapability 调用。审计容量耗尽前所有请求必须是 `PermissionDenied`；达到容量后首个请求转为 `AuditFull`，并且后续重放仍返回 `AuditFull`、audit count 不再增长。该测试专门验证状态转移不会被误判为授权成功，也不会在审计耗尽后继续执行 capability 删除。
