# KERNEL-INTEGRATION-ARM64-15：第十一批 x86 unsafe 迁入 HAL（任务执行上下文状态）

## 范围与起始盘点

第十五片基于提交 `d8281c38318a60fb097e7780abfd9d62b0ed4801`，分支为
`native/kernel-x86_64-v0`。开始时本地和远端 HEAD 一致、ahead/behind 为 `0/0`，
工作树干净；创建了 `.slice-arm64-15-working-tree-backup-20270103-015745/`
工作树备份。本片不修改 `main` 分支，整分支合并继续 HOLD。

候选类别盘点：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 帧所有权 | 第十四片已迁移物理帧清零/零值校验；分配、释放和回滚仍属于 main | 不重复迁移 |
| 任务表/执行上下文 | `CURRENT_TASK_INDEX`、`CURRENT_TASK_ID`、`IDLE_CONTEXT_ACTIVE` 是固定架构调度上下文状态，main 通过 `static mut` 在调度、PIT、异常和初始启动路径直接读写 | 选择并迁移 |
| 能力/证据状态 | 仍属于 core/main 测试策略和证据状态，不是硬件执行上下文 | 不迁移 |

选择任务执行上下文状态的理由是：这三个状态是架构切换和异常入口共同依赖的
固定整数/布尔状态，适合由 HAL 以受限原子存储承载；迁移后 main 不再直接读写
对应 `static mut`，同时不把 RuntimeTask、调度策略、能力策略或回滚逻辑下沉到
HAL。

## 迁移实现与安全边界

`northstar_arch::x86_64` 新增受限接口：

- `task_slot_index_valid(index: usize) -> bool`：只接受固定的 3 个运行时任务槽。
- `current_task_index()` / `set_current_task_index(usize)`：非法索引返回 `false`，
  不改变原状态。
- `current_task_id()` / `set_current_task_id(u32)`：零任务句柄 fail-closed，非零
  句柄才可写入。
- `idle_context_active()` / `set_idle_context_active(bool)`：仅操作 HAL 内部原子
  状态。

接口只接受整数和布尔状态，不接收 raw pointer、物理地址或任意内存句柄；HAL 内部
使用原子变量，不新增裸指针读写。x86 专属负向测试验证非法槽索引和零任务句柄
拒绝且状态保持不变，并验证 idle 状态切换。

`boot.S` 的既有汇编入口仍直接引用 `IDLE_CONTEXT_ACTIVE` 和
`CURRENT_TASK_INDEX` 符号。首次 native 验收发现迁移后链接报：

```text
undefined symbol: IDLE_CONTEXT_ACTIVE
undefined symbol: CURRENT_TASK_INDEX
```

修复方式是由 HAL 以同名、固定布局的 `#[unsafe(no_mangle)]` 原子静态导出兼容符号；
这些符号的唯一语义存储仍在 HAL，main 不恢复旧 `static mut`。随后 x86 freestanding
编译和完整 native acceptance 均恢复通过。该失败只发生在链接阶段，未产生已提交
失败代码。

## unsafe 绝对数与分布

统计口径与前片一致：只计 Git 跟踪的 `kernel/**/*.rs`，unsafe 构造按语言构造计数，
排除 `#[unsafe(...)]` 属性，不计 target、Cargo.lock 和备份目录。

| 范围 | 第十四片最终非空行 | 第十四片最终 unsafe 关键词行 | 第十四片最终 unsafe 构造 | 第十五片最终非空行 | 第十五片最终 unsafe 关键词行 | 第十五片最终 unsafe 构造 |
|---|---:|---:|---:|---:|---:|---:|
| 全仓 | 23,737 | 465 | 455 | 23,798 | 460 | 450 |
| main.rs | 7,434 | 402 | 402 | 7,443 | 397 | 397 |
| northstar-arch | 923 | 33 | 32 | 976 | 33 | 32 |
| HAL 外 | 22,814 | 432 | 423 | 22,822 | 427 | 418 |

本片结果：全仓构造 `455 -> 450`，下降 5；HAL 外构造 `423 -> 418`，下降 5；
main 构造 `402 -> 397`，下降 5。HAL 增加了受限任务上下文状态接口及兼容导出，
但没有增加 unsafe 语言构造；服务 crate `forbid(unsafe_code)` 未回退。全仓构造占比
为 `450 / 23,798 = 1.89%`，HAL 外构造占比为 `418 / 23,798 = 1.76%`。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed,
  0 failed`；doc tests `0 passed`。当前 host 为 AArch64，x86 专属测试由 x86
  freestanding/native 路径验收。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed,
  0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml
  --target x86_64-unknown-none`：通过。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 通过；输出
  `Northstar ARM64 boot OK`、能力闭环、evidence gate、GICv2 timer+uart、定时器
  ticks 和 `ARM64 UART RX byte=69`；`QEMU_EXIT=124` 为既有常驻循环 timeout 收尾。
- 首次 `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：链接失败，
  `11 passed, 23 failed`，全部失败由 boot.S 未解析符号导致；未视为通过。
- 修复导出符号后再次运行同一命令：最终 `34 passed, 0 failed`，包括 10 个
  host suites + core、23 个 QEMU scenarios。
- `bash tools/check-unsafe-security-boundary.sh`：
  `UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
