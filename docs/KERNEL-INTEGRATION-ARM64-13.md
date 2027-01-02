# KERNEL-INTEGRATION-ARM64-13：第九批 x86 unsafe 迁入 HAL（受限 PTE 写入）

## 范围与起始盘点

第十三片基于提交 `2377c7a297949881aa6afd0a7ba0190cc57bc983`，分支为
`native/kernel-x86_64-v0`。开始前确认工作树干净，并创建了
`.slice-arm64-13-working-tree-backup-20270102-165600/` 工作树备份。本片不修改
`main` 分支，整分支合并继续 HOLD。

对 main 剩余 unsafe 按职责盘点：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 页表构造 | 第十二片已迁移固定四级地址空间构造 | 不重复迁移 |
| PTE 写入 | `map_user_page` 是独立 raw-pointer 写入 helper，权限和地址边界可固定在 HAL | 选择并迁移 |
| 帧所有权 | 与 E820、分配、回收和零化生命周期绑定 | 不迁移 |
| 任务表 | 含调度、地址空间、FPU、文件表和资源回收策略 | 不迁移 |
| 能力/证据状态 | 属于内核策略和证据状态，不是硬件状态 | 不迁移 |

选择 PTE 写入的理由是：它是当前 main 中最清晰的独立硬件写入边界。迁移后 HAL
只接受整数 frame 地址和权限句柄，不接收 raw pointer，不获得任意物理内存读写
能力；相比帧所有权、任务表和能力状态，职责边界更小且可以提供完整 fail-closed
负向测试。

## 迁移实现与安全边界

`northstar_arch::x86_64::map_user_page` 现在负责：

- 校验页表 frame 和物理 page 均页对齐且位于固定
  `0x0010_0000 .. 0x4000_0000` frame pool；
- 校验虚拟地址位于固定用户窗口 `0x4000_0000 .. 0x4020_0000` 且页对齐；
- 校验 ELF 权限只包含 `PF_R | PF_W | PF_X`，必须可读，不允许同时可写可执行；
- NX 不可用时拒绝非执行映射；
- 只在全部校验通过后，根据固定权限规则生成 PTE 并写入单个页表 frame；
- 非法输入在任何写入前返回 `false`，调用方保留原有 frame 释放/回滚路径；
- HAL 内 unsafe 写入块的 SAFETY 注释明确了 frame pool、页表索引上界和整数来源
  不变量。

main 删除了 raw-pointer `unsafe fn map_user_page` 及其 PTE 构造逻辑，所有用户页映射
改走整数接口。旧的 `page_table` 模块不再由 main 编译引用，NX 位常量由 arch HAL
统一提供。能力令牌委托和不可撤销动作确认链未被本片修改。

本片曾出现一次真实的中间回归：自动移除调用点 unsafe 包装时，将原有
“stack 映射 && private 映射”的整体取反误改成了 `!stack && private`。首次完整
native acceptance 为 `33 passed, 1 failed`，失败日志为
`fat16_process_spawn_final_invariant_check`，并定位到私有页 fault。恢复为
`!(stack && private)` 后，目标 QEMU 场景和完整 acceptance 均恢复通过；未提交失败
代码。

新增 x86 专属负向测试覆盖：页表 frame 未对齐、用户窗口外虚拟地址、同时可写可执行
权限、物理 frame 越界。当前主机为 AArch64，因此 `cargo test` host binary 仍只列出
4 个通用测试；x86 freestanding 编译和 native QEMU 路径验证 x86 实现。

## unsafe 绝对数与分布

统计口径与前片一致：只计 Git 跟踪的 `kernel/**/*.rs`，unsafe 构造按 `unsafe` 语言
构造计数，不把 `#[unsafe(...)]` 属性计作构造；排除 target、Cargo.lock 和备份目录。

| 范围 | 起始非空行 | 起始含 unsafe 关键词行 | 起始 unsafe 构造 | 最终非空行 | 最终含 unsafe 关键词行 | 最终 unsafe 构造 |
|---|---:|---:|---:|---:|---:|---:|
| 全仓 | 23,673 | 498 | 470 | 23,715 | 490 | 462 |
| `main.rs` | 7,479 | 438 | 420 | 7,441 | 429 | 411 |
| `northstar-arch` | 815 | 30 | 29 | 895 | 31 | 30 |
| HAL 外 | 22,858 | 468 | 441 | 22,820 | 459 | 432 |
| `northstar-kernel-core` | 6,388 | 10 | 5 | 6,388 | 10 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 | 81 | 3 | 0 |

本片结果：全仓构造 `470 -> 462`，下降 8；HAL 外构造 `441 -> 432`，下降 9；
main 构造 `420 -> 411`，下降 9；HAL 增加 1 个受限 PTE 写入 unsafe 构造。
全仓构造占比为 `462 / 23,715 = 1.95%`，HAL 外构造占比为
`432 / 23,715 = 1.82%`。服务 crate 的 `forbid(unsafe_code)` 未回退；历史 clippy
lint 本片未扩大修复范围。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed, 0 failed`；
  doc tests `0 passed`。AArch64 host 不列出 x86 专属测试。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed,
  0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml
  --target x86_64-unknown-none`：通过。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 和 ARM64 capability、
  evidence、GIC、timer、UART RX `byte=69` markers 全部通过；`QEMU_EXIT=124` 为
  既有 timeout 收尾。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：最终
  `34 passed, 0 failed`，包括 10 个 host suites + core、23 个 QEMU scenarios。
- `bash kernel/northstar-kernel-x86_64/tests/run-fat16-process-spawn-qemu.sh`：修复后
  单场景通过，process spawn、fault cleanup、reap 和 frame restore markers 全部出现。
- `bash tools/check-unsafe-security-boundary.sh`：
  `UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
