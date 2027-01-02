# KERNEL-INTEGRATION-ARM64-11：第七批 x86 unsafe 迁入 HAL（受限用户 PTE 读取）

## 范围与起始盘点

第十一片基于提交 `2ae6135b25e1bbe28fb287380a4e7f3bb76a2cbf`，分支为
`native/kernel-x86_64-v0`。开始前确认工作树干净，并创建了时间戳工作树备份。
本片不修改 `main` 分支，整分支合并继续 HOLD。

第十片基线为全仓 475 个 unsafe 构造、HAL 外 448 个、`main.rs` 427 个。
候选盘点如下：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 页表构造 | 与 CR3、PML4/PDPT/PD/PT 初始化及帧所有权绑定，不能直接把构造 raw pointer 交给 HAL | 不迁移 |
| PTE 写入 | 映射策略、权限和所有权仍由 main 决定；任意写接口会扩大 HAL 权限 | 不迁移写入 |
| PTE 读取 | 用户缓冲区检查只需要回答“可访问/不可访问”，可以隐藏 PTE 内容并固定地址范围 | 选择受限只读子类 |
| 帧所有权 | 与 E820、分配/回收和零化生命周期绑定 | 不迁移 |
| 任务表 | 含调度、地址空间、FPU、文件表和资源回收策略 | 不迁移 |
| 能力/证据状态 | 属于内核策略和观测状态，不是硬件状态 | 不迁移 |

## 迁移实现与安全边界

`northstar-arch::x86_64` 新增 `user_page_table_accessible(cr3, address, writable)`：

- 只接受页对齐且位于固定 `0x0010_0000 .. 0x4000_0000` frame pool 的 CR3；
- 只接受固定用户窗口 `0x4000_0000 .. 0x4020_0000` 内的页对齐虚拟地址；
- 按四级页表读取 present、user、writable 和非 huge-page 条件；
- 只返回 `bool`，不返回 PTE、物理地址或页表内容；
- 不写页表、不分配或释放帧、不接受调用方 raw pointer；
- CR3、每一级 table entry 派生地址和索引均在 unsafe 解引用前完成固定范围与页对齐校验；
- 任一非法根地址、窗口外地址或权限不满足条件均 fail-closed 返回 `false`。

main 的 `user_leaf_is_accessible` 现在只调用该 HAL 接口，删除了四个 raw-pointer PTE 读取。
页表创建、PTE 写入、帧分配和帧所有权仍留在 main，保持策略与硬件边界分离。新增
`user_page_table_boundary_rejects_unaligned_or_out_of_pool_roots`，覆盖未对齐 CR3、零 CR3、
frame pool 上界和用户窗口外地址。

## unsafe 绝对数与分布

最终 Git 跟踪 Rust 统计：

| 范围 | 非空行 | 含 unsafe 关键词行 | unsafe 构造 |
|---|---:|---:|---:|
| 全仓 | 23,603 | 500 | 472 |
| `main.rs` | 7,482 | 441 | 423 |
| `northstar-arch` | 742 | 29 | 28 |
| HAL 外 | 22,861 | 471 | 444 |
| `northstar-kernel-core` | 6,388 | 11 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 |

相对于第十片基线：

```text
全仓构造：475 -> 472，下降 3
HAL 外构造：448 -> 444，下降 4
main.rs：427 -> 423，下降 4
northstar-arch：27 -> 28，增加 1（受限 PTE 读取 unsafe 块）
```

全仓 unsafe 构造占比为 `472 / 23,603 = 2.00%`，HAL 外构造占比为
`444 / 23,603 = 1.88%`。服务 crate 的 `forbid(unsafe_code)` 未回退；历史 clippy lint
本片未扩大修复范围，仅报告统计。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed, 0 failed`；doc tests `0 passed`。当前执行主机为 AArch64，x86 cfg 专属边界测试未在该 host binary 中列出。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none`：通过。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed, 0 failed`；doc tests `0 passed`。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 成功；ARM64 capability/evidence、GIC、timer、UART marker 全部出现，UART RX `byte=69`；`QEMU_EXIT=124` 为既有脚本 timeout 收尾。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：`34 passed, 0 failed`，包括 `10` 个 host suites + core、`23` 个 QEMU scenarios；实际覆盖用户缓冲区 PTE 可访问性路径。
- `bash tools/check-unsafe-security-boundary.sh`：`UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片不修改 `main` 分支，整分支合并继续 HOLD。
