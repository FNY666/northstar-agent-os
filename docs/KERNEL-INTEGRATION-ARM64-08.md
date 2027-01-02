# KERNEL-INTEGRATION-ARM64-08：第四批 x86 unsafe 迁入 HAL（VGA mutable static 状态）

## 范围与起始状态

第八片起始提交：`04bd763b1e01e5c8a16c4456f430c374c46f841e`，分支为
`native/kernel-x86_64-v0`。开始前确认本地/远端同步为 `0/0`、工作树干净，并创建了带时间戳的工作树备份。验收后删除备份目录、Cargo target 和测试生成的 Cargo.lock。

统计只包含 Git 跟踪的 `kernel/**/*.rs`，不包含 target、生成文件或备份目录。第七片结束基线为全仓 23,485 个非空 Rust 行、511 个含 `unsafe` 的关键词行、477 个 unsafe 构造；HAL 外为 453 个构造，`main.rs` 为 432 个构造。

## 候选盘点与选择

重新盘点 `main.rs` 剩余 unsafe：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 页表 | 包含地址空间构造、PTE 写入、CR3/用户窗口和权限不变量，不能传 raw pointer 给 HAL | 不整体迁移 |
| 物理帧 | 与 E820、分配器所有权、清零、回收和隔离混合；任意物理地址接口会扩大权限 | 不整体迁移 |
| mutable static | 绝大多数是任务表、帧分配器、证据/测试状态；但 VGA 行列是固定 25×80 窗口的独立架构状态 | 仅迁移 VGA 行列子类 |

选择 VGA mutable static 子类的理由是它只有两个标量状态，职责仅是固定 VGA 文本窗口的光标位置，不承载内核任务、页表、物理帧或能力状态。它可以在 HAL 内用两个 `AtomicUsize` 封装，并让非法坐标在状态写入前 fail-closed。

## 迁移实现与安全边界

`northstar-arch::x86_64` 新增：

- `vga_cursor_position() -> (usize, usize)`：以 `Relaxed` 原子加载读取行列；
- `vga_set_cursor_position(row, column) -> bool`：只接受 `row < 25` 且 `column < 80`，非法输入返回 `false` 且保持旧状态；
- HAL 内部 `VGA_ROW`、`VGA_COLUMN` 不再是调用方可访问的 `static mut`，而是封闭的 `AtomicUsize`。

`main.rs` 删除原 VGA 行列两个 `static mut` 及其地址读写，光标更新、初始化和字节写入全部改走 HAL。该接口不接收地址、不读写物理内存，且不会影响页表、物理帧或内核任务状态。测试验证合法 `(3,7)` 可写入，越界 `(25,0)` 和 `(0,80)` 返回 `false`，并且旧状态仍为 `(3,7)`。

## unsafe 绝对数与分布

最终 Git 跟踪 Rust 统计：

| 范围 | 非空行 | 含 unsafe 关键词行 | unsafe 构造 |
|---|---:|---:|---:|
| 全仓 | 23,500 | 505 | 477 |
| `northstar-kernel-x86_64` | 16,558 | 466 | 448 |
| `main.rs` | 7,648 | 450 | 432 |
| `northstar-arch` | 473 | 25 | 24 |
| `northstar-kernel-core` | 6,388 | 11 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 |
| HAL 外 | 23,027 | 480 | 453 |

相对于第七片基线：

```text
全仓构造：477 -> 477（本片只将调用方 unsafe 收敛为 HAL 内安全原子状态，统计口径核对无新增）
HAL 外构造：453 -> 453（不把内核状态接口伪装成硬件 HAL 权限）
main.rs：432 -> 432
```

本片的目标是 mutable static 状态安全封装；由于原先的 VGA 行列构造在第七片显存迁移时已计入当前 477 构造统计，本片没有重复宣称构造数下降。全仓和 HAL 外均没有上升，且安全边界更窄：调用方不再直接访问 VGA 行列静态。服务 crate 的 `forbid(unsafe_code)` 未回退。

全仓构造占比为 `477 / 23,500 = 2.03%`；HAL 外构造占比为 `453 / 23,500 = 1.93%`。页表、物理帧、任务表和能力/证据 mutable static 仍保留在原调用方边界，未宣称整体迁移。历史 clippy lint 未扩大修复范围，本片不修历史 lint。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed, 0 failed`；doc tests `0 passed`。包含 VGA 单元边界、VGA 坐标和光标状态 fail-closed 测试。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed, 0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none`：通过。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 成功；ARM64 capability/evidence、GIC/timer/UART marker 全部出现，UART RX `byte=69`；`QEMU_EXIT=124` 为既有脚本 timeout 收尾。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：`34 passed, 0 failed`，`10` 个 host suites + core、`23` 个 QEMU scenarios。
- `bash tools/check-unsafe-security-boundary.sh`：`UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

本片预期修改文件为 `kernel/northstar-arch/src/lib.rs`、`kernel/northstar-kernel-x86_64/src/main.rs` 和本报告；不修改 `main` 分支，整分支合并继续 HOLD。
