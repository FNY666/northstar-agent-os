# KERNEL-INTEGRATION-ARM64-07：第三批 x86 unsafe 迁入 HAL（固定 VGA 显存）

## 范围与起始状态

第七片起始提交：`d660a80301f268939910c37dd4eaea8da4df4a0e`，分支为
`native/kernel-x86_64-v0`。开始前确认本地与远端 `0/0` 同步、工作树干净，并创建了带时间戳的工作树备份；验收后按要求删除备份目录和生成物。

统计范围严格为 Git 跟踪的 `kernel/**/*.rs`，排除 Cargo `target`、生成的 `Cargo.lock` 和备份目录。

第六片报告给出的基线为全仓 23,442 个非空 Rust 行、512 个含 `unsafe` 的关键词行和 484 个 unsafe 构造；其中 `main.rs` 剩余 441 个构造，HAL 外为 462 个构造。

## 四类候选盘点与选择

重新读取 `main.rs` 后按 unsafe 构造职责逐块复核：

| 候选类别 | 盘点结论 | 本片处理 |
|---|---|---|
| 页表 | 数量大，但与 CR3、用户地址空间、映射权限和回收不变量混合 | 不整体迁移 |
| 物理帧 | 与 E820、帧分配、清零、所有权和用户隔离混合；任意物理地址接口会扩大权限 | 不迁移 |
| 显存 | 命中固定 `0xb8000` 文本窗口：清行、滚屏和单元写入 3 个调用方 unsafe 构造 | 选择并迁移 |
| mutable static | 大量内核运行时状态、VGA 行列状态及任务状态访问；不能由 HAL 持有或泛化 | 不整体迁移 |

粗粒度源码审计中，显存候选明确集中在原 `vga_clear_row`、`vga_scroll_if_needed` 和
`vga_write_byte` 三处；页表/物理帧/mutable static 的命中会交叉覆盖同一安全不变量，不能将
正则命中数当成互斥类别计数。选择显存的理由是它是唯一可以在本片完全封闭为固定硬件窗口、
不接收任意物理地址、且能写出独立越界负向测试的类别。

## 迁移实现与安全边界

`northstar-arch` 新增：

- `vga_clear_or_scroll(row) -> bool`：只接受 `0..=25`；`0..24` 清除固定行，`25` 执行固定 25×80 窗口滚屏并清除末行，其他输入返回 `false`；
- `vga_write_cell(row, column, value) -> bool`：只接受 `row < 25` 且 `column < 80`，否则在进入 unsafe 前返回 `false`；
- `vga_cell_offset(row, column) -> Option<usize>`：host-independent 的纯安全坐标验证器。

HAL 内地址固定为 `0xb8000`，索引只由固定的 25×80 常量推导，接口没有物理地址参数，不能借此读写任意物理内存。两个 HAL unsafe 块均补充了 `SAFETY` 注释，明确固定显存窗口和边界不变量。调用方删除显存指针、`write_volatile` 和 `ptr::copy`，改走受限接口；行列 mutable static、页表、物理帧、用户地址空间和控制寄存器访问保持在原安全边界内，未借 HAL 绕过授权。

负向测试 `vga_cell_boundary_rejects_out_of_range_coordinates` 验证 `(25,0)`、`(0,80)` 返回 `None`，合法边界 `(24,79)` 返回最后一个窗口偏移；这证明非法坐标在指针构造前 fail-closed。

## unsafe 绝对数与分布

最终重新统计 Git 跟踪 Rust 文件：

| 范围 | 非空行 | 含 unsafe 关键词行 | unsafe 构造 |
|---|---:|---:|---:|
| 全仓 | 23,485 | 511 | 483 |
| `northstar-kernel-x86_64` | 16,569 | 472 | 454 |
| `main.rs` | 7,659 | 456 | 438 |
| `northstar-arch` | 447 | 25 | 24 |
| `northstar-kernel-core` | 6,388 | 11 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 |
| HAL 外 | 23,038 | 486 | 459 |

相对于第六片工作树：

```text
全仓构造：484 -> 483，下降 1
HAL 外构造：462 -> 459，下降 3
main.rs：441 -> 438，下降 3
northstar-arch：22 -> 24，增加 2（固定 VGA HAL unsafe 块）
```

3 个 main 调用方构造被 2 个 HAL 固定窗口构造取代，因此总构造数下降 1，而不是仅做
机械搬移。全仓构造占比为 `483 / 23,485 = 2.06%`；HAL 外构造占比为
`459 / 23,485 = 1.95%`。服务 crate 的 `forbid(unsafe_code)` 未回退。

本片未宣称完成页表、物理帧或 mutable static 的整体迁移；这些类别仍由调用方安全不变量约束。
历史 clippy lint 没有扩大修复范围，本片未为其引入额外修复。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`4 passed, 0 failed`；doc tests `0 passed`。包含新 VGA 坐标越界负向测试，以及 ATA/legacy I/O 边界测试。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed, 0 failed`；doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none`：通过。
- `bash kernel/northstar-arm64-boot/run-qemu.sh`：release build 成功；ARM64 能力、证据、GIC/timer/UART marker 全部出现，UART RX `byte=69` 且 timer 持续输出。脚本以 `QEMU_EXIT=124` 超时收尾，与既有脚本行为一致，不是 marker 失败。
- `bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh`：`34 passed, 0 failed`，包括 `10` 个 host suites + core、`23` 个 QEMU scenarios。
- `bash tools/check-unsafe-security-boundary.sh`：`UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0`。
- `git diff --check`：通过。

第七片只修改 `kernel/northstar-arch/src/lib.rs`、`kernel/northstar-kernel-x86_64/src/main.rs` 和本报告；不修改 `main` 分支，整分支合并继续 HOLD。
