# KERNEL-INTEGRATION-ARM64-05：第一批 x86 unsafe 迁入 HAL

## 起始盘点

第五片起始提交：`a1f0786a395e0d8ccda6ab80e354baf746862a59`。

全 `kernel/**/*.rs` 盘点结果：

```text
nonempty=23310
unsafe keyword lines=514
unsafe constructs=486
keyword ratio=2.21%
construct ratio=2.08%
```

按 crate：

| crate | 非空行 | unsafe 关键词行 | unsafe 构造 | 构造占比 |
|---|---:|---:|---:|---:|
| northstar-kernel-x86_64 | 16,647 | 483 | 465 | 2.79% |
| northstar-arch | 194 | 17 | 16 | 8.25% |
| northstar-kernel-core | 6,388 | 11 | 5 | 0.08% |
| northstar-arm64-boot | 81 | 3 | 0 | 0.00% |

按文件的集中分布：

- `northstar-kernel-x86_64/src/main.rs`：445 个构造；
- `northstar-kernel-x86_64/src/ata_pio.rs`：14 个构造；
- `northstar-kernel-x86_64/src/host_wait.rs`：6 个构造；
- `northstar-kernel-core/src/lib.rs`：5 个构造；
- `northstar-arch/src/lib.rs`：16 个构造。

本片选择 ATA PIO 端口 I/O 的第一批迁移，而不是直接处理 main.rs 的 445 个混合职责构造。理由是 ATA 端口集合边界清晰，调用方只需替换读写接口，能够在不碰页表、调度、中断切换和用户内存路径的情况下验证 HAL 边界。

## 迁移内容

`northstar-arch` 新增受限 `AtaRegister` 枚举和安全函数：

- `ata_read_u8` / `ata_write_u8`；
- `ata_read_data_u16` / `ata_write_data_u16`；
- `AtaRegister::from_port` 只接受 9 个已列举 ATA 寄存器端口。

x86_64 kernel 的 `ata_pio.rs` 删除原始 ATA `in/out` unsafe 函数，改用上述 HAL。HAL 没有暴露任意 port 数值、任意物理地址或物理内存读写接口；所有硬件 unsafe 块均有 SAFETY 注释，说明寄存器闭集合和调用不变量。

`AtaRegister::from_port` 对 `0`、`0x1f8`、`u16::MAX` 等未列举/越界端口返回 `None`。该负向测试在当前 AArch64 host 的 `northstar-arch` 单测中实际运行，不依赖 x86 链接器。

曾尝试使用 `cargo test --manifest-path kernel/northstar-arch/Cargo.toml --target x86_64-unknown-linux-gnu`，但当前 AArch64 host 的 `cc` 不支持 `-m64`，host 链接阶段失败。这不是 HAL 代码功能失败；边界语义由 host-independent 的公共 `AtaRegister::from_port` 测试在 AArch64 host 实际执行，并由 `x86_64-unknown-none` freestanding check、agent-contract QEMU 和完整 native acceptance 覆盖 x86 构建与运行路径。

## unsafe 前后统计

盘点时：

```text
全 kernel：486 constructs
northstar-arch HAL：16
HAL 外：470
```

迁移后：

```text
全 kernel：486 constructs
northstar-arch HAL：20
HAL 外：466
```

因此 HAL 外绝对 unsafe 构造减少 `4` 个（470 -> 466）。全仓构造数不变，是因为这 4 个端口 I/O 块从 `ata_pio.rs` 搬入了 `northstar-arch`；这不是新增硬件能力。迁移后最终统计：23,376 行非空 Rust、514 个关键词行（2.20%）、486 个构造（2.08%）。

本片安全边界门：

```text
UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0
```

该门继续检查本片 security core 与 ARM64 service 面为 0 unsafe。历史 x86 main.rs、host_wait.rs 和未迁移的其他裸机路径仍保留在清单中，未宣称全仓迁移完成。

## 验收证据

Core：

```text
54 passed, 0 failed
```

HAL：

```text
2 passed, 0 failed
```

其中包含 ATA 端口边界越界/未列举值拒绝测试；doc tests 为 0。

x86_64 target check：通过。

ARM64：

- `cargo check --target aarch64-unknown-none`：通过；
- release build：通过；
- QEMU 能力 marker：通过；
- QEMU 证据 marker：通过；
- timer ticks：通过至 `35`；
- UART RX：`ARM64 UART RX byte=69`。

x86_64：

- agent-contract QEMU：通过；
- native acceptance：`34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios`。

`cargo clippy --all-targets -- -D warnings` 的历史 lint 不在本片扩大修复范围，继续只报告，不把既有 lint 清理混入 HAL 迁移。
