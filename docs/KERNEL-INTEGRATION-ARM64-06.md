# KERNEL-INTEGRATION-ARM64-06：第二批 x86 unsafe 迁入 HAL

## 范围与起始盘点

第六片起始提交：`02e24f85f42ff0e357da0faa1b49b6531e490587`。

统计只包含 Git 跟踪的 `kernel/**/*.rs`，不包含 Cargo target 或生成文件。

| 项目 | 第六片基线 | 当前工作树 |
|---|---:|---:|
| 非空 Rust 行 | 23,376 | 23,442 |
| 含 `unsafe` 关键词行 | 514 | 512 |
| unsafe 构造 | 486 | 484 |

按 crate 的基线与当前构造数：

| crate | 基线非空行 | 基线关键词 | 基线构造 | 当前构造 |
|---|---:|---:|---:|---:|
| `northstar-kernel-x86_64` | 16,610 | 479 | 461 | 457 |
| `northstar-arch` | 297 | 21 | 20 | 22 |
| `northstar-kernel-core` | 6,388 | 11 | 5 | 5 |
| `northstar-arm64-boot` | 81 | 3 | 0 | 0 |

`main.rs` 是最大单文件来源：基线 445 个构造，当前 441 个。基线其它集中点包括 `ata_pio.rs` 10 个、`host_wait.rs` 6 个，以及 `northstar-kernel-core/src/lib.rs` 5 个。

`main.rs` 的总体最大类别是运行时 mutable static、页表、物理帧和用户地址空间的混合访问，涉及内核状态不变量，不能整体搬进 HAL；否则会把任意物理内存或内核状态操作暴露给架构层。本片选择其中最大且可独立封闭的硬件类别：legacy device I/O，包括 PS/2、8259 PIC、PIT、16550 UART 和 VGA cursor 端口。该类别端口集合固定、调用点职责单一，适合用不可伪造的枚举接口迁移。

## 迁移实现

`northstar-arch` 新增 `X86IoPort` 闭合集，覆盖本片实际使用的固定端口：

- PS/2 data/status；
- master/slave PIC command/data；
- PIT channel 0/command；
- UART data、IER、IIR/FIFO、LCR、MCR、LSR；
- VGA cursor index/data；
- debug-exit 端口。

HAL 提供 `io_read_u8` 和 `io_write_u8`。调用方只能传入 `X86IoPort`，不能传入任意 `u16` 端口或物理地址；每个 HAL unsafe asm 块均有 `SAFETY` 注释。`X86IoPort::from_port` 对未列举端口 `0x62`、空洞端口 `0x3fe` 和 `u16::MAX` 返回 `None`，并由 host-independent 单测实际验证。

`main.rs` 删除原始 `port_in`/`port_out` asm wrapper，并把 PS/2、PIC、PIT、UART、VGA cursor 调用改成枚举；串口发送的直接 asm 也改为 HAL 接口。VGA `0xb8000` 显存访问、页表、物理帧、mutable static、控制寄存器和用户内存访问没有迁移，仍留在 main.rs，未通过 HAL 绕过授权。

## unsafe 绝对数与占比

HAL 外构造数：

```text
基线：486 - 20 = 466
当前：484 - 22 = 462
变化：下降 4
```

本片从 `main.rs` 移出 4 个端口 I/O unsafe 构造，HAL 增加 2 个受限 I/O asm 构造；全仓构造数从 486 降为 484，没有因迁移新增总量。main.rs 从 445 降到 441，HAL 从 20 增到 22。

最终总占比：

- 全仓关键词占比：`512 / 23,442 = 2.18%`；
- 全仓构造占比：`484 / 23,442 = 2.06%`；
- HAL 外构造占比：`462 / 23,442 = 1.97%`。

安全边界脚本结果：

```text
UNSAFE_SECURITY_BOUNDARY_OK non_hal_security_surface=0
```

服务 crate 的 `forbid(unsafe_code)` 边界没有回退；core 与 ARM64 service 的 unsafe 检查仍为 0。历史 main.rs 中剩余的 441 个构造、`host_wait.rs` 和其它裸机访问没有在本片宣称完成迁移；clippy 历史 lint 也未扩大修复范围。

## 验收证据

- `cargo test --manifest-path kernel/northstar-arch/Cargo.toml`：`3 passed, 0 failed`，doc tests `0 passed`；包含 ATA 与 legacy I/O 两组越界/未列举端口 fail-closed 测试。
- `cargo test --manifest-path kernel/northstar-kernel-core/Cargo.toml`：`54 passed, 0 failed`，doc tests `0 passed`。
- `cargo check --manifest-path kernel/northstar-kernel-x86_64/Cargo.toml --target x86_64-unknown-none`：通过。
- ARM64 release build/QEMU：通过，能力 marker、证据 marker、UART RX `byte=69` 和 timer marker 均通过，`QEMU_EXIT=124` 是脚本 timeout 收尾。
- x86_64 native acceptance：`34 passed, 0 failed`，即 `10` 个 host suites + core、`23` 个 QEMU scenarios。
- `tools/check-unsafe-security-boundary.sh`：通过。
- `git diff --check`：通过。
- `tests/test-qemu-exit-contract.py`：已同步更新为验证 `X86IoPort::DebugExit` HAL 接线，随 native acceptance 通过。

仓库根目录没有 workspace `Cargo.toml`，因此 `cargo fmt --all -- --check` 不适用；对实际 manifest 执行 rustfmt check 时发现 northstar-arch 的既有历史格式差异。本片没有整文件格式化，以避免扩大 diff；新增代码通过编译和完整验收。
