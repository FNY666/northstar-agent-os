# KERNEL-INTEGRATION-ARM64-01：统一架构接口与 AArch64 virt 最小启动

## 范围

本片开始 Northstar 单内核双架构路线，不复制一份业务内核。第一片只建立可验证的最小硬件抽象边界：

- `kernel/northstar-arch` 提供共享 `Arch` trait；
- 统一接口包含串口输出 `serial_write`、停机 `halt`、页表根读取 `page_table_root`；
- `boot_banner` 是架构无关的共享启动逻辑；
- `northstar-arch::x86_64::Pc` 提供 x86_64 COM1/CR3 实现；
- `northstar-arch::aarch64::Virt` 提供 AArch64 QEMU virt PL011/TTBR0 实现；
- `kernel/northstar-arm64-boot` 是仅用于本片垂直验证的 AArch64 启动入口，调用共享 arch 接口，不复制核心策略代码。

现有 `kernel/northstar-kernel-x86_64` 和其 `main.rs` 未修改，x86_64 业务内核仍保持原构建路径。页表接口本片只验证 root-token 边界，实际映射策略后续再接入共享核心。

## 构建命令与结果

### 共享 arch crate：x86_64 主机测试

```sh
cargo test --manifest-path kernel/northstar-arch/Cargo.toml
```

结果：`1 passed; 0 failed`，另有 0 个 doc test。

### 共享 arch crate：AArch64 裸机交叉检查

```sh
cargo check --manifest-path kernel/northstar-arch/Cargo.toml \
  --target aarch64-unknown-none
```

目标：`aarch64-unknown-none`，通过。

### ARM64 启动 ELF

```sh
cargo build --release \
  --manifest-path kernel/northstar-arm64-boot/Cargo.toml \
  --target aarch64-unknown-none
```

结果：通过。随后使用 `aarch64-linux-gnu-objcopy -O binary` 转为 QEMU virt raw kernel。

一键入口：

```sh
sh kernel/northstar-arm64-boot/run-qemu.sh
```

## QEMU virt 证据

命令实际使用：

```sh
qemu-system-aarch64 \
  -machine virt -cpu cortex-a57 -m 128M \
  -kernel /tmp/northstar-arm64-boot.bin \
  -nographic -monitor none \
  -serial file:/tmp/slice-arm64-qemu-file.serial
```

退出码为 timeout `124`，这是启动程序按设计执行 `wfi` 停机循环、由外层 timeout 收尾；不是启动失败。串口文件原文（十六进制也已核对）为：

```text
Northstar ARM64 boot OK
```

串口文件：`/tmp/slice-arm64-qemu-file.serial`。

## x86_64 回归门

原有 x86_64 native acceptance 必须保持全绿，使用：

```sh
NORTHSTAR_NATIVE_TEST_TIMEOUT=180 \
NORTHSTAR_QEMU_TIMEOUT=90s \
NORTHSTAR_NATIVE_LOG_DIR=/tmp/arm64-slice-native-logs \
bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
```

本片不修改 x86_64 kernel 的源码或构建入口；最终结果记录在提交前验收日志中。

## 修改边界

新增：

- `kernel/northstar-arch/Cargo.toml`
- `kernel/northstar-arch/src/lib.rs`
- `kernel/northstar-arm64-boot/Cargo.toml`
- `kernel/northstar-arm64-boot/build.rs`
- `kernel/northstar-arm64-boot/linker.ld`
- `kernel/northstar-arm64-boot/src/main.rs`
- `kernel/northstar-arm64-boot/run-qemu.sh`
- `docs/KERNEL-INTEGRATION-ARM64-01.md`

未修改：

- `main` 分支；
- `kernel/northstar-kernel-x86_64/src/main.rs`；
- 现有 x86_64 native 构建入口和业务内核实现。
