# KERNEL-INTEGRATION-ARM64-02：GIC、定时器与串口输入中断

## 定版架构

Northstar 采用混合式框架内核：底层宏内核保留性能敏感且必须统一仲裁的驱动、文件系统、调度和内存管理；上层智能体服务按微内核思想拆分，服务默认无环境权限，彼此不信任，能力令牌和守卫位于服务边界。

本片只实现硬件事件垂直切片，不把业务策略复制成第二份内核：

- `northstar-arch` 封装 GICv2 distributor/CPU interface、AArch64 EL1 generic timer、PL011 RX/TX 和 IRQ 开关；
- ARM64 boot 入口安装异常向量，IRQ 处理只分派 timer PPI 30 和 PL011 SPI 33；
- x86_64 继续使用现有 PIT/串口中断和 native QEMU 路径，作为同等能力回归基线；
- boot/service Rust 代码启用 `#![deny(unsafe_code)]`；仅裸机链接所需的两个 ABI 导出属性做局部 lint 允许，硬件 `unsafe` 集中在 `northstar-arch`。

边界明确如下：驱动寄存器、IRQ ack/eoi、时钟编程、页表和停机属于内核硬件抽象层；文件系统、调度器和能力内核机制属于宏内核；智能体服务、工具调用、策略选择和外部环境访问必须在用户态服务中，并通过能力守卫进入内核。能力令牌的“只能缩小不能放大”委托、可撤销/不可撤销效果分类、不可撤销动作确认闸门，以及每步动作前的哈希链证据日志列为第三片安全能力切片，本片没有宣称完成。

## ARM64 QEMU virt 验收

构建：

```sh
cargo check --manifest-path kernel/northstar-arch/Cargo.toml \
  --target aarch64-unknown-none
cargo build --release \
  --manifest-path kernel/northstar-arm64-boot/Cargo.toml \
  --target aarch64-unknown-none
```

QEMU 使用 `virt,gic-version=2`，通过 `-serial stdio` 注入一个字节 `i`：

```sh
{ sleep 1; printf i; sleep 1; } | timeout 4s \
  qemu-system-aarch64 -machine virt,gic-version=2 \
  -cpu cortex-a57 -m 128M -kernel /tmp/northstar-arm64-02.bin \
  -nographic -monitor none -serial stdio
```

退出码为 `124`，因为内核按设计持续处理中断并进入 WFI，外层 timeout 收尾。串口原文（本次实际截取）：

```text
Northstar ARM64 boot OK
Northstar ARM64 GICv2 timer+uart ready
ARM64 TIMER tick=1
ARM64 TIMER tick=2
ARM64 TIMER tick=3
ARM64 TIMER tick=4
ARM64 TIMER tick=5
ARM64 TIMER tick=6
ARM64 TIMER tick=7
ARM64 TIMER tick=8
ARM64 TIMER tick=9
ARM64 UART RX byte=69
ARM64 TIMER tick=10
...
ARM64 TIMER tick=39
```

`tick` 连续增长证明 generic timer PPI 30、向量入口和 EOI 正常；`byte=69` 是注入的 ASCII `i`，证明 PL011 RX SPI 33 和输入回显路径正常。

可复现脚本：

```sh
sh kernel/northstar-arm64-boot/run-qemu.sh
```

脚本强制检查启动标志、至少一个 timer tick 和 `ARM64 UART RX byte=69`。

## x86_64 对齐回归

共享 arch 主机测试：

```sh
cargo test --manifest-path kernel/northstar-arch/Cargo.toml
```

结果：`1 passed; 0 failed`。

现有 x86_64 native acceptance：

```sh
NORTHSTAR_NATIVE_TEST_TIMEOUT=180 \
NORTHSTAR_QEMU_TIMEOUT=90s \
NORTHSTAR_NATIVE_LOG_DIR=/tmp/arm64-02-native-logs \
bash kernel/northstar-kernel-x86_64/tests/run-native-suite.sh
```

结果：`34 passed, 0 failed, 10 host suites + core, 23 QEMU scenarios`。该套件继续覆盖现有 x86_64 PIT/timer、COM1/串口 shell 和中断相关路径，本片未修改 x86_64 kernel `main.rs`。

## unsafe 占比

统计口径：本片新增/修改的两个 Rust crate（`northstar-arch/src` 与 `northstar-arm64-boot/src`）的非空 Rust 源码行；硬件抽象层中的 `unsafe` 行计入，boot/service crate 中要求为零。结果如下：

- `northstar-arch/src/lib.rs`：194 行非空源码，其中 17 行含 `unsafe`，占 `8.76%`；
- `northstar-arm64-boot/src/main.rs`：61 行非空源码，其中 3 行含 `unsafe`（仅 lint/ABI 关键词，无 unsafe 块），占 `4.92%`，并由 `#![deny(unsafe_code)]` 编译器强制服务逻辑；
- 两 crate 合计：255 行非空源码，其中 20 行含 `unsafe`，占 `7.84%`。

该数字是代码行占比，不是运行时比例；后续应继续把异常入口汇编和寄存器访问保持在 arch 边界内，并避免在服务代码中放宽 lint。

## 第三片排期

第三片实现安全服务边界的真实最小切片：能力令牌结构与缩权委托、默认空环境权限、可撤销/不可撤销效果分类、不可撤销动作的确认闸门，以及动作前哈希链证据记录。验收应包含拒绝越权放大、撤销后拒绝使用、确认前不执行不可撤销动作、证据链断裂检测，并分别在 x86_64 native 与 ARM64 共享核心测试。
