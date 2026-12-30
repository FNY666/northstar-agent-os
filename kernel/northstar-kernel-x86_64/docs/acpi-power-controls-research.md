# Northstar ACPI reboot 与 S5 poweroff

## 能力选择

本里程碑为 x86 BIOS 启动路径增加由 OS_ROOT shell 调用的 ACPI reboot 和 S5 soft-off 控制。实现复用既有 RSDP/RSDT/XSDT 校验，新增受限 FADT、Generic Address Structure（GAS）与 DSDT `_S5` 静态对象解析，并把寄存器访问抽象成可注入接口，供 host 测序测试与 x86 port-I/O 后端共用。

## 规范与上游实现

- [ACPI Specification 6.6，第 16 章 Waking and Sleeping](https://uefi.org/specs/ACPI/6.6/16_Waking_and_Sleeping.html)：定义睡眠状态；S5 是 soft-off。传统 PM1 控制寄存器先设置 `SLP_TYP`，再设置 `SLP_EN`。
- [ACPI Specification 6.6，第 5 章 ACPI Software Programming Model](https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html)：FADT 中 PM1a/PM1b control 的 legacy 字段、`PM1_CNT_LEN`、扩展 GAS、`RESET_REG`/`RESET_VALUE` 与 `X_DSDT` 字段布局。
- [ACPI Specification 6.6，第 4 章 ACPI Hardware Specification](https://uefi.org/specs/ACPI/6.6/04_ACPI_Hardware_Specification.html)：PM1 控制寄存器与硬件语义。
- [Linux ACPICA `hwsleep.c`](https://linux.googlesource.com/linux/kernel/git/gregkh/char-misc/+/refs/tags/v6.0-rc3/drivers/acpi/acpica/hwsleep.c)：S-state 类型/使能写入及 reset 流程的实现参考。
- [QEMU i386 ACPI table builder](https://raw.githubusercontent.com/qemu/qemu/master/hw/i386/acpi-build.c)：QEMU PC/q35 FADT、DSDT 与睡眠声明生成参考。
- [QEMU ICH9 ACPI device](https://github.com/qemu/qemu/blob/master/hw/acpi/ich9.c)：虚拟 q35 平台 ACPI reset 与 powerdown 行为参考。

## 实际 BIOS 表观察

从 QEMU 8.2.2 的 q35 + SeaBIOS 启动实例读取并导出 ACPI 表，再用 ACPICA `iasl` 反汇编 DSDT。观察到：

- RSDP `0xf52c0`，RSDT `0x3fe22da`，FADT `0x3fe20d2`（244 bytes，revision 3），DSDT `0x3fe0040`（8,338 bytes）。
- FADT PM1a legacy port `0x604`、PM1b 为空、`PM1_CNT_LEN=2`；扩展 PM1a GAS 指向 16-bit System-I/O `0x604`。
- Reset GAS 为 8-bit System-I/O `0xcf9`，reset value 为 `0x0f`；FADT flags 为 `0x84a5`。
- DSDT 根 `Scope(\\)` 含静态 `_S3`、`_S4`、`_S5` 四元素 Package；S5 的 PM1a/PM1b 类型均为 `Zero`，保留元素也为 `Zero`。
- 新解析器在 host harness 中直接解析该 8,338-byte BIOS DSDT，返回 S5 PM1 类型 0/0。

这些值记录的是该次 QEMU/SeaBIOS 固件实例，不是所有 PC 固件的通用常量；运行时始终从校验过的表中取值。

## 支持边界与安全策略

仅接受 checksum 正确且长度有界的 FADT/DSDT；PM1 控制块限定 System-I/O、16-bit、`PM1_CNT_LEN=2`，reset 限定 System-I/O 8-bit。S5 只接受根命名空间静态 `_Sx` Package 中可解析的整数，不解释或执行 AML。遇到内存/PCI GAS、HW-reduced ACPI、动态 `_S5`、重复/缺失表、非法 checksum、部分 GAS 或不支持形状时停止并返回错误。

S5 写入先对 PM1a/PM1b 编程类型位并清除 `SLP_EN`，再分别置位 `SLP_EN`；保留其他控制位。reboot 只使用 FADT 提供并通过形状校验的 reset GAS和值。reboot 与 poweroff syscall 复用既有 OS_ROOT shell 网络操作的授权谓词：runtime slot 0、匹配当前 task、有效 CR3、ROOT principal、ROOT parent、SystemService class；普通 CPL3 子任务无权触碰 ACPI discovery 或硬件端口。

当前 BIOS ACPI 表扫描重用内核现有低于 1 GiB identity-map 访问边界。该实现覆盖 q35/SeaBIOS 的 legacy PM1/reset 路径；不覆盖硬件 reduced 平台、AML interpreter、EC 控制、GPE/唤醒路径、S1-S4 睡眠、内存 GAS、PCI config GAS 或物理硬件 reset/power-loss 认证。

## 验证记录

在 QEMU 8.2.2 的 q35 + SeaBIOS TCG 实例上完成严格端到端验证。测试保留 q35 固件/ACPI 环境，并显式附加 PIIX3 IDE，仅为内核现有 primary-master ATA PIO 磁盘驱动提供兼容总线：

- `bash tests/run-acpi-tests.sh`：既有 ACPI root/MADT 测试 17/17 通过；新增 FADT/GAS/静态 `_S5`、拒绝不支持格式、reset 值与 S5 寄存器顺序测试 9/9 通过。
- 独立 host harness 直接解析从该 SeaBIOS 实例导出的 8,338-byte DSDT，结果 `S5Types { pm1a: 0, pm1b: 0 }`。
- `bash tests/run-acpi-power-qemu.sh`：普通 CPL3 子任务对两项 syscall 均收到权限拒绝且未进入 ACPI discovery；OS_ROOT shell 的 FADT reset 命令触发第二次 BIOS 启动；静态 DSDT `_S5` 控制写入后 QEMU 以状态码 0 退出。
- `bash tests/run-bios-multistage-qemu.sh`：大内核 multistage 启动、OS_ROOT/FAT16/CPL3 子任务，以及损坏和截断 payload 的 fail-closed CRC 检查通过。
- `bash tests/run-root-shell-qemu.sh`：root-shell 文件系统、键盘输入、子任务与多次冷启动持久性回归通过。
- `tests/run-acpi-power-qemu.sh` 完成 release BIOS image 构建；QEMU 实测的磁盘可用标记、键盘 ready、shell prompt、reboot marker、二次 BIOS ready 及正常 S5 退出断言全部满足。

所有 reboot/poweroff 端到端结论仅适用于本次 QEMU TCG 的虚拟 q35/SeaBIOS/PIIX3 设备路径。它证明 BIOS 提供的 ACPI 表解析和虚拟寄存器操作按预期触发虚拟 reset 与 powerdown；不等同于物理主板复位、不同固件组合或真实电源控制器验证。
