# Northstar USB Mass Storage BOT 只读块设备研究与实现记录

## 结论

在 xHCI MSI 基线 `07e4892751af2f8995c9750be80c00631122876e` 上，下一项选择实现 **单直连 USB Mass Storage Class Bulk-Only Transport (BOT) 的只读块设备路径**。首版范围限定为一个 xHCI 控制器、一个 USB 2.0 设备、一个 LUN、SCSI transparent/BOT 接口、512-byte 扇区读取；只构造 `INQUIRY`、`TEST UNIT READY`、`READ CAPACITY(10)`、必要的 `REQUEST SENSE` 和 `READ(10)`，不支持写入、UAS、多 LUN、hub 或热插拔。

本仓库当前 `src/xhci.rs` 只有一个键盘 interrupt-IN 环与 EP0 控制传输，配置描述符只扫描 Boot Keyboard；尚无 bulk-IN/OUT、BOT 的 CBW/Data/CSW 状态机或 SCSI 容量/读取命令。FAT16 `SectorDevice` 可复用，但现有接口允许写与 flush，因此 USB 后端必须对单扇区写、批量写和 flush 明确报只读错误，不能落到其他设备后端。

## 七项候选比较

| 排名 | 候选 | 取舍 |
|---|---|---|
| 1 | USB MSC BOT 只读块设备 | 现有 xHCI/EP0、DMA/Event Ring 和 FAT16 扇区接口可复用；QEMU 明确提供 xHCI + `usb-storage`，可只挂 USB 运行时卷并从实际 guest 路径读取文件。新增 bulk 与 BOT 是中等规模工作，必须把写入与后端旁路严格封住。 |
| 2 | USB HID 报告描述符与非 Boot 键盘 | 与当前 USB 键盘距离近，用户可直接获得更多键盘兼容性；但要真正证明非 Boot 接口，需要确定性非 Boot QEMU fixture，内建 `usb-kbd` 是 Boot 接口，不能用来证明该分支。来源：[USB HID 1.11](https://www.usb.org/sites/default/files/documents/hid1_11.pdf)、[Linux HID descriptor 文档](https://docs.kernel.org/hid/hidintro.html)、[QEMU HID 实现](https://raw.githubusercontent.com/qemu/qemu/master/hw/usb/dev-hid.c)。 |
| 3 | xHCI 故障恢复与安全 DMA 停机 | 可扩展现有 timeout fallback，QEMU 能测有限故障注入；恢复后必须重建 ring/context，且 QEMU 无法证明真实控制器在硬件故障时已停止 DMA。来源：[xHCI 1.2 规范](https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf)、[Linux xHCI 驱动](https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci.c)、[QEMU Resettable](https://www.qemu.org/docs/master/devel/reset.html)。 |
| 4 | NVMe MSI-X 完成队列与异步 I/O | 已有 NVMe、FAT32 和 QEMU 数据盘路径，但当前同步锁、关中断等待与单 DMA 缓冲和多在途请求冲突；MSI-X BAR/table 与完成生命周期需更大重构。来源：[NVMe Base 2.3](https://nvmexpress.org/wp-content/uploads/NVM-Express-Base-Specification-Revision-2.3-2025.08.01-Ratified.pdf)、[QEMU NVMe 文档](https://qemu-project.gitlab.io/qemu/system/devices/nvme.html)、[QEMU NVMe 实现](https://raw.githubusercontent.com/qemu/qemu/master/hw/nvme/ctrl.c)。 |
| 5 | USB Hub 与热插拔 | QEMU 有 Hub 和 QMP 设备插拔能力，但基线只有一个设备 slot 与键盘事件消费者；实现需同时管理根端口通知、Hub 中断位图、子设备重枚举和资源回收。来源：[xHCI 1.2 规范](https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf)、[QEMU USB 文档](https://qemu.readthedocs.io/en/master/system/devices/usb.html)、[Linux Hub 实现](https://github.com/torvalds/linux/blob/master/drivers/usb/core/hub.c)。 |
| 6 | ACPI MADT 多核 AP 启动 | QEMU 双 vCPU 可实际证明 SIPI 到达 AP，但当前没有 AP trampoline/per-CPU 状态，调度、TSS/IST 与驱动仍是单 BSP 设计；短期用户可见收益有限。来源：[ACPI 6.6](https://uefi.org/sites/default/files/resources/ACPI_Spec_6.6.pdf)、[Linux x86 SMP bring-up](https://codebrowser.dev/linux/linux/arch/x86/kernel/smpboot.c.html)、[Linux AP trampoline](https://codebrowser.dev/linux/linux/arch/x86/realmode/rm/trampoline_64.S.html)、[QEMU APIC 模型](https://github.com/qemu/qemu/blob/master/hw/intc/apic_common.c)。 |
| 7 | ACPI S3 睡眠与唤醒 | 用户价值明确、QEMU 可模拟唤醒，但基线没有 FACS waking vector、低内存恢复 trampoline、AML `_PTS/_WAK` 与设备恢复，跨越多个子系统，较不适合作为紧邻的小步能力。来源：[ACPI S3 流程](https://uefi.org/specs/ACPI/6.6/16_Waking_and_Sleeping.html)、[ACPI 软件模型/FACS](https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html)、[Linux ACPI sleep](https://github.com/torvalds/linux/blob/master/drivers/acpi/sleep.c)、[QEMU monitor](https://www.qemu.org/docs/master/system/monitor.html)。 |

## BOT 范围与标准要求

USB-IF BOT 规范将 CBW 固定为 31 字节、CSW 固定为 13 字节，要求校验签名、tag、方向、传输长度、residue 与状态；发生 phase error 或端点 halt 时须执行规定的 Reset Recovery 顺序。不能把 BOT 简化为向 bulk endpoint 写一个 READ 命令再收数据。参考：[USB Mass Storage Class Bulk-Only Transport 1.0](https://www.usb.org/sites/default/files/usbmassbulk_10.pdf)。

QEMU 官方 USB 文档列出 xHCI 和 `usb-storage`，可从 raw image 构建可重复的 BOT 设备；Linux 上游 BOT 传输代码处理 CBW/Data/CSW、tag 与短传输等状态，xHCI ring 代码处理 completion 与 residual，体现了 bulk 完成不能复用键盘 8-byte 报告逻辑：[QEMU USB emulation](https://qemu-project.gitlab.io/qemu/system/devices/usb.html)、[Linux BOT transport](https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/storage/transport.c)、[Linux xHCI ring](https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci-ring.c)、[Linux USB storage SCSI glue](https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/storage/scsiglue.c)。

## 验收边界

将 BIOS 启动软盘仅用于引导内核，唯一运行时 FAT16 根卷通过 QEMU xHCI `usb-storage` 挂载；不挂 ATA/VirtIO/NVMe 根盘，不连接第二个 USB 设备。串口必须有 USB MSC 类型与容量证据，并报告从 USB FAT16 卷读取的 `INIT.ELF` 文件名、长度和 CRC。负向测试拔掉 USB 盘或使用不支持的 USB class 时须失败关闭，不能悄然用 ATA、VirtIO、NVMe 或预载 ELF 通过。

读写隔离需覆盖：USB block adapter 的单扇区写、批量写、flush 都明确返回 `ReadOnly`；SCSI 命令构造器不提供 WRITE CDB；QEMU 用例对测试卷启用只读，并核对主机卷在运行前后 SHA-256 相同。单元测试覆盖畸形配置描述符、缺失/重复 bulk endpoint、CBW/CSW 签名/tag/residue/status、READ CAPACITY block size 与容量边界、READ(10) LBA/长度溢出。

通过结果只说明 Northstar 在指定 QEMU TCG xHCI/usb-storage 模型下完成 BIOS 启动、BOT 读取、FAT16 文件加载和只读拒绝；不据此声称实体 xHCI 控制器、真实 U 盘或普遍 USB MSC 兼容性。

## 最终验证结果

- QEMU 8.2.2 BIOS 正向用例通过：运行时 FAT16 卷只经 xHCI `usb-storage` 提供；将 xHCI SuperSpeed 端口关闭（`p3=0`）后，设备以 480 Mb/s USB 2.0 高速枚举。BOT 读取加载的 `INIT.ELF` 为 1,312 字节、CRC32 `c95acab9`，来源标记为 `usb_msc`；单扇区写、批量写和 flush 全部被拒，BOT 命令计数与数据保持不变，镜像 SHA-256 前后均为 `7daae023efda446e4e9ca2db5dbd104898d033b4f00ca35f3bf79825f0c40bd0`。
- USB MSC 两项负向用例通过：无 USB 存储和 mouse-only 均以预期退出码 39 fail-closed，未出现存储后端或文件加载成功证据。
- 原有 xHCI 键盘/MSI BIOS/QEMU 回归全通过：键盘输入、MSI/Event Ring/LAPIC EOI，以及无控制器、空端口、mouse-only、控制器超时和传输超时分支均满足严格断言。
- 原有 FAT16 BIOS/QEMU 六场景回归全通过：有效读取执行、坏卷、非法路径、缺失文件、卷范围越界和无设备拒绝。
- BOT/描述符/只读宿主测试以 `rustc --edition=2021 --test tests/usb_msc_tests.rs` 运行，14/14 通过；`cargo fmt --check`、`cargo check` 和 `git diff --check` 通过。`cargo check` 仍报告 dead-code warnings。直接使用 `cargo test --test usb_msc_tests` 会把 `build.rs` 输出的内核专用链接参数传给宿主 `cc`，因此宿主链接失败；同一测试源码已通过独立 rustc 测试 harness 实际执行。

验证结论仍限定于 QEMU TCG xHCI/`usb-storage` 模型和上述单直连 USB 2.0 BOT 范围，不代表实体控制器或普遍设备兼容性。
