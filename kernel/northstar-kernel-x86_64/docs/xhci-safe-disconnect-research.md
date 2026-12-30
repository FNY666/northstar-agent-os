# Northstar xHCI 设备断开与安全停机研究

## 选择结论

在 `northstar/kernel-usb-msc-bot-readonly` 基线 `fecf69af506d7f8e17996df9528ce4c17e6b9e91` 上，下一项选择 **已枚举 USB 设备断开检测与 xHCI 安全停机**。综合八项候选评分为 86/100，比多设备与 Hub 枚举的 81 分高 5 分。它可以复用当前单设备 xHCI 驱动与 QEMU QMP 测试路径，且第一步只需安全地停止后续 I/O，避免在断开设备上尝试复杂恢复。

首个交付范围严格限定为一个已枚举、直连、无 Hub 的键盘或只读 MSC 设备。端口断开后，驱动应拒绝后续传输并保持 DMA 缓冲区保留；只有确认 `USBSTS.HCH` 表示控制器 Halted 后，才能撤销 PCI bus mastering。此里程碑不自动重新枚举，不支持 Hub/多设备，不实现端点 Reset Endpoint 或 dequeue-pointer 恢复，也不添加 MSC 写入。

xHCI 规范把设备断开、Disable Slot、Reset Endpoint 和 Stop Endpoint 定义为不同的状态/命令过程；设备上下文和 DMA ring 的回收必须服从控制器状态。[1] QEMU 官方文档支持通过 QMP `device_del` 拔除设备，可用于复现启动后断开。[2] Linux xHCI 驱动在端口链路不活跃时跳过 Reset Endpoint，并指出对该链路复位可能导致控制器挂起；其停机实现等待控制器 halted 后再清理设备结构。[3] [4]

## 候选比较

**xHCI 断开检测与安全停机（86/100）。** 现有驱动只有启动期单设备枚举，并明确不承诺热插拔。当前事件环存在 Port Status Change Event 类型常量，但事件消费主要处理传输完成和 Host Controller Event。这个候选可先把断开转为安全、可观测的 fail-closed 状态：停止后续 I/O、有限等待控制器停机、确认后撤销 bus mastering。QEMU 可用 QMP 拔除测试；主要风险是事件与 MSI/事件环交错，以及控制器停机前仍持有 DMA 引用。[1]–[4]

**xHCI 多设备与 Hub（81/100）。** 用户可以同时使用键盘和 USB 存储，之后还能接 Hub。xHCI 通过 Slot ID 索引每台设备的 Device Context，Hub 拓扑还需要父 Hub、下游端口和路由信息；QEMU 支持 USB Hub 设备与层级端口路径。[1] [5] 但目前驱动使用单个全局 Driver、DMA arena 和一组端点环。最小可行范围应先限制为两个直连根端口设备，再另行实现单级 Hub；不宜把这两阶段合成一次提交。

**ACPI MADT AP 启动/SMP（76/100）。** MADT 的 Enabled 与 Online Capable 标志含义不同；现有 APIC 支持与 QEMU 双 vCPU 为单 AP 启动提供基础。[6]–[8] 但当前内核主要按 BSP 单核设计。最安全的首片是启动一个 AP、确认其到达后停驻，不让任务或驱动并行运行。

**USB MSC BOT 写入与持久化（75/100）。** 现有 MSC 只读；BOT 需要新增 Bulk-OUT 数据阶段，且必须正确校验 CSW 和执行 Reset Recovery。SCSI `SYNCHRONIZE CACHE(10)` 可用于请求将缓存写入介质并报告同步错误，但不能证明掉电时介质或控制器一定具备持久性。[9]–[13] QEMU 临时镜像可做写入与冷启动复验，不过首片应保持只读默认并对写入显式 opt-in。

**USB HID Report Descriptor / 非 Boot HID（73/100）。** 当前键盘使用固定 8 字节 Boot 报告；支持非 Boot 设备需要解析不可信的 Report Descriptor，并同步改变 DMA 缓冲长度和完成路径。USB HID 规范、Linux 解析文档及上游解析器均显示报告大小、Usage 与 Report ID 需要有界验证。[14]–[16] QEMU 内置键盘与鼠标本身是 Boot 类，不能单独作为非 Boot 路径的集成证明。[17]

**NVMe MSI-X 与异步 I/O（71/100）。** NVMe/FAT32 路径已有基础，NVMe 规范允许多队列，完成项可乱序；QEMU 支持配置 I/O 队列和 MSI-X。[18]–[20] 但当前同步扇区接口、共享 DMA 缓冲区和关中断锁不适合并发请求。应先做单 I/O 队列的有界 MSI-X 完成通知，再考虑双队列。

**AHCI SATA DMA（70/100）。** q35/QEMU 与 AHCI 规范可支持固定的单端口读取测试；Linux DMA 文档强调 CPU 地址、物理地址与设备 DMA 地址并不总相同。[21]–[23] 现有存储功能已有 ATA、VirtIO、NVMe 和 USB 后端，因此用户收益低于风险较高的 DMA 新驱动。若推进，应以单端口只读、显式后端选择开始。

**ACPI S3 睡眠/恢复（63/100）。** ACPI 规定从 S3 唤醒时固件经 FACS 唤醒向量返回，OS 仍需恢复设备上下文；QEMU 的 SUSPEND/WAKEUP 事件与 `system_wakeup` 可用于自动化测试。[24]–[28] 基线缺少 FACS 唤醒向量、低内存 trampoline 和设备恢复闭环；在所有 DMA 设备能安全停止前不适合暴露通用睡眠命令。

## 严格验收边界

宿主测试应覆盖 Port Status Change 与连接位判定、断开后的状态转换、后续 I/O 拒绝、停机有限等待，以及只有确认 Halted 才撤销 bus mastering。对超时和命令错误必须 fail-closed；DMA arena 不得提前释放或复用。清 PORTSC 变化位时采用中立值：保留只读状态及普通 RW 状态位，只确认变化位 17–23，绝不回写 PED 的 write-one-to-disable 位或保留位；该策略与 Linux `xhci_port_state_to_neutral()` / 变化位处理一致。[1] [29]

BIOS/QEMU TCG 测试应使用现有 `qemu-xhci` 和带唯一 id 的 `usb-kbd` 启动至 shell，再通过 QMP `device_del` 拔除设备。串口和 harness 必须断言恰好一条断开记录、控制器停机有界完成、bus mastering 在 Halted 之后才撤销；拔除后不再接受键盘输入，且无 panic、死锁或超时。继续运行现有无设备、键盘 polling/MSI、传输超时、只读 MSC/FAT16 和 mouse-only 回归。QEMU 成功仅证明该虚拟拓扑，不代表实体硬件时序或普遍兼容性。

## References

[1]: https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf "xHCI Specification Revision 1.2"
[2]: https://qemu-project.gitlab.io/qemu/system/devices/usb.html "QEMU USB emulation and QMP device removal"
[3]: https://codebrowser.dev/linux/linux/drivers/usb/host/xhci-ring.c.html "Linux xHCI ring event handling"
[4]: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci.c "Linux xHCI controller halt and device teardown"
[5]: https://qemu-project.gitlab.io/qemu/system/devices/usb.html "QEMU xHCI and USB Hub topology"
[6]: https://uefi.org/specs/ACPI/6.5/05_ACPI_Software_Programming_Model.html "ACPI MADT processor local APIC entries"
[7]: https://www.qemu.org/docs/master/system/qemu-manpage.html "QEMU SMP virtual CPU options"
[8]: https://github.com/torvalds/linux/blob/master/arch/x86/kernel/smpboot.c "Linux x86 AP startup"
[9]: https://www.usb.org/sites/default/files/usbmassbulk_10.pdf "USB Mass Storage BOT Revision 1.0"
[10]: https://www.t10.org/ftp/t10/document.05/05-344r0.pdf "SCSI Block Commands draft on cache synchronization"
[11]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/storage/transport.c "Linux BOT transport implementation"
[12]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/scsi/sd.c "Linux SCSI disk cache synchronization"
[13]: https://www.qemu.org/docs/master/system/qemu-manpage.html "QEMU block cache and read-only options"
[14]: https://www.usb.org/sites/default/files/hid1_11.pdf "USB HID 1.11 Device Class Definition"
[15]: https://docs.kernel.org/hid/hidintro.html "Linux HID report descriptor introduction"
[16]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/hid/hid-core.c "Linux HID parser"
[17]: https://raw.githubusercontent.com/qemu/qemu/master/hw/usb/dev-hid.c "QEMU USB HID device implementation"
[18]: https://nvmexpress.org/wp-content/uploads/NVM-Express-Base-Specification-Revision-2.3-2025.08.01-Ratified.pdf "NVM Express Base Specification Revision 2.3"
[19]: https://nvmexpress.org/wp-content/uploads/NVM-Express-NVMe-over-PCIe-Transport-Specification-Revision-1.3-2025.08.01-Ratified.pdf "NVM Express PCIe Transport Specification Revision 1.3"
[20]: https://qemu-project.gitlab.io/qemu/system/devices/nvme.html "QEMU NVMe emulation"
[21]: https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/serial-ata-ahci-spec-rev1-3-1.pdf "AHCI Specification Revision 1.3.1"
[22]: https://raw.githubusercontent.com/qemu/qemu/master/docs/config/q35-emulated.cfg "QEMU q35 AHCI configuration"
[23]: https://docs.kernel.org/core-api/dma-api-howto.html "Linux DMA API HOWTO"
[24]: https://uefi.org/specs/ACPI/6.6/16_Waking_and_Sleeping.html "ACPI S3 wake flow"
[25]: https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html "ACPI FACS and waking vectors"
[26]: https://github.com/torvalds/linux/blob/master/arch/x86/kernel/acpi/sleep.c "Linux x86 ACPI suspend implementation"
[27]: https://qemu-project.gitlab.io/qemu/interop/qemu-qmp-ref.html "QEMU QMP suspended and wakeup events"
[28]: https://www.qemu.org/docs/master/system/monitor.html "QEMU system_wakeup monitor command"
[29]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci-hub.c "Linux PORTSC neutralization and change-bit handling"
