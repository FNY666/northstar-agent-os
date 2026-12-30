# xHCI MSI 事件处理：研究与验证记录

## 候选比较与选择

基线为 `northstar/kernel-usb-xhci-keyboard` 的提交 `9f12e9e1889112a789d36a34bf2287c4fa88cb5d`。并行比较了六个方向：xHCI MSI 事件处理、USB Mass Storage BOT、xHCI 控制器生命周期恢复、通用 HID 描述符、USB hub/热插拔，以及 VT-d DMA remapping。

选择 xHCI MSI 事件处理作为下一项。它最贴近现有单键盘驱动和 PCI MSI helper：当前 xHCI 关闭消息中断，由 TTY 读取路径轮询 Event Ring；PCI 子系统已能配置单向量、xAPIC 固定目的地 MSI。该增量可通过设备中断、handler/EOI、事件环推进和实际键盘输入逐层断言，而不只是检查配置寄存器。[2] [5] [6] [15] [16]

BOT 存储可让现有 FAT16 直接访问 USB 块设备，QEMU 也有 `usb-storage` 正向设备；但需要先把键盘专用 xHCI 路径扩展为 bulk 端点和 BOT/SCSI 状态机。[7] [8] 控制器重置与恢复工作量较小，但标准 QEMU xHCI 没有 USB Legacy Support 的 BIOS/OS ownership semaphore，无法用该模型证明完整 BIOS ownership handoff。[1] [4] 通用 HID 有效且可加入鼠标/tablet 测试，不过其描述符解析必须严格限制栈、字段宽度与报告长度，当前 shell 也没有指针输入消费者。[9] [10] Hub/热插拔会引入多设备上下文、端口状态处理和 DMA/slot 回收；QEMU hub 正向覆盖受限，不能据此宣称高速或 SuperSpeed hub 支持。[11] [12] VT-d 的隔离价值最高，但需要从 DMAR/DRHD 开始建立 IOVA 层，而且还要处置 e1000 等其他 bus-master 设备，不适合作为更窄的下一步。[13] [14]

## xHCI MSI 测试的关键发现

QEMU 8.2.2 的 `qemu-xhci` PCI 型号把 MSI 默认设为关闭、MSI-X 设为自动；因此用常见 `qemu-xhci` 运行既有轮询测试不能证明 MSI 已投递。NEC xHCI 型号暴露 `msi` 与 `msix` 属性，可在 BIOS 正向用例中显式使用 `nec-usb-xhci,msi=on,msix=off`，隔离单向量 MSI 路径。QEMU PCI xHCI wrapper 在设备 MSI 已启用且 xHCI 产生 level 通知时调用 `msi_notify`；这为实际 MSI 触发测试提供了可观测模型。[3] [4] [7]

MSI 是设备写入特殊地址以向 CPU 投递中断；MSI 和 MSI-X 同一时间只能启用一种。Linux PCI 指南也说明一个向量是合法的最小 MSI 配置，并应在 MSI 不可用时有明确回退策略。[2]

Linux 上游 xHCI handler 不会只清一个中断计数。它检查并清除 USBSTS.EINT，清 IMAN pending，按 Event Ring cycle 消费 command、port 与 transfer events，推进 ERDP 并通过 ERDP 写入清 Event Handler Busy。Northstar 的 MSI handler 必须保持同样的事件环推进与确认语义，防止事件丢失或中断风暴。[5]

## 与 Northstar 基线的接合约束

基线的 `src/xhci.rs` 启动时显式关闭 PCI MSI，将 `USBCMD.INTE` 保持关闭，并由 `poll()` 同步消费 Event Ring；同一个 `Driver`、事件游标和静态 DMA ring 不能同时由轮询与 ISR 消费。[15]

正常引导流程先执行 xHCI 设备发现/初始化，再安装任务状态段和 IDT，随后才进入 Local APIC/定时器初始化路径。这意味着枚举、控制传输和同步 command completion 必须继续保持 MSI 屏蔽；只有 IDT vector handler 与 Local APIC 已准备好，才能配置并启用 PCI MSI 与 xHCI interrupter。[15] [16]

本里程碑边界：一个 PCI xHCI 控制器、一个 interrupter、一个固定 xAPIC MSI vector、一个直连 HID boot keyboard、单 BSP。MSI 不可用或配置失败时保持轮询；不扩展 MSI-X、多向量、x2APIC、SMP affinity、PCI INTx/IOAPIC 路由、hub、任意 HID 报告或实体硬件兼容性声明。QEMU 正向用例必须观测 MSI handler 与 LAPIC EOI 实际执行、Event Ring 消费和唯一 `help` shell 结果；只检查 MSI enable/readback 不构成中断投递证明。[2] [3] [5]

## 公开来源

[1] Intel xHCI Specification 1.2：控制器寄存器、Event Ring/interrupter、运行状态及可选 legacy ownership capability。

[2] Linux PCI MSI HOWTO：MSI 语义、单向量配置、MSI/MSI-X 互斥与不支持时的回退考虑。

[3] QEMU v8.2.2 NEC xHCI 型号：MSI/MSI-X 属性及其默认值。

[4] QEMU v8.2.2 PCI xHCI wrapper：PCI 中断投递及 `qemu-xhci` 默认值。

[5] Linux upstream xHCI ring handler：USBSTS.EINT、IMAN、Event Ring、ERDP/EHB 处理路径。

[6] Linux upstream xHCI PCI driver：MSI/MSI-X 向量选择与中断 handler 接合范例。

[7] QEMU 官方 USB 设备文档：xHCI、虚拟 USB 键盘及控制器设备配置。

[8] USB-IF Bulk-Only Transport 1.0：CBW/CSW 与存储命令传输状态机。

[9] USB-IF HID 1.11：Boot Protocol 与由 report descriptor 描述的 HID 报告。

[10] Linux upstream HID core：报告描述符解析及其输入上限/错误处理参考。

[11] USB 2.0 Specification：Hub 端口状态变化与设备连接/断开模型。

[12] QEMU v8.2.2 `dev-hub.c`：虚拟 Hub 的速度与端口事件实现边界。

[13] Intel VT-d Architecture Specification：设备域、IOVA 翻译、失效和 DMA fault。

[14] QEMU VT-d 功能说明：q35 虚拟 Intel IOMMU 的适用范围。

[15] Northstar xHCI 键盘基线实现：轮询式 Event Ring 与单设备状态。

[16] Northstar PCI MSI 基线实现：固定目的地 xAPIC 单向量 MSI 配置。

## 实现与 BIOS/QEMU 验证

`src/xhci.rs` 现在可配置 PCI 单向量 xAPIC MSI，并校验 capability、消息地址/数据、向量、单消息模式和 INTx-disable 读回。MSI 仅在 TSS/IDT 安装且 Local APIC 就绪后启用；此前同步的 xHCI 初始化仍保持 MSI 屏蔽。固定向量为 `0x61`，`boot.S` 提供对应无错误码入口。MSI 模式下轮询消费者停止读取 Event Ring，ISR 确认 USBSTS/IMAN、消费事件并推进 ERDP；键盘字节进入现有有界队列，trap 路径发出 LAPIC EOI。PCI MSI 不可用或读回失败时，驱动保持 TTY 轮询回退。

在 QEMU 8.2.2 上运行 `sh tests/run-xhci-keyboard-qemu.sh` 通过。默认 `qemu-xhci` 用例确认 MSI 不可用并走轮询；`nec-usb-xhci,msi=on,msix=off` 用例在 i8042 关闭时实际输入 Shift、普通键、Backspace 和 Enter，且唯一返回预期 `help` 帮助行。测试还要求 MSI 配置读回匹配、handler/已消费 Event Ring 事件/EOI 计数均非零，并覆盖无控制器、空端口、仅鼠标、controller timeout 与 transfer timeout。`sh tests/run-pci-msi-qemu.sh` 的既有 MSI present/absent 及两种场景错配负向回归也通过；kernel-core 宿主机测试 25/25 通过，`cargo fmt --check`、Python 语法检查和 `git diff --check` 通过。

该结果证明 BIOS 引导后的 QEMU TCG 虚拟设备确实经 MSI 路径完成键盘输入与 LAPIC EOI；它不构成真实主板、物理 USB 控制器或硬件时序兼容性验证。实现范围仍为单 BSP、xAPIC、单 xHCI interrupter/向量和直连 HID boot keyboard；不包含 MSI-X、多向量、x2APIC、SMP、hub、任意 HID 报告或 PCI INTx 路由。

## References

[1]: https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf "Intel xHCI Specification, Revision 1.2"
[2]: https://docs.kernel.org/PCI/msi-howto.html "Linux MSI Driver Guide HOWTO"
[3]: https://raw.githubusercontent.com/qemu/qemu/v8.2.2/hw/usb/hcd-xhci-nec.c "QEMU v8.2.2 NEC xHCI implementation"
[4]: https://raw.githubusercontent.com/qemu/qemu/v8.2.2/hw/usb/hcd-xhci-pci.c "QEMU v8.2.2 PCI xHCI implementation"
[5]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci-ring.c "Linux upstream xHCI Event Ring and interrupt handler"
[6]: https://github.com/torvalds/linux/blob/master/drivers/usb/host/xhci-pci.c "Linux upstream xHCI PCI driver"
[7]: https://qemu-project.gitlab.io/qemu/system/devices/usb.html "QEMU USB device emulation documentation"
[8]: https://www.usb.org/sites/default/files/usbmassbulk_10.pdf "USB Mass Storage Class Bulk-Only Transport, Revision 1.0"
[9]: https://www.usb.org/sites/default/files/hid1_11.pdf "USB HID 1.11 Device Class Definition"
[10]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/hid/hid-core.c "Linux upstream HID core parser"
[11]: https://www.usb.org/sites/default/files/usb_20_20250603.zip "USB 2.0 Specification package"
[12]: https://raw.githubusercontent.com/qemu/qemu/v8.2.2/hw/usb/dev-hub.c "QEMU v8.2.2 USB hub model"
[13]: https://cdrdv2-public.intel.com/774206/vt-directed-io-spec%20.pdf "Intel VT-d Architecture Specification, Revision 4.1"
[14]: https://wiki.qemu.org/Features/VT-d "QEMU VT-d feature notes"
[15]: https://github.com/FNY666/northstar-agent-os/blob/9f12e9e1889112a789d36a34bf2287c4fa88cb5d/kernel/northstar-kernel-x86_64/src/xhci.rs "Northstar xHCI keyboard baseline at 9f12e9e"
[16]: https://github.com/FNY666/northstar-agent-os/blob/9f12e9e1889112a789d36a34bf2287c4fa88cb5d/kernel/northstar-kernel-x86_64/src/pci.rs "Northstar PCI MSI implementation at 9f12e9e"
