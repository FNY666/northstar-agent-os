# Northstar xHCI Boot 键盘安全重连研究

## 选择与实现边界

本片选择 **单台直连 xHCI Boot 键盘的安全重连与根端口重扫**。前序公开资料比较中，它是当前最适合延续既有 xHCI 安全断连工作的候选项（80/100）；相邻候选包括 USB MSC BOT 写入（77）、DMA32 所有权改进（76）和非 Boot HID（76）。

断连后只在两个条件都经过正向确认时开放恢复：控制器 `USBSTS.HCH` 表明 Halted，且 PCI Command 的 Bus Master Enable 清除后读回为 0。停机时保留 PCI Memory Space Enable，让 `USBSTS`/`USBCMD` 的 MMIO 状态可继续读取；这不会授予设备 DMA master 权限。每次尝试前再次确认 BME=0、memory decode 有效、Halted 与 `USBCMD.RUN=0`；任何配置读失败或状态不符都会封锁后续初始化。重扫每次至多遍历报告的 root-port 数量，并对未发现设备或失败初始化使用有上限的指数退避。只有同一 root port 上的唯一设备才进入恢复；键盘初始化后、发布 ready 前再次扫描所有 root ports，多设备或无法读取状态时安全停机并拒绝发布。通过核验后，从控制器初始化开始重建 rings、contexts、slot 与 transfer 状态；DMA arena 始终保留，不在不确定停机时释放或复用。

首片只恢复 polling 的单直连 Boot 键盘。MSI、MSC、Hub、多设备、通用 HID，以及停机/BME 读回不成功时的恢复均不在支持范围内。非键盘存储设备在重连尝试中不会进入 MSC BOT 初始化路径。

## 公开依据

- [Intel xHCI 1.2 规范](https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf) 分别规定 Host Controller Halt、PCIe Bus Master Enable、PORTSC 连接状态变化及端口复位等接口。本实现把“控制器已 Halted 且 PCI BME 已读回关闭”作为复用 DMA 前置条件。
- [QEMU USB 模拟文档](https://qemu-project.gitlab.io/qemu/system/devices/usb.html) 说明 xHCI 控制器和 `device_add`/`device_del` USB 热插拔，并支持指定 USB bus 与逻辑端口；这为 guest 端的可重复热插拔验收提供了公开测试路径。
- [QEMU 上游 xHCI 实现](https://github.com/qemu/qemu/blob/master/hw/usb/hcd-xhci.c) 将 USB 2 设备映射到 xHCI controller port `uport->index + numports_3`。因此 QEMU USB bus 的逻辑 `port=1` 可能在 guest 的 PORTSC 中表现为另一编号（本测试机为 5）；夹具使用同一逻辑 USB bus 端口重插，并断言 guest 看到的 root-port 编号一致。
- [Linux 上游 xhci-hub.c](https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci-hub.c) 读取和报告连接状态、连接变化、端口速度与端口复位状态；[xhci-ring.c](https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci-ring.c) 展示 command/event ring 的事件处理和命令/slot 生命周期。Northstar 首片不试图在原 slot 上续传，而是在安全停机后重新初始化控制器并重新枚举。

## 验证边界

Host 测试覆盖 halt 与 BME 双条件、失败封锁、有界退避和单 root-port 拓扑状态。通过的 BIOS/QEMU 矩阵包括初次 polling/MSI 键盘、两种模式的安全断连、延迟同端口重插后恰好一次 ready 并重新接收第二条输入；空端口等待窗口未产生提前 ready。MSC 正向与无设备/鼠标误接的 fail-closed 回归也通过。QEMU TCG 结果只证明所测虚拟拓扑与 guest 代码路径，不证明实体 xHCI 控制器、PCIe posted-write 时序或硬件 DMA 一致性。
