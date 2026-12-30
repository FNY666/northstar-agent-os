# Northstar 抢占调度 opt-in profile 研究

## 选择

下一片选择把 BSP LAPIC 定时器下的两任务 CPL3 抢占能力开放为显式 opt-in profile。候选评估给它 76/100；DMA32/DMA 生命周期基础设施 75、USB MSC BOT 可选写入 73、xHCI 双直连设备和 NVMe MSI-X 通知各 70。这里选择 profile 的原因是当前内核已经有固定双任务切换与严格 BIOS/QEMU 回归，新增范围可以收敛到一个独立构建模式，而不是重做通用调度器或 DMA 子系统。

上游 LAPIC timer 实现显示，定时器配置和校准需面对 CPU/APIC 变体；Northstar 继续依赖现有 PIT2 校准和 PIC fallback 路径。[1] QEMU 的 TCG icount 不是周期精确模拟，虚拟机通过只能证明所测 guest 的逻辑与中断路径，不代表真实硬件计时精度或 APIC errata。[2] LAPIC timer 是 local timer，虚拟化的投递和时间来源也不能等同原生平台。[3] 当前 512-byte FXSAVE 路径只覆盖既有 x87/SSE 范围；Linux 上游按启用的 xstate 管理 FPU 保存与恢复，因此本片不扩展到 AVX 或其他 xstate。[4]

## 首片范围

`NORTHSTAR_TIMER_PREEMPTION_PROFILE=1` 构建一个独立的两任务 BIOS profile。仅当被中断任务位于 CPL3、当前状态为 Running、另一个静态任务状态为 Ready 时，才执行已有 timer preempt 转换。CPL0 IRQ 不切换内核帧；idle 与阻塞任务沿用既有唤醒流程；默认构建保持协作式策略。首片不增加 SMP、通用 ready queue、优先级、并行 I/O 或 AVX 状态支持。

验证应覆盖 profile 开启时双向 CPL3 切换、task 状态与 FPU 检查；profile 关闭时拒绝切换；CPL0、非 Running 当前任务和非 Ready peer 均拒绝切换。BIOS/QEMU TCG 应分别验证 ACPI/LAPIC 和 `-no-acpi`/PIC fallback。QEMU 通过只说明该虚拟机、固件与设备配置下的行为。

## References

[1]: https://github.com/torvalds/linux/blob/master/arch/x86/kernel/apic/apic.c "Linux x86 LAPIC timer setup and calibration"
[2]: https://www.qemu.org/docs/master/devel/tcg-icount.html "QEMU TCG instruction counting and virtual time"
[3]: https://docs.kernel.org/virt/kvm/x86/timekeeping.html "Linux KVM x86 timekeeping"
[4]: https://github.com/torvalds/linux/blob/master/arch/x86/kernel/fpu/core.c "Linux x86 FPU state save and restore"
[5]: https://docs.kernel.org/core-api/dma-api-howto.html "Linux DMA address and mapping model"
[6]: https://www.usb.org/sites/default/files/usbmassbulk_10.pdf "USB Mass Storage Bulk-Only Transport Specification"
[7]: https://qemu-project.gitlab.io/qemu/system/devices/usb.html "QEMU USB emulation"
