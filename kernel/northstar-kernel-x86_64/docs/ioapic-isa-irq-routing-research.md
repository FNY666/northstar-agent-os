# x86 I/O APIC ISA interrupt routing

## What this milestone adds

Northstar can now opt into routing selected legacy ISA interrupts through a firmware-described xAPIC I/O APIC. The feature is off by default and is enabled for the dedicated BIOS/QEMU test with `NORTHSTAR_IOAPIC_LEGACY_ROUTES=1`. It is deliberately limited to ISA routes; a PCI device's interrupt pin or PCI interrupt-line value is not treated as an ISA source.

The ACPI MADT parser records bounded Type 1 I/O APIC entries (ID, MMIO address, GSI base), Type 2 ISA source overrides (bus, source IRQ, GSI and flags), and the `PCAT_COMPAT` flag. It rejects malformed sizes, duplicate controller identities/addresses/GSI bases, invalid bus or source values, reserved flag encodings and duplicate overrides. An ISA source without an override uses the ISA-conforming identity GSI, active-high, edge-triggered default.

At runtime, Northstar reads each I/O APIC's ID and version through the indirect `IOREGSEL`/`IOWIN` pair. The version register's maximum redirection-entry index is converted to a count, bounded to the selector range this implementation can represent. GSI ranges must not overflow or overlap. A MADT override is resolved to the controller whose GSI interval covers it, then to that controller's pin. The destination is the active bootstrap Local APIC ID.

Each redirection entry is masked before its destination and vector are changed. Northstar writes the destination high word and the low-word vector, polarity and trigger settings while masked, checks readback, and only then clears the mask bit. If programming fails, it tries to mask every route already touched. Only entries that remain impossible to mask are retained as active in software state, so PIC fallback cannot accidentally open a duplicate path and routes not yet programmed are not misreported.

With the opt-in enabled, route setup is considered only when the Local APIC is available, the MADT reports PC/AT compatibility, the local timer is not active, and at least one supported legacy device is requested. A concurrent PCI IRQ can remain on the PIC when it does not share an ISA IRQ being moved; if its IRQ number conflicts with a requested keyboard IRQ1 or ATA IRQ14, the I/O APIC migration is skipped. The selected route's PIC IRQ remains masked. When ATA uses the I/O APIC, its transaction guard does not temporarily unmask PIC IRQ14 or the PIC cascade. The interrupt handler sends EOI to the Local APIC for an I/O-APIC-routed IRQ and retains the existing PIC EOI path for PIC-routed devices.

The default path remains the existing PIC routing. APIC timer selection is independent: timer-preemption builds continue using the calibrated Local APIC timer when available and the PIC IRQ0 fallback otherwise.

## Deliberate boundaries

This milestone does not route PCI INTx. ACPI `_PRT` evaluation, PCI bridge swizzling, MSI/MSI-X, device-specific pin wiring and platform quirks require separate discovery and validation; inferring those routes from a PCI IRQ label would be unsafe. The implementation is single-bootstrap-CPU xAPIC only, rejects x2APIC mode, and does not establish general SMP-safe concurrent I/O APIC register access. No claim is made about physical motherboard routing or real hardware behavior.

## Verification

`tests/run-ioapic-tests.sh` runs the ACPI parser host tests (17 cases) and I/O APIC register/GSI host tests (5 cases), including malformed MADT entries, GSI mapping bounds, mask-before-program ordering, readback failure and masked recovery. The IOAPIC-specific host suite passed 5/5 and the ACPI suite passed 17/17 during this milestone.

`tests/run-ioapic-irq-qemu.sh` enables the opt-in route and runs the full independent BIOS/QEMU ATA suite: IRQ14 routing, IDENTIFY/read/write/flush IRQs, multi-sector PIO, cold-restart persistence, range rejection, absent device and device-error handling. The completed SeaBIOS/i440fx run reported the route as ISA GSI 14, I/O APIC ID 0, pin 14, vector 46, active-high/edge, and passed all six phases with the existing strict serial assertions. The QEMU machine also kept its e1000 PCI INTx on PIC IRQ11 during the ATA route test.

`tests/run-ioapic-fallback-qemu.sh` enables the opt-in while booting with ACPI disabled. The BIOS/QEMU run reported `rsdp_not_found`, retained ATA IRQ14 on PIC vector 46, observed no IRQs for the absent device, and passed the bounded no-device assertions. The normal PIC route therefore remains the explicit fallback when MADT discovery is unavailable.

These QEMU tests prove behavior in the emulated PC configuration only. They do not prove that a real board's firmware tables, ISA bridge wiring, PCI `_PRT`, interrupt sharing or device behavior match the emulated setup. Local APIC timer and broader BIOS regressions are tracked in the accompanying ACPI/APIC architecture note.

## Public references

- [UEFI ACPI Specification 6.6, ACPI software programming model](https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html): MADT structure, I/O APIC entries, interrupt source overrides, polarity/trigger encodings and PC/AT compatibility flag.
- [Linux x86 I/O APIC notes](https://docs.kernel.org/arch/x86/i386/IO-APIC.html): separation of local and I/O APIC roles, I/O APIC redirection and x86 interrupt routing context.
- [Linux x86 `io_apic.c`](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/apic/io_apic.c): upstream examples for MADT I/O APIC and interrupt-override handling and redirection-table access. This URL tracks a mutable upstream branch.
- [QEMU `ioapic.c`](https://github.com/qemu/qemu/blob/master/hw/intc/ioapic.c): emulated I/O APIC register and redirection behavior used for virtual-hardware cross-checking. This URL tracks a mutable upstream branch.
- [Linux ACPI PCI information](https://docs.kernel.org/PCI/acpi-info.html): PCI interrupt routing and `_PRT` context; PCI routing is not derived by reusing an ISA source override.
- [QEMU i440fx PC machine](https://www.qemu.org/docs/master/system/i386/pc.html): the BIOS/QEMU class of machine used by the project regressions.
