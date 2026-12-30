# ACPI MADT discovery and Local APIC timer

Northstar discovers the firmware-provided ACPI root pointer from the BIOS EBDA and ROM areas, validates the RSDP checksums, follows a checksum-valid RSDT or XSDT, and parses a checksum-valid MADT. The parser checks table lengths, entry boundaries, processor records, I/O APIC records, and the Local APIC address override. The runtime supports xAPIC MMIO and reports x2APIC as unsupported; it only dereferences firmware tables in the kernel's identity-mapped physical range below 1 GiB.

When ACPI discovery and Local APIC setup succeed, Northstar enables the xAPIC and runs its local timer in unmasked periodic mode on vector 32. PIT channel 2 is configured independently as a 100-Hz reference; the LAPIC is run with a divide-by-16 setting while 32 PIT output transitions (16 periods) are measured, then the measured count is used for the periodic timer. Vector 32 acknowledges the LAPIC EOI on this route. The legacy PIC remains responsible for configured device interrupts such as ATA IRQ14 and e1000 PCI INTx. The I/O APIC is enumerated from MADT but is not programmed to route device interrupts in this milestone.

If the MADT is missing or any APIC initialization stage fails, startup reports the reason and explicitly unmasks PIC IRQ0 as the 100-Hz fallback. The same vector-32 handler then sends EOI to the PIC. The Local APIC spurious vector 255 has its own IDT stub; dispatch returns without EOI at either CPL0 or CPL3 because a spurious APIC interrupt is not an in-service interrupt. Normal timer preemption, idle wakeups, saved user frames, and x87/SSE preservation use the same scheduler logic regardless of the selected timer source.

## Verification

`tests/run-acpi-tests.sh` runs the parser's host tests. `tests/run-timer-preemption-qemu.sh` runs the complete BIOS/QEMU timer-preemption scenario twice: the normal PC firmware must prove MADT discovery, PIT2-calibrated LAPIC activation, vector-32 ticks, both directions of timer-driven task switching, task completion, and FPU-state preservation; the `-no-acpi` firmware run must prove `rsdp_not_found`, explicit PIC IRQ0 fallback, and the same complete scheduling/FPU assertions. Neither path is considered successful from build output alone.

The QEMU test exercises an emulated SeaBIOS/i440fx PC and is not evidence of physical-machine APIC compatibility or real hardware timing accuracy. This implementation is single-core, does not route external devices through I/O APIC, does not implement x2APIC, and does not address APIC errata. Local APIC and PIT device behavior under virtualization is covered in Linux's x86 KVM timekeeping notes; those notes also emphasize that virtual time and interrupt delivery can differ from native hardware.

## Public references

- [ACPI Specification 6.5, RSDP and MADT](https://uefi.org/specs/ACPI/6.5/05_ACPI_Software_Programming_Model.html): RSDP legacy and extended checksums; system-description table checksums and lengths; MADT `APIC` signature, fixed fields, local interrupt controller address, and variable interrupt-controller records.
- [Linux x86 KVM timekeeping](https://docs.kernel.org/virt/kvm/x86/timekeeping.html): PIT channels and ports, plus the Local APIC's MMIO registers, LVT timer modes, and programmable divider; documents virtualization-specific timer delivery concerns.
- [Linux x86 I/O APIC notes](https://docs.kernel.org/arch/x86/i386/IO-APIC.html): I/O APIC is an external interrupt routing controller distinct from the per-CPU Local APIC timer used here.
- [QEMU i440fx PC machine](https://www.qemu.org/docs/master/system/i386/pc.html): identifies the emulated PC peripherals and SeaBIOS used by the BIOS-level regression environment.
