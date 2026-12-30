# USB xHCI boot keyboard milestone research

## Selection

The research baseline is `c48b70ccfd071d1c5cee0d1cd94c232ce9449ba2`. The next capability selected is a bounded USB xHCI path for one directly attached HID boot keyboard. The first milestone should initialize one controller, enumerate one keyboard, receive boot reports, translate key-state changes, and deliver input to the existing shell queue. It should poll completion rings initially, retain PS/2 as fallback, and reject unsupported devices or malformed state with bounded failures.

The xHCI specification describes a controller that consumes DMA-visible contexts and command, event, and transfer rings; a keyboard driver therefore needs more than PCI detection or register access. The USB HID boot protocol offers a narrow first report format and explicit keyboard setup behavior. QEMU documents both an xHCI controller and a virtual USB keyboard, making a normal BIOS + TCG end-to-end test plausible. These sources support a testable guest-side milestone, not a claim of physical-controller compatibility. [1] [2] [3] [4]

The initial scope excludes hubs, arbitrary HID report-descriptor parsing, USB mass storage, hotplug guarantees, superspeed claims, and xHCI interrupt routing. Polling keeps interrupt integration separate, while exact shell input and source-identification assertions can demonstrate the keyboard path itself.

The endpoint context's `Interval` encoding is speed-specific: Linux upstream's `xhci_parse_frame_interval()` maps full/low-speed interrupt `bInterval` from frames into microframes and clamps the exponent to 3–10, while high-speed uses `bInterval - 1` (bounded to 0–15). The Northstar first slice implements the USB2 full/low/high-speed interrupt cases and unit-tests representative values; SuperSpeed remains unsupported. [26]

QEMU 8.2.2 exposes `CAPLENGTH` and `HCIVERSION` together in the aligned 32-bit capability register at offset 0. Its `CAPLENGTH`/`HCIVERSION` model does not return the version for a 16-bit read at offset 2, so the driver decodes the low byte and high 16 bits from one dword; a host regression test covers the QEMU value `0x01000040`. [4]

## Controller register write ordering

QEMU trace exposed a second integration detail after the capability-header fix: the guest initially wrote the high dword before the low dword for 64-bit xHCI pointer registers. In QEMU 8.2.2, the `CRCR` high-dword handler initializes the command ring from the stored low dword, and the `ERSTBA` high-dword handler initializes the event ring the same way. The resulting trace showed command TRB fetches from address 0. Linux upstream explicitly documents that xHCI 64-bit pointer registers must be programmed low dword first, then high; Northstar now follows that order. [4] [27]

## Validation record

- A fresh `sh tests/run-xhci-keyboard-qemu.sh` build and BIOS/QEMU 8.2.2 TCG run passed. With `qemu-xhci`, `usb-kbd`, and `i8042=off`, the guest handled Shift, ordinary characters, Backspace, and Enter and returned exactly one `help` result identified as xHCI input.
- All five negative cases passed their specific fallback assertions: no controller, empty xHCI port, mouse-only, controller timeout, and transfer timeout. The script summary reported each case independently; no assertions were relaxed.
- `sh tests/run-bios-multistage-qemu.sh` passed the existing OS_ROOT boot, FAT16 listing, CPL3 child execution/exit/reaping, and corrupt/truncated payload fail-closed checks (`payload_crc`).
- The broader OS_ROOT network regression passed its routing, DHCP/DNS, UDP, TCP transport, and multi-guest cases, but the final TCP user-API child case remains failing: it reports `cpl=0 vector=14 error=1` before the expected child-success marker. The same fault and assertion failure were reproduced on a clean worktree at the `c48b70c` baseline, so this is recorded as a pre-existing baseline failure, not an xHCI regression.
- These keyboard results validate the QEMU 8.2.2 TCG model path, not physical xHCI controllers. Hub support, arbitrary HID report descriptors, hotplug guarantees, storage, and xHCI interrupt delivery remain out of scope.

## Alternatives considered

SMP AP startup is foundational and has a clear QEMU APIC test path. Its first safe milestone would park one initialized AP, not provide multicore scheduling. The current kernel has global TSS/IST and interrupt state, so expanding beyond an isolated AP bootstrap would require per-CPU redesign. INIT/SIPI sequencing and MADT identity retention are described in the processor architecture and ACPI references. [5] [6] [7] [8]

An invariant-TSC monotonic clocksource would improve internal time resolution, but the current timer tick has no direct user-facing clock API. The TSC feature bit is a qualification input rather than proof of cross-CPU synchronization or hardware accuracy. Current QEMU TCG source does not reliably provide the positive INVTSC qualification path, so physical hardware is needed to validate that path. [9] [10] [11] [12] [13]

ACPI S3 has strong user value, but returning to the same kernel requires a FACS waking vector, low-memory resume code, continuation restoration, and device/timer recovery. QMP can expose the virtual suspended state and wake event, but cannot validate real DRAM retention, board wake wiring, or firmware compatibility. [14] [15] [16] [17]

MSI-X is a natural extension of the completed single-vector MSI milestone. It requires BAR-backed table/PBA discovery, safe masking and enable ordering, vector allocation, and a separate QEMU endpoint with multiple independent events; the prior EDU test only proves single MSI. Its direct user-visible value is less immediate than enabling USB-only keyboard input. [18] [19] [20] [21]

IOMMU/DMA remapping has substantial security value because bus-master DMA needs its own protection boundary. A credible first slice would be Intel VT-d plus one in-tree device, with DMAR topology, IOVA mappings, invalidation, and denied-DMA assertions. It is security-critical and depends on confirming the q35 firmware/emulator setup; a QEMU test cannot establish physical remapping behavior or AMD-Vi support. [22] [23] [24] [25]

## Public sources

[1] Intel xHCI Rev. 1.2 defines controller registers, contexts, command/event/transfer rings, ports, and transfer behavior.

[2] USB HID 1.11 defines the boot keyboard interface, SET_PROTOCOL behavior, interrupt-IN reports, the 8-byte boot report, key-state changes, and ErrorRollOver handling.

[3] QEMU's USB device documentation describes `qemu-xhci` and the virtual `usb-kbd` device, providing a reproducible virtual test endpoint.

[4] QEMU's xHCI controller implementation shows the emulated registers, ports, command TRBs, slots, and device configuration path; it is evidence of the QEMU model only.

[5] Intel SDM Vol. 3A describes BSP/AP roles and the INIT/Startup IPI startup protocol.

[6] ACPI 6.6 MADT defines local-APIC processor identity and enable flags, which an SMP implementation must preserve rather than reduce to a count.

[7] Linux upstream x86 SMP boot code is an implementation example for AP trampoline dispatch, INIT/SIPI, and secondary CPU initialization.

[8] QEMU's APIC implementation and system invocation docs describe APIC startup delivery and multi-vCPU/TCG test controls.

[9] Intel SDM Vol. 3B defines the invariant-TSC CPUID bit and its intended rate behavior.

[10] Linux x86 TSC code applies qualification and instability checks beyond a single feature bit.

[11] Linux KVM timekeeping documentation explains TSC synchronization/virtualization limits.

[12] QEMU x86 CPU feature definitions show the current TCG INVTSC exposure limitations; QEMU's RDTSC helper describes the emulated instruction path.

[13] FreeBSD `timecounters(4)` distinguishes monotonic time counters from interrupt-producing event timers.

[14] ACPI 6.5 Chapter 16 describes S3 wake through firmware and the OS waking vector, in contrast to S5 cold boot.

[15] Linux ACPI sleep and x86 sleep implementations show firmware/device preparation and architecture-specific resume paths.

[16] QEMU QMP documents suspended status and SUSPEND/WAKEUP events; QEMU ICH9 source describes its virtual S3 controls.

[17] FreeBSD ACPI documentation notes sleep-state support is platform and firmware dependent.

[18] PCI-SIG's public MSI-X summary describes a BAR-backed table, Pending Bit Array, per-vector messages, and function masking. The complete linked ECN is member-gated; this report uses only the public summary.

[19] OASIS VirtIO transport specifies event-to-vector assignment and NO_VECTOR behavior for a QEMU-testable PCI device.

[20] Linux MSI HOWTO and PCI register definitions describe vector allocation, MSI-X control/table/PBA fields, and masking.

[21] QEMU's MSI-X and virtio-pci sources show BAR-backed table behavior and event-to-vector mapping in its emulator.

[22] Intel VT-d Architecture Specification describes domains, device association, permissioned DMA translations, invalidation, and faults.

[23] AMD's official IOMMU page points to its authored specification; the retrieved readable copy was a third-party mirror, not an AMD-hosted document.

[24] Linux x86 IOMMU and VFIO docs discuss DMAR/IVRS topology, DMA mapping, fault behavior, and practical isolation groups.

[25] QEMU's system manual documents Intel IOMMU emulation with q35; it does not establish physical hardware isolation.

[26] Linux upstream `xhci-mem.c` implements speed-specific xHCI endpoint interval conversion, including full/low-speed frame-to-microframe handling.

[27] Linux xHCI header documents low-dword-first, then high-dword writes for 64-bit pointer registers.

## References

[1]: https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf "Intel xHCI Specification, Revision 1.2"
[2]: https://www.usb.org/sites/default/files/hid1_11.pdf "USB HID 1.11 Device Class Definition"
[3]: https://qemu-project.gitlab.io/qemu/system/devices/usb.html "QEMU USB emulation documentation"
[4]: https://raw.githubusercontent.com/qemu/qemu/v8.2.2/hw/usb/hcd-xhci.c "QEMU 8.2.2 xHCI controller implementation"
[5]: https://cdrdv2-public.intel.com/812386/253668-sdm-vol-3a.pdf "Intel 64 and IA-32 Architectures Software Developer’s Manual, Volume 3A"
[6]: https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html "ACPI Specification 6.6"
[7]: https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/kernel/smpboot.c "Linux x86 SMP boot implementation"
[8]: https://github.com/qemu/qemu/blob/master/hw/intc/apic.c "QEMU local APIC implementation"; https://www.qemu.org/docs/master/system/invocation.html "QEMU System Invocation documentation"
[9]: https://cdrdv2-public.intel.com/825748/253669-sdm-vol-3b.pdf "Intel 64 and IA-32 Architectures Software Developer’s Manual, Volume 3B"
[10]: https://github.com/torvalds/linux/blob/master/arch/x86/kernel/tsc.c "Linux x86 TSC implementation"
[11]: https://docs.kernel.org/virt/kvm/x86/timekeeping.html "Linux KVM x86 timekeeping"
[12]: https://github.com/qemu/qemu/blob/master/target/i386/cpu.c "QEMU x86 CPU features"; https://github.com/qemu/qemu/blob/master/target/i386/tcg/misc_helper.c "QEMU TCG RDTSC helper"
[13]: https://man.freebsd.org/cgi/man.cgi?query=timecounters&sektion=4 "FreeBSD timecounters(4)"
[14]: https://uefi.org/specs/ACPI/6.5/16_Waking_and_Sleeping.html "ACPI Specification 6.5, Waking and Sleeping"
[15]: https://github.com/torvalds/linux/blob/master/drivers/acpi/sleep.c "Linux ACPI sleep implementation"; https://github.com/torvalds/linux/blob/master/arch/x86/kernel/acpi/sleep.c "Linux x86 ACPI sleep implementation"
[16]: https://qemu-project.gitlab.io/qemu/interop/qemu-qmp-ref.html "QEMU QMP Reference Manual"; https://github.com/qemu/qemu/blob/master/hw/acpi/ich9.c "QEMU ICH9 ACPI implementation"
[17]: https://man.freebsd.org/cgi/man.cgi?acpi "FreeBSD ACPI(4)"
[18]: https://pcisig.com/PCIConventional/ECN/Base "PCI-SIG MSI-X ECN public summary"
[19]: https://docs.oasis-open.org/virtio/virtio/v1.0/cs03/virtio-v1.0-cs03.html "OASIS Virtual I/O Device Version 1.0"
[20]: https://docs.kernel.org/PCI/msi-howto.html "Linux MSI Driver Guide HOWTO"; https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/pci_regs.h "Linux PCI register definitions"
[21]: https://raw.githubusercontent.com/qemu/qemu/master/hw/pci/msix.c "QEMU MSI-X implementation"; https://raw.githubusercontent.com/qemu/qemu/master/hw/virtio/virtio-pci.c "QEMU virtio-pci implementation"
[22]: https://cdrdv2-public.intel.com/671081/vt-directed-io-spec.pdf "Intel VT-d Architecture Specification, Revision 4.0"
[23]: https://www.amd.com/en/support/tech-docs/amd-io-virtualization-technology-iommu-specification "AMD IOMMU specification portal"; https://kib.kiev.ua/x86docs/AMD/IOMMU/48882-3.05.pdf "AMD IOMMU specification, Revision 3.05 (public mirror)"
[24]: https://docs.kernel.org/arch/x86/iommu.html "Linux x86 IOMMU support"; https://docs.kernel.org/driver-api/vfio.html "Linux VFIO documentation"
[25]: https://www.qemu.org/docs/master/system/qemu-manpage.html "QEMU system emulator manual"
[26]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci-mem.c "Linux xHCI endpoint interval implementation"
[27]: https://raw.githubusercontent.com/torvalds/linux/master/drivers/usb/host/xhci.h "Linux xHCI register access helpers"
