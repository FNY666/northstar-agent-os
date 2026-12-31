# CPL3 Alignment-Check Fault Containment

## Selected capability

Northstar will contain a user task that makes a misaligned scalar memory access instead of stopping the kernel. The new case is x86 Alignment Check, exception vector 17 (`#AC`). This closes a narrow gap in the existing per-task exception policy: the kernel already classifies vector 17 as carrying a CPU error-code slot, but it is not yet eligible for CPL3 task containment.

Intel documents `#AC` as a processor exception and defines its architectural conditions in the SDM. Linux provides a useful implementation comparison: its x86 alignment-check handler treats the kernel case as fatal and routes the user case through user-trap handling.[1] [2] Northstar keeps the same privilege split, while its user outcome is task fault, cleanup, and reap rather than a signal.

The probe enables `CR0.AM` only in the dedicated fault-test profile. Only the new test child receives `RFLAGS.AC`; ordinary task frames remain `0x202`. A valid, deliberately unaligned qword load must report vector 17, error code zero, CPL3, and the exact faulting RIP. The offending child must be reaped with its resources cleared while the healthy siblings continue. `#AC` will not be treated as `#PF`, and the handler will not read `CR2` for it.

## Why this is the next milestone

The current repository already has the `#DE`/`#BP` error-frame plumbing, a per-task fault/reap path, task-slot reuse, sibling-progress markers, and a QEMU isolation harness. Adding one architectural exception to that path provides a direct isolation result without adding a syscall ABI or changing the scheduler.

Six distinct directions were compared against the current source tree:

- **Managed RAM above 1 GiB:** useful capacity, but requires matching high identity mappings in every CR3 while preserving the private user window at 1 GiB. ACPI and Linux memory-management documentation support the E820-reservation and direct-map constraints.[3] [4]
- **IPv6 link-local UDP:** a useful missing protocol family, but even a bounded subset needs valid UDP checksums, Neighbor Discovery, duplicate-address detection, and multicast reception. The protocol requirements come from IPv6, Neighbor Discovery, and DAD standards.[5] [6] [7]
- **USB MSC `WRITE(10)`:** enables a bounded transport primitive, but requires direction-aware BOT data-out and careful handling of ambiguous writes. The USB-IF BOT specification and QEMU's USB documentation describe the transfer protocol and test topology.[8] [9]
- **x2APIC MADT topology:** closes a firmware parser gap and is testable, but only discovers possible CPUs; it does not start application processors or provide SMP execution. ACPI defines the type-9 record and QEMU upstream emits it for x2APIC IDs at or above 255.[10] [11]
- **AVX task context:** prevents YMM state leakage across preemption, but needs CPUID/XSAVE feature validation, XCR0 setup, expanded state areas, and an audit of every resumable context path. Intel and Linux document these extended-state requirements.[12] [13]
- **CPL3 `#AC` containment:** initially selected for its payoff-to-change-surface balance and existing task fault, exact-RIP, reap, and sibling-survival instrumentation. Runtime verification is now gated by emulator support, as described below.

## Verification boundary and current status

The fault-containment path now has a complete Bochs 3.1.devel emulation result at upstream revision `41bcbc56eaf84edeb42a13c64f12364f13019619`. Task 10 ran at CPL3 with `CR0.AM=1` and saved `RFLAGS.AC=1`; its qword address was `0x40001009` (modulo 8 = 1). The CPU delivered vector 17 with error code zero at the exact fault RIP `0x40000123`. The kernel contained and reaped the child, cleared its resources, retained the fault RIP, and let the sibling continue. All seven fault tasks were reaped, and the final isolation-success marker was emitted before the 8-second emulator bound. A strict transcript check found all 65 required markers in the corrected exact sequence, plus the exact-RIP, frame, sibling, and seven-resource-reap assertions. This is emulator evidence, not a physical-CPU run.

The boot tests exposed and fixed two real-mode addressing constraints without reducing coverage. The stage2 CRC now scans the entire payload in 64 KiB segment windows: `SI` advances through each window and `DS` advances by `0x1000` when `SI` wraps, while the complete payload length and CRC remain checked. The GDTR pseudo-descriptor now resides in low `.text.boot`, where its real-mode `DS` reference is addressable; the writable GDT and TSS remain in `.data.boot_gdt`. Bochs then reached the protected-mode entry at `0xe11e` and long-mode entry at `0xe1c2`. The BIOS multi-stage QEMU regression also passed with a 458,752-byte / 896-sector kernel payload, and both corrupted and truncated payloads failed closed on CRC.

The QEMU 8.2.2 TCG fault runner remains blocked on this instruction: task 10 arms with `CR0.AM` and `RFLAGS.AC` set, but TCG does not deliver `#AC` for the ordinary unaligned scalar load. The unchanged strict runner times out with status 124 instead of its required debug-exit 33; there is no task-10 vector-17 frame or reap, and only six fault tasks are reaped. The pinned TCG source explains the observed limitation: its `handle_unaligned_access()` comment describes the handled unaligned cases as SSE/AVX instructions with their own alignment requirements, which raise `#GP(0)`; its `RFLAGS.AC` use for SMAP access selection is not a generic CPL3 `#AC` delivery path.[14] This is scoped to the inspected QEMU TCG implementation, not every accelerator or physical CPU.

The runner's global marker sequence was corrected to match the observed scheduler order: the independent sibling `after_bp` marker precedes task 10's `ALIGNMENT_CHECK_TEST_READY` on both QEMU and Bochs. Both markers and every later assertion remain required; no evidence or count check was removed. The trap-frame validator now also enforces the architectural zero error code for vector 17. Host tests pass 7/7, kernel-core Host tests pass 26/26, and QEMU regressions pass for CPL0 `#UD/#DE/#BP` fail-closed, `#DF`, NMI, MCE/IST3, W^X, SMEP, and SMAP.

The CPL0 exception path remains fail-closed; software `INT 17` is not a substitute for a hardware `#AC` event. Bochs's generic alignment-check path verifies the intended CPL3 case, while QEMU TCG does not provide this scalar-load delivery path in the inspected build.

## References

[1]: https://cdrdv2-public.intel.com/812391/325384-sdm-vol-3abcd.pdf "Intel 64 and IA-32 Architectures Software Developer’s Manual, Volume 3"
[2]: https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/kernel/traps.c "Linux x86 alignment-check exception handler"
[3]: https://uefi.org/specs/ACPI/6.6/15_System_Address_Map_Interfaces.html "ACPI 6.6 System Address Map Interfaces"
[4]: https://docs.kernel.org/arch/x86/x86_64/mm.html "Linux x86-64 Memory Management"
[5]: https://www.rfc-editor.org/rfc/rfc8200.html "RFC 8200: Internet Protocol, Version 6 (IPv6) Specification"
[6]: https://www.rfc-editor.org/rfc/rfc4861.html "RFC 4861: Neighbor Discovery for IP version 6"
[7]: https://www.rfc-editor.org/rfc/rfc4862.html "RFC 4862: IPv6 Stateless Address Autoconfiguration"
[8]: https://www.usb.org/sites/default/files/usbmassbulk_10.pdf "USB-IF USB Mass Storage Class Bulk-Only Transport, Revision 1.0"
[9]: https://www.qemu.org/docs/master/system/devices/usb.html "QEMU USB emulation documentation"
[10]: https://uefi.org/specs/ACPI/6.5/05_ACPI_Software_Programming_Model.html "ACPI 6.5, MADT x2APIC processor local APIC structure"
[11]: https://github.com/qemu/qemu/blob/master/hw/i386/acpi-common.c "QEMU ACPI CPU topology generation"
[12]: https://docs.kernel.org/arch/x86/xstate.html "Linux x86 Extended States documentation"
[13]: https://github.com/torvalds/linux/blob/master/arch/x86/kernel/fpu/xstate.c "Linux x86 extended-state initialization"
[14]: https://github.com/qemu/qemu/blob/a8576ec53c3204c6335270e7b71270da272bf56a/target/i386/tcg/excp_helper.c "QEMU x86 TCG unaligned-access exception path at inspected revision; see also target/i386/tcg/tcg-cpu.c"
[15]: https://github.com/bochs-emu/Bochs/blob/41bcbc56eaf84edeb42a13c64f12364f13019619/bochs/cpu/access.cc "Bochs linear memory alignment-check paths (CPL3 #AC) at inspected revision"
[16]: https://bochs.sourceforge.io/doc/docbook/user/internal-debugger.html "Bochs user manual: command-line debugger and continue command"
[17]: https://bochs.sourceforge.io/doc/docbook/user/bochsrc.html "Bochs user manual: boot, floppy, display and serial configuration"
[18]: https://github.com/bochs-emu/Bochs/blob/41bcbc56eaf84edeb42a13c64f12364f13019619/bochs/cpu/access.cc "Bochs 3.1 segment-limit validation for real-mode memory reads"
