# Supervisor Mode Execution Prevention (SMEP)

## Decision

Northstar enables SMEP when the guest CPU advertises it, after the page tables and IDT are installed and before the first CPL3 task is entered. SMEP is complementary to the existing page-level W^X policy: with `CR4.SMEP=1`, a CPL0 instruction fetch from a present page whose effective U/S permission is user causes a page fault. It does not prevent reads or writes of user pages (SMAP's purpose), does not make supervisor pages non-executable, and does not repair supervisor/user aliases.

The implementation must test both a real CPL0 fetch from a user-executable mapping and a positive CPL0 fetch from a supervisor executable mapping. The SMEP fault assertion is exact: present protection violation, supervisor-origin access, instruction fetch (`#PF` error code `0x11`), expected CR2 page, expected faulting RIP, and kernel-origin saved CS. Intel defines the error-code U/S bit from the privilege level that initiated the access, so it is zero for this CPL0 attempt even though the target page is user-accessible. A feature-hidden CPU must continue booting with the CR4 bit clear and the controlled user-page fetch must complete; this is an explicit compatibility path, not evidence of SMEP enforcement.

## Public evidence

- Intel's system-programming manual is normative for SMEP behavior and page-fault reporting. SMEP is selected by `CR4.SMEP` (bit 20); support is enumerated by `CPUID.(EAX=7,ECX=0):EBX[7]`. A supervisor instruction fetch from a user-accessible mapping faults when SMEP is enabled. The expected bits are P=1 (protection violation), U/S=0 (supervisor-origin access), and I/D=1 (instruction fetch), or `0x11`.
  - [Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3A](https://cdrdv2-public.intel.com/835754/253668-sdm-vol-3a.pdf)
- Linux's x86 CPU initialization checks the detected SMEP capability and then sets `CR4.SMEP`, rather than blindly writing the bit on every x86-64 CPU.
  - [Linux x86 CPU initialization (`common.c`)](https://github.com/torvalds/linux/blob/master/arch/x86/kernel/cpu/common.c)
- Linux KVM's x86 MMU documentation describes SMEP interactions with permission transformations and NX, showing why SMEP complements rather than replaces W^X.
  - [Linux KVM x86 MMU documentation](https://docs.kernel.org/6.6/virt/kvm/x86/mmu.html)
- QEMU documents named CPU models and per-feature add/remove controls. The guest-visible CPUID bit must be checked; a QEMU invocation alone is not proof that SMEP was exposed or active.
  - [QEMU x86 CPU model configuration](https://www.qemu.org/docs/master/system/i386/cpu.html)

## Candidate comparison

SMEP was selected as a contained next hardening step because Northstar already has CPL3 mappings with user permissions, page-granular mappings, a real IDT, and a fail-stop kernel exception path. The other candidates have meaningful extra prerequisites:

- **SMAP** would require auditing every supervisor access to user memory and scoping `STAC`/`CLAC` correctly across returns, errors, interrupts, and nested faults. Linux's [SMAP assembly helpers](https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/include/asm/smap.h) and [x86 CPU feature definitions](https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/include/asm/cpufeatures.h) show that it is an explicit access-state feature, not a one-bit substitute for SMEP.
- **Kernel-stack guard pages** would require per-task virtual-stack layout and a reliable emergency exception stack. Linux documents its [vmalloc-backed kernel stacks and guard pages](https://docs.kernel.org/mm/vmalloced-kernel-stacks.html); its [x86 page-fault path](https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/mm/fault.c) demonstrates the fault-path complexity involved.
- **CET** brings separate indirect-branch and shadow-stack mechanisms. Linux documents [x86 shadow-stack support](https://docs.kernel.org/arch/x86/shstk.html), while Intel documents [Indirect Branch Tracking](https://edc.intel.com/content/www/us/en/design/ipla/software-development-platforms/client/platforms/alder-lake-desktop/12th-generation-intel-core-processors-datasheet-volume-1-of-2/007/indirect-branch-tracking/). Either path needs broad compiler, assembly, interrupt, and exception coverage before it is a safe narrow milestone.
- **KASLR** would require relocation-safe loading and trustworthy entropy within the boot memory map. Relevant public material includes the [Linux x86 boot protocol](https://docs.kernel.org/arch/x86/boot.html), [compressed-kernel KASLR implementation](https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/boot/compressed/kaslr.c), [early KASLR entropy code](https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/lib/kaslr.c), and the [research paper on defeating KASLR with Intel TSX](https://www.microsoft.com/en-us/research/publication/breaking-kernel-address-space-layout-randomization-with-intel-tsx/).

## Verification

`tests/run-kernel-smep-qemu.sh` boots the real BIOS image under QEMU TCG twice. With `-cpu max,+smep`, the guest reports the CPUID bit and CR4.SMEP set; a CPL0 fetch from the verified user-executable page faults at the expected CR2 and RIP with error `0x11`, while a supervisor-executable mapping fetch succeeds. With `-cpu max,-smep`, the guest reports the bit hidden and CR4.SMEP clear; the controlled user-page fetch succeeds, and CPL3 tasks still run in both cases.

Regression coverage also passed: the supervisor W^X BIOS test (text and rodata writes fault, BSS write succeeds), the CPL0 exception fail-stop BIOS test, the standard OS_ROOT BIOS/QEMU smoke test, and all 25 `northstar-kernel-core` Host unit tests.

## Limits

The feature is conditional: older CPUs and hypervisors that hide SMEP remain supported with SMEP inactive. This does not establish behavior on physical hardware; deterministic BIOS/SeaBIOS QEMU validates the guest driver's control-register and page-fault behavior only. SMEP blocks supervisor instruction fetches from U/S=1 pages, but does not constrain execution from supervisor U/S=0 pages, speculative side channels, user-page data accesses, or aliases marked supervisor. Those require separate controls and audits.
