# Anonymous mapping read-only downgrade

## Chosen contract

The next memory-management capability is deliberately narrow: syscall ABI 86 lets a task make one complete, exact anonymous reservation read-only. The only supported transition is **RW+NX → RO+NX**. Executable mappings, W+X, partial-range splitting, arbitrary virtual addresses, and restoring write access are outside this ABI.

A valid request must name a reservation owned by the calling task, cover its exact full range, and pass a full preflight of the task's current CR3, page-table hierarchy, every reserved-page ledger entry, every committed frame, and every present leaf PTE. A rejected request must leave both page-table entries and region metadata unchanged. On success, committed leaves have RW cleared and each changed translation is invalidated; untouched pages inherit the RO+NX policy when demand-mapped later.

## Public references

- The POSIX `mprotect()` specification describes changing access protections on mapped pages and requires page-aligned addresses: [The Open Group, `mprotect()`](https://pubs.opengroup.org/onlinepubs/009696699/functions/mprotect.html). Northstar uses a smaller, explicit contract rather than implementing the full POSIX operation set.
- Linux's cache/TLB documentation explains that page-table permission changes must be paired with appropriate TLB invalidation: [Linux kernel cache and TLB flushing](https://docs.kernel.org/core-api/cachetlb.html). Northstar invalidates each changed user mapping with `invlpg`; the committed-page QEMU case first writes the page so its translation is warm before the downgrade.
- Linux's current implementation illustrates the complexity behind general-purpose protection changes, including VMA and page-table handling: [Linux `mm/mprotect.c`](https://raw.githubusercontent.com/torvalds/linux/master/mm/mprotect.c). Northstar avoids partial-range splitting and permission expansion in this milestone.
- The x86 page-table definitions identify the leaf permission bits used by the implementation: [Linux x86 `pgtable_types.h`](https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/include/asm/pgtable_types.h). The kernel requires present/user/NX leaves, verifies the exact physical frame, permits only hardware Accessed/Dirty changes, and clears only RW.

## Verification evidence to require

Host tests cover exact-region policy, duplicate/invalid downgrade rejection, failure-state preservation, leaf-frame identity, user/NX retention, Accessed/Dirty preservation, and rejection of malformed or already read-only leaves.

The committed QEMU scenario must write to the anonymous page before protection, then verify a write faults with CPL3 present+write+user error code `0x7` after the downgrade. This specifically tests that a previously warm writable translation is invalidated. The lazy scenario protects an untouched reservation; its first write fault must allocate and install an RO+NX PTE, after which the retried write must fault with `0x7`. Both cases verify the exact fault address and RIP, frame ownership and content preservation, fault-task containment, and that a sibling resumes only after the fault has been verified.

## Kernel-stack and build boundaries

The protection handler preflights all committed pages before changing any PTE. It now borrows the current `RuntimeTask` slot in place instead of putting a full task snapshot on its kernel stack. The staged mmap-protection harness reserves a four-page contiguous kernel stack only under `northstar_mmap_protection_test`: the original one-page harness hit the explicit `mmap_protection_changed_code_pte` invariant, while the four-page harness passes both scenarios. This does not change the default staged-task stack, and the production FAT16 path retains its existing 16-page process stack. The syscall dispatch and read-only PTE helpers are compiled for the production FAT16 configuration and the dedicated mmap-protection test, not unrelated staged test builds.

## Validation results

- Host suites passed: anonymous mmap **11/11**, page-table **12/12**, `brk` **7/7**, demand-page **4/4**, and kernel-core **26/26**.
- QEMU passed for committed and lazy read-only protection. The committed case preserved a warmed translation until the downgrade and then observed exact CPL3 `#PF` error `0x7`; the lazy case installed RO+NX on first demand fault and observed the retried write fault. Both verified exact CR2/RIP, frame/PTE policy, containment, and sibling resumption.
- Production-path QEMU checks passed for FAT16 ELF load/error handling, FAT16 process spawn/reap, and BIOS multi-stage large-kernel/negative-image validation.
- The staged-ELF `brk`, ELF-page-permissions, anonymous-reclaim, and demand-paging QEMU runners stop at the existing linker assertion `kernel image/BSS overlaps the boot stack or user ELF staging/load buffer`. Each was reproduced from the parent baseline `97510fb0bd4ed3fc0bf3b5d653501474c4660b32`; the `0x80000` limit was not relaxed. The user-fault isolation runner also reaches its guard-wait timeout on that baseline and on this branch, after reporting `reaps=6 spawns=7 resources=6 sibling_mask=479 layout=1 guard_reaped=1`.
