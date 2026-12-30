# Anonymous clean zero-page reclaim

## Decision

The next kernel capability is a deliberately narrow anonymous-page reclaim path. Under physical-frame pressure, the kernel may discard only pages created by its own lazy anonymous zero-fill paths when their task ledger, leaf PTE, and owned-frame list agree and the x86-64 PTE Dirty bit is clear. A later page fault allocates a fresh frame and zeroes it before mapping. Pages with Dirty set, unknown PTE bits, mismatched ownership, or incomplete metadata remain in place; this change does not add swap, backing storage, or disk I/O.

The implementation applies to both `brk` demand pages and private anonymous `mmap` pages. Reclaim is bounded by the fixed per-task page limits and is attempted only after an anonymous page allocation cannot obtain a frame. The first implementation scans the faulting task's mappings only; it does not reclaim another CR3's pages.

## Safety basis

Linux's memory-management concepts document distinguishes anonymous data that has no recoverable backing: modified anonymous pages need swap backing before they can be reclaimed. This implementation therefore does not discard a page once hardware marks it Dirty. The Linux page-table documentation describes leaf PTE state and hardware-managed accessed/dirty bits; the Dirty bit is used as the fail-closed write-history signal. Linux's `vmscan` implementation provides a reference for staged unmapping and TLB invalidation before physical-page reuse. The swap-table documentation explains the additional slot lifetime bookkeeping required for dirty-page eviction, which is intentionally outside this change.

The kernel's eligible candidates are more constrained than a general VM reclaim candidate: they are exact tracked anonymous pages whose initial physical frames were cleared before mapping. If any of the provenance or ownership checks fail, the page is not reclaimed.

## Validation plan

Host tests cover PTE eligibility, dirty-page exclusion, mapping/ownership mismatch rejection, unexpected leaf bits, and mmap ledger transitions through reclaim and refault. QEMU tests use a bounded frame pool to force clean heap and mmap refaults, verify zero contents, ensure a dirty page survives later pressure, exercise two CR3s at the same virtual address, and confirm exact unmap restores frame accounting. Existing demand paging, `brk`, anonymous mmap, frame allocator, lifecycle, and allocator-pressure regressions remain required.

## Public references

- Linux kernel documentation, *Memory Management Concepts*: https://docs.kernel.org/admin-guide/mm/concepts.html
- Linux kernel documentation, *Page Tables*: https://docs.kernel.org/mm/page_tables.html
- Linux kernel documentation, *Swap Table*: https://docs.kernel.org/mm/swap-table.html
- Linux upstream `mm/vmscan.c`: https://github.com/torvalds/linux/blob/master/mm/vmscan.c
