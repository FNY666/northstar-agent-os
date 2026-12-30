# FAT32 crash consistency: one-entry redo recovery

## Why this capability

The previous read-back milestone could detect a sector mismatch visible through the read path at verification time, but it could not make updates to both FAT copies atomic or prove stable-media persistence. The Host cut matrix exposed mirrored-FAT divergence after interrupted writes. Public filesystem literature explains why a multi-write metadata operation needs a recoverable ordering contract: [OSTEP’s crash-consistency chapter](https://pages.cs.wisc.edu/~remzi/OSTEP/file-journaling.pdf) describes interruption between related on-disk updates, and the [OSDev journaling overview](https://wiki.osdev.org/Journaling) emphasizes write-ahead ordering and idempotent replay. This milestone therefore adds a deliberately narrow, opt-in redo record for one mirrored FAT32 entry at a time, rather than claiming whole-operation transactions.

## On-disk contract and recovery

On an opted-in FAT32 volume, three BPB-reserved sectors are used relative to the volume start:

- Sectors 2 and 3 contain identical, checksummed `NSFATJNL` version-1 markers. The marker names relative sector 4 as the record sector.
- Sector 4 is either all zero (clean) or a checksummed `NSJREC01` prepared record. The record identifies one FAT sector, a four-byte entry offset, and the new low 28-bit FAT value.

For an update, the kernel writes and reads back the redo record before changing either FAT copy. Recovery applies the recorded low 28 bits to each copy independently, retains each copy’s own high nibble, reads back the writes, and clears the record only after both copies match. Replaying the same record is idempotent. A one-sided/mismatched marker, a marker that retains `NSFATJNL` but fails validation, or an invalid pending record fails closed with `Fat32JournalCorrupt`. If neither marker validates, the kernel probes sector 4 for the `NSJREC01` signature so a pending record is not silently ignored when both marker signatures were lost. Otherwise an unmarked FAT32 volume follows the legacy path and reserved sectors are not written.

This is a one-entry journal: an individual FAT entry update is recoverable, but a sequence that changes several FAT entries or also updates directories/FSInfo is not one atomic transaction. The layout and opt-in marker are part of the volume-format contract; it is not an automatic conversion of existing volumes.

## Verification

Run the deterministic Host crash matrix from `kernel/northstar-kernel-x86_64`:

```sh
sh tests/run-fat32-crash-tests.sh
```

The current suite passes 64 tests. Its seven-operation matrix cuts power at all 72 sector-write boundaries and independently remounts every snapshot. A pending redo record is replayed at 36 cut points; the remounted FAT mirrors have zero low-bit divergence across the matrix. The suite also checks dropped writes, reported write errors, corrupt journals, compatibility with unmarked volumes, preservation of different high nibbles, and operation-specific results after remount.

The BIOS/QEMU runner also constructs a pending record with deliberately divergent FAT copies, cold-boots the kernel, and checks the disk image afterward:

```sh
sh tests/run-fat32-qemu.sh
```

That scenario verifies BIOS-time replay before the volume test runs, equality of all mirrored FAT low bits, independent high-nibble preservation, and clearing of the redo record. The optional user-ABI path is available through `NORTHSTAR_FAT32_USER_ABI_TEST=1 sh tests/run-fat32-qemu.sh`.

## Remaining limits

The Host matrix still observes five primary/backup FSInfo disagreement cut points and one rename cut where both names are visible. A cross-sector long-filename create can leave orphan VFAT slots; deletion can leave unreachable allocated clusters; and a torn directory sector is detected by the strict auditor but is not repaired. None of these structures is covered by the single-entry redo record, so FAT32 mutations as a whole are not crash-atomic or fully crash-safe.

The journal uses the existing sector write/read-back verification path. As the [Linux block writeback-cache documentation](https://docs.kernel.org/block/writeback_cache_control.html) explains, a successful read-back is distinct from a cache flush or Force Unit Access (FUA) durability guarantee. This driver does not currently expose a durable flush/FUA contract, so the implementation does not claim that an acknowledged record or FAT write has reached nonvolatile media. If all marker and record signatures are lost together, the on-disk opt-in cannot be identified. BIOS/QEMU cold boots test the kernel’s replay path on an image; they are not a physical-device power-loss guarantee. QEMU’s [blkdebug documentation](https://www.qemu.org/docs/master/devel/testing/blkdebug.html) describes request-level I/O error injection, while this milestone’s cut matrix injects deterministic Host writes and the BIOS test boots a prebuilt pending-record image.
