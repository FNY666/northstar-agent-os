# FAT32 crash recovery: mirrored-FAT redo and FSInfo rebuild

## Why this capability

The previous milestone made a single mirrored FAT32 FAT-entry update replayable, but the crash matrix still found five primary/backup FSInfo disagreements. FSInfo's free-cluster count and next-free value are advisory hints: the [FAT specification](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf) says they must be validated at mount and need not be kept consistent. Northstar can therefore safely reconstruct them from the FAT rather than trusting stale on-disk values. Crash-consistency research also documents that metadata operations can persist only partially and that rename atomicity bugs can lose or duplicate names ([FLYTRAP study](https://arxiv.org/html/2204.06066v1)).

## On-disk contract and recovery

On an opted-in FAT32 volume, three BPB-reserved sectors are used relative to the volume start:

- Sectors 2 and 3 contain identical, checksummed `NSFATJNL` version-1 markers. The marker names relative sector 4 as the record sector.
- Sector 4 is either all zero (clean) or a checksummed `NSJREC01` prepared record. The record identifies one FAT sector, a four-byte entry offset, and the new low 28-bit FAT value.

At mount, the kernel first replays a pending redo record idempotently into every FAT copy, preserving each copy's reserved high nibble. It then scans all valid cluster entries, checks mirrored FAT low bits agree, and derives the exact free-cluster count and first free cluster. Before writing FSInfo, a FAT mirror mismatch fails mount with `InvalidFatTable` and leaves both FSInfo sectors untouched. The kernel refreshes the primary and BPB-located backup FSInfo sectors; structurally invalid sectors are rebuilt with standard signatures and reserved bytes zeroed. Only changed sectors are written, through the existing write/read-back verification path. If power is lost between the FSInfo writes, the next mount rescans the FAT and repeats the repair.

The recovery behavior is opt-in: unmarked FAT32 volumes retain the legacy mount path and their reserved sectors remain untouched. A volume without a configured FSInfo sector needs no FSInfo repair.

## Verification

Run the deterministic Host crash matrix from `kernel/northstar-kernel-x86_64`:

```sh
sh tests/run-fat32-crash-tests.sh
```

The suite passes 65 tests. Its seven-operation matrix cuts power at all 72 sector-write boundaries and independently remounts every snapshot. A pending redo record is replayed at 36 cut points; remounted mirrored-FAT divergence and primary/backup FSInfo disagreement are both zero. A dedicated test injects power loss after each of the two FSInfo repair writes for both stale-valid and structurally invalid starting copies, then checks exact FAT-derived values, idempotent remount, and fail-closed behavior on an unrelated FAT mirror mismatch.

Run the BIOS/QEMU test:

```sh
sh tests/run-fat32-qemu.sh
```

Its pending-redo image deliberately gives the two FSInfo copies different stale values. A real BIOS boot through QEMU replays the FAT entry first; the test then checks all mirrored FAT low bits, per-copy high-nibble preservation, the cleared record, valid FSInfo signatures, and exact rebuilt count/first-free values from the resulting FAT. The optional user-ABI path is available through `NORTHSTAR_FAT32_USER_ABI_TEST=1 sh tests/run-fat32-qemu.sh`.

## Remaining limits

This does not make a multi-entry FAT32 operation crash-atomic. The known rename cut where both names are visible remains; cross-sector long-filename creation can leave orphan VFAT slots; and torn directory sectors are detected by the strict auditor but are not repaired. The mount-time FSInfo scan is proportional to the FAT size.

The journal uses sector write/read-back verification. A successful read-back is distinct from a cache flush or Force Unit Access durability guarantee, so this driver still does not claim that acknowledged writes reached nonvolatile media. BIOS/QEMU validates the boot and replay path against an image, not physical-device power-loss persistence.
