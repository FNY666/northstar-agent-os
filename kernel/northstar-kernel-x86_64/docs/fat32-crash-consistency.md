# FAT32 crash-consistency tests and current guarantees

## Run the Host harness

From `kernel/northstar-kernel-x86_64`, run:

```sh
sh tests/run-fat32-crash-tests.sh
```

The existing `tests/run-fat16-tests.sh` Host entry point also runs this suite. The harness executes the FAT32 `SectorDevice` mutation code against a deterministic sparse image. It cuts power after every sector write in representative `create`, `write`, `unlink`, `rmdir`, `remove-tree`, `rename`, and shell-`cp`-style `read + create + write` sequences. Every cut image is cloned into a fresh device and mounted independently. Additional cases tear a sector, return a dropped-write error at every mutation write, and model a device that acknowledges a dropped write. Single-sector, batched, and FAT32 mutation writes also read the target sector back directly from the device and compare its bytes with the requested sector.

The independent auditor checks FAT entry ranges and EOC-terminated allocated chains, including orphan allocations; directory/file cross-links; directory dot entries; short-name records; VFAT ordinals/checksums; primary and backup FSInfo signatures/count/hint ranges; and mirrored FAT sector equality when mirroring is enabled. It also checks data returned from an incompletely completed write/copy against the expected payload so bytes left in a reused free cluster are not exposed through the file's published size.

## Observed matrix

The deterministic Host run covers 48 sector-cut points across the seven mutation sequences and 48 reported-write-error points. Reported errors return through the existing rollback paths and restore the tested metadata to a coherent state. The auditor also detected the following current crash windows:

- **Mirrored FAT copies are not crash-atomic:** 12 of the sector-cut snapshots have one FAT sector different between the mirrored copies. Each difference is reported as a strict `FatMirrorMismatch` violation. The reachable chains in those representative snapshots remain valid when checked independently in each copy.
- **Rename is not old-or-new atomic:** one cut exposes both the old and new names for the same file, so the auditor reports a cross-link. Runtime write-error rollback tests do not cover a power loss between those writes.
- **A long-name create can leave orphan VFAT slots:** one cut in the cross-sector LFN case leaves the LFN sequence without its short entry. The harness detects the malformed relationship.
- **FSInfo copies can disagree:** five cut snapshots have different primary and backup free-count/hint bytes. Both copies still have valid signatures and in-range fields; these counts/hints are advisory, not a transaction record.
- **Acknowledged dropped writes are verified by read-back:** a byte mismatch returns `WriteVerificationFailed`; a read-back error returns a device error. The silent-drop matrix checks 49 write points over eight operations. Each result must either be an error with a clean structural audit or a success whose operation-specific postcondition holds after independent remount. One injected drop rewrote bytes that were already present, so the operation correctly completed as an idempotent no-op.
- **Torn sectors are not repaired:** a simulated six-byte prefix write leaves a malformed short-name record, which the strict auditor flags after remount.

The Host suite passes by asserting these exact current limitations and failing on unrelated or additional invariant failures; it does not treat the known mirror, rename, or LFN windows as crash-safe. It also fails if any silent-drop case returns success without satisfying the complete operation-specific postcondition after independent remount. For the tested empty-file growth and `cp` sequence, a cut leaves either the old empty length or the fully published payload, and no bytes beyond the published size from the prior free-cluster contents become readable. This does not make in-place overwrite or a multi-sector mutation atomic.

## What this version does and does not guarantee

The mutation APIs validate their inputs and attempt rollback when a sector write returns an error. The cut matrix supports a narrower structural statement for its representative cases: apart from the explicitly reported FAT-mirror, rename, and cross-sector-LFN windows, it found no invalid reachable chain, unrelated cross-link, malformed dot entry, or invalid FSInfo field. `unlink`, `rmdir`, and `remove-tree` hide their parent entry before freeing clusters, so a power cut can leave allocated orphan clusters, but the tested paths do not leave a visible deleted target pointing into a partially freed chain. File growth now links newly allocated clusters tail-first; in the tested cuts this avoids an allocated cluster pointing to a still-free successor.

This driver and its accepted FAT32 volume format have no durable transaction journal. Adding a journal in otherwise reserved FAT sectors would require an explicit on-disk layout/compatibility contract and enough recoverable log capacity for multi-sector operations; neither exists in this version. Consequently the implementation does **not** promise rename old-or-new atomicity, multi-sector VFAT atomicity, mirrored-FAT equality after arbitrary power loss, or repair of torn sectors. Read-back detects only a mismatch observable through the device read path at verification time: it does not prove stable-media durability, protect against dishonest/cached reads, or detect a write lost after verification. QEMU cold-boot tests verify ordinary persistence; they are not a substitute for the Host fault-cut model or a physical-device power-loss guarantee.
