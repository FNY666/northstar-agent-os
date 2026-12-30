# FAT32 crash recovery: journaled rename, write barriers, and FSInfo rebuild

## Why rename recovery matters

The earlier FAT32 redo journal protected a single FAT-entry update and could rebuild stale FSInfo hints, but the crash matrix still exposed a rename state in which the old and new names were both present. That is a user-visible metadata inconsistency, not just a stale allocation hint. Crash-consistency research has documented how partially persistent rename metadata can lose or duplicate names ([FLYTRAP](https://arxiv.org/html/2204.06066v1)). The Microsoft FAT specification describes VFAT long names as ordered 32-byte directory entries tied to a short entry by ordinal and checksum, so recovery must preserve the entire set of directory sectors touched by a rename ([FAT specification](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)).

The next durability gap was below the filesystem: sector read-back can see a device's volatile cache and cannot order writes on persistent media. Linux's ext4 journal description makes the same distinction: journal payload is flushed before the commit record, and home blocks are written before that record is retired ([ext4 journal documentation](https://docs.kernel.org/filesystems/ext4/journal.html)). Northstar now defines every successful `SectorDevice::write_sector` and `write_sectors` call as durable. ATA writes already use the IDENTIFY-gated FLUSH CACHE command, matching Linux libata's cache-flush path ([libata documentation](https://docs.kernel.org/driver-api/libata.html)); the adapter now follows successful VirtIO and NVMe write requests with their supported flush command and returns any flush error as a failed write operation.

## V1 and V2 on-disk formats

Both journal versions are opt-in. Northstar does not provision either version: a formatter or an explicit provisioning step must put two identical, checksummed `NSFATJNL` markers in BPB-reserved sectors 2 and 3, relative to the volume start. A missing marker pair leaves the legacy mount path in place and does not cause journal writes. If a marker claims journal magic but is invalid, mismatched, or incompatible with the BPB, mount fails closed.

- **V1** keeps the legacy single mirrored-FAT-entry redo record in reserved sector 4 (`NSJREC01`). V1 marker reserved bytes retain their earlier accepted semantics for compatibility.
- **V2** uses the same marker locations with version 2. Marker offsets are: bytes 0–7 magic; 8–9 version; 10–11 descriptor-sector index (4); 12–13 image start (8); 14–15 image count (8); 16–17 maximum patch count (8); 18–507 zero; 508–511 CRC32. The duplicate markers must match byte-for-byte.

A V2 volume reserves sector 4 for a `NSJDIR02` descriptor and sectors 8–15 for up to eight full 512-byte after-images. Sector 5 remains unused; conventional backup boot and FSInfo locations 6 and 7 remain available. V2 is rejected unless the FAT begins at or after sector 16 and BPB FSInfo, backup boot, and backup FSInfo locations do not overlap journal sectors 2–4 or 8–15. Provisioning must preserve the BPB geometry and avoid allocating any journal-reserved sectors to another purpose.

The descriptor layout is: bytes 0–7 magic; 8–9 version 2; 10–11 prepared flag 1; 12–13 patch count (1–8); 14–15 zero; 16–19 volume start LBA; 20–23 total volume sectors; 24–27 data-area start; 28–31 zero. Each 12-byte entry from byte 32 contains a volume-relative target LBA (`u32`), after-image index (`u16`), zero reserved field (`u16`), and after-image CRC32 (`u32`). Unused descriptor bytes are zero; bytes 508–511 hold the descriptor CRC32. Each referenced image lives at relative sector `8 + image_index`.

## Rename commit and replay

For a V2-enabled volume, rename writes every directory-sector after-image to sectors 8–15 and reads each back. `SectorDevice::flush` means that, on success, every earlier accepted write is durable; a flush error means the durable state is uncertain and stops the transaction. The required order is **redo images → flush → commit descriptor → flush → home-sector after-images → flush → clear descriptor → flush**. The descriptor is the commit point: before its flush succeeds, home directory sectors are unchanged; after it is durable, replay writes the listed full-sector after-images to their home sectors. A move of a directory includes its `..` entry in the same transaction. Replay verifies all descriptor and image checksums before touching home sectors, checks that every target is a sector belonging to a directory reachable through the current/post-rename directory tree, and overlays the after-images while doing that check so a partially applied rename remains discoverable. A pending record is replayed before reads or mutations through the same mounted `Volume`, as well as during mount. Replaying the same committed record is idempotent.

A torn or corrupt committed descriptor/image is rejected before home-sector writes. A torn home-sector write is detected by read-back and remains replayable from the retained descriptor. This is a bounded rename facility, not a general transaction manager: directory-sector renames that need more than eight after-images fail rather than silently dropping patches.

V1 FAT redo remains supported and uses the analogous **redo record → flush → mirrored FAT homes → flush → clear record → flush** order. After journal recovery, mount can rebuild primary and BPB-located backup FSInfo from the FAT. FSInfo free-cluster count and next-free values are advisory hints, and backup locations are BPB-defined ([FAT specification](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)). A FAT mirror mismatch fails closed before FSInfo repair; if power stops during FSInfo updates, the next mount rescans the FAT and repeats the repair.

## Verification

From `kernel/northstar-kernel-x86_64`, run:

```sh
sh tests/run-fat16-tests.sh
sh tests/run-fat32-crash-tests.sh
sh tests/run-fat32-qemu.sh
NORTHSTAR_FAT32_USER_ABI_TEST=1 sh tests/run-fat32-qemu.sh
NORTHSTAR_FAT32_USER_ABI_TEST=1 NORTHSTAR_VIRTIO_BLK_TEST=1 sh tests/run-fat32-qemu.sh
NORTHSTAR_FAT32_USER_ABI_TEST=1 NORTHSTAR_NVME_BLK_TEST=1 sh tests/run-fat32-qemu.sh
sh tests/run-ata-pio-qemu.sh
```

The FAT16 runner checks 198 regressions, including write/flush ordering and both write and flush error propagation. The FAT32 suite has 76 tests, including 73 sector-write cut points across a seven-operation matrix, all eight write/flush cut points of a buffered V2 rename, and eight ambiguous flush-error cases (persisted and dropped outcomes at each of four barriers). It also checks reported failures, silent dropped writes, repeated replay failures, malformed/torn journal records, reserved-area geometry, V1 marker compatibility, and live reads after a failed rename. The existing write-cut matrix reports zero rename states with both names visible, zero FAT-mirror divergence, and zero primary/backup FSInfo disagreement. A separate multi-sector directory move test covers long-name sectors and `..` at every write cut. The `fsck.fat` checker can independently flag cross-links and orphaned chains, but such a check is complementary evidence, not proof of rename atomicity ([fsck.fat manual](https://man7.org/linux/man-pages/man8/fsck.fat.8.html)).

The FAT32 QEMU runner exercises the BIOS boot path and root-shell integration. Its recovery fixture comes from the Rust crash harness at the commit point: `OLD.BIN` is still visible and at least one declared home-sector target differs from its redo image. A real BIOS boot enters the root rename ABI, which mounts and replays the pending transaction; the test compares the entire resulting hybrid disk byte-for-byte with the expected redo result and checks that the old name is gone, the new name and payload are intact, and the descriptor is clear. The environment-variable form also runs the user-ABI path. In VirtIO and NVMe writeback modes, the user-ABI boot writes the existing FAT32 boot-sector bytes back to the same LBA and requires a successful flush-count increase while preserving the disk image exactly. The ATA PIO QEMU runner checks the IRQ-driven IDENTIFY/read/write/FLUSH CACHE path, multi-sector transfers, cold-restart persistence, and error handling. BIOS/QEMU checks software-visible behavior against emulated disks; it is not a physical power-loss test.

## What this does not promise

- Journaling applies only to explicitly provisioned V2 volumes and supported rename directory-sector sets. V1, unmarked volumes, and non-rename FAT32 operations retain their existing behavior; multi-step create, write, unlink, and directory operations are not thereby made crash-atomic.
- Replay's directory-ownership walk is bounded to 4096 directory entries per visited directory and 4096 queued directory clusters; volumes exceeding either validation bound fail closed while a V2 record is pending.
- A sector torn during descriptor publication fails closed; torn directory home sectors are detected by the strict auditor but are not reconstructed from fragments. Ordinary multi-sector long-name creation can still leave orphan VFAT entries after a crash.
- No lock or cross-OS coordination protects a volume while a V2 descriptor is pending. The volume must remain exclusively controlled by Northstar until replay completes; another writer must not alter its FAT or directories in that interval.
- CRCs detect accidental/torn changes; they are not authentication. A modified disk with deliberately recomputed checksums is not a cryptographic threat model for this journal.
- The `SectorDevice::flush` contract applies only where the adapter implements a real persistence barrier; synchronous memory-backed tests use a no-op because their writes are already durable. Northstar's ATA adapter requires IDENTIFY-reported FLUSH CACHE support and waits for the command to complete. The ATA driver's existing sector-write APIs also flush each write, so journal barriers add explicit ordering checks rather than removing that durability behavior. Emulated BIOS/QEMU tests and a successful ATA flush command do not prove that every physical device/controller honors power-loss persistence as expected; sector read-back remains verification, not a substitute for flush.
