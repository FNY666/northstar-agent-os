#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat32-qemu.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
FAT32_USER_ABI_TEST=${NORTHSTAR_FAT32_USER_ABI_TEST:-0}
VIRTIO_BLK_TEST=${NORTHSTAR_VIRTIO_BLK_TEST:-0}
NVME_BLK_TEST=${NORTHSTAR_NVME_BLK_TEST:-0}
case "$FAT32_USER_ABI_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_FAT32_USER_ABI_TEST must be 0 or 1" >&2; exit 1 ;;
esac
case "$VIRTIO_BLK_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_VIRTIO_BLK_TEST must be 0 or 1" >&2; exit 1 ;;
esac
case "$NVME_BLK_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_NVME_BLK_TEST must be 0 or 1" >&2; exit 1 ;;
esac
if [ "$VIRTIO_BLK_TEST" = 1 ] && [ "$NVME_BLK_TEST" = 1 ]; then
  echo "VirtIO and NVMe test modes are mutually exclusive" >&2
  exit 1
fi
if [ "$NVME_BLK_TEST" = 1 ] && [ "$FAT32_USER_ABI_TEST" != 1 ]; then
  echo "NVMe BIOS/QEMU persistence requires NORTHSTAR_FAT32_USER_ABI_TEST=1" >&2
  exit 1
fi
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" timeout python3 sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required FAT32 QEMU test tool not found: $tool" >&2
    exit 1
  }
done

unset NORTHSTAR_USER_ELF NORTHSTAR_FAT16_BOOT NORTHSTAR_FAT16_TEST \
  NORTHSTAR_FAT16_USER_ABI_TEST NORTHSTAR_FAT16_PROCESS_TEST \
  NORTHSTAR_FAT32_TEST NORTHSTAR_FAT32_USER_ABI_TEST \
  NORTHSTAR_NVME_BLK_TEST \
  NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST \
  NORTHSTAR_IDLE_TASK_TEST NORTHSTAR_PROCESS_LIFECYCLE_TEST \
  NORTHSTAR_USER_FAULT_TEST NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST \
  NORTHSTAR_KERNEL_EXCEPTION_TEST NORTHSTAR_FRAME_ALLOCATOR_TEST \
  NORTHSTAR_HIGH_FRAME_TEST NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST || true

if [ "$FAT32_USER_ABI_TEST" = 1 ]; then
  NORTHSTAR_FAT32_USER_ABI_TEST=1 \
    NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
    sh "$ROOT/build.sh"
else
  NORTHSTAR_FAT32_TEST=1 \
    NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
    sh "$ROOT/build.sh"
fi

FLOPPY="$BUILD_DIR/build/northstar-kernel.img"
DISK="$BUILD_DIR/fat32-primary-master.raw"
SERIAL="$BUILD_DIR/kernel.serial"
run_fat32_bios() {
  disk_path=$1
  serial_path=$2
  if [ "$NVME_BLK_TEST" = 1 ]; then
    timeout "$TIMEOUT" "$QEMU" \
      -machine pc,accel=tcg \
      -cpu max \
      -m 64M \
      -drive "file=$FLOPPY,format=raw,if=floppy" \
      -drive "file=$disk_path,format=raw,if=none,id=northstar_nvme,cache=writeback" \
      -device nvme,drive=northstar_nvme,serial=NORTHSTAR-TEST-00001 \
      -boot order=a \
      -serial "file:$serial_path" \
      -monitor none \
      -display none \
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  elif [ "$VIRTIO_BLK_TEST" = 1 ]; then
    timeout "$TIMEOUT" "$QEMU" \
      -machine pc,accel=tcg \
      -cpu max \
      -m 64M \
      -drive "file=$FLOPPY,format=raw,if=floppy" \
      -drive "file=$disk_path,format=raw,if=none,id=northstar_disk,cache=writeback" \
      -device virtio-blk-pci,drive=northstar_disk,disable-legacy=on \
      -boot order=a \
      -serial "file:$serial_path" \
      -monitor none \
      -display none \
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  else
    timeout "$TIMEOUT" "$QEMU" \
      -machine pc,accel=tcg \
      -cpu max \
      -m 64M \
      -drive "file=$FLOPPY,format=raw,if=floppy" \
      -drive "file=$disk_path,format=raw,if=ide,index=0" \
      -boot order=a \
      -serial "file:$serial_path" \
      -monitor none \
      -display none \
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  fi
}
python3 - "$DISK" "$FAT32_USER_ABI_TEST" <<'PY'
from pathlib import Path
import struct
import sys
import zlib

image_path = Path(sys.argv[1])
enable_journal = sys.argv[2] == "1"
SECTOR = 512
VOLUME_START = 2048
RESERVED = 32
FAT_SECTORS = 513
FAT_COUNT = 2
CLUSTERS = 65_525
TOTAL_SECTORS = RESERVED + FAT_COUNT * FAT_SECTORS + CLUSTERS
DEVICE_SECTORS = VOLUME_START + TOTAL_SECTORS + 8
DATA_START = RESERVED + FAT_COUNT * FAT_SECTORS
ROOT_CLUSTER = 7

with image_path.open("wb") as image:
    image.truncate(DEVICE_SECTORS * SECTOR)


def write_sector(lba: int, payload: bytes) -> None:
    if len(payload) != SECTOR:
        raise SystemExit(f"sector {lba} has {len(payload)} bytes")
    with image_path.open("r+b") as image:
        image.seek(lba * SECTOR)
        image.write(payload)


mbr = bytearray(SECTOR)
partition = 446
mbr[partition + 4] = 0x0C
struct.pack_into("<I", mbr, partition + 8, VOLUME_START)
struct.pack_into("<I", mbr, partition + 12, TOTAL_SECTORS)
mbr[510:512] = b"\x55\xaa"
write_sector(0, mbr)

boot = bytearray(SECTOR)
boot[0:3] = b"\xeb\x58\x90"
boot[3:11] = b"NORTHSTR"
struct.pack_into("<H", boot, 11, SECTOR)
boot[13] = 1
struct.pack_into("<H", boot, 14, RESERVED)
boot[16] = FAT_COUNT
struct.pack_into("<H", boot, 17, 0)
struct.pack_into("<H", boot, 19, 0)
boot[21] = 0xF8
struct.pack_into("<H", boot, 22, 0)
struct.pack_into("<I", boot, 28, VOLUME_START)
struct.pack_into("<I", boot, 32, TOTAL_SECTORS)
struct.pack_into("<I", boot, 36, FAT_SECTORS)
struct.pack_into("<H", boot, 40, 0)
struct.pack_into("<H", boot, 42, 0)
struct.pack_into("<I", boot, 44, ROOT_CLUSTER)
struct.pack_into("<H", boot, 48, 1)
struct.pack_into("<H", boot, 50, 6)
boot[64] = 0x80
boot[66] = 0x29
struct.pack_into("<I", boot, 67, 0x4E535441)
boot[71:82] = b"NORTHSTAR  "
boot[82:90] = b"FAT32   "
boot[510:512] = b"\x55\xaa"
write_sector(VOLUME_START, boot)
write_sector(VOLUME_START + 6, bytes(boot))

fsinfo = bytearray(SECTOR)
struct.pack_into("<I", fsinfo, 0, 0x41615252)
struct.pack_into("<I", fsinfo, 484, 0x61417272)
struct.pack_into("<I", fsinfo, 488, 0xFFFFFFFF)
struct.pack_into("<I", fsinfo, 492, 0xFFFFFFFF)
fsinfo[510:512] = b"\x55\xaa"
write_sector(VOLUME_START + 1, fsinfo)
write_sector(VOLUME_START + 7, fsinfo)

if enable_journal:
    # Provision the opt-in V2 redo journal in reserved sectors 2–15 so the
    # user-ABI mutation path exercises real device FLUSH requests. Keep the
    # paired markers byte-identical and leave the descriptor/images zeroed.
    marker = bytearray(SECTOR)
    marker[:8] = b"NSFATJNL"
    struct.pack_into("<HHHHH", marker, 8, 2, 4, 8, 8, 8)
    struct.pack_into("<I", marker, 508, zlib.crc32(marker[:508]))
    write_sector(VOLUME_START + 2, bytes(marker))
    write_sector(VOLUME_START + 3, bytes(marker))
    print("Provisioned matching FAT32 V2 journal markers at relative sectors 2 and 3")

fat = bytearray(FAT_SECTORS * SECTOR)
fat_values = {
    0: 0x0FFFFFF8,
    1: 0x0FFFFFFF,
    2: 0x0FFFFFFF,
    3: 4,
    4: 0x0FFFFFFF,
    5: 0x0FFFFFFF,
    6: 0x0FFFFFFF,
    ROOT_CLUSTER: 0x0FFFFFFF,
}
# Force the allocator to skip occupied clusters between each free cluster it needs.
for cluster in (8, 10, 12, 14, 16, 18, 20):
    fat_values[cluster] = 0x0FFFFFFF
for cluster, value in fat_values.items():
    # Reserved high bits are set intentionally; FAT32 readers must mask them.
    struct.pack_into("<I", fat, cluster * 4, 0xA0000000 | value)
for copy in range(FAT_COUNT):
    first_lba = VOLUME_START + RESERVED + copy * FAT_SECTORS
    for sector_index in range(FAT_SECTORS):
        start = sector_index * SECTOR
        write_sector(first_lba + sector_index, bytes(fat[start:start + SECTOR]))

# Reserved high bits differ by mirror and must survive each allocated link update.
with image_path.open("r+b") as image:
    for copy, high_bits in enumerate((0xA0000000, 0xB0000000)):
        for cluster in (9, 11, 13, 15, 17, 19, 21):
            byte_offset = cluster * 4
            lba = VOLUME_START + RESERVED + copy * FAT_SECTORS + byte_offset // SECTOR
            image.seek(lba * SECTOR)
            sector = bytearray(image.read(SECTOR))
            struct.pack_into("<I", sector, byte_offset % SECTOR, high_bits)
            image.seek(lba * SECTOR)
            image.write(sector)


def short_checksum(alias: bytes) -> int:
    checksum = 0
    for byte in alias:
        checksum = (((checksum & 1) << 7) | (checksum >> 1))
        checksum = (checksum + byte) & 0xFF
    return checksum


def lfn_entry(name: str, alias: bytes) -> bytes:
    offsets = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
    units = list(struct.unpack("<" + "H" * (len(name.encode("utf-16le")) // 2), name.encode("utf-16le")))
    units.append(0)
    if len(units) > 13:
        raise SystemExit("BIOS fixture LFN needs more than one entry")
    units.extend([0xFFFF] * (13 - len(units)))
    entry = bytearray(32)
    entry[0] = 0x41
    entry[11] = 0x0F
    entry[12] = 0
    entry[13] = short_checksum(alias)
    struct.pack_into("<H", entry, 26, 0)
    for unit, offset in zip(units, offsets):
        struct.pack_into("<H", entry, offset, unit)
    return bytes(entry)


def directory_entry(alias: bytes, attributes: int, cluster: int, size: int) -> bytes:
    if len(alias) != 11:
        raise SystemExit(f"invalid short alias {alias!r}")
    entry = bytearray(32)
    entry[:11] = alias
    entry[11] = attributes
    struct.pack_into("<H", entry, 20, cluster >> 16)
    struct.pack_into("<H", entry, 26, cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


alias = b"FILE~1  TXT"
root = bytearray(SECTOR)
root[0:32] = lfn_entry("文档😀.TXT", alias)
root[32:64] = directory_entry(alias, 0x20, 3, 700)
root[64:96] = directory_entry(b"NESTED     ", 0x10, 5, 0)
root[96:128] = directory_entry(b"PAGE1   BIN", 0x20, 0, 0)
write_sector(VOLUME_START + DATA_START + ROOT_CLUSTER - 2, bytes(root))

nested = bytearray(SECTOR)
nested[0:32] = directory_entry(b"CHILD   TXT", 0x20, 6, 4)
write_sector(VOLUME_START + DATA_START + 5 - 2, bytes(nested))
child = bytearray(SECTOR)
child[:4] = b"nest"
write_sector(VOLUME_START + DATA_START + 6 - 2, bytes(child))

content = bytes(((index * 17 + 3) & 0xFF) for index in range(700))
write_sector(VOLUME_START + DATA_START + 3 - 2, content[:SECTOR])
write_sector(VOLUME_START + DATA_START + 4 - 2, content[SECTOR:] + bytes(SECTOR - (len(content) - SECTOR)))
for index, cluster in enumerate((9, 11, 13, 15, 17, 19, 21)):
    pattern = bytes([0x90 + index]) * SECTOR
    write_sector(VOLUME_START + DATA_START + cluster - 2, pattern)
print(f"FAT32 test disk: {image_path} sectors={DEVICE_SECTORS} partition_lba={VOLUME_START} clusters={CLUSTERS}")
PY

BEFORE=$(sha256sum "$DISK" | awk '{print $1}')
set +e
run_fat32_bios "$DISK" "$SERIAL"
STATUS=$?
set -e

printf 'QEMU FAT32 BIOS serial output:\n'
cat "$SERIAL"
if [ "$STATUS" -ne 33 ]; then
  echo "QEMU FAT32 BIOS test exited with status $STATUS (expected 33)" >&2
  exit 1
fi
if [ "$NVME_BLK_TEST" = 1 ]; then
  if ! grep -Fq 'NORTHSTAR_NVME_READY' "$SERIAL"; then
    echo "NVMe-only controller did not initialize" >&2
    exit 1
  fi
elif [ "$VIRTIO_BLK_TEST" = 1 ]; then
  if ! grep -Fq 'NORTHSTAR_VIRTIO_BLK_READY' "$SERIAL"; then
    echo "modern-only VirtIO block device did not initialize" >&2
    exit 1
  fi
else
  if ! grep -Fq 'NORTHSTAR_STORAGE_BACKEND_READY kind=ata_pio' "$SERIAL"; then
    echo "ATA fallback backend did not initialize" >&2
    exit 1
  fi
fi
if [ "$FAT32_USER_ABI_TEST" = 1 ]; then
  for marker in \
    'NORTHSTAR_FAT32_USER_ABI_VOLUME_READY start_lba=2048 root_cluster=7 root_writable=1' \
    'NORTHSTAR_FAT32_USER_ABI_TASK_IDENTITY task=2 principal=OS_ROOT task=3 principal=untrusted' \
    'NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=floppy' \
    'NORTHSTAR_FAT32_USER_ABI_KERNEL_OK root_exit=0 untrusted_exit=0 root_authorized=1 untrusted_denied=1 fault=0'; do
    if ! grep -Fq "$marker" "$SERIAL"; then
      echo "required FAT32 user ABI BIOS verification marker missing: $marker" >&2
      exit 1
    fi
  done
  if [ "$VIRTIO_BLK_TEST" = 1 ] && ! grep -Eq 'virtio_flushes=[1-9][0-9]*' "$SERIAL"; then
    echo "FAT32 user ABI mutation did not complete any VirtIO FLUSH requests" >&2
    exit 1
  fi
  if [ "$NVME_BLK_TEST" = 1 ] && ! grep -Eq 'nvme_flushes=[1-9][0-9]*' "$SERIAL"; then
    echo "FAT32 user ABI mutation did not complete any NVMe FLUSH requests" >&2
    exit 1
  fi
  if [ "$VIRTIO_BLK_TEST" = 1 ] && ! grep -Eq 'NORTHSTAR_FAT32_USER_ABI_DURABILITY_PROBE backend=virtio flush_delta=[1-9][0-9]* unchanged=1' "$SERIAL"; then
    echo "same-sector VirtIO write did not complete a FLUSH without changing the disk image" >&2
    exit 1
  fi
  if [ "$NVME_BLK_TEST" = 1 ] && ! grep -Eq 'NORTHSTAR_FAT32_USER_ABI_DURABILITY_PROBE backend=nvme flush_delta=[1-9][0-9]* unchanged=1' "$SERIAL"; then
    echo "same-sector NVMe write did not complete a FLUSH without changing the disk image" >&2
    exit 1
  fi
else
  if ! grep -Fq 'NORTHSTAR_FAT32_QEMU_OK start_lba=2048 root_cluster=7 unicode_path=1 directory_pagination=1 nested_lookup=1 cross_cluster_read=1 readonly=1' "$SERIAL"; then
    echo "required FAT32 BIOS verification marker missing" >&2
    exit 1
  fi
fi
if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)|NORTHSTAR_FAT32_QEMU_FAIL|NORTHSTAR_FAT32_USER_ABI_(FAIL|KERNEL_FAIL)' "$SERIAL"; then
  echo "kernel reported a failure during FAT32 BIOS verification" >&2
  exit 1
fi
FIRST_AFTER=$(sha256sum "$DISK" | awk '{print $1}')
if [ "$FAT32_USER_ABI_TEST" = 1 ]; then
  if [ "$BEFORE" = "$FIRST_AFTER" ]; then
    echo "FAT32 disk image did not change during the ABI mutation boot" >&2
    exit 1
  fi
  python3 - "$DISK" <<'PY'
from pathlib import Path
import struct
import sys

image = Path(sys.argv[1]).read_bytes()
for lba in (2048 + 1, 2048 + 7):
    sector = image[lba * 512:(lba + 1) * 512]
    if len(sector) != 512:
        raise SystemExit(f"missing FAT32 FSInfo copy at LBA {lba}")
    signatures = (
        struct.unpack_from("<I", sector, 0)[0],
        struct.unpack_from("<I", sector, 484)[0],
        struct.unpack_from("<I", sector, 508)[0],
    )
    values = (struct.unpack_from("<I", sector, 488)[0], struct.unpack_from("<I", sector, 492)[0])
    if signatures != (0x41615252, 0x61417272, 0xAA550000) or values != (65_493, 34):
        raise SystemExit(f"FAT32 FSInfo copy at LBA {lba} is incorrect: signatures={signatures!r} values={values!r}")

VOLUME_START = 2048
RESERVED = 32
FAT_SECTORS = 513
DATA_START = RESERVED + 2 * FAT_SECTORS
ROOT_CLUSTER = 7
SECTORS_PER_CLUSTER = image[VOLUME_START * 512 + 13]
if SECTORS_PER_CLUSTER == 0:
    raise SystemExit("FAT32 image has an invalid zero sectors-per-cluster value")
chain = (9, 11, 13, 15, 17, 19, 21)
for copy, high_bits in enumerate((0xA0000000, 0xB0000000)):
    fat_start = VOLUME_START + RESERVED + copy * FAT_SECTORS
    for index, cluster in enumerate(chain):
        entry = struct.unpack_from("<I", image, (fat_start * 512) + cluster * 4)[0]
        expected_next = chain[index + 1] if index + 1 < len(chain) else 0x0FFFFFFF
        if entry & 0xF0000000 != high_bits or entry & 0x0FFFFFFF != expected_next:
            raise SystemExit(f"FAT copy {copy} cluster {cluster} has an incorrect value: 0x{entry:08x}")

root_lba = VOLUME_START + DATA_START + ROOT_CLUSTER - 2
root = image[root_lba * 512:(root_lba + 1) * 512]
file_entry = root[5 * 32:6 * 32]
if file_entry[:11] != b"ABI-DATABIN" or struct.unpack_from("<I", file_entry, 28)[0] != 3500:
    raise SystemExit(f"fragmented file directory entry is incorrect: {file_entry[:32]!r}")
start_cluster = (struct.unpack_from("<H", file_entry, 20)[0] << 16) | struct.unpack_from("<H", file_entry, 26)[0]
if start_cluster != chain[0]:
    raise SystemExit(f"fragmented file starts at cluster {start_cluster}, expected {chain[0]}")
file_data = b"".join(
    image[(VOLUME_START + DATA_START + cluster - 2) * 512:(VOLUME_START + DATA_START + cluster - 1) * 512]
    for cluster in chain
)
expected_data = b"FAT32-REBOOT" + b"\x5a" * 3488
if file_data[:3500] != expected_data:
    raise SystemExit("fragmented file contents do not match the ABI write/readback payload")
if file_data[3500:3584] != bytes([0x96]) * 84:
    raise SystemExit("partial-sector growth did not preserve the final sector tail")
def fat_value(copy: int, cluster: int) -> int:
    fat_start = VOLUME_START + RESERVED + copy * FAT_SECTORS
    return struct.unpack_from("<I", image, fat_start * 512 + cluster * 4)[0]

free_clusters = []
for cluster in range(2, 65_527):
    primary = fat_value(0, cluster) & 0x0FFFFFFF
    backup = fat_value(1, cluster) & 0x0FFFFFFF
    if primary != backup:
        raise SystemExit(f"FAT mirrors disagree at cluster {cluster} after deletion")
    if primary == 0:
        free_clusters.append(cluster)
if len(free_clusters) != 65_493 or free_clusters[0] != 34:
    raise SystemExit(f"unexpected free-cluster count/hint after reuse: count={len(free_clusters)} first={free_clusters[:1]}")
if fat_value(0, 22) & 0x0FFFFFFF != 0x0FFFFFFF or fat_value(1, 22) & 0x0FFFFFFF != 0x0FFFFFFF:
    raise SystemExit("the replacement file did not reuse deleted cluster 22 in both FAT mirrors")
for cluster in range(23, 34):
    if fat_value(0, cluster) & 0x0FFFFFFF < 0x0FFFFFF8 or fat_value(1, cluster) & 0x0FFFFFFF < 0x0FFFFFF8:
        raise SystemExit(f"new directory/file cluster {cluster} is not allocated in both FAT mirrors")
if fat_value(0, 34) & 0x0FFFFFFF != 0 or fat_value(1, 34) & 0x0FFFFFFF != 0:
    raise SystemExit("the first free cluster after recursive deletion/reuse and rename fixture creation should be 34")
for lba in (VOLUME_START + 1, VOLUME_START + 7):
    info = image[lba * 512:(lba + 1) * 512]
    values = (struct.unpack_from("<I", info, 488)[0], struct.unpack_from("<I", info, 492)[0])
    if values != (len(free_clusters), free_clusters[0]):
        raise SystemExit(f"FSInfo at LBA {lba} does not match the FAT: {values!r}")

active_short_names = []
active_long_names = []
lfn_records = []
lfn_offsets = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
for offset in range(0, len(root), 32):
    record = root[offset:offset + 32]
    if record[0] == 0:
        break
    if record[0] == 0xE5:
        lfn_records = []
        continue
    if record[11] == 0x0F:
        lfn_records.append(record)
        continue
    active_short_names.append(record[:11])
    if lfn_records:
        units = []
        for lfn in sorted(lfn_records, key=lambda item: item[0] & 0x1F):
            units.extend(struct.unpack_from("<H", lfn, field)[0] for field in lfn_offsets)
        name_bytes = bytearray()
        for unit in units:
            if unit in (0, 0xFFFF):
                break
            name_bytes += struct.pack("<H", unit)
        active_long_names.append(name_bytes.decode("utf-16le"))
    lfn_records = []

def directory_entries(first_cluster: int):
    contents = bytearray()
    visited = set()
    cluster = first_cluster
    while True:
        if cluster < 2 or cluster > 65_526 or cluster in visited:
            raise SystemExit(f"invalid or cyclic directory chain at cluster {cluster}")
        visited.add(cluster)
        lba = VOLUME_START + DATA_START + (cluster - 2) * SECTORS_PER_CLUSTER
        start = lba * 512
        size = SECTORS_PER_CLUSTER * 512
        contents.extend(image[start:start + size])
        next_cluster = fat_value(0, cluster) & 0x0FFFFFFF
        if next_cluster >= 0x0FFFFFF8:
            break
        cluster = next_cluster

    entries = []
    pending_lfn = []
    for offset in range(0, len(contents), 32):
        record = contents[offset:offset + 32]
        if record[0] == 0:
            break
        if record[0] == 0xE5:
            pending_lfn = []
            continue
        if record[11] == 0x0F:
            pending_lfn.append(record)
            continue
        long_name = None
        if pending_lfn:
            units = []
            for lfn in sorted(pending_lfn, key=lambda item: item[0] & 0x1F):
                units.extend(struct.unpack_from("<H", lfn, field)[0] for field in lfn_offsets)
            name_bytes = bytearray()
            for unit in units:
                if unit in (0, 0xFFFF):
                    break
                name_bytes += struct.pack("<H", unit)
            long_name = name_bytes.decode("utf-16le")
        entries.append((long_name, record))
        pending_lfn = []
    return entries

if b"DELSHORTBIN" in active_short_names or "DELETE-LONG.TXT" in active_long_names:
    raise SystemExit("a deleted short or long directory entry remains active after cold boot")
if b"TMPDIR     " in active_short_names:
    raise SystemExit("the removed root-level 8.3 directory TMPDIR remains active after cold boot")
if "Tree😀" in active_long_names:
    raise SystemExit("the recursively deleted Unicode tree remains active after cold boot")
root_entries = directory_entries(ROOT_CLUSTER)
if any((record[11] & 0x10) and record[:8].startswith(b"TREE") for _, record in root_entries):
    raise SystemExit("a short-name alias for the recursively deleted tree remains active")
if "TREE-DONE.FLG" not in active_long_names:
    raise SystemExit("the tree-test completion marker did not persist across cold boot")
recycle_entries = [record for _, record in root_entries if record[:11] == b"RECYCLE    "]
if len(recycle_entries) != 1:
    raise SystemExit(f"expected one persisted RECYCLE directory, found {len(recycle_entries)}")
recycle_cluster = (struct.unpack_from("<H", recycle_entries[0], 20)[0] << 16) | struct.unpack_from("<H", recycle_entries[0], 26)[0]
recycle_children = directory_entries(recycle_cluster)
new_entries = [record for name, record in recycle_children if name == "已移动😀.TXT"]
if len(new_entries) != 1:
    raise SystemExit(f"expected one persisted Unicode RECYCLE rename target, found {len(new_entries)}")
if any(record[0] != 0xE5 and record[:11] == b"NEW     TXT" for _, record in recycle_children):
    raise SystemExit("the old RECYCLE/NEW.TXT alias remained active after rename")
new_entry = new_entries[0]
new_cluster = (struct.unpack_from("<H", new_entry, 20)[0] << 16) | struct.unpack_from("<H", new_entry, 26)[0]
if new_cluster != 28 or struct.unpack_from("<I", new_entry, 28)[0] != 3:
    raise SystemExit(f"Unicode rename did not preserve the reclaimed tree cluster: cluster={new_cluster}")
new_data = image[(VOLUME_START + DATA_START + new_cluster - 2) * 512:
                 (VOLUME_START + DATA_START + new_cluster - 1) * 512]
if new_data[:3] != b"NEW":
    raise SystemExit("the renamed file's persisted payload is incorrect")
reuse_entries = [root[offset:offset + 32] for offset in range(0, len(root), 32)
                 if root[offset] not in (0, 0xE5) and root[offset:offset + 11] == b"REUSE   BIN"]
if len(reuse_entries) != 1:
    raise SystemExit(f"expected one persisted REUSE.BIN entry, found {len(reuse_entries)}")
reuse_entry = reuse_entries[0]
reuse_cluster = (struct.unpack_from("<H", reuse_entry, 20)[0] << 16) | struct.unpack_from("<H", reuse_entry, 26)[0]
if reuse_cluster != 22 or struct.unpack_from("<I", reuse_entry, 28)[0] != 11:
    raise SystemExit(f"REUSE.BIN did not persist with the reclaimed cluster and expected length: cluster={reuse_cluster}")
reuse_data = image[(VOLUME_START + DATA_START + reuse_cluster - 2) * 512:
                   (VOLUME_START + DATA_START + reuse_cluster - 1) * 512]
if reuse_data[:11] != b"replacement":
    raise SystemExit("REUSE.BIN payload does not match after allocating a deleted cluster")
if "项目😀" not in active_long_names:
    raise SystemExit("the Unicode mkdir-p root directory was not persisted")
project_entries = [record for name, record in directory_entries(ROOT_CLUSTER) if name == "项目😀"]
if len(project_entries) != 1:
    raise SystemExit(f"expected one active 项目😀 root directory, found {len(project_entries)}")
project_cluster = (struct.unpack_from("<H", project_entries[0], 20)[0] << 16) | struct.unpack_from("<H", project_entries[0], 26)[0]
materials_entries = [record for name, record in directory_entries(project_cluster) if name == "资料"]
if len(materials_entries) != 1:
    raise SystemExit(f"expected one active 资料 child directory, found {len(materials_entries)}")
materials_cluster = (struct.unpack_from("<H", materials_entries[0], 20)[0] << 16) | struct.unpack_from("<H", materials_entries[0], 26)[0]
materials_children = directory_entries(materials_cluster)
if any(
    name == "EMPTY😀"
    or record[:8].startswith(b"EMPTY~")
    or ((record[11] & 0x10) and (((struct.unpack_from("<H", record, 20)[0] << 16) | struct.unpack_from("<H", record, 26)[0]) == 27))
    for name, record in materials_children
):
    raise SystemExit("the removed Unicode EMPTY😀 directory or its reclaimed cluster remains referenced")
mkdir_file = image[(VOLUME_START + DATA_START + 26 - 2) * 512:
                   (VOLUME_START + DATA_START + 27 - 2) * 512]
if mkdir_file[:13] != b"mkdir-data!!!":
    raise SystemExit("the file written through the new nested directories did not persist")

def start_cluster(record: bytes) -> int:
    return (struct.unpack_from("<H", record, 20)[0] << 16) | struct.unpack_from("<H", record, 26)[0]

move_source = [record for name, record in root_entries if name == "MOVE-SOURCE"]
move_destination = [record for name, record in root_entries if name == "MOVE-DEST"]
if len(move_source) != 1 or len(move_destination) != 1:
    raise SystemExit("the rename source/destination directories did not persist exactly once")
move_source_cluster = start_cluster(move_source[0])
move_destination_cluster = start_cluster(move_destination[0])
source_children = directory_entries(move_source_cluster)
if any(record[0] != 0xE5 and record[:11] == b"CHILD      " for _, record in source_children):
    raise SystemExit("the moved directory remains active under MOVE-SOURCE")
destination_children = directory_entries(move_destination_cluster)
moved_directories = [record for name, record in destination_children
                     if name == "Moved😀" and record[11] & 0x10]
if len(moved_directories) != 1:
    raise SystemExit("the Unicode directory move target did not persist exactly once")
moved_cluster = start_cluster(moved_directories[0])
moved_contents = directory_entries(moved_cluster)
if len(moved_contents) < 3 or moved_contents[0][1][:11] != b".          " or moved_contents[1][1][:11] != b"..         ":
    raise SystemExit("the moved directory's dot entries are missing or malformed")
if start_cluster(moved_contents[1][1]) != move_destination_cluster:
    raise SystemExit("the moved directory's .. entry does not name MOVE-DEST")
moved_files = [record for name, record in moved_contents
               if name is None and record[:11] == b"MOVED   BIN"]
if len(moved_files) != 1 or struct.unpack_from("<I", moved_files[0], 28)[0] != 14:
    raise SystemExit("the nested 8.3 file rename did not persist in the moved directory")
moved_file_cluster = start_cluster(moved_files[0])
if moved_file_cluster != 33:
    raise SystemExit(f"the moved directory fixture's data cluster is {moved_file_cluster}, expected 33")
moved_file_data = image[(VOLUME_START + DATA_START + moved_file_cluster - 2) * 512:
                        (VOLUME_START + DATA_START + moved_file_cluster - 1) * 512]
if moved_file_data[:14] != b"directory-data":
    raise SystemExit("the moved directory's file data changed across rename and cold boot")
print("FAT32 rename/move and recursive-delete persistence, mirrored FAT allocation/reclamation, both FSInfo copies, LFN/8.3 names, updated .., reclaimed cluster reuse, and data preservation verified")
PY

  SERIAL_SECOND="$BUILD_DIR/fat32-user-abi-second-boot.serial"
  set +e
  run_fat32_bios "$DISK" "$SERIAL_SECOND"
  STATUS_SECOND=$?
  set -e

  printf 'QEMU FAT32 ABI persistence BIOS serial output:\n'
  cat "$SERIAL_SECOND"
  if [ "$STATUS_SECOND" -ne 33 ]; then
    echo "QEMU FAT32 ABI persistence test exited with status $STATUS_SECOND (expected 33)" >&2
    exit 1
  fi
  for marker in \
    'NORTHSTAR_FAT32_USER_ABI_VOLUME_READY start_lba=2048 root_cluster=7 root_writable=1' \
    'NORTHSTAR_FAT32_USER_ABI_KERNEL_OK root_exit=0 untrusted_exit=0 root_authorized=1 untrusted_denied=1 fault=0'; do
    if ! grep -Fq "$marker" "$SERIAL_SECOND"; then
      echo "required FAT32 ABI persistence BIOS verification marker missing: $marker" >&2
      exit 1
    fi
  done
  if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)|NORTHSTAR_FAT32_QEMU_FAIL|NORTHSTAR_FAT32_USER_ABI_(FAIL|KERNEL_FAIL)' "$SERIAL_SECOND"; then
    echo "kernel reported a failure during FAT32 ABI persistence verification" >&2
    exit 1
  fi
  AFTER=$(sha256sum "$DISK" | awk '{print $1}')
  if [ "$FIRST_AFTER" != "$AFTER" ]; then
    echo "FAT32 disk image changed during the ABI persistence boot" >&2
    exit 1
  fi

  for scenario in malformed nospace; do
    CASE_DISK="$BUILD_DIR/fat32-$scenario.raw"
    CASE_SERIAL="$BUILD_DIR/fat32-$scenario.serial"
    cp "$DISK" "$CASE_DISK"
    python3 - "$CASE_DISK" "$scenario" <<'PY'
from pathlib import Path
import struct
import sys

path = Path(sys.argv[1])
scenario = sys.argv[2]
image = bytearray(path.read_bytes())
sector_size = 512
volume_start = 2048
reserved = 32
fat_sectors = 513
data_start = reserved + 2 * fat_sectors
root_cluster = 7
root_lba = volume_start + data_start + root_cluster - 2
root_offset = root_lba * sector_size
file_entry = image[root_offset + 5 * 32:root_offset + 6 * 32]
if file_entry[:11] != b"ABI-DATABIN" or struct.unpack_from("<I", file_entry, 28)[0] != 3500:
    raise SystemExit("failure-case fixture does not contain the persisted fragmented test file")

if scenario == "malformed":
    alias = b"MALFORM FLG"
elif scenario == "nospace":
    alias = b"NOSPACE FLG"
else:
    raise SystemExit(f"unknown failure-case scenario {scenario!r}")
marker = bytearray(32)
marker[:11] = alias
marker[11] = 0x20
image[root_offset + 6 * 32:root_offset + 7 * 32] = marker
image[root_offset + 7 * 32] = 0

fat_offsets = [
    (volume_start + reserved + copy * fat_sectors) * sector_size
    for copy in range(2)
]
def get_fat(copy: int, cluster: int) -> int:
    return struct.unpack_from("<I", image, fat_offsets[copy] + cluster * 4)[0]

def set_fat(copy: int, cluster: int, low_bits: int) -> None:
    offset = fat_offsets[copy] + cluster * 4
    old = struct.unpack_from("<I", image, offset)[0]
    struct.pack_into("<I", image, offset, (old & 0xF0000000) | low_bits)

if scenario == "malformed":
    if get_fat(0, 19) & 0x0FFFFFFF != 21 or get_fat(1, 19) & 0x0FFFFFFF != 21:
        raise SystemExit("fragmented test chain does not end in the expected cluster 21")
    set_fat(0, 19, 9)
    set_fat(1, 19, 9)
else:
    for cluster in range(2, 65_527):
        primary = get_fat(0, cluster)
        backup = get_fat(1, cluster)
        if primary & 0x0FFFFFFF != backup & 0x0FFFFFFF:
            raise SystemExit(f"FAT mirrors disagree at cluster {cluster} before ENOSPC fixture")
        if primary & 0x0FFFFFFF == 0:
            set_fat(0, cluster, 0x0FFFFFFF)
            set_fat(1, cluster, 0x0FFFFFFF)
    remaining_free = sum(get_fat(0, cluster) & 0x0FFFFFFF == 0 for cluster in range(2, 65_527))
    if remaining_free:
        raise SystemExit(f"ENOSPC fixture still has {remaining_free} free clusters")
    for lba in (volume_start + 1, volume_start + 7):
        offset = lba * sector_size
        info = bytearray(image[offset:offset + sector_size])
        if struct.unpack_from("<I", info, 0)[0] != 0x41615252 or struct.unpack_from("<I", info, 484)[0] != 0x61417272:
            raise SystemExit(f"invalid FSInfo signatures at LBA {lba}")
        struct.pack_into("<I", info, 488, 0)
        struct.pack_into("<I", info, 492, 0xFFFFFFFF)
        image[offset:offset + sector_size] = info

path.write_bytes(image)
print(f"Prepared {scenario} BIOS failure fixture: {path}")
PY
    BEFORE_CASE=$(sha256sum "$CASE_DISK" | awk '{print $1}')
    set +e
    run_fat32_bios "$CASE_DISK" "$CASE_SERIAL"
    STATUS_CASE=$?
    set -e
    if [ "$STATUS_CASE" -ne 33 ]; then
      cat "$CASE_SERIAL"
      echo "FAT32 $scenario BIOS failure test exited with status $STATUS_CASE (expected 33)" >&2
      exit 1
    fi
    for marker in \
      'NORTHSTAR_FAT32_USER_ABI_VOLUME_READY start_lba=2048 root_cluster=7 root_writable=1' \
      'NORTHSTAR_FAT32_USER_ABI_KERNEL_OK root_exit=0 untrusted_exit=0 root_authorized=1 untrusted_denied=1 fault=0'; do
      if ! grep -Fq "$marker" "$CASE_SERIAL"; then
        cat "$CASE_SERIAL"
        echo "required FAT32 $scenario BIOS verification marker missing: $marker" >&2
        exit 1
      fi
    done
    if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)|NORTHSTAR_FAT32_QEMU_FAIL|NORTHSTAR_FAT32_USER_ABI_(FAIL|KERNEL_FAIL)' "$CASE_SERIAL"; then
      cat "$CASE_SERIAL"
      echo "kernel reported a failure during FAT32 $scenario BIOS verification" >&2
      exit 1
    fi
    AFTER_CASE=$(sha256sum "$CASE_DISK" | awk '{print $1}')
    if [ "$BEFORE_CASE" != "$AFTER_CASE" ]; then
      echo "FAT32 disk image changed during rejected $scenario mutation" >&2
      exit 1
    fi
    printf 'FAT32 BIOS/QEMU %s rejection preserved disk unchanged (%s)\n' "$scenario" "$AFTER_CASE"
  done
  printf 'FAT32 ABI BIOS/QEMU persistence test passed; first-boot mutation persisted unchanged (%s)\n' "$AFTER"
else
  AFTER=$FIRST_AFTER
  if [ "$BEFORE" != "$AFTER" ]; then
    echo "FAT32 disk image changed during the read-only BIOS test" >&2
    exit 1
  fi
  printf 'FAT32 BIOS/QEMU test passed; disk SHA-256 unchanged (%s)\n' "$AFTER"
fi


RECOVERY_DISK="$BUILD_DIR/fat32-pending-journal.raw"
RECOVERY_SERIAL="$BUILD_DIR/fat32-pending-journal.serial"
cp "$DISK" "$RECOVERY_DISK"
python3 - "$RECOVERY_DISK" <<'PY'
from pathlib import Path
import struct
import sys
import zlib

path = Path(sys.argv[1])
image = bytearray(path.read_bytes())
sector_size = 512
volume_start = 2048
reserved = 32
fat_sectors = 513
cluster = 4
entry_offset = cluster * 4

# Cluster 4 is the second cluster in FILE~1.TXT's existing 3 -> 4 chain.
# Preserve its primary EOC, make only the backup entry stale/free, then let
# BIOS-time mount replay the one-entry redo record before reading the volume.
for copy in range(2):
    fat_lba = volume_start + reserved + copy * fat_sectors
    offset = fat_lba * sector_size + entry_offset
    current = struct.unpack_from("<I", image, offset)[0]
    if current & 0x0FFFFFFF != 0x0FFFFFFF:
        raise SystemExit(f"cluster {cluster} is not EOC before recovery fixture: copy={copy} value=0x{current:08x}")
    expected_high = 0xA0000000
    if current & 0xF0000000 != expected_high:
        raise SystemExit(f"cluster {cluster} has unexpected pre-fixture high bits: copy={copy} value=0x{current:08x}")

primary_lba = volume_start + reserved
primary_offset = primary_lba * sector_size + entry_offset
struct.pack_into("<I", image, primary_offset, 0xAFFFFFFF)
secondary_lba = volume_start + reserved + fat_sectors
secondary_offset = secondary_lba * sector_size + entry_offset
struct.pack_into("<I", image, secondary_offset, 0xB0000000)

marker = bytearray(sector_size)
marker[:8] = b"NSFATJNL"
struct.pack_into("<H", marker, 8, 1)
struct.pack_into("<H", marker, 10, 4)
struct.pack_into("<I", marker, sector_size - 4, zlib.crc32(marker[:sector_size - 4]))
record = bytearray(sector_size)
record[:8] = b"NSJREC01"
struct.pack_into("<H", record, 8, 1)
struct.pack_into("<H", record, 10, 1)
struct.pack_into("<I", record, 12, 0)
struct.pack_into("<H", record, 16, entry_offset)
struct.pack_into("<I", record, 20, 0x0FFFFFFF)
struct.pack_into("<I", record, sector_size - 4, zlib.crc32(record[:sector_size - 4]))

for relative_lba, payload in ((2, marker), (3, marker), (4, record)):
    start = (volume_start + relative_lba) * sector_size
    image[start:start + sector_size] = payload
# The two FSInfo copies are valid but stale and disagree. Mount recovery must
# replay the FAT record first, then rebuild both hints from the repaired FAT.
for relative_lba, free_count, next_free in ((1, 0, 2), (7, 1, 4)):
    offset = (volume_start + relative_lba) * sector_size
    struct.pack_into("<I", image, offset + 488, free_count)
    struct.pack_into("<I", image, offset + 492, next_free)
path.write_bytes(image)
print(f"Prepared BIOS pending-journal recovery fixture: {path} cluster={cluster} offset={entry_offset}")
PY

set +e
run_fat32_bios "$RECOVERY_DISK" "$RECOVERY_SERIAL"
STATUS_RECOVERY=$?
set -e

printf 'QEMU FAT32 pending-journal recovery BIOS serial output:\n'
cat "$RECOVERY_SERIAL"
if [ "$STATUS_RECOVERY" -ne 33 ]; then
  echo "FAT32 pending-journal BIOS recovery exited with status $STATUS_RECOVERY (expected 33)" >&2
  exit 1
fi
if [ "$FAT32_USER_ABI_TEST" = 1 ]; then
  for marker in \
    'NORTHSTAR_FAT32_USER_ABI_VOLUME_READY start_lba=2048 root_cluster=7 root_writable=1' \
    'NORTHSTAR_FAT32_USER_ABI_KERNEL_OK root_exit=0 untrusted_exit=0 root_authorized=1 untrusted_denied=1 fault=0'; do
    if ! grep -Fq "$marker" "$RECOVERY_SERIAL"; then
      echo "required FAT32 pending-journal BIOS recovery marker missing: $marker" >&2
      exit 1
    fi
  done
else
  if ! grep -Fq 'NORTHSTAR_FAT32_QEMU_OK start_lba=2048 root_cluster=7 unicode_path=1 directory_pagination=1 nested_lookup=1 cross_cluster_read=1 readonly=1' "$RECOVERY_SERIAL"; then
    echo "required FAT32 pending-journal BIOS recovery marker missing" >&2
    exit 1
  fi
fi
if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)|NORTHSTAR_FAT32_QEMU_FAIL|NORTHSTAR_FAT32_USER_ABI_(FAIL|KERNEL_FAIL)' "$RECOVERY_SERIAL"; then
  echo "kernel reported a failure during FAT32 pending-journal BIOS recovery" >&2
  exit 1
fi

python3 - "$RECOVERY_DISK" <<'PY'
from pathlib import Path
import struct
import sys
import zlib

image = Path(sys.argv[1]).read_bytes()
sector_size = 512
volume_start = 2048
reserved = 32
fat_sectors = 513
fat_bytes = fat_sectors * sector_size

markers = [
    image[(volume_start + relative_lba) * sector_size:(volume_start + relative_lba + 1) * sector_size]
    for relative_lba in (2, 3)
]
if markers[0] != markers[1] or markers[0][:8] != b"NSFATJNL":
    raise SystemExit("journal markers were not preserved identically after BIOS recovery")
if struct.unpack_from("<H", markers[0], 8)[0] != 1 or struct.unpack_from("<H", markers[0], 10)[0] != 4:
    raise SystemExit("journal marker version or record LBA changed after BIOS recovery")
if struct.unpack_from("<I", markers[0], sector_size - 4)[0] != zlib.crc32(markers[0][:sector_size - 4]):
    raise SystemExit("journal marker checksum is invalid after BIOS recovery")
record = image[(volume_start + 4) * sector_size:(volume_start + 5) * sector_size]
if record != bytes(sector_size):
    raise SystemExit("pending redo record was not cleared after BIOS recovery")

fat_copies = []
for copy in range(2):
    first_lba = volume_start + reserved + copy * fat_sectors
    start = first_lba * sector_size
    fat_copies.append(image[start:start + fat_bytes])
for offset in range(0, fat_bytes, 4):
    first = struct.unpack_from("<I", fat_copies[0], offset)[0] & 0x0FFFFFFF
    second = struct.unpack_from("<I", fat_copies[1], offset)[0] & 0x0FFFFFFF
    if first != second:
        raise SystemExit(f"FAT mirror low bits differ after BIOS recovery at byte offset {offset}: 0x{first:08x} != 0x{second:08x}")
free_count = 0
next_free = 0xFFFFFFFF
for cluster in range(2, 65_527):
    value = struct.unpack_from("<I", fat_copies[0], cluster * 4)[0] & 0x0FFFFFFF
    if value == 0:
        free_count += 1
        if next_free == 0xFFFFFFFF:
            next_free = cluster
for relative_lba in (1, 7):
    fsinfo = image[(volume_start + relative_lba) * sector_size:
                   (volume_start + relative_lba + 1) * sector_size]
    signatures = (
        struct.unpack_from("<I", fsinfo, 0)[0],
        struct.unpack_from("<I", fsinfo, 484)[0],
        struct.unpack_from("<I", fsinfo, 508)[0],
    )
    values = (
        struct.unpack_from("<I", fsinfo, 488)[0],
        struct.unpack_from("<I", fsinfo, 492)[0],
    )
    if signatures != (0x41615252, 0x61417272, 0xAA550000):
        raise SystemExit(f"FSInfo signatures are invalid after BIOS recovery at LBA {volume_start + relative_lba}: {signatures!r}")
    if values != (free_count, next_free):
        raise SystemExit(f"FSInfo at LBA {volume_start + relative_lba} was not rebuilt from the FAT: {values!r} expected {(free_count, next_free)!r}")
cluster_offset = 4 * 4
first_value = struct.unpack_from("<I", fat_copies[0], cluster_offset)[0]
second_value = struct.unpack_from("<I", fat_copies[1], cluster_offset)[0]
if first_value != 0xAFFFFFFF or second_value != 0xBFFFFFFF:
    raise SystemExit(f"journal replay failed to retain each FAT copy's high nibble: 0x{first_value:08x}, 0x{second_value:08x}")
print(f"FAT32 BIOS/QEMU pending redo + FSInfo recovery verified: mirror low bits equal, per-copy high nibbles preserved, record cleared, fsinfo_free={free_count}, fsinfo_next={next_free}")
PY

printf '\nRunning the OS_ROOT FAT32 V2 rename and committed-journal BIOS/QEMU suite...\n'
sh "$ROOT/tests/run-fat32-root-shell-qemu.sh"
