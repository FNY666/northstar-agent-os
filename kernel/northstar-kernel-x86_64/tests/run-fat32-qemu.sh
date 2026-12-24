#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat32-qemu.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
FAT32_USER_ABI_TEST=${NORTHSTAR_FAT32_USER_ABI_TEST:-0}
case "$FAT32_USER_ABI_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_FAT32_USER_ABI_TEST must be 0 or 1" >&2; exit 1 ;;
esac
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
python3 - "$DISK" <<'PY'
from pathlib import Path
import struct
import sys

image_path = Path(sys.argv[1])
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
for cluster, value in fat_values.items():
    # Reserved high bits are set intentionally; FAT32 readers must mask them.
    struct.pack_into("<I", fat, cluster * 4, 0xA0000000 | value)
for copy in range(FAT_COUNT):
    first_lba = VOLUME_START + RESERVED + copy * FAT_SECTORS
    for sector_index in range(FAT_SECTORS):
        start = sector_index * SECTOR
        write_sector(first_lba + sector_index, bytes(fat[start:start + SECTOR]))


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
print(f"FAT32 test disk: {image_path} sectors={DEVICE_SECTORS} partition_lba={VOLUME_START} clusters={CLUSTERS}")
PY

BEFORE=$(sha256sum "$DISK" | awk '{print $1}')
set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -cpu max \
  -m 64M \
  -drive "file=$FLOPPY,format=raw,if=floppy" \
  -drive "file=$DISK,format=raw,if=ide,index=0" \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
STATUS=$?
set -e

printf 'QEMU FAT32 BIOS serial output:\n'
cat "$SERIAL"
if [ "$STATUS" -ne 33 ]; then
  echo "QEMU FAT32 BIOS test exited with status $STATUS (expected 33)" >&2
  exit 1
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
    if signatures != (0x41615252, 0x61417272, 0xAA550000) or values != (65_517, 10):
        raise SystemExit(f"FAT32 FSInfo copy at LBA {lba} is incorrect: signatures={signatures!r} values={values!r}")
print("FAT32 primary and backup FSInfo copies updated consistently")
PY

  SERIAL_SECOND="$BUILD_DIR/fat32-user-abi-second-boot.serial"
  set +e
  timeout "$TIMEOUT" "$QEMU" \
    -machine pc,accel=tcg \
    -cpu max \
    -m 64M \
    -drive "file=$FLOPPY,format=raw,if=floppy" \
    -drive "file=$DISK,format=raw,if=ide,index=0" \
    -boot order=a \
    -serial "file:$SERIAL_SECOND" \
    -monitor none \
    -display none \
    -no-reboot \
    -no-shutdown \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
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
  printf 'FAT32 ABI BIOS/QEMU persistence test passed; first-boot mutation persisted unchanged (%s)\n' "$AFTER"
else
  AFTER=$FIRST_AFTER
  if [ "$BEFORE" != "$AFTER" ]; then
    echo "FAT32 disk image changed during the read-only BIOS test" >&2
    exit 1
  fi
  printf 'FAT32 BIOS/QEMU test passed; disk SHA-256 unchanged (%s)\n' "$AFTER"
fi
