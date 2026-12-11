#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat16-qemu.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" timeout python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required FAT16 QEMU test tool not found: $tool" >&2
    exit 1
  }
done

unset NORTHSTAR_USER_ELF NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST \
  NORTHSTAR_IDLE_TASK_TEST NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_KERNEL_EXCEPTION_TEST \
  NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST || true

create_disk() {
  image=$1
  user_elf=$2
  state=$3
  python3 - "$image" "$user_elf" "$state" <<'PY'
from pathlib import Path
import struct
import sys
import zlib

image_path, elf_path, state = map(str, sys.argv[1:])
payload = Path(elf_path).read_bytes()
if not payload:
    raise SystemExit("test ELF is empty")
if len(payload) > 120 * 512:
    raise SystemExit("test ELF exceeds the kernel staging limit")

SECTOR = 512
TOTAL_SECTORS = 32768
FAT_SECTORS = 128
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = 1 + 2 * FAT_SECTORS + ROOT_SECTORS
CLUSTER_COUNT = TOTAL_SECTORS - DATA_START
if not 4085 <= CLUSTER_COUNT <= 65524:
    raise SystemExit(f"test geometry is not FAT16: {CLUSTER_COUNT} clusters")

volume_sectors = TOTAL_SECTORS + (1 if state == "volume_oob" else 0)
image = bytearray(TOTAL_SECTORS * SECTOR)
boot = memoryview(image)[:SECTOR]
boot[0:3] = b"\xeb\x3c\x90"
boot[3:11] = b"NORTHSTR"
struct.pack_into("<H", boot, 11, SECTOR)
boot[13] = 1
struct.pack_into("<H", boot, 14, 1)
boot[16] = 2
struct.pack_into("<H", boot, 17, ROOT_ENTRIES)
struct.pack_into("<H", boot, 19, 0)
boot[21] = 0xF8
struct.pack_into("<H", boot, 22, FAT_SECTORS)
struct.pack_into("<HH", boot, 24, 63, 16)
struct.pack_into("<I", boot, 28, 0)
struct.pack_into("<I", boot, 32, volume_sectors)
boot[36] = 0x80
boot[38] = 0x29
struct.pack_into("<I", boot, 39, 0x4E535441)
boot[43:54] = b"NORTHSTAR  "
boot[54:62] = b"FAT16   "
boot[510:512] = b"\x55\xaa"
if state == "bad_volume":
    struct.pack_into("<H", boot, 11, 1024)

fat = bytearray(FAT_SECTORS * SECTOR)
struct.pack_into("<HH", fat, 0, 0xFFF8, 0xFFFF)
file_sectors = (len(payload) + SECTOR - 1) // SECTOR
if file_sectors + 2 > CLUSTER_COUNT:
    raise SystemExit("file exceeds FAT16 data region")
for index in range(file_sectors):
    cluster = index + 2
    following = cluster + 1 if index + 1 < file_sectors else 0xFFFF
    struct.pack_into("<H", fat, cluster * 2, following)
for copy in range(2):
    start = (1 + copy * FAT_SECTORS) * SECTOR
    image[start:start + len(fat)] = fat

root_start = (1 + 2 * FAT_SECTORS) * SECTOR
root = memoryview(image)[root_start:root_start + ROOT_SECTORS * SECTOR]
root[0:11] = b"INIT    ELF"
root[11] = 0x20
struct.pack_into("<H", root, 26, 2)
struct.pack_into("<I", root, 28, len(payload))

for index in range(file_sectors):
    chunk = payload[index * SECTOR:(index + 1) * SECTOR]
    offset = (DATA_START + index) * SECTOR
    image[offset:offset + len(chunk)] = chunk

Path(image_path).write_bytes(image)
print(f"{len(payload)} {zlib.crc32(payload) & 0xffffffff:08x}")
PY
}

run_case() {
  scenario=$1
  disk_state=$2
  expected_reason=$3
  disk_mode=$4
  case_dir="$BUILD_DIR/$scenario"
  mkdir -p "$case_dir"
  serial="$case_dir/kernel.serial"

  NORTHSTAR_FAT16_TEST="$scenario" \
    NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
    sh "$ROOT/build.sh"
  floppy="$BUILD_DIR/build/northstar-kernel.img"
  disk="$case_dir/fat16-primary-master.raw"
  metadata=""
  if [ "$disk_mode" != none ]; then
    metadata=$(create_disk "$disk" "$BUILD_DIR/build/northstar-user-a.elf" "$disk_state")
    set -- $metadata
    expected_bytes=$1
    expected_crc=$2
  fi

  set +e
  if [ "$disk_mode" = none ]; then
    timeout "$TIMEOUT" "$QEMU" \
      -machine pc,accel=tcg \
      -cpu max \
      -m 64M \
      -drive "file=$floppy,format=raw,if=floppy" \
      -boot order=a \
      -serial "file:$serial" \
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
      -drive "file=$floppy,format=raw,if=floppy" \
      -drive "file=$disk,format=raw,if=ide,index=0" \
      -boot order=a \
      -serial "file:$serial" \
      -monitor none \
      -display none \
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  fi
  status=$?
  set -e

  printf 'QEMU FAT16 scenario %s serial output:\n' "$scenario"
  cat "$serial"
  if [ "$expected_reason" = ok ]; then
    if [ "$status" -ne 33 ]; then
      echo "QEMU FAT16 scenario $scenario exited with status $status (expected 33)" >&2
      exit 1
    fi
    expected_line="NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF bytes=$expected_bytes crc32=0x00000000$expected_crc readonly=1 source=primary_master"
    if ! grep -Fq "$expected_line" "$serial"; then
      echo "missing exact on-disk ELF size/CRC evidence: $expected_line" >&2
      exit 1
    fi
    for marker in \
      "NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root entry=0x0000000040000000" \
      "NORTHSTAR_CPL3_ENTER task=2 cpl=3" \
      "NORTHSTAR_ELF_RW_SEGMENT_OK task=2" \
      "NORTHSTAR_CPL3_SCHEDULER_OK"; do
      if ! grep -Fq "$marker" "$serial"; then
        echo "required FAT16 execution evidence missing: $marker" >&2
        exit 1
      fi
    done
  else
    if [ "$status" -ne 39 ]; then
      echo "QEMU FAT16 scenario $scenario exited with status $status (expected 39 from fail-closed rejection)" >&2
      exit 1
    fi
    if ! grep -Fq "NORTHSTAR_FAT16_REJECTED reason=$expected_reason" "$serial"; then
      echo "expected FAT16 rejection reason not found: $expected_reason" >&2
      exit 1
    fi
  fi
  if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)' "$serial"; then
    echo "kernel reported an invariant failure in FAT16 scenario $scenario" >&2
    exit 1
  fi
  echo "QEMU FAT16 scenario $scenario passed"
}

run_case valid valid ok ide
run_case bad_volume bad_volume UnsupportedSectorSize ide
run_case invalid_path valid InvalidPath ide
run_case missing_file valid FileNotFound ide
run_case volume_oob volume_oob VolumeOutOfRange ide
run_case no_device valid DeviceRead none

echo "QEMU FAT16 on-disk ELF load/execute, malformed volume/path, missing file, volume bounds, and absent-device rejection tests passed"
