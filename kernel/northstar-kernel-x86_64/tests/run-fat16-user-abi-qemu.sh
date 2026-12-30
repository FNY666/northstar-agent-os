#!/bin/sh
set -eu

AS=${NORTHSTAR_X86_AS:-x86_64-linux-gnu-as}
LD=${NORTHSTAR_X86_LD:-x86_64-linux-gnu-ld}
OBJCOPY=${NORTHSTAR_X86_OBJCOPY:-x86_64-linux-gnu-objcopy}

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat16-user-abi.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
STAGING_ELF="$BUILD_DIR/staging-user-a.elf"
ABI_ELF="$BUILD_DIR/fat16-user-abi.elf"
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" timeout python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required FAT16 user ABI test tool not found: $tool" >&2
    exit 1
  }
done

unset NORTHSTAR_USER_ELF NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST \
  NORTHSTAR_IDLE_TASK_TEST NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_KERNEL_EXCEPTION_TEST \
  NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST NORTHSTAR_FAT16_TEST \
  NORTHSTAR_FAT16_BOOT || true

sh "$ROOT/tests/build-fat16-staging-elf.sh" "$STAGING_ELF"
"$AS" --64 "$ROOT/src/user_task_a_fat16_abi.S" -o "$BUILD_DIR/fat16-user-abi.o"
"$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
  -T "$ROOT/user_elf_compact.ld" --build-id=none \
  -o "$ABI_ELF" "$BUILD_DIR/fat16-user-abi.o"

CARGO_PROFILE_RELEASE_OPT_LEVEL=z NORTHSTAR_FAT16_USER_ABI_TEST=1 \
NORTHSTAR_USER_ELF="$STAGING_ELF" \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"

floppy="$BUILD_DIR/build/northstar-kernel.img"
disk="$BUILD_DIR/fat16-primary-master.raw"
serial="$BUILD_DIR/kernel.serial"
serial2="$BUILD_DIR/kernel-cold-reboot.serial"

# FAT16 boot loads INIT.ELF from the ATA disk; the floppy-stage ELF is unused.
python3 - "$disk" "$ABI_ELF" <<'PY'
from pathlib import Path
import struct
import sys

image_path, elf_path = map(Path, sys.argv[1:])
init_elf = elf_path.read_bytes()
probe = b"Northstar FAT16 read-only ABI probe v1.\n"
if not init_elf:
    raise SystemExit("test ELF is empty")
if len(init_elf) > 60 * 1024:
    raise SystemExit("INIT.ELF exceeds the FAT16 test file limit")

SECTOR = 512
TOTAL_SECTORS = 32768
FAT_SECTORS = 128
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = 1 + 2 * FAT_SECTORS + ROOT_SECTORS
CLUSTER_COUNT = TOTAL_SECTORS - DATA_START
if not 4085 <= CLUSTER_COUNT <= 65524:
    raise SystemExit(f"test geometry is not FAT16: {CLUSTER_COUNT} clusters")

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
struct.pack_into("<I", boot, 32, TOTAL_SECTORS)
boot[36] = 0x80
boot[38] = 0x29
struct.pack_into("<I", boot, 39, 0x4E535441)
boot[43:54] = b"NORTHSTAR  "
boot[54:62] = b"FAT16   "
boot[510:512] = b"\x55\xaa"

fat = bytearray(FAT_SECTORS * SECTOR)
def set_fat(cluster, value):
    struct.pack_into("<H", fat, cluster * 2, value)

set_fat(0, 0xFFF8)
set_fat(1, 0xFFFF)
init_sectors = (len(init_elf) + SECTOR - 1) // SECTOR
init_clusters = max(1, init_sectors)
if init_clusters + 3 > CLUSTER_COUNT:
    raise SystemExit("INIT.ELF exceeds FAT16 data region")
for index in range(init_clusters):
    cluster = index + 2
    set_fat(cluster, cluster + 1 if index + 1 < init_clusters else 0xFFFF)
probe_cluster = init_clusters + 2
set_fat(probe_cluster, 0xFFFF)
for copy in range(2):
    start = (1 + copy * FAT_SECTORS) * SECTOR
    image[start:start + len(fat)] = fat

root_start = (1 + 2 * FAT_SECTORS) * SECTOR
root = memoryview(image)[root_start:root_start + ROOT_SECTORS * SECTOR]
def root_entry(slot, name, cluster, size):
    offset = slot * 32
    root[offset:offset + 11] = name
    root[offset + 11] = 0x20
    struct.pack_into("<H", root, offset + 26, cluster)
    struct.pack_into("<I", root, offset + 28, size)

root_entry(0, b"INIT    ELF", 2, len(init_elf))
root_entry(1, b"PROBE   TXT", probe_cluster, len(probe))
for index in range(init_sectors):
    chunk = init_elf[index * SECTOR:(index + 1) * SECTOR]
    offset = (DATA_START + index) * SECTOR
    image[offset:offset + len(chunk)] = chunk
probe_offset = (DATA_START + probe_cluster - 2) * SECTOR
image[probe_offset:probe_offset + len(probe)] = probe
image_path.write_bytes(image)
print(f"FAT16 disk created: INIT.ELF={len(init_elf)} bytes, PROBE.TXT={len(probe)} bytes")
PY

set +e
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
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e

printf 'QEMU FAT16 user ABI serial output:\n'
cat "$serial"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from isa-debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF
NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root entry=0x0000000040000000
NORTHSTAR_FS_LIST_OK task=2 entries=2 init=1 probe=1 bad_address=1 oversized=1
NORTHSTAR_FS_STAT_OK task=2 fd=0 size=40 offset=0 writable=0 invalid_fd=1 bad_address=1
NORTHSTAR_FS_PREAD_OK task=2 fd=0 offset=0 bytes=7 preserved_offset=7 invalid_fd=1 bad_address=1
NORTHSTAR_FS_PWRITE_OK task=2 fd=1 offset=0 bytes=17 preserved_offset=0 invalid_offset=1 bad_address=1
NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1
NORTHSTAR_FS_OPEN_WRITABLE_APPEND_OK task=2 fd=1 seek=44 bytes=1 persisted=1
NORTHSTAR_FS_TRUNCATE_OK task=2 fd=1 old_size=45 new_size=17 released_tail_clusters=0 offset_clamped=1 persisted=1
NORTHSTAR_FS_TRUNCATE_EXTEND_OK task=2 old_size=17 new_size=557 allocated_clusters=1 zero_fill_bytes=540 readback_zero=1 persisted=1
NORTHSTAR_FS_TRUNCATE_CROSS_CLUSTER_OK task=2 old_size=557 new_size=17 released_tail_clusters=1 fat_eoc=1 reused_cluster=1 persisted=1
NORTHSTAR_FS_RENAME_OK task=2 old=NEW.TXT new=RENAMED.TXT content=17 old_missing=1 target_exists=1 unchanged=1 persisted=1
NORTHSTAR_FS_DELETE_OK task=2 file=RENAMED.TXT deleted=1 old_missing=1 released_clusters=1 reused_cluster=1 content=512 unchanged=1 persisted=1
NORTHSTAR_FS_MKDIR_OK task=2 dir=SUBDIR attr=0x10 dot=1 dotdot=1 parent=0 persisted=1 duplicate=-17
NORTHSTAR_FS_SUBDIR_PATH_OK task=2 create=1 write=1 read=1 rename=1 delete=1 missing_dir=-2 missing_file=-2 parent_chain=1
NORTHSTAR_FS_USER_READ_OK task=2 file=PROBE.TXT bytes=40 eof=1 descriptor_close=1 bounds=1 errors=1
NORTHSTAR_FS_SEEK_OK task=2 fd=0 offset=0 reread=40 bounded=1
NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 readonly_denied=1 user_copy_before_io=1
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 fd=0 result=EBADF other_task_open=1
NORTHSTAR_FS_FD_CLEANUP task=2 descriptors=4 reason=fault cleared=1
NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$serial"; then
    echo "required QEMU evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)' "$serial"; then
  echo "kernel reported an invariant failure in the FAT16 user ABI test" >&2
  exit 1
fi

# Recreate QEMU from power-on with the same disk image; INIT.ELF verifies the
# deleted name remains absent and the replacement file remains intact.
set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -cpu max \
  -m 64M \
  -drive "file=$floppy,format=raw,if=floppy" \
  -drive "file=$disk,format=raw,if=ide,index=0" \
  -boot order=a \
  -serial "file:$serial2" \
  -monitor none \
  -display none \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'QEMU FAT16 cold-reboot serial output:\n'
cat "$serial2"
if [ "$status" -ne 33 ]; then
  echo "cold-reboot QEMU exited with status $status (expected 33 from isa-debug-exit)" >&2
  exit 1
fi
required_cold_markers='NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF
NORTHSTAR_FS_LIST_OK task=2 entries=4 init=1 probe=1 new=1 reuse=1 bad_address=1 oversized=1
NORTHSTAR_FS_OPEN_WRITABLE_OK task=2 fd=1 writable=1 persisted=1 bad_address=1 invalid_path=1
NORTHSTAR_FS_DELETE_COLD_OK task=2 deleted=1 old_missing=1 reuse_file=DELETE.TXT content=512 exact=1 persisted=1
NORTHSTAR_FS_MKDIR_COLD_OK task=2 dir=SUBDIR attr=0x10 dot=1 dotdot=1 persisted=1 duplicate=-17
NORTHSTAR_FS_SUBDIR_PATH_COLD_OK task=2 file=SUBDIR/PERSIST.TXT bytes=36 exact=1 missing_dir=-2 persisted=1
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 fd=0 result=EBADF other_task_open=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_stat_pread_pwrite_list_open_writable_append_truncate_seek_create_write_close per_task_fds=4 max_read=4096 max_write=4096 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1'
printf '%s\n' "$required_cold_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$serial2"; then
    echo "cold-reboot persistence evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)' "$serial2"; then
  echo "kernel reported an invariant failure during cold-reboot readback" >&2
  exit 1
fi
echo "QEMU FAT16 CPL3 create/write/flush and exact cold-reboot readback passed"
