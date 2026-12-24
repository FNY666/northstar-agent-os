#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat16-user-abi.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
STAGING_ELF="$BUILD_DIR/staging-user-a.elf"
ABI_ELF="$BUILD_DIR/fat16-user-abi.elf"
ABI_SOURCE="$ROOT/src/user_task_a_fat16_abi.S"
if [ "${NORTHSTAR_FAT16_ABI_EARLY_EXIT_PROBE:-0}" = 1 ]; then
  ABI_SOURCE="$ROOT/tests/fat16-user-abi-early-exit.S"
fi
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
as --64 "$ABI_SOURCE" -o "$BUILD_DIR/fat16-user-abi.o"
ld -m elf_x86_64 -s -z max-page-size=0x200 \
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
python3 - "$disk" "$ABI_ELF" "$BUILD_DIR/truncate-clusters" <<'PY'
from pathlib import Path
import struct
import sys

image_path, elf_path, truncate_clusters_path = map(Path, sys.argv[1:])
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
web_cluster = init_clusters + 3
assets_cluster = init_clusters + 4
note_cluster = init_clusters + 5
bigdir_cluster = init_clusters + 6
unlink_cluster = bigdir_cluster + 3
readonly_cluster = unlink_cluster + 1
truncate_cluster = readonly_cluster + 1
truncate_tail_cluster = truncate_cluster + 1
chmod_cluster = truncate_tail_cluster + 1
if chmod_cluster > CLUSTER_COUNT + 1:
    raise SystemExit("nested directory fixture exceeds FAT16 data region")
for cluster in (web_cluster, assets_cluster, note_cluster, bigdir_cluster,
                bigdir_cluster + 1, bigdir_cluster + 2, unlink_cluster,
                readonly_cluster, chmod_cluster):
    set_fat(cluster, 0xFFFF)
set_fat(truncate_cluster, truncate_tail_cluster)
set_fat(truncate_tail_cluster, 0xFFFF)
set_fat(bigdir_cluster, bigdir_cluster + 1)
set_fat(bigdir_cluster + 1, bigdir_cluster + 2)
for copy in range(2):
    start = (1 + copy * FAT_SECTORS) * SECTOR
    image[start:start + len(fat)] = fat

root_start = (1 + 2 * FAT_SECTORS) * SECTOR
root = memoryview(image)[root_start:root_start + ROOT_SECTORS * SECTOR]
def root_entry(slot, name, cluster, size, attributes=0x20):
    offset = slot * 32
    root[offset:offset + 11] = name
    root[offset + 11] = attributes
    struct.pack_into("<H", root, offset + 26, cluster)
    struct.pack_into("<I", root, offset + 28, size)

root_entry(0, b"INIT    ELF", 2, len(init_elf))
root_entry(1, b"PROBE   TXT", probe_cluster, len(probe))
root_entry(2, b"WEB        ", web_cluster, 0, 0x10)
root_entry(3, b"BIGDIR     ", bigdir_cluster, 0, 0x10)
root_entry(4, b"DELETE  TXT", unlink_cluster, 15)
root_entry(5, b"READONLYTXT", readonly_cluster, 9, 0x21)
root_entry(6, b"TRUNC   TXT", truncate_cluster, 700)
root_entry(7, b"CHMOD   TXT", chmod_cluster, 9)

def directory_entry(cluster, slot, name, attributes, start_cluster, size):
    cluster_offset = (DATA_START + cluster - 2) * SECTOR
    offset = cluster_offset + slot * 32
    image[offset:offset + 11] = name
    image[offset + 11] = attributes
    struct.pack_into("<H", image, offset + 26, start_cluster)
    struct.pack_into("<I", image, offset + 28, size)

directory_entry(web_cluster, 0, b".          ", 0x10, web_cluster, 0)
directory_entry(web_cluster, 1, b"..         ", 0x10, 0, 0)
directory_entry(web_cluster, 2, b"ASSETS     ", 0x10, assets_cluster, 0)
directory_entry(web_cluster, 3, b"HELLO   TXT", 0x20, note_cluster, 6)
directory_entry(assets_cluster, 0, b".          ", 0x10, assets_cluster, 0)
directory_entry(assets_cluster, 1, b"..         ", 0x10, web_cluster, 0)
directory_entry(assets_cluster, 2, b"NOTE    TXT", 0x20, note_cluster, 4)
directory_entry(bigdir_cluster, 0, b".          ", 0x10, bigdir_cluster, 0)
directory_entry(bigdir_cluster, 1, b"..         ", 0x10, 0, 0)
for index in range(40):
    slot = index + 2
    if slot < 16:
        cluster, cluster_slot = bigdir_cluster, slot
    elif slot < 32:
        cluster, cluster_slot = bigdir_cluster + 1, slot - 16
    else:
        cluster, cluster_slot = bigdir_cluster + 2, slot - 32
    name = f"F{index:07d}TXT".encode("ascii")
    directory_entry(cluster, cluster_slot, name, 0x20, 0, index)
for index in range(init_sectors):
    chunk = init_elf[index * SECTOR:(index + 1) * SECTOR]
    offset = (DATA_START + index) * SECTOR
    image[offset:offset + len(chunk)] = chunk
probe_offset = (DATA_START + probe_cluster - 2) * SECTOR
image[probe_offset:probe_offset + len(probe)] = probe
note_offset = (DATA_START + note_cluster - 2) * SECTOR
image[note_offset:note_offset + 4] = b"note"
unlink_offset = (DATA_START + unlink_cluster - 2) * SECTOR
image[unlink_offset:unlink_offset + 15] = b"old delete file"
readonly_offset = (DATA_START + readonly_cluster - 2) * SECTOR
image[readonly_offset:readonly_offset + 9] = b"immutable"
truncate_offset = (DATA_START + truncate_cluster - 2) * SECTOR
truncate_data = bytes((index * 7) & 0xff for index in range(700))
image[truncate_offset:truncate_offset + len(truncate_data)] = truncate_data
chmod_offset = (DATA_START + chmod_cluster - 2) * SECTOR
image[chmod_offset:chmod_offset + 9] = b"lock data"
image_path.write_bytes(image)
truncate_clusters_path.write_text(f"{truncate_cluster} {truncate_tail_cluster}\n")
print(f"FAT16 disk created: INIT.ELF={len(init_elf)} bytes, PROBE.TXT={len(probe)} bytes, DELETE.TXT cluster={unlink_cluster}, TRUNC.TXT clusters={truncate_cluster},{truncate_tail_cluster}, CHMOD.TXT cluster={chmod_cluster}, nested=WEB/ASSETS/NOTE.TXT, BIGDIR entries=40 across 3 clusters")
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
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e

printf 'QEMU FAT16 user ABI serial output:\n'
cat "$serial"
if [ "${NORTHSTAR_FAT16_ABI_EARLY_EXIT_PROBE:-0}" = 1 ]; then
  if [ "$status" -ne 35 ]; then
    echo "early-exit QEMU returned status $status (expected 35 from fail-fast isa-debug-exit)" >&2
    exit 1
  fi
  if ! grep -Fq 'NORTHSTAR_FAT16_ABI_EARLY_EXIT task=2 code=99' "$serial"; then
    echo "early-exit fail-fast evidence missing from QEMU serial output" >&2
    exit 1
  fi
  if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)' "$serial"; then
    echo "kernel reported an invariant failure during early-exit regression" >&2
    exit 1
  fi
  echo "Verified unexpected CPL3 task exit fails fast with status 35 instead of idling until timeout"
  exit 0
fi
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from isa-debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF
NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root entry=0x0000000040000000
NORTHSTAR_FAT16_ABI_TASK_IDENTITY task=2 principal=OS_ROOT task=3 principal=untrusted
NORTHSTAR_FS_SPACE_NON_ROOT_DENIED task=3 syscall=54 result=EACCES
NORTHSTAR_FS_USER_READDIR_OK task=2 abi=44+79 nested=WEB/ASSETS entries=short83+attributes+size BIGDIR=40 pages=32+8+eof cursor=visible_ordinal traversal_rejected=1 lfn_buffer_bounds=1
NORTHSTAR_FS_UNICODE_VFAT_OK task=2 paths=utf8_to_utf16=1 surrogate_pairs=1 max_utf16_units=255 readdir79=layout_preserved_alias_fallback=1 readdir80=788-byte_utf8_records paging_cursor=1 malformed_utf8=-22 bounds=1
NORTHSTAR_FS_USER_STAT_OK task=2 syscall=56 root=1 file=1 nested=1 path_bounds=1 errors=1 readonly=1
NORTHSTAR_FS_USER_READ_OK task=2 file=PERSIST.TXT bytes=40 eof=1 opaque_handle=1 stale_generation_rejected=1 bounds=1 errors=1
NORTHSTAR_FS_SEEK_OK task=2 syscall=55 absolute=1 eof=1 invalid_offset_unchanged=1 writable_denied=1 descriptor_checked=1
NORTHSTAR_FS_PREAD_OK task=2 syscall=57 offset_read=1 cursor_preserved=1 short_eof=1 eof=1 past_eof=1 max_u64=1 bounds=1 errors=1 writable_denied=1
NORTHSTAR_FS_PWRITE_OK task=2 syscall=58 overwrite=1 extend_at_eof=1 no_holes=1 cursor_preserved=1 append_after_extension=1 cold_boot=1 limits=1 errors=1 root_only=1
NORTHSTAR_FS_APPEND_OPEN_OK task=2 file=WEB/ASSETS/NOTE.TXT append_at_eof=1 persists=1 readonly=-13 missing=-2 directory=-21 max_size_efbig=-27
NORTHSTAR_FS_USER_WRITE_OK task=2 create=exclusive append=1 nested=WEB/ASSETS readonly_denied=1 user_copy_before_io=1
NORTHSTAR_FS_USER_MKDIR_OK task=2 syscall=45,52 nested=WEB/ASSETS/CREATED/SUB list=1 nested_file=readback mkdir_p=idempotent_existing_prefix=1
NORTHSTAR_FS_REMOVE_TREE_OK task=2 syscall=53 nested=1 deleted=1 sibling_preserved=1
NORTHSTAR_FS_USER_UNLINK_OK task=2 file=DELETE.TXT root_only=1 busy=-16 invalid=-22 missing=-2 directory=-21 deleted=1 enumeration_absent=1 cluster_reuse=1
NORTHSTAR_FS_USER_RMDIR_OK task=2 root_only=1 empty=1 nested=1 nonempty=-39 file=-20 invalid=-22 missing=-2 enumeration_absent=1
NORTHSTAR_FS_USER_RENAME_OK task=2 syscall=48 same_directory=1 cross_directory_move=1 no_replace=1 busy=-16 invalid=-22 missing=-2 directory_cycle=-40 source_hidden=1 data_preserved=1
NORTHSTAR_FS_USER_WRITE_CAPACITY_OK task=2 max_file=61440 max_write=4096 efbig=-27 readback=exact
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 received_root_handle=1 result=EACCES
NORTHSTAR_FS_TRUNCATE_OK task=2 syscall=50 root_only=1 multi_cluster=1 entry_preserved=1 empty_readback=1 busy=-16 readonly=-13 missing=-2 directory=-21 invalid=-22 cluster_reuse=1
NORTHSTAR_FS_CHMOD_OK task=2 syscall=51 root_only=1 readonly_toggle=1 append_denied=-13 busy=-16 invalid=-22 data_preserved=1
NORTHSTAR_FS_NON_ROOT_DENIED task=3 operations=open_read_seek_pread_pwrite_stat_create_mkdir_mkdir_p_write_unlink_rmdir_remove_tree_copy_tree_rename_append_open_truncate_chmod_close_readdir_long_readdir_df=EACCES result=EACCES
NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=0 remaining=0
NORTHSTAR_FS_FD_CLEANUP task=2 descriptors=4 reason=fault cleared=1
NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_seek_stat_pread_pwrite_readdir44_readdir79_create_mkdir_mkdir_p_write_append_open_truncate_chmod_rename_unlink_rmdir_remove_tree_close root_only=1 path_stat=1 nested_write=1 append_at_eof=1 truncate=1 chmod=1 mkdir=1 mkdir_p=1 rename=1 cross_directory_file_move=1 unlink=1 rmdir=1 remove_tree=1 seek_absolute=1 seek_read_only=1 seek_bounds=1 readdir_lfn_bounds=1 pread_offset=1 pread_cursor_preserved=1 pwrite_offset=1 pwrite_cursor_preserved=1 append_after_pwrite=1 copy_tree_denied=1 df_denied=1 generation_handles=1 per_task_fds=4 max_read=4096 max_write=4096 max_file=61440 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1'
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

python3 - "$disk" "$BUILD_DIR/truncate-clusters" <<'PY'
from pathlib import Path
import struct
import sys

image = Path(sys.argv[1]).read_bytes()
truncate_cluster, truncate_tail_cluster = map(
    int, Path(sys.argv[2]).read_text().split()
)
sector_size = struct.unpack_from("<H", image, 11)[0]
reserved = struct.unpack_from("<H", image, 14)[0]
fat_count = image[16]
root_entries = struct.unpack_from("<H", image, 17)[0]
sectors_per_fat = struct.unpack_from("<H", image, 22)[0]
root_start = (reserved + fat_count * sectors_per_fat) * sector_size
root = image[root_start:root_start + root_entries * 32]
entry = next((root[offset:offset + 32] for offset in range(0, len(root), 32)
              if root[offset:offset + 11] == b"TRUNC   TXT"), None)
if entry is None or entry[11] != 0x20:
    raise SystemExit("TRUNC.TXT directory entry was not preserved by syscall 50")
start_cluster = struct.unpack_from("<H", entry, 26)[0]
size = struct.unpack_from("<I", entry, 28)[0]
if start_cluster != 0 or size != 0:
    raise SystemExit(
        f"TRUNC.TXT was not persisted empty: cluster={start_cluster} size={size}"
    )
reuse = next((root[offset:offset + 32] for offset in range(0, len(root), 32)
              if root[offset:offset + 11] == b"TREREUSETXT"), None)
if reuse is None or struct.unpack_from("<H", reuse, 26)[0] != truncate_cluster:
    raise SystemExit("TREREUSE.TXT did not reuse TRUNC.TXT's first freed cluster")
if struct.unpack_from("<I", reuse, 28)[0] != 700:
    raise SystemExit("TREREUSE.TXT size did not persist as 700 bytes")
fat_values = []
for cluster in (truncate_cluster, truncate_tail_cluster):
    values = [struct.unpack_from(
        "<H", image,
        (reserved + copy * sectors_per_fat) * sector_size + cluster * 2,
    )[0] for copy in range(fat_count)]
    if len(set(values)) != 1:
        raise SystemExit(f"FAT mirrors disagree after truncate/reuse at {cluster}: {values}")
    fat_values.append(values[0])
if fat_values[0] != truncate_tail_cluster or not 0xfff8 <= fat_values[1] <= 0xffff:
    raise SystemExit(f"TREREUSE.TXT did not own the released two-cluster chain: {fat_values}")
root_sectors = (root_entries * 32 + sector_size - 1) // sector_size
data_start = reserved + fat_count * sectors_per_fat + root_sectors
sectors_per_cluster = image[13]
cluster_bytes = sectors_per_cluster * sector_size
data_offset = (data_start + (truncate_cluster - 2) * sectors_per_cluster) * sector_size
payload = image[data_offset:data_offset + cluster_bytes * 2]
if payload[:700] != bytes([0x5a]) * 700:
    raise SystemExit("TREREUSE.TXT data does not match after cluster reuse")
print(
    f"Verified syscall 50 left TRUNC.TXT empty and reused clusters "
    f"{truncate_cluster},{truncate_tail_cluster} for exact TREREUSE.TXT data"
)
PY

# Exhaust every currently free data cluster in both FAT copies. The following
# cold boot then tests CPL3 ENOSPC through the real BIOS/ATA path.
python3 - "$disk" "$BUILD_DIR/recover-cluster" <<'PY'
from pathlib import Path
import struct
import sys

path = Path(sys.argv[1])
recover_cluster_path = Path(sys.argv[2])
image = bytearray(path.read_bytes())
sector_size = 512
reserved = struct.unpack_from("<H", image, 14)[0]
fat_count = image[16]
root_entries = struct.unpack_from("<H", image, 17)[0]
sectors_per_fat = struct.unpack_from("<H", image, 22)[0]
total_sectors = struct.unpack_from("<I", image, 32)[0]
root_sectors = (root_entries * 32 + sector_size - 1) // sector_size
data_start = reserved + fat_count * sectors_per_fat + root_sectors
cluster_count = total_sectors - data_start
if (sector_size != struct.unpack_from("<H", image, 11)[0]
        or fat_count != 2 or total_sectors * sector_size != len(image)
        or not 4085 <= cluster_count <= 65524):
    raise SystemExit("unexpected FAT16 geometry while preparing disk-full QEMU case")
fat_offsets = [
    (reserved + copy * sectors_per_fat) * sector_size
    for copy in range(fat_count)
]
root_offset = (reserved + fat_count * sectors_per_fat) * sector_size
root_bytes = image[root_offset:root_offset + root_entries * 32]
recover_cluster = None
for offset in range(0, len(root_bytes), 32):
    entry = root_bytes[offset:offset + 32]
    if entry[0] in (0, 0xE5):
        continue
    if entry[:11] == b"RECOVER    ":
        if entry[11] & 0x10 == 0 or struct.unpack_from("<I", entry, 28)[0] != 0:
            raise SystemExit("RECOVER is not an empty directory before cold boot")
        recover_cluster = struct.unpack_from("<H", entry, 26)[0]
        break
if recover_cluster is None or recover_cluster < 2:
    raise SystemExit("first boot did not persist the RECOVER directory")
recover_cluster_path.write_text(f"{recover_cluster}\n")
free_count = 0
for cluster in range(2, cluster_count + 2):
    values = [struct.unpack_from("<H", image, base + cluster * 2)[0]
              for base in fat_offsets]
    if values[0] != values[1]:
        raise SystemExit(f"FAT mirror mismatch at cluster {cluster}")
    if values[0] == 0:
        free_count += 1
        for base in fat_offsets:
            struct.pack_into("<H", image, base + cluster * 2, 0xFFF7)
if free_count == 0:
    raise SystemExit("disk-full QEMU case had no free clusters to exhaust")
path.write_bytes(image)
print(f"Prepared FAT16 disk-full QEMU case: marked {free_count} free clusters unavailable in both FAT copies")
PY

# Recreate QEMU from power-on with the same IDE image; INIT.ELF verifies the
# prior data and maximum file survived, then verifies a failed append stays empty.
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
  -no-reboot \
  -no-shutdown \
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
NORTHSTAR_FS_COLD_BOOT_RENAME_OK task=2 persisted=WEB/ASSETS/MOVED.TXT cross_directory_move=1 restored=PERSIST.TXT content=exact
NORTHSTAR_FS_COLD_BOOT_READBACK_OK task=2 file=NEW.TXT nested=WEB/ASSETS/NESTED.TXT exact=1 unlink=DELETE.TXT:absent REUSE.TXT:persistent
NORTHSTAR_FS_COLD_BOOT_TRUNCATE_OK task=2 file=TRUNC.TXT size=0 entry_preserved=1 empty_readback=1 reuse=TREREUSE.TXT content=exact
NORTHSTAR_FS_COLD_BOOT_CHMOD_OK task=2 file=CHMOD.TXT readonly_persisted=1 writable_restore=1 busy=-16 data_preserved=1
NORTHSTAR_FS_COLD_BOOT_MKDIR_OK task=2 nested=WEB/ASSETS/CREATED/SUB persisted=1 file=NOTE.TXT exact=1
NORTHSTAR_FS_APPEND_OPEN_OK task=2 file=WEB/ASSETS/NOTE.TXT append_at_eof=1 persists=1 readonly=-13 missing=-2 directory=-21 max_size_efbig=-27
NORTHSTAR_FS_USER_UNLINK_NOSPACE_OK task=2 freed_cluster=1 recreate_write=1
NORTHSTAR_FS_USER_WRITE_CAPACITY_OK task=2 max_file=61440 max_write=4096 efbig=-27 readback=exact
NORTHSTAR_FS_USER_WRITE_NOSPACE_OK task=2 nested=WEB/ASSETS enospc=-28 empty_readback=1
NORTHSTAR_FS_USER_MKDIR_NOSPACE_OK task=2 syscalls=45,52 parent=WEB/ASSETS enospc=-28 parent_listing=unchanged
NORTHSTAR_FS_USER_READDIR_OK task=2 abi=44+79 nested=WEB/ASSETS entries=short83+attributes+size BIGDIR=40 pages=32+8+eof cursor=visible_ordinal traversal_rejected=1 lfn_buffer_bounds=1
NORTHSTAR_FS_USER_STAT_OK task=2 syscall=56 root=1 file=1 nested=1 path_bounds=1 errors=1 readonly=1
NORTHSTAR_FS_SEEK_OK task=2 syscall=55 absolute=1 eof=1 invalid_offset_unchanged=1 writable_denied=1 descriptor_checked=1
NORTHSTAR_FS_PREAD_OK task=2 syscall=57 offset_read=1 cursor_preserved=1 short_eof=1 eof=1 past_eof=1 max_u64=1 bounds=1 errors=1 writable_denied=1
NORTHSTAR_FS_PWRITE_OK task=2 syscall=58 overwrite=1 extend_at_eof=1 no_holes=1 cursor_preserved=1 append_after_extension=1 cold_boot=1 limits=1 errors=1 root_only=1
NORTHSTAR_FAT16_ABI_TASK_IDENTITY task=2 principal=OS_ROOT task=3 principal=untrusted
NORTHSTAR_FS_SPACE_NON_ROOT_DENIED task=3 syscall=54 result=EACCES
NORTHSTAR_FS_DESCRIPTOR_ISOLATION_OK task=3 received_root_handle=1 result=EACCES
NORTHSTAR_FS_NON_ROOT_DENIED task=3 operations=open_read_seek_pread_pwrite_stat_create_mkdir_mkdir_p_write_unlink_rmdir_remove_tree_copy_tree_rename_append_open_truncate_chmod_close_readdir_long_readdir_df=EACCES result=EACCES
NORTHSTAR_FS_EXIT_CLEANUP_OK task=3 descriptors=0 remaining=0
NORTHSTAR_FS_FD_CLEANUP task=2 descriptors=4 reason=fault cleared=1
NORTHSTAR_FAT16_USER_ABI_OK syscalls=open_read_seek_stat_pread_pwrite_readdir44_readdir79_create_mkdir_mkdir_p_write_append_open_truncate_chmod_rename_unlink_rmdir_remove_tree_close root_only=1 path_stat=1 nested_write=1 append_at_eof=1 truncate=1 chmod=1 mkdir=1 mkdir_p=1 rename=1 cross_directory_file_move=1 unlink=1 rmdir=1 remove_tree=1 seek_absolute=1 seek_read_only=1 seek_bounds=1 readdir_lfn_bounds=1 pread_offset=1 pread_cursor_preserved=1 pwrite_offset=1 pwrite_cursor_preserved=1 append_after_pwrite=1 copy_tree_denied=1 df_denied=1 generation_handles=1 per_task_fds=4 max_read=4096 max_write=4096 max_file=61440 safe_user_copy=1 exit_cleanup=1 fault_cleanup=1'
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
python3 - "$disk" <<'PY'
from pathlib import Path
import struct
import sys
image = Path(sys.argv[1]).read_bytes()
sector_size = struct.unpack_from("<H", image, 11)[0]
reserved = struct.unpack_from("<H", image, 14)[0]
fat_count = image[16]
root_entries = struct.unpack_from("<H", image, 17)[0]
sectors_per_fat = struct.unpack_from("<H", image, 22)[0]
root_start = (reserved + fat_count * sectors_per_fat) * sector_size
root = image[root_start:root_start + root_entries * 32]
entry = next((root[offset:offset + 32] for offset in range(0, len(root), 32)
              if root[offset:offset + 11] == b"CHMOD   TXT"), None)
if entry is None or entry[11] != 0x21:
    raise SystemExit("CHMOD.TXT read-only flag was not persisted by syscall 51")
cluster = struct.unpack_from("<H", entry, 26)[0]
size = struct.unpack_from("<I", entry, 28)[0]
root_sectors = (root_entries * 32 + sector_size - 1) // sector_size
data_start = reserved + fat_count * sectors_per_fat + root_sectors
offset = (data_start + cluster - 2) * sector_size
if size != 9 or image[offset:offset + size] != b"lock data":
    raise SystemExit("syscall 51 changed CHMOD.TXT size or payload")
print("Verified syscall 51 cold-boot readonly persistence and exact CHMOD.TXT payload")
PY
python3 - "$disk" "$BUILD_DIR/recover-cluster" <<'PY'
from pathlib import Path
import struct
import sys

image = Path(sys.argv[1]).read_bytes()
recover_cluster = int(Path(sys.argv[2]).read_text().strip())
sector_size = struct.unpack_from("<H", image, 11)[0]
sectors_per_cluster = image[13]
reserved = struct.unpack_from("<H", image, 14)[0]
fat_count = image[16]
root_entries = struct.unpack_from("<H", image, 17)[0]
sectors_per_fat = struct.unpack_from("<H", image, 22)[0]
total_sectors = struct.unpack_from("<I", image, 32)[0]
root_sectors = (root_entries * 32 + sector_size - 1) // sector_size
data_start = reserved + fat_count * sectors_per_fat + root_sectors
root_offset = (reserved + fat_count * sectors_per_fat) * sector_size
root_bytes = image[root_offset:root_offset + root_entries * 32]

def visible_entries(raw):
    result = {}
    for offset in range(0, len(raw), 32):
        entry = raw[offset:offset + 32]
        if entry[0] == 0:
            break
        if entry[0] == 0xE5 or entry[11] == 0x0F or entry[11] & 0x08:
            continue
        result[entry[:11]] = entry
    return result

if sector_size != 512 or sectors_per_cluster == 0 or total_sectors * sector_size != len(image):
    raise SystemExit("invalid FAT16 geometry after cold boot")
cluster_count = (total_sectors - data_start) // sectors_per_cluster
root = visible_entries(root_bytes)
if b"RECOVER    " in root:
    raise SystemExit("RECOVER remained visible after cold-boot rmdir")
after = root.get(b"AFTERDIRTXT")
if after is None:
    raise SystemExit("AFTERDIR.TXT is missing after cold-boot cluster reuse")
after_cluster = struct.unpack_from("<H", after, 26)[0]
after_size = struct.unpack_from("<I", after, 28)[0]
payload = b"deleted cluster reused"
if after_cluster != recover_cluster or after_size != len(payload):
    raise SystemExit(
        f"AFTERDIR.TXT cluster/size mismatch: cluster={after_cluster} "
        f"expected={recover_cluster}, size={after_size} expected={len(payload)}"
    )
fat_values = []
for copy in range(fat_count):
    fat_base = (reserved + copy * sectors_per_fat) * sector_size
    fat_values.append(struct.unpack_from("<H", image, fat_base + after_cluster * 2)[0])
if not fat_values or any(value != fat_values[0] for value in fat_values):
    raise SystemExit("FAT mirrors disagree on AFTERDIR.TXT allocation")
if not 0xFFF8 <= fat_values[0] <= 0xFFFF:
    raise SystemExit("AFTERDIR.TXT cluster is not allocated in the FAT copies")
cluster_bytes = sectors_per_cluster * sector_size
data_offset = (data_start + (after_cluster - 2) * sectors_per_cluster) * sector_size
if image[data_offset:data_offset + len(payload)] != payload:
    raise SystemExit("AFTERDIR.TXT data does not match the cold-boot readback")

def directory_entries(first_cluster):
    result = {}
    visited = set()
    cluster = first_cluster
    for _ in range(256):
        if cluster < 2 or cluster > cluster_count + 1 or cluster in visited:
            raise SystemExit("invalid or cyclic directory chain after cold boot")
        visited.add(cluster)
        offset = (data_start + (cluster - 2) * sectors_per_cluster) * sector_size
        raw = image[offset:offset + cluster_bytes]
        reached_end = False
        for entry_offset in range(0, len(raw), 32):
            entry = raw[entry_offset:entry_offset + 32]
            if entry[0] == 0:
                reached_end = True
                break
            if entry[0] == 0xE5 or entry[11] == 0x0F or entry[11] & 0x08:
                continue
            result[entry[:11]] = entry
        if reached_end:
            return result
        fat_values = []
        for copy in range(fat_count):
            fat_base = (reserved + copy * sectors_per_fat) * sector_size
            fat_values.append(struct.unpack_from("<H", image, fat_base + cluster * 2)[0])
        if not fat_values or any(value != fat_values[0] for value in fat_values):
            raise SystemExit("FAT mirrors disagree on WEB/ASSETS directory chain")
        next_cluster = fat_values[0]
        if 0xFFF8 <= next_cluster <= 0xFFFF:
            return result
        cluster = next_cluster
    raise SystemExit("directory chain exceeds 256 clusters after cold boot")

web = root.get(b"WEB        ")
if web is None:
    raise SystemExit("WEB directory is missing from the root directory")
web_entries = directory_entries(struct.unpack_from("<H", web, 26)[0])
assets = web_entries.get(b"ASSETS     ")
if assets is None:
    raise SystemExit("WEB/ASSETS directory is missing")
assets_entries = directory_entries(struct.unpack_from("<H", assets, 26)[0])
if b"RMDIRTMP   " in assets_entries:
    raise SystemExit("removed RMDIRTMP directory remains enumerable after cold boot")

print(
    f"Verified cold-boot rmdir: RECOVER cluster {recover_cluster} was freed and "
    "reused by exact AFTERDIR.TXT; RMDIRTMP absent from WEB/ASSETS"
)
PY
echo "QEMU FAT16 CPL3 root rename and cross-directory file move/unlink/rmdir/create/append, exact cold-boot persistence, cluster reuse, full-disk recovery and non-root denial passed"
