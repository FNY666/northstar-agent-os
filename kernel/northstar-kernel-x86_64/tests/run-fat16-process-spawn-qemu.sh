#!/bin/sh
set -eu

AS=${NORTHSTAR_X86_AS:-x86_64-linux-gnu-as}
LD=${NORTHSTAR_X86_LD:-x86_64-linux-gnu-ld}
OBJCOPY=${NORTHSTAR_X86_OBJCOPY:-x86_64-linux-gnu-objcopy}

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat16-process-spawn.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" timeout python3 as ld; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required FAT16 process-spawn test tool not found: $tool" >&2
    exit 1
  }
done

unset NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST NORTHSTAR_IDLE_TASK_TEST \
  NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO \
  NORTHSTAR_KERNEL_EXCEPTION_TEST NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST NORTHSTAR_FAT16_TEST \
  NORTHSTAR_FAT16_USER_ABI_TEST NORTHSTAR_FAT16_BOOT || true

parent_obj="$BUILD_DIR/process-parent.o"
parent_elf="$BUILD_DIR/process-parent.elf"
staging_elf="$BUILD_DIR/staging-user-a.elf"
child_obj="$BUILD_DIR/process-child.o"
child_elf="$BUILD_DIR/CHILD.ELF"
"$AS" -I "$ROOT/src" --64 "$ROOT/src/user_task_a_fat16_process.S" -o "$parent_obj"
"$LD" -m elf_x86_64 -s -z max-page-size=0x200 -T "$ROOT/user_elf_compact.ld" \
  --build-id=none -o "$parent_elf" "$parent_obj"
"$AS" -I "$ROOT/src" --64 "$ROOT/src/user_task_fat16_process_child.S" -o "$child_obj"
"$LD" -m elf_x86_64 -s -z max-page-size=0x200 -T "$ROOT/user_elf_compact.ld" \
  --build-id=none -o "$child_elf" "$child_obj"
sh "$ROOT/tests/build-fat16-staging-elf.sh" "$staging_elf"

CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
NORTHSTAR_FAT16_PROCESS_TEST=1 \
NORTHSTAR_USER_ELF="$staging_elf" \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"

floppy="$BUILD_DIR/build/northstar-kernel.img"
disk="$BUILD_DIR/fat16-primary-master.raw"
serial="$BUILD_DIR/kernel.serial"

python3 - "$disk" "$parent_elf" "$child_elf" <<'PY'
from pathlib import Path
import math
import struct
import sys

image_path, init_path, child_path = map(Path, sys.argv[1:])
files = {
    b"INIT    ELF": init_path.read_bytes(),
    b"CHILD   ELF": child_path.read_bytes(),
    b"BROKEN  ELF": b"not an ELF64 executable\n",
    b"TOOBIG  ELF": b"X" * (60 * 1024 + 1),
    b"PROBE   TXT": b"Northstar FAT16 read-only ABI probe v1.\n",
}
if not files[b"INIT    ELF"] or not files[b"CHILD   ELF"]:
    raise SystemExit("test ELFs must not be empty")
if len(files[b"INIT    ELF"]) > 60 * 1024:
    raise SystemExit("parent ELF exceeds the FAT16 test file limit")
if len(files[b"CHILD   ELF"]) > 60 * 1024:
    raise SystemExit("child ELF exceeds the process loader limit")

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
next_cluster = 2
root_start = (1 + 2 * FAT_SECTORS) * SECTOR
root = memoryview(image)[root_start:root_start + ROOT_SECTORS * SECTOR]

def root_entry(slot, name, cluster, size):
    offset = slot * 32
    root[offset:offset + 11] = name
    root[offset + 11] = 0x20
    struct.pack_into("<H", root, offset + 26, cluster)
    struct.pack_into("<I", root, offset + 28, size)

for slot, (name, contents) in enumerate(files.items()):
    cluster_count = max(1, math.ceil(len(contents) / SECTOR))
    if next_cluster + cluster_count - 2 > CLUSTER_COUNT:
        raise SystemExit(f"FAT16 data region exhausted while adding {name!r}")
    first_cluster = next_cluster
    clusters = list(range(first_cluster, first_cluster + cluster_count))
    for index, cluster in enumerate(clusters):
        set_fat(cluster, clusters[index + 1] if index + 1 < len(clusters) else 0xFFFF)
        offset = (DATA_START + cluster - 2) * SECTOR
        chunk = contents[index * SECTOR:(index + 1) * SECTOR]
        image[offset:offset + len(chunk)] = chunk
    root_entry(slot, name, first_cluster, len(contents))
    next_cluster += cluster_count

for copy in range(2):
    start = (1 + copy * FAT_SECTORS) * SECTOR
    image[start:start + len(fat)] = fat
image_path.write_bytes(image)
print("FAT16 disk created: INIT.ELF, CHILD.ELF, BROKEN.ELF, TOOBIG.ELF, PROBE.TXT")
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

printf 'QEMU FAT16 process-spawn serial output:\n'
cat "$serial"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from isa-debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF
NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root entry=0x0000000040000000
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_CPL3_ENTER task=3 cpl=3
NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=4
NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=6
NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=7
NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=8
NORTHSTAR_PROCESS_SPAWNED task=4 parent=2 slot=2
NORTHSTAR_PROCESS_SPAWNED task=5 parent=2 slot=3
NORTHSTAR_PROCESS_SPAWNED task=8 parent=2 slot=2
NORTHSTAR_PROCESS_REAPED task=6 parent=2 state=exited status=0 frames_released=12 cr3_cleared=1 fd_table_cleared=1
NORTHSTAR_PROCESS_REAPED task=4 parent=2 state=exited status=28 frames_released=12 cr3_cleared=1 fd_table_cleared=1
NORTHSTAR_PROCESS_REAPED task=5 parent=2 state=exited status=28 frames_released=12 cr3_cleared=1 fd_table_cleared=1
NORTHSTAR_PROCESS_REAPED task=7 parent=2 state=faulted status=393216 frames_released=12 cr3_cleared=1 fd_table_cleared=1
NORTHSTAR_PROCESS_REAPED task=8 parent=2 state=exited status=28 frames_released=12 cr3_cleared=1 fd_table_cleared=1
NORTHSTAR_PROCESS_ISOLATION_CHECK parent=2 child=4 root_principal=1 cpl=3 separate_cr3=1 private_page=1 owned_frames=disjoint fd_table=empty
NORTHSTAR_PROCESS_ISOLATION_CHECK parent=2 child=5 root_principal=1 cpl=3 separate_cr3=1 private_page=1 owned_frames=disjoint fd_table=empty
NORTHSTAR_PROCESS_ISOLATION_CHECK parent=2 child=6 root_principal=1 cpl=3 separate_cr3=1 private_page=1 owned_frames=disjoint fd_table=empty
NORTHSTAR_PROCESS_ISOLATION_CHECK parent=2 child=7 root_principal=1 cpl=3 separate_cr3=1 private_page=1 owned_frames=disjoint fd_table=empty
NORTHSTAR_PROCESS_ISOLATION_CHECK parent=2 child=8 root_principal=1 cpl=3 separate_cr3=1 private_page=1 owned_frames=disjoint fd_table=empty
NORTHSTAR_FS_FD_CLEANUP task=7 descriptors=1 reason=fault cleared=1
NORTHSTAR_PROCESS_CONCURRENT_CHILDREN_OK slots=2,3 distinct_cr3=1
NORTHSTAR_PROCESS_SPAWNED task=13 parent=12 slot=3 source=fat16_root pages=2 arguments=0 fd_table=empty frames=12 principal=Agent
NORTHSTAR_FS_FD_CLEANUP task=13 descriptors=1 reason=fault cleared=1
NORTHSTAR_ORPHAN_REAPED task=13 parent=12 frames_released=12
NORTHSTAR_IPC_TIMEOUT task=11 ticks=2 returned=ETIMEDOUT
NORTHSTAR_WAIT_BLOCKED parent=2 child=9 budget_ticks=500
NORTHSTAR_TIMED_WAIT_SIBLING_RUNNING task=10
NORTHSTAR_WAIT_EARLY_TERMINAL parent=2 child=9 child_id=9 status=0x000000000000001e
NORTHSTAR_WAIT_BLOCKED parent=2 child=11 budget_ticks=3
NORTHSTAR_WAIT_DEFERRED_TICKS_INJECTED count=2 near_u32_limit=1
NORTHSTAR_WAIT_BUDGET_OK requested=3 elapsed_ge_budget=1 u64_crossed_u32=1
NORTHSTAR_WAIT_TIMEOUT parent=2 child=11 budget_ticks=3 errno=-110
NORTHSTAR_WAIT_TERMINAL parent=2 child=11 child_id=11 status=0xffffffffffffff92
NORTHSTAR_PROCESS_REAPED task=12 parent=2 state=exited status=42 frames_released=12
NORTHSTAR_PROCESS_IPC_OK root_send_denied=1 root_receive_denied=1 agent_send=1 agent_receive=1 receive_block_wake=1 timed_receive=1 deadline_ticks=2 timed_child_wait=1 wait_timeout_ticks=3 deferred_tick_sync=1 u64_monotonic=1 early_child_completion=1 cpu_sibling=1 child_survived=1 payload=1 sender=1 restricted_principal=1 principals_reaped=1
NORTHSTAR_PROCESS_SPAWN_EVIDENCE source=fat16_root children=4,5,6,7,8,9,10,11,12,13 parent_principal=OS_ROOT cpl3=1 arg_128=accepted arg_129=rejected elf_invalid=4 resource_limit=1 concurrent_children=2 agent_children=4 ipc=send_receive_block_wake timed_receive=deadline_ticks_2 timed_child_wait=deadline_ticks_3 child_exit_after_timeout=1 root_ipc_denied=2 wait_blocking=8 wait_immediate=1 exit=8 fault=2 root_reaped=1 parent_reaped=9 frames_restored=1
NORTHSTAR_PROCESS_SPAWN_OK root_identity_inherited=1 raw_create_kernel_owned=1 direct_parent_wait=1 exit_fault_cleanup=1 runtime_slots=4 concurrent_child_slots=2 agent_ipc_capabilities=least_privilege principal_reap=1 slot_reuse=1 address_spaces_private=1 fd_tables_private=1'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$serial"; then
    echo "required QEMU evidence missing: $marker" >&2
    exit 1
  fi
done
rejection_count=$(grep -Fc 'NORTHSTAR_PROCESS_SPAWN_REJECT_CLEAN' "$serial")
if [ "$rejection_count" -ne 6 ]; then
  echo "expected 6 rejected-spawn cleanup checks, found $rejection_count" >&2
  exit 1
fi
if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)' "$serial"; then
  echo "kernel reported an invariant failure in the FAT16 process-spawn test" >&2
  exit 1
fi
python3 - "$serial" <<'PY'
from pathlib import Path
import re, sys
text = Path(sys.argv[1]).read_text()
turns = re.findall(r'NORTHSTAR_PIT_ROTATE from=(\d+) to=(\d+)', text)
if turns != [('0','1'), ('1','2'), ('2','3'), ('3','0')] * 2:
    raise SystemExit(f'unexpected PIT rotation: {turns}')
checks = re.findall(r'NORTHSTAR_PIT_CONTEXT_OK task=(\d+) regs=r15,xmm15,mxcsr,x87cw', text)
if sorted(checks) != list('2345'):
    raise SystemExit(f'incomplete register checks: {checks}')
PY
echo "QEMU FAT16 root-owned child ELF spawn, isolation, parameter/resource bounds, wait/reap and fault cleanup test passed"
