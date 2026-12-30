#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-anonymous-reclaim.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-60s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the anonymous-reclaim test" >&2
  exit 1
}

CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
NORTHSTAR_ANON_RECLAIM_TEST=1 \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
  sh "$ROOT/build.sh"

set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -m 64M \
  -drive "file=$BUILD_DIR/northstar-kernel.img,format=raw,if=floppy" \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'Kernel anonymous-reclaim serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from successful anonymous-reclaim debug-exit)" >&2
  exit 1
fi

python3 - "$SERIAL" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text(errors="replace")

def rows(pattern: str):
    return re.findall(pattern, text, re.MULTILINE)

success = re.search(
    r"^NORTHSTAR_ANON_RECLAIM_OK heap_reclaims=(\d+) heap_refaults=(\d+) "
    r"mmap_reclaims=(\d+) mmap_refaults=(\d+) dirty_preserved=1 "
    r"cr3_private=1 munmap_frames_restored=1$",
    text,
    re.MULTILINE,
)
if not success:
    raise SystemExit("missing successful anonymous-reclaim terminal assertion")
if tuple(map(int, success.groups())) != (16, 1, 9, 1):
    raise SystemExit(f"unexpected terminal reclaim/refault counters: {success.groups()!r}")

heap_reclaims = rows(
    r"^NORTHSTAR_ANON_RECLAIM kind=heap va=0x([0-9a-f]{16}) "
    r"frame=0x([0-9a-f]{16}) dirty=0 zeroed=1$"
)
mmap_reclaims = rows(
    r"^NORTHSTAR_ANON_RECLAIM kind=mmap va=0x([0-9a-f]{16}) "
    r"frame=0x([0-9a-f]{16}) dirty=0 zeroed=1$"
)
if len(heap_reclaims) != 16 or len(mmap_reclaims) != 9:
    raise SystemExit(
        f"reclaim event totals differ: heap={len(heap_reclaims)}, mmap={len(mmap_reclaims)}"
    )
if {int(address, 16) for address, _ in heap_reclaims} - set(range(0x401ED000, 0x401FD000, 0x1000)):
    raise SystemExit("heap reclaim escaped the live heap window")
if {int(address, 16) for address, _ in mmap_reclaims} - set(range(0x40200000, 0x40210000, 0x1000)):
    raise SystemExit("mmap reclaim escaped the reserved mmap window")

heap_maps = rows(
    r"^NORTHSTAR_DEMAND_ZERO_MAP task=(\d+) vaddr=0x([0-9a-f]{16}) "
    r"frame=0x([0-9a-f]{16}) pte=0x([0-9a-f]{16}) access=read zeroed=1$"
)
mmap_maps = rows(
    r"^NORTHSTAR_MMAP_ZERO_MAP task=(\d+) vaddr=0x([0-9a-f]{16}) "
    r"frame=0x([0-9a-f]{16}) table=0x[0-9a-f]{16} pte=0x([0-9a-f]{16}) "
    r"access=read zeroed=1 private=1 nx=1$"
)
a_heap = [(int(address, 16), int(frame, 16), int(pte, 16))
          for task, address, frame, pte in heap_maps if int(task) == 2]
b_heap = [(int(address, 16), int(frame, 16), int(pte, 16))
          for task, address, frame, pte in heap_maps if int(task) == 3]
a_mmap = [(int(address, 16), int(frame, 16), int(pte, 16))
          for task, address, frame, pte in mmap_maps if int(task) == 2]
expected_heap = set(range(0x401ED000, 0x401FD000, 0x1000))
expected_mmap = set(range(0x40200000, 0x40210000, 0x1000))
if len(a_heap) != 17 or {address for address, _, _ in a_heap} != expected_heap:
    raise SystemExit("task A did not map all 16 heap pages plus a refault")
if len(b_heap) != 1 or b_heap[0][0] != 0x401ED000:
    raise SystemExit("task B did not independently demand-map the shared virtual address")
if len(a_mmap) != 17 or {address for address, _, _ in a_mmap} != expected_mmap:
    raise SystemExit("task A did not map all 16 mmap pages plus a refault")
for task, mappings in ((2, a_heap), (3, b_heap), (2, a_mmap)):
    for address, frame, pte in mappings:
        if pte & 0x000FFFFFFFFFF000 != frame:
            raise SystemExit(f"task {task} page {address:#x} PTE/frame mismatch")
        if pte & 0x7 != 0x7 or pte >> 63 != 1:
            raise SystemExit(f"task {task} page {address:#x} lacks present/user/RW/NX flags")
if a_heap[0][1] == b_heap[0][1]:
    raise SystemExit("same heap virtual address aliases the same frame across task CR3s")

if not re.search(
    r"^NORTHSTAR_MMAP_CALL task=2 addr=0x0000000040200000 "
    r"length=0x0000000000010000 status=ok reserved=1 lazy=1 private=1 nx=1$",
    text,
    re.MULTILINE,
):
    raise SystemExit("missing successful private lazy mmap reservation")
if not re.search(
    r"^NORTHSTAR_MUNMAP_CALL task=2 addr=0x0000000040200000 "
    r"length=0x0000000000010000 status=ok frames_released=8 exact=1 zeroed=1$",
    text,
    re.MULTILINE,
):
    raise SystemExit("missing exact mmap unmap and frame-release evidence")
if re.search(r"NORTHSTAR_(?:KERNEL_FAIL|KERNEL_PANIC|ANON_RECLAIM_FAIL)", text):
    raise SystemExit("kernel reported a failure marker")
print(
    "QEMU anonymous reclaim passed: 16 heap and 9 mmap clean-page evictions, zero-filled refaults, "
    "dirty-page preservation, private same-VA CR3 mappings, exact munmap, and frame restoration."
)
PY
