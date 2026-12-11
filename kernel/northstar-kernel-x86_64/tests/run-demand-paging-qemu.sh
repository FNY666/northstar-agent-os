#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-demand-paging.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the demand-paging test" >&2
  exit 1
}
CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
NORTHSTAR_DEMAND_PAGING_TEST=1 \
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
printf 'Kernel demand-paging serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from successful demand-paging debug-exit)" >&2
  exit 1
fi
python3 - "$SERIAL" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text(errors="replace")
pattern = re.compile(
    r"^NORTHSTAR_DEMAND_ZERO_MAP task=(\d+) vaddr=0x([0-9a-f]{16}) "
    r"frame=0x([0-9a-f]{16}) pte=0x([0-9a-f]{16}) "
    r"access=read zeroed=1$",
    re.MULTILINE,
)
mappings = [
    (int(task), int(address, 16), int(frame, 16), int(pte, 16))
    for task, address, frame, pte in pattern.findall(text)
]
expected_addresses = {0x401EE000, 0x401EF000}
for task in (2, 4):
    actual = {address for owner, address, _, _ in mappings if owner == task}
    if actual != expected_addresses:
        raise SystemExit(f"task {task} demand mappings were {actual!r}, expected {expected_addresses!r}")
if len(mappings) != 4:
    raise SystemExit(f"expected exactly four demand mappings, found {len(mappings)}")
frames = [frame for _, _, frame, _ in mappings]
if len(set(frames)) != 4:
    raise SystemExit("demand pages aliased physical frames across addresses or task CR3s")
for task, address, frame, pte in mappings:
    if pte & 0x000FFFFFFFFFF000 != frame:
        raise SystemExit(f"task {task} page {address:#x} PTE does not point at its allocated frame")
    if pte & 0x7 != 0x7 or pte >> 63 != 1:
        raise SystemExit(f"task {task} page {address:#x} is not present/user/writable/NX: {pte:#x}")
for address in expected_addresses:
    owner_frames = {frame for task, page, frame, _ in mappings if page == address and task in (2, 4)}
    if len(owner_frames) != 2:
        raise SystemExit(f"same virtual page {address:#x} was not private to both task CR3s")

for marker in (
    "NORTHSTAR_DEMAND_ZERO_USER_OK task=2 pages=2 zero_read_write=1",
    "NORTHSTAR_DEMAND_ZERO_CHILD_OK task=4 pages=2 zero_read_write=1 cr3_private=1",
    "NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1",
    "NORTHSTAR_DEMAND_ZERO_PAGING_OK heap_pages=16 tasks=2,4 per_cr3=1 zeros=1 writable=1 child_reap=zeroed",
):
    if marker not in text:
        raise SystemExit(f"missing demand-paging evidence: {marker}")

spawn = re.search(
    r"^NORTHSTAR_CHILD_SPAWN_OK task=4 .* verified_pages=(\d+) frames=(\d+) ",
    text,
    re.MULTILINE,
)
reclaim = re.search(
    r"^NORTHSTAR_FRAME_RECLAIM_OK task=4 frames=(\d+) restored=1 zeroed=1$",
    text,
    re.MULTILINE,
)
reaped = re.search(
    r"^NORTHSTAR_CHILD_REAP_OK task=4 .* frames_released=(\d+) frames_zero=1 free_restored=1$",
    text,
    re.MULTILINE,
)
if not (spawn and reclaim and reaped):
    raise SystemExit("missing child allocation, reclamation, or reaping counters")
base_frames = int(spawn.group(2))
reclaimed_frames = int(reclaim.group(1))
reaped_frames = int(reaped.group(1))
if reclaimed_frames != base_frames + 2 or reaped_frames != reclaimed_frames:
    raise SystemExit(
        f"child ownership/reclaim mismatch: base={base_frames}, reclaimed={reclaimed_frames}, reaped={reaped_frames}"
    )
if re.search(r"NORTHSTAR_(?:E820_FAIL|KERNEL_FAIL|KERNEL_PANIC)", text):
    raise SystemExit("kernel reported an invariant failure")
print(
    "QEMU demand-zero paging passed: two pages per task, same virtual addresses on "
    "distinct CR3-backed frames, present/user/RW/NX PTEs, zero-fill, and child frame reclaim."
)
PY
