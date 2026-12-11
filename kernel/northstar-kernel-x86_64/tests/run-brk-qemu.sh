#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-brk.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the brk test" >&2
  exit 1
}
CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
NORTHSTAR_BRK_TEST=1 \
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
printf 'Kernel brk serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from successful brk debug-exit)" >&2
  exit 1
fi
python3 - "$SERIAL" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text(errors="replace")

def require(marker: str) -> None:
    if marker not in text:
        raise SystemExit(f"missing brk QEMU evidence: {marker}")

require("NORTHSTAR_BRK_TASK_A_OK invalid_rollback=1 shrink_release=1 regrow_zero=1 cross_page_rw=1")
require("NORTHSTAR_BRK_CHILD_OK task=4 pages=2 zero_read_write=1 same_virtual_address=1 private_cr3=1")
require("NORTHSTAR_BRK_OK syscall=9 byte_break=1 bounds=checked shrink=zero_reclaim=1 per_task=1 child_reap=zeroed out_of_range=contained")
require("NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1")

calls = re.findall(
    r"^NORTHSTAR_BRK_CALL task=(\d+) requested=(0x[0-9a-f]{16}) old=(0x[0-9a-f]{16}) "
    r"new=(0x[0-9a-f]{16}) status=(\w+) released_pages=(\d+)$",
    text,
    re.MULTILINE,
)
if not calls:
    raise SystemExit("no syscall 9 brk audit lines found")
invalid_parent = [
    row for row in calls
    if row[0] == "2" and row[4] == "invalid" and row[2] == "0x00000000401ee000"
    and row[3] == "0x00000000401ee000" and row[5] == "0"
]
if len(invalid_parent) != 2:
    raise SystemExit(f"expected two rejected out-of-range requests preserving the old break, got {invalid_parent!r}")
if not any(row[0] == "2" and row[1] == "0x00000000401ef020" and row[4] == "grow" for row in calls):
    raise SystemExit("task 2 did not grow its byte-granular break to 0x401ef020")
if sum(row[0] == "2" and row[4] == "shrink" and row[5] == "1" for row in calls) != 2:
    raise SystemExit("task 2 did not release the second page on both shrink operations")
if not any(row[0] == "4" and row[1] == "0x00000000401ef020" and row[4] == "grow" for row in calls):
    raise SystemExit("child task 4 did not establish its independent heap break")

map_pattern = re.compile(
    r"^NORTHSTAR_DEMAND_ZERO_MAP task=(\d+) vaddr=0x([0-9a-f]{16}) "
    r"frame=0x([0-9a-f]{16}) pte=0x([0-9a-f]{16}) "
    r"access=read zeroed=1$",
    re.MULTILINE,
)
mappings = [
    (int(task), int(address, 16), int(frame, 16), int(pte, 16))
    for task, address, frame, pte in map_pattern.findall(text)
]
base = 0x401EE000
page2 = 0x401EF000
for task, address, expected_count in ((2, base, 1), (2, page2, 2), (4, base, 1), (4, page2, 1)):
    selected = [entry for entry in mappings if entry[0] == task and entry[1] == address]
    if len(selected) != expected_count:
        raise SystemExit(
            f"task {task} mapped {address:#x} {len(selected)} times; expected {expected_count}"
        )
for _, address, _, pte in mappings:
    if pte & 0x000FFFFFFFFFF000 == 0 or pte & 0x7 != 0x7 or pte >> 63 != 1:
        raise SystemExit(f"heap PTE for {address:#x} is not present/user/RW/NX: {pte:#x}")
parent_base_frames = {frame for task, address, frame, _ in mappings if task == 2 and address == base}
child_base_frames = {frame for task, address, frame, _ in mappings if task == 4 and address == base}
if len(parent_base_frames) != 1 or len(child_base_frames) != 1 or parent_base_frames == child_base_frames:
    raise SystemExit("task 2 and child 4 did not receive private frames for the same virtual heap page")

fault = re.search(
    r"^NORTHSTAR_USER_FAULT task=2 cpl=3 vector=14 error=0x[0-9a-f]{16} "
    r"cr2=0x00000000401ef000 disposition=contained$",
    text,
    re.MULTILINE,
)
if not fault:
    raise SystemExit("the post-shrink access was not contained as a #PF at 0x401ef000")
reclaim = re.search(r"^NORTHSTAR_FRAME_RECLAIM_OK task=4 frames=(\d+) restored=1 zeroed=1$", text, re.MULTILINE)
reaped = re.search(
    r"^NORTHSTAR_CHILD_REAP_OK task=4 slot=\d+ mailbox=empty frames_released=(\d+) frames_zero=1 free_restored=1$",
    text,
    re.MULTILINE,
)
if not (reclaim and reaped) or int(reclaim.group(1)) != int(reaped.group(1)) or int(reaped.group(1)) < 2:
    raise SystemExit("child heap pages were not included in verified zeroed frame reclamation")
if re.search(r"NORTHSTAR_(?:E820_FAIL|KERNEL_FAIL|KERNEL_PANIC)", text):
    raise SystemExit("kernel reported an invariant failure")
print(
    "QEMU dynamic brk passed: invalid-request rollback, byte break and 16-page bounds, "
    "cross-page zero/read/write, shrink/re-grow zeroing, private child frames, reap cleanup, "
    "and contained post-shrink access."
)
PY
