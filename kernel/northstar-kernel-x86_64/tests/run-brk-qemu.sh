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
require("NORTHSTAR_MMAP_PARENT_OK task=2 regions=1 pages=2 zero_read_write=1 invalid_rollback=1 overlap=reject oversized=reject private=1 nx=1 root_principal=1")
require("NORTHSTAR_MMAP_ROOT_SIBLING_OK tasks=2,3 same_virtual_address=1 private_cr3=1 private_frames=1 nx=1 root_principal=1")
require("NORTHSTAR_MMAP_ROOT_SIBLING_UNMAP_OK task=3 regions=0 pages=0 page_table_released=1 task2_survived=1")
require("NORTHSTAR_MMAP_CHILD_OK task=4 regions=2 pages=3 same_virtual_address=1 private_cr3=1 private_frames=1 nx=1")
require("NORTHSTAR_MMAP_CHILD_UNMAP_OK task=4 remaining_region=1 remaining_pages=1 first_region_gone=1 sibling_survived=1")
require("NORTHSTAR_MMAP_CHILD_EXIT_CLEANUP_OK task=4 regions=1 pages=1 page_table_released=1 frames_zero=1")
require("NORTHSTAR_MMAP_PARENT_CLEANUP_OK task=2 regions=0 pages=0 page_table_released=1 child_fault_reaped=1")
require("NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=root_privileged page_isolation=1 ipc_siblings=1 ipc_blocking=1")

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
    if row[0] == "2" and row[4] == "invalid" and row[2] == "0x00000000401ed000"
    and row[3] == "0x00000000401ed000" and row[5] == "0"
]
if len(invalid_parent) != 2:
    raise SystemExit(f"expected two rejected out-of-range requests preserving the old break, got {invalid_parent!r}")
if not any(row[0] == "2" and row[1] == "0x00000000401ee020" and row[4] == "grow" for row in calls):
    raise SystemExit("task 2 did not grow its byte-granular break to 0x401ee020")
if sum(row[0] == "2" and row[4] == "shrink" and row[5] == "1" for row in calls) != 2:
    raise SystemExit("task 2 did not release the second page on both shrink operations")
if not any(row[0] == "4" and row[1] == "0x00000000401ee020" and row[4] == "grow" for row in calls):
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
base = 0x401ED000
page2 = 0x401EE000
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

mmap_pattern = re.compile(
    r"^NORTHSTAR_MMAP_ZERO_MAP task=(\d+) vaddr=0x([0-9a-f]{16}) "
    r"frame=0x([0-9a-f]{16}) table=0x([0-9a-f]{16}) pte=0x([0-9a-f]{16}) "
    r"access=(read|write) zeroed=1 private=1 nx=1$",
    re.MULTILINE,
)
mmap_maps = [
    (int(task), int(address, 16), int(frame, 16), int(table, 16), int(pte, 16), access)
    for task, address, frame, table, pte, access in mmap_pattern.findall(text)
]
mmap_base = 0x40200000
for task, address, expected_count in (
    (2, mmap_base, 2), (2, mmap_base + 0x1000, 2),
    (3, mmap_base, 1), (3, mmap_base + 0x1000, 1),
    (4, mmap_base, 1), (4, mmap_base + 0x1000, 1), (4, mmap_base + 0x4000, 1),
):
    selected = [row for row in mmap_maps if row[0] == task and row[1] == address]
    if len(selected) != expected_count:
        raise SystemExit(
            f"task {task} mmap page {address:#x} was faulted {len(selected)} times; expected {expected_count}"
        )
for task, address, frame, table, pte, _ in mmap_maps:
    if frame == 0 or table == 0 or pte & 0x000FFFFFFFFFF000 != frame:
        raise SystemExit(f"mmap PTE/frame bookkeeping is inconsistent for task {task} at {address:#x}")
    if pte & 0x7 != 0x7 or pte >> 63 != 1:
        raise SystemExit(f"mmap PTE for task {task} at {address:#x} is not present/user/RW/NX: {pte:#x}")
parent_first = [row for row in mmap_maps if row[0] == 2 and row[1] in (mmap_base, mmap_base + 0x1000)][:2]
parent_remap = [row for row in mmap_maps if row[0] == 2 and row[1] in (mmap_base, mmap_base + 0x1000)][2:]
if len(parent_first) != 2 or len(parent_remap) != 2:
    raise SystemExit("task 2 did not fault in both pages before and after unmap/remap")
if {(row[1], row[2]) for row in parent_first} != {(row[1], row[2]) for row in parent_remap}:
    raise SystemExit("task 2 remap did not reuse the released data frames")
for address in (mmap_base, mmap_base + 0x1000):
    task2_page = [row for row in mmap_maps if row[0] == 2 and row[1] == address]
    task3_page = [row for row in mmap_maps if row[0] == 3 and row[1] == address]
    if len(task2_page) != 2 or len(task3_page) != 1 or task2_page[0][2] == task3_page[0][2]:
        raise SystemExit(f"root-owned tasks 2 and 3 did not isolate the same VA {address:#x}")

call_pattern = re.compile(
    r"^NORTHSTAR_MMAP_CALL task=(\d+) addr=0x([0-9a-f]{16}) "
    r"length=0x([0-9a-f]{16}) status=(ok|invalid|no_memory)",
    re.MULTILINE,
)
mmap_calls = [
    (int(task), int(address, 16), int(length, 16), status)
    for task, address, length, status in call_pattern.findall(text)
]
for expected in (
    (2, mmap_base + 1, 0x1000, "invalid"),
    (2, mmap_base, 0, "invalid"),
    (2, mmap_base, 17 * 0x1000, "no_memory"),
    (2, mmap_base + 0x1000, 0x1000, "invalid"),
):
    if expected not in mmap_calls:
        raise SystemExit(f"missing expected rejected mmap request: {expected!r}")

munmap_pattern = re.compile(
    r"^NORTHSTAR_MUNMAP_CALL task=(\d+) addr=0x([0-9a-f]{16}) "
    r"length=0x([0-9a-f]{16}) status=(ok|invalid)(?: frames_released=(\d+) exact=1 zeroed=1)?"
    r"(?: errno=-22)?$",
    re.MULTILINE,
)
munmap_calls = [
    (int(task), int(address, 16), int(length, 16), status, int(frames or 0))
    for task, address, length, status, frames in munmap_pattern.findall(text)
]
if (2, mmap_base, 0x1000, "invalid", 0) not in munmap_calls:
    raise SystemExit("partial munmap was not rejected without changing the parent's region")
if (4, mmap_base, 0x2000, "invalid", 0) not in munmap_calls:
    raise SystemExit("duplicate child munmap was not rejected after the exact unmap")
for expected in (
    (2, mmap_base, 0x2000, "ok", 2),
    (3, mmap_base, 0x2000, "ok", 2),
    (4, mmap_base, 0x2000, "ok", 2),
):
    if expected not in munmap_calls:
        raise SystemExit(f"missing successful exact munmap evidence: {expected!r}")

release_pattern = re.compile(
    r"^NORTHSTAR_MMAP_FRAME_RELEASE task=(\d+) frame=0x([0-9a-f]{16}) reason=munmap$",
    re.MULTILINE,
)
released_frames = [(int(task), int(frame, 16)) for task, frame in release_pattern.findall(text)]
parent_released = {frame for task, frame in released_frames if task == 2}
if not {row[2] for row in parent_first}.issubset(parent_released):
    raise SystemExit("parent munmap did not release its mapped data frames")

fault = re.search(
    r"^NORTHSTAR_USER_FAULT task=2 cpl=3 vector=14 error=0x[0-9a-f]{16} "
    r"cr2=0x00000000401ee000 disposition=contained$",
    text,
    re.MULTILINE,
)
if not fault:
    raise SystemExit("the post-shrink access was not contained as a #PF at 0x401ee000")
child_fault = re.search(
    r"^NORTHSTAR_USER_FAULT task=4 cpl=3 vector=14 error=0x[0-9a-f]{16} "
    r"cr2=0x0000000040200000 disposition=contained$",
    text,
    re.MULTILINE,
)
if not child_fault:
    raise SystemExit("task 4's access after exact munmap was not contained as an isolated #PF")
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
