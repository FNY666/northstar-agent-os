#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-high-frame-qemu.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
RAM=${NORTHSTAR_HIGH_FRAME_RAM:-128M}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the high-frame test" >&2
  exit 1
}

CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
NORTHSTAR_PROCESS_LIFECYCLE_TEST=1 \
NORTHSTAR_HIGH_FRAME_TEST=1 \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
  sh "$ROOT/build.sh"

set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -m "$RAM" \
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
printf 'Kernel high-physical-frame serial output (-m %s):\n' "$RAM"
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from successful process-lifecycle debug-exit)" >&2
  exit 1
fi

python3 - "$SERIAL" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text(errors="replace")

def require(pattern: str, label: str) -> re.Match[str]:
    match = re.search(pattern, text, re.MULTILINE)
    if not match:
        raise SystemExit(f"missing or malformed {label} serial evidence")
    return match

pool = require(
    r"^NORTHSTAR_FRAME_POOL_READY start=0x[0-9a-f]{16} "
    r"end=0x0000000040000000 frames=(\d+) free=(\d+) "
    r"source=bios_e820 cap_end=0x0000000040000000 "
    r"above_cap_ranges=(\d+) above_cap_bytes=0x([0-9a-f]{16})$",
    "1-GiB E820 frame-pool",
)
frames = int(pool.group(1))
free = int(pool.group(2))
above_ranges = int(pool.group(3))
above_bytes = int(pool.group(4), 16)
if frames <= 16128 or free != frames:
    raise SystemExit(f"128-MiB QEMU did not expose >64-MiB frames (frames={frames}, free={free})")
e820_entries = [
    (int(index), int(base, 16), int(length, 16), int(kind))
    for index, base, length, kind in re.findall(
        r"^NORTHSTAR_E820_RANGE index=(\d+) base=0x([0-9a-f]{16}) "
        r"length=0x([0-9a-f]{16}) type=(\d+) attributes=0x[0-9a-f]{16}$",
        text,
        re.MULTILINE,
    )
]
if not e820_entries:
    raise SystemExit("BIOS E820 range evidence missing")
above_cap = [entry for entry in e820_entries if entry[1] + entry[2] > 0x40000000]
expected_above_bytes = sum(
    entry[1] + entry[2] - max(entry[1], 0x40000000) for entry in above_cap
)
if len(above_cap) != above_ranges or expected_above_bytes != above_bytes:
    raise SystemExit("allocator cap-outside statistics do not match the BIOS E820 entries")
if not above_cap or any(entry[3] == 1 for entry in above_cap):
    raise SystemExit("expected the QEMU E820 cap-outside regions to be reserved, not usable")

drain = require(
    r"^NORTHSTAR_FRAME_LOW_DRAIN_OK threshold=0x0000000004000000 "
    r"frames=(\d+) first_high=0x([0-9a-f]{16}) retained_low=1$",
    "low-frame drain",
)
drained = int(drain.group(1))
first_high = int(drain.group(2), 16)
if drained == 0 or first_high <= 0x04000000:
    raise SystemExit(f"allocator did not pass the strict 64-MiB boundary: {drain.group(0)}")

child = require(
    r"^NORTHSTAR_FRAME_HIGH_CHILD task=4 cr3=0x([0-9a-f]{16}) "
    r"code=0x([0-9a-f]{16}) pte=0x([0-9a-f]{16}) "
    r"user_stack=0x([0-9a-f]{16}) kernel_stack=0x([0-9a-f]{16}) "
    r"code_above_64m=1 mapped_user=1$",
    "high physical child mapping",
)
cr3, code, pte, user_stack, kernel_stack = (int(value, 16) for value in child.groups())
if min(cr3, code, user_stack, kernel_stack) <= 0x04000000:
    raise SystemExit("a child-owned frame was not strictly above 64 MiB")
if max(cr3, code, user_stack, kernel_stack) >= 0x40000000:
    raise SystemExit("allocator returned a child frame at or above its 1-GiB cap")
if pte & 0x000FFFFFFFFFF000 != code or pte & 0x7 != 0x5:
    raise SystemExit("child code PTE did not point to the high physical frame as a present user page")

for marker in (
    "NORTHSTAR_CHILD_EXECUTED task=4 cpl=3",
    "NORTHSTAR_FRAME_REUSE_ZERO_OK old_task=4 new_task=5 old_frames=9 reused=9 all_zero=1",
    "NORTHSTAR_CHILD_REAP_OK task=4 slot=2 mailbox=empty frames_released=9 frames_zero=1 free_restored=1",
    "NORTHSTAR_PROCESS_LIFECYCLE_OK root_managed=1 bounded_runtime_slots=3 per_child_cr3=1 per_child_stacks=1 identity_monotonic=1",
):
    if marker not in text:
        raise SystemExit(f"missing high-frame CPL3/release regression marker: {marker}")
if re.search(r"NORTHSTAR_(?:E820_FAIL|KERNEL_FAIL|KERNEL_PANIC)", text):
    raise SystemExit("kernel reported an E820 or runtime invariant failure")
print(
    "QEMU high-frame test passed: "
    f"pool_frames={frames}, low_frames_held={drained}, first_high=0x{first_high:016x}, "
    f"CPL3_child_code=0x{code:016x}, PTE=0x{pte:016x}, high_frame_reuse=zeroed"
)
PY
