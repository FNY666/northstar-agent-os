#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-kernel-smap.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
unset NORTHSTAR_USER_ELF || true
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the kernel SMAP test" >&2
  exit 1
}

NORTHSTAR_KERNEL_SMAP_TEST=1 \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"

run_scenario() {
  label=$1
  cpu=$2
  expected_support=$3
  serial="$BUILD_DIR/$label.serial"
  set +e
  timeout "$TIMEOUT" "$QEMU" \
    -machine pc,accel=tcg \
    -cpu "$cpu" \
    -m 64M \
    -drive "file=$BUILD_DIR/build/northstar-kernel.img,format=raw,if=floppy" \
    -boot order=a \
    -serial "file:$serial" \
    -monitor none \
    -display none \
    -no-reboot \
    -no-shutdown \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
  status=$?
  set -e

  printf 'QEMU kernel SMAP (%s) serial output:\n' "$label"
  cat "$serial"
  if [ "$status" -ne 33 ]; then
    echo "QEMU kernel SMAP scenario $label exited with status $status (expected 33 from successful assertions)" >&2
    exit 1
  fi

  python3 - "$serial" "$expected_support" <<'PY'
from pathlib import Path
import re
import sys

serial_path = Path(sys.argv[1])
expected_support = int(sys.argv[2])
text = serial_path.read_text(errors="replace")
match = re.search(
    r"^NORTHSTAR_KERNEL_SMAP_STATE cpuid=([01]) enabled=([01]) cr4=(0x[0-9a-fA-F]+)$",
    text,
    re.MULTILINE,
)
if match is None:
    raise SystemExit("guest CPUID/CR4 SMAP state marker is missing or malformed")
supported, enabled, cr4 = int(match.group(1)), int(match.group(2)), int(match.group(3), 16)
if supported != expected_support or enabled != expected_support:
    raise SystemExit(
        f"guest SMAP state mismatch: cpuid={supported}, enabled={enabled}, expected={expected_support}"
    )
if bool(cr4 & (1 << 21)) != bool(expected_support):
    raise SystemExit(f"guest CR4.SMAP bit mismatch: cr4={cr4:#x}, expected={expected_support}")

mode_marker = (
    "NORTHSTAR_SMAP_ENFORCEMENT_OK cpuid=1 enabled=1 user_read=fault:0x1 user_write=fault:0x3 helper_read=pass helper_write=pass entry_ac=cleared return_ac=restored"
    if expected_support
    else "NORTHSTAR_SMAP_DISABLED_OK cpuid=0 enabled=0 user_read=allowed user_write=allowed helper_read=pass helper_write=pass"
)
required = [
    "NORTHSTAR_KERNEL_SMAP_STATE ",
    mode_marker,
    "NORTHSTAR_USERCOPY_FIXUP_OK read_pf=0x0 write_pf=0x2 exact_rip=pass direction=pass fault_address=pass saved_ac=cleared return_ac=cleared pte_restore=pass normal_copy=pass negative_match=pass",
    "NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
    "NORTHSTAR_CPL3_ENTER task=3 cpl=3",
    "NORTHSTAR_TASK_EXITED task=3",
]
positions = []
for marker in required:
    position = text.find(marker)
    if position < 0:
        raise SystemExit(f"required SMAP QEMU evidence missing: {marker}")
    positions.append(position)
if positions != sorted(positions):
    raise SystemExit("SMAP QEMU evidence appeared out of order")
if "NORTHSTAR_KERNEL_FAIL" in text or "NORTHSTAR_KERNEL_PANIC" in text:
    raise SystemExit("kernel reported an invariant failure during the SMAP scenario")
PY
}

run_scenario enabled 'max,+smap' 1
run_scenario feature-hidden 'max,-smap' 0

echo "QEMU BIOS SMAP enforcement, exact CPL0 user-page faults, post-preflight usercopy read/write fixups, negative-match controls, AC clearing, feature-hidden fallback, and CPL3 task execution passed"
