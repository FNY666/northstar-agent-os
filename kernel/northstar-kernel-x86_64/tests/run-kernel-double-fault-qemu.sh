#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-kernel-double-fault.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
for tool in "$QEMU" timeout; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required double-fault test tool not found: $tool" >&2
    exit 1
  }
done
NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"
set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -cpu max \
  -m 64M \
  -drive "file=$BUILD_DIR/build/northstar-kernel.img,format=raw,if=floppy" \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'Kernel double-fault IST serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from the successful IST assertion)" >&2
  exit 1
fi
python3 - "$SERIAL" <<'PY'
from pathlib import Path
import sys
text = Path(sys.argv[1]).read_text(errors="replace")
required = [
    "NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
    "NORTHSTAR_DOUBLE_FAULT_IST_TEST_BEGIN trigger=gp_delivery_stack_fault",
    "NORTHSTAR_DOUBLE_FAULT_IST_OK vector=8 error=0 frame_on_ist=1 bytes=4096",
]
positions = []
for marker in required:
    position = text.find(marker)
    if position < 0:
        raise SystemExit(f"required double-fault IST evidence missing: {marker}")
    positions.append(position)
if positions != sorted(positions):
    raise SystemExit("double-fault IST evidence appeared out of order")
if "NORTHSTAR_DOUBLE_FAULT_IST_FAIL" in text:
    raise SystemExit("double-fault frame was outside the dedicated IST stack")
if "NORTHSTAR_KERNEL_EXCEPTION" in text or "NORTHSTAR_KERNEL_PANIC" in text:
    raise SystemExit("double fault escaped the dedicated IST validation path")
PY
echo "QEMU TCG BIOS double-fault IST frame placement, vector, error code, bounded stack, and fail-stop assertion passed"
