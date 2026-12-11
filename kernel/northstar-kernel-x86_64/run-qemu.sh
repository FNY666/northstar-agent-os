#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
"$ROOT/build.sh"
IMAGE=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build"}/northstar-kernel.img
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-15s}
command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded smoke test" >&2
  exit 1
}
SERIAL=$(mktemp "${TMPDIR:-/tmp}/northstar-qemu-serial.XXXXXX")
trap 'rm -f "$SERIAL"' EXIT HUP INT TERM
set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -m 64M \
  -drive file="$IMAGE",format=raw,if=floppy \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'Kernel serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from kernel debug-exit)" >&2
  exit 1
fi
if ! grep -Fq 'NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1' "$SERIAL"; then
  echo "kernel boot marker missing" >&2
  exit 1
fi
echo "QEMU boot smoke test passed"
