#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-kernel-exception.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded kernel-exception test" >&2
  exit 1
}

NORTHSTAR_KERNEL_EXCEPTION_TEST=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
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
printf 'Kernel CPL0-exception serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 35 ]; then
  echo "QEMU exited with status $status (expected 35 from fail-closed kernel exception)" >&2
  exit 1
fi
if ! grep -Fq 'NORTHSTAR_KERNEL_EXCEPTION cpl=0 vector=6' "$SERIAL"; then
  echo 'CPL0 exception was not reported with its origin and vector' >&2
  exit 1
fi
if grep -Fq 'NORTHSTAR_USER_FAULT' "$SERIAL" || grep -Fq 'NORTHSTAR_USER_EXCEPTION' "$SERIAL"; then
  echo 'CPL0 exception was incorrectly routed through user-task containment' >&2
  exit 1
fi
echo 'QEMU CPL0 #UD fail-closed negative test passed'
