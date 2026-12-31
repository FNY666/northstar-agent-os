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

for vector in 6 0 3; do
  SCENARIO_DIR="$BUILD_DIR/vector-$vector"
  mkdir -p "$SCENARIO_DIR"
  SERIAL="$SCENARIO_DIR/kernel.serial"
  NORTHSTAR_KERNEL_EXCEPTION_TEST=1 \
    NORTHSTAR_KERNEL_EXCEPTION_VECTOR="$vector" \
    NORTHSTAR_KERNEL_BUILD_DIR="$SCENARIO_DIR" \
    sh "$ROOT/build.sh"
  set +e
  timeout "$TIMEOUT" "$QEMU" \
    -machine pc,accel=tcg \
    -m 64M \
    -drive "file=$SCENARIO_DIR/northstar-kernel.img,format=raw,if=floppy" \
    -boot order=a \
    -serial "file:$SERIAL" \
    -monitor none \
    -display none \
    -no-reboot \
    -no-shutdown \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
  status=$?
  set -e
  printf 'Kernel CPL0-exception vector %s serial output:\n' "$vector"
  cat "$SERIAL"
  if [ "$status" -ne 35 ]; then
    echo "QEMU vector $vector exited with status $status (expected 35 from fail-closed kernel exception)" >&2
    exit 1
  fi
  expected="NORTHSTAR_KERNEL_EXCEPTION cpl=0 vector=$vector error=0x0000000000000000"
  if ! grep -Fq "$expected" "$SERIAL"; then
    echo "CPL0 vector $vector was not reported with its origin, vector, and synthetic zero error slot" >&2
    exit 1
  fi
  count=$(grep -F -c "NORTHSTAR_KERNEL_EXCEPTION cpl=0 vector=$vector " "$SERIAL" || true)
  if [ "$count" -ne 1 ]; then
    echo "expected one CPL0 vector $vector report; got $count" >&2
    exit 1
  fi
  if grep -Fq 'NORTHSTAR_USER_FAULT' "$SERIAL" || grep -Fq 'NORTHSTAR_USER_EXCEPTION' "$SERIAL"; then
    echo "CPL0 vector $vector was incorrectly routed through user-task containment" >&2
    exit 1
  fi
done
echo 'QEMU CPL0 #UD/#DE/#BP fail-closed negative tests passed'
