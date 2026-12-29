#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-ata-permanent-busy.XXXXXX")
ATA_DISK="$BUILD_DIR/permanent-busy.raw"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-90s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the permanent-BSY test" >&2
  exit 1
}
command -v truncate >/dev/null 2>&1 || {
  echo "truncate command is required to create an independent raw ATA image" >&2
  exit 1
}

truncate -s 16M "$ATA_DISK"
NORTHSTAR_ATA_PIO_TEST=permanent_busy \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  "$ROOT/build.sh"
floppy="$BUILD_DIR/build/northstar-kernel.img"
serial="$BUILD_DIR/kernel.serial"

set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -cpu max \
  -m 64M \
  -drive "file=$floppy,format=raw,if=floppy" \
  -drive "file=$ATA_DISK,format=raw,if=ide,index=0" \
  -boot order=a \
  -serial "file:$serial" \
  -monitor none \
  -display none \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e

printf '%s\n' 'QEMU ATA permanent-BSY fault-injection serial output:'
cat "$serial"
if [ "$status" -ne 33 ]; then
  echo "QEMU ATA permanent-BSY scenario exited with status $status (expected 33)" >&2
  exit 1
fi

required='NORTHSTAR_TIMER_READY hz=100 vector=32
NORTHSTAR_ATA_PERMANENT_BUSY_TIMEOUT_OK phase=command_ready last_status=0x0000000000000080
NORTHSTAR_ATA_PIO_TEST_OK phase=permanent_busy'
printf '%s\n' "$required" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$serial"; then
    echo "required permanent-BSY evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)|NORTHSTAR_ATA_TEST_FAIL' "$serial"; then
  echo "kernel reported a permanent-BSY invariant failure" >&2
  exit 1
fi
if ! grep -Eq 'NORTHSTAR_ATA_PERMANENT_BUSY_TIMEOUT_OK .*polls=[1-9][0-9]* .*pit_ticks=[1-9][0-9]* .*deadline_enforced=1 lock_held=1' "$serial"; then
  echo "permanent-BSY marker did not prove nonzero polls, PIT ticks, and deadline enforcement" >&2
  exit 1
fi

echo "Real QEMU ATA permanent-BSY fault injection timed out through the PIT deadline while the ATA lock was held"
