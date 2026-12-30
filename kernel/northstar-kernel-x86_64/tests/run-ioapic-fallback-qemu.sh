#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-ioapic-fallback.XXXXXX")
IMAGE="$BUILD_DIR/build/northstar-kernel.img"
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" timeout; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required IOAPIC fallback test tool not found: $tool" >&2
    exit 1
  }
done

NORTHSTAR_IOAPIC_LEGACY_ROUTES=1 \
  NORTHSTAR_ATA_PIO_TEST=no_device \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  "$ROOT/build.sh" > "$BUILD_DIR/build.log" 2>&1 || {
    cat "$BUILD_DIR/build.log" >&2
    exit 1
  }

set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -no-acpi \
  -cpu max \
  -m 64M \
  -drive "file=$IMAGE,format=raw,if=floppy" \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e

cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "no-ACPI IOAPIC opt-in fallback exited with status $status (expected 33 from kernel assertions)" >&2
  exit 1
fi

required='NORTHSTAR_LOCAL_APIC_UNAVAILABLE reason=rsdp_not_found fallback=pic_devices
NORTHSTAR_ATA_IRQ_ROUTE_READY irq=14 vector=46 pic=8259
NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=0 waits=0 success=0 errors=0 timeouts=0
NORTHSTAR_ATA_DEVICE_ABSENT bus=primary_master
NORTHSTAR_ATA_NO_DEVICE_OK probe=bounded_absent_status
NORTHSTAR_ATA_PIO_TEST_OK phase=no_device'
printf '%s\n' "$required" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required no-ACPI IOAPIC fallback evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)|NORTHSTAR_ATA_TEST_FAIL' "$SERIAL"; then
  echo "kernel reported an IOAPIC fallback invariant failure" >&2
  exit 1
fi

echo "Real BIOS/QEMU missing-ACPI IOAPIC opt-in correctly retained ATA IRQ14 PIC fallback"
