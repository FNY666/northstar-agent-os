#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-ata-pio.XXXXXX")
ATA_DISK="$BUILD_DIR/persistent-ide.raw"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
IOAPIC_ROUTE=${NORTHSTAR_IOAPIC_LEGACY_ROUTES:-0}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the ATA PIO test" >&2
  exit 1
}
command -v truncate >/dev/null 2>&1 || {
  echo "truncate command is required to create an independent raw ATA image" >&2
  exit 1
}
case "$IOAPIC_ROUTE" in
  0|1) ;;
  *) echo "NORTHSTAR_IOAPIC_LEGACY_ROUTES must be 0 or 1" >&2; exit 1 ;;
esac

# Keep the BIOS floppy boot image separate from the persistent primary-master IDE disk.
truncate -s 16M "$ATA_DISK"

run_case() {
  phase=$1
  drive_mode=$2
  case_dir="$BUILD_DIR/$phase"
  mkdir -p "$case_dir"
  serial="$case_dir/kernel.serial"

  NORTHSTAR_ATA_PIO_TEST="$phase" \
    NORTHSTAR_IOAPIC_LEGACY_ROUTES="$IOAPIC_ROUTE" \
    NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
    "$ROOT/build.sh"
  floppy="$BUILD_DIR/build/northstar-kernel.img"

  set +e
  if [ "$drive_mode" = none ]; then
    timeout "$TIMEOUT" "$QEMU" \
      -machine pc,accel=tcg \
      -cpu max \
      -m 64M \
      -drive "file=$floppy,format=raw,if=floppy" \
      -boot order=a \
      -serial "file:$serial" \
      -monitor none \
      -display none \
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  else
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
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  fi
  status=$?
  set -e

  printf 'QEMU ATA IRQ-driven phase %s serial output:\n' "$phase"
  cat "$serial"
  if [ "$status" -ne 33 ]; then
    echo "QEMU ATA phase $phase exited with status $status (expected 33 from successful kernel assertions)" >&2
    exit 1
  fi

  case "$phase" in
    write)
      required='NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio_irq irq=14 vector=46 addressing=lba28 sectors=32768 sector_bytes=512
NORTHSTAR_ATA_RANGE_REJECTION_OK capacity=1past=reject lba28=0x10000000:reject io_issued=0
NORTHSTAR_ATA_MULTI_RANGE_REJECTION_OK capacity=2past=reject lba28_cross=reject empty=reject unaligned=reject io_issued=0
NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=
NORTHSTAR_ATA_WRITE_READ_OK lba=42 sectors=32768 protocol=pio_irq irq=14 words=256 flush_cache_irq=1 verified=1
NORTHSTAR_ATA_PIO_TEST_OK phase=write'
      ;;
    verify)
      required='NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio_irq irq=14 vector=46 addressing=lba28 sectors=32768 sector_bytes=512
NORTHSTAR_ATA_RANGE_REJECTION_OK capacity=1past=reject lba28=0x10000000:reject io_issued=0
NORTHSTAR_ATA_MULTI_RANGE_REJECTION_OK capacity=2past=reject lba28_cross=reject empty=reject unaligned=reject io_issued=0
NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=
NORTHSTAR_ATA_PERSISTENCE_OK phase=cold_restart lba=42 read_only=1 data_match=1
NORTHSTAR_ATA_PIO_TEST_OK phase=verify'
      ;;
    multi_write)
      required='NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio_irq irq=14 vector=46 addressing=lba28 sectors=32768 sector_bytes=512
NORTHSTAR_ATA_RANGE_REJECTION_OK capacity=1past=reject lba28=0x10000000:reject io_issued=0
NORTHSTAR_ATA_MULTI_RANGE_REJECTION_OK capacity=2past=reject lba28_cross=reject empty=reject unaligned=reject io_issued=0
NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=
NORTHSTAR_ATA_MULTI_WRITE_READ_OK lba=128 count=4 bytes=2048 protocol=pio_irq per_sector_irq=1 flush_cache_irq=1 verified=1
NORTHSTAR_ATA_PIO_TEST_OK phase=multi_write'
      ;;
    multi_verify)
      required='NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio_irq irq=14 vector=46 addressing=lba28 sectors=32768 sector_bytes=512
NORTHSTAR_ATA_RANGE_REJECTION_OK capacity=1past=reject lba28=0x10000000:reject io_issued=0
NORTHSTAR_ATA_MULTI_RANGE_REJECTION_OK capacity=2past=reject lba28_cross=reject empty=reject unaligned=reject io_issued=0
NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=
NORTHSTAR_ATA_MULTI_PERSISTENCE_OK phase=cold_restart lba=128 count=4 read_only=1 data_match=1
NORTHSTAR_ATA_PIO_TEST_OK phase=multi_verify'
      ;;
    no_device)
      required='NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=0 waits=0 success=0 errors=0 timeouts=0
NORTHSTAR_ATA_DEVICE_ABSENT bus=primary_master
NORTHSTAR_ATA_NO_DEVICE_OK probe=bounded_absent_status
NORTHSTAR_ATA_PIO_TEST_OK phase=no_device'
      ;;
    device_error)
      required='NORTHSTAR_ATA_DEVICE_READY bus=primary_master protocol=pio_irq irq=14 vector=46 addressing=lba28 sectors=32768 sector_bytes=512
NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=
NORTHSTAR_ATA_DEVICE_ERROR_OK reason=invalid_command
NORTHSTAR_ATA_PIO_TEST_OK phase=device_error'
      ;;
  esac
  printf '%s\n' "$required" | while IFS= read -r marker; do
    if ! grep -Fq "$marker" "$serial"; then
      echo "required ATA evidence missing: $marker" >&2
      exit 1
    fi
  done
  if [ "$IOAPIC_ROUTE" = 1 ]; then
    route_pattern='^NORTHSTAR_ATA_IRQ_ROUTE_READY irq=14 source=isa gsi=[0-9]+ ioapic_id=[0-9]+ pin=[0-9]+ vector=46 controller=ioapic polarity=(high|low) trigger=(edge|level)$'
  else
    route_pattern='^NORTHSTAR_ATA_IRQ_ROUTE_READY irq=14 vector=46 pic=8259$'
  fi
  if ! tr -d '\r' < "$serial" | grep -Eq "$route_pattern"; then
    echo "ATA route evidence does not match requested controller mode: $route_pattern" >&2
    exit 1
  fi
  case "$phase" in
    write) irq_pattern='^NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=([4-9]|[1-9][0-9]+) waits=4 success=4 errors=0 timeouts=0$' ;;
    verify) irq_pattern='^NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=([2-9]|[1-9][0-9]+) waits=2 success=2 errors=0 timeouts=0$' ;;
    multi_write) irq_pattern='^NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=([1-9][0-9]*) waits=10 success=10 errors=0 timeouts=0$' ;;
    multi_verify) irq_pattern='^NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=([1-9][0-9]*) waits=5 success=5 errors=0 timeouts=0$' ;;
    no_device) irq_pattern='^NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=0 waits=0 success=0 errors=0 timeouts=0$' ;;
    device_error) irq_pattern='^NORTHSTAR_ATA_IRQ_EVIDENCE irq=14 vector=46 entries=([2-9]|[1-9][0-9]+) waits=2 success=1 errors=1 timeouts=0$' ;;
  esac
  if ! tr -d '\r' < "$serial" | grep -Eq "$irq_pattern"; then
    echo "IRQ14 completion/error counters do not match phase $phase: $irq_pattern" >&2
    exit 1
  fi
  if grep -Eq 'NORTHSTAR_KERNEL_(FAIL|PANIC)|NORTHSTAR_ATA_TEST_FAIL' "$serial"; then
    echo "kernel reported an ATA test invariant failure in phase $phase" >&2
    exit 1
  fi
  echo "QEMU ATA IRQ-driven phase $phase passed"
}

run_case write rw
sync
run_case verify rw
run_case multi_write rw
sync
run_case multi_verify rw
run_case no_device none
run_case device_error rw

if [ "$IOAPIC_ROUTE" = 1 ]; then
  echo "Real BIOS/QEMU ISA ATA IRQ14 IOAPIC route, ATA write/read/flush, multi-sector PIO, cold-restart persistence, range, absent-device and device-error tests passed"
else
  echo "Real BIOS/QEMU primary-master ATA IRQ14 PIC fallback, write/read/flush, multi-sector PIO, cold-restart persistence, range, absent-device and device-error tests passed"
fi
