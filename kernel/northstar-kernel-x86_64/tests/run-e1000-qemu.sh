#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-e1000.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
for tool in "$QEMU" timeout python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required e1000 QEMU test tool not found: $tool" >&2
    exit 1
  }
done
unset NORTHSTAR_USER_ELF NORTHSTAR_COMPAT_BUILD NORTHSTAR_FAT16_BOOT \
  NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST NORTHSTAR_IDLE_TASK_TEST \
  NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO \
  NORTHSTAR_KERNEL_EXCEPTION_TEST NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST NORTHSTAR_FAT16_TEST \
  NORTHSTAR_FAT16_USER_ABI_TEST NORTHSTAR_FAT16_PROCESS_TEST \
  NORTHSTAR_SERIAL_SHELL NORTHSTAR_SERIAL_SHELL_TEST NORTHSTAR_SERIAL_CONSOLE \
  NORTHSTAR_E1000_TEST NORTHSTAR_E1000_TEST_SCENARIO NORTHSTAR_BIOS_LARGE_KERNEL_TEST \
  NORTHSTAR_IOAPIC_LEGACY_ROUTES || true
for scenario in absent pair link_timeout; do
  case_dir="$BUILD_DIR/$scenario"
  mkdir -p "$case_dir"
  echo "Building e1000 QEMU scenario: $scenario"
  if ! NORTHSTAR_E1000_TEST=1 \
      NORTHSTAR_E1000_TEST_SCENARIO="$scenario" \
      NORTHSTAR_KERNEL_BUILD_DIR="$case_dir" \
      sh "$ROOT/build.sh" >"$case_dir/build.log" 2>&1; then
    cat "$case_dir/build.log" >&2
    exit 1
  fi
  cat "$case_dir/build.log"
done
python3 "$ROOT/tests/e1000_qemu_runner.py" "$QEMU" "$BUILD_DIR"
