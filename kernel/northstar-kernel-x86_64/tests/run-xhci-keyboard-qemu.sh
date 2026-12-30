#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/northstar-xhci-keyboard.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
cleanup() {
  status=$?
  trap - EXIT HUP INT TERM
  if [ "$status" -ne 0 ] || [ "${KEEP_TEST_ARTIFACTS:-0}" = 1 ]; then
    echo "xHCI test artifacts: $WORK" >&2
  else
    rm -rf "$WORK"
  fi
  exit "$status"
}
trap cleanup EXIT HUP INT TERM
for tool in "$QEMU" timeout python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required xHCI QEMU test tool not found: $tool" >&2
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
  NORTHSTAR_BIOS_LARGE_KERNEL_TEST NORTHSTAR_XHCI_TEST_FAULT || true

build_variant() {
  name=$1
  fault=$2
  build="$WORK/$name"
  mkdir -p "$build"
  if ! NORTHSTAR_KERNEL_BUILD_DIR="$build" NORTHSTAR_XHCI_TEST_FAULT="$fault" \
    sh "$ROOT/build.sh" >"$WORK/$name-build.log" 2>&1; then
    cat "$WORK/$name-build.log" >&2
    exit 1
  fi
  cat "$WORK/$name-build.log"
}

build_variant default none
build_variant controller-timeout controller_timeout
build_variant transfer-timeout transfer_timeout
python3 "$ROOT/tests/xhci_keyboard_qemu.py" \
  "$QEMU" "$WORK/default" "$WORK/controller-timeout" \
  "$WORK/transfer-timeout" "$WORK"
