#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-xhci-msc-qemu.XXXXXX")

cleanup() {
  status=$?
  if [ "$status" -eq 0 ]; then
    rm -rf "$WORK_DIR"
  else
    echo "QEMU xHCI mass-storage test failed; artifacts and build logs retained in: $WORK_DIR" >&2
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

for tool in "$QEMU" timeout python3 sh; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required xHCI mass-storage test tool not found: $tool" >&2
    exit 1
  }
done

build_case() {
  scenario=$1
  build_dir=$2
  log="$WORK_DIR/build-$scenario.log"
  mkdir -p "$build_dir"
  echo "Building BIOS kernel for NORTHSTAR_FAT16_TEST=$scenario (log: $log)"
  if (
    # Prevent unrelated caller-selected NORTHSTAR_* test modes from changing
    # this kernel configuration; the scenario and output directory are explicit.
    for variable in $(env | sed -n 's/^\(NORTHSTAR_[A-Za-z0-9_]*\)=.*/\1/p'); do
      unset "$variable"
    done
    export NORTHSTAR_FAT16_TEST="$scenario"
    export NORTHSTAR_KERNEL_BUILD_DIR="$build_dir"
    sh "$ROOT/build.sh"
  ) >"$log" 2>&1; then
    cat "$log"
  else
    status=$?
    cat "$log" >&2
    echo "build.sh failed for NORTHSTAR_FAT16_TEST=$scenario (status $status)" >&2
    return "$status"
  fi
}

VALID_BUILD="$WORK_DIR/build-valid"
NO_DEVICE_BUILD="$WORK_DIR/build-no-device"
build_case valid "$VALID_BUILD"
build_case no_device "$NO_DEVICE_BUILD"

python3 "$ROOT/tests/xhci_mass_storage_qemu.py" \
  "$QEMU" "$TIMEOUT" "$VALID_BUILD" "$NO_DEVICE_BUILD" "$WORK_DIR"

echo "QEMU xHCI USB mass-storage FAT16 tests passed"
