#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-kernel-machine-check.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
QEMU=${QEMU:-qemu-system-x86_64}
for tool in "$QEMU" python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required machine-check test tool not found: $tool" >&2
    exit 1
  }
done
NORTHSTAR_KERNEL_MACHINE_CHECK_TEST=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"
NORTHSTAR_QEMU_TIMEOUT_SECONDS=${NORTHSTAR_QEMU_TIMEOUT_SECONDS:-30} \
  python3 "$ROOT/tests/kernel_machine_check_qemu.py" \
    "$QEMU" \
    "$BUILD_DIR/build/northstar-kernel.img" \
    "$BUILD_DIR/kernel.serial" \
    "$BUILD_DIR/qmp.sock" \
    "$BUILD_DIR/qemu.stderr"
