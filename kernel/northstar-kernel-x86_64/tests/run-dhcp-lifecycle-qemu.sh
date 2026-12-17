#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-dhcp-lifecycle.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
for tool in "$QEMU" python3 rustc gcc ld; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required DHCP lifecycle test tool not found: $tool" >&2
    exit 1
  }
done
"$ROOT/tests/run-pci-network-tests.sh"
rustc --edition=2021 --test "$ROOT/src/dhcp_lifecycle.rs" \
  -o "$BUILD_DIR/dhcp-lifecycle-host-tests"
"$BUILD_DIR/dhcp-lifecycle-host-tests"
python3 "$ROOT/tests/dhcp_lifecycle_qemu.py" "$QEMU" "$BUILD_DIR"
