#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=${NORTHSTAR_UDP_USER_API_BUILD_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/northstar-udp-user-api.XXXXXX")}
QEMU=${QEMU:-qemu-system-x86_64}
REMOVE_BUILD=0
if [ -z "${NORTHSTAR_UDP_USER_API_BUILD_DIR:-}" ]; then
  REMOVE_BUILD=1
fi
cleanup() {
  if [ "$REMOVE_BUILD" = 1 ]; then
    rm -rf "$BUILD_DIR"
  fi
}
trap cleanup EXIT HUP INT TERM
for tool in "$QEMU" python3 as ld; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required UDP user API QEMU test tool not found: $tool" >&2
    exit 1
  }
done
python3 "$ROOT/tests/udp_user_api_qemu.py" "$QEMU" "$BUILD_DIR"
