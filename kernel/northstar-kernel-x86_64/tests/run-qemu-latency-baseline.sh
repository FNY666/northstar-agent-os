#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUTPUT=${NORTHSTAR_LATENCY_OUTPUT:-${TMPDIR:-/tmp}/northstar-qemu-latency}
command -v python3 >/dev/null 2>&1 || {
  echo "required benchmark tool not found: python3" >&2
  exit 1
}
exec python3 "$ROOT/tests/run-qemu-latency-baseline.py" \
  --samples "${NORTHSTAR_LATENCY_SAMPLES:-20}" \
  --output "$OUTPUT" \
  --qemu "${QEMU:-qemu-system-x86_64}" "$@"
