#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
NORTHSTAR_FAT16_ABI_EARLY_EXIT_PROBE=1 NORTHSTAR_QEMU_TIMEOUT=10s \
  exec sh "$ROOT/tests/run-fat16-user-abi-qemu.sh"
