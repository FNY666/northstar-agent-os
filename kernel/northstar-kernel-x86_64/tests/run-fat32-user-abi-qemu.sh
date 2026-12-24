#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
unset NORTHSTAR_FAT32_TEST
NORTHSTAR_FAT32_USER_ABI_TEST=1 exec sh "$ROOT/run-fat32-qemu.sh"
