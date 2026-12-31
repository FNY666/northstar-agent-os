#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
NORTHSTAR_WAIT_REAP_AUDIT_FULL_TEST=1 sh "$ROOT/run-root-shell-qemu.sh"
