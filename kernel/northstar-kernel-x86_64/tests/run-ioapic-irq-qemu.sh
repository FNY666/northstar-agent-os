#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
NORTHSTAR_IOAPIC_LEGACY_ROUTES=1 exec "$ROOT/tests/run-ata-pio-qemu.sh"
