#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-acpi-tests.$$"
POWER_BIN="${TMPDIR:-/tmp}/northstar-acpi-power-tests.$$"
trap 'rm -f "$BIN" "$POWER_BIN"' EXIT HUP INT TERM

cd "$ROOT"
rustc --edition=2021 --test -A dead_code tests/acpi_tests.rs -o "$BIN"
"$BIN"
rustc --edition=2021 --test -A dead_code tests/acpi_power_tests.rs -o "$POWER_BIN"
"$POWER_BIN"
