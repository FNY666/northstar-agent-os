#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ACPI_BIN="${TMPDIR:-/tmp}/northstar-acpi-tests.$$"
IOAPIC_BIN="${TMPDIR:-/tmp}/northstar-ioapic-tests.$$"
trap 'rm -f "$ACPI_BIN" "$IOAPIC_BIN"' EXIT HUP INT TERM

cd "$ROOT"
rustc --edition=2021 --test -A dead_code tests/acpi_tests.rs -o "$ACPI_BIN"
"$ACPI_BIN"
rustc --edition=2021 --test -A dead_code tests/ioapic_tests.rs -o "$IOAPIC_BIN"
"$IOAPIC_BIN"
