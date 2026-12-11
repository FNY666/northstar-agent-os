#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-ata-pio-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM

cd "$ROOT"
rustc --edition=2021 --test tests/ata_pio_tests.rs -o "$BIN"
"$BIN"
