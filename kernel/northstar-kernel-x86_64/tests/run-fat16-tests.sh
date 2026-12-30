#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-fat16-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM

cd "$ROOT"
rustc --edition=2021 --test tests/fat16_tests.rs -o "$BIN"
"$BIN"
sh "$ROOT/tests/run-fat32-crash-tests.sh"
