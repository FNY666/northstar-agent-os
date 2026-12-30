#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-fat32-crash-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM
cd "$ROOT"
rustc --edition=2021 --test tests/fat32_crash_tests.rs -o "$BIN"
"$BIN" --test-threads=1 --nocapture
