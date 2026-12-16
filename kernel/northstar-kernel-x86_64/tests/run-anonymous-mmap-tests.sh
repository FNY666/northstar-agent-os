#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-anonymous-mmap-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM

cd "$ROOT"
rustc --edition=2021 --test tests/anonymous_mmap_tests.rs -o "$BIN"
"$BIN"
