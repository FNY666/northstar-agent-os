#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-trap-frame-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM
rustc --edition=2021 --deny warnings --test "$ROOT/src/trap_frame.rs" -o "$BIN"
"$BIN"
