#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-tcp-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM
rustc --edition=2021 --test "$ROOT/tests/tcp_tests.rs" -o "$BIN"
"$BIN"
