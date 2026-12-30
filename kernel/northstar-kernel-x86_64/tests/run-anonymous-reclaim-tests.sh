#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN=$(mktemp "${TMPDIR:-/tmp}/northstar-anonymous-reclaim-tests.XXXXXX")
trap 'rm -f "$BIN"' EXIT HUP INT TERM
rustc --edition=2021 --test "$ROOT/tests/anonymous_reclaim_tests.rs" -o "$BIN"
"$BIN"
