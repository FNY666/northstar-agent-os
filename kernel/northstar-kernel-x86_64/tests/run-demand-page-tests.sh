#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-demand-page-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM
cd "$ROOT"
rustc --edition=2021 --test tests/demand_page_tests.rs -o "$BIN"
"$BIN"
