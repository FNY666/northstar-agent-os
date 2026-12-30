#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN=$(mktemp "${TMPDIR:-/tmp}/northstar-xhci-safety.XXXXXX")
cleanup() { rm -f "$BIN"; }
trap cleanup EXIT HUP INT TERM
rustc --edition=2021 --test "$ROOT/tests/xhci_safety_tests.rs" -o "$BIN"
"$BIN"
