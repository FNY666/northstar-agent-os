#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="${TMPDIR:-/tmp}/northstar-pci-network-tests.$$"
trap 'rm -f "$BIN"' EXIT HUP INT TERM
cd "$ROOT"
rustc --edition=2021 --test -A dead_code tests/pci_network_tests.rs -o "$BIN"
"$BIN"
