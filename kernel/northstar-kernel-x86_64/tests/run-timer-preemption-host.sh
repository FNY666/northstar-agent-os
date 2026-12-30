#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=$(mktemp "${TMPDIR:-/tmp}/northstar-timer-preemption-host.XXXXXX")
trap 'rm -f "$OUT"' EXIT HUP INT TERM

rustc --edition=2021 --test "$ROOT/src/timer_preemption.rs" -o "$OUT"
"$OUT"
