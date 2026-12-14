#!/usr/bin/env bash
# G3 (disassembly/decompilation) for native PE targets.
# usage: run_g3_native.sh <pe-basename>
set -uo pipefail
BASE=/home/muse-newapi/platform-improve
TARGET="$1"
BIN="$BASE/work/targets/$TARGET"
D="$BASE/work/out/$TARGET"
mkdir -p "$D"

# -e scr.color=0 strips ANSI so logs are greppable (r2 defaults to color on a tty).
R2="r2 -q -e scr.color=0 -e bin.relocs.apply=true"

run() {
  local gate="$1" name="$2"; shift 2
  {
    echo "### CMD: $*"
    "$@" 2>&1
    echo "### RC=$?"
    echo
  } >> "$D/$gate-$name.log"
}

run G3 aa       $R2 -c 'aa; afl'        "$BIN"
run G3 entry    $R2 -c 'aa; s entry0; pdf' "$BIN"
run G3 imports  $R2 -c 'ii'              "$BIN"
run G3 xrefs    $R2 -c 'aa; axt @@ sym.imp.*' "$BIN"
run G3 strings  $R2 -c 'izz~http'        "$BIN"
run G3 pdg      $R2 -c 'aa; pdg @ entry0' "$BIN"

echo "DONE $TARGET"
