#!/usr/bin/env bash
# G0/G1/G2 real run against the staged targets.
# usage: run_gates_0_2.sh <target-basename>
# Records every command and its real output to work/out/<target>/G<gate>-<cmd>.log
set -uo pipefail
BASE=/home/muse-newapi/platform-improve
TARGET="$1"
BIN="$BASE/work/targets/$TARGET"
D="$BASE/work/out/$TARGET"
mkdir -p "$D"

# run <gate> <cmdname> <cmd...>
run() {
  local gate="$1" name="$2"; shift 2
  local f="$D/$gate-$name.log"
  {
    echo "### CMD: $*"
    "$@" 2>&1
    echo "### RC=$?"
    echo
  } >> "$f"
}

# ---- G0 intake/triage ----
run G0 file file "$BIN"
run G0 sha256 sha256sum "$BIN"
run G0 size stat -c '%s bytes, mode %A' "$BIN"

# ---- G1 file format identification ----
run G1 rabin2-I rabin2 -I "$BIN"
run G1 rabin2-S rabin2 -S "$BIN"
run G1 rabin2-H rabin2 -H "$BIN"
run G1 rabin2-e rabin2 -e "$BIN"
run G1 lief-pe python3 /home/muse-newapi/platform-improve/tools/pe_info.py "$BIN"

# ---- G2 static triage/strings ----
run G2 strings strings -a -n 6 "$BIN"
run G2 rabin2-zz rabin2 -zz "$BIN"
run G2 rabin2-ii rabin2 -ii "$BIN"
run G2 rabin2-is rabin2 -is "$BIN"

echo "DONE $TARGET -> $D"
