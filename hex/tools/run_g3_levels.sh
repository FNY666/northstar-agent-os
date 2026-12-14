#!/usr/bin/env bash
# G3 analysis-level comparison — measures what each r2 analysis depth really finds.
# usage: run_g3_levels.sh <pe-basename>
set -uo pipefail
BASE=/home/muse-newapi/platform-improve
TARGET="$1"
BIN="$BASE/work/targets/$TARGET"
D="$BASE/work/out/$TARGET"
mkdir -p "$D"
F="$D/G3-analysis-levels.log"

: > "$F"
for lvl in aa aaa aaaa; do
  {
    echo "### LEVEL: $lvl"
    /usr/bin/time -f "wall=%es maxrss=%MkB" \
      r2 -q -e scr.color=0 -e bin.relocs.apply=true \
      -c "$lvl; afl" "$BIN" 2>&1 | tail -n +1
    echo
  } >> "$F" 2>&1
done

echo "DONE -> $F"
