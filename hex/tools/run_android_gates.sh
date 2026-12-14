#!/usr/bin/env bash
# Android-specific G1 (format identification) + G2 (static triage) for APK targets.
# usage: run_android_gates.sh <apk-basename>
set -uo pipefail
BASE=/home/muse-newapi/platform-improve
TARGET="$1"
APK="$BASE/work/targets/$TARGET"
D="$BASE/work/out/$TARGET"
mkdir -p "$D"

run() {
  local gate="$1" name="$2"; shift 2
  {
    echo "### CMD: $*"
    "$@" 2>&1
    echo "### RC=$?"
    echo
  } >> "$D/$gate-$name.log"
}

JADX="$BASE/tools/jadx/bin/jadx"

# ---- G1: APK container identification ----
run G1 unzip-list unzip -l "$APK"
run G1 aapt-bad apktool d --no-src --force-manifest -o "$D/apktool-res" "$APK"
# The signing state is THREE-STATE: UNSIGNED / SIGNED / SIGNATURE MISMATCH.
# "Unsigned" and "signed by the wrong signer" are different findings, and a
# boolean cannot tell them apart.  The tool exits 0 for SIGNED, 1 for
# UNSIGNED and 2 for SIGNATURE MISMATCH, so the RC is recorded too.
run G1 apk-signing python3 "$BASE/tools/apk_signing.py" "$APK"

# ---- G2: static triage ----
run G2 manifest apktool d --no-src -f -o "$D/apktool-full" "$APK"
run G2 apktool-manifest sed -n '1,120p' "$D/apktool-full/AndroidManifest.xml" 2>/dev/null
run G2 jadx-summary "$JADX" --no-src -d "$D/jadx-nosrc" "$APK"
run G2 jadx-decompile "$JADX" -d "$D/jadx" "$APK"
run G2 secret-hunt-decompiled python3 "$BASE/tools/secret_hunt.py" "$D/jadx/sources"
run G2 strings strings -a -n 8 "$APK"

# ---- G3: the decompiled-vs-source CONTROL (proposal P29) ----
# A G3 finding is only a finding about the SAMPLE if the decompiler
# recovered the source's behaviour.  This step compares jadx's output
# against the upstream source and says, per file, whether the difference
# is behavioural (DIFFERENT) or only constant folding (FOLDED).
#
# The upstream source tree is NOT part of the APK, so it is a parameter:
#   usage: run_android_gates.sh <apk-basename> [upstream-source-dir]
# With no source tree there is nothing to compare against, and the step
# is SKIPPED -- not silently passed.
if [ "${2:-}" != "" ] && [ -d "$2" ]; then
  run G3 source-control python3 "$BASE/tools/g3_source_control.py" \
      --decompiled "$D/jadx/sources" --source "$2" \
      --json "$D/G3-source-control.json"
else
  {
    echo "### SKIPPED: no upstream source tree given"
    echo "### usage: run_android_gates.sh <apk-basename> <upstream-source-dir>"
    echo
  } >> "$D/G3-source-control.log"
fi

# ---- G3: the HIGH-VALUE FUNCTION RANKER ----
# The agent reads the RANKED functions first, one function one question.
# The ranking is deterministic and its signals are recorded, so a reader
# can see WHY a function was ranked.
run G3 rank-functions python3 "$BASE/tools/g3_rank_functions.py" \
    --decompiled "$D/jadx/sources" --json "$D/G3-rank-functions.json"

# ---- G3: the CLAIM LEDGER -- the model proposes, the tools decide ----
# Every claim an agent makes about the decompiled code must be re-checked
# by a deterministic check, and the ledger records claim / check / verdict.
# The model's own assertion is recorded but never obeyed: a claim that
# cannot be checked is UNDETERMINED, never confirmed.
#
# The claims file is a PARAMETER for the same reason the upstream source
# tree is: it belongs to the analysis, not to the APK.  It is optional --
# with no claims file there is nothing to re-check, and the step is
# SKIPPED -- not silently passed.
if [ "${3:-}" != "" ] && [ -f "$3" ]; then
  run G3 claim-ledger python3 "$BASE/tools/g3_claim_ledger.py" \
      --claims "$3" --decompiled "$D/jadx/sources" \
      ${2:+--source "$2"} --json "$D/G3-claim-ledger.json"

  # ---- G3: the LAYERED EVIDENCE MODEL ----
  # Every finding must carry its layer (IR level, tool, confidence), and
  # a finding below the consumer's required layer may not be asserted.
  # The findings file is the same parameter as the claims file -- it is
  # the analysis's, not the APK's.
  run G3 evidence-layers python3 "$BASE/tools/g3_evidence_layers.py" \
      --findings "$3" --require DECOMPILED \
      --json "$D/G3-evidence-layers.json"

  # ---- G3: the SYMBOLIC ENGINE -- it decides, the model explains ----
  # Whether a vulnerability EXISTS is decided by deterministic taint and
  # reachability analysis.  The model's verdict is recorded beside the
  # engine's and never obeyed.  The findings file is the same parameter
  # as the claims file.
  run G3 symbolic-engine python3 "$BASE/tools/g3_symbolic_engine.py" \
      --decompiled "$D/jadx/sources" --findings "$3" \
      --resources "$D/jadx/resources" \
      --json "$D/G3-symbolic-engine.json"
  # ---- G6: the VALIDATION GATE -- candidate / reproduced / falsified --
  # A scanner's output is a CANDIDATE.  The gate runs a deterministic
  # CHECK per finding and puts it in one of three buckets, and ONLY the
  # reproduced findings enter the verified bucket.  It reads the SAME
  # findings file as the claim ledger and the symbolic engine.
  run G6 validation-gate python3 "$BASE/tools/g6_validation_gate.py" \
      --findings "$3" --root "$D/jadx/sources" \
      --json "$D/G6-validation-gate.json"

  # ---- G6: the UNIFIED ATTACK-CHAIN GRAPH ----
  # Every scanner writes into ONE graph, under one fixed vocabulary,
  # and the chaining rules run on it.  The bridge reads the REAL
  # artifacts with the scanners' own instruments and produces the
  # graph's findings.
  run G6 attack-chain python3 "$BASE/tools/g6_scanner_bridge.py" \
      --manifest "$D/apktool-full/AndroidManifest.xml" \
      --sources "$D/jadx/sources" \
      --symbolic "$D/G3-symbolic-engine.json" \
      --json "$D/G6-attack-chain.json"
else
  {
    echo "### SKIPPED: no claims file given"
    echo "### usage: run_android_gates.sh <apk-basename> [upstream-source-dir] [claims.json]"
    echo
  } >> "$D/G3-claim-ledger.log"
  {
    echo "### SKIPPED: no findings file given"
    echo
  } >> "$D/G3-evidence-layers.log"
  {
    echo "### SKIPPED: no findings file given"
    echo
  } >> "$D/G3-symbolic-engine.log"
  {
    echo "### SKIPPED: no findings file given"
    echo
  } >> "$D/G6-validation-gate.log"
  {
    echo "### SKIPPED: no findings file given"
    echo
  } >> "$D/G6-attack-chain.log"
fi

echo "DONE $TARGET -> $D"
