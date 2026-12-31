#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-mmap-protection.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
KEEP_ARTIFACTS=1
cleanup() {
  if [ "$KEEP_ARTIFACTS" = 1 ]; then
    echo "mmap-protection test artifacts retained in: $WORK_DIR" >&2
  else
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT HUP INT TERM

for tool in "$QEMU" timeout python3 sh; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required mmap-protection QEMU test tool not found: $tool" >&2
    exit 1
  }
done

run_scenario() {
  scenario=$1
  scenario_dir="$WORK_DIR/$scenario"
  mkdir -p "$scenario_dir"
  serial="$scenario_dir/kernel.serial"

  echo "Building mmap-protection scenario: $scenario"
  CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
  NORTHSTAR_MMAP_PROTECTION_TEST=1 \
  NORTHSTAR_MMAP_PROTECTION_SCENARIO="$scenario" \
  NORTHSTAR_KERNEL_BUILD_DIR="$scenario_dir/build" \
    sh "$ROOT/build.sh"

  set +e
  timeout "$TIMEOUT" "$QEMU" \
    -machine pc,accel=tcg \
    -m 64M \
    -drive "file=$scenario_dir/build/northstar-kernel.img,format=raw,if=floppy" \
    -boot order=a \
    -serial "file:$serial" \
    -monitor none \
    -display none \
    -no-reboot \
    -no-shutdown \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
  status=$?
  set -e

  printf 'Kernel mmap-protection serial output (%s):\n' "$scenario"
  cat "$serial"
  if [ "$status" -ne 33 ]; then
    echo "QEMU $scenario scenario exited with status $status (expected 33 from the successful debug-exit)" >&2
    exit 1
  fi

  python3 - "$serial" "$scenario" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text(errors="replace").replace("\r", "")
scenario = sys.argv[2]

if re.search(r"NORTHSTAR_(?:KERNEL_FAIL|KERNEL_PANIC|MMAP_PROTECTION_FINAL_FAIL)", text):
    raise SystemExit(f"kernel failure marker appeared in {scenario} scenario")

success_rows = re.findall(r"^NORTHSTAR_MMAP_PROTECTION_OK .*?$", text, re.MULTILINE)
if len(success_rows) != 1:
    raise SystemExit(f"expected exactly one mmap-protection success row, got {success_rows!r}")
expected_success = {
    "committed": "NORTHSTAR_MMAP_PROTECTION_OK scenario=committed syscall=86 exact_region=1 one_way=1 rejected_partial=1 rejected_repeat=1 prewrite=1 rw_downgrade=1 invlpg=1 retry_fault=0x7 cr2_exact=1 rip_exact=1 frame_unchanged=1 pte_frame_user_nx=1 rw_clear=1 containment=1 sibling_after_fault=1",
    "lazy": "NORTHSTAR_MMAP_PROTECTION_OK scenario=lazy syscall=86 exact_region=1 one_way=1 rejected_partial=1 rejected_repeat=1 lazy_ro_nx=1 retry_fault=0x7 cr2_exact=1 rip_exact=1 frame_unchanged_zero=1 pte_frame_user_nx=1 rw_clear=1 tlb_fault=1 containment=1 sibling_after_fault=1",
}[scenario]
if success_rows[0] != expected_success:
    raise SystemExit(f"unexpected {scenario} terminal assertion: {success_rows[0]!r}")

fault_rows = re.findall(r"^NORTHSTAR_MMAP_PROTECTION_FAULT_VERIFIED .*?$", text, re.MULTILINE)
if len(fault_rows) != 1:
    raise SystemExit(f"expected exactly one verified protection fault, got {fault_rows!r}")
fault = fault_rows[0]
required = [
    "task=2",
    "vector=14",
    "error=0x0000000000000007",
    "cr2=0x0000000040200000",
    "scenario=" + scenario,
    "ro_nx=1",
    "frame_owned=1",
]
if any(part not in fault for part in required):
    raise SystemExit(f"protection fault evidence is incomplete for {scenario}: {fault!r}")
if scenario == "lazy" and "content_zero=1" not in fault:
    raise SystemExit(f"lazy mapping did not prove zero-filled frame content: {fault!r}")
if scenario == "committed" and "content_preserved=1" not in fault:
    raise SystemExit(f"committed mapping did not prove pre-write contents survived: {fault!r}")
if text.index(fault) >= text.index(success_rows[0]):
    raise SystemExit("terminal assertion appeared before verified fault evidence")

for marker in (
    "NORTHSTAR_MMAP_CALL task=2 addr=0x0000000040200000 length=0x0000000000002000 status=ok reserved=1 lazy=1 private=1 nx=1",
):
    if marker not in text:
        raise SystemExit(f"missing required {scenario} QEMU evidence: {marker}")

print(f"QEMU mmap-protection {scenario} scenario passed with exact CPL3 #PF, PTE/frame, containment, and sibling assertions")
PY
}

run_scenario committed
run_scenario lazy
KEEP_ARTIFACTS=0
echo "QEMU anonymous mmap protection passed for committed TLB-warm and lazy demand-map scenarios"
