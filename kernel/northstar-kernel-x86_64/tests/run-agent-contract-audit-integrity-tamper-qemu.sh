#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-agent-contract-audit-integrity-tamper.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-90s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || { echo "QEMU not found" >&2; exit 1; }
command -v timeout >/dev/null 2>&1 || { echo "timeout command is required" >&2; exit 1; }

NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_TEST=1 \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
  "$ROOT/build.sh"
set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -m 64M \
  -drive "file=$BUILD_DIR/northstar-kernel.img,format=raw,if=floppy" \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'Kernel serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from audit-integrity-tamper debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_INJECTED detected=1 field=outcome
NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_ATTEMPTS_OK task=2 attempts=6 classification=InvalidState side_effects=0 trap=int80
NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_ATTEMPTS_OK task=3 attempts=6 classification=InvalidState side_effects=0 trap=int80
NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_OK tamper_detected=1 fail_closed=1 side_effects=0 no_repair=1 no_append=1 classification=InvalidState tasks_faulted=2 trap=int80'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required audit-integrity-tamper evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_SYSCALL_REJECTED invalid_report' "$SERIAL"; then
  echo "audit-integrity-tamper kernel or report failure marker present" >&2
  exit 1
fi
echo "QEMU agent-contract audit-integrity-tamper int 0x80 trap test passed"
