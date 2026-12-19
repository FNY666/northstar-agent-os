#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-agent-contract-audit-full.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-90s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || { echo "QEMU not found" >&2; exit 1; }
command -v timeout >/dev/null 2>&1 || { echo "timeout command is required" >&2; exit 1; }

NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_TEST=1 \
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
  echo "QEMU exited with status $status (expected 33 from audit-full debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_ATTEMPTS_OK task=2 consume=1 delegate=1 revoke=1 delete=1 invalid=1 wrong_holder=1 return=AuditFull trap=int80
NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_ATTEMPTS_OK task=3 consume=1 delegate=1 revoke=1 delete=1 invalid=1 wrong_holder=1 return=AuditFull trap=int80
NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_OK capacity=256 records=256 sequence=continuous integrity=1 consume_full=1 delegate_full=1 revoke_full=1 delete_full=1 invalid_full=1 wrong_holder_full=1 no_side_effect=1 actor_provenance=kernel trap=int80'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required audit-full evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_SYSCALL_REJECTED invalid_report' "$SERIAL"; then
  echo "audit-full kernel or report failure marker present" >&2
  exit 1
fi
echo "QEMU agent-contract audit-full int 0x80 trap test passed"
