#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-agent-contract-lifecycle.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || { echo "QEMU not found" >&2; exit 1; }
command -v timeout >/dev/null 2>&1 || { echo "timeout command is required" >&2; exit 1; }

NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST=1 \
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
printf 'Kernel lifecycle serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33)" >&2
  exit 1
fi

required_markers='NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_SEED_OK handles=1,2,3,4,5,6,7,8 parent_revoke=5 child=6 parent_delete=7 child=8
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_CHILD_OK actor=2 target_task=3 parent=1 child=9 outcome=success remaining_uses=2 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ZERO_DENIED actor=3 parent=9 requested_uses=0 reason=invalid_capability no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_ATTENUATION_DENIED actor=3 parent=9 requested_uses=2 parent_remaining=1 reason=permission_denied no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_GRANDCHILD_OK actor=3 target_task=2 parent=9 child=10 requested_uses=1 parent_remaining_before=2 attenuation=less_than outcome=success trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELEGATE_EQUAL_OK actor=3 parent=9 child=11 requested_uses=1 parent_remaining_before=1 attenuation=equal outcome=success trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_DELEGATE_OK actor=3 parent=10 outcome=denied reason=permission_denied no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_WRONG_HOLDER_OK actor=3 handle=10 outcome=denied reason=permission_denied fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ONE_SHOT_OK actor=2 handle=10 success=1 exhausted=1 zero_side_effects=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EXHAUSTED_DELEGATE_DENIED actor=2 parent=10 outcome=denied reason=permission_denied no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKED_DELEGATE_DENIED actor=3 parent=6 outcome=denied reason=revoked no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETED_DELEGATE_DENIED actor=3 parent=8 outcome=not_found reason=deleted no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EQUAL_CHILD_CONSUME_OK actor=2 handle=11 success=1 remaining_uses=0 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_EQUAL_CHILD_EXHAUSTED_DENIED actor=2 handle=11 outcome=denied reason=permission_denied no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ROOT_REVOKE_OK actor=1 parent=9 descendants=10,11 outcome=revoked cascade=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REPEAT_ROOT_REVOKE_DENIED actor=1 parent=9 outcome=denied reason=permission_denied no_second_transition=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_CASCADE_CPL3_OK actor=3 parent=9 child=10 grandchild=11 consume_denied=1 delegate_denied=1 reason=revoked no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_SUBTREE_READY actor=3 parent=2 child=12 outcome=success trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_ROOT_DELETE_OK actor=1 parent=2 descendants=12 outcome=deleted cascade=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REPEAT_ROOT_DELETE_DENIED actor=1 parent=2 child=12 outcome=not_found reason=deleted no_second_transition=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_CASCADE_CPL3_OK actor=3 parent=2 child=12 consume_denied=1 delegate_denied=1 reason=deleted no_side_effect=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_REVOKE_CASCADE_OK actor=3 handle=6 parent=5 outcome=denied reason=revoked fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_DELETE_CASCADE_OK actor=3 handle=8 parent=7 outcome=not_found reason=deleted fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_BUDGET_OK charge_to_one=1 last_success=1 next_denied=1 budget_reason=BudgetExceeded no_side_effect=1 handle=2 trap=int80
NORTHSTAR_AGENT_CONTRACT_CAPABILITY_LIFECYCLE_OK child=9 grandchild=10 one_shot=1 budget=1 wrong_holder=1 revoke_cascade=1 delete_cascade=1 duplicate_admin_ops=1 trap=int80
NORTHSTAR_TASK_EXITED task=2
NORTHSTAR_TASK_EXITED task=3'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required lifecycle evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Eq 'NORTHSTAR_KERNEL_FAIL|NORTHSTAR_AGENT_CONTRACT_FAIL|NORTHSTAR_SYSCALL_REJECTED invalid_report|unexpected user fault|PANIC' "$SERIAL"; then
  echo "lifecycle QEMU reported a failure" >&2
  exit 1
fi
echo "QEMU lifecycle agent-contract int 0x80 trap test passed"
