#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-agent-contract.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for agent-contract test" >&2
  exit 1
}

NORTHSTAR_AGENT_CONTRACT_TEST=1 \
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
  echo "QEMU exited with status $status (expected 33 from agent-contract debug-exit)" >&2
  exit 1
fi

required_markers='NORTHSTAR_AGENT_CONTRACT_QUERY_OK task=2 namespace=1 steps=1000 io=1048576 trap=int80
NORTHSTAR_AGENT_CONTRACT_QUERY_OK task=3 namespace=1 steps=1000 io=1048576 trap=int80
NORTHSTAR_AGENT_CONTRACT_CHARGE_OK task=2 steps_remaining=999 io_remaining=1048544 trap=int80
NORTHSTAR_AGENT_CONTRACT_CHARGE_OK task=3 steps_remaining=999 io_remaining=1048544 trap=int80
NORTHSTAR_AGENT_CONTRACT_SEED_OK handles=1,2,3,4,5,6,7,8 rights=read one_shot=1 expiry_step=1 revoked=4,5 descendants=6 delete_parent=7 delete_child=8
NORTHSTAR_AGENT_CONTRACT_CONSUME_OK task=2 handle=1 rights=read io=16 trap=int80
NORTHSTAR_AGENT_CONTRACT_CONSUME_OK task=3 handle=2 rights=read io=16 trap=int80
NORTHSTAR_AGENT_CONTRACT_ONE_SHOT_DENIED task=2 handle=1 reason=exhausted fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELETE_TARGET_GONE task=2 handle=7 reason=deleted fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELETE_DENIED task=2 handle=7 reason=root_admin_only fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_EXPIRY_DENIED task=3 handle=3 expiry_step=1 fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_REVOKED_DENIED task=3 handle=4 reason=revoked fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DESCENDANT_REVOKED_DENIED task=3 handle=6 parent=5 fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_REVOKE_CONCURRENCY_OK actor_revoke=1 target_revoke=5 sequence_revoke=
NORTHSTAR_AGENT_CONTRACT_DELETE_CASCADE_DENIED task=3 handle=8 deleted_parent=7 reason=deleted fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_REVOKE_DENIED task=2 reason=root_admin_only fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_REVOKE_DENIED task=3 reason=root_admin_only fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=2 target_task=3 parent=99 outcome=not_found reason=invalid_handle fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=99 outcome=not_found reason=invalid_handle fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELEGATE_OK actor=3 target_task=2 parent=2 child=9 outcome=success reason=none trap=int80
NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=3 outcome=denied reason=expired fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=4 outcome=denied reason=revoked fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=3 target_task=2 parent=7 outcome=not_found reason=deleted fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_DELEGATE_DENIED actor=2 target_task=3 parent=1 outcome=denied reason=exhausted fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_CONSUME_DENIED actor=3 target=99 outcome=not_found reason=invalid_handle fail_closed=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_AUDIT_MATRIX_OK actor_delegate=3 target_task=2 target_delegate=9 actor_consume=3 target_consume=2
NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_OK records=
NORTHSTAR_AGENT_CONTRACT_CAPABILITY_DIFFERENTIAL_OK valid=1 invalid=1 deleted=1 revoked=1 expired=1 exhausted=1 wrong_holder=1 lineage=1
NORTHSTAR_AGENT_CONTRACT_DIFFERENTIAL_DEEPENED_OK stepwise=1 outcome_reason_target=1 actor_kernel=1 sequence_linearized=1 integrity_chain=1 no_state_change_on_denial=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_HANDLE_BOUNDARY_OK raw_zero_consume=1 raw_zero_delegate=1 raw_zero_delete=1 typed_zero_rejected=1 tombstone_overflow_core=1 old_not_revived=1 recent_deleted=1 no_side_effect_denials=1 trap=int80
NORTHSTAR_AGENT_CONTRACT_OK tasks=2,3 query=1 charge=1 one_shot=1 expiry=1 revoke=1 descendants=1 delete_cascade=1 audit_events=ordered delegation_matrix=complete consume_matrix=complete delegation_fail_closed=1 trap=int80
NORTHSTAR_TASK_EXITED task=2
NORTHSTAR_TASK_EXITED task=3'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required agent-contract evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Fq 'NORTHSTAR_AGENT_CONTRACT_FAIL' "$SERIAL"; then
  echo "agent-contract user task reported an invariant failure" >&2
  exit 1
fi
if grep -Fq 'NORTHSTAR_SYSCALL_REJECTED invalid_report' "$SERIAL"; then
  echo "agent-contract report marker was rejected" >&2
  exit 1
fi
echo "QEMU agent-contract int 0x80 trap test passed"
