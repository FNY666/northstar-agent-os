#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build-process-lifecycle"}
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-15s}
command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded QEMU test" >&2
  exit 1
}
CARGO_PROFILE_RELEASE_OPT_LEVEL=z NORTHSTAR_PROCESS_LIFECYCLE_TEST=1 \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
  sh "$ROOT/build.sh"
IMAGE="$BUILD_DIR/northstar-kernel.img"
SERIAL=$(mktemp "${TMPDIR:-/tmp}/northstar-process-qemu-serial.XXXXXX")
trap 'rm -f "$SERIAL"' EXIT HUP INT TERM
set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -m 64M \
  -drive file="$IMAGE",format=raw,if=floppy \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'Kernel process-lifecycle serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from kernel debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1
NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=floppy
NORTHSTAR_CHILD_SPAWN_OK task=4 parent=1 class=untrusted_skill source=kernel_preloaded_elf64
NORTHSTAR_CHILD_EXECUTED task=4 cpl=3
NORTHSTAR_CHILD_EXECUTED task=5 cpl=3
NORTHSTAR_CHILD_ISOLATION_OK cr3=unique kernel_stack=unique user_stack=unique private_page=unique
NORTHSTAR_SYSCALL_DENIED actor=4 operation=create requested_class=system_service reason=permission_denied
NORTHSTAR_SYSCALL_DENIED actor=5 operation=create requested_class=system_service reason=permission_denied
NORTHSTAR_CHILD_MAILBOX_PENDING task=4 count=1
NORTHSTAR_CHILD_MAILBOX_CLEARED task=4 discarded=1
NORTHSTAR_FRAME_RECLAIM_OK task=4 frames=9 restored=1 zeroed=1
NORTHSTAR_CHILD_REAP_OK task=4 slot=2 mailbox=empty frames_released=9 frames_zero=1 free_restored=1
NORTHSTAR_FRAME_REUSE_ZERO_OK old_task=4 new_task=5 old_frames=9 reused=9 all_zero=1
NORTHSTAR_CHILD_SLOT_REUSE_OK old=4 new=5 slot=2 identity=monotonic
NORTHSTAR_IPC_RECEIVE_OK task=3 sender=2 sequence=3 payload=0x0123456789abcdef
NORTHSTAR_TASK_EXITED task=4
NORTHSTAR_TASK_EXITED task=5
NORTHSTAR_FRAME_RECLAIM_OK task=5 frames=9 restored=1 zeroed=1
NORTHSTAR_CHILD_REAP_OK task=5 slot=2 mailbox=empty frames_released=9 frames_zero=1 free_restored=1
NORTHSTAR_PROCESS_LIFECYCLE_EVIDENCE initial_child=4 cpl3_executions=2 create_denied=2 mailbox_pending_then_cleared=1 reaped=4,5 mappings_cleared=1 slot_reused=2 replacement=5 replacement_exited=1 replacement_reaped=1
NORTHSTAR_PROCESS_LIFECYCLE_OK root_managed=1 bounded_runtime_slots=3 per_child_cr3=1 per_child_stacks=1 identity_monotonic=1'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required QEMU evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL"; then
  echo "kernel emitted a failure marker" >&2
  exit 1
fi
printf 'QEMU root-managed process lifecycle test passed\n'
