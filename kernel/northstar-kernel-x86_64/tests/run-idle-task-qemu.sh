#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-idle-task.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded idle-task test" >&2
  exit 1
}

NORTHSTAR_IDLE_TASK_TEST=1 \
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
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'Kernel serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from idle-test debug-exit)" >&2
  exit 1
fi

required_markers='NORTHSTAR_TIMER_READY hz=100 vector=32
NORTHSTAR_CPL3_ENTER task=3 cpl=3
NORTHSTAR_IPC_BLOCK task=3
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_IDLE_ENTER all_user_tasks_blocked=1 context=cpl0 hlt=1
NORTHSTAR_IDLE_TIMER_TICK tick=
NORTHSTAR_IDLE_WAKE_EVENT source=timer task=2
NORTHSTAR_IDLE_SCHED_SWITCH from=kernel_idle to_task=2 frame=saved_user
NORTHSTAR_IDLE_USER_RESUMED task=2 cpl=3
NORTHSTAR_IPC_WAKE task=3 sender=2
NORTHSTAR_IPC_RECEIVE_OK task=3 sender=2 sequence=1 payload=0x0123456789abcdef
NORTHSTAR_IDLE_SCHEDULER_EVIDENCE all_user_tasks_blocked=1 idle=sti_hlt
NORTHSTAR_IDLE_TASK_OK'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required idle-task QEMU evidence missing: $marker" >&2
    exit 1
  fi
done

line_of() {
  grep -nF "$1" "$SERIAL" | head -n 1 | cut -d: -f1
}
blocked=$(line_of 'NORTHSTAR_IDLE_ENTER all_user_tasks_blocked=1')
idle_tick=$(line_of 'NORTHSTAR_IDLE_TIMER_TICK tick=')
wake=$(line_of 'NORTHSTAR_IDLE_WAKE_EVENT source=timer task=2')
switch=$(line_of 'NORTHSTAR_IDLE_SCHED_SWITCH from=kernel_idle to_task=2')
resumed=$(line_of 'NORTHSTAR_IDLE_USER_RESUMED task=2 cpl=3')
ipc_wake=$(line_of 'NORTHSTAR_IPC_WAKE task=3 sender=2')
received=$(line_of 'NORTHSTAR_IPC_RECEIVE_OK task=3')
finished=$(line_of 'NORTHSTAR_IDLE_TASK_OK')
if [ "$blocked" -ge "$idle_tick" ] || [ "$idle_tick" -ge "$wake" ] || \
   [ "$wake" -ge "$switch" ] || \
   [ "$switch" -ge "$resumed" ] || [ "$resumed" -ge "$ipc_wake" ] || \
   [ "$ipc_wake" -ge "$received" ] || [ "$received" -ge "$finished" ]; then
  echo "idle/wakeup/user-resume evidence appeared in an unexpected order" >&2
  exit 1
fi
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_KERNEL_PANIC' "$SERIAL"; then
  echo "kernel reported an idle-task invariant failure" >&2
  exit 1
fi
echo "QEMU all-blocked kernel idle, timer wakeup, and CPL3 scheduling test passed"
