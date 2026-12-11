#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-timer-preemption.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded timer test" >&2
  exit 1
}

NORTHSTAR_TIMER_PREEMPTION_TEST=1 \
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
  echo "QEMU exited with status $status (expected 33 from timer-test debug-exit)" >&2
  exit 1
fi

required_markers='NORTHSTAR_TIMER_READY hz=100 vector=32
NORTHSTAR_TIMER_TICK count=1
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_TIMER_PREEMPT from=2 to=3
NORTHSTAR_CPL3_ENTER task=3 cpl=3
NORTHSTAR_TIMER_PREEMPT from=3 to=2
NORTHSTAR_TIMER_TASK_DONE task=2
NORTHSTAR_TIMER_TASK_DONE task=3
NORTHSTAR_FPU_CONTEXT_OK task=2
NORTHSTAR_FPU_CONTEXT_OK task=3
NORTHSTAR_TIMER_PREEMPTION_OK'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required timer-preemption evidence missing: $marker" >&2
    exit 1
  fi
done

line_of() {
  grep -nF "$1" "$SERIAL" | head -n 1 | cut -d: -f1
}
a_entry=$(line_of 'NORTHSTAR_CPL3_ENTER task=2 cpl=3')
to_b=$(line_of 'NORTHSTAR_TIMER_PREEMPT from=2 to=3')
b_entry=$(line_of 'NORTHSTAR_CPL3_ENTER task=3 cpl=3')
to_a=$(line_of 'NORTHSTAR_TIMER_PREEMPT from=3 to=2')
a_done=$(line_of 'NORTHSTAR_TIMER_TASK_DONE task=2')
b_done=$(line_of 'NORTHSTAR_TIMER_TASK_DONE task=3')
if [ "$to_b" -ge "$b_entry" ] || [ "$b_entry" -ge "$to_a" ] || \
   { [ "$a_entry" -gt "$to_b" ] && [ "$a_entry" -lt "$to_a" ]; } || \
   [ "$to_a" -ge "$a_done" ] || \
   [ "$to_a" -ge "$b_done" ]; then
  echo "timer-caused switch/progress markers appeared in an unexpected order" >&2
  exit 1
fi
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL"; then
  echo "kernel reported a timer-test invariant failure" >&2
  exit 1
fi
if grep -Fq 'NORTHSTAR_FPU_CONTEXT_FAIL' "$SERIAL"; then
  echo "task reported corrupted x87/SSE state" >&2
  exit 1
fi
echo "QEMU hardware timer preemption test passed"
