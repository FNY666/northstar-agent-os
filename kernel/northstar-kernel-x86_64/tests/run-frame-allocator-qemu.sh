#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-frame-allocator.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-20s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded frame-allocator test" >&2
  exit 1
}

NORTHSTAR_FRAME_ALLOCATOR_TEST=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
  sh "$ROOT/build.sh"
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
printf 'Kernel frame-allocator serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from successful frame-allocator debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_FRAME_POOL_READY start=0x0000000000100000 end=0x0000000040000000 frames=24 free=24 source=bios_e820 cap_end=0x0000000040000000 above_cap_ranges=2 above_cap_bytes=0x0000000300040000
NORTHSTAR_FRAME_TASK_ISOLATION task_a=2 task_b=3
NORTHSTAR_FRAME_ALLOC_FAILED requested=9 acquired=8 free_before=8 free_after=8 rollback=1
NORTHSTAR_FRAME_PARTIAL_ROLLBACK_OK free_before=8 free_after=8 child_unregistered=1
NORTHSTAR_FRAME_ALLOC_FAILED requested=9 acquired=0 free_before=0 free_after=0 rollback=1
NORTHSTAR_FRAME_EXHAUSTION_OK child_rejected=1 free_during=0 free_after=8 partial_rollback=1 active_tasks=2
NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required frame-allocator QEMU evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_KERNEL_PANIC' "$SERIAL"; then
  echo "kernel reported a frame-allocator invariant failure" >&2
  exit 1
fi
printf 'QEMU physical frame isolation, rollback, exhaustion, and continued-task test passed\n'
