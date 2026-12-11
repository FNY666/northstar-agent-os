#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build"}
IMAGE="$BUILD_DIR/northstar-kernel.img"
QEMU=${QEMU:-qemu-system-x86_64}
COMPAT_BUILD=${NORTHSTAR_COMPAT_BUILD:-0}
command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
"$ROOT/build.sh"

if [ "$COMPAT_BUILD" = 1 ]; then
  TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-15s}
  command -v timeout >/dev/null 2>&1 || {
    echo "timeout command is required for the compatibility smoke test" >&2
    exit 1
  }
  SERIAL=$(mktemp "${TMPDIR:-/tmp}/northstar-qemu-serial.XXXXXX")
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
  printf 'Compatibility kernel serial output:\n'
  cat "$SERIAL"
  if [ "$status" -ne 33 ]; then
    echo "QEMU exited with status $status (expected 33 from kernel debug-exit)" >&2
    exit 1
  fi
  required_markers='NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1
NORTHSTAR_TASK_CREATE_OK root_principal=1 tasks=2 isolation=per_task_cr3
NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=floppy entry=0x0000000040000000 segments=2 pages=2
NORTHSTAR_CPL3_ENTER task=3 cpl=3
NORTHSTAR_IPC_BLOCK task=3
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_ELF_RW_SEGMENT_OK task=2
NORTHSTAR_IPC_SEND_OK task=2 target=3 sequence=1 payload=0x0123456789abcdef
NORTHSTAR_IPC_WAKE task=3 sender=2
NORTHSTAR_IPC_RECEIVE_OK task=3 sender=2 sequence=1 payload=0x0123456789abcdef
NORTHSTAR_SYSCALL_DENIED actor=2 target=3 reason=permission_denied
NORTHSTAR_DENIED_RETURN_OK task=2
NORTHSTAR_USER_PAGE_FAULT task=2 addr=0x00000000401fe000
NORTHSTAR_PRIVATE_PAGE_WRITE_OK owner_task=3
NORTHSTAR_TASK_EXITED task=3
NORTHSTAR_TASK_STATES task=2:faulted task=3:exited
NORTHSTAR_SCHEDULER_EVIDENCE ring3_tasks=2 switches=
audit_ipc=3 ipc_blocking=1 ipc_wakeup=1
NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1'
  printf '%s\n' "$required_markers" | while IFS= read -r marker; do
    if ! grep -Fq "$marker" "$SERIAL"; then
      echo "required compatibility QEMU evidence missing: $marker" >&2
      exit 1
    fi
  done
  switch_count=$(grep -Fc 'NORTHSTAR_SCHED_SWITCH ' "$SERIAL" || true)
  if [ "$switch_count" -lt 3 ]; then
    echo "expected at least three real scheduler switches, observed $switch_count" >&2
    exit 1
  fi
  actual_switches=$(grep -F 'NORTHSTAR_SCHED_SWITCH ' "$SERIAL" | sed 's/\r$//')
  if printf '%s\n' "$actual_switches" | grep -Ev '^NORTHSTAR_SCHED_SWITCH from=(2 to=3|3 to=2)$'; then
    echo "invalid scheduler task transition:" >&2
    exit 1
  fi
  echo "QEMU legacy CPL3/trap/scheduler/blocking-IPC compatibility smoke test passed"
  exit 0
fi

DISK="$BUILD_DIR/northstar-fat16-root.img"
if [ ! -s "$DISK" ]; then
  echo "default FAT16 root image was not created: $DISK" >&2
  exit 1
fi
printf 'Starting Northstar OS_ROOT shell. Type help; run CHILD.ELF launches a FAT16 child.\n'
exec "$QEMU" \
  -machine pc,accel=tcg \
  -cpu max \
  -m 64M \
  -drive file="$IMAGE",format=raw,if=floppy \
  -drive file="$DISK",format=raw,if=ide,index=0 \
  -boot order=a \
  -serial stdio \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown
