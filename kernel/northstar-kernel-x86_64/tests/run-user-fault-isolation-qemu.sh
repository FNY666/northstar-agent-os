#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-user-fault.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded fault-isolation test" >&2
  exit 1
}

CARGO_PROFILE_RELEASE_OPT_LEVEL=z NORTHSTAR_USER_FAULT_TEST=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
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
printf 'Kernel user-fault-isolation serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from successful fault-isolation debug-exit)" >&2
  exit 1
fi
required_markers='NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1
NORTHSTAR_FAULT_CHILD_MAILBOX_PENDING task=4 count=1
NORTHSTAR_FAULT_CHILD_ARMED task=4 expected_vector=6 cpl=3
NORTHSTAR_USER_FAULT task=4 cpl=3 vector=6 error=0x0000000000000000 cr2=0x0000000000000000 disposition=contained
NORTHSTAR_FAULT_SIBLING_CONTINUED task=2 stage=after_ud cpl=3
NORTHSTAR_FRAME_RECLAIM_OK task=4 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=4 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=4 vector=6 error=0x0000000000000000 cr2=0x0000000000000000 mailbox=empty resources=cleared
NORTHSTAR_FRAME_REUSE_ZERO_OK old_task=4 new_task=5 old_frames=9 reused=9 all_zero=1
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=4 new=5 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_ud cpl=3
NORTHSTAR_FAULT_CHILD_ARMED task=5 expected_vector=14 cpl=3
NORTHSTAR_USER_FAULT task=5 cpl=3 vector=14 error=0x0000000000000004 cr2=0x0000000040005000 disposition=contained
NORTHSTAR_FAULT_SIBLING_CONTINUED task=2 stage=after_pf cpl=3
NORTHSTAR_FRAME_RECLAIM_OK task=5 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=5 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=5 vector=14 error=0x0000000000000004 cr2=0x0000000040005000 mailbox=empty resources=cleared
NORTHSTAR_FRAME_REUSE_ZERO_OK old_task=5 new_task=6 old_frames=9 reused=9 all_zero=1
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=5 new=6 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_pf cpl=3
NORTHSTAR_FAULT_CHILD_ARMED task=6 expected_vector=13 cpl=3
NORTHSTAR_USER_FAULT task=6 cpl=3 vector=13 error=0x000000000000040a cr2=0x0000000000000000 disposition=contained
NORTHSTAR_FRAME_RECLAIM_OK task=6 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=6 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=6 vector=13 error=0x000000000000040a cr2=0x0000000000000000 mailbox=empty resources=cleared
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=6 new=7 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_gp cpl=3
NORTHSTAR_STACK_GUARD_LAYOUT task=7 stack=0x00000000401ff000 guard=0x00000000401fe000 private=0x00000000401fd000 guard_pte=0x0000000000000000 stack_present_user_rw_nx=1 private_present_user_rw_nx=1
NORTHSTAR_FAULT_CHILD_ARMED task=7 expected_vector=14 cpl=3
NORTHSTAR_USER_FAULT task=7 cpl=3 vector=14 error=0x0000000000000006 cr2=0x00000000401fe000 disposition=contained
NORTHSTAR_FRAME_RECLAIM_OK task=7 frames=9 restored=1 zeroed=1
NORTHSTAR_STACK_GUARD_FAULT_VERIFIED task=7 vector=14 error=0x0000000000000006 cr2=0x00000000401fe000 layout=present_absent_present resources_reaped=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=7 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=7 vector=14 error=0x0000000000000006 cr2=0x00000000401fe000 mailbox=empty resources=cleared
NORTHSTAR_FAULT_SIBLING_CONTINUED task=2 stage=after_guard cpl=3
NORTHSTAR_USER_FAULT_ISOLATION_EVIDENCE vectors=6,14,13,14 faulted=4 reaped=4 siblings=2 continued_cpl3=1 root=running mailbox_pending_then_cleared=1 slot_reused=3
NORTHSTAR_USER_FAULT_ISOLATION_OK idt=real normalized_frames=1 cpl3_containment=1 sibling_survival=1 mailbox_cleanup=1 resource_reap=1 stack_guard=present_absent_present'
last_line=0
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required fault-isolation QEMU evidence missing: $marker" >&2
    exit 1
  fi
  line=$(grep -nF -m 1 -- "$marker" "$SERIAL" | cut -d: -f1)
  if [ "$line" -le "$last_line" ]; then
    echo "fault-isolation QEMU evidence appeared out of order: $marker" >&2
    exit 1
  fi
  last_line=$line
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_KERNEL_PANIC' "$SERIAL"; then
  echo "kernel reported a fault-isolation invariant failure" >&2
  exit 1
fi
echo "QEMU CPL3 #UD/#PF/#GP/stack-guard containment, exact guard PTE/CR2, sibling survival, and four fault-task reaps passed"
