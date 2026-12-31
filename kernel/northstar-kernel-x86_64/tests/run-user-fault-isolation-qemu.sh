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
NORTHSTAR_USER_FAULT_REAPED task=4 vector=6 error=0x0000000000000000 cr2=0x0000000000000000 mailbox=empty resources=cleared rip=
NORTHSTAR_FRAME_REUSE_ZERO_OK old_task=4 new_task=5 old_frames=9 reused=9 all_zero=1
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=4 new=5 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_ud cpl=3
NORTHSTAR_FAULT_CHILD_ARMED task=5 expected_vector=14 cpl=3
NORTHSTAR_USER_FAULT task=5 cpl=3 vector=14 error=0x0000000000000004 cr2=0x0000000040005000 disposition=contained
NORTHSTAR_FAULT_SIBLING_CONTINUED task=2 stage=after_pf cpl=3
NORTHSTAR_FRAME_RECLAIM_OK task=5 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=5 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=5 vector=14 error=0x0000000000000004 cr2=0x0000000040005000 mailbox=empty resources=cleared rip=
NORTHSTAR_FRAME_REUSE_ZERO_OK old_task=5 new_task=6 old_frames=9 reused=9 all_zero=1
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=5 new=6 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_pf cpl=3
NORTHSTAR_FAULT_CHILD_ARMED task=6 expected_vector=13 cpl=3
NORTHSTAR_USER_FAULT task=6 cpl=3 vector=13 error=0x000000000000040a cr2=0x0000000000000000 disposition=contained
NORTHSTAR_FRAME_RECLAIM_OK task=6 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=6 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=6 vector=13 error=0x000000000000040a cr2=0x0000000000000000 mailbox=empty resources=cleared rip=
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=6 new=7 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_gp cpl=3
NORTHSTAR_STACK_GUARD_LAYOUT task=7 stack=0x00000000401ff000 guard=0x00000000401fe000 private=0x00000000401fd000 guard_pte=0x0000000000000000 stack_present_user_rw_nx=1 private_present_user_rw_nx=1
NORTHSTAR_FAULT_CHILD_ARMED task=7 expected_vector=14 cpl=3
NORTHSTAR_USER_FAULT task=7 cpl=3 vector=14 error=0x0000000000000006 cr2=0x00000000401fe000 disposition=contained
NORTHSTAR_FRAME_RECLAIM_OK task=7 frames=9 restored=1 zeroed=1
NORTHSTAR_STACK_GUARD_FAULT_VERIFIED task=7 vector=14 error=0x0000000000000006 cr2=0x00000000401fe000 layout=present_absent_present resources_reaped=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=7 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=7 vector=14 error=0x0000000000000006 cr2=0x00000000401fe000 mailbox=empty resources=cleared rip=
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=7 new=8 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_guard cpl=3
NORTHSTAR_FAULT_CHILD_ARMED task=8 expected_vector=0 cpl=3
NORTHSTAR_USER_FAULT_RIP_VERIFIED task=8 vector=0
NORTHSTAR_USER_FAULT task=8 cpl=3 vector=0 error=0x0000000000000000 cr2=0x0000000000000000 disposition=contained
NORTHSTAR_FRAME_RECLAIM_OK task=8 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=8 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=8 vector=0 error=0x0000000000000000 cr2=0x0000000000000000 mailbox=empty resources=cleared rip=
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=8 new=9 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_de cpl=3
NORTHSTAR_FAULT_CHILD_ARMED task=9 expected_vector=3 cpl=3
NORTHSTAR_USER_FAULT_RIP_VERIFIED task=9 vector=3
NORTHSTAR_USER_FAULT task=9 cpl=3 vector=3 error=0x0000000000000000 cr2=0x0000000000000000 disposition=contained
NORTHSTAR_FRAME_RECLAIM_OK task=9 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=9 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=9 vector=3 error=0x0000000000000000 cr2=0x0000000000000000 mailbox=empty resources=cleared rip=
NORTHSTAR_FAULT_CHILD_SLOT_REUSED old=9 new=10 slot=2
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_bp cpl=3
NORTHSTAR_ALIGNMENT_CHECK_TEST_READY task=10 vector=17 cr0_am=1 initial_rflags_ac=1 probe=misaligned_qword
NORTHSTAR_FAULT_CHILD_ARMED task=10 expected_vector=17 cpl=3
NORTHSTAR_ALIGNMENT_CHECK_PROBE task=10 address=
NORTHSTAR_USER_ALIGNMENT_CHECK_FRAME_VERIFIED task=10 vector=17 error=0 saved_rflags_ac=1 cr0_am=1 data_address=
NORTHSTAR_USER_FAULT_RIP_VERIFIED task=10 vector=17
NORTHSTAR_USER_FAULT task=10 cpl=3 vector=17 error=0x0000000000000000 cr2=0x0000000000000000 disposition=contained rip=
NORTHSTAR_FRAME_RECLAIM_OK task=10 frames=9 restored=1 zeroed=1
NORTHSTAR_USER_FAULT_RESOURCES_CLEARED task=10 frames=9 zero=1 fpu_state=zero
NORTHSTAR_USER_FAULT_REAPED task=10 vector=17 error=0x0000000000000000 cr2=0x0000000000000000 mailbox=empty resources=cleared rip=
NORTHSTAR_FAULT_SIBLING_CONTINUED task=3 stage=after_ac cpl=3
NORTHSTAR_FAULT_SIBLING_CONTINUED task=2 stage=after_sync_exceptions cpl=3
NORTHSTAR_USER_FAULT_ISOLATION_EVIDENCE vectors=6,14,13,14,0,3,17 faulted=7 reaped=7 siblings=2 continued_cpl3=1 root=running mailbox_pending_then_cleared=1 slot_reused=6 stack_guard=present_absent_present alignment_check=am_ac_misaligned_load
NORTHSTAR_USER_FAULT_ISOLATION_OK idt=real normalized_frames=1 cpl3_containment=1 sibling_survival=1 mailbox_cleanup=1 resource_reap=1 sync_rip_exact=1 stack_guard=present_absent_present alignment_check=verified'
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
check_exact_rip() {
  task=$1
  vector=$2
  semantics=$3
  count=$(grep -F -c "NORTHSTAR_USER_FAULT_RIP_VERIFIED task=$task vector=$vector " "$SERIAL" || true)
  if [ "$count" -ne 1 ]; then
    echo "expected exactly one saved-RIP verification for task $task; got $count" >&2
    exit 1
  fi
  line=$(grep -F "NORTHSTAR_USER_FAULT_RIP_VERIFIED task=$task vector=$vector " "$SERIAL")
  values=$(printf '%s\n' "$line" | sed -n 's/.* saved_rip=\([^ ]*\) expected_rip=\([^ ]*\) semantics=.*/\1 \2/p')
  set -- $values
  if [ "$#" -ne 2 ] || [ "$1" != "$2" ] || ! printf '%s\n' "$line" | grep -Fq "semantics=$semantics"; then
    echo "saved RIP did not match the exact expected instruction for task $task: $line" >&2
    exit 1
  fi
  saved_rip=$1
  reaped_count=$(grep -F -c "NORTHSTAR_USER_FAULT_RIP_REAPED task=$task vector=$vector " "$SERIAL" || true)
  if [ "$reaped_count" -ne 1 ]; then
    echo "expected exactly one preserved fault-record RIP for task $task; got $reaped_count" >&2
    exit 1
  fi
  reaped_line=$(grep -F "NORTHSTAR_USER_FAULT_RIP_REAPED task=$task vector=$vector " "$SERIAL")
  reaped_rip=$(printf '%s\n' "$reaped_line" | sed -n 's/.* raw_rip=\([^ ]*\) saved_frame_preserved=1.*/\1/p')
  if [ "$reaped_rip" != "$saved_rip" ]; then
    echo "fault record did not preserve task $task saved RIP: $reaped_line" >&2
    exit 1
  fi
  reaped_record=$(grep -F "NORTHSTAR_USER_FAULT_REAPED task=$task vector=$vector " "$SERIAL")
  if ! printf '%s\n' "$reaped_record" | grep -Fq "rip=$saved_rip"; then
    echo "reap summary did not retain task $task saved RIP: $reaped_record" >&2
    exit 1
  fi
}
check_exact_rip 8 0 faulting_divide_instruction
check_exact_rip 9 3 post_int3_resume_address
check_exact_rip 10 17 faulting_misaligned_qword_load
alignment_probe=$(grep -F 'NORTHSTAR_ALIGNMENT_CHECK_PROBE task=10 address=' "$SERIAL")
if ! printf '%s\n' "$alignment_probe" | grep -Eq 'address=0x[0-9a-fA-F]+ modulo8=1 saved_rflags_ac=1'; then
  echo "#AC probe did not report a valid misaligned address with saved AC: $alignment_probe" >&2
  exit 1
fi
for evidence in NORTHSTAR_USER_FAULT_REAPED NORTHSTAR_USER_FAULT_RESOURCES_CLEARED; do
  count=$(grep -F -c "$evidence task=" "$SERIAL" || true)
  if [ "$count" -ne 7 ]; then
    echo "expected seven $evidence records; got $count" >&2
    exit 1
  fi
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_KERNEL_PANIC' "$SERIAL"; then
  echo "kernel reported a fault-isolation invariant failure" >&2
  exit 1
fi
echo "QEMU CPL3 #UD/#PF/#GP/#DE/#BP/#AC and stack-guard containment, exact #DE/#BP/#AC RIPs, sibling survival, and seven fault-task reaps passed"
