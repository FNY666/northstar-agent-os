#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-elf-permissions.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
unset NORTHSTAR_USER_ELF || true
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the page-permission test" >&2
  exit 1
}

for scenario in 1 2 3; do
  case "$scenario" in
    1)
      fault_case=code_write
      fault_error=0x0000000000000007
      fault_cr2=0x0000000040000000
      ;;
    2)
      fault_case=ro_data_write
      fault_error=0x0000000000000007
      fault_cr2=0x0000000040001000
      ;;
    3)
      fault_case=rw_data_execute
      fault_error=0x0000000000000015
      fault_cr2=0x0000000040002000
      ;;
  esac

  SCENARIO_DIR="$BUILD_DIR/scenario-$scenario"
  mkdir -p "$SCENARIO_DIR"
  SERIAL="$SCENARIO_DIR/kernel.serial"
  CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
    NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST=1 \
    NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO="$scenario" \
    NORTHSTAR_KERNEL_BUILD_DIR="$SCENARIO_DIR/build" sh "$ROOT/build.sh"

  set +e
  timeout "$TIMEOUT" "$QEMU" \
    -machine pc,accel=tcg \
    -cpu max \
    -m 64M \
    -drive "file=$SCENARIO_DIR/build/northstar-kernel.img,format=raw,if=floppy" \
    -boot order=a \
    -serial "file:$SERIAL" \
    -monitor none \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
  status=$?
  set -e

  printf 'QEMU ELF page-permission scenario %s serial output:\n' "$scenario"
  cat "$SERIAL"
  if [ "$status" -ne 33 ]; then
    echo "QEMU scenario $scenario exited with status $status (expected 33 from successful assertions)" >&2
    exit 1
  fi

  required_markers="NORTHSTAR_USER_PAGE_POLICY nx=1 cr0_wp=1 efer_nxe=1
NORTHSTAR_BOOT_KERNEL_STACK_GUARD_OK bytes=258048 base=0x00100000 top=0x00140000 reserved=1
NORTHSTAR_ELF_PTE_MAP task=2 va=0x0000000040000000 flags=0x0000000000000005 rw=0 nx=0
NORTHSTAR_ELF_PTE_MAP task=2 va=0x0000000040001000 flags=0x0000000000000004 rw=0 nx=1
NORTHSTAR_ELF_PTE_MAP task=2 va=0x0000000040002000 flags=0x0000000000000006 rw=1 nx=1
NORTHSTAR_ELF_VALID_CODE_RO_READ_RW_WRITE_OK task=2 cpl=3
NORTHSTAR_ELF_PAGE_PERMISSION_FAULT case=$fault_case task=2 vector=14 error=$fault_error cr2=$fault_cr2 disposition=contained
NORTHSTAR_USER_FAULT task=2 cpl=3 vector=14 error=$fault_error cr2=$fault_cr2 disposition=contained
NORTHSTAR_ELF_PERMISSION_SIBLING_CONTINUED task=3
NORTHSTAR_TASK_EXITED task=3
NORTHSTAR_ELF_PAGE_PERMISSIONS_EVIDENCE scenario=$scenario legal_code=1 ro_data_read=1 rw_data_read_write=1 faulted=1 sibling_continued=1 root_running=1
NORTHSTAR_ELF_PAGE_PERMISSIONS_OK pte_hardware=1 shared_page_policy=reject_wx=reject nx_required=1"
  printf '%s\n' "$required_markers" | while IFS= read -r marker; do
    if ! grep -Fq "$marker" "$SERIAL"; then
      echo "required ELF page-permission scenario $scenario evidence missing: $marker" >&2
      exit 1
    fi
  done
  if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_KERNEL_PANIC' "$SERIAL"; then
    echo "kernel reported an ELF page-permission invariant failure in scenario $scenario" >&2
    exit 1
  fi
  echo "QEMU ELF page-permission scenario $scenario passed ($fault_case, error=$fault_error)"
done

echo "QEMU ELF RX/R/RW PTE permission and user-fault containment tests passed for all three scenarios"
