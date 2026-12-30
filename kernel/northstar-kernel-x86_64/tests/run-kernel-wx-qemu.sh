#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-kernel-wx.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
SERIAL="$BUILD_DIR/kernel.serial"
unset NORTHSTAR_USER_ELF || true
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for the kernel W^X test" >&2
  exit 1
}

NORTHSTAR_KERNEL_WX_TEST=1 \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"

set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -cpu max \
  -m 64M \
  -drive "file=$BUILD_DIR/build/northstar-kernel.img,format=raw,if=floppy" \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e

printf 'QEMU kernel W^X serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU kernel W^X scenario exited with status $status (expected 33 from successful assertions)" >&2
  exit 1
fi

required_markers='NORTHSTAR_KERNEL_PAGE_POLICY nx=1 cr0_wp=1 efer_nxe=1 split_2m_windows=2 kernel_text=ro-x rodata=ro-nx data_bss=rw-nx boot_stack=rw-nx
NORTHSTAR_KERNEL_WX_FAULTS_OK text=ro-write-fault rodata=ro-write-fault bss=rw-success error=0x3 cr0_wp=1 efer_nxe=1
NORTHSTAR_KERNEL_WX_SHARED_CR3_OK tasks=2,3 text=ro-x rodata=ro-nx data_bss=rw-nx boot_stack=rw-nx
NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1
NORTHSTAR_CPL3_ENTER task=3 cpl=3
NORTHSTAR_TASK_EXITED task=3'
last_line=0
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required kernel W^X QEMU evidence missing: $marker" >&2
    exit 1
  fi
  line=$(grep -nF -m 1 -- "$marker" "$SERIAL" | cut -d: -f1)
  if [ "$line" -le "$last_line" ]; then
    echo "kernel W^X QEMU evidence appeared out of order: $marker" >&2
    exit 1
  fi
  last_line=$line
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_KERNEL_PANIC' "$SERIAL"; then
  echo "kernel reported an invariant failure during the W^X scenario" >&2
  exit 1
fi

echo "QEMU supervisor W^X, CR0.WP/NXE, text/rodata write faults, shared task CR3 mappings, BSS writes, and CPL3 task execution passed"
