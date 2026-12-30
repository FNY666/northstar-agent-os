#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-timer-preemption-profile.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded timer profile test" >&2
  exit 1
}

NORTHSTAR_TIMER_PREEMPTION_PROFILE=1 \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
  "$ROOT/build.sh"

run_case() {
  case_name=$1
  firmware_mode=$2
  SERIAL="$BUILD_DIR/kernel-$case_name.serial"
  set +e
  if [ "$firmware_mode" = no-acpi ]; then
    timeout "$TIMEOUT" "$QEMU" \
      -machine pc,accel=tcg \
      -smp 1 \
      -no-acpi \
      -m 64M \
      -drive "file=$BUILD_DIR/northstar-kernel.img,format=raw,if=floppy" \
      -boot order=a \
      -serial "file:$SERIAL" \
      -monitor none \
      -display none \
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  else
    timeout "$TIMEOUT" "$QEMU" \
      -machine pc,accel=tcg \
      -smp 1 \
      -m 64M \
      -drive "file=$BUILD_DIR/northstar-kernel.img,format=raw,if=floppy" \
      -boot order=a \
      -serial "file:$SERIAL" \
      -monitor none \
      -display none \
      -no-reboot \
      -no-shutdown \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04
  fi
  status=$?
  set -e
  printf '\nKernel serial output (%s):\n' "$case_name"
  cat "$SERIAL"
  if [ "$status" -ne 33 ]; then
    echo "QEMU $case_name exited with status $status (expected 33 from profile debug-exit)" >&2
    exit 1
  fi

  required_markers='NORTHSTAR_TIMER_TICK count=1
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_TIMER_PREEMPT from=2 to=3
NORTHSTAR_CPL3_ENTER task=3 cpl=3
NORTHSTAR_TIMER_PREEMPT from=3 to=2
NORTHSTAR_TIMER_TASK_DONE task=2
NORTHSTAR_TIMER_TASK_DONE task=3
NORTHSTAR_FPU_CONTEXT_OK task=2
NORTHSTAR_FPU_CONTEXT_OK task=3
NORTHSTAR_TIMER_PREEMPTION_PROFILE_OK'
  printf '%s\n' "$required_markers" | while IFS= read -r marker; do
    if ! grep -Fq "$marker" "$SERIAL"; then
      echo "required profile evidence missing in $case_name: $marker" >&2
      exit 1
    fi
  done

  if [ "$firmware_mode" = no-acpi ]; then
    grep -Fq 'NORTHSTAR_APIC_TIMER_UNAVAILABLE reason=rsdp_not_found fallback=pic_irq0' "$SERIAL" || {
      echo "-no-acpi did not prove explicit ACPI failure and PIC IRQ0 fallback" >&2
      exit 1
    }
    grep -Fq 'NORTHSTAR_TIMER_READY hz=100 vector=32 source=pic_irq0' "$SERIAL" || {
      echo "-no-acpi did not prove PIC IRQ0 became the active timer source" >&2
      exit 1
    }
    if grep -Fq 'NORTHSTAR_APIC_TIMER_READY' "$SERIAL"; then
      echo "-no-acpi unexpectedly initialized an APIC timer" >&2
      exit 1
    fi
  else
    grep -Eq '^NORTHSTAR_APIC_TIMER_READY base=0x[0-9a-f]{16} processors=[1-9][0-9]* io_apics=[1-9][0-9]* pit2_count=[1-9][0-9]* divider=16' "$SERIAL" || {
      echo "default BIOS run did not prove MADT discovery and PIT2-calibrated LAPIC initialization" >&2
      exit 1
    }
    grep -Fq 'NORTHSTAR_TIMER_READY hz=100 vector=32 source=local_apic calibration=pit2' "$SERIAL" || {
      echo "default BIOS run did not prove the LAPIC timer is the active 100-Hz source" >&2
      exit 1
    }
    if grep -Fq 'NORTHSTAR_APIC_TIMER_UNAVAILABLE' "$SERIAL"; then
      echo "default BIOS run unexpectedly fell back from the APIC timer" >&2
      exit 1
    fi
  fi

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
     [ "$to_a" -ge "$a_done" ] || [ "$to_a" -ge "$b_done" ]; then
    echo "timer-caused profile switch/progress markers appeared in an unexpected order ($case_name)" >&2
    exit 1
  fi
  if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL"; then
    echo "kernel reported a profile invariant failure ($case_name)" >&2
    exit 1
  fi
  if grep -Fq 'NORTHSTAR_FPU_CONTEXT_FAIL' "$SERIAL"; then
    echo "task reported corrupted x87/SSE state ($case_name)" >&2
    exit 1
  fi
  printf 'QEMU %s timer preemption profile test passed\n' "$case_name"
}

run_case acpi-lapic acpi
run_case no-acpi-pic no-acpi
