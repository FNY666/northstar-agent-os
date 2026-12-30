#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-e820-qemu.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-30s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

command -v "$QEMU" >/dev/null 2>&1 || {
  echo "QEMU not found; install qemu-system-x86" >&2
  exit 1
}
command -v timeout >/dev/null 2>&1 || {
  echo "timeout command is required for a bounded E820 test" >&2
  exit 1
}

# Process-lifecycle mode creates a real dynamic child so its CR3, ELF code,
# user stack and kernel stack frames can be checked against the E820-derived set.
CARGO_PROFILE_RELEASE_OPT_LEVEL=z NORTHSTAR_PROCESS_LIFECYCLE_TEST=1 \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" \
  sh "$ROOT/build.sh"
IMAGE="$BUILD_DIR/northstar-kernel.img"

for ram in 32M 64M 128M; do
  case "$ram" in
    32M) expected_frames=7840 ;;
    64M) expected_frames=16032 ;;
    128M) expected_frames=dynamic ;;
  esac
  SERIAL="$BUILD_DIR/kernel-$ram.serial"
  set +e
  timeout "$TIMEOUT" "$QEMU" \
    -machine pc,accel=tcg \
    -m "$ram" \
    -drive "file=$IMAGE,format=raw,if=floppy" \
    -boot order=a \
    -serial "file:$SERIAL" \
    -monitor none \
    -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
  status=$?
  set -e

  printf '\nKernel E820 serial output (-m %s):\n' "$ram"
  cat "$SERIAL"
  if [ "$status" -ne 33 ]; then
    echo "QEMU -m $ram exited with status $status (expected 33 from successful process-lifecycle debug-exit)" >&2
    exit 1
  fi

  grep -Eq '^NORTHSTAR_E820_MAP_READY count=[1-9][0-9]* entry_size=24 normalized=24 cap_start=0x0000000000100000 cap_end=0x0000000040000000 status=ok above_cap_ranges=[0-9]+ above_cap_bytes=0x[0-9a-f]{16}' "$SERIAL" || {
    echo "validated E820 map/count evidence missing for -m $ram" >&2
    exit 1
  }
  reported_count=$(sed -n 's/^NORTHSTAR_E820_MAP_READY count=\([0-9][0-9]*\) .*/\1/p' "$SERIAL" | head -n 1)
  range_count=$(grep -c '^NORTHSTAR_E820_RANGE index=' "$SERIAL" || true)
  if [ -z "$reported_count" ] || [ "$reported_count" -ne "$range_count" ]; then
    echo "E820 entry count does not match printed ranges for -m $ram (reported=$reported_count ranges=$range_count)" >&2
    exit 1
  fi
  grep -Eq '^NORTHSTAR_E820_RANGE index=[0-9]+ base=0x[0-9a-f]{16} length=0x[0-9a-f]{16} type=1 attributes=0x[0-9a-f]{16}' "$SERIAL" || {
    echo "usable E820 range evidence missing for -m $ram" >&2
    exit 1
  }
  grep -Eq '^NORTHSTAR_E820_RANGE index=[0-9]+ base=0x[0-9a-f]{16} length=0x[0-9a-f]{16} type=2 attributes=0x[0-9a-f]{16}' "$SERIAL" || {
    echo "reserved E820 range evidence missing for -m $ram" >&2
    exit 1
  }
  frame_counts=$(sed -n 's/^NORTHSTAR_FRAME_POOL_READY .* frames=\([0-9][0-9]*\) free=\([0-9][0-9]*\) source=.*/\1 \2/p' "$SERIAL" | head -n 1)
  reported_frames=${frame_counts%% *}
  reported_free=${frame_counts#* }
  if [ -z "$frame_counts" ] || [ "$reported_free" -ne "$reported_frames" ]; then
    echo "E820 frame-pool free count mismatch for -m $ram" >&2
    exit 1
  fi
  if [ "$expected_frames" = dynamic ]; then
    if [ "$reported_frames" -le 16128 ]; then
      echo "-m $ram did not expose frames beyond the old 64-MiB cap (frames=$reported_frames)" >&2
      exit 1
    fi
  elif [ "$reported_frames" -ne "$expected_frames" ]; then
    echo "unexpected E820-backed frame count for -m $ram (expected $expected_frames, got $reported_frames)" >&2
    exit 1
  fi
  grep -Fq "NORTHSTAR_FRAME_POOL_READY start=0x0000000000100000 end=0x0000000040000000 frames=$reported_frames free=$reported_free source=bios_e820 cap_end=0x0000000040000000 above_cap_ranges=2 above_cap_bytes=0x0000000300040000" "$SERIAL" || {
    echo "1-GiB E820 frame-pool evidence missing for -m $ram" >&2
    exit 1
  }
  grep -Eq '^NORTHSTAR_FRAME_E820_AUDIT task=4 cr3=0x[0-9a-f]{16} code=0x[0-9a-f]{16} user_stack=0x[0-9a-f]{16} kernel_stack=0x[0-9a-f]{16} usable=1 reserved=0' "$SERIAL" || {
    echo "child CR3/code/stack E820 eligibility audit missing for -m $ram" >&2
    exit 1
  }
  grep -Fq 'NORTHSTAR_PROCESS_LIFECYCLE_OK root_managed=1 bounded_runtime_slots=4 per_child_cr3=1 per_child_stacks=1 identity_monotonic=1' "$SERIAL" || {
    echo "process-lifecycle regression marker missing for -m $ram" >&2
    exit 1
  }
  if grep -Eq 'NORTHSTAR_(E820_FAIL|KERNEL_FAIL|KERNEL_PANIC)' "$SERIAL"; then
    echo "kernel reported an E820 or runtime invariant failure for -m $ram" >&2
    exit 1
  fi
  printf 'QEMU BIOS E820 discovery and E820-backed frame allocation passed for -m %s (frames=%s)\n' "$ram" "$reported_frames"
done

# Fail closed before painting the high bootstrap stack when E820 does not
# describe the full reserved range as enabled usable RAM.
STACK_REJECT_SERIAL="$BUILD_DIR/kernel-stack-e820-reject.serial"
STACK_REJECT_DEBUG="$BUILD_DIR/kernel-stack-e820-reject.debug"
set +e
timeout 5s "$QEMU" \
  -machine pc,accel=tcg \
  -m 1M \
  -drive "file=$IMAGE,format=raw,if=floppy" \
  -boot order=a \
  -serial "file:$STACK_REJECT_SERIAL" \
  -debugcon "file:$STACK_REJECT_DEBUG" \
  -global isa-debugcon.iobase=0xe9 \
  -monitor none \
  -display none
stack_status=$?
set -e
if ! grep -Fq 'NORTHSTAR_BOOT_STACK_E820_REJECT' "$STACK_REJECT_DEBUG"; then
  echo "bootstrap stack did not reject unavailable E820 range (qemu_status=$stack_status)" >&2
  cat "$STACK_REJECT_SERIAL" >&2
  exit 1
fi
if grep -Fq 'NORTHSTAR_KERNEL_BOOT_OK' "$STACK_REJECT_SERIAL"; then
  echo "kernel entered Rust despite an unavailable bootstrap stack" >&2
  exit 1
fi
printf 'QEMU bootstrap stack rejected uncovered E820 range before first stack write\n'
python3 "$ROOT/tests/verify_boot_stack_e820_qemu.py" --qemu "$QEMU"
