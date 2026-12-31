#!/usr/bin/env bash
set -u

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
CASE_TIMEOUT=${NORTHSTAR_NATIVE_TEST_TIMEOUT:-180}
OWN_LOG_DIR=0
if [ -z "${NORTHSTAR_NATIVE_LOG_DIR:-}" ]; then
  NORTHSTAR_NATIVE_LOG_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-native-suite.XXXXXX")
  OWN_LOG_DIR=1
else
  mkdir -p "$NORTHSTAR_NATIVE_LOG_DIR"
fi
LOG_DIR=$NORTHSTAR_NATIVE_LOG_DIR
mkdir -p "$LOG_DIR/tmp"
export NORTHSTAR_NATIVE_LOG_DIR
TMPDIR="$LOG_DIR/tmp"
export TMPDIR
# Individual shell tests enforce their own QEMU timeouts. Inherit an explicit
# caller override, otherwise keep the nested emulator deadline below the case.
export NORTHSTAR_QEMU_TIMEOUT="${NORTHSTAR_QEMU_TIMEOUT:-90s}"
export QEMU="${QEMU:-qemu-system-x86_64}"
CHILD_PID=
WATCHDOG_PID=

cleanup() {
  if [ -n "$WATCHDOG_PID" ]; then
    kill "$WATCHDOG_PID" 2>/dev/null || true
  fi
  if [ -n "$CHILD_PID" ]; then
    kill -TERM -- "-$CHILD_PID" 2>/dev/null || true
    sleep 1
    kill -KILL -- "-$CHILD_PID" 2>/dev/null || true
  fi
  if [ "$OWN_LOG_DIR" = 1 ]; then
    rm -rf "$LOG_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

for tool in cargo rustc rustup bash setsid as ld objcopy python3 sleep "$QEMU"; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "required native test tool not found: $tool" >&2
    exit 1
  fi
done
case "$CASE_TIMEOUT" in
  ''|*[!0-9]*|0) echo 'NORTHSTAR_NATIVE_TEST_TIMEOUT must be a positive integer' >&2; exit 1;;
esac
if ! rustup target list --installed | grep -Fxq x86_64-unknown-none; then
  echo 'Rust target x86_64-unknown-none is not installed; run: rustup target add x86_64-unknown-none' >&2
  exit 1
fi

# Every scenario owns its build and disk images. Do not inherit an earlier
# feature-test mode or a caller's QEMU payload configuration.
unset NORTHSTAR_USER_ELF NORTHSTAR_COMPAT_BUILD NORTHSTAR_FAT16_BOOT \
  NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST NORTHSTAR_IDLE_TASK_TEST \
  NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO \
  NORTHSTAR_KERNEL_EXCEPTION_TEST NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST NORTHSTAR_FAT16_TEST \
  NORTHSTAR_AGENT_CONTRACT_TEST NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_TEST \
  NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST \
  NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_TEST \
  NORTHSTAR_FAT16_USER_ABI_TEST NORTHSTAR_FAT16_PROCESS_TEST \
  NORTHSTAR_SERIAL_SHELL NORTHSTAR_SERIAL_SHELL_TEST NORTHSTAR_SERIAL_CONSOLE \
  NORTHSTAR_BIOS_LARGE_KERNEL_TEST NORTHSTAR_KERNEL_BUILD_DIR NORTHSTAR_BENCHMARK_OUTPUT

HOST_TESTS=(
  run-qemu-latency-stats.sh
  run-native-exit-contract.sh
  run-elf-loader-tests.sh
  run-page-table-tests.sh
  run-trap-frame-tests.sh
  run-frame-allocator-tests.sh
  run-demand-page-tests.sh
  run-brk-tests.sh
  run-fat16-tests.sh
  run-ata-pio-tests.sh
)
QEMU_TESTS=(
  run-root-shell-qemu.sh
  run-root-shell-audit-wait-reap-full.sh
  run-bios-multistage-qemu.sh
  run-elf-rejection-qemu.sh
  run-fat16-user-abi-qemu.sh
  run-timer-preemption-qemu.sh
  run-idle-task-qemu.sh
  run-process-lifecycle-qemu.sh
  run-user-fault-isolation-qemu.sh
  run-kernel-exception-qemu.sh
  run-elf-page-permissions-qemu.sh
  run-demand-paging-qemu.sh
  run-brk-qemu.sh
  run-agent-contract-qemu.sh
  run-agent-contract-lifecycle-qemu.sh
  run-agent-contract-audit-full-qemu.sh
  run-agent-contract-audit-integrity-tamper-qemu.sh
  run-frame-allocator-qemu.sh
  run-e820-qemu.sh
  run-high-physical-frame-qemu.sh
  run-ata-pio-qemu.sh
  run-ata-permanent-busy-qemu.sh
  run-fat16-qemu.sh
  run-fat16-process-spawn-qemu.sh
)

PASSED=0
FAILED=0

run_case() {
  label=$1
  script=$2
  log="$LOG_DIR/$label.log"
  mkdir -p "$(dirname -- "$log")"
  CHILD_PID=
  WATCHDOG_PID=
  printf '=== %s ===\n' "$label"
  # A failed/hung Python harness can outlive its shell. Kill the complete
  # scenario process group, including QEMU, rather than leaking a VM on CI.
  setsid sh "$script" >"$log" 2>&1 &
  CHILD_PID=$!
  bash -c '
    sleep "$1"
    kill -TERM -- "-$0" 2>/dev/null || true
    sleep 10
    kill -KILL -- "-$0" 2>/dev/null || true
  ' "$CHILD_PID" "$CASE_TIMEOUT" &
  WATCHDOG_PID=$!
  wait "$CHILD_PID"
  rc=$?
  kill "$WATCHDOG_PID" 2>/dev/null || true
  wait "$WATCHDOG_PID" 2>/dev/null || true
  WATCHDOG_PID=
  CHILD_PID=
  if [ "$rc" -eq 0 ]; then
    PASSED=$((PASSED + 1))
    echo "PASS $label"
    tail -8 "$log"
  else
    FAILED=$((FAILED + 1))
    echo "FAIL $label (exit=$rc, timeout=${CASE_TIMEOUT}s)"
    tail -80 "$log"
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
      printf '::error title=Native acceptance failed::%s exit=%s\n' "$label" "$rc"
    fi
  fi
}

run_case core/verify "$ROOT/../northstar-kernel-core/verify.sh"
for name in "${HOST_TESTS[@]}"; do
  run_case "host/${name%.sh}" "$ROOT/tests/$name"
done
for name in "${QEMU_TESTS[@]}"; do
  run_case "qemu/${name%.sh}" "$ROOT/tests/$name"
done

printf '\nNative acceptance summary: %s passed, %s failed, %s host suites + core, %s QEMU scenarios\n' \
  "$PASSED" "$FAILED" "${#HOST_TESTS[@]}" "${#QEMU_TESTS[@]}"
if [ -n "${NORTHSTAR_NATIVE_LOG_DIR:-}" ] && [ "$OWN_LOG_DIR" = 0 ]; then
  printf 'Scenario logs: %s\n' "$LOG_DIR"
fi
test "$FAILED" -eq 0
