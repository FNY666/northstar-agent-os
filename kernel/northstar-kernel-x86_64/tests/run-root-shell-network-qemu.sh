#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-root-shell-network.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
for tool in "$QEMU" python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required root-shell network test tool not found: $tool" >&2
    exit 1
  }
done
unset NORTHSTAR_USER_ELF NORTHSTAR_COMPAT_BUILD NORTHSTAR_FAT16_BOOT \
  NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST NORTHSTAR_IDLE_TASK_TEST \
  NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO \
  NORTHSTAR_KERNEL_EXCEPTION_TEST NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST NORTHSTAR_FAT16_TEST \
  NORTHSTAR_FAT16_USER_ABI_TEST NORTHSTAR_FAT16_PROCESS_TEST \
  NORTHSTAR_SERIAL_SHELL NORTHSTAR_SERIAL_SHELL_TEST NORTHSTAR_SERIAL_CONSOLE \
  NORTHSTAR_E1000_TEST NORTHSTAR_E1000_TEST_SCENARIO \
  NORTHSTAR_TCP_USER_API_TEST || true
if ! NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" sh "$ROOT/build.sh" >"$BUILD_DIR/default-build.log" 2>&1; then
  cat "$BUILD_DIR/default-build.log" >&2
  exit 1
fi
cat "$BUILD_DIR/default-build.log"
python3 - "$ROOT/tests/root_shell_network_qemu.py" "$QEMU" "$BUILD_DIR" <<'PY'
import re
import subprocess
import sys
from pathlib import Path
script, qemu, build_dir_s = sys.argv[1:]
build_dir = Path(build_dir_s)
log = (build_dir / "default-build.log").read_bytes()
match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
if not match:
    raise SystemExit("default build did not report BIOS payload sectors")
payload, kernel, staged_user = map(int, match.groups())
if not 1 <= payload <= 896:
    raise SystemExit(f"BIOS payload exceeds the 0x0e000..0x7e000 load window: {payload}")
if staged_user != 0:
    raise SystemExit(f"FAT16 boot redundantly staged {staged_user} user ELF sectors")
if not re.search(rb"BIOS multistage layout: stage2=4 sectors \(LBA 1\), kernel_lba=5, crc32=0x[0-9a-f]{8}", log):
    raise SystemExit("default build did not use the four-sector CRC-checked BIOS stage 2")
print(f"Verified BIOS load window: {payload} sectors (kernel={kernel}, user_elf={staged_user})")
subprocess.run([sys.executable, script, qemu, str(build_dir)], check=True)
PY
python3 "$ROOT/tests/root_shell_routing_qemu.py" "$QEMU" "$BUILD_DIR"
python3 "$ROOT/tests/tcp_qemu_peer.py" "$QEMU" "$BUILD_DIR"
python3 "$ROOT/tests/tcp_two_guest_qemu.py" "$QEMU" "$BUILD_DIR"
python3 "$ROOT/tests/tcp_three_guest_qemu.py" "$QEMU" "$BUILD_DIR"
python3 "$ROOT/tests/tcp_user_api_qemu.py" "$QEMU" "$BUILD_DIR"
python3 "$ROOT/tests/tcp_streaming_receive_qemu.py" "$QEMU" "$BUILD_DIR"
python3 "$ROOT/tests/tcp_real_window_persist_qemu.py" "$QEMU" "$BUILD_DIR"
python3 "$ROOT/tests/tcp_user_server_qemu.py" "$QEMU" "$BUILD_DIR"
