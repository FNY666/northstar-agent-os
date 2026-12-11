#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-root-shell.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
for tool in "$QEMU" timeout python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required default-root-shell test tool not found: $tool" >&2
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
  NORTHSTAR_SERIAL_SHELL NORTHSTAR_SERIAL_SHELL_TEST || true
python3 - "$ROOT/run-qemu.sh" "$QEMU" "$BUILD_DIR" <<'PY'
import os
import pty
import re
import select
import subprocess
import sys
import time
import tty
from pathlib import Path

runner, qemu, build_dir = sys.argv[1:]
build_dir = Path(build_dir)
env = os.environ.copy()
env["NORTHSTAR_KERNEL_BUILD_DIR"] = str(build_dir / "default-build")
env["QEMU"] = qemu
master, slave = pty.openpty()
tty.setraw(slave)
process = subprocess.Popen(
    ["sh", runner], stdin=slave, stdout=slave, stderr=slave, env=env,
    close_fds=True, start_new_session=True,
)
os.close(slave)
output = bytearray()

def wait_for(marker, start=0, seconds=45):
    end = time.monotonic() + seconds
    while True:
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker)
        if process.poll() is not None:
            raise RuntimeError(f"default QEMU launcher exited early with {process.returncode}")
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"timed out waiting for {marker!r}; output tail={bytes(output[-1200:])!r}")
        readable, _, _ = select.select([master], [], [], min(0.2, remaining))
        if not readable:
            continue
        try:
            chunk = os.read(master, 4096)
        except OSError:
            chunk = b""
        if not chunk:
            raise RuntimeError("default launcher terminal closed")
        output.extend(chunk)


def send(data):
    os.write(master, data)

try:
    prompt_end = wait_for(b"northstar# ", seconds=120)
    send(b"helx\x7fp\r\n")
    end = wait_for(b"Commands: help, list, run NAME.ELF", prompt_end)
    prompt_end = wait_for(b"northstar# ", end)

    send(b"list\r")
    end = wait_for(b"README.TXT", prompt_end)
    listing = bytes(output[prompt_end:end])
    if b"INIT.ELF" not in listing or b"CHILD.ELF" not in listing:
        raise RuntimeError(f"default FAT16 root listing omitted files: {listing!r}")
    prompt_end = wait_for(b"northstar# ", end)

    send(b"X" * 140 + b"\r")
    end = wait_for(b"error: input line too long", prompt_end)
    prompt_end = wait_for(b"northstar# ", end)

    send(b"run ../CHILD.ELF\r")
    end = wait_for(b"error: launch rejected", prompt_end)
    prompt_end = wait_for(b"northstar# ", end)

    send(b"run CHILD.ELF\r")
    child_end = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", prompt_end)
    status_end = wait_for(b"child exit code: 23", child_end)
    wait_for(b"northstar# ", status_end)

    transcript = bytes(output)
    required = [
        b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
        b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service",
        b"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF",
        b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root",
        b"NORTHSTAR_CPL3_ENTER task=2 cpl=3",
        b"NORTHSTAR_PROCESS_SPAWNED task=4 parent=2 source=fat16_root",
        b"principal=OS_ROOT",
        b"NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=4",
        b"NORTHSTAR_PROCESS_REAPED task=4 parent=2 state=exited status=23",
        b"Commands: help, list, run NAME.ELF",
        b"INIT.ELF",
        b"CHILD.ELF",
        b"error: input line too long",
        b"error: launch rejected",
        b"child exit code: 23",
    ]
    missing = [marker for marker in required if marker not in transcript]
    if missing:
        raise RuntimeError("missing default QEMU evidence: " + repr(missing))
    if b"NORTHSTAR_KERNEL_FAIL" in transcript or b"NORTHSTAR_KERNEL_PANIC" in transcript:
        raise RuntimeError("kernel invariant failure appeared in serial output")
    sector_match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", transcript)
    if not sector_match:
        raise RuntimeError("build did not report BIOS payload sectors")
    payload_sectors = int(sector_match.group(1))
    if not 1 <= payload_sectors <= 120:
        raise RuntimeError(f"BIOS payload exceeds 120-sector cap: {payload_sectors}")
    default_disk = build_dir / "default-build" / "northstar-fat16-root.img"
    if default_disk.stat().st_size != 32768 * 512:
        raise RuntimeError("default FAT16 disk image has unexpected geometry or size")
    print("Default QEMU launcher: OS_ROOT identity, default FAT16 boot, help/list/editing, input/path rejection, disk child ELF execution, wait/reap and return-to-prompt passed")
    print(f"BIOS payload sectors: {payload_sectors}/120; default FAT16 image: {default_disk.stat().st_size} bytes")
except Exception:
    print("Default launcher transcript before failure:", file=sys.stderr)
    print(repr(bytes(output[-4000:])), file=sys.stderr)
    raise
finally:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
    os.close(master)

# The default kernel must fail closed and print a concrete reason if its root disk is absent.
default_build = build_dir / "default-build"
floppy = default_build / "northstar-kernel.img"
serial = build_dir / "missing-disk.serial"
missing = subprocess.run(
    ["timeout", "15s", qemu,
     "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy", "-boot", "order=a",
     "-serial", f"file:{serial}", "-monitor", "none", "-display", "none",
     "-no-reboot", "-no-shutdown",
     "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"],
    check=False,
)
missing_output = serial.read_bytes() if serial.exists() else b""
if missing.returncode != 39 or b"NORTHSTAR_FAT16_REJECTED reason=DeviceRead" not in missing_output:
    raise SystemExit(
        "missing-disk default boot did not fail closed with DeviceRead; "
        f"status={missing.returncode}\n{missing_output.decode('ascii', errors='replace')}"
    )
if b"northstar# " in missing_output:
    raise SystemExit("shell prompt appeared despite an unavailable root disk")
print("Default missing-disk boot: explicit DeviceRead rejection and fail-closed exit passed")

# Explicit compatibility mode must still run the previous floppy-based smoke test.
compat_env = os.environ.copy()
compat_env["NORTHSTAR_COMPAT_BUILD"] = "1"
compat_env["NORTHSTAR_KERNEL_BUILD_DIR"] = str(build_dir / "compat-build")
compat_env["QEMU"] = qemu
compat = subprocess.run(
    ["sh", runner], env=compat_env, stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT, timeout=120, check=False,
)
compat_output = compat.stdout
if compat.returncode != 0 or b"QEMU legacy CPL3/trap/scheduler/blocking-IPC compatibility smoke test passed" not in compat_output:
    raise SystemExit(
        "compatibility smoke test failed; "
        f"status={compat.returncode}\n{compat_output.decode('ascii', errors='replace')}"
    )
print("NORTHSTAR_COMPAT_BUILD=1: legacy floppy scheduler/IPC smoke test passed")
PY
