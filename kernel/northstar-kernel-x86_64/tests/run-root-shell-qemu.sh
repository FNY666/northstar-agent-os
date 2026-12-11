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
  NORTHSTAR_SERIAL_SHELL NORTHSTAR_SERIAL_SHELL_TEST NORTHSTAR_SERIAL_CONSOLE || true
DEFAULT_BUILD="$BUILD_DIR/default-build"
if ! NORTHSTAR_KERNEL_BUILD_DIR="$DEFAULT_BUILD" sh "$ROOT/build.sh" >"$BUILD_DIR/default-build.log" 2>&1; then
  cat "$BUILD_DIR/default-build.log" >&2
  exit 1
fi
cat "$BUILD_DIR/default-build.log"
python3 - "$ROOT/run-qemu.sh" "$QEMU" "$BUILD_DIR" <<'PY'
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

runner, qemu, build_dir_s = sys.argv[1:]
build_dir = Path(build_dir_s)
default_build = build_dir / "default-build"
floppy = default_build / "northstar-kernel.img"
disk = default_build / "northstar-fat16-root.img"
serial = build_dir / "default.serial"
qmp_path = build_dir / "qmp.sock"

sector_match = re.search(
    rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)",
    (build_dir / "default-build.log").read_bytes(),
)
if not sector_match:
    raise SystemExit("default build did not report BIOS payload sectors")
payload_sectors, kernel_sectors, staged_user_sectors = map(int, sector_match.groups())
if not 1 <= payload_sectors <= 896:
    raise SystemExit(f"BIOS payload exceeds the 0x10000..0x80000 load window: {payload_sectors}")
if not re.search(rb"BIOS multistage layout: stage2=4 sectors \(LBA 1\), kernel_lba=5, crc32=0x[0-9a-f]{8}", (build_dir / "default-build.log").read_bytes()):
    raise SystemExit("default build did not use the four-sector CRC-checked BIOS stage 2")
if staged_user_sectors != 0:
    raise SystemExit(f"FAT16 boot redundantly staged {staged_user_sectors} user ELF sectors")
if disk.stat().st_size != 32768 * 512:
    raise SystemExit("default FAT16 disk image has unexpected geometry or size")

proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
     "-monitor", "none", "-display", "none", "-no-reboot", "-no-shutdown"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
qmp_socket = None
qmp_file = None
qmp_id = 0

def connect_qmp(timeout=30):
    global qmp_socket, qmp_file
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited before QMP became ready: {proc.returncode}")
        try:
            qmp_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp_socket.connect(str(qmp_path))
            qmp_file = qmp_socket.makefile("rwb", buffering=0)
            greeting = json.loads(qmp_file.readline())
            if "QMP" not in greeting:
                raise RuntimeError(f"invalid QMP greeting: {greeting!r}")
            qmp("qmp_capabilities")
            return
        except (OSError, json.JSONDecodeError) as exc:
            last_error = exc
            if qmp_file:
                qmp_file.close()
                qmp_file = None
            if qmp_socket:
                qmp_socket.close()
                qmp_socket = None
            time.sleep(0.05)
    raise TimeoutError(f"QMP socket not ready: {last_error}")

def qmp(execute, arguments=None):
    global qmp_id
    qmp_id += 1
    request = {"execute": execute, "id": qmp_id}
    if arguments is not None:
        request["arguments"] = arguments
    qmp_file.write((json.dumps(request) + "\r\n").encode())
    while True:
        line = qmp_file.readline()
        if not line:
            raise RuntimeError("QMP connection closed")
        response = json.loads(line)
        if response.get("id") != qmp_id:
            continue
        if "error" in response:
            raise RuntimeError(f"QMP {execute} failed: {response['error']!r}")
        return response.get("return")

def input_event(qcode, down):
    return {"type": "key", "data": {
        "key": {"type": "qcode", "data": qcode}, "down": down}}

def send_key(qcode):
    qmp("input-send-event", {"events": [input_event(qcode, True), input_event(qcode, False)]})
    time.sleep(0.003)

def send_char(char):
    if char == "\n":
        send_key("ret")
    elif char == "\b":
        send_key("backspace")
    elif char == " ":
        send_key("spc")
    elif char.isupper():
        qmp("input-send-event", {"events": [
            input_event("shift", True), input_event(char.lower(), True),
            input_event(char.lower(), False), input_event("shift", False)]})
        time.sleep(0.003)
    else:
        send_key({".": "dot", "/": "slash"}.get(char, char))

def type_text(text):
    for char in text:
        send_char(char)

def read_serial():
    try:
        return serial.read_bytes() if serial.exists() else b""
    except OSError:
        return b""

def wait_for(marker, start=0, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        output = read_serial()
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker), output
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited unexpectedly with status {proc.returncode}; tail={output[-2000:]!r}")
        time.sleep(0.03)
    raise TimeoutError(f"timed out waiting for {marker!r}; serial tail={read_serial()[-3000:]!r}")

try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=128", seconds=45)
    cursor, _ = wait_for(b"northstar# ", cursor, 45)

    # Exercise make/break decoding and backspace through the real PS/2 IRQ path.
    type_text("helx")
    send_char("\b")
    type_text("p\n")
    cursor, _ = wait_for(b"Commands: help, list, run NAME.ELF", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("list\n")
    cursor, listing_output = wait_for(b"README.TXT", cursor)
    listing = listing_output[:cursor]
    for name in (b"INIT.ELF", b"CHILD.ELF", b"README.TXT"):
        if name not in listing:
            raise RuntimeError(f"default FAT16 root listing omitted {name!r}: {listing[-3000:]!r}")
    cursor, _ = wait_for(b"northstar# ", cursor)

    # Exercise the independent 128-byte line-editing limit using real key events.
    type_text("x" * 140 + "\n")
    cursor, _ = wait_for(b"error: input line too long", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("run ../CHILD.ELF\n")
    cursor, _ = wait_for(b"error: launch rejected", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("run CHILD.ELF\n")
    cursor, child_output = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, child_output = wait_for(b"child exit code: 23", cursor, 30)
    cursor, final_output = wait_for(b"northstar# ", cursor, 30)
    transcript = final_output

    required = [
        b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
        b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service",
        b"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF",
        b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root",
        b"NORTHSTAR_CPL3_ENTER task=2 cpl=3",
        b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=128",
        b"NORTHSTAR_KEYBOARD_INPUT_SOURCE irq1=1 queue=bounded",
        b"NORTHSTAR_PROCESS_SPAWNED task=4 parent=2 source=fat16_root",
        b"NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=4",
        b"NORTHSTAR_PROCESS_REAPED task=4 parent=2 state=exited status=23",
        b"Commands: help, list, run NAME.ELF",
        b"INIT.ELF", b"CHILD.ELF", b"README.TXT",
        b"error: input line too long", b"error: launch rejected",
        b"child exit code: 23",
    ]
    missing = [marker for marker in required if marker not in transcript]
    if missing:
        raise RuntimeError("missing QEMU keyboard/shell evidence: " + repr(missing))
    if b"NORTHSTAR_KERNEL_FAIL" in transcript or b"NORTHSTAR_KERNEL_PANIC" in transcript:
        raise RuntimeError("kernel invariant failure appeared in serial output")

    # Read the actual VGA text buffer through QEMU's physical-memory monitor.
    vga_path = build_dir / "vga-text.bin"
    response = qmp("human-monitor-command", {
        "command-line": f'pmemsave 0xb8000 4000 "{vga_path}"'})
    if not vga_path.exists() or vga_path.stat().st_size != 4000:
        raise RuntimeError(f"QEMU could not save VGA text memory: {response!r}")
    vga = vga_path.read_bytes()[::2]
    for marker in (b"CHILD: disk ELF ran under CPL3", b"child exit code: 23", b"northstar# "):
        if marker not in vga:
            raise RuntimeError(f"VGA text buffer omitted {marker!r}: {vga!r}")

    print("QEMU QMP keyboard: make/break, backspace, help, FAT16 list, path rejection, long-line recovery, child ELF exit/reap and prompt return passed")
    print("VGA text buffer: shell/child output verified from 0xb8000 physical memory")
    print("Keyboard queue overflow policy: saturated FIFO/drop-new behavior and editor recovery covered by host unit tests")
    print(f"BIOS payload: {payload_sectors} sectors (kernel={kernel_sectors}, FAT16 INIT ELF staging=0, stage2=4); FAT16 image={disk.stat().st_size} bytes")
finally:
    if qmp_file:
        qmp_file.close()
    if qmp_socket:
        qmp_socket.close()
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    if proc.stderr:
        stderr = proc.stderr.read()
        if proc.returncode not in (0, -15, 143) and stderr:
            sys.stderr.write(stderr.decode("utf-8", errors="replace"))

# The default kernel must fail closed and name the failure when its root disk is absent.
missing_serial = build_dir / "missing-disk.serial"
missing = subprocess.run(
    ["timeout", "15s", qemu,
     "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy", "-boot", "order=a",
     "-serial", f"file:{missing_serial}", "-monitor", "none", "-display", "none",
     "-no-reboot", "-no-shutdown", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"],
    check=False,
)
missing_output = missing_serial.read_bytes() if missing_serial.exists() else b""
if missing.returncode != 39 or b"NORTHSTAR_FAT16_REJECTED reason=DeviceRead" not in missing_output:
    raise SystemExit(
        "missing-disk default boot did not fail closed with DeviceRead; "
        f"status={missing.returncode}\n{missing_output.decode('ascii', errors='replace')}"
    )
if b"northstar# " in missing_output:
    raise SystemExit("shell prompt appeared despite an unavailable root disk")
print("Default missing-disk boot: explicit DeviceRead rejection and fail-closed exit passed")

# The legacy floppy scheduler/IPC test must remain compatible.
compat_env = os.environ.copy()
compat_env["NORTHSTAR_COMPAT_BUILD"] = "1"
compat_env["NORTHSTAR_KERNEL_BUILD_DIR"] = str(build_dir / "compat-build")
compat_env["QEMU"] = qemu
compat = subprocess.run(
    ["sh", runner], env=compat_env, stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT, timeout=120, check=False,
)
if compat.returncode != 0 or b"QEMU legacy CPL3/trap/scheduler/blocking-IPC compatibility smoke test passed" not in compat.stdout:
    raise SystemExit(
        "legacy compatibility smoke test failed; "
        f"status={compat.returncode}\n{compat.stdout.decode('ascii', errors='replace')}"
    )
print("NORTHSTAR_COMPAT_BUILD=1: legacy floppy scheduler/IPC smoke test passed")
PY

NORTHSTAR_SERIAL_SHELL=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/serial-shell-build" \
  QEMU="$QEMU" python3 - "$ROOT/run-qemu.sh" "$QEMU" <<'PY'
import os
import pty
import select
import subprocess
import sys
import time
import tty

runner, qemu = sys.argv[1:]
env = os.environ.copy()
master, slave = pty.openpty()
tty.setraw(slave)
proc = subprocess.Popen(
    ["sh", runner], stdin=slave, stdout=slave, stderr=slave, env=env,
    close_fds=True, start_new_session=True,
)
os.close(slave)
output = bytearray()

def wait_for(marker, start=0, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker)
        if proc.poll() is not None:
            raise RuntimeError(f"serial shell launcher exited with {proc.returncode}")
        readable, _, _ = select.select([master], [], [], 0.2)
        if readable:
            chunk = os.read(master, 4096)
            if not chunk:
                raise RuntimeError("serial shell terminal closed")
            output.extend(chunk)
    raise TimeoutError(f"timed out waiting for {marker!r}; output tail={bytes(output[-2000:])!r}")

def send(data):
    os.write(master, data)

try:
    cursor = wait_for(b"northstar# ", seconds=120)
    send(b"helx\x7fp\r")
    cursor = wait_for(b"Commands: help, list, run NAME.ELF", cursor)
    cursor = wait_for(b"northstar# ", cursor)
    send(b"list\r")
    cursor = wait_for(b"README.TXT", cursor)
    listing = bytes(output[:cursor])
    if b"INIT.ELF" not in listing or b"CHILD.ELF" not in listing:
        raise RuntimeError("serial shell FAT16 listing omitted expected files")
    cursor = wait_for(b"northstar# ", cursor)
    send(b"run CHILD.ELF\r")
    cursor = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor)
    cursor = wait_for(b"child exit code: 23", cursor)
    wait_for(b"northstar# ", cursor)
    print("NORTHSTAR_SERIAL_SHELL=1: serial keyboard input, help/list, FAT16 child execution and prompt return passed")
except Exception:
    print("Serial shell transcript before failure:", repr(bytes(output[-4000:])), file=sys.stderr)
    raise
finally:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
    os.close(master)
PY
