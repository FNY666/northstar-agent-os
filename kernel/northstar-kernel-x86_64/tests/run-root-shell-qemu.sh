#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-root-shell.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
export QEMU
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

# Build an isolated copy with every free data cluster marked bad so the shell
# can exercise the real CPL3 disk-full path without touching the normal image.
full_disk = build_dir / "northstar-fat16-full.img"
full_image = bytearray(disk.read_bytes())
bytes_per_sector = int.from_bytes(full_image[11:13], "little")
sectors_per_cluster = full_image[13]
reserved_sectors = int.from_bytes(full_image[14:16], "little")
fat_count = full_image[16]
root_entries = int.from_bytes(full_image[17:19], "little")
total_sectors = int.from_bytes(full_image[19:21], "little") or int.from_bytes(full_image[32:36], "little")
sectors_per_fat = int.from_bytes(full_image[22:24], "little")
if bytes_per_sector != 512 or not sectors_per_cluster or not fat_count or not sectors_per_fat:
    raise SystemExit("cannot construct full-disk test image from unexpected FAT16 geometry")
root_sectors = (root_entries * 32 + bytes_per_sector - 1) // bytes_per_sector
data_start = reserved_sectors + fat_count * sectors_per_fat + root_sectors
cluster_count = (total_sectors - data_start) // sectors_per_cluster
free_clusters = 0
for fat_index in range(fat_count):
    fat_offset = (reserved_sectors + fat_index * sectors_per_fat) * bytes_per_sector
    for cluster in range(2, cluster_count + 2):
        entry_offset = fat_offset + cluster * 2
        if full_image[entry_offset:entry_offset + 2] == b"\0\0":
            full_image[entry_offset:entry_offset + 2] = b"\xf7\xff"
            free_clusters += fat_index == 0
full_disk.write_bytes(full_image)
if free_clusters == 0:
    raise SystemExit("full-disk fixture did not find any free FAT16 clusters to exhaust")

proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
     "-monitor", "none", "-display", "none"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
boot_started = time.monotonic()
qmp_socket = None
qmp_id = 0

def qmp_read_json(deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 10
    data = bytearray()
    while not data.endswith(b"\r\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("QMP message deadline exceeded")
        qmp_socket.settimeout(min(remaining, 5))
        chunk = qmp_socket.recv(4096)
        if not chunk:
            raise RuntimeError("QMP connection closed while reading a complete CRLF message")
        data.extend(chunk)
        if len(data) > 1024 * 1024:
            raise RuntimeError("QMP message exceeded the bounded test buffer")
    return json.loads(data)

def connect_qmp(timeout=30):
    global qmp_socket
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited before QMP became ready: {proc.returncode}")
        try:
            qmp_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp_socket.settimeout(1)
            qmp_socket.connect(str(qmp_path))
            # Raw sockets: never buffer/read ahead beyond CRLF.
            greeting = qmp_read_json(deadline)
            if "QMP" not in greeting:
                raise RuntimeError(f"invalid QMP greeting: {greeting!r}")
            qmp("qmp_capabilities", deadline=deadline)
            return
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            last_error = exc
            if qmp_socket:
                qmp_socket.close()
                qmp_socket = None
            if qmp_socket:
                qmp_socket.close()
                qmp_socket = None
            time.sleep(0.05)
        except (OSError, json.JSONDecodeError) as exc:
            if qmp_socket:
                qmp_socket.close()
                qmp_socket = None
            if qmp_socket:
                qmp_socket.close()
                qmp_socket = None
            raise RuntimeError("QMP handshake failed; refusing to retry a half-negotiated session") from exc
    raise TimeoutError(f"QMP socket not ready: {last_error}")

def qmp(execute, arguments=None, deadline=None):
    global qmp_id
    qmp_id += 1
    request = {"execute": execute, "id": qmp_id}
    if arguments is not None:
        request["arguments"] = arguments
    qmp_socket.sendall((json.dumps(request) + "\r\n").encode())
    while True:
        response = qmp_read_json(deadline)
        if response.get("id") != qmp_id:
            if "event" in response:
                continue  # Events are allowed only after capabilities negotiation.
            raise RuntimeError(f"unexpected QMP message for request {qmp_id}: {response!r}")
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

benchmark_samples = []
benchmark_path = os.environ.get("NORTHSTAR_BENCHMARK_OUTPUT")

def begin_phase(name):
    return (name, time.monotonic())

def record_phase(phase):
    name, started = phase
    benchmark_samples.append({"phase": name, "seconds": time.monotonic() - started})

def record_boot():
    benchmark_samples.append({"phase": "root_shell_ready_after_qemu_launch", "seconds": time.monotonic() - boot_started})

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
    record_boot()
    shell_phase = begin_phase("shell_write_validation")

    # Exercise make/break decoding and backspace through the real PS/2 IRQ path.
    type_text("helx")
    send_char("\b")
    type_text("p\n")
    cursor, _ = wait_for(b"Commands: help, list, cat FILE.TXT, write FILE.TXT TEXT, run NAME.ELF", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("list\n")
    cursor, listing_output = wait_for(b"README.TXT", cursor)
    listing = listing_output[:cursor]
    for name in (b"INIT.ELF", b"CHILD.ELF", b"README.TXT"):
        if name not in listing:
            raise RuntimeError(f"default FAT16 root listing omitted {name!r}: {listing[-3000:]!r}")
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("cat README.TXT\n")
    cursor, _ = wait_for(b"Northstar OS_ROOT FAT16 volume.\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    persistence_text = "this file survives a cold reboot"
    type_text(f"write PERSIST1.TXT {persistence_text}\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat PERSIST1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(persistence_text.encode() + b"\r\n", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("write PERSIST1.TXT overwrite attempt\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: file already exists; it was not changed", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat PERSIST1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(persistence_text.encode() + b"\r\n", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("write BAD/NAME.TXT invalid\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: invalid FAT16 8.3 filename", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat MISSING.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: file not found", line_end)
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
        b"Commands: help, list, cat FILE.TXT, write FILE.TXT TEXT, run NAME.ELF",
        b"INIT.ELF", b"CHILD.ELF", b"README.TXT",
        b"file created and text written", persistence_text.encode(),
        b"error: file already exists; it was not changed",
        b"error: invalid FAT16 8.3 filename", b"error: file not found",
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

    record_phase(shell_phase)
    print("QEMU QMP PS/2 keyboard: help/list/cat/write, 8.3 validation, no-overwrite, long-line recovery, child ELF exit/reap and prompt return passed")
    print("VGA text buffer: shell/child output verified from 0xb8000 physical memory")
    print("Keyboard queue overflow policy: saturated FIFO/drop-new behavior and editor recovery covered by host unit tests")
    print(f"BIOS payload: {payload_sectors} sectors (kernel={kernel_sectors}, FAT16 INIT ELF staging=0, stage2=4); FAT16 image={disk.stat().st_size} bytes")
finally:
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

# Cold-start a fresh QEMU process against the same IDE image to verify persistence.
serial = build_dir / "cold-reboot.serial"
qmp_path = build_dir / "cold-reboot-qmp.sock"
qmp_socket = None
qmp_id = 0
proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
     "-monitor", "none", "-display", "none"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
boot_started = time.monotonic()
try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=128", seconds=60)
    cursor, _ = wait_for(b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1", cursor, 45)
    cursor, _ = wait_for(b"northstar# ", cursor, 45)
    record_boot()
    cold_phase = begin_phase("cold_persistent_readback")
    type_text("cat PERSIST1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, reboot_output = wait_for(persistence_text.encode() + b"\r\n", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    if b"NORTHSTAR_KERNEL_FAIL" in reboot_output or b"NORTHSTAR_KERNEL_PANIC" in reboot_output:
        raise RuntimeError("kernel failure appeared during the persistent-disk cold reboot")
    record_phase(cold_phase)
finally:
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
print("QEMU cold reboot with the same IDE FAT16 image: created text remained identical")

# Exercise the real no-free-cluster write path on the disposable full-volume copy.
serial = build_dir / "full-disk.serial"
qmp_path = build_dir / "full-disk-qmp.sock"
qmp_socket = None
qmp_id = 0
proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={full_disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
     "-monitor", "none", "-display", "none"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
boot_started = time.monotonic()
try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=128", seconds=45)
    cursor, _ = wait_for(b"northstar# ", cursor, 45)
    record_boot()
    full_disk_phase = begin_phase("disk_full_empty_readback")
    type_text("write FULLDISK.TXT payload\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: disk full; new file remains empty", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat FULLDISK.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    prompt_end, empty_output = wait_for(b"northstar# ", line_end)
    if b"payload" in empty_output[line_end:prompt_end]:
        raise RuntimeError("disk-full file unexpectedly contained the rejected payload")
    if b"NORTHSTAR_KERNEL_FAIL" in empty_output or b"NORTHSTAR_KERNEL_PANIC" in empty_output:
        raise RuntimeError("kernel failure appeared during the disk-full shell test")
    record_phase(full_disk_phase)
finally:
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

full_bytes = full_disk.read_bytes()
root_start = (reserved_sectors + fat_count * sectors_per_fat) * bytes_per_sector
root_end = root_start + root_entries * 32
root_entries_data = full_bytes[root_start:root_end]
full_name = b"FULLDISKTXT"
empty_entry = None
for offset in range(0, len(root_entries_data), 32):
    entry = root_entries_data[offset:offset + 32]
    if entry[:11] == full_name:
        empty_entry = entry
        break
if empty_entry is None or int.from_bytes(empty_entry[28:32], "little") != 0:
    raise SystemExit("disk-full operation did not leave its exclusively created file empty")
print("QEMU QMP PS/2 keyboard: full FAT16 volume rejected payload clearly; the created file remained empty")

# The default kernel must fail closed and name the failure when its root disk is absent.
missing_serial = build_dir / "missing-disk.serial"
missing = subprocess.run(
    ["timeout", "15s", qemu,
     "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy", "-boot", "order=a",
     "-serial", f"file:{missing_serial}", "-monitor", "none", "-display", "none",
 "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"],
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
if benchmark_path:
    output_path = Path(benchmark_path)
    if output_path.exists() or output_path.resolve().is_relative_to(build_dir.resolve()):
        raise RuntimeError("benchmark output must be a new path outside the disposable build directory")
    output_path.write_text(json.dumps({"schema": 1, "units": "seconds", "samples": benchmark_samples}, sort_keys=True) + "\n")
PY

NORTHSTAR_SERIAL_SHELL=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/serial-shell-build" \
  python3 - "$ROOT/run-qemu.sh" "$QEMU" <<'PY'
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
    cursor = wait_for(b"Commands: help, list, cat FILE.TXT, write FILE.TXT TEXT, run NAME.ELF", cursor)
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
    cursor = wait_for(b"northstar# ", cursor)

    audit_reaps = 1
    audit_full = False
    for _attempt in range(100):
        before = len(output)
        send(b"run CHILD.ELF\r")
        cursor = wait_for(b"northstar# ", cursor, seconds=15)
        cycle = bytes(output[before:cursor])
        if b"error: audit capacity full; child could not be reaped" in cycle:
            if os.environ.get("NORTHSTAR_WAIT_REAP_AUDIT_FULL_TEST") == "1":
                if b"NORTHSTAR_WAIT_REAP_AUDIT_FULL_ARMED count=255" not in cycle:
                    raise RuntimeError("wait/reap boundary test did not arm at audit count 255")
                if b"NORTHSTAR_WAIT_REAP_AUDIT_FULL_RETAINED audit=256 child_terminal=1 cr3_nonzero=1 owned_frames=" not in cycle:
                    raise RuntimeError("AuditFull did not preserve terminal child resources at count 256")
                if b"NORTHSTAR_KERNEL_FAIL" in cycle:
                    raise RuntimeError("wait/reap AuditFull caused a fatal kernel failure")
            if b"child exit code:" in cycle:
                raise RuntimeError("audit failure was also printed as a child exit code")
            audit_full = True
            break
        if b"child exit code: 23" not in cycle or b"NORTHSTAR_PROCESS_REAPED" not in cycle:
            raise RuntimeError(f"child wait failed without an explicit audit-capacity error: {cycle[-900:]!r}")
        audit_reaps += 1
    if not audit_full or not 1 <= audit_reaps < 100:
        raise RuntimeError(f"audit capacity behavior not reached/observed: successful reaps={audit_reaps}")
    print(f"Serial shell audit exhaustion: {audit_reaps} child reaps, then clear fail-closed error; no false exit status")
    print("NORTHSTAR_SERIAL_SHELL=1: serial input, help/list, child reaping and audit-capacity handling passed")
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
