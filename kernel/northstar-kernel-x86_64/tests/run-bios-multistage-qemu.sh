#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-bios-multistage.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
for tool in "$QEMU" timeout python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required BIOS multistage test tool not found: $tool" >&2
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
BUILD="$BUILD_DIR/large-build"
if ! NORTHSTAR_BIOS_LARGE_KERNEL_TEST=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD" \
  sh "$ROOT/build.sh" >"$BUILD_DIR/build.log" 2>&1; then
  cat "$BUILD_DIR/build.log" >&2
  exit 1
fi
cat "$BUILD_DIR/build.log"
python3 - "$QEMU" "$BUILD" "$BUILD_DIR" <<'PY'
import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

qemu, build_s, work_s = sys.argv[1:]
build = Path(build_s)
work = Path(work_s)
floppy = build / "northstar-kernel.img"
disk = build / "northstar-fat16-root.img"
log = (work / "build.log").read_bytes()
match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
size_match = re.search(rb"Kernel payload bytes: (\d+);", log)
if not match or not size_match:
    raise SystemExit("large-kernel build did not report payload sectors and bytes")
payload_sectors, kernel_sectors, staged_user_sectors = map(int, match.groups())
kernel_bytes = int(size_match.group(1))
if kernel_sectors <= 120 or payload_sectors != kernel_sectors or staged_user_sectors != 0:
    raise SystemExit(
        f"test kernel did not exceed the 120-sector BIOS payload cap: "
        f"payload={payload_sectors}, kernel={kernel_sectors}, user={staged_user_sectors}"
    )
if not floppy.exists() or floppy.stat().st_size != 2880 * 512:
    raise SystemExit("large-kernel floppy image does not have 1.44 MiB geometry")
if not disk.exists() or disk.stat().st_size != 32768 * 512:
    raise SystemExit("default FAT16 root image has unexpected geometry")

serial = work / "large.serial"
qmp_path = work / "qmp.sock"
debugcon = work / "large.debugcon"
proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-debugcon", f"file:{debugcon}",
     "-global", "isa-debugcon.iobase=0xe9",
     "-qmp", f"unix:{qmp_path},server=on,wait=off", "-monitor", "none",
     "-display", "none", "-no-reboot", "-no-shutdown"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
qmp_socket = None
qmp_file = None
qmp_id = 0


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


def connect_qmp(timeout=30):
    global qmp_socket, qmp_file
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited before QMP became ready: {proc.returncode}")
        try:
            qmp_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp_socket.settimeout(2)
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


def serial_bytes():
    try:
        return serial.read_bytes() if serial.exists() else b""
    except OSError:
        return b""


def wait_for(marker, start=0, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        output = serial_bytes()
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker), output
        if proc.poll() is not None:
            raise RuntimeError(
                f"QEMU exited unexpectedly with status {proc.returncode}; tail={output[-2500:]!r}"
            )
        time.sleep(0.03)
    raise TimeoutError(f"timed out waiting for {marker!r}; serial tail={serial_bytes()[-3000:]!r}")


def key_event(qcode, down):
    return {"type": "key", "data": {"key": {"type": "qcode", "data": qcode}, "down": down}}


def send_key(qcode):
    qmp("input-send-event", {"events": [key_event(qcode, True), key_event(qcode, False)]})
    time.sleep(0.003)


def send_text(text):
    for char in text:
        if char == "\n":
            send_key("ret")
        elif char == " ":
            send_key("spc")
        elif char.isupper():
            code = char.lower()
            qmp("input-send-event", {"events": [
                key_event("shift", True), key_event(code, True),
                key_event(code, False), key_event("shift", False)]})
            time.sleep(0.003)
        else:
            send_key({".": "dot", "/": "slash"}.get(char, char))


try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_BIOS_LARGE_KERNEL_PROBE_OK bytes=8192 first=0xa5 last=0xa5")
    cursor, _ = wait_for(b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service", cursor)
    cursor, _ = wait_for(b"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF", cursor)
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=128", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    send_text("list\n")
    cursor, listing = wait_for(b"README.TXT", cursor)
    if b"INIT.ELF" not in listing[:cursor] or b"CHILD.ELF" not in listing[:cursor]:
        raise RuntimeError(f"FAT16 root listing omitted expected entries: {listing[-2000:]!r}")
    cursor, _ = wait_for(b"northstar# ", cursor)
    send_text("run CHILD.ELF\n")
    cursor, _ = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, transcript = wait_for(b"northstar# ", cursor, 30)
    required = [
        b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
        b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service",
        b"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF",
        b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root",
        b"NORTHSTAR_PROCESS_SPAWNED task=4 parent=2 source=fat16_root",
        b"NORTHSTAR_PROCESS_REAPED task=4 parent=2 state=exited status=23",
        b"INIT.ELF", b"CHILD.ELF", b"README.TXT",
        b"CHILD: disk ELF ran under CPL3; returning to shell.",
        b"child exit code: 23",
    ]
    missing = [marker for marker in required if marker not in transcript]
    if missing:
        raise RuntimeError(f"large-kernel QEMU run omitted evidence: {missing!r}")
    if b"NORTHSTAR_BOOT_FAIL" in debugcon.read_bytes():
        raise RuntimeError("successful large-kernel boot emitted a BIOS failure marker")
    print(
        f"QEMU BIOS multistage success: kernel={kernel_bytes} bytes, "
        f"payload={payload_sectors} sectors (>120), stage2=4 sectors"
    )
    print("OS_ROOT VGA/PS2 boot, FAT16 INIT.ELF, list, CHILD.ELF CPL3 execution, exit/reap and prompt return passed")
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


def expect_boot_rejection(image_path, label):
    debug_path = work / f"{label}.debugcon"
    process = subprocess.Popen(
        [qemu, "-machine", "pc,accel=tcg", "-m", "64M",
         "-drive", f"file={image_path},format=raw,if=floppy", "-boot", "order=a",
         "-serial", "none", "-debugcon", f"file:{debug_path}",
         "-global", "isa-debugcon.iobase=0xe9", "-monitor", "none",
         "-display", "none", "-no-reboot", "-no-shutdown"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 8
    try:
        while time.monotonic() < deadline:
            evidence = debug_path.read_bytes() if debug_path.exists() else b""
            if b"NORTHSTAR_BOOT_FAIL" in evidence:
                break
            if process.poll() is not None:
                break
            time.sleep(0.05)
        else:
            evidence = b""
        if b"NORTHSTAR_BOOT_FAIL" not in evidence:
            raise RuntimeError(f"{label} BIOS test did not fail closed with an explicit boot error")
        if not any(marker in evidence for marker in (b"stage2_bios_read", b"payload_crc", b"invalid_size")):
            raise RuntimeError(f"{label} boot error lacks a recognized reason: {evidence!r}")
        print(f"QEMU BIOS {label}: fail-closed error reported: {evidence.decode('ascii', errors='replace').strip()}")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)


original = floppy.read_bytes()
kernel_lba = 5
kernel_offset = kernel_lba * 512
corrupt = bytearray(original)
corrupt[kernel_offset + kernel_bytes - 1] ^= 0x01
corrupt_path = work / "corrupt.img"
corrupt_path.write_bytes(corrupt)
expect_boot_rejection(corrupt_path, "corrupt-payload")

# Truncate the raw floppy inside the kernel payload. BIOSes that zero-fill
# beyond EOF are caught by CRC; BIOSes that report an I/O error use the same
# explicit fail-closed path after bounded sector retries.
truncate_after_sector = kernel_lba + min(100, kernel_sectors - 1)
truncated_path = work / "truncated.img"
truncated_path.write_bytes(original[:truncate_after_sector * 512])
expect_boot_rejection(truncated_path, "truncated-payload")
print("QEMU BIOS multi-stage large-kernel and negative-image tests passed")
PY
