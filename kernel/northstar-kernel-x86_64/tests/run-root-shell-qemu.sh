#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-root-shell.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM
for tool in "$QEMU" python3 as ld; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required root-shell test tool not found: $tool" >&2
    exit 1
  }
done
unset NORTHSTAR_ATA_PIO_TEST NORTHSTAR_TIMER_PREEMPTION_TEST NORTHSTAR_IDLE_TASK_TEST \
  NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO \
  NORTHSTAR_KERNEL_EXCEPTION_TEST NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST NORTHSTAR_FAT16_TEST \
  NORTHSTAR_FAT16_USER_ABI_TEST NORTHSTAR_FAT16_PROCESS_TEST NORTHSTAR_FAT16_BOOT \
  NORTHSTAR_SERIAL_SHELL NORTHSTAR_SERIAL_SHELL_TEST || true
child_obj="$BUILD_DIR/root-shell-child.o"
child_elf="$BUILD_DIR/CHILD.ELF"
as --64 "$ROOT/src/user_task_root_shell_child.S" -o "$child_obj"
ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none -o "$child_elf" "$child_obj"
NORTHSTAR_SERIAL_SHELL=1 \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"
floppy="$BUILD_DIR/build/northstar-kernel.img"
shell_elf="$BUILD_DIR/build/northstar-user-a.elf"
disk="$BUILD_DIR/fat16-primary-master.raw"
python3 - "$disk" "$shell_elf" "$child_elf" <<'PY'
from pathlib import Path
import math
import struct
import sys
image_path, init_path, child_path = map(Path, sys.argv[1:])
files = {
    b"INIT    ELF": init_path.read_bytes(),
    b"CHILD   ELF": child_path.read_bytes(),
    b"README  TXT": b"Root shell QEMU test volume.\r\n",
}
if not files[b"INIT    ELF"] or not files[b"CHILD   ELF"]:
    raise SystemExit("test ELFs must not be empty")
if len(files[b"INIT    ELF"]) > 120 * 512:
    raise SystemExit("root shell ELF exceeds the BIOS staging limit")
if len(files[b"CHILD   ELF"]) > 60 * 1024:
    raise SystemExit("child ELF exceeds the process loader limit")
SECTOR = 512
TOTAL_SECTORS = 32768
FAT_SECTORS = 128
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = 1 + 2 * FAT_SECTORS + ROOT_SECTORS
CLUSTER_COUNT = TOTAL_SECTORS - DATA_START
if not 4085 <= CLUSTER_COUNT <= 65524:
    raise SystemExit(f"test geometry is not FAT16: {CLUSTER_COUNT} clusters")
image = bytearray(TOTAL_SECTORS * SECTOR)
boot = memoryview(image)[:SECTOR]
boot[0:3] = b"\xeb\x3c\x90"
boot[3:11] = b"NORTHSTR"
struct.pack_into("<H", boot, 11, SECTOR)
boot[13] = 1
struct.pack_into("<H", boot, 14, 1)
boot[16] = 2
struct.pack_into("<H", boot, 17, ROOT_ENTRIES)
struct.pack_into("<H", boot, 19, 0)
boot[21] = 0xF8
struct.pack_into("<H", boot, 22, FAT_SECTORS)
struct.pack_into("<HH", boot, 24, 63, 16)
struct.pack_into("<I", boot, 28, 0)
struct.pack_into("<I", boot, 32, TOTAL_SECTORS)
boot[36] = 0x80
boot[38] = 0x29
struct.pack_into("<I", boot, 39, 0x4E535441)
boot[43:54] = b"NORTHSTAR  "
boot[54:62] = b"FAT16   "
boot[510:512] = b"\x55\xaa"
fat = bytearray(FAT_SECTORS * SECTOR)
def set_fat(cluster, value):
    struct.pack_into("<H", fat, cluster * 2, value)
set_fat(0, 0xFFF8)
set_fat(1, 0xFFFF)
next_cluster = 2
root_start = (1 + 2 * FAT_SECTORS) * SECTOR
root = memoryview(image)[root_start:root_start + ROOT_SECTORS * SECTOR]
def root_entry(slot, name, cluster, size):
    offset = slot * 32
    root[offset:offset + 11] = name
    root[offset + 11] = 0x20
    struct.pack_into("<H", root, offset + 26, cluster)
    struct.pack_into("<I", root, offset + 28, size)
for slot, (name, contents) in enumerate(files.items()):
    cluster_count = max(1, math.ceil(len(contents) / SECTOR))
    if next_cluster + cluster_count - 2 > CLUSTER_COUNT:
        raise SystemExit(f"FAT16 data region exhausted while adding {name!r}")
    clusters = list(range(next_cluster, next_cluster + cluster_count))
    for index, cluster in enumerate(clusters):
        set_fat(cluster, clusters[index + 1] if index + 1 < len(clusters) else 0xFFFF)
        offset = (DATA_START + cluster - 2) * SECTOR
        chunk = contents[index * SECTOR:(index + 1) * SECTOR]
        image[offset:offset + len(chunk)] = chunk
    root_entry(slot, name, clusters[0], len(contents))
    next_cluster += cluster_count
for copy in range(2):
    start = (1 + copy * FAT_SECTORS) * SECTOR
    image[start:start + len(fat)] = fat
image_path.write_bytes(image)
print("FAT16 root shell test disk created: INIT.ELF, CHILD.ELF, README.TXT")
PY
python3 - "$QEMU" "$floppy" "$disk" "$BUILD_DIR" <<'PY'
import os
import select
import socket
import subprocess
import sys
import time
from pathlib import Path
qemu, floppy, disk, build_dir = sys.argv[1:]
socket_path = str(Path(build_dir) / "serial.sock")
serial_log = Path(build_dir) / "serial.log"
command = [
    qemu,
    "-machine", "pc,accel=tcg",
    "-cpu", "max",
    "-m", "64M",
    "-drive", f"file={floppy},format=raw,if=floppy",
    "-drive", f"file={disk},format=raw,if=ide,index=0",
    "-boot", "order=a",
    "-serial", f"unix:{socket_path},server=on,wait=off",
    "-monitor", "none",
    "-display", "none",
    "-no-reboot",
    "-no-shutdown",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
]
process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
connection = None
output = bytearray()
deadline = time.monotonic() + 45

def wait_for(marker, start=0, seconds=12):
    end = min(deadline, time.monotonic() + seconds)
    while True:
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker)
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited early with {process.returncode}")
        if time.monotonic() >= end:
            raise TimeoutError(f"timed out waiting for {marker!r}")
        readable, _, _ = select.select([connection], [], [], min(0.2, end - time.monotonic()))
        if not readable:
            continue
        chunk = connection.recv(4096)
        if not chunk:
            raise RuntimeError("QEMU serial socket closed")
        output.extend(chunk)

def send(command_bytes):
    connection.sendall(command_bytes)

try:
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"QEMU exited before serial attach with {process.returncode}")
        if os.path.exists(socket_path):
            try:
                connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                connection.connect(socket_path)
                connection.setblocking(False)
                break
            except (ConnectionRefusedError, FileNotFoundError):
                connection.close()
                connection = None
        time.sleep(0.05)
    if connection is None:
        raise TimeoutError("QEMU serial socket was not created")

    prompt_end = wait_for(b"northstar# ")
    send(b"helx\x7fp\r\n")
    end = wait_for(b"Commands: help, list, run NAME.ELF", prompt_end)
    prompt_end = wait_for(b"northstar# ", end)

    send(b"list\n")
    end = wait_for(b"CHILD.ELF\r\n", prompt_end)
    if b"INIT.ELF\r\n" not in output[prompt_end:end]:
        raise RuntimeError("root listing did not include the FAT16-loaded INIT.ELF")
    prompt_end = wait_for(b"northstar# ", end)

    send(b"X" * 140 + b"\r")
    end = wait_for(b"error: input line too long", prompt_end)
    prompt_end = wait_for(b"northstar# ", end)

    send(b"run ../CHILD.ELF\r")
    end = wait_for(b"error: launch rejected", prompt_end)
    prompt_end = wait_for(b"northstar# ", end)

    send(b"run CHILD.ELF\r")
    child_end = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", prompt_end)
    status_end = wait_for(b"child exit code: 23\r\n", child_end)
    prompt_end = wait_for(b"northstar# ", status_end)

    transcript = bytes(output)
    serial_log.write_bytes(transcript)
    required = [
        b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
        b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root",
        b"NORTHSTAR_CPL3_ENTER task=2 cpl=3",
        b"NORTHSTAR_PROCESS_SPAWNED task=4 parent=2 source=fat16_root",
        b"principal=OS_ROOT",
        b"NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=4",
        b"NORTHSTAR_PROCESS_REAPED task=4 parent=2 state=exited status=23",
        b"Commands: help, list, run NAME.ELF",
        b"INIT.ELF\r\n",
        b"CHILD.ELF\r\n",
        b"error: input line too long",
        b"error: launch rejected",
        b"child exit code: 23\r\n",
    ]
    missing = [marker for marker in required if marker not in transcript]
    if missing:
        raise RuntimeError("missing QEMU evidence: " + repr(missing))
    if b"NORTHSTAR_KERNEL_FAIL" in transcript or b"NORTHSTAR_KERNEL_PANIC" in transcript:
        raise RuntimeError("kernel invariant failure appeared in serial output")
    print("QEMU root shell: CR/LF and backspace input, help, live FAT16 listing, oversize rejection, malformed path rejection, child ELF output/status and return-to-prompt passed")
    print(f"Serial transcript bytes: {len(transcript)}")
except Exception:
    serial_log.write_bytes(bytes(output))
    print("QEMU serial transcript before failure:", file=sys.stderr)
    print(bytes(output).decode("ascii", errors="replace"), file=sys.stderr)
    raise
finally:
    if connection is not None:
        connection.close()
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
PY
