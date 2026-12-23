#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-fat16-mbr.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required FAT16 MBR QEMU test tool not found: $tool" >&2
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

if ! NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" sh "$ROOT/build.sh" >"$BUILD_DIR/build.log" 2>&1; then
  cat "$BUILD_DIR/build.log" >&2
  exit 1
fi
cat "$BUILD_DIR/build.log"

floppy="$BUILD_DIR/build/northstar-kernel.img"
base_disk="$BUILD_DIR/build/northstar-fat16-root.img"
disk="$BUILD_DIR/fat16-primary-master-mbr.raw"

python3 - "$base_disk" "$disk" <<'PY'
from pathlib import Path
import struct
import sys

base_path, disk_path = map(Path, sys.argv[1:])
sector_size = 512
partition_start = 2_048
volume = bytearray(base_path.read_bytes())
if len(volume) % sector_size or len(volume) < sector_size:
    raise SystemExit("default FAT16 volume has invalid sector alignment")
if struct.unpack_from("<H", volume, 11)[0] != sector_size:
    raise SystemExit("default FAT16 volume does not use 512-byte sectors")
total_sectors = struct.unpack_from("<H", volume, 19)[0] or struct.unpack_from("<I", volume, 32)[0]
if total_sectors * sector_size != len(volume):
    raise SystemExit("default FAT16 BPB total does not match its image size")
if not 4_085 <= total_sectors - (
    struct.unpack_from("<H", volume, 14)[0]
    + volume[16] * struct.unpack_from("<H", volume, 22)[0]
    + (struct.unpack_from("<H", volume, 17)[0] * 32 + sector_size - 1) // sector_size
) <= 65_524:
    raise SystemExit("default volume is not FAT16 geometry")

struct.pack_into("<I", volume, 28, partition_start)
outer_sectors = partition_start + total_sectors + 1
image = bytearray(outer_sectors * sector_size)
image[partition_start * sector_size:(partition_start + total_sectors) * sector_size] = volume
image[(partition_start - 1) * sector_size:partition_start * sector_size] = b"\xa5" * sector_size
image[(partition_start + total_sectors) * sector_size:] = b"\x5a" * sector_size
mbr = memoryview(image)[:sector_size]
entry = 446
mbr[entry] = 0x80
mbr[entry + 4] = 0x06
struct.pack_into("<I", mbr, entry + 8, partition_start)
struct.pack_into("<I", mbr, entry + 12, total_sectors)
mbr[510:512] = b"\x55\xaa"
disk_path.write_bytes(image)
print(
    f"Created MBR test disk: FAT16 primary type=0x06 start={partition_start} "
    f"sectors={total_sectors}; sentinel sectors={partition_start - 1},"
    f"{partition_start + total_sectors}"
)
PY

python3 - "$QEMU" "$floppy" "$disk" "$BUILD_DIR" <<'PY'
import json
import socket
import subprocess
import struct
import sys
import time
import zlib
from pathlib import Path

qemu, floppy_s, disk_s, build_dir_s = sys.argv[1:]
floppy = Path(floppy_s)
disk = Path(disk_s)
build_dir = Path(build_dir_s)
sector_size = 512
partition_start = 2_048
payload = b"mbr-coldboot-roundtrip-v1"
active_guests = []
initial_disk_image = disk.read_bytes()
init_elf = (build_dir / "build/northstar-user-a.elf").read_bytes()
expected_elf_marker = (
    f"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF bytes={len(init_elf)} "
    f"crc32=0x{zlib.crc32(init_elf) & 0xffffffff:016x} readonly=1 source=primary_master"
).encode()


def verify_disk(label):
    image = disk.read_bytes()
    mbr = image[:sector_size]
    if mbr[510:512] != b"\x55\xaa":
        raise RuntimeError(f"{label}: MBR signature changed")
    entry = mbr[446:462]
    if entry[0] != 0x80 or entry[4] != 0x06:
        raise RuntimeError(f"{label}: expected one active FAT16 type 0x06 entry")
    start = struct.unpack_from("<I", entry, 8)[0]
    partition_sectors = struct.unpack_from("<I", entry, 12)[0]
    if start != partition_start:
        raise RuntimeError(f"{label}: partition start changed to {start}")
    boot_offset = start * sector_size
    boot = image[boot_offset:boot_offset + sector_size]
    bps = struct.unpack_from("<H", boot, 11)[0]
    reserved = struct.unpack_from("<H", boot, 14)[0]
    fat_count = boot[16]
    root_entries = struct.unpack_from("<H", boot, 17)[0]
    sectors_per_fat = struct.unpack_from("<H", boot, 22)[0]
    total16 = struct.unpack_from("<H", boot, 19)[0]
    total_sectors = total16 or struct.unpack_from("<I", boot, 32)[0]
    if (bps != sector_size or boot[510:512] != b"\x55\xaa"
            or struct.unpack_from("<I", boot, 28)[0] != start
            or total_sectors > partition_sectors):
        raise RuntimeError(f"{label}: partition BPB bounds or hidden-sector field invalid")
    if len(image) != (start + partition_sectors + 1) * sector_size:
        raise RuntimeError(f"{label}: unexpected whole-disk size")
    before = image[(start - 1) * sector_size:start * sector_size]
    after = image[(start + partition_sectors) * sector_size:]
    if before != b"\xa5" * sector_size or after != b"\x5a" * sector_size:
        raise RuntimeError(f"{label}: a write escaped the partition and changed a sentinel")

    root_sectors = (root_entries * 32 + sector_size - 1) // sector_size
    root_start = (reserved + fat_count * sectors_per_fat) * sector_size
    root = image[boot_offset + root_start:boot_offset + root_start + root_entries * 32]
    file_entry = next(
        (root[offset:offset + 32] for offset in range(0, len(root), 32)
         if root[offset:offset + 11] == b"MBR     TXT"),
        None,
    )
    if file_entry is None:
        raise RuntimeError(f"{label}: MBR.TXT directory entry is missing")
    first_cluster = struct.unpack_from("<H", file_entry, 26)[0]
    file_size = struct.unpack_from("<I", file_entry, 28)[0]
    if file_size != len(payload) or first_cluster < 2:
        raise RuntimeError(f"{label}: MBR.TXT size or cluster is invalid")
    fat_values = []
    for copy in range(fat_count):
        fat_offset = boot_offset + (reserved + copy * sectors_per_fat) * sector_size
        fat_values.append(struct.unpack_from("<H", image, fat_offset + first_cluster * 2)[0])
    if not fat_values or len(set(fat_values)) != 1 or not 0xFFF8 <= fat_values[0] <= 0xFFFF:
        raise RuntimeError(f"{label}: MBR.TXT FAT chain is not consistent: {fat_values}")
    sectors_per_cluster = boot[13]
    data_start = reserved + fat_count * sectors_per_fat + root_sectors
    data_offset = boot_offset + (data_start + (first_cluster - 2) * sectors_per_cluster) * sector_size
    if image[data_offset:data_offset + len(payload)] != payload:
        raise RuntimeError(f"{label}: MBR.TXT exact payload did not persist")
    print(f"Verified {label}: exact FAT16 data and both outside-partition sentinels unchanged")


def qmp(session, execute, arguments=None):
    session["id"] += 1
    request = {"execute": execute, "id": session["id"]}
    if arguments is not None:
        request["arguments"] = arguments
    session["file"].write((json.dumps(request) + "\r\n").encode())
    while True:
        line = session["file"].readline()
        if not line:
            raise RuntimeError(f"QMP connection closed during {execute}")
        response = json.loads(line)
        if response.get("id") != session["id"]:
            continue
        if "error" in response:
            raise RuntimeError(f"QMP {execute} failed: {response['error']!r}")
        return response.get("return")


def launch(label, disk_path=None):
    qmp_path = build_dir / f"{label}.qmp.sock"
    serial_path = build_dir / f"{label}.serial"
    attached_disk = Path(disk_path) if disk_path is not None else disk
    proc = subprocess.Popen(
        [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
         "-drive", f"file={floppy},format=raw,if=floppy",
         "-drive", f"file={attached_disk},format=raw,if=ide,index=0", "-boot", "order=a",
         "-serial", f"file:{serial_path}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
         "-monitor", "none", "-display", "none", "-no-reboot", "-no-shutdown"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    guest = {"proc": proc, "qmp_path": qmp_path, "serial": serial_path,
             "socket": None, "file": None, "id": 0}
    active_guests.append(guest)
    deadline = time.monotonic() + 45
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode(errors="replace")[-2000:]
            raise RuntimeError(f"{label}: QEMU exited before QMP became ready: {proc.returncode}; {stderr}")
        try:
            guest["socket"] = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            guest["socket"].connect(str(qmp_path))
            guest["file"] = guest["socket"].makefile("rwb", buffering=0)
            greeting = json.loads(guest["file"].readline())
            if "QMP" not in greeting:
                raise RuntimeError(f"{label}: invalid QMP greeting {greeting!r}")
            qmp(guest, "qmp_capabilities")
            return guest
        except (OSError, json.JSONDecodeError) as exc:
            last_error = exc
            if guest["file"] is not None:
                guest["file"].close()
                guest["file"] = None
            if guest["socket"] is not None:
                guest["socket"].close()
                guest["socket"] = None
            time.sleep(0.05)
    raise TimeoutError(f"{label}: QMP socket did not become ready: {last_error}")


def serial_bytes(guest):
    try:
        return guest["serial"].read_bytes() if guest["serial"].exists() else b""
    except OSError:
        return b""


def wait_for(guest, marker, start=0, seconds=45):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        output = serial_bytes(guest)
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker), output
        if guest["proc"].poll() is not None:
            raise RuntimeError(
                f"unexpected QEMU exit {guest['proc'].returncode}; serial tail={output[-2000:]!r}"
            )
        time.sleep(0.03)
    raise TimeoutError(f"timed out waiting for {marker!r}; serial tail={serial_bytes(guest)[-3000:]!r}")


def key_event(qcode, down):
    return {"type": "key", "data": {"key": {"type": "qcode", "data": qcode}, "down": down}}


def send_key(guest, qcode):
    qmp(guest, "input-send-event", {"events": [key_event(qcode, True), key_event(qcode, False)]})
    time.sleep(0.003)


def send_char(guest, char):
    if char == "\n":
        send_key(guest, "ret")
    elif char == " ":
        send_key(guest, "spc")
    elif char.isupper():
        qcode = char.lower()
        qmp(guest, "input-send-event", {"events": [
            key_event("shift", True), key_event(qcode, True),
            key_event(qcode, False), key_event("shift", False),
        ]})
        time.sleep(0.003)
    else:
        send_key(guest, {".": "dot", "-": "minus"}.get(char, char))


def type_text(guest, text):
    for char in text:
        send_char(guest, char)


def stop_guest(guest):
    try:
        qmp(guest, "quit")
    except Exception:
        pass
    try:
        guest["proc"].wait(timeout=10)
    except subprocess.TimeoutExpired:
        guest["proc"].terminate()
        guest["proc"].wait(timeout=10)
    if guest["file"] is not None:
        guest["file"].close()
    if guest["socket"] is not None:
        guest["socket"].close()
    if guest in active_guests:
        active_guests.remove(guest)


def boot_shell(label):
    guest = launch(label)
    cursor, output = wait_for(guest, b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640")
    cursor, output = wait_for(guest, b"northstar# ", cursor)
    if expected_elf_marker not in output:
        raise RuntimeError(f"{label}: FAT16 INIT.ELF size/CRC evidence did not match the built ELF")
    print(f"Verified {label}: BIOS boot loaded the exact FAT16 ELF and reached the CPL3 root shell")
    return guest, cursor


def write_mbr_entry(image, slot, status, partition_type, start_lba, sector_count):
    offset = 446 + slot * 16
    image[offset] = status
    image[offset + 4] = partition_type
    struct.pack_into("<I", image, offset + 8, start_lba)
    struct.pack_into("<I", image, offset + 12, sector_count)


def run_rejection(label, reason, edit_image):
    image = bytearray(initial_disk_image)
    edit_image(image)
    case_disk = build_dir / f"{label}.raw"
    case_disk.write_bytes(image)
    guest = launch(label, case_disk)
    try:
        marker = f"NORTHSTAR_FAT16_REJECTED reason={reason}".encode()
        _, output = wait_for(guest, marker)
        if b"NORTHSTAR_KEYBOARD_READY" in output or b"northstar# " in output:
            raise RuntimeError(f"{label}: rejected MBR reached the shell")
        print(f"Verified {label}: QEMU rejected the MBR with reason={reason}")
    finally:
        stop_guest(guest)


try:
    first, cursor = boot_shell("first-boot")
    type_text(first, "write MBR.TXT mbr-coldboot-roundtrip-v1\n")
    cursor, _ = wait_for(first, b"file created and text written", cursor)
    cursor, _ = wait_for(first, b"northstar# ", cursor)
    type_text(first, "cat MBR.TXT\n")
    cursor, _ = wait_for(first, payload + b"\r\n", cursor)
    cursor, _ = wait_for(first, b"northstar# ", cursor)
    stop_guest(first)
    verify_disk("after first boot")

    second, cursor = boot_shell("cold-reboot")
    type_text(second, "cat MBR.TXT\n")
    cursor, _ = wait_for(second, payload + b"\r\n", cursor)
    cursor, _ = wait_for(second, b"northstar# ", cursor)
    stop_guest(second)
    verify_disk("after cold reboot")

    run_rejection(
        "bad-mbr-signature",
        "BadBootSector",
        lambda image: image.__setitem__(511, 0),
    )
    run_rejection(
        "ambiguous-mbr",
        "UnsupportedPartitionedVolume",
        lambda image: write_mbr_entry(image, 1, 0, 0x06, 1_000, 500),
    )
    run_rejection(
        "overlapping-mbr",
        "InvalidGeometry",
        lambda image: write_mbr_entry(image, 1, 0, 0x07, 3_000, 100),
    )
    run_rejection(
        "out-of-range-mbr",
        "VolumeOutOfRange",
        lambda image: write_mbr_entry(
            image,
            0,
            0x80,
            0x06,
            partition_start,
            struct.unpack_from("<I", image, 446 + 12)[0] + 2,
        ),
    )
finally:
    for guest in list(active_guests):
        stop_guest(guest)

print("QEMU FAT16 MBR primary-partition BIOS/CPL3/CRC, read-write cold-reboot persistence, outside-partition sentinels, and bad/ambiguous/overlapping/out-of-range table rejection tests passed")
PY
