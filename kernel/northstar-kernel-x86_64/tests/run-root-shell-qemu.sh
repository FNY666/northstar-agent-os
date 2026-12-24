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
    raise SystemExit(f"BIOS payload exceeds the 0x0e000..0x7e000 load window: {payload_sectors}")
if not re.search(rb"BIOS multistage layout: stage2=4 sectors \(LBA 1\), kernel_lba=5, crc32=0x[0-9a-f]{8}", (build_dir / "default-build.log").read_bytes()):
    raise SystemExit("default build did not use the four-sector CRC-checked BIOS stage 2")
if staged_user_sectors != 0:
    raise SystemExit(f"FAT16 boot redundantly staged {staged_user_sectors} user ELF sectors")
if disk.stat().st_size != 32768 * 512:
    raise SystemExit("default FAT16 disk image has unexpected geometry or size")
init_elf_size = (default_build / "northstar-user-a.elf").stat().st_size
child_elf = (default_build / "northstar-root-shell-child.elf").read_bytes()
if len(child_elf) <= 4 * 512:
    raise SystemExit(f"CHILD.ELF is too small to prove multi-sector file copying: {len(child_elf)} bytes")

# Add a real two-slot ASCII VFAT long name with a valid checksum. Reuse the
# read-only README data chain so shell tests exercise LFN path lookup and output.
image = bytearray(disk.read_bytes())
bps = int.from_bytes(image[11:13], "little")
reserved = int.from_bytes(image[14:16], "little")
fat_count = image[16]
root_entries = int.from_bytes(image[17:19], "little")
sectors_per_fat = int.from_bytes(image[22:24], "little")
root_offset = (reserved + fat_count * sectors_per_fat) * bps
root = image[root_offset:root_offset + root_entries * 32]
readme_alias = b"README  TXT"
readme = next((root[offset:offset + 32] for offset in range(0, len(root), 32)
               if root[offset:offset + 11] == readme_alias and root[offset] not in (0, 0xe5)), None)
if readme is None:
    raise SystemExit("default FAT16 image omitted README.TXT for LFN fixture")
lfn_alias = b"LONGDO~1TXT"
long_name = "Long Document.txt"
name_units = [ord(char) for char in long_name]
lfn_count = (len(name_units) + 12) // 13
padded_units = [0xffff] * (lfn_count * 13)
padded_units[:len(name_units)] = name_units
if len(name_units) < len(padded_units):
    padded_units[len(name_units)] = 0
checksum = 0
for value in lfn_alias:
    checksum = ((checksum >> 1) | ((checksum & 1) << 7))
    checksum = (checksum + value) & 0xff
offsets = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
slot = next((index for index in range(root_entries - lfn_count - 1)
             if root[index * 32] == 0), None)
if slot is None:
    raise SystemExit("default FAT16 root has no room for the LFN fixture")
for ordinal in range(lfn_count, 0, -1):
    entry = bytearray(32)
    entry[0] = ordinal | (0x40 if ordinal == lfn_count else 0)
    entry[11] = 0x0f
    entry[13] = checksum
    for index, offset in enumerate(offsets):
        entry[offset:offset + 2] = padded_units[(ordinal - 1) * 13 + index].to_bytes(2, "little")
    start = root_offset + (slot * 32)
    image[start:start + 32] = entry
    slot += 1
short_entry = bytearray(32)
short_entry[:11] = lfn_alias
short_entry[11] = 0x20
short_entry[26:28] = readme[26:28]
short_entry[28:32] = readme[28:32]
start = root_offset + (slot * 32)
image[start:start + 32] = short_entry
disk.write_bytes(image)

# Leave one data cluster free in an isolated image so cp writes one complete
# 512-byte block before ENOSPC, then exercise cleanup without touching the normal image.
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
free_cluster = None
for fat_index in range(fat_count):
    fat_offset = (reserved_sectors + fat_index * sectors_per_fat) * bytes_per_sector
    for cluster in range(2, cluster_count + 2):
        entry_offset = fat_offset + cluster * 2
        if full_image[entry_offset:entry_offset + 2] == b"\0\0":
            if fat_index == 0:
                free_clusters += 1
                if free_cluster is None:
                    free_cluster = cluster
            if cluster != free_cluster:
                full_image[entry_offset:entry_offset + 2] = b"\xf7\xff"
full_disk.write_bytes(full_image)
if free_clusters == 0 or free_cluster is None:
    raise SystemExit("partial-copy fixture did not find a free FAT16 cluster")

# Fill only free/deleted fixed-root slots with zero-length records, preserving
# all boot files while forcing LFN creation to fail without changing the image.
root_full_disk = build_dir / "northstar-fat16-root-full.img"
root_full_image = bytearray(disk.read_bytes())
root_full_offset = (reserved_sectors + fat_count * sectors_per_fat) * bytes_per_sector
for slot in range(root_entries):
    entry_offset = root_full_offset + slot * 32
    if root_full_image[entry_offset] in (0, 0xe5):
        filler = bytearray(32)
        filler[:11] = f"F{slot:07X}".encode() + b"   "
        filler[11] = 0x20
        root_full_image[entry_offset:entry_offset + 32] = filler
root_full_disk.write_bytes(root_full_image)

def read_root_fat16_file(name):
    image = disk.read_bytes()
    bps = int.from_bytes(image[11:13], "little")
    spc = image[13]
    reserved = int.from_bytes(image[14:16], "little")
    fats = image[16]
    root_entries = int.from_bytes(image[17:19], "little")
    total = int.from_bytes(image[19:21], "little") or int.from_bytes(image[32:36], "little")
    sectors_per_fat = int.from_bytes(image[22:24], "little")
    if (bps != 512 or spc == 0 or spc > 128 or spc & (spc - 1)
            or reserved == 0 or fats == 0 or sectors_per_fat == 0 or total == 0):
        raise RuntimeError(f"unexpected FAT16 geometry while reading {name!r}")
    root_sectors = (root_entries * 32 + bps - 1) // bps
    data_start = reserved + fats * sectors_per_fat + root_sectors
    root_offset = (reserved + fats * sectors_per_fat) * bps
    cluster_count = (total - data_start) // spc
    if (data_start >= total or cluster_count < 1
            or root_offset + root_entries * 32 > len(image)
            or total * bps > len(image)):
        raise RuntimeError(f"FAT16 geometry exceeds the disk image while reading {name!r}")
    root_bytes = image[root_offset:root_offset + root_entries * 32]
    entry = next((root_bytes[offset:offset + 32]
                  for offset in range(0, len(root_bytes), 32)
                  if root_bytes[offset:offset + 11] == name
                  and root_bytes[offset] not in (0, 0xe5)), None)
    if entry is None:
        raise RuntimeError(f"FAT16 root image omitted {name!r}")
    size = int.from_bytes(entry[28:32], "little")
    cluster = int.from_bytes(entry[26:28], "little")
    fat_offsets = [reserved * bps + index * sectors_per_fat * bps for index in range(fats)]
    data = bytearray()
    chain = []
    seen = set()
    while len(data) < size:
        if cluster < 2 or cluster > cluster_count + 1 or cluster in seen:
            raise RuntimeError(f"invalid/looping FAT16 chain for {name!r}: {chain!r}")
        seen.add(cluster)
        chain.append(cluster)
        first_sector = data_start + (cluster - 2) * spc
        byte_start = first_sector * bps
        byte_end = byte_start + spc * bps
        if first_sector + spc > total or byte_end > len(image):
            raise RuntimeError(f"data cluster exceeds the FAT16 volume for {name!r}")
        data.extend(image[byte_start:byte_end])
        values = [int.from_bytes(image[offset + cluster * 2:offset + cluster * 2 + 2], "little")
                  for offset in fat_offsets]
        if not values or any(value != values[0] for value in values):
            raise RuntimeError(f"FAT16 mirrors disagree for {name!r} cluster {cluster}")
        if len(data) < size:
            if values[0] >= 0xfff8:
                raise RuntimeError(f"FAT16 chain ended early for {name!r}")
            cluster = values[0]
    return bytes(data[:size]), chain

def verify_root_lfn_record(name, alias, expected_data):
    image = disk.read_bytes()
    bps = int.from_bytes(image[11:13], "little")
    reserved = int.from_bytes(image[14:16], "little")
    fats = image[16]
    root_entries = int.from_bytes(image[17:19], "little")
    sectors_per_fat = int.from_bytes(image[22:24], "little")
    root_offset = (reserved + fats * sectors_per_fat) * bps
    root = image[root_offset:root_offset + root_entries * 32]
    pending_lfn = []
    for offset in range(0, len(root), 32):
        entry = root[offset:offset + 32]
        if entry[0] == 0:
            break
        if entry[0] == 0xe5:
            pending_lfn = []
            continue
        if entry[11] == 0x0f:
            pending_lfn.append(entry)
            continue
        if entry[:11] == alias:
            units_offsets = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
            checksum = 0
            for value in alias:
                checksum = ((checksum >> 1) | ((checksum & 1) << 7))
                checksum = (checksum + value) & 0xff
            count = (len(name.encode("ascii")) + 12) // 13
            expected_ordinals = [count | 0x40] + list(range(count - 1, 0, -1))
            if len(pending_lfn) != count:
                raise RuntimeError(f"{name!r} has {len(pending_lfn)} LFN slots, expected {count}")
            units = []
            for slot, expected_ordinal in zip(pending_lfn, expected_ordinals):
                if (slot[0] != expected_ordinal or slot[11] != 0x0f
                        or slot[12] != 0 or slot[13] != checksum or slot[26:28] != b"\0\0"):
                    raise RuntimeError(f"{name!r} contains an invalid VFAT ordinal/checksum/slot")
            for slot in reversed(pending_lfn):
                units.extend(int.from_bytes(slot[index:index + 2], "little")
                             for index in units_offsets)
            terminator = units.index(0)
            if any(unit != 0xffff for unit in units[terminator + 1:]):
                raise RuntimeError(f"{name!r} has invalid VFAT terminator padding")
            decoded = bytes(units[:terminator]).decode("ascii")
            if decoded != name or entry[11] != 0x20:
                raise RuntimeError(f"LFN record decoded to {decoded!r}, expected {name!r}")
            actual_data, _ = read_root_fat16_file(alias)
            if actual_data != expected_data:
                raise RuntimeError(f"{name!r} payload mismatch: {actual_data!r}")
            return
        pending_lfn = []
    raise RuntimeError(f"root image omitted the LFN record {name!r} / {alias!r}")

def verify_root_lfn_directory(name, alias):
    image = disk.read_bytes()
    bps = int.from_bytes(image[11:13], "little")
    reserved = int.from_bytes(image[14:16], "little")
    fats = image[16]
    root_entries = int.from_bytes(image[17:19], "little")
    sectors_per_fat = int.from_bytes(image[22:24], "little")
    root_offset = (reserved + fats * sectors_per_fat) * bps
    root = image[root_offset:root_offset + root_entries * 32]
    alias_count = sum(
        1 for offset in range(0, len(root), 32)
        if root[offset] not in (0, 0xe5) and root[offset + 11] != 0x0f
        and root[offset:offset + 11] == alias
    )
    pending_lfn = []
    for offset in range(0, len(root), 32):
        entry = root[offset:offset + 32]
        if entry[0] == 0:
            break
        if entry[0] == 0xe5:
            pending_lfn = []
            continue
        if entry[11] == 0x0f:
            pending_lfn.append(entry)
            continue
        if entry[:11] == alias:
            units_offsets = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
            checksum = 0
            for value in alias:
                checksum = ((checksum >> 1) | ((checksum & 1) << 7))
                checksum = (checksum + value) & 0xff
            count = (len(name.encode("ascii")) + 12) // 13
            expected_ordinals = [count | 0x40] + list(range(count - 1, 0, -1))
            if len(pending_lfn) != count:
                raise RuntimeError(f"{name!r} has {len(pending_lfn)} LFN slots, expected {count}")
            units = []
            for slot, expected_ordinal in zip(pending_lfn, expected_ordinals):
                if (slot[0] != expected_ordinal or slot[11] != 0x0f
                        or slot[12] != 0 or slot[13] != checksum or slot[26:28] != b"\0\0"):
                    raise RuntimeError(f"{name!r} contains an invalid VFAT ordinal/checksum/slot")
            for slot in reversed(pending_lfn):
                units.extend(int.from_bytes(slot[index:index + 2], "little")
                             for index in units_offsets)
            terminator = units.index(0)
            if any(unit != 0xffff for unit in units[terminator + 1:]):
                raise RuntimeError(f"{name!r} has invalid VFAT terminator padding")
            decoded = bytes(units[:terminator]).decode("ascii")
            if decoded != name or entry[11] & 0x10 == 0:
                raise RuntimeError(f"LFN record decoded to {decoded!r}, expected directory {name!r}")
            if alias_count != 1:
                raise RuntimeError(f"directory alias {alias!r} is not unique in the root")
            cluster = int.from_bytes(entry[26:28], "little")
            if cluster < 2:
                raise RuntimeError(f"directory {name!r} has invalid first cluster {cluster}")
            return cluster
        pending_lfn = []
    raise RuntimeError(f"root image omitted the LFN directory {name!r} / {alias!r}")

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
    elif char == "+":
        qmp("input-send-event", {"events": [
            input_event("shift", True), input_event("equal", True),
            input_event("equal", False), input_event("shift", False)]})
        time.sleep(0.003)
    elif char == "~":
        qmp("input-send-event", {"events": [
            input_event("shift", True), input_event("grave_accent", True),
            input_event("grave_accent", False), input_event("shift", False)]})
        time.sleep(0.003)
    else:
        send_key({".": "dot", "/": "slash", "-": "minus"}.get(char, char))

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

def run_df(cursor):
    start = cursor
    type_text("df\n")
    end, output = wait_for(b" clusters free\r\n", cursor, 30)
    match = re.search(
        rb"FAT16 data: (\d+) bytes free / (\d+) bytes total; (\d+) clusters free\r\n",
        output[start:end],
    )
    if not match:
        raise RuntimeError(f"df output was malformed: {output[start:end]!r}")
    values = tuple(map(int, match.groups()))
    cursor, _ = wait_for(b"northstar# ", end)
    return cursor, values

try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", seconds=45)
    cursor, _ = wait_for(b"northstar# ", cursor, 45)

    # Exercise make/break decoding and backspace through the real PS/2 IRQ path.
    type_text("helx")
    send_char("\b")
    type_text("p\n")
    cursor, _ = wait_for(b"Commands: help, df, pwd, cd [PATH], list [PATH], stat PATH, cat FILE.TXT, cp SRC DST, cp -r SRC DST, touch PATH, write FILE.TXT TEXT, append FILE.TXT TEXT, pwrite FILE OFFSET TEXT, truncate PATH, chmod +/-w PATH, mkdir PATH, mkdir -p PATH, rm FILE, rm -r DIR, rmdir DIR, mv SRC DST", cursor)
    cursor, _ = wait_for(b"a full nested destination parent may grow to the 4096-entry scan limit.", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    cluster_bytes = bytes_per_sector * sectors_per_cluster
    expected_data_bytes = cluster_count * cluster_bytes
    cursor, initial_df = run_df(cursor)
    if initial_df[1] != expected_data_bytes or initial_df[0] != initial_df[2] * cluster_bytes:
        raise RuntimeError(f"df reported inconsistent initial capacity: {initial_df!r}")
    type_text("write DFCHECK.TXT x\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    cursor, allocated_df = run_df(cursor)
    if allocated_df[0] != initial_df[0] - cluster_bytes or allocated_df[2] != initial_df[2] - 1:
        raise RuntimeError(f"df did not account for one allocated cluster: {initial_df!r} -> {allocated_df!r}")
    type_text("rm DFCHECK.TXT\n")
    cursor, _ = wait_for(b"file removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    cursor, restored_df = run_df(cursor)
    if restored_df != initial_df:
        raise RuntimeError(f"df did not restore free capacity after unlink: {initial_df!r} -> {restored_df!r}")

    type_text("cp\n")
    cursor, _ = wait_for(b"usage: cp SRC DST | cp -r SRC DST (8.3 file or ASCII LFN/8.3 tree paths; new destination only)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cp -r\n")
    cursor, _ = wait_for(b"usage: cp SRC DST | cp -r SRC DST (8.3 file or ASCII LFN/8.3 tree paths; new destination only)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("append\n")
    cursor, _ = wait_for(b"usage: append FILE TEXT (existing writable FAT16 8.3 file; text is the rest of the line)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwrite\n")
    cursor, _ = wait_for(b"usage: pwrite FILE OFFSET TEXT (existing writable FAT16 8.3 file; decimal byte offset)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("truncate\n")
    cursor, _ = wait_for(b"usage: truncate PATH (closed writable FAT16 8.3 file)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("chmod\n")
    cursor, _ = wait_for(b"usage: chmod +w|-w PATH (closed FAT16 8.3 file)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch\n")
    cursor, _ = wait_for(b"usage: touch PATH (new empty FAT16 ASCII LFN or 8.3 file)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir\n")
    cursor, _ = wait_for(b"usage: mkdir PATH (FAT16 ASCII LFN or 8.3 path)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p\n")
    cursor, _ = wait_for(b"usage: mkdir -p PATH (FAT16 ASCII LFN or 8.3 path, up to four components)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rm -r\n")
    cursor, _ = wait_for(b"usage: rm -r DIR (FAT16 ASCII LFN or 8.3 tree; max 4 path levels, 256 entries)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch EMPTY.TXT\n")
    cursor, _ = wait_for(b"empty file created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat EMPTY.TXT\n")
    cursor, _ = wait_for(b"file size: 0\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch EMPTY.TXT\n")
    cursor, _ = wait_for(b"error: path already exists; touch creates new files only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write CHMOD.TXT frozen\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch CHMOD.TXT\n")
    cursor, _ = wait_for(b"error: path already exists; touch creates new files only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("chmod -w CHMOD.TXT\n")
    cursor, _ = wait_for(b"file made read-only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("append CHMOD.TXT x\n")
    cursor, _ = wait_for(b"error: FAT16 path is read-only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwrite CHMOD.TXT 0 x\n")
    cursor, _ = wait_for(b"error: FAT16 path is read-only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat CHMOD.TXT\n")
    cursor, _ = wait_for(b"frozen\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("chmod +w CHMOD.TXT\n")
    cursor, _ = wait_for(b"file made writable", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("append CHMOD.TXT tail\n")
    cursor, _ = wait_for(b"text appended", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("chmod -w CHMOD.TXT\n")
    cursor, _ = wait_for(b"file made read-only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat CHMOD.TXT\n")
    cursor, _ = wait_for(b"frozentail\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list\n")
    listing_start = cursor
    cursor, listing_output = wait_for(b"northstar# ", cursor)
    listing = listing_output[listing_start:cursor]
    for name in (b"INIT.ELF", b"CHILD.ELF", b"HTTPGET.ELF", b"HTTPD.ELF", b"README.TXT", b"Long Document.txt", b"EMPTY.TXT"):
        if name not in listing:
            raise RuntimeError(f"default FAT16 root listing omitted {name!r}: {listing[-3000:]!r}")
    type_text("stat README.TXT\n")
    cursor, _ = wait_for(b"file size: 33\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat readme.txt\n")
    cursor, _ = wait_for(b"file size: 33\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat Long Document.txt\n")
    cursor, _ = wait_for(b"file size: 33\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat INIT.ELF\n")
    cursor, _ = wait_for(f"file size: {init_elf_size}\r\n".encode(), cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat\n")
    cursor, _ = wait_for(b"usage: stat PATH (FAT16 ASCII LFN or 8.3 file or directory path)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("list MISSING\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list README.TXT\n")
    cursor, _ = wait_for(b"error: path is not a directory", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("cat README.TXT\n")
    cursor, _ = wait_for(b"Northstar OS_ROOT FAT16 volume.\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("cat Long Document.txt\n")
    cursor, _ = wait_for(b"Northstar OS_ROOT FAT16 volume.\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    lfn_payload = b"LFNwrite"
    type_text("write LONGFILENAME.TXT LFNwrite\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat LONGFILENAME.TXT\n")
    cursor, _ = wait_for(lfn_payload + b"\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat LONGFI~1.TXT\n")
    cursor, _ = wait_for(lfn_payload + b"\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write longfilename.TXT replacement\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: file already exists; it was not changed", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    lfn_listing_start = cursor
    type_text("list\n")
    cursor, lfn_listing = wait_for(b"northstar# ", cursor)
    if b"LONGFILENAME.TXT" not in lfn_listing[lfn_listing_start:cursor]:
        raise RuntimeError(
            "root listing omitted the newly created ASCII LFN: "
            + repr(lfn_listing[lfn_listing_start:cursor])
        )

    type_text("cp CHILD.ELF BATCH.ELF\n")
    cursor, _ = wait_for(b"file copied", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat BATCH.ELF\n")
    cursor, _ = wait_for(f"file size: {len(child_elf)}\r\n".encode(), cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("run BATCH.ELF\n")
    cursor, _ = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)

    type_text("cp README.TXT COPY.TXT\n")
    cursor, _ = wait_for(b"file copied", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat COPY.TXT\n")
    cursor, _ = wait_for(b"Northstar OS_ROOT FAT16 volume.\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cp README.TXT COPY.TXT\n")
    cursor, _ = wait_for(b"error: destination already exists; it was not changed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat COPY.TXT\n")
    cursor, _ = wait_for(b"Northstar OS_ROOT FAT16 volume.\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir CTREE\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write CTREE/ROOT.TXT root-copy\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir CTREE/SUB\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write CTREE/SUB/DEEP.TXT nested-copy\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cp -r CTREE DCTREE\n")
    cursor, _ = wait_for(b"directory tree copied", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat DCTREE/ROOT.TXT\n")
    cursor, _ = wait_for(b"root-copy\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat DCTREE/SUB/DEEP.TXT\n")
    cursor, _ = wait_for(b"nested-copy\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cp -r CTREE DCTREE\n")
    cursor, _ = wait_for(b"error: destination already exists; it was not changed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cp -r CTREE CTREE/SUB/CHILD\n")
    cursor, _ = wait_for(b"error: recursive copy failed; partial destination may remain after a media-write failure", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("mkdir BIGDIR\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write BIGDIR/FIRST.TXT first\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    for index in range(14):
        type_text(f"touch BIGDIR/E{index:02}.TXT\n")
        cursor, _ = wait_for(b"empty file created", cursor)
        cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write BIGDIR/LAST.TXT last\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir BIGDIR/SUB\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write BIGDIR/SUB/DEEP.TXT nested-growth\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cp -r BIGDIR BIGCOPY\n")
    cursor, _ = wait_for(b"directory tree copied", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    list_start = cursor
    type_text("list BIGCOPY\n")
    cursor, large_listing = wait_for(b"LAST.TXT", cursor)
    if b"E13.TXT" not in large_listing[list_start:cursor]:
        raise RuntimeError("grown copy omitted the final entry beyond its first cluster")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat BIGCOPY/FIRST.TXT\n")
    cursor, _ = wait_for(b"first\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat BIGCOPY/LAST.TXT\n")
    cursor, _ = wait_for(b"last\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat BIGCOPY/SUB/DEEP.TXT\n")
    cursor, _ = wait_for(b"nested-growth\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("cp MISSING.TXT SOURCE.TXT\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat SOURCE.TXT\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("append MISSING.TXT x\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("truncate MISSING.TXT\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("write TRUNC.TXT before\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("truncate TRUNC.TXT\n")
    cursor, _ = wait_for(b"file truncated", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat TRUNC.TXT\n")
    cursor, _ = wait_for(b"file size: 0\r\n", cursor)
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
    type_text("append PERSIST1.TXT tail\n")
    cursor, _ = wait_for(b"text appended", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    persistence_text += "tail"
    type_text("pwrite PERSIST1.TXT 5 DATA \n")
    cursor, _ = wait_for(b"positioned write completed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    persistence_text = persistence_text[:5] + "DATA " + persistence_text[10:]
    type_text(f"pwrite PERSIST1.TXT {len(persistence_text)} x\n")
    cursor, _ = wait_for(b"positioned write completed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    persistence_text += "x"
    type_text(f"pwrite PERSIST1.TXT {len(persistence_text) + 1} X\n")
    cursor, _ = wait_for(b"error: positioned write cannot create a file hole", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwrite PERSIST1.TXT bad X\n")
    cursor, _ = wait_for(b"error: offset must be decimal and no greater than 61440", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat PERSIST1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(persistence_text.encode() + b"\r\n", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("write BADNAME. invalid\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: invalid FAT16 8.3 filename", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch BADNAME.\n")
    cursor, _ = wait_for(b"error: invalid FAT16 8.3 filename", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch MISSING/CHILD.TXT\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat MISSING.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: file not found", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("mkdir WORK\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch WORK\n")
    cursor, _ = wait_for(b"error: path already exists; touch creates new files only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("append WORK x\n")
    cursor, _ = wait_for(b"error: path is a directory; rm removes files only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("truncate WORK\n")
    cursor, _ = wait_for(b"error: truncate requires a regular file", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK\n")
    cursor, _ = wait_for(b"directory\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat README.TXT/CHILD.ELF\n")
    cursor, _ = wait_for(b"error: path is not a directory", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir WORK/ARCHIVE\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir WORK/ARCHIVE/DEEP\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p AUTO/BRANCH/LEAF\n")
    cursor, _ = wait_for(b"directories ready", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p AUTO/BRANCH/LEAF\n")
    cursor, _ = wait_for(b"directories ready", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat AUTO/BRANCH/LEAF\n")
    cursor, _ = wait_for(b"directory\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write AUTO/BRANCH/LEAF/OK.TXT mkdir-p\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat AUTO/BRANCH/LEAF/OK.TXT\n")
    cursor, _ = wait_for(b"mkdir-p\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p README.TXT/CHILD\n")
    cursor, _ = wait_for(b"error: path is not a directory", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p BADNAME.\n")
    cursor, _ = wait_for(b"error: invalid FAT16 8.3 filename", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir Project Archive\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir Project Archive Two\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p Project Archive/Quarterly Reports/Final Release\n")
    cursor, _ = wait_for(b"directories ready", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p Project Archive/Quarterly Reports/Final Release\n")
    cursor, _ = wait_for(b"directories ready", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p Project Archive Two/Quarterly Reports/Final Release\n")
    cursor, _ = wait_for(b"directories ready", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat Project Archive/Quarterly Reports/Final Release\n")
    cursor, _ = wait_for(b"directory\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list Project Archive/Quarterly Reports\n")
    cursor, _ = wait_for(b"Final Release/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd Project Archive/Quarterly Reports\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/Project Archive/Quarterly Reports\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list\n")
    cursor, _ = wait_for(b"Final Release/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd /PROJEC~2\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/PROJEC~2\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list\n")
    cursor, _ = wait_for(b"Quarterly Reports/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd /Project Archive Two/Quarterly Reports\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/Project Archive Two/Quarterly Reports\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list\n")
    cursor, _ = wait_for(b"Final Release/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat BAD\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write WORK/ARCHIVE/DEEP/END.TXT x\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("touch WORK/ARCHIVE/DEEP/EMPTY.TXT\n")
    cursor, _ = wait_for(b"empty file created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/ARCHIVE/DEEP/EMPTY.TXT\n")
    cursor, _ = wait_for(b"file size: 0\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/ARCHIVE/DEEP/END.TXT\n")
    cursor, _ = wait_for(b"file size: 1\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("append WORK/ARCHIVE/DEEP/END.TXT y\n")
    cursor, _ = wait_for(b"text appended", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/ARCHIVE/DEEP/END.TXT\n")
    cursor, _ = wait_for(b"file size: 2\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat WORK/ARCHIVE/DEEP/END.TXT\n")
    cursor, _ = wait_for(b"xy\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/ARCHIVE/DEEP/END/TOO.TXT\n")
    cursor, _ = wait_for(b"error: invalid FAT16 8.3 filename", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list WORK\n")
    cursor, _ = wait_for(b"ARCHIVE/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir WORK/ARCHIVE\n")
    cursor, _ = wait_for(b"error: path already exists", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("mv PERSIST1.TXT WORK/ARCHIVE/PERSIST1.TXT\n")
    cursor, _ = wait_for(b"path moved", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat WORK/ARCHIVE/PERSIST1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(persistence_text.encode() + b"\r\n", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/ARCHIVE/PERSIST1.TXT\n")
    cursor, _ = wait_for(f"file size: {len(persistence_text)}\r\n".encode(), cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/ARCHIVE/MISSING.TXT\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("mkdir WORK/ARCHIVE/MOVBOX\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write WORK/ARCHIVE/MOVBOX/KEEP.TXT directory-move\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir WORK/ARCHIVE/MOVBOX/SUB\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mv WORK/ARCHIVE/MOVBOX WORK/MOVBOX\n")
    cursor, _ = wait_for(b"path moved", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat WORK/MOVBOX/KEEP.TXT\n")
    cursor, _ = wait_for(b"directory-move\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mv WORK/MOVBOX WORK/MOVBOX/SUB/LOOP\n")
    cursor, _ = wait_for(b"error: cannot move a directory into itself or a descendant", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir WORK/ARCHIVE/TAKEN\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mv WORK/MOVBOX WORK/ARCHIVE/TAKEN\n")
    cursor, _ = wait_for(b"error: path already exists (moves do not overwrite)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat WORK/MOVBOX/KEEP.TXT\n")
    cursor, _ = wait_for(b"directory-move\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("cp WORK/ARCHIVE/PERSIST1.TXT WORK/ARCHIVE/COPY.TXT\n")
    cursor, _ = wait_for(b"file copied", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat WORK/ARCHIVE/COPY.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(persistence_text.encode() + b"\r\n", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    archive_start = cursor
    type_text("list WORK/ARCHIVE\n")
    cursor, archive_output = wait_for(b"northstar# ", cursor)
    archive_listing = archive_output[archive_start:cursor]
    if b"PERSIST1.TXT\r\n" not in archive_listing or b"COPY.TXT\r\n" not in archive_listing:
        raise RuntimeError(f"nested directory listing omitted expected files: {archive_listing!r}")
    type_text("rm WORK/ARCHIVE/COPY.TXT\n")
    cursor, _ = wait_for(b"file removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat PERSIST1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: file not found", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mv README.TXT WORK/ARCHIVE/PERSIST1.TXT\n")
    cursor, _ = wait_for(b"error: path already exists", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat README.TXT\n")
    cursor, _ = wait_for(b"Northstar OS_ROOT FAT16 volume.\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("mkdir TEMP\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write TEMP/GONE.TXT temporary\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir TEMP/SUB\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write TEMP/SUB/DEEP.TXT nested\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("write KEEP.TXT preserved\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rmdir TEMP\n")
    cursor, _ = wait_for(b"error: directory is not empty", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rm TEMP\n")
    cursor, _ = wait_for(b"error: path is a directory", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rm -r TEMP extra\n")
    cursor, _ = wait_for(b"usage: rm -r DIR (FAT16 ASCII LFN or 8.3 tree; max 4 path levels, 256 entries)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rm -r TEMP\n")
    cursor, _ = wait_for(b"directory tree removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat TEMP\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat TEMP/SUB/DEEP.TXT\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat KEEP.TXT\n")
    cursor, _ = wait_for(b"preserved\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("mkdir EMPTYDIR\n")
    cursor, _ = wait_for(b"directory created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rmdir EMPTYDIR\n")
    cursor, _ = wait_for(b"directory removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    for index in range(40):
        filename = f"F{index:02}.TXT"
        type_text(f"write {filename} x\n")
        cursor, _ = wait_for(b"file created and text written", cursor, 30)
        cursor, _ = wait_for(b"northstar# ", cursor, 30)
    page_start = cursor
    type_text("list\n")
    cursor, page_output = wait_for(b"F39.TXT\r\n", cursor, 30)
    page_listing = page_output[page_start:cursor]
    listed_files = re.findall(rb"F\d\d\.TXT\r\n", page_listing)
    if len(listed_files) != 40 or b"F31.TXT\r\n" not in page_listing:
        raise RuntimeError(f"root list did not paginate all 40 test files: {len(listed_files)} names")
    cursor, _ = wait_for(b"northstar# ", cursor, 30)
    type_text("stat f39.txt\n")
    cursor, _ = wait_for(b"file size: 1\r\n", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)

    # Exercise the independent 640-byte line-editing limit using real key events.
    type_text("x" * 641 + "\n")
    cursor, _ = wait_for(b"error: input line too long", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("run ../CHILD.ELF\n")
    cursor, _ = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)

    type_text("run\n")
    cursor, _ = wait_for(b"usage: run NAME.ELF [ARGS] (ARGS is a flat string up to 128 bytes)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("run CHILD.ELF \n")
    cursor, _ = wait_for(b"usage: run NAME.ELF [ARGS] (ARGS is a flat string up to 128 bytes)", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("run CHILD.ELF hello world\n")
    cursor, _ = wait_for(b"CHILD: exact argument bytes received.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)

    type_text("run CHILD.ELF " + "x" * 128 + "\n")
    cursor, _ = wait_for(b"CHILD: all 128 argument bytes received.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)
    type_text("run CHILD.ELF " + "x" * 129 + "\n")
    cursor, _ = wait_for(b"error: run arguments exceed the 128-byte limit", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)

    type_text("run CHILD.ELF\n")
    cursor, child_output = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, child_output = wait_for(b"child exit code: 23", cursor, 30)
    cursor, final_output = wait_for(b"northstar# ", cursor, 30)
    type_text("cp CHILD.ELF COPY.ELF\n")
    cursor, _ = wait_for(b"file copied", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("run COPY.ELF\n")
    cursor, _ = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, final_output = wait_for(b"northstar# ", cursor, 30)

    type_text("pwd\n")
    cursor, _ = wait_for(b"/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd work/archive/deep\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/WORK/ARCHIVE/DEEP\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat END.TXT\n")
    cursor, _ = wait_for(b"file size: 2\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat /WORK/ARCHIVE/DEEP/END.TXT\n")
    cursor, _ = wait_for(b"file size: 2\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    listing_start = cursor
    type_text("list\n")
    cursor, listing_output = wait_for(b"northstar# ", cursor)
    current_listing = listing_output[listing_start:cursor]
    if b"END.TXT" not in current_listing or b"EMPTY.TXT" not in current_listing or b"README.TXT" in current_listing:
        raise RuntimeError(f"bare list did not use the current directory: {current_listing!r}")
    type_text("cat END.TXT\n")
    cursor, _ = wait_for(b"xy\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd MISSING\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/WORK/ARCHIVE/DEEP\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd END.TXT\n")
    cursor, _ = wait_for(b"error: path is not a directory", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/WORK/ARCHIVE/DEEP\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd /WORK/ARCHIVE\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/WORK/ARCHIVE\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd DEEP\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd ..\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/WORK/ARCHIVE\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd DEEP\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("run ../../../CHILD.ELF check-cwd\n")
    cursor, _ = wait_for(b"CHILD: inherited cwd and relative stat passed.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 0", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)
    type_text("cd ../../../../..\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    canonical_max_path = "/" + "/".join(["ABCDEFGH.XYZ"] * 4)
    type_text("mkdir -p " + canonical_max_path[1:] + "\n")
    cursor, _ = wait_for(b"directories ready", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd " + canonical_max_path + "\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(canonical_max_path.encode() + b"\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd BADNAME.\n")
    cursor, _ = wait_for(b"error: invalid FAT16 8.3 filename", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(canonical_max_path.encode() + b"\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd ../../../../..\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd /WORK/ARCHIVE\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("run CHILD.ELF\n")
    cursor, _ = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)
    cursor, pre_reboot_df = run_df(cursor)
    transcript = read_serial()

    required = [
        b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
        b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service",
        b"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF",
        b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root",
        b"NORTHSTAR_CPL3_ENTER task=2 cpl=3",
        b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640",
        b"NORTHSTAR_KEYBOARD_INPUT_SOURCE irq1=1 queue=bounded",
        b"NORTHSTAR_PROCESS_SPAWNED task=4 parent=2 source=fat16_root",
        b"NORTHSTAR_PROCESS_WAIT_BLOCKED parent=2 child=4",
        b"NORTHSTAR_PROCESS_REAPED task=4 parent=2 state=exited status=23",
        b"Commands: help, df, pwd, cd [PATH], list [PATH], stat PATH, cat FILE.TXT, cp SRC DST, cp -r SRC DST, touch PATH, write FILE.TXT TEXT, append FILE.TXT TEXT, pwrite FILE OFFSET TEXT, truncate PATH, chmod +/-w PATH, mkdir PATH, mkdir -p PATH, rm FILE, rm -r DIR, rmdir DIR, mv SRC DST",
        b"usage: mkdir -p PATH (FAT16 ASCII LFN or 8.3 path, up to four components)",
        b"/Project Archive/Quarterly Reports", b"/Project Archive Two/Quarterly Reports", b"/PROJEC~2",
        b"Final Release/", b"Quarterly Reports/",
        b"FAT16 data: ",
        b"INIT.ELF", b"CHILD.ELF", b"README.TXT",
        b"file size: 33", f"file size: {len(persistence_text)}".encode(), b"file size: 1", b"file size: 2", b"directory",
        b"file created and text written", b"empty file created", b"usage: touch PATH", b"error: path already exists; touch creates new files only", b"file copied", b"directory tree copied", b"error: recursive copy failed; partial destination may remain after a media-write failure", b"text appended", b"positioned write completed", b"error: positioned write cannot create a file hole", b"error: offset must be decimal and no greater than 61440", b"file truncated", b"file made read-only", b"file made writable", b"error: FAT16 path is read-only", b"frozentail", b"file size: 0", persistence_text.encode(), b"root-copy", b"nested-copy",
        b"usage: append FILE TEXT", b"usage: pwrite FILE OFFSET TEXT", b"usage: truncate PATH", b"usage: chmod +w|-w PATH", b"error: truncate requires a regular file", b"error: path is a directory; rm removes files only",
        b"error: destination already exists; it was not changed",
        b"error: file already exists; it was not changed",
        b"directory created", b"path moved", b"file removed", b"directory removed",
        b"error: cannot move a directory into itself or a descendant",
        b"usage: rm -r DIR", b"directory tree removed", b"preserved",
        b"error: path already exists", b"error: path is a directory",
        b"error: directory is not empty",
        b"error: path is not a directory",
        b"error: invalid FAT16 8.3 filename", b"error: file not found",
        b"error: input line too long",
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

    print("QEMU QMP PS/2 keyboard: help/df capacity and allocation-release deltas/list/stat root+nested/40-entry paging/cat/cp/cp-r nested-tree copy/readback/no-overwrite/self-nesting rejection, multi-cluster directory growth/copy, mkdir/mkdir-p ASCII LFN directories with spaces/unique short aliases/idempotence/cd-pwd-list/stat/cold-boot persistence, touch empty files/write/append/pwrite overwrite+EOF extension+hole rejection/truncate/chmod, read-only enforcement, rm/rm-r/rmdir/mv, recursive nested-tree deletion with sibling preservation, 8.3 validation, cross-directory copy/move, empty-directory checks, long-line recovery, copied child ELF exit/reap and prompt return passed")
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

source_bytes, source_chain = read_root_fat16_file(b"CHILD   ELF")
batch_bytes, batch_chain = read_root_fat16_file(b"BATCH   ELF")
if source_bytes != child_elf or batch_bytes != source_bytes:
    raise RuntimeError("QEMU FAT16 source/copy bytes differ from the built CHILD.ELF")
verify_root_lfn_record("LONGFILENAME.TXT", b"LONGFI~1TXT", b"LFNwrite")
project_cluster = verify_root_lfn_directory("Project Archive", b"PROJEC~1   ")
project_two_cluster = verify_root_lfn_directory("Project Archive Two", b"PROJEC~2   ")
if project_cluster == project_two_cluster:
    raise RuntimeError("distinct LFN directories share one first cluster")
if sectors_per_cluster != 1:
    raise RuntimeError(f"expected one sector per cluster for batch-copy proof, got {sectors_per_cluster}")
for label, chain in (("CHILD.ELF", source_chain), ("BATCH.ELF", batch_chain)):
    if len(chain) < 5 or any(chain[index + 1] != chain[index] + 1 for index in range(4)):
        raise RuntimeError(f"{label} must span at least five clusters with four contiguous data sectors: {chain!r}")
print(
    f"QEMU FAT16 batch-copy image check: {len(batch_bytes)} exact bytes across contiguous sectors; "
    f"source_clusters={source_chain[:5]!r}, copy_clusters={batch_chain[:5]!r}"
)

# Cold-start a fresh QEMU process against the same IDE image to verify persistence.
serial = build_dir / "cold-reboot.serial"
qmp_path = build_dir / "cold-reboot-qmp.sock"
qmp_socket = None
qmp_file = None
qmp_id = 0
proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
     "-monitor", "none", "-display", "none", "-no-reboot", "-no-shutdown"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", seconds=60)
    cursor, _ = wait_for(b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1", cursor, 45)
    cursor, _ = wait_for(b"northstar# ", cursor, 45)
    cursor, cold_boot_df = run_df(cursor)
    if cold_boot_df != pre_reboot_df:
        raise RuntimeError(f"df changed across a read-only cold boot: {pre_reboot_df!r} -> {cold_boot_df!r}")
    type_text("cd /Project Archive/Quarterly Reports\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/Project Archive/Quarterly Reports\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list\n")
    cursor, _ = wait_for(b"Final Release/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd /Project Archive Two/Quarterly Reports\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("pwd\n")
    cursor, _ = wait_for(b"/Project Archive Two/Quarterly Reports\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list\n")
    cursor, _ = wait_for(b"Final Release/\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cd\n")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("run BATCH.ELF\n")
    cursor, _ = wait_for(b"CHILD: disk ELF ran under CPL3; returning to shell.", cursor, 30)
    cursor, _ = wait_for(b"child exit code: 23", cursor, 30)
    cursor, _ = wait_for(b"northstar# ", cursor, 30)
    type_text("cat WORK/ARCHIVE/PERSIST1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, reboot_output = wait_for(persistence_text.encode() + b"\r\n", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat LONGFILENAME.TXT\n")
    cursor, _ = wait_for(b"LFNwrite\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat LONGFI~1.TXT\n")
    cursor, _ = wait_for(b"LFNwrite\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat WORK/MOVBOX/KEEP.TXT\n")
    cursor, _ = wait_for(b"directory-move\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rmdir WORK/MOVBOX/SUB\n")
    cursor, _ = wait_for(b"directory removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rm -r WORK/MOVBOX\n")
    cursor, _ = wait_for(b"directory tree removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/MOVBOX\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat DCTREE/SUB/DEEP.TXT\n")
    cursor, _ = wait_for(b"nested-copy\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("list BIGCOPY\n")
    cursor, grown_listing = wait_for(b"LAST.TXT", cursor)
    if b"E13.TXT" not in grown_listing:
        raise RuntimeError("cold-boot directory listing omitted grown-cluster entries")
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat BIGCOPY/SUB/DEEP.TXT\n")
    cursor, _ = wait_for(b"nested-growth\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("rm -r BIGCOPY\n")
    cursor, _ = wait_for(b"directory tree removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat BIGCOPY\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat EMPTY.TXT\n")
    cursor, _ = wait_for(b"file size: 0\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat WORK/ARCHIVE/DEEP/EMPTY.TXT\n")
    cursor, _ = wait_for(b"file size: 0\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat AUTO/BRANCH/LEAF\n")
    cursor, _ = wait_for(b"directory\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat AUTO/BRANCH/LEAF/OK.TXT\n")
    cursor, _ = wait_for(b"mkdir-p\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("append CHMOD.TXT no\n")
    cursor, _ = wait_for(b"error: FAT16 path is read-only", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat CHMOD.TXT\n")
    cursor, _ = wait_for(b"frozentail\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("chmod +w CHMOD.TXT\n")
    cursor, _ = wait_for(b"file made writable", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    if b"NORTHSTAR_KERNEL_FAIL" in reboot_output or b"NORTHSTAR_KERNEL_PANIC" in reboot_output:
        raise RuntimeError("kernel failure appeared during the persistent-disk cold reboot")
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
print("QEMU cold reboot with the same IDE FAT16 image: moved directory and nested file persisted with valid parent links, then removal succeeded; cp-r data/grown entries, created text and empty-file entries also persisted")
persisted_batch, _ = read_root_fat16_file(b"BATCH   ELF")
if persisted_batch != child_elf:
    raise RuntimeError("multi-sector BATCH.ELF changed across the same-image cold reboot")
print("QEMU cold reboot: multi-sector BATCH.ELF remained byte-identical and executable")
print("QEMU cold reboot: created ASCII LFN and its generated 8.3 alias both read the persisted payload")

# Exercise the real no-free-cluster write path on the disposable full-volume copy.
serial = build_dir / "full-disk.serial"
qmp_path = build_dir / "full-disk-qmp.sock"
qmp_socket = None
qmp_file = None
qmp_id = 0
proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={full_disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
     "-monitor", "none", "-display", "none", "-no-reboot", "-no-shutdown"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", seconds=45)
    cursor, _ = wait_for(b"northstar# ", cursor, 45)
    cursor, full_disk_df = run_df(cursor)
    if full_disk_df[0] != cluster_bytes or full_disk_df[1] != initial_df[1] or full_disk_df[2] != 1:
        raise RuntimeError(f"df did not report the single reserved cluster: {full_disk_df!r}")
    type_text("write FILL.TXT x\n")
    cursor, _ = wait_for(b"file created and text written", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    cursor, exhausted_df = run_df(cursor)
    if exhausted_df != (0, full_disk_df[1], 0):
        raise RuntimeError(f"df did not report zero capacity after the last cluster was allocated: {exhausted_df!r}")
    type_text("rm FILL.TXT\n")
    cursor, _ = wait_for(b"file removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    cursor, restored_df = run_df(cursor)
    if restored_df != full_disk_df:
        raise RuntimeError(f"df did not restore the single free cluster after unlink: {full_disk_df!r} -> {restored_df!r}")
    type_text("write FULLDISK.TXT " + "x" * 600 + "\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, _ = wait_for(b"error: disk full; new file remains empty", line_end)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat FULLDISK.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, empty_output = wait_for(b"northstar# ", line_end)
    if b"x" * 32 in empty_output[line_end:cursor]:
        raise RuntimeError("disk-full file unexpectedly contained the rejected payload")
    if b"NORTHSTAR_KERNEL_FAIL" in empty_output or b"NORTHSTAR_KERNEL_PANIC" in empty_output:
        raise RuntimeError("kernel failure appeared during the disk-full shell test")
    type_text("cp CHILD.ELF PARTIAL1.TXT\n")
    cursor, _ = wait_for(b"error: copy failed because the disk is full; partial destination removed", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cat PARTIAL1.TXT\n")
    line_end, _ = wait_for(b"\r\n", cursor)
    cursor, copy_output = wait_for(b"error: file not found", line_end)
    cursor, copy_output = wait_for(b"northstar# ", cursor)
    type_text("mkdir -p FULL/CHILD\n")
    cursor, _ = wait_for(b"error: FAT16 volume has no space for this operation", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat FULL\n")
    cursor, _ = wait_for(b"directory\r\n", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("cp -r FULL FULLCOPY\n")
    cursor, _ = wait_for(b"error: recursive copy failed because the disk is full; no destination was created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat FULLCOPY\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat FULL/CHILD\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, copy_output = wait_for(b"northstar# ", cursor)
    if b"NORTHSTAR_KERNEL_FAIL" in copy_output or b"NORTHSTAR_KERNEL_PANIC" in copy_output:
        raise RuntimeError("kernel failure appeared during the disk-full recursive-copy preflight test")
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
partial_copy_name = b"PARTIAL1TXT"
if any(entry[:11] == partial_copy_name and entry[0] not in (0, 0xE5)
       for entry in (root_entries_data[offset:offset + 32]
                     for offset in range(0, len(root_entries_data), 32))):
    raise SystemExit("disk-full cp cleanup left a live partial destination directory entry")
prefix_name = b"FULL       "
prefix_entry = next((root_entries_data[offset:offset + 32]
                     for offset in range(0, len(root_entries_data), 32)
                     if root_entries_data[offset:offset + 11] == prefix_name), None)
if prefix_entry is None or prefix_entry[11] & 0x10 == 0:
    raise SystemExit("mkdir-p did not preserve the FULL prefix directory after child ENOSPC")
prefix_cluster = int.from_bytes(prefix_entry[26:28], "little")
if prefix_cluster != free_cluster:
    raise SystemExit(
        f"mkdir-p did not reuse the cluster released by cp cleanup: "
        f"cluster={prefix_cluster}, expected={free_cluster}"
    )
for fat_index in range(fat_count):
    fat_offset = (reserved_sectors + fat_index * sectors_per_fat) * bytes_per_sector
    entry_offset = fat_offset + prefix_cluster * 2
    value = int.from_bytes(full_bytes[entry_offset:entry_offset + 2], "little")
    if not 0xFFF8 <= value <= 0xFFFF:
        raise SystemExit(f"FULL directory cluster {prefix_cluster} is not allocated in FAT {fat_index}")
print("QEMU QMP PS/2 keyboard: cp -r full-disk preflight returned ENOSPC without creating FULLCOPY or changing FULL/CHILD; disk-full write stayed empty; cp removed its partial target, then mkdir-p reused the released cluster for the FULL prefix and preserved it after child ENOSPC")

# Root-directory exhaustion is a distinct bounded failure from cluster ENOSPC.
root_full_before = root_full_disk.read_bytes()
serial = build_dir / "root-full.serial"
qmp_path = build_dir / "root-full-qmp.sock"
qmp_socket = None
qmp_file = None
qmp_id = 0
proc = subprocess.Popen(
    [qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
     "-drive", f"file={floppy},format=raw,if=floppy",
     "-drive", f"file={root_full_disk},format=raw,if=ide,index=0", "-boot", "order=a",
     "-serial", f"file:{serial}", "-qmp", f"unix:{qmp_path},server=on,wait=off",
     "-monitor", "none", "-display", "none", "-no-reboot", "-no-shutdown"],
    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
)
try:
    connect_qmp()
    cursor, _ = wait_for(b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", seconds=45)
    cursor, _ = wait_for(b"northstar# ", cursor, 45)
    type_text("write FullRootLongName.txt rejected\n")
    cursor, _ = wait_for(b"error: FAT16 root directory is full; file was not created", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
    type_text("stat FullRootLongName.txt\n")
    cursor, _ = wait_for(b"error: file not found", cursor)
    cursor, _ = wait_for(b"northstar# ", cursor)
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
if root_full_disk.read_bytes() != root_full_before:
    raise RuntimeError("failed LFN creation changed the full root-directory image")
print("QEMU root-directory-full LFN creation: explicit failure, no visible file, and byte-identical disk image passed")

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
    cursor = wait_for(b"Commands: help, df, pwd, cd [PATH], list [PATH], stat PATH, cat FILE.TXT, cp SRC DST, cp -r SRC DST, touch PATH, write FILE.TXT TEXT, append FILE.TXT TEXT, pwrite FILE OFFSET TEXT, truncate PATH, chmod +/-w PATH, mkdir PATH, mkdir -p PATH, rm FILE, rm -r DIR, rmdir DIR, mv SRC DST", cursor)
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
