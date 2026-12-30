#!/usr/bin/env python3
"""Exercise OS_ROOT FAT32 rename and removal commands in BIOS/QEMU boots."""

from __future__ import annotations

import argparse
import json
import os
import pty
import select
import socket
import struct
import subprocess
import sys
import time
import tty
from pathlib import Path

SECTOR = 512
FAT32_RESERVED = 32
FAT32_SECTORS_PER_FAT = 513
FAT32_CLUSTER_COUNT = 65_525
FAT32_TOTAL_SECTORS = FAT32_RESERVED + 2 * FAT32_SECTORS_PER_FAT + FAT32_CLUSTER_COUNT
FAT16_SECTORS = 32_768
FAT16_START = FAT32_TOTAL_SECTORS
DISK_SECTORS = FAT16_START + FAT16_SECTORS
FAT32_DATA_START = FAT32_RESERVED + 2 * FAT32_SECTORS_PER_FAT
FAT32_ROOT_CLUSTER = 7
EOC = 0x0FFFFFFF
LFN_OFFSETS = (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)

SAME_DATA = b"same-directory-83-data\n"
UNICODE_DATA = b"cross-dir-LFN-emoji-payload\n"
ALIAS_EXISTING_DATA = b"preserve-target-alias\n"
EXISTS_DATA = b"preexisting-destination\n"
LONG_SOURCE_DATA = b"long-source-data\n"
TAKEN_DATA = b"source-not-overwritten\n"
RELATIVE_DATA = b"cwd-relative-data\n"
NESTED_DATA = b"nested-directory-data\n"
RELATIVE_DELETE_DATA = b"private-relative-delete-payload\n"
ABSOLUTE_DELETE_DATA = b"private-absolute-delete-payload\n"
TREE_SECRET_DATA = b"private-tree-root-payload\n"
TREE_NESTED_DATA = b"private-tree-nested-payload\n"


def short_entry(alias: bytes, attributes: int, cluster: int, size: int = 0) -> bytes:
    if len(alias) != 11:
        raise ValueError(f"short alias must be exactly 11 bytes: {alias!r}")
    entry = bytearray(32)
    entry[:11] = alias
    entry[11] = attributes
    struct.pack_into("<H", entry, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", entry, 26, cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def lfn_checksum(alias: bytes) -> int:
    checksum = 0
    for value in alias:
        checksum = ((checksum >> 1) | ((checksum & 1) << 7))
        checksum = (checksum + value) & 0xFF
    return checksum


def lfn_entries(name: str, alias: bytes) -> list[bytes]:
    units = list(struct.unpack(f"<{len(name.encode('utf-16le')) // 2}H", name.encode("utf-16le")))
    count = (len(units) + 1 + 12) // 13
    padded = [0xFFFF] * (count * 13)
    padded[:len(units)] = units
    padded[len(units)] = 0
    checksum = lfn_checksum(alias)
    entries: list[bytes] = []
    for ordinal in range(count, 0, -1):
        entry = bytearray(32)
        entry[0] = ordinal | (0x40 if ordinal == count else 0)
        entry[11] = 0x0F
        entry[12] = 0
        entry[13] = checksum
        struct.pack_into("<H", entry, 26, 0)
        for index, offset in enumerate(LFN_OFFSETS):
            struct.pack_into("<H", entry, offset, padded[(ordinal - 1) * 13 + index])
        entries.append(bytes(entry))
    return entries


def directory_bytes(entries: list[tuple[str | None, bytes, int, int, int]]) -> bytes:
    output = bytearray(SECTOR)
    slot = 0
    for name, alias, attributes, cluster, size in entries:
        records = lfn_entries(name, alias) if name is not None else []
        records.append(short_entry(alias, attributes, cluster, size))
        for record in records:
            if slot >= SECTOR // 32:
                raise ValueError("directory fixture exceeds one cluster")
            output[slot * 32:(slot + 1) * 32] = record
            slot += 1
    return bytes(output)


def directory_chain_bytes(
    entries: list[tuple[str | None, bytes, int, int, int]], cluster_count: int
) -> bytes:
    records: list[bytes] = []
    for name, alias, attributes, cluster, size in entries:
        if name is not None:
            records.extend(lfn_entries(name, alias))
        records.append(short_entry(alias, attributes, cluster, size))
    records.append(bytes(32))
    if len(records) > cluster_count * SECTOR // 32:
        raise ValueError("directory fixture exceeds its cluster chain")
    return b"".join(records).ljust(cluster_count * SECTOR, b"\0")


def fat32_boot_sector() -> bytearray:
    boot = bytearray(SECTOR)
    boot[0:3] = b"\xeb\x58\x90"
    boot[3:11] = b"NORTHSTR"
    struct.pack_into("<H", boot, 11, SECTOR)
    boot[13] = 1
    struct.pack_into("<H", boot, 14, FAT32_RESERVED)
    boot[16] = 2
    struct.pack_into("<H", boot, 17, 0)
    struct.pack_into("<H", boot, 19, 0)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 22, 0)
    struct.pack_into("<HH", boot, 24, 63, 16)
    struct.pack_into("<I", boot, 28, 0)
    struct.pack_into("<I", boot, 32, FAT32_TOTAL_SECTORS)
    struct.pack_into("<I", boot, 36, FAT32_SECTORS_PER_FAT)
    struct.pack_into("<H", boot, 40, 0)
    struct.pack_into("<H", boot, 42, 0)
    struct.pack_into("<I", boot, 44, FAT32_ROOT_CLUSTER)
    struct.pack_into("<H", boot, 48, 1)
    struct.pack_into("<H", boot, 50, 6)
    boot[64] = 0x80
    boot[66] = 0x29
    struct.pack_into("<I", boot, 67, 0x4E535432)
    boot[71:82] = b"NORTHSTAR  "
    boot[82:90] = b"FAT32   "
    boot[510:512] = b"\x55\xaa"
    return boot


def fsinfo_sector() -> bytes:
    sector = bytearray(SECTOR)
    struct.pack_into("<I", sector, 0, 0x41615252)
    struct.pack_into("<I", sector, 484, 0x61417272)
    struct.pack_into("<I", sector, 488, 0xFFFFFFFF)
    struct.pack_into("<I", sector, 492, 0xFFFFFFFF)
    struct.pack_into("<I", sector, 508, 0xAA550000)
    return bytes(sector)


def build_hybrid_disk(fat16_root: Path, destination: Path) -> None:
    if fat16_root.stat().st_size != FAT16_SECTORS * SECTOR:
        raise SystemExit("build output is not the expected 32768-sector FAT16 root image")
    if FAT32_TOTAL_SECTORS < 65_536 or FAT32_TOTAL_SECTORS + FAT16_SECTORS != DISK_SECTORS:
        raise SystemExit("internal FAT32/FAT16 disk geometry error")

    image = bytearray(DISK_SECTORS * SECTOR)
    fat = bytearray(FAT32_SECTORS_PER_FAT * SECTOR)

    def set_fat(cluster: int, value: int) -> None:
        struct.pack_into("<I", fat, cluster * 4, value & 0x0FFFFFFF)

    set_fat(0, 0x0FFFFFF8)
    set_fat(1, EOC)
    clusters = (3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 17, 19, 20, 22,
                23, 24, 25, 26, 27, 28, 29, *range(30, 47))
    for cluster in clusters:
        set_fat(cluster, EOC)
    for cluster in range(30, 46):
        set_fat(cluster, cluster + 1)

    boot = fat32_boot_sector()
    # FAT32 mounts this sector as a superfloppy. FAT16's existing boot path
    # separately treats the same signature/table bytes as an MBR and finds the
    # non-overlapping FAT16 root volume appended after the FAT32 volume.
    partition = 446
    boot[partition] = 0
    boot[partition + 4] = 0x06
    struct.pack_into("<I", boot, partition + 8, FAT16_START)
    struct.pack_into("<I", boot, partition + 12, FAT16_SECTORS)
    image[:SECTOR] = boot
    image[6 * SECTOR:7 * SECTOR] = boot
    image[SECTOR:2 * SECTOR] = fsinfo_sector()
    image[7 * SECTOR:8 * SECTOR] = fsinfo_sector()

    for copy in range(2):
        start = (FAT32_RESERVED + copy * FAT32_SECTORS_PER_FAT) * SECTOR
        image[start:start + len(fat)] = fat

    def write_cluster(cluster: int, data: bytes) -> None:
        if len(data) > SECTOR:
            raise ValueError(f"fixture cluster {cluster} exceeds one sector")
        offset = (FAT32_DATA_START + cluster - 2) * SECTOR
        image[offset:offset + SECTOR] = data.ljust(SECTOR, b"\0")

    dot = (None, b".          ", 0x10, 8, 0)
    write_cluster(FAT32_ROOT_CLUSTER, directory_bytes([
        (None, b"SRC        ", 0x10, 5, 0),
        (None, b"DEST       ", 0x10, 6, 0),
        (None, b"SHARED     ", 0x10, 10, 0),
        (None, b"SAME    TXT", 0x20, 3, len(SAME_DATA)),
        (None, b"EMPTY      ", 0x10, 23, 0),
        ("待回收 树 😀", b"RECYC~1    ", 0x10, 26, 0),
        (None, b"OVERLIM    ", 0x10, 30, 0),
    ]))
    write_cluster(5, directory_bytes([
        (None, b".          ", 0x10, 5, 0),
        (None, b"..         ", 0x10, 0, 0),
        (None, b"PARENT     ", 0x10, 8, 0),
        (None, b"INNER      ", 0x10, 9, 0),
        ("文档 空 😀.TXT", b"DOCSPA~1TXT", 0x20, 4, len(UNICODE_DATA)),
        (None, b"LONG-SRCTXT", 0x20, 20, len(LONG_SOURCE_DATA)),
        (None, b"TAKEN   TXT", 0x20, 19, len(TAKEN_DATA)),
        ("待删除 文件 😀.TXT", b"DELSRC~1TXT", 0x20, 17, len(ABSOLUTE_DELETE_DATA)),
    ]))
    write_cluster(6, directory_bytes([
        (None, b".          ", 0x10, 6, 0),
        (None, b"..         ", 0x10, 0, 0),
        (None, b"LONGNA~1TXT", 0x20, 15, len(ALIAS_EXISTING_DATA)),
        (None, b"EXISTS  TXT", 0x20, 16, len(EXISTS_DATA)),
    ]))
    write_cluster(8, directory_bytes([
        dot,
        (None, b"..         ", 0x10, 5, 0),
        (None, b"CHILD      ", 0x10, 11, 0),
    ]))
    write_cluster(9, directory_bytes([
        (None, b".          ", 0x10, 9, 0),
        (None, b"..         ", 0x10, 5, 0),
    ]))
    write_cluster(10, directory_bytes([
        (None, b".          ", 0x10, 10, 0),
        (None, b"..         ", 0x10, 0, 0),
        (None, b"REL     TXT", 0x20, 22, len(RELATIVE_DATA)),
        ("删除 文件 😀.TXT", b"DELREL~1TXT", 0x20, 24, len(RELATIVE_DELETE_DATA)),
        ("空 目录 😀", b"EMPDIR~1   ", 0x10, 25, 0),
    ]))
    write_cluster(11, directory_bytes([
        (None, b".          ", 0x10, 11, 0),
        (None, b"..         ", 0x10, 8, 0),
        (None, b"KEEP    TXT", 0x20, 12, len(NESTED_DATA)),
    ]))
    write_cluster(23, directory_bytes([
        (None, b".          ", 0x10, 23, 0),
        (None, b"..         ", 0x10, 0, 0),
    ]))
    write_cluster(25, directory_bytes([
        (None, b".          ", 0x10, 25, 0),
        (None, b"..         ", 0x10, 10, 0),
    ]))
    write_cluster(26, directory_bytes([
        (None, b".          ", 0x10, 26, 0),
        (None, b"..         ", 0x10, 0, 0),
        (None, b"SECRET  TXT", 0x20, 28, len(TREE_SECRET_DATA)),
        (None, b"NESTED     ", 0x10, 27, 0),
    ]))
    write_cluster(27, directory_bytes([
        (None, b".          ", 0x10, 27, 0),
        (None, b"..         ", 0x10, 26, 0),
        ("子ファイル 😀.TXT", b"NESTED~1TXT", 0x20, 29, len(TREE_NESTED_DATA)),
    ]))
    over_limit_entries = [
        (None, b".          ", 0x10, 30, 0),
        (None, b"..         ", 0x10, 0, 0),
    ]
    over_limit_entries.extend(
        (None, f"F{index:07d}".encode("ascii") + b"TXT", 0x20, 0, 0)
        for index in range(256)
    )
    over_limit_directory = directory_chain_bytes(over_limit_entries, 17)
    for offset, cluster in enumerate(range(30, 47)):
        start = cluster_offset(cluster)
        image[start:start + SECTOR] = over_limit_directory[offset * SECTOR:(offset + 1) * SECTOR]

    contents = {
        3: SAME_DATA,
        4: UNICODE_DATA,
        12: NESTED_DATA,
        15: ALIAS_EXISTING_DATA,
        16: EXISTS_DATA,
        17: ABSOLUTE_DELETE_DATA,
        19: TAKEN_DATA,
        20: LONG_SOURCE_DATA,
        22: RELATIVE_DATA,
        24: RELATIVE_DELETE_DATA,
        28: TREE_SECRET_DATA,
        29: TREE_NESTED_DATA,
    }
    for cluster, data in contents.items():
        write_cluster(cluster, data)

    fat16_image = bytearray(fat16_root.read_bytes())
    struct.pack_into("<I", fat16_image, 28, FAT16_START)
    fat16_offset = FAT16_START * SECTOR
    image[fat16_offset:fat16_offset + len(fat16_image)] = fat16_image
    destination.write_bytes(image)


def qmp_command(sock: socket.socket, command: dict[str, object]) -> None:
    sock.sendall(json.dumps(command).encode("ascii") + b"\r\n")
    response = bytearray()
    while b"\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response.extend(chunk)
    if b'"error"' in response:
        raise RuntimeError(f"QMP command failed: {response!r}")


class QemuShell:
    def __init__(self, qemu: str, floppy: Path, disk: Path, work_dir: Path, suffix: str):
        self.qemu = qemu
        self.floppy = floppy
        self.disk = disk
        self.work_dir = work_dir
        self.suffix = suffix
        self.output = bytearray()
        self.master: int | None = None
        self.process: subprocess.Popen[bytes] | None = None
        self.qmp_path = work_dir / f"qmp-{suffix}.sock"
        self.stderr_path = work_dir / f"qemu-{suffix}.stderr"
        self.stderr_file = None

    def start(self) -> None:
        master, slave = pty.openpty()
        tty.setraw(slave)
        serial_path = os.ttyname(slave)
        self.master = master
        self.stderr_file = self.stderr_path.open("wb")
        command = [
            self.qemu,
            "-machine", "pc,accel=tcg",
            "-cpu", "max",
            "-m", "64M",
            "-drive", f"file={self.floppy},format=raw,if=floppy",
            "-drive", f"file={self.disk},format=raw,if=ide,index=0",
            "-boot", "order=a",
            "-serial", serial_path,
            "-monitor", "none",
            "-display", "none",
            "-no-reboot",
            "-no-shutdown",
            "-qmp", f"unix:{self.qmp_path},server=on,wait=off",
        ]
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=self.stderr_file)
        os.close(slave)
        self._wait_prompt(0, 90, "BIOS root shell prompt")
        if b"Northstar OS_ROOT shell ready." not in self.output:
            raise RuntimeError("shell prompt arrived without the OS_ROOT shell banner")

    def _wait_prompt(self, start: int, timeout: float, label: str) -> bytes:
        if self.master is None or self.process is None:
            raise RuntimeError("QEMU shell session is not running")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(self._failure(f"QEMU exited while waiting for {label}"))
            ready, _, _ = select.select([self.master], [], [], 0.15)
            if ready:
                try:
                    chunk = os.read(self.master, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    self.output.extend(chunk)
                    if b"northstar# " in self.output[start:]:
                        return bytes(self.output[start:])
        raise RuntimeError(self._failure(f"timed out waiting for {label}"))

    def command(self, text: str, expected: bytes | None, label: str) -> bytes:
        if self.master is None:
            raise RuntimeError("serial PTY is not open")
        start = len(self.output)
        os.write(self.master, text.encode("utf-8") + b"\r")
        segment = self._wait_prompt(start, 20, label)
        if expected is not None and expected not in segment:
            raise RuntimeError(self._failure(
                f"{label}: expected serial marker {expected!r}, got {segment[-1200:]!r}"))
        return segment

    def _failure(self, message: str) -> str:
        tail = bytes(self.output[-3000:]).decode("utf-8", "replace")
        return f"{message}\nserial tail:\n{tail}"

    def stop(self) -> None:
        if self.process is None:
            return
        if self.process.poll() is None and self.qmp_path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as qmp:
                    deadline = time.monotonic() + 8
                    while True:
                        try:
                            qmp.connect(str(self.qmp_path))
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.05)
                    reader = qmp.makefile("rb")
                    reader.readline()  # QMP greeting
                    qmp_command(qmp, {"execute": "qmp_capabilities"})
                    qmp_command(qmp, {"execute": "quit"})
            except (OSError, RuntimeError):
                self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        if self.master is not None:
            os.close(self.master)
            self.master = None
        if self.stderr_file is not None:
            self.stderr_file.close()
            self.stderr_file = None

    def __enter__(self) -> "QemuShell":
        self.start()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.stop()


def fat32_geometry(image: bytes) -> tuple[int, int, int, int, int]:
    bps = struct.unpack_from("<H", image, 11)[0]
    spc = image[13]
    reserved = struct.unpack_from("<H", image, 14)[0]
    fats = image[16]
    sectors_per_fat = struct.unpack_from("<I", image, 36)[0]
    root_cluster = struct.unpack_from("<I", image, 44)[0] & 0x0FFFFFFF
    if (bps, spc, reserved, fats, sectors_per_fat, root_cluster) != (512, 1, 32, 2, 513, 7):
        raise SystemExit("hybrid disk FAT32 BPB changed unexpectedly")
    return bps, reserved, fats, sectors_per_fat, root_cluster


def fat32_fat(image: bytes, reserved: int, sectors_per_fat: int) -> bytes:
    start = reserved * SECTOR
    length = sectors_per_fat * SECTOR
    return image[start:start + length]


def fat_entry(image: bytes, cluster: int) -> int:
    fat_offset = FAT32_RESERVED * SECTOR + cluster * 4
    return struct.unpack_from("<I", image, fat_offset)[0] & 0x0FFFFFFF


def verify_fat32_mirrors_and_fsinfo(image: bytes) -> int:
    _, reserved, fats, sectors_per_fat, _ = fat32_geometry(image)
    if fats != 2:
        raise SystemExit("expected two FAT32 copies")
    fat_length = sectors_per_fat * SECTOR
    first_start = reserved * SECTOR
    second_start = (reserved + sectors_per_fat) * SECTOR
    first = image[first_start:first_start + fat_length]
    second = image[second_start:second_start + fat_length]
    if first != second:
        raise SystemExit("FAT32 mirrors disagree after shell removal")
    free_count = sum(
        1 for cluster in range(2, FAT32_CLUSTER_COUNT + 2)
        if struct.unpack_from("<I", first, cluster * 4)[0] & 0x0FFFFFFF == 0
    )
    for sector in (1, 7):
        stored_free = struct.unpack_from("<I", image, sector * SECTOR + 488)[0]
        if stored_free != free_count:
            raise SystemExit(
                f"FAT32 FSInfo sector {sector} reports {stored_free} free clusters; expected {free_count}"
            )
    return free_count


def expect_absent(image: bytes, path: str) -> None:
    try:
        resolve(image, path)
    except SystemExit:
        return
    raise SystemExit(f"removed FAT32 path still resolves: {path}")


def cluster_offset(cluster: int) -> int:
    return (FAT32_DATA_START + cluster - 2) * SECTOR


def cluster_chain(image: bytes, cluster: int) -> list[int]:
    result: list[int] = []
    seen: set[int] = set()
    while cluster >= 2 and cluster < 0x0FFFFFF8:
        if cluster in seen:
            raise SystemExit(f"FAT32 cluster chain loops at {cluster}")
        seen.add(cluster)
        result.append(cluster)
        cluster = fat_entry(image, cluster)
    return result


def decode_short_alias(raw: bytes) -> str:
    base = raw[:8].decode("ascii", "replace").rstrip()
    extension = raw[8:11].decode("ascii", "replace").rstrip()
    return base if not extension else f"{base}.{extension}"


def directory_records(image: bytes, cluster: int) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    pending: list[tuple[int, list[int], int]] = []
    for directory_cluster in cluster_chain(image, cluster):
        data = image[cluster_offset(directory_cluster):cluster_offset(directory_cluster) + SECTOR]
        for offset in range(0, SECTOR, 32):
            raw = data[offset:offset + 32]
            first = raw[0]
            if first == 0:
                return records
            if first == 0xE5:
                pending.clear()
                continue
            attributes = raw[11]
            if attributes == 0x0F:
                ordinal = raw[0] & 0x1F
                units = [struct.unpack_from("<H", raw, unit_offset)[0] for unit_offset in LFN_OFFSETS]
                pending.append((ordinal, units, raw[13]))
                continue
            alias = raw[:11]
            short_name = decode_short_alias(alias)
            long_name = short_name
            if pending:
                checksum = lfn_checksum(alias)
                if all(item[2] == checksum for item in pending):
                    units = [unit for _, part, _ in sorted(pending) for unit in part]
                    trimmed = []
                    for unit in units:
                        if unit in (0, 0xFFFF):
                            break
                        trimmed.append(unit)
                    try:
                        long_name = bytes().join(struct.pack("<H", unit) for unit in trimmed).decode("utf-16le")
                    except UnicodeDecodeError:
                        long_name = short_name
            pending.clear()
            high = struct.unpack_from("<H", raw, 20)[0]
            low = struct.unpack_from("<H", raw, 26)[0]
            entry_cluster = (high << 16) | low
            size = struct.unpack_from("<I", raw, 28)[0]
            records.append({
                "name": long_name,
                "alias": short_name,
                "raw_alias": alias,
                "attributes": attributes,
                "cluster": entry_cluster,
                "size": size,
            })
    return records


def find_entry(image: bytes, parent_cluster: int, name: str) -> dict[str, object]:
    folded = name.casefold()
    for item in directory_records(image, parent_cluster):
        if str(item["name"]).casefold() == folded or str(item["alias"]).casefold() == folded:
            return item
    raise SystemExit(f"FAT32 entry not found: cluster={parent_cluster}, name={name!r}")


def resolve(image: bytes, path: str) -> dict[str, object]:
    components = [component for component in path.strip("/").split("/") if component]
    cluster = FAT32_ROOT_CLUSTER
    current: dict[str, object] | None = None
    for index, component in enumerate(components):
        current = find_entry(image, cluster, component)
        if index + 1 < len(components):
            if not int(current["attributes"]) & 0x10:
                raise SystemExit(f"FAT32 path component is not a directory: {component!r}")
            cluster = int(current["cluster"])
    if current is None:
        return {"name": "/", "alias": "/", "cluster": FAT32_ROOT_CLUSTER,
                "attributes": 0x10, "size": 0}
    return current


def read_file(image: bytes, path: str) -> tuple[int, bytes]:
    entry = resolve(image, path)
    if int(entry["attributes"]) & 0x10:
        raise SystemExit(f"expected a file, found a directory: {path}")
    size = int(entry["size"])
    data = bytearray()
    for cluster in cluster_chain(image, int(entry["cluster"])):
        data.extend(image[cluster_offset(cluster):cluster_offset(cluster) + SECTOR])
        if len(data) >= size:
            break
    return int(entry["cluster"]), bytes(data[:size])


def read_directory_dotdot(image: bytes, directory_cluster: int) -> int:
    data = image[cluster_offset(directory_cluster):cluster_offset(directory_cluster) + SECTOR]
    if data[0:11] != b".          " or data[32:43] != b"..         ":
        raise SystemExit("moved directory lost its dot entries")
    return ((struct.unpack_from("<H", data, 32 + 20)[0] << 16)
            | struct.unpack_from("<H", data, 32 + 26)[0])


def expect_file(image: bytes, path: str, cluster: int, expected: bytes) -> None:
    actual_cluster, data = read_file(image, path)
    if actual_cluster != cluster or data != expected:
        raise SystemExit(f"{path}: expected cluster/data {cluster}/{expected!r}, got {actual_cluster}/{data!r}")


def fill_all_free_clusters(image: bytearray) -> None:
    _, reserved, fats, sectors_per_fat, _ = fat32_geometry(image)
    fat_length = sectors_per_fat * SECTOR
    for copy in range(fats):
        start = (reserved + copy * sectors_per_fat) * SECTOR
        for cluster in range(2, FAT32_CLUSTER_COUNT + 2):
            offset = start + cluster * 4
            if struct.unpack_from("<I", image, offset)[0] & 0x0FFFFFFF == 0:
                struct.pack_into("<I", image, offset, EOC)
        if copy:
            first_start = reserved * SECTOR
            first = image[first_start:first_start + fat_length]
            if image[start:start + fat_length] != first:
                raise SystemExit("test full-volume setup produced mismatched FAT mirrors")
    for sector in (1, 7):
        struct.pack_into("<I", image, sector * SECTOR + 488, 0)
        struct.pack_into("<I", image, sector * SECTOR + 492, 0xFFFFFFFF)


FIRST_REMOVED_CLUSTERS = (23, 24, 25, 26, 27, 28, 29)


def verify_first_boot(disk: Path, fat_before: bytes) -> None:
    image = disk.read_bytes()
    bps, reserved, fats, sectors_per_fat, _ = fat32_geometry(image)
    if bps != SECTOR or fats != 2:
        raise SystemExit("FAT32 boot geometry changed")
    expected_fat = bytearray(fat_before)
    for cluster in FIRST_REMOVED_CLUSTERS:
        struct.pack_into("<I", expected_fat, cluster * 4, 0)
    if fat32_fat(image, reserved, sectors_per_fat) != expected_fat:
        raise SystemExit("root-shell removals changed unexpected FAT32 allocation entries")
    if verify_fat32_mirrors_and_fsinfo(image) < 1:
        raise SystemExit("deleted clusters did not return to the FAT32 free pool")

    expect_file(image, "SAME2.TXT", 3, SAME_DATA)
    expect_file(image, "DEST/已移动 文件 😀.TXT", 4, UNICODE_DATA)
    expect_file(image, "DEST/Long Name.txt", 20, LONG_SOURCE_DATA)
    expect_file(image, "DEST/EXISTS.TXT", 16, EXISTS_DATA)
    expect_file(image, "SRC/TAKEN.TXT", 19, TAKEN_DATA)
    expect_file(image, "SHARED/相对 文件 😀.TXT", 22, RELATIVE_DATA)
    expect_file(image, "SRC/待删除 文件 😀.TXT", 17, ABSOLUTE_DELETE_DATA)
    expect_file(image, "DEST/移動 目录 😀/CHILD/KEEP.TXT", 12, NESTED_DATA)
    for path in ("EMPTY", "SHARED/删除 文件 😀.TXT", "SHARED/空 目录 😀", "待回收 树 😀"):
        expect_absent(image, path)
    for cluster in FIRST_REMOVED_CLUSTERS:
        if fat_entry(image, cluster) != 0:
            raise SystemExit(f"deleted FAT32 cluster {cluster} was not freed")
    if cluster_chain(image, 30) != list(range(30, 47)):
        raise SystemExit("over-limit tree chain changed after a rejected removal")
    if len(directory_records(image, 30)) != 258:
        raise SystemExit("over-limit tree contents changed after a rejected removal")

    existing_alias = resolve(image, "DEST/LONGNA~1.TXT")
    if int(existing_alias["cluster"]) != 15:
        raise SystemExit("existing short alias was overwritten")
    long_target = resolve(image, "DEST/Long Name.txt")
    if long_target["raw_alias"] == b"LONGNA~1TXT":
        raise SystemExit("new LFN reused an occupied short alias")
    if int(resolve(image, "SRC/INNER2")["cluster"]) != 9:
        raise SystemExit("same-directory directory rename changed its cluster")
    if int(resolve(image, "DEST/移動 目录 😀")["cluster"]) != 8:
        raise SystemExit("cross-directory move changed the directory cluster")
    if read_directory_dotdot(image, 8) != 6:
        raise SystemExit("cross-directory directory move did not update '..'")


def run_first_boot(qemu: str, floppy: Path, disk: Path, work_dir: Path) -> None:
    image = disk.read_bytes()
    _, reserved, _, sectors_per_fat, _ = fat32_geometry(image)
    initial_fat = fat32_fat(image, reserved, sectors_per_fat)
    with QemuShell(qemu, floppy, disk, work_dir, "first") as shell:
        help_output = shell.command("help", b"Commands: help", "root-shell help")
        if b"rename SRC DST" not in help_output:
            raise SystemExit(f"root-shell help omitted the rename command: {help_output!r}")
        required_help = (
            b"fat32-rm FILE",
            b"fat32-rmdir DIR",
            b"fat32-rm-tree DIR",
            b"256 entries, 16 levels, 512 clusters",
            b"OS_ROOT-only",
            b"cwd-relative paths",
        )
        missing_help = [item for item in required_help if item not in help_output]
        if missing_help:
            raise SystemExit(f"root-shell help omitted FAT32 removal details {missing_help!r}: {help_output!r}")
        shell.command("rename", b"usage: rename SRC DST", "rename usage")
        shell.command("mkdir SHARED", b"directory created", "prepare FAT16 cwd")
        shell.command("touch LEGACY.TMP", b"empty file created", "legacy FAT16 touch")
        shell.command("rm LEGACY.TMP", b"file removed", "legacy FAT16 rm remains unchanged")
        shell.command("mkdir LEGACYDIR", b"directory created", "legacy FAT16 mkdir")
        shell.command("rmdir LEGACYDIR", b"directory removed", "legacy FAT16 rmdir remains unchanged")
        shell.command("cd SHARED", None, "enter shared cwd")
        shell.command('rename REL.TXT "相对 文件 😀.TXT"', b"path moved", "cwd-relative Unicode rename")
        shell.command('fat32-rm "删除 文件 😀.TXT"', b"FAT32 file removed", "cwd-relative Unicode FAT32 unlink")
        shell.command('fat32-rmdir "空 目录 😀"', b"FAT32 empty directory removed", "cwd-relative Unicode FAT32 rmdir")
        shell.command("fat32-rmdir .", b"root, . and .. cannot be removed", "FAT32 dot refusal")
        shell.command("cd", None, "return to root cwd")
        shell.command("rename SAME.TXT SAME2.TXT", b"path moved", "same-directory 8.3 file rename")
        shell.command('rename "SRC/文档 空 😀.TXT" "DEST/已移动 文件 😀.TXT"',
                      b"path moved", "cross-directory Unicode LFN file rename")
        shell.command("rename SRC/LONG-SRC.TXT DEST/LONGNA~1.TXT",
                      b"path already exists", "short-alias collision rejection")
        shell.command('rename SRC/LONG-SRC.TXT "DEST/Long Name.txt"',
                      b"path moved", "LFN rename after alias collision")
        shell.command("fat32-rm MISSING.TXT", b"file not found", "missing FAT32 file")
        shell.command("fat32-rm EMPTY", b"fat32-rm removes files only", "FAT32 unlink rejects directory")
        shell.command("fat32-rmdir SRC/TAKEN.TXT", b"path is not a directory", "FAT32 rmdir rejects file")
        shell.command("fat32-rmdir SHARED", b"directory is not empty", "FAT32 rmdir rejects nonempty directory")
        shell.command("fat32-rmdir EMPTY", b"FAT32 empty directory removed", "absolute FAT32 empty-directory removal")
        shell.command('fat32-rm-tree "待回收 树 😀"', b"FAT32 directory tree removed", "recursive Unicode FAT32 removal")
        shell.command("fat32-rm-tree OVERLIM",
                      b"tree exceeds the safe removal bounds; nothing was removed", "bounded removal rejects 256 children")
        shell.command("fat32-rm-tree /", b"root, . and .. cannot be removed", "FAT32 root refusal")
        shell.command('fat32-rm "unterminated', b"usage: fat32-rm FILE", "malformed quoted path")
        shell.command("fat32-rm " + "x" * 620, b"invalid FAT32 path", "near-640-byte FAT32 path")
        shell.command("rename SRC/INNER SRC/INNER2", b"path moved", "same-directory directory rename")
        shell.command("rename SRC/PARENT SRC/PARENT/CHILD/LOOP",
                      b"cannot move a directory into itself or a descendant", "descendant rejection")
        shell.command('rename SRC/PARENT "DEST/移動 目录 😀"',
                      b"path moved", "cross-directory directory move")
        shell.command("rename SRC/TAKEN.TXT DEST/EXISTS.TXT",
                      b"path already exists", "existing destination rejection")
        shell.command("rename . ROOT-OUT", b"root and dot entries cannot be moved", "dot source rejection")
        shell.command("rename SAME2.TXT ..", b"root and dot entries cannot be moved", "root destination rejection")
        shell.command('rename "SRC/LONG-SRC.TXT" "DEST/Unused.txt" extra',
                      b"usage: rename SRC DST", "extra-argument parser rejection")
    verify_first_boot(disk, initial_fat)


def run_cold_boot(qemu: str, floppy: Path, disk: Path, work_dir: Path) -> None:
    image = bytearray(disk.read_bytes())
    fill_all_free_clusters(image)
    if verify_fat32_mirrors_and_fsinfo(image) != 0:
        raise SystemExit("full-volume fixture still has free clusters")
    disk.write_bytes(image)
    _, reserved, _, sectors_per_fat, _ = fat32_geometry(image)
    full_fat_before = fat32_fat(image, reserved, sectors_per_fat)
    with QemuShell(qemu, floppy, disk, work_dir, "cold") as shell:
        shell.command('fat32-rm-tree "待回收 树 😀"', b"file not found", "cold-boot removal persistence")
        shell.command('fat32-rm "SRC/待删除 文件 😀.TXT"', b"FAT32 file removed",
                      "unlink succeeds on a FAT32 volume with no free clusters")
        shell.command('rename "DEST/已移动 文件 😀.TXT" "DEST/冷启动 😀.TXT"',
                      b"path moved", "cold-boot persisted source lookup and rename")
    image = disk.read_bytes()
    _, reserved, _, sectors_per_fat, _ = fat32_geometry(image)
    fat = fat32_fat(image, reserved, sectors_per_fat)
    expected_fat = bytearray(full_fat_before)
    struct.pack_into("<I", expected_fat, 17 * 4, 0)
    if fat != expected_fat:
        raise SystemExit("cold-boot unlink changed unexpected FAT32 allocation entries")
    if verify_fat32_mirrors_and_fsinfo(image) != 1:
        raise SystemExit("cold-boot unlink did not restore exactly one free FAT32 cluster")
    expect_absent(image, "SRC/待删除 文件 😀.TXT")
    expect_file(image, "DEST/冷启动 😀.TXT", 4, UNICODE_DATA)
    expect_file(image, "DEST/Long Name.txt", 20, LONG_SOURCE_DATA)
    expect_file(image, "DEST/EXISTS.TXT", 16, EXISTS_DATA)
    expect_file(image, "SRC/TAKEN.TXT", 19, TAKEN_DATA)
    expect_file(image, "DEST/移動 目录 😀/CHILD/KEEP.TXT", 12, NESTED_DATA)
    if read_directory_dotdot(image, 8) != 6:
        raise SystemExit("directory parent link did not persist across cold boot")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--floppy", type=Path, required=True)
    parser.add_argument("--fat16-root", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()

    disk = args.work_dir / "northstar-fat32-root-shell.raw"
    build_hybrid_disk(args.fat16_root, disk)
    run_first_boot(args.qemu, args.floppy, disk, args.work_dir)
    run_cold_boot(args.qemu, args.floppy, disk, args.work_dir)
    print("BIOS/QEMU FAT32 root-shell syscall-64/66/67/68 checks passed: quoted UTF-8/cwd paths, unlink/rmdir/tree removal and bounds, malformed/missing/type/root/dot errors, FAT16 rm/rmdir regressions, full-volume unlink and cluster recovery, FAT mirror/FSInfo checks, rename preservation, and cold-boot persistence")


if __name__ == "__main__":
    main()
