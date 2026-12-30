#!/usr/bin/env python3
"""Exercise OS_ROOT FAT32 shell operations in real BIOS/QEMU boots."""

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
import zlib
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
JOURNAL_MARKER = b"NSFATJNL"
JOURNAL_DESCRIPTOR = b"NSJDIR02"
JOURNAL_IMAGES = 8

SAME_DATA = b"same-directory-83-data\n"
UNICODE_DATA = b"cross-dir-LFN-emoji-payload\n"
ALIAS_EXISTING_DATA = b"preserve-target-alias\n"
EXISTS_DATA = b"preexisting-destination\n"
LONG_SOURCE_DATA = b"long-source-data\n"
TAKEN_DATA = b"source-not-overwritten\n"
RELATIVE_DATA = b"cwd-relative-data\n"
NESTED_DATA = b"nested-directory-data\n"
FRAGMENTED_DATA = bytes((index * 37 + 11) & 0xFF for index in range(8193))
OVERSIZED_DATA = bytes((index * 29 + 7) & 0xFF for index in range(61441))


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
    count = (len(units) + 12) // 13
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


def v2_journal_marker() -> bytes:
    marker = bytearray(SECTOR)
    marker[:8] = JOURNAL_MARKER
    struct.pack_into("<HHHHH", marker, 8, 2, 4, 8, 8, 8)
    struct.pack_into("<I", marker, SECTOR - 4, zlib.crc32(marker[:SECTOR - 4]))
    return bytes(marker)


def verify_clean_v2_journal(image: bytes, label: str) -> None:
    reserved = struct.unpack_from("<H", image, 14)[0]
    fsinfo = struct.unpack_from("<H", image, 48)[0]
    backup_boot = struct.unpack_from("<H", image, 50)[0]
    backup_fsinfo = backup_boot + fsinfo if backup_boot not in (0, 0xFFFF) else 0xFFFF
    journal_sectors = {2, 3, 4, *range(8, 8 + JOURNAL_IMAGES)}
    protected_sectors = {fsinfo, backup_boot, backup_fsinfo}
    if reserved < 16 or any(sector >= reserved for sector in journal_sectors):
        raise SystemExit(f"{label}: V2 journal layout lies outside reserved sectors")
    if journal_sectors & protected_sectors:
        raise SystemExit(f"{label}: V2 journal overlaps FSInfo/backup sectors {journal_sectors & protected_sectors}")
    marker = v2_journal_marker()
    if image[2 * SECTOR:3 * SECTOR] != marker or image[3 * SECTOR:4 * SECTOR] != marker:
        raise SystemExit(f"{label}: V2 journal marker pair is absent, mismatched, or invalid")
    descriptor = image[4 * SECTOR:5 * SECTOR]
    if descriptor != bytes(SECTOR):
        raise SystemExit(f"{label}: V2 journal descriptor is not clear: {descriptor[:16]!r}")


def export_host_committed_rename(work_dir: Path) -> Path:
    """Create a genuine committed V2 crash-cut image using the host crash harness."""
    root = Path(__file__).resolve().parent.parent
    test_source = root / "tests" / "fat32_crash_tests.rs"
    harness = work_dir / "fat32-crash-export-tests"
    snapshot = work_dir / "fat32-v2-committed-rename.raw"
    command = ["rustc", "--edition=2021", "--test", str(test_source), "-o", str(harness)]
    subprocess.run(command, cwd=root, check=True)
    environment = os.environ.copy()
    environment["NORTHSTAR_FAT32_RENAME_CUT_IMAGE"] = str(snapshot)
    subprocess.run(
        [str(harness), "--exact", "optionally_export_v2_rename_recovery_snapshot_for_bios_qemu",
         "--nocapture"],
        cwd=root,
        env=environment,
        check=True,
    )
    if not snapshot.is_file() or snapshot.stat().st_size != FAT32_TOTAL_SECTORS * SECTOR:
        raise SystemExit("host crash harness did not export the expected full FAT32 crash image")
    return snapshot


def expected_recovered_snapshot(snapshot: Path, work_dir: Path) -> Path:
    image = bytearray(snapshot.read_bytes())
    if image[:3] != b"\xeb\x58\x90" or image[3:11] != b"NORTHSTR":
        raise SystemExit("host crash snapshot has an unexpected FAT32 boot sector")
    total_sectors = struct.unpack_from("<I", image, 32)[0]
    data_start = struct.unpack_from("<H", image, 14)[0] + 2 * struct.unpack_from("<I", image, 36)[0]
    if total_sectors * SECTOR != len(image):
        raise SystemExit("host crash snapshot BPB size does not match its exported image")
    verify_marker = image[2 * SECTOR:3 * SECTOR]
    if (verify_marker[:8] != JOURNAL_MARKER
            or struct.unpack_from("<H", verify_marker, 8)[0] != 2
            or struct.unpack_from("<I", verify_marker, SECTOR - 4)[0]
            != zlib.crc32(verify_marker[:SECTOR - 4])
            or image[3 * SECTOR:4 * SECTOR] != verify_marker):
        raise SystemExit("exported host crash snapshot does not carry a valid V2 marker pair")
    descriptor = bytes(image[4 * SECTOR:5 * SECTOR])
    if descriptor[:8] != JOURNAL_DESCRIPTOR:
        raise SystemExit("host crash harness did not export a committed V2 directory transaction")
    if struct.unpack_from("<HH", descriptor, 8) != (2, 1):
        raise SystemExit("exported V2 descriptor has an unexpected version/state")
    count = struct.unpack_from("<H", descriptor, 12)[0]
    volume_start, descriptor_total, descriptor_data_start = struct.unpack_from("<III", descriptor, 16)
    if not 1 <= count <= JOURNAL_IMAGES or (volume_start, descriptor_total, descriptor_data_start) != (0, total_sectors, data_start):
        raise SystemExit("exported V2 descriptor geometry/count does not match the host image")
    if struct.unpack_from("<I", descriptor, SECTOR - 4)[0] != zlib.crc32(descriptor[:SECTOR - 4]):
        raise SystemExit("exported V2 descriptor checksum is invalid")
    targets: set[int] = set()
    unapplied_targets = 0
    for index in range(count):
        entry = 32 + index * 12
        target, payload_index, reserved, checksum = struct.unpack_from("<IHHI", descriptor, entry)
        if (target < data_start or target >= total_sectors or payload_index >= count
                or reserved != 0 or target in targets):
            raise SystemExit(f"invalid target in host V2 descriptor entry {index}")
        payload = bytes(image[(8 + payload_index) * SECTOR:(9 + payload_index) * SECTOR])
        if zlib.crc32(payload) != checksum:
            raise SystemExit(f"host V2 image sector {payload_index} CRC does not match descriptor")
        if bytes(image[target * SECTOR:(target + 1) * SECTOR]) != payload:
            unapplied_targets += 1
        image[target * SECTOR:(target + 1) * SECTOR] = payload
        targets.add(target)
    if unapplied_targets == 0:
        raise SystemExit("exported V2 crash cut has no unapplied home-sector redo")
    image[4 * SECTOR:5 * SECTOR] = bytes(SECTOR)
    expected = work_dir / "fat32-v2-committed-rename.expected.raw"
    expected.write_bytes(image)
    return expected


def verify_host_snapshot_names(image: bytes, label: str, expected_new: bool) -> None:
    root_cluster = struct.unpack_from("<I", image, 44)[0] & 0x0FFFFFFF
    data_start = struct.unpack_from("<H", image, 14)[0] + 2 * struct.unpack_from("<I", image, 36)[0]
    root_offset = (data_start + root_cluster - 2) * SECTOR
    root = image[root_offset:root_offset + SECTOR]
    if len(root) != SECTOR:
        raise SystemExit(f"{label}: root directory cluster is truncated")
    names = set()
    for offset in range(0, SECTOR, 32):
        entry = root[offset:offset + 32]
        if entry[0] == 0:
            break
        if entry[0] != 0xE5 and entry[11] != 0x0F:
            names.add(entry[:11])
    old_present = b"OLD     BIN" in names
    new_present = b"NEW     BIN" in names
    if old_present == new_present:
        raise SystemExit(f"{label}: expected exactly one of OLD.BIN/NEW.BIN, got old={old_present} new={new_present}")
    if new_present != expected_new:
        raise SystemExit(f"{label}: expected {'NEW.BIN' if expected_new else 'OLD.BIN'} state")
    selected = b"NEW     BIN" if expected_new else b"OLD     BIN"
    entry = next(root[offset:offset + 32] for offset in range(0, SECTOR, 32)
                 if root[offset] not in (0, 0xE5) and root[offset:offset + 11] == selected)
    cluster = ((struct.unpack_from("<H", entry, 20)[0] << 16)
               | struct.unpack_from("<H", entry, 26)[0])
    size = struct.unpack_from("<I", entry, 28)[0]
    if size != 14 or cluster < 2:
        raise SystemExit(f"{label}: renamed file metadata is wrong: cluster={cluster} size={size}")
    cluster_offset = (data_start + cluster - 2) * SECTOR
    if image[cluster_offset:cluster_offset + 14] != b"rename payload":
        raise SystemExit(f"{label}: renamed file payload does not match the original file")


def run_committed_recovery(qemu: str, floppy: Path, fat16_root: Path, work_dir: Path) -> None:
    snapshot = export_host_committed_rename(work_dir)
    committed = snapshot.read_bytes()
    verify_host_snapshot_names(committed, "pre-recovery committed snapshot", expected_new=False)
    expected_committed = expected_recovered_snapshot(snapshot, work_dir).read_bytes()
    recovery_disk = work_dir / "fat32-v2-committed-rename-hybrid.raw"
    build_hybrid_disk(fat16_root, recovery_disk)
    hybrid = bytearray(recovery_disk.read_bytes())
    # Keep the normal BIOS/QEMU hybrid partition table and appended FAT16 volume,
    # but install every exported host FAT32 sector (except the partition-table
    # bytes in sector zero) unchanged into the bootable disk.
    hybrid[:446] = committed[:446]
    hybrid[SECTOR:len(committed)] = committed[SECTOR:]
    recovery_disk.write_bytes(hybrid)
    expected_hybrid = bytearray(hybrid)
    expected_hybrid[:446] = expected_committed[:446]
    expected_hybrid[SECTOR:len(expected_committed)] = expected_committed[SECTOR:]
    # Exercise mount/replay through a real BIOS boot and OS_ROOT shell, not a host remount.
    with QemuShell(qemu, floppy, recovery_disk, work_dir, "committed-recovery") as shell:
        shell.command("help", b"Commands: help", "committed V2 journal recovery shell")
        shell.command("rename OLD.BIN RECOVER.BIN", b"error: file not found",
                      "missing-source FAT32 rename triggers committed V2 replay through OS_ROOT ABI")
    after = recovery_disk.read_bytes()
    if after != expected_hybrid:
        mismatch = next((i for i, (actual, wanted) in enumerate(zip(after, expected_hybrid)) if actual != wanted), None)
        raise SystemExit(f"BIOS recovery image differs from exact V2 redo expectation at byte {mismatch}")
    verify_clean_v2_journal(after, "post-recovery host crash image")
    verify_host_snapshot_names(after, "post-recovery host crash image", expected_new=True)
    print("BIOS/QEMU V2 replay applied an unapplied directory-sector redo from a committed rename: OLD.BIN absent, NEW.BIN payload intact, exact image comparison passed, descriptor clear")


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
    clusters = (3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15, 16, 19, 20, 22)
    for cluster in clusters:
        set_fat(cluster, EOC)
    fragmented_clusters = [21, 23, *range(25, 55, 2)]
    for index, cluster in enumerate(fragmented_clusters):
        next_cluster = fragmented_clusters[index + 1] if index + 1 < len(fragmented_clusters) else EOC
        set_fat(cluster, next_cluster)
    oversized_clusters = list(range(100, 221))
    for index, cluster in enumerate(oversized_clusters):
        next_cluster = oversized_clusters[index + 1] if index + 1 < len(oversized_clusters) else EOC
        set_fat(cluster, next_cluster)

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
    marker = v2_journal_marker()
    image[2 * SECTOR:3 * SECTOR] = marker
    image[3 * SECTOR:4 * SECTOR] = marker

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
    ]))
    write_cluster(5, directory_bytes([
        (None, b".          ", 0x10, 5, 0),
        (None, b"..         ", 0x10, 0, 0),
        (None, b"PARENT     ", 0x10, 8, 0),
        (None, b"INNER      ", 0x10, 9, 0),
        ("文档 空 😀.TXT", b"DOCSPA~1TXT", 0x20, 4, len(UNICODE_DATA)),
        (None, b"LONG-SRCTXT", 0x20, 20, len(LONG_SOURCE_DATA)),
        (None, b"TAKEN   TXT", 0x20, 19, len(TAKEN_DATA)),
        (None, b"FRAGGED BIN", 0x20, fragmented_clusters[0], len(FRAGMENTED_DATA)),
        (None, b"OVERSIZEBIN", 0x20, oversized_clusters[0], len(OVERSIZED_DATA)),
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
    ]))
    write_cluster(11, directory_bytes([
        (None, b".          ", 0x10, 11, 0),
        (None, b"..         ", 0x10, 8, 0),
        (None, b"KEEP    TXT", 0x20, 12, len(NESTED_DATA)),
    ]))

    contents = {
        3: SAME_DATA,
        4: UNICODE_DATA,
        12: NESTED_DATA,
        15: ALIAS_EXISTING_DATA,
        16: EXISTS_DATA,
        19: TAKEN_DATA,
        20: LONG_SOURCE_DATA,
        22: RELATIVE_DATA,
    }
    for cluster, data in contents.items():
        write_cluster(cluster, data)
    for index, cluster in enumerate(fragmented_clusters):
        start = index * SECTOR
        write_cluster(cluster, FRAGMENTED_DATA[start:start + SECTOR])
    for index, cluster in enumerate(oversized_clusters):
        start = index * SECTOR
        write_cluster(cluster, OVERSIZED_DATA[start:start + SECTOR])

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
    first = image[start:start + length]
    second_start = start + length
    second = image[second_start:second_start + length]
    if first != second:
        raise SystemExit("FAT32 allocation copies are not mirrored")
    return first


def fat_entry(image: bytes, cluster: int) -> int:
    fat_offset = FAT32_RESERVED * SECTOR + cluster * 4
    return struct.unpack_from("<I", image, fat_offset)[0] & 0x0FFFFFFF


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


def verify_first_boot(disk: Path, fat_after_copy: bytes) -> None:
    image = disk.read_bytes()
    verify_clean_v2_journal(image, "root-shell first boot")
    bps, reserved, fats, sectors_per_fat, _ = fat32_geometry(image)
    if bps != SECTOR or fats != 2:
        raise SystemExit("FAT32 boot geometry changed")
    if fat32_fat(image, reserved, sectors_per_fat) != fat_after_copy:
        raise SystemExit("a rename changed FAT32 allocation chains")

    expect_file(image, "SAME2.TXT", 3, SAME_DATA)
    expect_file(image, "DEST/已移动 文件 😀.TXT", 4, UNICODE_DATA)
    expect_file(image, "DEST/Long Name.txt", 20, LONG_SOURCE_DATA)
    expect_file(image, "DEST/EXISTS.TXT", 16, EXISTS_DATA)
    expect_file(image, "SRC/TAKEN.TXT", 19, TAKEN_DATA)
    expect_file(image, "SHARED/相对 文件 😀.TXT", 22, RELATIVE_DATA)
    expect_file(image, "DEST/移動 目录 😀/CHILD/KEEP.TXT", 12, NESTED_DATA)

    source_cluster, source_data = read_file(image, "SRC/FRAGGED.BIN")
    copy_cluster, copied_data = read_file(image, "DEST/FRAGCOPY.BIN")
    if source_data != FRAGMENTED_DATA or copied_data != FRAGMENTED_DATA:
        raise SystemExit("FAT32 cp did not preserve the full fragmented file contents")
    if set(cluster_chain(image, source_cluster)) & set(cluster_chain(image, copy_cluster)):
        raise SystemExit("FAT32 cp reused source clusters instead of creating an independent copy")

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


def run_first_boot(qemu: str, floppy: Path, disk: Path, work_dir: Path) -> bytes:
    image = disk.read_bytes()
    _, reserved, _, sectors_per_fat, _ = fat32_geometry(image)
    initial_fat = fat32_fat(image, reserved, sectors_per_fat)
    with QemuShell(qemu, floppy, disk, work_dir, "first") as shell:
        help_output = shell.command("help", b"Commands: help", "root-shell help")
        if b"rename SRC DST" not in help_output:
            raise SystemExit(f"root-shell help omitted the rename command: {help_output!r}")
        if b"FAT32 cp streams in 512-byte chunks" not in help_output:
            raise SystemExit(f"root-shell help omitted FAT32 cp details: {help_output!r}")
        shell.command("cp", b"usage: cp SRC DST", "cp usage")
        shell.command("cp SRC/FRAGGED.BIN DEST/FRAGCOPY.BIN", b"file copied",
                      "fragmented multi-chunk FAT32 file copy")
        shell.command("cp SRC/FRAGGED.BIN DEST/EXISTS.TXT", b"destination already exists",
                      "FAT32 cp no-overwrite rejection")
        shell.command("cp SRC/PARENT DEST/PARENT-COPY", b"cp requires a regular file",
                      "FAT32 cp directory rejection")
        shell.command("cp SRC/MISSING.TXT DEST/MISSING.TXT", b"file not found",
                      "missing FAT32 cp source")
        shell.command("cp SRC/OVERSIZE.BIN DEST/TOOLARGE.BIN",
                      b"file exceeds the 61440-byte copy limit", "oversized FAT32 cp source")
        if any(str(entry["alias"]).casefold() == "toolarge.bin"
               for entry in directory_records(disk.read_bytes(), 6)):
            raise SystemExit("FAT32 cp created a destination for an oversized source")
        copied_fat = fat32_fat(disk.read_bytes(), reserved, sectors_per_fat)
        if copied_fat == initial_fat:
            raise SystemExit("FAT32 cp did not allocate a separate destination chain")
        shell.command("rename", b"usage: rename SRC DST", "rename usage")
        shell.command("mkdir SHARED", b"directory created", "prepare FAT16 cwd")
        shell.command("cd SHARED", None, "enter shared cwd")
        shell.command('rename REL.TXT "相对 文件 😀.TXT"', b"path moved", "cwd-relative Unicode rename")
        shell.command("cd", None, "return to root cwd")
        shell.command("rename SAME.TXT SAME2.TXT", b"path moved", "same-directory 8.3 file rename")
        shell.command('rename "SRC/文档 空 😀.TXT" "DEST/已移动 文件 😀.TXT"',
                      b"path moved", "cross-directory Unicode LFN file rename")
        shell.command("rename SRC/LONG-SRC.TXT DEST/LONGNA~1.TXT",
                      b"path already exists", "short-alias collision rejection")
        shell.command('rename SRC/LONG-SRC.TXT "DEST/Long Name.txt"',
                      b"path moved", "LFN rename after alias collision")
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
    verify_first_boot(disk, copied_fat)
    return copied_fat


def run_cold_boot(qemu: str, floppy: Path, disk: Path, work_dir: Path,
                  initial_fat: bytes) -> None:
    with QemuShell(qemu, floppy, disk, work_dir, "cold") as shell:
        shell.command('rename "DEST/已移动 文件 😀.TXT" "DEST/冷启动 😀.TXT"',
                      b"path moved", "cold-boot persisted source lookup and rename")
    image = disk.read_bytes()
    verify_clean_v2_journal(image, "root-shell cold boot")
    _, reserved, _, sectors_per_fat, _ = fat32_geometry(image)
    fat = fat32_fat(image, reserved, sectors_per_fat)
    if fat != initial_fat:
        raise SystemExit("cold-boot rename changed FAT32 allocation chains")
    expect_file(image, "DEST/冷启动 😀.TXT", 4, UNICODE_DATA)
    expect_file(image, "DEST/Long Name.txt", 20, LONG_SOURCE_DATA)
    copied_cluster, copied_data = read_file(image, "DEST/FRAGCOPY.BIN")
    if copied_cluster == 0 or copied_data != FRAGMENTED_DATA:
        raise SystemExit("FAT32 copied file did not persist across cold boot")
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
    initial_fat = run_first_boot(args.qemu, args.floppy, disk, args.work_dir)
    run_cold_boot(args.qemu, args.floppy, disk, args.work_dir, initial_fat)
    run_committed_recovery(args.qemu, args.floppy, args.fat16_root, args.work_dir)
    print("BIOS/QEMU FAT32 root-shell checks passed: V2 journal enabled; short/Unicode/cross-directory file and directory moves; payload/source/dotdot persistence across cold boot; and exact host-generated committed-journal recovery")


if __name__ == "__main__":
    main()
