#!/usr/bin/env python3
"""Strict BIOS/QEMU tests for read-only xHCI USB mass-storage FAT16 boot."""
from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path

QEMU, TIMEOUT, VALID_BUILD_S, NO_DEVICE_BUILD_S, WORK_S = sys.argv[1:]
VALID_BUILD = Path(VALID_BUILD_S)
NO_DEVICE_BUILD = Path(NO_DEVICE_BUILD_S)
WORK = Path(WORK_S)
SECTOR_BYTES = 512
TOTAL_SECTORS = 32768
FAT_SECTORS = 128
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR_BYTES
DATA_START = 1 + 2 * FAT_SECTORS + ROOT_SECTORS


def require_file(path: Path, label: str) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise RuntimeError(f"missing or empty {label}: {path}")


def create_fat16_image(image_path: Path, elf_path: Path) -> tuple[int, int]:
    """Create the same 32,768-sector FAT16 geometry used by run-fat16-qemu.sh."""
    payload = elf_path.read_bytes()
    if not payload:
        raise RuntimeError(f"INIT.ELF is empty: {elf_path}")
    if len(payload) > 120 * SECTOR_BYTES:
        raise RuntimeError(f"INIT.ELF exceeds the BIOS staging limit: {len(payload)} bytes")

    cluster_count = TOTAL_SECTORS - DATA_START
    if not 4085 <= cluster_count <= 65524:
        raise RuntimeError(f"test geometry is not FAT16: {cluster_count} clusters")

    image = bytearray(TOTAL_SECTORS * SECTOR_BYTES)
    boot = memoryview(image)[:SECTOR_BYTES]
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"NORTHSTR"
    struct.pack_into("<H", boot, 11, SECTOR_BYTES)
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

    fat = bytearray(FAT_SECTORS * SECTOR_BYTES)
    struct.pack_into("<HH", fat, 0, 0xFFF8, 0xFFFF)
    file_sectors = (len(payload) + SECTOR_BYTES - 1) // SECTOR_BYTES
    if file_sectors + 2 > cluster_count:
        raise RuntimeError("INIT.ELF exceeds the FAT16 data region")
    for index in range(file_sectors):
        cluster = index + 2
        following = cluster + 1 if index + 1 < file_sectors else 0xFFFF
        struct.pack_into("<H", fat, cluster * 2, following)

    for copy in range(2):
        start = (1 + copy * FAT_SECTORS) * SECTOR_BYTES
        image[start:start + len(fat)] = fat

    root_start = (1 + 2 * FAT_SECTORS) * SECTOR_BYTES
    root = memoryview(image)[root_start:root_start + ROOT_SECTORS * SECTOR_BYTES]
    root[0:11] = b"INIT    ELF"
    root[11] = 0x20
    struct.pack_into("<H", root, 26, 2)
    struct.pack_into("<I", root, 28, len(payload))

    for index in range(file_sectors):
        chunk = payload[index * SECTOR_BYTES:(index + 1) * SECTOR_BYTES]
        offset = (DATA_START + index) * SECTOR_BYTES
        image[offset:offset + len(chunk)] = chunk

    image_path.write_bytes(image)
    return len(payload), zlib.crc32(payload) & 0xFFFFFFFF


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def drive_path(path: Path) -> str:
    # QEMU drive key/value syntax uses a doubled comma to quote commas in paths.
    return str(path).replace(",", ",,")


def qemu_args(floppy: Path, serial: Path, usb_image: Path | None = None,
              mouse_only: bool = False) -> list[str]:
    args = [
        QEMU,
        "-machine", "pc,accel=tcg,i8042=off",
        "-cpu", "max",
        "-m", "64M",
        "-drive", f"file={drive_path(floppy)},format=raw,if=floppy",
        "-boot", "order=a",
        "-serial", f"file:{drive_path(serial)}",
        "-monitor", "none",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        # This first BOT slice supports USB 2.0; QEMU otherwise connects usb-storage
        # at SuperSpeed when a USB 3.x root port is available.
        "-device", "qemu-xhci,id=xhci,p3=0",
    ]
    if usb_image is not None:
        args += [
            "-drive",
            f"file={drive_path(usb_image)},format=raw,if=none,id=usbdisk,readonly=on",
            "-device", "usb-storage,drive=usbdisk,bus=xhci.0,port=1",
        ]
    elif mouse_only:
        args += ["-device", "usb-mouse,bus=xhci.0,port=1"]
    return args


def run_qemu(label: str, floppy: Path, serial: Path,
             usb_image: Path | None = None, mouse_only: bool = False) -> tuple[int, bytes]:
    serial.parent.mkdir(parents=True, exist_ok=True)
    serial.unlink(missing_ok=True)
    args = qemu_args(floppy, serial, usb_image, mouse_only)
    # These explicit arguments intentionally include no IDE, VirtIO, NVMe, or
    # other runtime data drive; only the BIOS floppy and (positive case) USB disk.
    try:
        result = subprocess.run(
            ["timeout", TIMEOUT, *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"could not start QEMU scenario {label}: {exc}") from exc

    transcript = serial.read_bytes() if serial.exists() else b""
    print(f"\n===== QEMU {label} serial transcript (exit {result.returncode}) =====")
    sys.stdout.flush()
    sys.stdout.buffer.write(transcript)
    if transcript and not transcript.endswith(b"\n"):
        sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()
    if result.stderr:
        print(f"===== QEMU {label} stderr =====", file=sys.stderr)
        sys.stderr.buffer.write(result.stderr)
        if not result.stderr.endswith(b"\n"):
            sys.stderr.buffer.write(b"\n")
    return result.returncode, transcript


def reject_kernel_failure(label: str, transcript: bytes) -> None:
    if re.search(rb"NORTHSTAR_KERNEL_(?:FAIL|PANIC)", transcript):
        raise RuntimeError(f"{label}: kernel emitted FAIL/PANIC")
    if not transcript:
        raise RuntimeError(f"{label}: serial transcript is empty")


def require_once(transcript: bytes, marker: bytes, label: str) -> None:
    count = transcript.count(marker)
    if count != 1:
        raise RuntimeError(f"{label}: expected exactly one {marker!r}, found {count}")


def positive_case() -> None:
    floppy = VALID_BUILD / "northstar-kernel.img"
    elf = VALID_BUILD / "northstar-user-a.elf"
    image = WORK / "usb-fat16.raw"
    serial = WORK / "positive-usb-msc.serial"
    require_file(floppy, "BIOS floppy image")
    require_file(elf, "northstar-user-a.elf")
    if floppy.stat().st_size != 2880 * SECTOR_BYTES:
        raise RuntimeError(f"malformed BIOS floppy image size: {floppy.stat().st_size}")

    expected_bytes, expected_crc = create_fat16_image(image, elf)
    expected_hash = sha256(image)
    status, transcript = run_qemu("positive-usb-msc", floppy, serial, usb_image=image)
    after_hash = sha256(image)
    if after_hash != expected_hash:
        raise RuntimeError(
            f"read-only USB image changed during QEMU: before={expected_hash} after={after_hash}"
        )
    reject_kernel_failure("positive-usb-msc", transcript)
    if status != 33:
        raise RuntimeError(f"positive-usb-msc: QEMU exited {status}, expected debug-exit status 33")

    lines = transcript.splitlines()
    xhci_ready = [
        line for line in lines
        if re.fullmatch(rb"NORTHSTAR_XHCI_MSC_READY .+ protocol=bot readonly=1", line)
    ]
    if len(xhci_ready) != 1:
        raise RuntimeError(
            "positive-usb-msc: expected one NORTHSTAR_XHCI_MSC_READY record ending "
            f"in 'protocol=bot readonly=1', found {xhci_ready!r}"
        )

    for marker in (
        b"NORTHSTAR_USB_MSC_READY sectors=32768 sector_bytes=512 lun=0 transport=bot readonly=1",
        b"NORTHSTAR_STORAGE_BACKEND_READY kind=usb_msc readonly=1",
        b"NORTHSTAR_USB_MSC_READONLY_OK write_sector=blocked write_sectors=blocked flush=blocked bot_commands_unchanged=1 data_unchanged=1",
        b"NORTHSTAR_CPL3_SCHEDULER_OK",
    ):
        require_once(transcript, marker, "positive-usb-msc")

    expected_loaded = (
        f"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF bytes={expected_bytes} "
        f"crc32=0x00000000{expected_crc:08x} readonly=1 source=usb_msc"
    ).encode("ascii")
    require_once(transcript, expected_loaded, "positive-usb-msc exact INIT.ELF evidence")
    loaded_lines = [line for line in lines if line.startswith(b"NORTHSTAR_FAT16_FILE_LOADED ")]
    if loaded_lines != [expected_loaded]:
        raise RuntimeError(
            "positive-usb-msc: FAT16 load evidence did not exactly match the source ELF; "
            f"expected={expected_loaded!r}, got={loaded_lines!r}"
        )
    print(
        f"PASS: positive USB MSC FAT16 load: bytes={expected_bytes} "
        f"crc32=0x{expected_crc:08x} image_sha256={expected_hash}"
    )


def negative_case(label: str, mouse_only: bool = False) -> None:
    floppy = NO_DEVICE_BUILD / "northstar-kernel.img"
    serial = WORK / f"{label}.serial"
    require_file(floppy, "no-device BIOS floppy image")
    if floppy.stat().st_size != 2880 * SECTOR_BYTES:
        raise RuntimeError(f"malformed BIOS floppy image size: {floppy.stat().st_size}")
    status, transcript = run_qemu(label, floppy, serial, mouse_only=mouse_only)
    reject_kernel_failure(label, transcript)
    if status != 39:
        raise RuntimeError(f"{label}: QEMU exited {status}, expected debug-exit status 39")
    require_once(transcript, b"NORTHSTAR_FAT16_REJECTED reason=Device", label)

    forbidden_prefixes = (
        b"NORTHSTAR_FAT16_FILE_LOADED",
        b"NORTHSTAR_USB_MSC_READY",
        b"NORTHSTAR_STORAGE_BACKEND_READY",
        b"NORTHSTAR_XHCI_MSC_READY",
    )
    lines = transcript.splitlines()
    for prefix in forbidden_prefixes:
        found = [line for line in lines if line.startswith(prefix)]
        if found:
            raise RuntimeError(f"{label}: forbidden success evidence {found!r}")
    if mouse_only:
        require_once(
            transcript,
            b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=no_boot_keyboard fallback=ps2",
            label,
        )
    print(f"PASS: {label}: FAT16 storage was rejected fail-closed (status 39)")


def main() -> None:
    require_file(VALID_BUILD / "northstar-kernel.img", "valid BIOS floppy image")
    require_file(NO_DEVICE_BUILD / "northstar-kernel.img", "no-device BIOS floppy image")
    positive_case()
    negative_case("no-usb-device")
    negative_case("mouse-only", mouse_only=True)
    print("NORTHSTAR_XHCI_MASS_STORAGE_QEMU_OK positive_usb_bot=1 readonly=1 no_device=1 mouse_only=1")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
