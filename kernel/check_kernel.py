#!/usr/bin/env python3
"""Static checks for the first Northstar freestanding kernel artifact."""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

MULTIBOOT2_MAGIC = 0xE85250D6
MULTIBOOT2_BOOT_MAGIC = 0x36D76289
HEADER_LIMIT = 32 * 1024


def readelf(*args: str, elf: Path) -> str:
    return subprocess.check_output(["readelf", *args, str(elf)], text=True)


def fail(message: str) -> None:
    raise SystemExit(f"kernel-check: {message}")


def main() -> int:
    if len(sys.argv) != 2:
        fail("usage: check_kernel.py PATH_TO_ELF")
    elf = Path(sys.argv[1])
    if not elf.is_file():
        fail(f"missing ELF: {elf}")

    data = elf.read_bytes()
    if data[:4] != b"\x7fELF":
        fail("artifact is not ELF")
    if data[4] != 2 or data[5] != 1:
        fail("kernel must be a little-endian 64-bit ELF")

    header = readelf("-h", elf=elf)
    if "Machine:                           Advanced Micro Devices X86-64" not in header:
        fail("ELF machine is not x86-64")

    symbols = readelf("-s", elf=elf)
    for required in ("_start", "kernel_main"):
        if required not in symbols:
            fail(f"missing required symbol: {required}")
    start_line = next((line for line in symbols.splitlines() if " _start" in line), None)
    if start_line is None:
        fail("missing _start symbol address")
    start_address = int(start_line.split()[1], 16)
    entry_line = next((line for line in header.splitlines() if "Entry point address:" in line), None)
    if entry_line is None or int(entry_line.split()[-1], 16) != start_address:
        fail("ELF entry point does not match _start")

    sections = readelf("-S", elf=elf)
    for required in (".multiboot", ".text", ".bss"):
        if required not in sections:
            fail(f"missing required section: {required}")

    offset = data.find(struct.pack("<I", MULTIBOOT2_MAGIC))
    if offset < 0:
        fail("Multiboot2 magic not found")
    if offset >= HEADER_LIMIT:
        fail("Multiboot2 header is outside the first 32 KiB")
    if offset % 8:
        fail("Multiboot2 header is not 8-byte aligned")
    if offset + 16 > len(data):
        fail("truncated Multiboot2 header")

    magic, architecture, length, checksum = struct.unpack_from("<IIII", data, offset)
    if architecture != 0:
        fail(f"unsupported Multiboot2 architecture field: {architecture}")
    if length < 16 or length % 8:
        fail("Multiboot2 header length is invalid")
    if offset + length > len(data):
        fail("truncated Multiboot2 header tags")
    if (magic + architecture + length + checksum) & 0xFFFFFFFF:
        fail("Multiboot2 header checksum is invalid")
    if data[offset + length - 8 : offset + length] != b"\x00\x00\x00\x00\x08\x00\x00\x00":
        fail("Multiboot2 end tag is missing")

    print(f"kernel-check: OK ({elf}, Multiboot2 header offset {offset})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
