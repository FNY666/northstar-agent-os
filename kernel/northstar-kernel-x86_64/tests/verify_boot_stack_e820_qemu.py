#!/usr/bin/env python3
"""Execute the exact boot.S E820 stack-validation fragment against synthetic BIOS maps."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

MAGIC = 0x30323845
START = 0x00100000
END = 0x00140000
MID = 0x00120000


def interval(base: int, end: int, kind: int = 1, attrs: int = 1) -> tuple[int, int, int, int]:
    return base, end - base, kind, attrs


def cases():
    whole = interval(START, END)
    left = interval(START, MID)
    right = interval(MID, END)
    return [
        ("single-enabled-range", [whole], True, {}),
        ("adjacent-ordered", [left, right], True, {}),
        ("adjacent-reversed", [right, left], True, {}),
        ("maximum-reversed-chain", [(START + i * 8192, 8192, 1, 1) for i in range(31, -1, -1)], True, {}),
        ("one-byte-hole", [interval(MID, END), interval(START, MID - 1)], False, {}),
        ("reserved-overlap", [whole, (END - 1, 1, 2, 1)], False, {}),
        ("disabled-ram-overlap", [(START, 1, 1, 0), whole], False, {}),
        ("reserved-outside", [(END, 1, 2, 1), whole, (START - 1, 1, 2, 1)], True, {}),
        ("range-above-4g-outside", [(1 << 32, START, 2, 1), whole], True, {}),
        ("uncovered-tail", [left], False, {}),
        ("bad-signature", [whole], False, {"magic": 0}),
        ("unsupported-map", [whole], False, {"status": 1}),
        ("bad-entry-stride", [whole], False, {"stride": 20}),
        ("missing-entries", [whole], False, {"count": 0}),
        ("too-many-entries", [whole], False, {"count": 33}),
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-x86_64"))
    parser.add_argument("--as", dest="assembler", default=os.environ.get("NORTHSTAR_X86_AS") or shutil.which("x86_64-linux-gnu-as") or shutil.which("as"))
    parser.add_argument("--ld", dest="linker", default=os.environ.get("NORTHSTAR_X86_LD") or shutil.which("x86_64-linux-gnu-ld") or shutil.which("ld"))
    parser.add_argument("--boot-source", type=Path, default=Path(__file__).parents[1] / "src" / "boot.S")
    args = parser.parse_args()
    if not args.assembler or not args.linker or not shutil.which(args.qemu):
        raise SystemExit("GNU as, GNU ld and QEMU are required")
    source = args.boot_source.read_text()
    begin = source.index("    /* Verify continuous enabled-RAM coverage")
    end = source.index(".Lboot_stack_e820_reject:", begin)
    fragment = source[begin:end]
    failures = []
    with tempfile.TemporaryDirectory(prefix="northstar-e820-stack-") as tmp:
        work = Path(tmp)
        for name, entries, expect_accept, override in cases():
            magic = override.get("magic", MAGIC)
            status = override.get("status", 0)
            count = override.get("count", len(entries))
            stride = override.get("stride", 24)
            header = struct.pack("<IIII", magic, status, count, stride)
            records = b"".join(struct.pack("<QQII", *record) for record in entries)
            table = header + records
            assembly = f""".code32
.section .text
.balign 4
.long 0x1badb002, 0, -0x1badb002
.global _start
_start:
    cli
    cld
    movl $map, %esi
    movl $0x700, %edi
    movl $4, %ecx
    rep movsl
    movl $0x1000, %edi
    movl ${6 * len(entries)}, %ecx
    rep movsl
""" + fragment + """
.Lboot_stack_e820_reject:
    movl $0x11, %eax
    outl %eax, $0xf4
    hlt
.Lboot_stack_e820_ok:
    movl $0x10, %eax
    outl %eax, $0xf4
    hlt
map:
    .byte """ + ",".join(str(byte) for byte in table) + "\n"
            obj = work / "case.o"
            elf = work / "case.elf"
            subprocess.run([args.assembler, "--32", "-o", str(obj), "-"], input=assembly.encode(), check=True, cwd=work)
            subprocess.run([args.linker, "-m", "elf_i386", "-Ttext", "0x300000", "-e", "_start", "-o", str(elf), str(obj)], check=True, cwd=work)
            try:
                run = subprocess.run([args.qemu, "-machine", "pc,accel=tcg", "-m", "32M", "-display", "none", "-monitor", "none", "-serial", "none", "-kernel", str(elf), "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=8)
            except subprocess.TimeoutExpired:
                raise SystemExit(f"{name}: validation did not terminate")
            if run.returncode not in (33, 35):
                raise SystemExit(f"{name}: unexpected QEMU status {run.returncode}: {run.stderr.decode(errors='replace')}")
            accepted = run.returncode == 33
            good = accepted == expect_accept
            print(f"{name}: {'accepted' if accepted else 'rejected'} — {'PASS' if good else 'FAIL'}", flush=True)
            if not good:
                failures.append(name)
    if failures:
        print("FAILURES:", ", ".join(failures))
        return 1
    print(f"PASS: {len(cases())} real-assembly E820 stack-map cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
