#!/usr/bin/env python3
"""Generate assembly fixtures for the boot.S E820 stack coverage validator."""
from pathlib import Path
import struct
import sys

MAGIC = 0x30323845
START = 0x00100000
END = 0x00140000
MID = 0x00120000

def interval(start, end, kind=1, attrs=1):
    return start, end - start, kind, attrs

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

def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify_boot_stack_e820_qemu.py OUTPUT_DIR")
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).resolve().parents[1] / "src" / "boot.S"
    text = source.read_text()
    begin = text.index("    /* Verify continuous enabled-RAM coverage")
    end = text.index(".Lboot_stack_e820_reject:", begin)
    fragment = text[begin:end]
    manifest = []
    for name, entries, accept, override in cases():
        header = struct.pack("<IIII", override.get("magic", MAGIC), override.get("status", 0), override.get("count", len(entries)), override.get("stride", 24))
        records = b"".join(struct.pack("<QQII", *record) for record in entries)
        table = header + records
        asm = f""".code32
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
        (out / f"{name}.S").write_text(asm)
        manifest.append(f"{name} {'accepted' if accept else 'rejected'}")
    (out / "cases.tsv").write_text("\n".join(manifest) + "\n")
    print(f"Generated {len(manifest)} synthetic BIOS E820 assembly cases")

if __name__ == "__main__":
    main()
