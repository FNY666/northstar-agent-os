#!/usr/bin/env python3
"""PE/DLL structural summary via LIEF (G1 format identification).

Verified against LIEF 1.0.0 (pip install lief) — note the API move: `magic`
and `bits` live on `optional_header` in 1.x, not on `header` as in 0.x.

Prints: format, arch, bits, subsystem, entrypoint, sections (name/vsize/rsize/
entropy/flags), imports, exports, signing and debug/PDB info.
Exits non-zero with a clear message on failure (these are the failure modes to
document).

Exit codes:
  0    -> exit 0   the PE was read
  2    -> exit 2   no path was given, or LIEF is not installed
  3    -> exit 3   LIEF could not read the file
  4    -> exit 4   LIEF read the file but it is not a PE

A MISSING ARGUMENT IS ANSWERED, NOT TRACED BACK
-----------------------------------------------
MEASURED 2026-12-14 (round 18): the path was read as a bare
`sys.argv[1]`, so running the tool with no argument produced

    IndexError: list index out of range

as a TRACEBACK -- while the tool's own docstring says it "exits
non-zero with a clear message on failure".  The contract was already
stated; only the code was missing.
"""
import os
import sys

try:
    import lief
except ImportError:
    print("LIEF not installed: pip install lief")
    sys.exit(2)

if len(sys.argv) < 2:
    print("usage: pe_info.py <path-to-pe>")
    sys.exit(2)

path = sys.argv[1]
if not os.path.exists(path):
    print("not found: %s" % path)
    sys.exit(3)
if os.path.isdir(path):
    print("not a file: %s" % path)
    sys.exit(3)
try:
    pe = lief.parse(path)
except Exception as e:  # noqa
    print(f"LIEF parse failed for {path}: {e!r}")
    sys.exit(3)

if pe is None:
    print(f"LIEF could not parse {path} (not a PE?)")
    sys.exit(4)

oh = pe.optional_header
magic = str(oh.magic)
fmt = "PE32+" if "PE32_PLUS" in magic else "PE32"
bits = 64 if "PE32_PLUS" in magic else 32
machine = {
    "MACHINE_TYPES.AMD64": "x86-64",
    "MACHINE_TYPES.I386": "i386",
    "MACHINE_TYPES.ARM64": "ARM64",
    "MACHINE_TYPES.ARM": "ARM",
}.get(str(pe.header.machine), str(pe.header.machine))

print(f"format={fmt} machine={machine} bits={bits}")
print(f"entrypoint=0x{oh.addressof_entrypoint:x} imagebase=0x{pe.imagebase:x}")
print(f"subsystem={oh.subsystem}")
# LIEF 1.0 dropped the `is_dll` property, and `header.characteristics` is a hex
# string like '8226' — so test the flag list instead.
_char_flags = [str(f) for f in pe.header.characteristics_list]
is_dll = any(f.endswith(".DLL") for f in _char_flags)
print(f"is_dll={is_dll} characteristics={pe.header.characteristics} has_signatures={pe.has_signatures} has_debug={pe.has_debug}")
print(f"has_imports={pe.has_imports} has_exports={pe.has_exports} has_tls={pe.has_tls}")
print(f"nx={pe.has_nx} rich_header={pe.has_rich_header} relocations={pe.has_relocations}")
print(f"timestamp={pe.header.time_date_stamps}")
print(f"libraries={list(pe.libraries)}")
pdb = pe.codeview_pdb
if pdb:
    print(f"pdb={pdb}")
print("--- sections ---")
for s in pe.sections:
    print(
        f"  {s.name:<10} vsize=0x{s.virtual_size:x} rsize=0x{s.sizeof_raw_data:x} "
        f"vaddr=0x{s.virtual_address:x} entropy={s.entropy:.2f} chars=0x{s.characteristics:x}"
    )
print("--- imports ---")
for imp in pe.imports:
    names = ", ".join(e.name for e in list(imp.entries)[:12])
    print(f"  {imp.name}: {names}")
print("--- exports ---")
n = 0
for exp in pe.exported_functions:
    print(f"  {exp.name} @0x{exp.address:x}")
    n += 1
    if n >= 25:
        print("  ... (truncated)")
        break
if n == 0:
    print("  (none)")
