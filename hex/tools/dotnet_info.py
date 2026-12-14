#!/usr/bin/env python3
"""Managed (.NET) assembly summary — G1/G2 for .NET DLLs and EXEs.

Uses dnfile (metadata reader) + pefile (PE headers). Prints the CLR header,
runtime version, metadata streams, and the type/method tables.

Failure modes handled explicitly (these are the ones worth documenting):
  - file is a PE but not a .NET assembly  -> exit 3
  - dnfile cannot read the metadata       -> exit 4
  - no path was given                      -> exit 2

Exit codes:
  0    -> exit 0   the assembly was read
  2    -> exit 2   no path was given, or dnfile is not installed
  3    -> exit 3   the file is not a PE, or is not a .NET assembly
  4    -> exit 4   dnfile could not read the metadata

A MISSING ARGUMENT IS ANSWERED, NOT TRACED BACK
-----------------------------------------------
MEASURED 2026-12-14 (round 18): the path was read as a bare
`sys.argv[1]`, so running the tool with no argument produced

    IndexError: list index out of range

as a TRACEBACK -- while the docstring above lists the failure modes
EXPLICITLY, and a missing path was not among them.  Every other failure
of this tool is a stated exit code; this one was a crash.
"""
import os
import sys

import pefile

try:
    import dnfile
except ImportError:
    print("dnfile not installed: pip install dnfile")
    sys.exit(2)

if len(sys.argv) < 2:
    print("usage: dotnet_info.py <path-to-assembly>")
    sys.exit(2)

path = sys.argv[1]
if not os.path.exists(path):
    print("not found: %s" % path)
    sys.exit(3)
if os.path.isdir(path):
    print("not a file: %s" % path)
    sys.exit(3)

try:
    pe = pefile.PE(path, fast_load=True)
except Exception as e:  # noqa
    print(f"pefile parse failed: {e!r}")
    sys.exit(3)

# CLR runtime header is data directory index 14.
clr_dir = None
try:
    clr_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
except Exception:
    pass

if clr_dir is None or clr_dir.VirtualAddress == 0:
    print("NOT_DOTNET: no CLR runtime header (data directory 14 is empty)")
    sys.exit(3)

print(f"machine=0x{pe.FILE_HEADER.Machine:x} "
      f"timestamp={pe.FILE_HEADER.TimeDateStamp} "
      f"entrypoint=0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:x} "
      f"imagebase=0x{pe.OPTIONAL_HEADER.ImageBase:x}")
print(f"subsystem={pe.OPTIONAL_HEADER.Subsystem} "
      f"dll={bool(pe.FILE_HEADER.Characteristics & 0x2000)}")
print(f"clr_rva=0x{clr_dir.VirtualAddress:x} clr_size=0x{clr_dir.Size:x}")

try:
    dn = dnfile.dnPE(path)
except Exception as e:  # noqa
    print(f"dnfile failed to read metadata: {e!r}")
    sys.exit(4)

net = getattr(dn, "net", None)
if net is None:
    print("dnfile: no CLR metadata parsed")
    sys.exit(4)

md = net.mdtables
print("--- metadata tables ---")
for name in ("Module", "TypeRef", "TypeDef", "MethodDef", "MemberRef",
             "Field", "ManifestResource", "Assembly", "AssemblyRef",
             "StandAloneSig", "CustomAttribute"):
    t = getattr(md, name, None)
    if t is not None and hasattr(t, "rows"):
        print(f"  {name}: {len(t.rows)}")

print("--- assembly refs ---")
for row in (getattr(md, "AssemblyRef", None).rows if getattr(md, "AssemblyRef", None) else []):
    print(f"  {row.Name}")

print("--- types (first 40) ---")
td = getattr(md, "TypeDef", None)
if td:
    for i, row in enumerate(td.rows[:40]):
        ns = str(row.TypeNamespace or "")
        nm = str(row.TypeName or "")
        print(f"  {ns + '.' if ns else ''}{nm}")
    if len(td.rows) > 40:
        print(f"  ... ({len(td.rows)} total)")

print("--- resources ---")
mr = getattr(md, "ManifestResource", None)
if mr:
    for row in mr.rows[:20]:
        print(f"  {row.Name} offset=0x{row.Offset:x}")
    if len(mr.rows) > 20:
        print(f"  ... ({len(mr.rows)} total)")
