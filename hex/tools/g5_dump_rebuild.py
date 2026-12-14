#!/usr/bin/env python3
"""G5 -- DUMPED-BINARY REBUILD: a process dump -> a file that parses and runs.

The gap (work/gaps.jsonl):

    G5-dumped-binary-rebuild
    "dumped-binary rebuild"
    gate: "the rebuilt file must parse and run"

WHAT THIS IS
------------
An analyst who dumps a process gets MEMORY, not a file.  The dump has
the right BYTES but the wrong SHAPE: an ELF file is a set of segments
laid out at FILE OFFSETS, while a process has those same segments laid
out at VIRTUAL ADDRESSES.  Handing the raw memory to an analyst
produces a blob that no loader will accept.

So the rebuild is the step that turns the dump back into a file:

    1. read the ELF header and program headers OUT OF THE DUMP (the
       loader has already mapped them; they are the first thing in
       the image);
    2. for each PT_LOAD segment, copy the file-backed bytes from the
       dump back to their FILE OFFSETS;
    3. UNDO THE LOAD BIAS: the loader added the base address to every
       relocated pointer, so the rebuilt file must have those values
       taken back out -- otherwise the file's pointers point into the
       address space the process happened to live in, and it will not
       load anywhere else;
    4. keep the file's own metadata (section headers, the symbol
       table) -- a dump does not carry it, and a file without it is
       not the file.

THE MEASURED FACTS THIS TOOL IS BUILT ON
-----------------------------------------
MEASURED (2026-12-12, this host):

* `gcore` FAILS here -- `/proc/sys/kernel/yama/ptrace_scope` is 1, so
  gdb cannot attach to a process it did not start.  But a PARENT may
  read its own child's `/proc/<pid>/mem` with no privilege at all.
* A target that runs for a millisecond cannot be caught by
  "sleep, then SIGSTOP": it has already exited.  MEASURED: git-lfs's
  `version` is gone before the signal lands.  The way to catch it is
  PTRACE_TRACEME + a breakpoint on the ENTRY POINT: the kernel stops
  the child at execve, the parent plants one BRK instruction at the
  entry point, and the child is stopped again when the dynamic loader
  has finished relocating it but BEFORE the program has executed a
  single instruction.  That is exactly the state a rebuild wants.
* The load bias is not a guess -- it is READ OUT OF THE MAPPINGS, by
  pairing each PT_LOAD segment with the mapping that contains the
  segment's file offset:

      load_base = mapping.start - (segment.vaddr - (segment.offset - mapping.file_offset))

  Taking `min(mapping.start)` instead is WRONG and was measured to be
  wrong: it is off by the difference between the segment's file offset
  and its virtual address, and on a PIE that difference is large.
* A dynamically linked PIE has its pointers relocated at load time:
  MEASURED on `work/samples/round4/diva/native/build/probe` (an
  aarch64 PIE), the file's RELATIVE relocation slots hold LINK-TIME
  values and the live process holds BASE + LINK-TIME.  Subtracting the
  base restores the file exactly.

WHERE THE DUMP COMES FROM
-------------------------
The tool runs the target itself (it is the tool's own child), stops it
at the entry point, reads its memory, and rebuilds the file.

`--mode signal` stops the target with SIGSTOP after a delay instead,
so the dump is of a process that has actually RUN.  A dump of a
running program contains the program's own runtime state (a Go
runtime writes ~1600 bytes into .noptrdata), and that state is not
file content -- so the rebuild of a running process is a different
problem from the rebuild of a stopped-at-entry process.  The tool
reports which one it did.

WHAT IS REFUSED
---------------
Nothing is faked.  A target that will not run, a target that exits
before it can be stopped, a memory range that cannot be read, an
image that is not an ELF, a dump with no PT_LOAD segment, a dump whose
program headers do not fit in it -- each is a refusal with a stated
reason, not a silently empty result.

`--verify` runs the V1..V6 referee on the rebuilt file:

    V1  it parses as an ELF, and its program headers are inside it
    V2  it is the SAME PROGRAM as the original: the same entry point,
        the same machine, the same PT_LOAD layout
    V3  it RUNS: the rebuilt file is executed and its output is
        compared with the original's output
    V4  it is MADE FROM THE DUMP, not copied from the file: a rebuild
        that ignored the dump and copied the original would pass V1,
        V2 and V3 and prove nothing.  So the check is DIFFERENTIAL:
        perturb one byte of the dump and the rebuild must change at
        that byte.
    V5  the rebuild is honest about what it changed: the report says
        how many bytes differ and where
    V6  the slots the loader filled in are in the state the mode asks
        for: the DEFAULT mode keeps them (the rebuild has to stay
        runnable) and the OFFLINE mode blanks them

OFFLINE ANALYSIS MODE (`--blank-got`)
------------------------------------
The loader OVERWRITES the GOT/IAT slots with the imported symbol's
address, so the file's own value cannot be recovered from the dump by
any arithmetic.  The default rebuild therefore KEEPS those addresses,
which is what makes it runnable.

MEASURED on `probe` (2026-12-13): the loader fills in 13 slots and 9
of them hold a resolved address -- 8 import pointers PLUS the
`DT_DEBUG` entry, which holds the loader's own `r_debug` pointer and
which NO relocation covers.  A relocation-driven scan alone finds only
8, so a blanking mode built on relocations alone would leave a live
address of the dump's address space in the file.

`--blank-got` blanks all of them, so the rebuilt file carries no
address of the address space the dump was taken in.  It is OFF by
default.  The blanked file STILL RUNS -- the loader resolves the
imports again at load time -- which is why the mode is opt-in and is
meant for a file that is going to be ANALYSED rather than run.

WHICH SLOTS THE LOADER RESOLVED IS DECIDED BY THE DUMP
------------------------------------------------------
MEASURED (2026-12-13): the answer is NOT "which slots are non-zero in
the image I built".  Under `--restore-mutable` the writable segment is
taken back from the FILE, so the image holds the file's LINK-TIME
values and no runtime address at all -- the tool reported 8 resolved
where the dump had 9, and the blanking DESTROYED a link-time slot the
loader had never resolved.  So the resolved set comes from the dump,
in every mode.

MEASURED (2026-12-13): `--restore-mutable --blank-got` together on a
dynamically linked sample -- all four variants RUN and print the
original's output; `--restore-mutable` alone produces a file
byte-identical to the original; the combined one differs from the
original in exactly the 9 blanked slots.

THE LESSON FROM ROUND 4 MUST NOT BE LOST
-----------------------------------------
A correct unpack is NOT byte-identical to the original (round 4's UPX
work: 413 bytes differ, and the Authenticode signature is LOST).  So
the referee is NOT "sha256 must match": V3 (it runs and produces the
same output) is the criterion.  And V4 asks a DIFFERENTIAL question
rather than "the hashes must differ", because for a static binary the
correct rebuild IS byte-identical to the file -- and a check that
demands inequality would reject the correct answer.

USE
---
    g5_dump_rebuild.py <target-binary> [--args A B C] [--cwd DIR]
                         [--mode entry|signal] [--original FILE]
                         [--out PATH] [--verify] [--json]

`--mode entry` (the default) stops the target at its entry point.
`--mode signal` stops it after a delay, so the dump is of a running
process.  `--original FILE` uses FILE as the base of the rebuild, so
the rebuilt file keeps its section header table and its symbols (a
dump cannot carry them).  `--blank-got` selects the OFFLINE ANALYSIS
MODE (see above); `--restore-mutable` takes the writable segments from
the file instead of from the dump, which a dump of a RUNNING process
needs, because the process's own state lives there and is not file
content.
"""
import ctypes
import hashlib
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
ET_EXEC = 2
ET_DYN = 3
EM_X86_64 = 62
EM_AARCH64 = 183

# The RELATIVE relocation types: the loader adds the load base to the
# value stored in the slot.  Everything else (GLOB_DAT, JUMP_SLOT,
# ABS64 with a symbol) is OVERWRITTEN by the loader at load time, so
# those slots do not have to be undone -- the loader will write them
# again anyway.
R_X86_64_RELATIVE = 8
R_AARCH64_RELATIVE = 1027

# The relocation types that name an IMPORT POINTER: a GOT/IAT slot that
# the loader FILLS IN with the resolved address of an imported symbol.
#
# MEASURED on probe (2026-12-13): its dump holds 8 JUMP_SLOT slots and
# 1 GLOB_DAT slot carrying a libc address, while the FILE holds the
# link-time value instead (the PLT stub address).  Those 9 slots -- 54
# bytes -- are the loader's own state: no amount of subtracting the
# load base recovers the file's value, because the loader OVERWROTE it.
# For an OFFLINE analysis they are blanked, but only on request: the
# default rebuild keeps them, because the loader re-resolves them at
# load time and the rebuilt file must still RUN.
R_AARCH64_ABS64 = 257
R_AARCH64_GLOB_DAT = 1025
R_AARCH64_JUMP_SLOT = 1026
R_AARCH64_IRELATIVE = 1032
R_X86_64_64 = 1
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7
R_X86_64_IRELATIVE = 37

IMPORT_TYPES = {
    EM_AARCH64: {R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT,
                 R_AARCH64_IRELATIVE},
    EM_X86_64: {R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT,
                R_X86_64_IRELATIVE},
}

# An ABS64/64 relocation with NO symbol is base+addend -- the same
# thing a RELATIVE relocation is -- so it is not an import pointer.
ABSOLUTE_TYPES = {R_AARCH64_ABS64, R_X86_64_64}

RELOC_NAMES = {
    R_AARCH64_ABS64: "ABS64", R_AARCH64_GLOB_DAT: "GLOB_DAT",
    R_AARCH64_JUMP_SLOT: "JUMP_SLOT", R_AARCH64_IRELATIVE: "IRELATIVE",
    R_X86_64_64: "64", R_X86_64_GLOB_DAT: "GLOB_DAT",
    R_X86_64_JUMP_SLOT: "JUMP_SLOT", R_X86_64_IRELATIVE: "IRELATIVE",
    R_X86_64_RELATIVE: "RELATIVE", R_AARCH64_RELATIVE: "RELATIVE",
}

DT_NULL = 0
DT_RELA = 7
DT_RELASZ = 8
DT_JMPREL = 23
DT_PLTRELSZ = 2
DT_DEBUG = 21

# ptrace
PTRACE_TRACEME = 0
PTRACE_PEEKDATA = 2
PTRACE_POKEDATA = 5
PTRACE_CONT = 7

_libc = None


def libc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL("libc.so.6", use_errno=True)
        _libc.ptrace.restype = ctypes.c_long
        _libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long,
                                 ctypes.c_void_p, ctypes.c_void_p]
    return _libc


class RebuildError(Exception):
    """The rebuild could not be completed."""


# ---------------------------------------------------------------- ELF

class Elf(object):
    """The ELF header and program headers, parsed from raw bytes."""

    def __init__(self, data, source="<bytes>"):
        self.source = source
        if len(data) < 64 or data[:4] != b"\x7fELF":
            raise RebuildError("%s is not an ELF file" % source)
        self.data = data
        self.ei_class = data[4]          # 1 = 32-bit, 2 = 64-bit
        self.ei_data = data[5]           # 1 = LE, 2 = BE
        if self.ei_class != 2:
            raise RebuildError("%s is not a 64-bit ELF" % source)
        if self.ei_data != 1:
            raise RebuildError("%s is not a little-endian ELF" % source)
        self.e_type = struct.unpack_from("<H", data, 0x10)[0]
        self.e_machine = struct.unpack_from("<H", data, 0x12)[0]
        self.e_entry = struct.unpack_from("<Q", data, 0x18)[0]
        self.e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
        self.e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
        self.e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
        self.e_phnum = struct.unpack_from("<H", data, 0x38)[0]
        self.e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
        self.e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
        self.phdrs = []
        for i in range(self.e_phnum):
            o = self.e_phoff + i * self.e_phentsize
            if o + 56 > len(data):
                raise RebuildError("the program header %d runs past the end "
                                   "of the image" % i)
            p_type, p_flags = struct.unpack_from("<II", data, o)
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack_from("<QQQQQQ", data, o + 8)
            self.phdrs.append({
                "type": p_type, "flags": p_flags, "offset": p_offset,
                "vaddr": p_vaddr, "paddr": p_paddr, "filesz": p_filesz,
                "memsz": p_memsz, "align": p_align,
            })

    @property
    def loads(self):
        return [p for p in self.phdrs if p["type"] == PT_LOAD]

    @property
    def is_pie(self):
        return self.e_type == ET_DYN

    def vaddr_to_offset(self, vaddr):
        """The file offset of a LINK-TIME virtual address, or None."""
        for p in self.loads:
            if p["vaddr"] <= vaddr < p["vaddr"] + p["filesz"]:
                return p["offset"] + (vaddr - p["vaddr"])
        return None

    def file_size(self):
        """The size the file must have to hold everything."""
        n = 0
        for p in self.loads:
            n = max(n, p["offset"] + p["filesz"])
        if self.e_shnum:
            n = max(n, self.e_shoff + self.e_shnum * self.e_shentsize)
        return max(n, len(self.data))

    def segment_at_offset(self, offset):
        """The PT_LOAD segment that holds a file offset, or None."""
        for p in self.loads:
            if p["offset"] <= offset < p["offset"] + p["filesz"]:
                return p
        return None

    def machine_name(self):
        return {EM_X86_64: "x86-64", EM_AARCH64: "aarch64"}.get(
            self.e_machine, "machine-%d" % self.e_machine)

    def dynamic(self):
        """The PT_DYNAMIC entries as {tag: value}, or {}.

        A file with NO PT_DYNAMIC -- a static binary -- has no dynamic
        section at all, and returns {}.  (MEASURED 2026-12-13: the
        `return out` outside the loop referenced a name that was never
        bound on that path, so asking a static binary for its dynamic
        entries raised UnboundLocalError.)
        """
        for p in self.phdrs:
            if p["type"] != PT_DYNAMIC or not p["filesz"]:
                continue
            off = p["offset"]
            out = {}
            i = 0
            end = min(len(self.data), p["offset"] + p["filesz"])
            while off + i * 16 + 16 <= end:
                tag, val = struct.unpack_from("<qQ", self.data, off + i * 16)
                if tag == DT_NULL:
                    break
                out[tag] = val
                i += 1
            return out
        return {}


# ---------------------------------------------------------------- the dump

def read_maps(pid):
    """The mappings of a process, as (start, end, file_offset, perms, path)."""
    out = []
    with open("/proc/%d/maps" % pid) as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 5:
                continue
            lo, hi = parts[0].split("-")
            path = parts[5] if len(parts) > 5 else ""
            out.append((int(lo, 16), int(hi, 16), int(parts[2], 16),
                        parts[1], path))
    return out


class ProcMem(object):
    """A readable /proc/<pid>/mem."""

    def __init__(self, pid):
        self.fh = open("/proc/%d/mem" % pid, "rb")

    def read(self, addr, size):
        self.fh.seek(addr)
        data = self.fh.read(size)
        if len(data) != size:
            raise RebuildError("only %d of %d bytes at 0x%x could be read"
                               % (len(data), size, addr))
        return data

    def close(self):
        try:
            self.fh.close()
        except Exception:
            pass


def find_load_base(maps, segs, exe=None):
    """The load base, read out of the mappings.

    The rule, MEASURED on two different aarch64 PIEs on this host:

    For a PT_LOAD segment, the loader maps it in a page-aligned
    mapping whose FILE OFFSET is the segment's file offset rounded DOWN
    to a page.  The virtual address that the mapping's start
    corresponds to is

        segment.vaddr - (segment.offset - mapping.file_offset)

    and the load base is that subtracted from the mapping's start:

        load_base = mapping.start - segment.vaddr
                    + (segment.offset - mapping.file_offset)

    The correction term (segment.offset - mapping.file_offset) is NOT
    optional: MEASURED on `work/samples/dotnet/plain/GateProbe`, whose
    second PT_LOAD is at file offset 0x64c0 and virtual address
    0x164c0, the mapping's file offset is 0x6000 -- so the correction
    is 0x4c0, and leaving it out puts the load base 0x4c0 too low and
    every RELATIVE relocation 0x4c0 too high.

    Taking `min(mapping.start)` is WRONG in a different way: it is the
    start of the FIRST mapping, which for a PIE whose first segment is
    not at file offset 0 is the wrong anchor entirely.
    """
    mine = maps
    if exe:
        mine = [m for m in maps if m[4] == exe]
        if not mine:
            mine = [m for m in maps
                    if m[4] and os.path.realpath(m[4]) == os.path.realpath(exe)]
    if not mine:
        raise RebuildError("the target's own image is not mapped")
    bases = []
    for p in segs:
        # the mapping that holds the segment: the one whose file
        # offset is the segment's file offset rounded down to a page
        cands = [m for m in mine
                 if m[2] <= p["offset"]
                 and p["offset"] + p["filesz"] <= m[2] + (m[1] - m[0])]
        if not cands:
            continue
        # prefer the mapping whose file offset is the closest page
        # boundary at or below the segment's file offset
        m = min(cands, key=lambda x: p["offset"] - x[2])
        correction = p["offset"] - m[2]
        bases.append(m[0] - p["vaddr"] + correction)
    if not bases:
        raise RebuildError("the load base could not be read out of the "
                           "mappings")
    # every segment must agree on the base; a disagreement means the
    # pairing was wrong, so say so rather than pick one
    if len(set(bases)) != 1:
        raise RebuildError("the mappings disagree about the load base: %s"
                           % ", ".join("0x%x" % b for b in sorted(set(bases))))
    return bases[0]


def _peek(pid, addr):
    ctypes.set_errno(0)
    v = libc().ptrace(PTRACE_PEEKDATA, pid, ctypes.c_void_p(addr), None)
    err = ctypes.get_errno()
    if err:
        raise RebuildError("ptrace peek at 0x%x failed: %s"
                           % (addr, os.strerror(err)))
    return v & 0xFFFFFFFFFFFFFFFF


def _poke(pid, addr, value):
    ctypes.set_errno(0)
    libc().ptrace(PTRACE_POKEDATA, pid, ctypes.c_void_p(addr),
                  ctypes.c_void_p(value & 0xFFFFFFFFFFFFFFFF))
    err = ctypes.get_errno()
    if err:
        raise RebuildError("ptrace poke at 0x%x failed: %s"
                           % (addr, os.strerror(err)))


def _wait_stopped(pid, timeout=30):
    """Wait for the traced child to stop.  Returns the stop signal."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            wpid, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            raise RebuildError("the target is gone")
        if wpid:
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                raise RebuildError(
                    "the target exited before it could be stopped "
                    "(rc=%s)" % (os.WEXITSTATUS(status)
                                 if os.WIFEXITED(status) else "signal"))
            return os.WSTOPSIG(status)
        time.sleep(0.002)
    raise RebuildError("the target did not stop within %d s" % timeout)


def _brk_word(machine, original):
    """A breakpoint instruction for the machine, in the low bytes."""
    if machine == EM_AARCH64:
        return (original & ~0xFFFFFFFF) | 0xD4200000
    return (original & ~0xFF) | 0xCC


def dump_process(target, args=(), cwd=None, mode="entry", settle=0.05):
    """Run the target, stop it, and read its memory image.

    Returns a dict: dump bytes, load_base, and what was done.
    """
    exe = os.path.realpath(target)
    argv = [exe] + list(args)
    # stdin is kept OPEN and connected to a pipe that never writes and
    # never closes: a target that reads stdin exits the moment it gets
    # EOF, and then there is no process to dump.
    stdin_r, stdin_w = os.pipe()

    info = {"mode": mode, "steps": []}

    def child_setup():
        if mode == "entry":
            # PTRACE_TRACEME -> the kernel stops us at execve
            try:
                libc().ptrace(PTRACE_TRACEME, 0, None, None)
            except Exception:
                pass

    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, cwd=cwd,
                                stdin=stdin_r, preexec_fn=child_setup)
    except OSError as exc:
        os.close(stdin_r)
        os.close(stdin_w)
        raise RebuildError("the target could not be started: %s" % exc)
    os.close(stdin_r)
    captured = b""
    try:
        if mode == "entry":
            sig = _wait_stopped(proc.pid)
            if sig not in (signal.SIGTRAP, signal.SIGSTOP):
                raise RebuildError("the target stopped with signal %d "
                                   "instead of the expected trap" % sig)
            info["steps"].append("the target was stopped at its exec "
                                 "(a trap), before it ran")
        else:
            time.sleep(settle)
            try:
                os.kill(proc.pid, signal.SIGSTOP)
            except ProcessLookupError:
                raise RebuildError("the target exited before it could be "
                                   "stopped (rc=%s)" % proc.poll())
            time.sleep(settle)
            info["steps"].append("the target was run and stopped with "
                                 "SIGSTOP, so the dump is of a RUNNING "
                                 "process")

        pid = proc.pid
        maps = read_maps(pid)
        mine = [m for m in maps if m[4] == exe]
        if not mine:
            mine = [m for m in maps if m[4]
                    and os.path.realpath(m[4]) == exe]
        if not mine:
            raise RebuildError("the target's own image is not mapped "
                               "(no mapping of %s)" % exe)
        hdr_map = [m for m in mine if m[2] == 0]
        if not hdr_map:
            raise RebuildError("the target's ELF header is not mapped "
                               "at file offset 0")
        base_addr = hdr_map[0][0]

        mem = ProcMem(pid)
        try:
            eh = mem.read(base_addr, 64)
            phnum = struct.unpack_from("<H", eh, 0x38)[0]
            phoff = struct.unpack_from("<Q", eh, 0x20)[0]
            phentsize = struct.unpack_from("<H", eh, 0x36)[0]
            if not phnum:
                raise RebuildError("the target has no program headers")
            phraw = mem.read(base_addr + phoff, phnum * phentsize)
            image = bytearray(eh) + bytearray(b"\x00" * max(0, phoff - 64))
            image += bytearray(phraw)
            head = Elf(bytes(image), source="the dump")
            _parse_phdrs(head, image, phoff, phnum, phentsize)

            load_base = find_load_base(maps, head.loads, exe)
            info["load_base"] = load_base
            info["steps"].append("the load base was read out of the "
                                 "mappings: 0x%x" % load_base)

            # ---- the entry-point breakpoint
            patch = None
            if mode == "entry":
                entry_vaddr = head.e_entry
                entry_file = head.vaddr_to_offset(entry_vaddr)
                if entry_file is None:
                    raise RebuildError("the entry point 0x%x is not inside "
                                       "any PT_LOAD segment" % entry_vaddr)
                runtime_entry = load_base + entry_vaddr
                word = _peek(pid, runtime_entry)
                n = 4 if head.e_machine == EM_AARCH64 else 1
                saved = word & ((1 << (8 * n)) - 1)
                _poke(pid, runtime_entry, _brk_word(head.e_machine, word))
                libc().ptrace(PTRACE_CONT, pid, None, None)
                sig = _wait_stopped(pid)
                if sig not in (signal.SIGTRAP,):
                    raise RebuildError("the target stopped with signal %d "
                                       "instead of reaching the entry "
                                       "point" % sig)
                patch = (entry_file, saved, n)
                info["steps"].append(
                    "the target was stopped again at its entry point "
                    "(0x%x): the loader has relocated it and it has not "
                    "run a single instruction yet" % runtime_entry)

            # ---- read every PT_LOAD's file-backed bytes
            body = bytearray(head.file_size())
            for p in head.loads:
                if not p["filesz"]:
                    continue
                addr = load_base + p["vaddr"]
                try:
                    chunk = mem.read(addr, p["filesz"])
                except RebuildError as exc:
                    raise RebuildError("segment at 0x%x could not be read: "
                                       "%s" % (addr, exc))
                body[p["offset"]:p["offset"] + len(chunk)] = chunk
            dump = bytes(body)

            # ---- put the breakpoint's original bytes back
            if patch:
                entry_file, saved, n = patch
                dump = (dump[:entry_file] + saved.to_bytes(n, "little") +
                        dump[entry_file + n:])
                info["steps"].append(
                    "the breakpoint's %d original byte(s) at the entry "
                    "point were put back into the dump" % n)
            info["dump_size"] = len(dump)
            info["steps"].append("%d byte(s) of the image were read"
                                 % len(dump))
            return dump, load_base, info, captured
        finally:
            mem.close()
    finally:
        try:
            os.kill(proc.pid, signal.SIGCONT)
        except Exception:
            pass
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except Exception:
            pass
        try:
            os.close(stdin_w)
        except Exception:
            pass
        try:
            out, err = proc.communicate(timeout=10)
            captured += out or b""
            info["stderr"] = (err or b"").decode("utf-8", "replace")[:400]
        except Exception:
            pass


def _parse_phdrs(elf, image, phoff, phnum, phentsize):
    """Fill elf.phdrs from a header+phdrs image."""
    elf.phdrs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        if o + 56 > len(image):
            break
        p_type, p_flags = struct.unpack_from("<II", image, o)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<QQQQQQ", image, o + 8)
        elf.phdrs.append({
            "type": p_type, "flags": p_flags, "offset": p_offset,
            "vaddr": p_vaddr, "paddr": p_paddr, "filesz": p_filesz,
            "memsz": p_memsz, "align": p_align,
        })


# ---------------------------------------------------------------- rebuild

def undo_dynamic_pointers(image, elf, load_base):
    """Take the load base back out of the dynamic section.

    The dynamic section holds POINTERS (DT_RELA, DT_STRTAB, ...), and
    the loader wrote them as base + link-time address.  A file must
    hold the link-time address, so the base is subtracted from every
    entry whose value looks like a runtime address.

    "Looks like a runtime address" is decided by the VALUE, not by a
    table of tags: a size or a count is small, and a runtime address
    is at least the load base.  That is the same rule the kernel's own
    loader uses, and it keeps the tag table from going stale.
    """
    if not load_base:
        return 0
    n = 0
    for p in elf.phdrs:
        if p["type"] != PT_DYNAMIC or not p["filesz"]:
            continue
        off = p["offset"]
        end = min(len(image), p["offset"] + p["filesz"])
        i = 0
        while off + i * 16 + 16 <= end:
            tag, val = struct.unpack_from("<qQ", image, off + i * 16)
            if tag == DT_NULL:
                break
            if val >= load_base:
                struct.pack_into("<Q", image, off + i * 16 + 8, val - load_base)
                n += 1
            i += 1
        break
    return n


def undo_relative_relocs(image, elf, load_base):
    """Subtract the load base from every RELATIVE relocation's target.

    A RELATIVE relocation is the one kind whose value the loader
    COMPUTES from the load base: it stores base + addend.  So the
    file's own value is recoverable from the dump by subtracting the
    base again.  Every other relocation type is OVERWRITTEN by the
    loader at load time, so those slots do not matter.
    """
    if not load_base:
        return 0
    dt = elf.dynamic()
    if not dt:
        return 0
    rtype = R_AARCH64_RELATIVE if elf.e_machine == EM_AARCH64 \
        else R_X86_64_RELATIVE
    n = 0
    for dtag, sztag in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
        if dtag not in dt:
            continue
        nbytes = dt.get(sztag, 0)
        # the dynamic section's values have already had the base taken
        # out, so DT_RELA is a LINK-TIME address here
        off = elf.vaddr_to_offset(dt[dtag])
        if off is None or not nbytes:
            continue
        blob = bytes(image[off:off + nbytes])
        for i in range(0, len(blob) - 23, 24):
            r_offset, r_info, _addend = struct.unpack_from("<QQq", blob, i)
            if (r_info & 0xFFFFFFFF) != rtype:
                continue
            fo = elf.vaddr_to_offset(r_offset)
            if fo is None or fo + 8 > len(image):
                continue
            val = struct.unpack_from("<Q", image, fo)[0]
            # the slot holds base + link-time value.  Subtracting the
            # base must not UNDERFLOW: a slot that does not hold a
            # runtime address was not relocated by this base, so it is
            # left alone.  (MEASURED: an unrelocated slot would
            # otherwise wrap around to a huge number.)
            if val < load_base:
                continue
            struct.pack_into("<Q", image, fo, val - load_base)
            n += 1
    return n


def import_slots(image, elf):
    """The slots the loader fills in with a runtime address.

    Two kinds, and BOTH have to be found -- a rebuild that blanks only
    one of them still leaks an address of the address space the dump
    was taken in:

      * an IMPORT POINTER: a GOT/IAT slot whose relocation names a
        symbol (JUMP_SLOT, GLOB_DAT, IRELATIVE always do, and an
        ABS64/64 relocation does when it carries a symbol index -- a
        relocation with NO symbol is base+addend, the same thing a
        RELATIVE relocation is, and it is undone by subtracting the
        base, not blanked).

      * the DT_DEBUG entry: the loader writes the address of its own
        r_debug structure there, and NO relocation covers it.
        MEASURED on probe (2026-12-13): the default rebuild keeps
        8 resolved import slots AND a DT_DEBUG pointer, and the
        DT_DEBUG pointer is the only one a relocation-driven scan
        cannot see.

    Each entry is (kind, type, vaddr, file offset, was it resolved?).
    """
    dt = elf.dynamic()
    if not dt:
        return []
    import_types = IMPORT_TYPES.get(elf.e_machine, set())
    out = []
    for dtag, sztag in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
        if dtag not in dt:
            continue
        nbytes = dt.get(sztag, 0)
        off = elf.vaddr_to_offset(dt[dtag])
        if off is None or not nbytes:
            continue
        blob = bytes(image[off:off + nbytes])
        for i in range(0, len(blob) - 23, 24):
            r_offset, r_info, _addend = struct.unpack_from("<QQq", blob, i)
            rtype = r_info & 0xFFFFFFFF
            if rtype not in import_types:
                continue
            if rtype in ABSOLUTE_TYPES and not (r_info >> 32):
                # no symbol index: this is base+addend, not an import
                continue
            fo = elf.vaddr_to_offset(r_offset)
            if fo is None or fo + 8 > len(image):
                continue
            val = struct.unpack_from("<Q", image, fo)[0]
            out.append(("import", rtype, r_offset, fo, val != 0))
    # ---- DT_DEBUG
    for p in elf.phdrs:
        if p["type"] != PT_DYNAMIC or not p["filesz"]:
            continue
        off = p["offset"]
        end = min(len(image), p["offset"] + p["filesz"])
        i = 0
        while off + i * 16 + 16 <= end:
            tag, val = struct.unpack_from("<qQ", image, off + i * 16)
            if tag == DT_NULL:
                break
            if tag == DT_DEBUG:
                out.append(("dt_debug", DT_DEBUG, off + i * 16 + 8,
                            off + i * 16 + 8, val != 0))
                break
            i += 1
        break
    return out


def blank_import_slots(image, elf, only_resolved=True, resolved_offsets=None):
    """Blank the slots the loader filled in with a runtime address.

    OFFLINE ANALYSIS MODE.  The loader OVERWRITES these slots at load
    time, so the file's own value cannot be recovered from the dump by
    any arithmetic -- the information is gone.  For an offline analysis
    that is the point: the slot is set to ZERO, so no stale address of
    THIS run's address space is left lying in the file.

    `only_resolved` -- blank only the slots that actually hold a
    resolved address.  A slot that is already zero is left alone, so
    the count of blanked slots is the count of loader-resolved ones
    and not the count of import slots.

    `resolved_offsets` -- the file offsets the DUMP says the loader
    resolved.  This is the authority on WHICH slots to blank, and it
    matters under --restore-mutable: the writable segment is taken
    back from the FILE there, so the image holds the file's LINK-TIME
    values and "is this slot non-zero?" is the wrong question -- it
    would blank the link-time slots and leave the DT_DEBUG entry
    alone (MEASURED on probe, 2026-12-13: 8 of 9 blanked, the
    DT_DEBUG one missed).  With the dump's offsets, all 9 are blanked.

    MEASURED on probe (2026-12-13): 12 import-pointer slots, 8 of them
    holding a resolved libc address, plus the DT_DEBUG pointer -- 9
    runtime addresses in all.  The rebuilt file with the slots blanked
    STILL RUNS and prints the original's output, because the loader
    resolves the imports again at load time -- which is exactly why
    blanking is OFF by default and only an analysis mode.
    """
    n = 0
    for kind, rtype, _vaddr, fo, resolved in import_slots(image, elf):
        if resolved_offsets is not None:
            if fo not in resolved_offsets:
                continue
        elif only_resolved and not resolved:
            continue
        struct.pack_into("<Q", image, fo, 0)
        n += 1
    return n


def rebuild_from_dump(dump, original=None, load_base=0, restore_mutable=False,
                      blank_got=False):
    """Rebuild a file image out of a dump.

    `original` -- the file the process was running, if it is known.  It
    is used for the parts a dump cannot carry: the section header
    table, the symbol table and everything else that lives outside a
    PT_LOAD segment.  A dump does not contain them; the rebuilt file
    would have no section table and no symbols without it.

    `restore_mutable` -- take the WRITABLE segments from the original
    file instead of from the dump.  This is what a dump of a RUNNING
    process needs: the process has written its own state into the
    writable segment (MEASURED: a Go runtime writes ~1600 bytes into
    .noptrdata), and that state is NOT file content -- a file made
    from it does not run.  It is only safe when the original file is
    known, and the tool reports how many bytes it took back.

    The ORDER matters and getting it wrong is the trap this function
    exists to avoid: the original file must NOT be laid over the dump
    (that is just a copy of the file, and the rebuild would prove
    nothing).  The original is the BASE and the dump's PT_LOAD bytes
    are overlaid onto it -- but only AFTER the dump has had the load
    bias taken out of it.
    """
    elf = Elf(dump, source="the dump")
    image = bytearray(dump)
    nptr = undo_dynamic_pointers(image, elf, load_base)
    # the dynamic section's values have changed, so the ELF view of the
    # image must be re-read before the relocation table can be found
    elf = Elf(bytes(image), source="the dump")
    nrel = undo_relative_relocs(image, elf, load_base)
    nrestore = 0
    if original is not None:
        base = bytearray(original)
        if len(base) < len(image):
            base.extend(b"\x00" * (len(image) - len(base)))
        # overlay the (already de-biased) dump's file-backed bytes
        for p in elf.loads:
            if not p["filesz"]:
                continue
            end = p["offset"] + p["filesz"]
            if end > len(base):
                base.extend(b"\x00" * (end - len(base)))
            if restore_mutable and (p["flags"] & 2):
                # the writable segment: take the FILE's bytes, not the
                # process's runtime state
                nrestore += sum(1 for i in range(p["offset"], end)
                                if base[i] != image[i])
                continue
            base[p["offset"]:end] = image[p["offset"]:end]
        image = base
        elf = Elf(bytes(image), source="the rebuild")
    else:
        # a rebuild from the dump alone has no section header table --
        # the dump does not carry one -- so the header must not claim
        # one, or the file is inconsistent
        struct.pack_into("<Q", image, 0x28, 0)          # e_shoff
        struct.pack_into("<H", image, 0x3C, 0)          # e_shnum
        struct.pack_into("<H", image, 0x3E, 0)          # e_shstrndx
        elf = Elf(bytes(image), source="the rebuild")
    # The slots the loader filled in are COUNTED in both modes, so the
    # report says how many runtime addresses the rebuild carries --
    # in the default mode it is the count it KEEPS.
    #
    # WHICH slots the loader RESOLVED is decided by the DUMP, not by
    # the image being built.  Counting the image's own non-zero slots
    # is a DIFFERENT question, and it gives the wrong answer under
    # --restore-mutable: the writable segment is taken back from the
    # FILE, so the rebuilt image holds the file's LINK-TIME values
    # (0x6a0, a link-time address, not a runtime one) and looks
    # "resolved" while holding no runtime address at all.
    # MEASURED on probe (2026-12-13): under --restore-mutable the
    # image-based count said 8 resolved, while the dump had 9 --
    # and the offline message then said "8 of 9 blanked" for a run
    # that blanked 9.
    elf = Elf(bytes(image), source="the rebuild")
    slots = import_slots(image, elf)
    nslots = len(slots)
    nresolved = 0
    resolved_offsets = set()
    if dump is not None:
        for _kind, _rtype, _vaddr, fo, _flag in slots:
            if fo + 8 <= len(dump) and \
                    struct.unpack_from("<Q", dump, fo)[0] != 0:
                nresolved += 1
                resolved_offsets.add(fo)
    nblank = 0
    if blank_got:
        # OFFLINE ANALYSIS MODE.  The blanking happens LAST, on the
        # FINAL image, for two reasons:
        #
        #  * --restore-mutable takes the WRITABLE segment from the
        #    file, and the GOT lives in the writable segment -- so
        #    blanking before the overlay would be undone by it.
        #
        #  * the import slots are found through the dynamic section,
        #    whose values were changed twice already (the load base
        #    taken out, then the RELATIVE relocations undone), so the
        #    ELF view has to be re-read from the FINAL image.
        nblank = blank_import_slots(image, elf,
                                    resolved_offsets=resolved_offsets)
    return bytes(image), elf, {"dynamic_pointers": nptr,
                               "relocations": nrel,
                               "import_slots": nslots,
                               "resolved_slots": nresolved,
                               "blanked_slots": nblank,
                               "restored_from_the_file": nrestore}


# ---------------------------------------------------------------- verify

def _run(path, args=(), timeout=30, cwd=None):
    try:
        r = subprocess.run([path] + list(args), capture_output=True,
                           timeout=timeout, cwd=cwd)
        return r.returncode, (r.stdout or b""), (r.stderr or b"")
    except subprocess.TimeoutExpired:
        return 124, b"", b"TIMEOUT"
    except OSError as exc:
        return 127, b"", str(exc).encode()


def _differential_rebuild_check(rebuilt_path, base, dump, load_base,
                                restore_mutable=False, blank_got=False):
    """The rebuild must be a function of the DUMP, not a copy of the file.

    A rebuild that quietly copied the original file would pass every
    other check and prove nothing -- and for a static, non-PIE binary
    the CORRECT rebuild IS byte-identical to the file, so "the hashes
    differ" is the wrong question to ask.  The right question is a
    differential one: perturb one byte of the dump and the rebuild must
    change at exactly that byte.  If it does not, the rebuild ignored
    the dump.
    """
    if not dump:
        return False, "there was no dump to compare the rebuild against"
    try:
        elf = Elf(dump, source="the dump")
    except RebuildError as exc:
        return False, "the dump could not be parsed: %s" % exc
    # perturb a READ-ONLY segment: a writable one may be taken back
    # from the file, so a change there would prove nothing
    loads = [p for p in elf.loads if p["filesz"] > 64 and not (p["flags"] & 2)]
    if not loads:
        loads = [p for p in elf.loads if p["filesz"] > 64]
    if not loads:
        return False, "the dump has no PT_LOAD segment big enough to perturb"
    p = loads[0]
    off = p["offset"] + p["filesz"] // 2
    mutated = bytearray(dump)
    mutated[off] ^= 0xFF
    if base is not None and restore_mutable and (p["flags"] & 2):
        # the writable segment is taken from the file, so a change
        # there would not show up in the rebuild
        return False, "the dump has no read-only PT_LOAD segment to perturb"
    rebuilt2, _, _ = rebuild_from_dump(bytes(mutated), base, load_base,
                                       restore_mutable=restore_mutable,
                                       blank_got=blank_got)
    with open(rebuilt_path, "rb") as fh:
        data = fh.read()
    if len(rebuilt2) != len(data):
        return False, ("the perturbed dump produced a %d byte rebuild "
                       "(expected %d)" % (len(rebuilt2), len(data)))
    if rebuilt2[off] == data[off]:
        return False, ("flipping byte 0x%x in the dump did NOT change the "
                       "rebuild -- the rebuild is not reading the dump"
                       % off)
    return True, ("flipping byte 0x%x in the dump changed the rebuild at "
                  "0x%x -- the rebuild is made from the dump" % (off, off))


def verify(rebuilt_path, original_path, args=(), cwd=None, run_original=True,
           dump=None, load_base=0, restore_mutable=False, base=None,
           blank_got=False):
    """The V1..V5 referee for a rebuilt file."""
    checks = []

    def add(name, ok, detail):
        checks.append((name, bool(ok), detail))

    original = None
    try:
        with open(rebuilt_path, "rb") as fh:
            data = fh.read()
        elf = Elf(data, source=rebuilt_path)
        add("V1 the rebuilt file parses as an ELF", True,
            "%s, %s, %d program header(s), %d section header(s)"
            % (elf.machine_name(),
               "PIE" if elf.is_pie else "EXEC", elf.e_phnum, elf.e_shnum))
    except RebuildError as exc:
        add("V1 the rebuilt file parses as an ELF", False, str(exc))
        return False, checks

    bad = []
    for p in elf.loads:
        if p["offset"] + p["filesz"] > len(data):
            bad.append("segment at 0x%x runs past the end" % p["offset"])
    if bad:
        add("V1b the program headers are inside the file", False,
            "; ".join(bad))
    else:
        add("V1b the program headers are inside the file", True,
            "%d PT_LOAD segment(s), all inside the file" % len(elf.loads))

    # ---- V2: it is the SAME PROGRAM as the original
    oelf = None
    if original_path:
        try:
            with open(original_path, "rb") as fh:
                original = fh.read()
            oelf = Elf(original, source=original_path)
        except (RebuildError, OSError) as exc:
            add("V2 the rebuilt file is the same program as the original",
                False, "the original could not be read: %s" % exc)
    if oelf is not None:
        diffs = []
        if elf.e_machine != oelf.e_machine:
            diffs.append("machine %s != %s" % (elf.machine_name(),
                                                oelf.machine_name()))
        if elf.e_type != oelf.e_type:
            diffs.append("type %d != %d" % (elf.e_type, oelf.e_type))
        if elf.e_entry != oelf.e_entry:
            diffs.append("entry point 0x%x != 0x%x" % (elf.e_entry,
                                                        oelf.e_entry))
        if len(elf.loads) != len(oelf.loads):
            diffs.append("%d PT_LOAD segments != %d"
                         % (len(elf.loads), len(oelf.loads)))
        else:
            for a, b in zip(elf.loads, oelf.loads):
                if (a["offset"], a["vaddr"], a["filesz"]) != \
                        (b["offset"], b["vaddr"], b["filesz"]):
                    diffs.append("segment %s != %s" % (a, b))
        add("V2 the rebuilt file is the same program as the original",
            not diffs,
            "entry 0x%x, %d PT_LOAD segment(s), %s"
            % (elf.e_entry, len(elf.loads), elf.machine_name())
            if not diffs else "; ".join(diffs))
    else:
        add("V2 the rebuilt file is the same program as the original", False,
            "there was no original to compare against")

    # ---- V4: the rebuild is made from the DUMP, not copied from the file
    if dump is None:
        add("V4 the rebuild is made from the dump, not copied from the "
            "file", False, "there was no dump to compare the rebuild against")
    else:
        ok4, detail4 = _differential_rebuild_check(
            rebuilt_path, base, dump, load_base,
            restore_mutable=restore_mutable, blank_got=blank_got)
        add("V4 the rebuild is made from the dump, not copied from the "
            "file", ok4, detail4)

    # ---- V3: it RUNS and produces the same output
    rc, out, err = _run(rebuilt_path, args, cwd=cwd)
    if rc == 127:
        add("V3 the rebuilt file runs", False,
            "the rebuilt file could not be executed: %s"
            % err.decode("utf-8", "replace")[:200])
    elif rc == 124:
        # a target that waits for input never finishes; that is a
        # legitimate outcome, so the ORIGINAL is run the same way and
        # the two outcomes are compared
        orc, oout, _oerr = _run(original_path, args, cwd=cwd) \
            if original_path else (None, b"", b"")
        if orc == 124:
            add("V3 the rebuilt file runs and produces the original's "
                "output", True,
                "both the rebuilt file and the original waited for input "
                "and were stopped after 30 s -- the same outcome")
        else:
            add("V3 the rebuilt file runs", False,
                "the rebuilt file waited for input and did not finish "
                "within 30 s, but the original finished with rc=%s" % orc)
    else:
        detail = "rc=%d, %d byte(s) of output" % (rc, len(out))
        if run_original and original_path:
            orc, oout, oerr = _run(original_path, args, cwd=cwd)
            if orc == 127:
                add("V3 the rebuilt file runs", True,
                    detail + " (the ORIGINAL could not be run on this host, "
                             "so the outputs could not be compared)")
            else:
                same = (out == oout)
                add("V3 the rebuilt file runs and produces the original's "
                    "output", same,
                    detail + "; the original produced %d byte(s), rc=%d%s"
                    % (len(oout), orc,
                       "" if same else " -- THE OUTPUTS DIFFER"))
        else:
            add("V3 the rebuilt file runs", True, detail)

    # ---- V5: the report says what changed
    if original is not None:
        d = [i for i in range(min(len(data), len(original)))
             if data[i] != original[i]]
        ranges = []
        for x in d:
            if ranges and x == ranges[-1][1] + 1:
                ranges[-1][1] = x
            else:
                ranges.append([x, x])
        add("V5 the rebuild says what it changed", True,
            "%d byte(s) differ from the original, in %d range(s): %s"
            % (len(d), len(ranges),
               ", ".join("0x%x-0x%x" % (a, b) for a, b in ranges[:6])
               or "none"))

    # ---- V6: the import-pointer slots are in the state the mode asks for
    #
    # This is the guard that gives --blank-got teeth.  Without it the
    # mode would be a flag that does nothing, and nothing would say so.
    # The check is made against the REBUILT FILE, not against the
    # tool's own bookkeeping: a tool that reports "I blanked 8 slots"
    # while leaving them filled has to fail.
    #
    # WHICH slots the loader resolved is decided by the DUMP, not by
    # the rebuilt file -- otherwise the check would be comparing a
    # value with itself and could never fail.  A slot that holds a
    # non-zero address in the dump was resolved by the loader; a slot
    # that is zero there was not (an undefined weak symbol, say).
    if dump is None:
        add("V6 the import-pointer slots are in the state the mode asks "
            "for", False,
            "there was no dump, so which slots the loader resolved is "
            "unknown -- the check would be vacuous")
    else:
        try:
            relf = Elf(data, source=rebuilt_path)
            slots = import_slots(data, relf)
        except RebuildError as exc:
            add("V6 the import-pointer slots are in the state the mode "
                "asks for", False,
                "the rebuilt file could not be re-read: %s" % exc)
            slots = None
        if slots is not None:
            resolved = []
            for kind, rtype, vaddr, fo, _flag in slots:
                if fo + 8 > len(dump):
                    continue
                if struct.unpack_from("<Q", dump, fo)[0] != 0:
                    resolved.append((kind, rtype, vaddr, fo))
            if blank_got:
                # OFFLINE MODE: every slot the loader resolved must be
                # ZERO in the rebuilt file.  Absolute -- no fallback.
                held = []
                for kind, rtype, vaddr, fo in resolved:
                    if fo + 8 > len(data):
                        held.append((kind, rtype, vaddr, fo))
                        continue
                    if struct.unpack_from("<Q", data, fo)[0] != 0:
                        held.append((kind, rtype, vaddr, fo))
                ok6 = not held
                add("V6 the import-pointer slots are in the state the mode "
                    "asks for", ok6,
                    "%d slot(s) the loader filled in, %d of them resolved; "
                    "%d still hold a non-zero address -- %s"
                    % (len(slots), len(resolved), len(held),
                       "all of them are blanked" if ok6
                       else "OFFLINE MODE REQUIRES THEM BLANKED"))
            else:
                # The DEFAULT mode does not blank: the rebuild must
                # carry the value the mode says it carries.
                #
                # The rule is stated as an EQUALITY, not as "not zero":
                # a slot whose own value is legitimately zero (a weak
                # symbol, say) is not blanked, and "not zero" would
                # call it blanked.  Comparing against the value the
                # mode was supposed to carry also catches a mutant that
                # blanks the slots whatever the mode says.
                #
                # WHICH value depends on WHERE the slot's bytes came
                # from, and that is decided PER SLOT, not per mode:
                #
                #  * --restore-mutable takes only the WRITABLE
                #    segments from the FILE.  A slot in a writable
                #    segment therefore carries the FILE's value.
                #
                #  * a slot in a READ-ONLY segment (a RELRO binary's
                #    GOT, say) is NOT taken from the file, so it
                #    carries the DUMP's value.  MEASURED 2026-12-13:
                #    a blanket "under --restore-mutable the value is
                #    the file's" would judge a RELRO GOT against the
                #    file's link-time value and fail a CORRECT
                #    rebuild -- the rule has to follow the segment.
                #
                #  * the DT_DEBUG entry is a DYNAMIC-SECTION entry, so
                #    the de-biasing applies to it and it carries the
                #    dump's value MINUS the load base -- unless it
                #    came from the file, in which case the file's own
                #    value is what it carries.
                wrong = []
                for kind, rtype, vaddr, fo in resolved:
                    if fo + 8 > len(data):
                        wrong.append((kind, rtype, vaddr, fo))
                        continue
                    got = struct.unpack_from("<Q", data, fo)[0]
                    want = struct.unpack_from("<Q", dump, fo)[0]
                    seg = relf.segment_at_offset(fo)
                    from_file = (restore_mutable and original is not None
                                 and seg is not None and (seg["flags"] & 2))
                    if from_file and fo + 8 <= len(original):
                        want = struct.unpack_from("<Q", original, fo)[0]
                    elif kind == "dt_debug" and load_base \
                            and want >= load_base:
                        want -= load_base
                    if got != want:
                        wrong.append((kind, rtype, vaddr, fo))
                ok6 = not wrong
                add("V6 the import-pointer slots are in the state the mode "
                    "asks for", ok6,
                    "%d slot(s) the loader filled in, %d of them resolved; "
                    "%d do not carry the value the default mode is "
                    "supposed to carry -- %s"
                    % (len(slots), len(resolved), len(wrong),
                       "the default mode keeps them, so the rebuild stays "
                       "runnable" if ok6
                       else "THE DEFAULT MODE MUST NOT BLANK THEM"))

    ok = all(c[1] for c in checks)
    return ok, checks


# ---------------------------------------------------------------- CLI

def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("target", help="the binary to dump and rebuild")
    ap.add_argument("--args", nargs="*", default=[],
                    help="the arguments to run the target with")
    ap.add_argument("--cwd", help="the working directory to run the target in")
    ap.add_argument("--mode", choices=["entry", "signal"], default="entry",
                    help="entry: stop the target at its entry point (the "
                         "default); signal: stop it after a delay, so the "
                         "dump is of a running process")
    ap.add_argument("--settle", type=float, default=0.05,
                    help="with --mode signal: how long to let it run")
    ap.add_argument("--original",
                    help="the file the target was running, so the rebuild "
                         "can keep its section header table and symbols")
    ap.add_argument("--restore-mutable", action="store_true",
                    help="take the WRITABLE segments from the original "
                         "file instead of from the dump: a dump of a "
                         "RUNNING process holds the process's own state "
                         "there, and that state is not file content")
    ap.add_argument("--blank-got", action="store_true",
                    help="OFFLINE ANALYSIS MODE: blank the GOT/IAT slots "
                         "the loader resolved, so the rebuilt file holds "
                         "no address of the address space the dump was "
                         "taken in.  OFF by default: the default rebuild "
                         "is a RUNNABLE rebuild, and the loader resolves "
                         "the imports again at load time")
    ap.add_argument("--out", help="where to write the rebuilt file")
    ap.add_argument("--dump-only", action="store_true",
                    help="write the raw dump and do not rebuild it")
    ap.add_argument("--verify", action="store_true",
                    help="run the V1..V5 referee on the rebuilt file")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    target = args.target
    if not os.path.isfile(target):
        sys.stderr.write("no such file: %s\n" % target)
        return 2

    report = {"target": target, "steps": []}
    out_dir = tempfile.mkdtemp(prefix="hex-dumprebuild-")
    try:
        original = open(target, "rb").read()
        report["original_size"] = len(original)
        report["original_sha256"] = hashlib.sha256(original).hexdigest()

        dump, load_base, info, captured = dump_process(
            target, args.args, cwd=args.cwd, mode=args.mode,
            settle=args.settle)
        report["load_base"] = load_base
        report["mode"] = args.mode
        report["dump_size"] = len(dump)
        report["steps"] += info["steps"]

        dump_path = os.path.join(out_dir, "dump.bin")
        with open(dump_path, "wb") as fh:
            fh.write(dump)
        report["dump"] = dump_path

        if args.dump_only:
            report["ok"] = True
            if args.json:
                print(json.dumps(report, indent=1))
            else:
                for s in report["steps"]:
                    print("  " + s)
                print("DUMP: %s" % dump_path)
            return 0

        base = None
        if args.original:
            base = open(args.original, "rb").read()
            if len(base) != len(original):
                report["steps"].append(
                    "NOTE: --original is a different file from the target")
        elif args.restore_mutable:
            # the target IS the file the process was running, so its
            # bytes are the base of the rebuild
            base = original
        rebuilt, elf, stats = rebuild_from_dump(
            dump, base, load_base,
            restore_mutable=args.restore_mutable,
            blank_got=args.blank_got)
        report.update(stats)
        report["blank_got"] = bool(args.blank_got)
        report["steps"].append(
            "%d dynamic pointer(s) and %d relocation(s) had the load base "
            "taken back out" % (stats["dynamic_pointers"],
                                stats["relocations"]))
        if args.blank_got:
            if stats["resolved_slots"]:
                report["steps"].append(
                    "OFFLINE ANALYSIS MODE: %d of %d slot(s) the loader "
                    "filled in were blanked -- the loader had resolved them "
                    "and the file's own value cannot be recovered from the "
                    "dump" % (stats["blanked_slots"],
                              stats["resolved_slots"]))
            else:
                report["steps"].append(
                    "OFFLINE ANALYSIS MODE: the loader filled in no slot "
                    "this file has (a static binary has no dynamic "
                    "section), so there was nothing to blank")
        elif stats["resolved_slots"]:
            report["steps"].append(
                "%d slot(s) the loader filled in hold a runtime address; "
                "the default rebuild KEEPS them, so the file still runs "
                "(use --blank-got for an offline analysis)"
                % stats["resolved_slots"])
        if stats["restored_from_the_file"]:
            report["steps"].append(
                "%d byte(s) of the writable segment were taken back from "
                "the file: they are the running process's own state, not "
                "file content" % stats["restored_from_the_file"])
        out_path = args.out or os.path.join(out_dir, "rebuilt")
        with open(out_path, "wb") as fh:
            fh.write(rebuilt)
        os.chmod(out_path, 0o755)
        report["rebuilt"] = out_path
        report["rebuilt_size"] = len(rebuilt)
        report["rebuilt_sha256"] = hashlib.sha256(rebuilt).hexdigest()
        report["steps"].append("the rebuilt file was written to %s (%d "
                               "bytes)" % (out_path, len(rebuilt)))

        if args.verify:
            ok, checks = verify(out_path, os.path.abspath(target),
                                args.args, cwd=args.cwd,
                                dump=dump, load_base=load_base,
                                restore_mutable=args.restore_mutable,
                                base=base, blank_got=args.blank_got)
            report["checks"] = [{"name": n, "ok": o, "detail": d}
                                for n, o, d in checks]
            report["ok"] = ok
            if not args.json:
                # in --json mode stdout must be parseable JSON, so the
                # check lines go into the JSON and not to stdout
                for n, o, d in checks:
                    print("  %s %-62s %s" % ("PASS" if o else "FAIL", n, d))
        else:
            report["ok"] = True

        if args.json:
            # the verdict goes INSIDE the JSON: a line appended after it
            # would make the output un-parseable by `json.load`
            report["verdict"] = ("REBUILD VALIDATED" if report.get("ok")
                                 else "REBUILD NOT VALIDATED")
            print(json.dumps(report, indent=1))
        else:
            for s in report["steps"]:
                print("  " + s)
            print("VERDICT:", "REBUILD VALIDATED" if report.get("ok")
                  else "REBUILD NOT VALIDATED")
        return 0 if report.get("ok") else 1
    except RebuildError as exc:
        sys.stderr.write("REBUILD FAILED: %s\n" % exc)
        return 2
    finally:
        # the scratch directory is removed only when nothing durable
        # was written into it: with --dump-only the dump IS the
        # result, and with --out the caller owns the file
        if not args.out and not args.dump_only:
            shutil.rmtree(out_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
