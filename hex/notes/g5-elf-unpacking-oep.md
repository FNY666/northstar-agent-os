# G5 — ELF unpacking and OEP recovery

**Gap:** `G5-elf-unpacking-and-oep-recovery`
> ELF unpacking and OEP recovery

**Status:** CLOSED — verified by `g5.elf.unpack.identifies.the.packer`
(and the other three `g5.elf.unpack.*` items, plus the API item
`hexapi.g5.elf.unpack.runs`).

## What it is

- `tools/g5_elf_unpack.py` — the unpacker and OEP recovery (importable
  and CLI).
- `tests/cases/g5_elf_unpack.py` — four items, with teeth.
- `tests/cases/hex_api_g5_elf_unpack.py` — `hexapi.g5.elf.unpack.runs`:
  the tool really runs through the case/job API.
- `hexapi/registry.py` — `g5.elf_unpack`, the API surface.
- `hexapi/sandbox_exec.py` + `docker/sandbox-image.Dockerfile` — the
  sandbox image now carries `upx`, so the sandboxed tool finds it.

The gap's `blocked_by` was **"not built (v13.4)"**. That was stale: the
blocker was the missing *capability*, not a missing tool, and upx 4.2.4
and a C compiler are both installed on this host.

## The measured fact the tool is built on

> **UPX stores the original ELF header COMPRESSED inside the packed
> file.** A reader that trusts the packed file's first bytes reads a
> garbage entry point.

MEASURED on this host (aarch64, gcc 15.2.0, upx 4.2.4) on a small PIE
built with `gcc -O0` and packed with `upx -1`:

| what | value |
|---|---|
| the original file's `e_entry` | `0x680` |
| the packed file's own `e_entry` | `0x309a4` — **the UPX stub** |
| the `e_entry` read out of the packed bytes | `0xbec0590a00381323` — **garbage** |
| `l_info` offset | `0xe8` = `e_phoff + e_phnum*e_phentsize` |
| the `l_info` magic | `"UPX!"` at `l_info+4`, `l_version=14`, `l_format=42` |
| `upx -d` output vs the original | **byte-identical** (`cmp` says identical) |

The packed file's stored header at offset `0x110` diverges from the
original header from **byte 8** onward — it is compressed data, not a
header. So the file-level OEP is exactly recoverable, but **only from
the unpacked file**.

### The runtime OEP is a dead end — and why that is worth writing down

The natural next question is "what address does the program actually
jump to at run time?". Under gdb on this host it does not reconcile:

- the packed file's `AT_ENTRY` in the auxv is `0xfffff7ff09a4` — that
  is the **packed stub's** entry (`0xfffff7ff0000 + 0x309a4`), not the
  program's;
- `AT_PHDR` is `0xfffff7ff0040`, the **packed** file's program headers;
- the UPX loader computes the real OEP itself, from the decompressed
  header, and jumps to it;
- `set disable-randomization on` did **not** stabilise the base (two
  runs both mapped the file at `0xfffff7fc0000` / `0xfffff7ff0000`), and
  a breakpoint at the computed OEP never hit.

So the runtime OEP requires catching the loader's transfer, which is a
dynamic-analysis problem, not a static one. **This tool reports the
file-level OEP** — the original `e_entry` — which is exact, verifiable
against the pre-pack original, and the thing an analyst actually wants
from an unpack.

## The four guards

1. **The packer is identified from the file's OWN bytes.** The `"UPX!"`
   magic in `l_info`, at `e_phoff + e_phnum*e_phentsize` — not the
   file's name, not its extension. A plain ELF is not called packed.
2. **The OEP is read from the UNPACKED file**, and the packed file's
   `e_entry` is reported separately and labelled as the stub. A reader
   who wanted the stub can have it; a reader who wanted the OEP gets the
   OEP.
3. **The OEP must lie inside an executable `PT_LOAD` segment.** An
   entry point outside every executable segment is a misread, and it is
   refused (`FAILED`, with the reason) rather than reported.
4. **The states are distinct.** `PACKED` / `UNPACKED` / `UNAVAILABLE` /
   `FAILED` — a missing `upx` is `UNAVAILABLE`, which is **neither a
   pass nor a fail**, and it claims **no OEP**.

## The teeth

`g5.elf.unpack.has.teeth` mutates a **copy** of the tool and requires
each mutation to change the outcome, with a control on every one:

| # | mutation | what must change |
|---|---|---|
| 1 | the UPX-magic check removed | a plain ELF is claimed to be packed |
| 2 | the `e_entry` read removed | no OEP is reported |
| 3 | the executable-segment check removed | a forged out-of-segment OEP is accepted |
| 4 | the `b_info` block parse removed | no blocks are reported |
| 5 | the `UNAVAILABLE` branch removed | a missing `upx` is not `UNAVAILABLE` |

Tooth 3 needed a real control/mutant pair: the mutant and the control
are fed the **same** forged unpacked file (the original with its
`e_entry` patched), so the only difference between them is the check
itself. The first attempt mutated the *reported* OEP instead of the
*checked* one, and the check correctly kept rejecting it — the
mutation had not reached the thing it was aimed at.

## Through the API

`hexapi.g5.elf.unpack.runs` compiles a tiny C program, packs it, and
submits a job. Two things had to be fixed for that to work, and both
were the platform's fault, not the tool's:

- **the sandbox image had no `upx`.** The tool ran in the disposable
  container (it reads untrusted content, so the iron rule requires it)
  and reported `UNAVAILABLE` — measuring the container, not the
  binary. `docker/sandbox-image.Dockerfile` adds `upx-ucl` and
  `hexapi/sandbox_exec.py` now points at `hexagent-tools:1.1`.
- **the pre-pack original was not visible in the sandbox.** The
  container mounts the platform tree read-only and the job's own
  directory read-write; a file under `/tmp` is mounted only as
  `/target`. The adapter now copies the original into the job's **own**
  artifact directory first, so the round-trip check compares against a
  copy the tool can actually open. A check against an unreachable file
  reports "not identical" for a reason that has nothing to do with the
  unpack.

## Evidence

```
$ python3 tests/run.py -k g5.elf
[ 1/ 5] g5.elf.unpack.identifies.the.packer   (PASS)  0.07s
[ 2/ 5] g5.elf.unpack.oep.is.executable        (PASS)  0.06s
[ 3/ 5] g5.elf.unpack.verdicts.are.honest      (PASS)  0.16s
[ 4/ 5] g5.elf.unpack.has.teeth                (PASS)  0.11s
[ 5/ 5] hexapi.g5.elf.unpack.runs              (PASS)  2.26s
RESULT 5/5 passed   0 failed   0 skipped
```

On a real system binary (`/usr/bin/xxd`, packed with `upx -1`): the
OEP `0x2e80` matches `readelf -h` on the original, and the unpack is
byte-identical to it.
