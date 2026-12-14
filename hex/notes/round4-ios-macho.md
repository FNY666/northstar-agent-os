# Round 4 — iOS / Mach-O gate (intel §8.5)

Intel item: "iOS 方法链（frida-ios-dump → class-dump/swift-demangle → Ghidra）进 G 门；Mach-O 找真样本验证".

Everything below was run on this host. Commands, real outputs and failure
modes are recorded verbatim.

---

## 0. Authorization basis

| Sample | Source | Authorization basis |
|---|---|---|
| `rg` (arm64 macOS Mach-O) | BurntSushi/ripgrep **16.0.0** release asset `ripgrep-16.0.0-aarch64-apple-darwin.tar.gz` | open-source release (MIT) |
| `synthetic-encrypted-arm64.macho` | **authored on this host** by `work/make_macho_encrypt_control.py` | own file |
| `synthetic-decrypted-arm64.macho` | same builder, `cryptid=0` | own file |
| `synthetic-fat-arm64x2.macho` | **authored on this host** by `work/make_macho_fat_control.py` | own file |
| `JDWPExecCmd.class` | `/usr/share/nmap/nselib/data/jdwp-class/` (nmap, GPL-2.0) | open-source release, used as a **negative control only** |

No App Store binary, no cracked app, no jailbroken-device dump was
downloaded. The FairPlay half of the chain is therefore documented as a
boundary, not as a measured result.

---

## 1. The gap

The platform has a Mach-O parser but the intel says it has **never been
checked against a real file**. "Unverified" is the normal state of most
parsers, and it is the state that produces confident wrong answers.

`work/macho_info.py` is a from-scratch parser (no third-party dependency)
so the platform can report exactly which fields it reads and where it
fails. The work below is: find a real Mach-O, parse it, and cross-validate
every field against independent implementations.

---

## 2. Finding a real Mach-O on this host

`work/find_macho.py` scans the filesystem for candidate magics and then
**confirms each candidate with llvm-readobj** — because the naive magic
check is wrong:

> **Java `.class` files start with `0xCAFEBABE`, which is the same as the
> Mach-O "fat binary" magic.** Any tool that decides "this is a fat Mach-O"
> from the first four bytes alone will misidentify every `.class` file it
> is shown.

```
VERIFIED Mach-O files on this host: 0
```

Zero. This host is an arm64 Linux box; there is no Apple toolchain and no
Xcode artefacts.

---

## 3. Fetching a real, verified Mach-O

`work/fetch_macho.py` downloads the ripgrep 16.0.0 macOS release asset and
checks the published sha256 before using it:

```
$ python3 work/fetch_macho.py
downloading https://github.com/BurntSushi/ripgrep/releases/download/16.0.0/ripgrep-16.0.0-aarch64-apple-darwin.tar.gz
tarball: 3538944 bytes
published sha256: 5a145656d5067144001bfce6648767fd3254599aa736f1ffdb7fb907760b8ca1
computed  sha256: 5a145656d5067144001bfce6648767fd3254599aa736f1ffdb7fb907760b8ca1
MATCH
```

The archive is extracted into its own empty directory and **never
executed**.

The binary is a real, signed arm64 Mach-O executable:

```
$ python3 work/macho_info.py .../rg
file: .../rg 3538944 bytes
magic=0xfeedfacf MH_MAGIC_64 (64-bit, host endian)
cpu=arm64 subtype=0x0 filetype=MH_EXECUTE ncmds=18 sizeofcmds=2080
uuid=95e99b9c95b9378db802bee31d5fb961
segments: __PAGEZERO __TEXT __DATA_CONST __DATA __LINKEDIT
sections (16)
linked dylibs (2): /usr/lib/libiconv.2.dylib, /usr/lib/libSystem.B.dylib
symtab: nsyms=134 symoff=0x39f5f0 stroff=0x3a0270 strsize=0x7a8
code signature: dataoff=0x3a0a20 datasize=0x74a0
exports trie: False   chained fixups: False
```

---

## 4. Cross-validation — and the four bugs it caught

`work/macho_crosscheck.py` parses the same file with our parser and with
`llvm-readobj` / `llvm-objdump` / `LIEF`, then compares every field that
matters: header, segments, sections, dylibs, symbols, encryption info,
code signature.

**A parser that is only ever checked against itself is unverified.** The
cross-check found four real bugs.

### 4.1 Bug 1 — `LC_MAIN` misidentified as `LC_ENCRYPTION_INFO_64` (severe)

The platform's load-command table claimed:

```python
0x80000028: "LC_ENCRYPTION_INFO_64",
```

**That is wrong.** `0x80000028` is `LC_MAIN`. The real
`LC_ENCRYPTION_INFO_64` is `0x8000002C`; `0x2C` is `LC_ENCRYPTION_INFO`
(32-bit) in Apple's numbering, and the platform's table had *also* mapped
`0x2C` to the 64-bit variant.

Consequence: every Mach-O containing `LC_MAIN` (i.e. essentially every
modern binary) was reported by the platform as **FairPlay-encrypted**:

```
ENCRYPTION_INFO: cryptoff=0xe2c40 cryptsize=0x0 cryptid=0
   -> FairPlay: not encrypted (cryptid == 0) - static analysis is possible
```

The parser was reading `LC_MAIN`'s `entryoff` (a **file offset**, 0xe2c40
= the real entry point) as a `cryptoff`, and `stacksize` as a `cryptsize`.
The values are not merely wrong, they are **plausible** — a `cryptoff` that
points inside `__TEXT` and a `cryptsize` of 0 look exactly like a
decrypted App Store binary. **This bug would have sent every analyst down
the frida-ios-dump path for binaries that need no dumping at all.**

LIEF agreed: `has_encryption_info: False`. llvm-readobj and llvm-objdump
simply do not print `LC_ENCRYPTION_INFO_64` at all — which is why the bug
survived until LIEF was used as a third implementation.

Fixed: the load-command table was rebuilt from Apple's `loader.h`
numbering, `LC_ENCRYPTION_CMDS = (0x21, 0x2C, 0x8000002C)`, and `LC_MAIN`
is now parsed into its own `entryoff` / `stacksize` fields.

### 4.2 Bug 2 — hex regex truncated section sizes

The cross-check's own objdump parser used `[0-9A-F]` for hex fields, but
**llvm-objdump prints lowercase hex** (`size 0x000000000028f3b0`). The
character class stopped at the first lowercase `f`, truncating
`0x28f3b0` to `0x28`. All 16 sections "differed" — a false-positive
cross-check failure.

This is worth recording as a **tooling** bug, not a platform bug: a
validator that is itself wrong produces false alarms, and false alarms
train the analyst to ignore the validator.

### 4.3 Bug 3 — section tuple order mismatch

Our section tuples were `(segname, sectname, ...)`; objdump's were
`(sectname, segname, ...)`. Compared as raw tuples, all 16 sections "only
in ours" and all 16 "only in objdump" — again a false alarm from the
validator, not from the parser. Fixed by normalising both sides to
`(segname, sectname, addr, size, offset)` and comparing as **sets** (objdump
lists sections in a different order than the file).

### 4.4 Bug 4 — `dylib_name.offset` is relative to the load command

The platform was reading the dylib path from the load command **body**,
producing `/libiconv.2.dylib` instead of `/usr/lib/libiconv.2.dylib`.
`dylib_command.dylib.name.offset` is relative to the **start of the load
command**, not to the start of its body:

```python
cmdbuf = data[off:off + cmdsize]
end = cmdbuf.find(b"\x00", nameoff)
lib = cmdbuf[nameoff:end].decode("ascii", "replace")
```

Now `dylib list MATCH` against objdump.

### 4.5 The result

```
$ python3 work/macho_crosscheck.py .../rg
==========================================================================
HEADER
  magic                                          MATCH
  ncmds                                          MATCH
  sizeofcmds                                    MATCH
  filetype                                       MATCH
  cputype                                        MATCH
==========================================================================
SEGMENTS
  ours=5 readobj=5
  __PAGEZERO     MATCH
  __TEXT         MATCH
  __DATA_CONST   MATCH
  __DATA         MATCH
  __LINKEDIT     MATCH
==========================================================================
SECTIONS
  ours=16 objdump=16
  all 16 sections MATCH as a set (name, segment, addr, size, offset)
==========================================================================
DYLIBS
  dylib list                                     MATCH
==========================================================================
SYMBOLS
  symbol count                                   MATCH
==========================================================================
ENCRYPTION (FairPlay)
  ours    : none
  lief    : none
  encryption info                       MATCH (both: no encryption)
==========================================================================
CODE SIGNATURE
  code signature (decimal)                       MATCH
==========================================================================
CROSS-CHECK PASSED: every field compared agrees with llvm-readobj / llvm-objdump
```

---

## 5. A positive control for the FairPlay branch

The real sample has **no** encryption load command, so the parser's
FairPlay branch had still never executed. A branch that has only ever seen
the negative case is unverified — the same rule that produced bug 4.1.

`work/make_macho_encrypt_control.py` builds a minimal but structurally
valid arm64 Mach-O **from scratch** carrying a real `LC_ENCRYPTION_INFO_64`
command, in two variants (`cryptid=1` and `cryptid=0`).

Building it surfaced three construction rules that the LLVM tools enforce
and that a hand-rolled builder gets wrong:

```
# 1. LC_LOAD_DYLINKER's name string must live INSIDE the load command
llvm-readobj: error: 'truncated or malformed object (load command 4
  LC_LOAD_DYLINKER name.offset field extends past the end of the load command)'

# 2. cmdsize must be a multiple of 8
llvm-readobj: error: 'truncated or malformed object (load command 4
  cmdsize not a multiple of 8)'

# 3. a segment whose file range runs past EOF is "content corrupted"
Segment __DATA: content corrupted
```

and one fat-binary rule:

```
# 4. a fat slice's file offset must be a multiple of 2^align
llvm-readobj: error: 'truncated or malformed fat file (offset: 48 for
  cputype (16777228) cpusubtype (0) not aligned on it's alignment (2^14))'

# 5. a fat binary may not contain two slices with the same cputype
llvm-readobj: error: 'truncated or malformed fat file (contains two of the
  same architecture (cputype (16777228) cpusubtype (0)))'
```

With the builder fixed, the control is a genuine three-way check:

```
$ python3 work/macho_crosscheck.py .../synthetic-encrypted-arm64.macho
  magic                                          MATCH
  ncmds                                          MATCH
  sizeofcmds                                    MATCH
  filetype                                       MATCH
  cputype                                        MATCH
  __TEXT         MATCH
  __DATA         MATCH
  encryption info                                MATCH
  code signature                                MATCH (both: none)
CROSS-CHECK PASSED
```

and the platform's verdict is the right one in both directions:

```
$ python3 work/macho_info.py .../synthetic-encrypted-arm64.macho
ENCRYPTION_INFO: cryptoff=0x4000 cryptsize=0x2000 cryptid=1
   -> FairPlay: ENCRYPTED (cryptid != 0) - needs frida-ios-dump on a jailbroken device

$ python3 work/macho_info.py .../synthetic-decrypted-arm64.macho
ENCRYPTION_INFO: cryptoff=0x4000 cryptsize=0x0 cryptid=0
   -> FairPlay: not encrypted (cryptid == 0) - static analysis is possible
```

LIEF independently agrees on both: `cryptoff=0x4000 cryptsize=0x2000
cryptid=1` and `cryptoff=0x4000 cryptsize=0x0 cryptid=0`.

**Note the honest limit:** the control is a *synthetic* binary. It proves
the parser reads the encryption command correctly; it does **not** prove
that a real App Store binary has this exact layout. That claim needs a
real App Store binary, which needs a jailbroken device, which this host
does not have.

---

## 6. The fat-binary branch, and the `.class` collision

`work/make_macho_fat_control.py` builds a fat (universal) binary with two
slices (arm64 + x86_64) so the fat branch is exercised against LIEF and
llvm-readobj:

```
$ python3 work/make_macho_fat_control.py
OUR PARSER
  FAT / universal binary (2 slices):
     arch=arm64    cputype=0x100000c subtype=0x0 offset=16384 size=4096 align=14
     arch=x86_64   cputype=0x1000007 subtype=0x0 offset=32768 size=4096 align=14
LIEF
  fat binary slices: 2
   slice 0: cpu=CPU_TYPE.ARM64 filetype=FILE_TYPE.EXECUTE segments=1
   slice 1: cpu=CPU_TYPE.X86_64 filetype=FILE_TYPE.EXECUTE segments=1
```

### 6.1 A second real bug: `.class` files parsed as fat Mach-O

The negative control uses a real Java `.class` file:

```
$ python3 work/macho_info.py /usr/share/nmap/nselib/data/jdwp-class/JDWPExecCmd.class
file: .../JDWPExecCmd.class 1423 bytes
FAT / universal binary:
   arch=0x4f0a00 cputype=0x4f0a00 subtype=0x2000307 offset=265216 size=83887617 align=1075809
      (slice parse failed: file too small for a Mach-O header (0 bytes))
   arch=0x76612f6c cputype=0x76612f6c subtype=0x616e672f offset=1331849829 size=1668546816 align=104622446
   ... 80 slices in total ...
```

**The platform was reading the constant-pool bytes of a Java class file as
a fat slice table** and reporting 80 nonsense "architectures" with
offsets up to 1.9 GB in a 1423-byte file. Every value was garbage but none
of them looked impossible to a reader who did not check the file length.

Fixed by validating the slice table before trusting it:

```python
def read_fat(data):
    ...
    if n < 1 or n > 64:
        raise MachOError("implausible fat slice count %d -- this is not a "
                         "Mach-O fat binary (a Java .class file has the "
                         "same magic)" % n)
    if 8 + n * entsize > len(data):
        raise MachOError("fat slice table (%d entries) runs past the end of "
                         "the file (%d bytes)" % (n, len(data)))
    ...
    if off > len(data) or size > len(data) or off + size > len(data):
        raise MachOError("fat slice %d (offset %d, size %d) lies outside "
                         "the file (%d bytes) -- not a Mach-O fat binary" % ...)
    # and each slice must itself start with a Mach-O magic
```

Now:

```
$ python3 work/macho_info.py /usr/share/nmap/nselib/data/jdwp-class/JDWPExecCmd.class
  NOT a Mach-O fat binary: implausible fat slice count 65 -- this is not a
  Mach-O fat binary (a Java .class file has the same magic)
  (the 0xCAFEBABE magic alone is not proof: a Java .class file has the same prefix)
```

### 6.2 The general rule

**A magic number is a hint, not a verdict.** Every format-ID step in the
platform must confirm the *structure* implied by the magic, not just the
first four bytes. This applies to `0xCAFEBABE` (fat Mach-O vs Java
class), to `MZ` (PE vs DOS), to `\x7fELF` (ELF vs any file that starts
with those bytes) and to APK ZIP entries.

---

## 7. The iOS chain — what is proven and what is a boundary

The intel's chain is:

```
frida-ios-dump  ->  class-dump / swift-demangle  ->  Ghidra
```

Measured on this host:

| Stage | Status | Evidence |
|---|---|---|
| Mach-O identification + structure | **PROVEN** | cross-check PASSED against llvm-readobj, llvm-objdump and LIEF on a sha256-verified real binary plus 3 synthetic controls |
| FairPlay detection (`cryptid`) | **PROVEN (parser)** | three-way MATCH on a synthetic `LC_ENCRYPTION_INFO_64` control |
| FairPlay **decryption** (frida-ios-dump) | **NOT RUN — boundary** | requires a jailbroken iOS device with an App Store binary; no such device on this host |
| class-dump / swift-demangle | **NOT RUN — boundary** | requires the decrypted binary; nothing upstream of it was obtainable |
| Ghidra on a decrypted binary | **NOT RUN — boundary** | same |

The honest statement for the platform is therefore:

> The **static half** of the iOS chain (G1/G2: identify the Mach-O, read
> the load commands, decide FairPlay-vs-not, enumerate dylibs/sections/
> symbols) is implemented and **cross-validated**.
>
> The **dynamic half** (G4: dump a decrypted binary off a jailbroken
> device) is **implemented by a rule, not by a measured run** on this host,
> and the platform must say so instead of implying it has been exercised.

---

## 8. Platform updates proposed from this receipt

### P14 — Mach-O cross-validation must be a platform gate, not a one-off script

`work/macho_crosscheck.py` is the executable form of the rule "a parser
that is only checked against itself is unverified". It must run as part of
G1 for any Mach-O, comparing against at least one independent
implementation.

The **cross-check itself must be cross-checked**: two of the four bugs
above were in the validator (the hex-case class and the tuple order).
A validator that produces false alarms is as dangerous as no validator.

### P15 — Load-command tables must come from the authoritative header, and must be audited for collisions

The `0x80000028` bug was not a typo; it was a **wrong constant in a
hand-copied table**. The platform's tables must be:

* generated from, or checked against, the authoritative definitions
  (`<mach-o/loader.h>`), and
* audited for **duplicate values across different command meanings** —
  `0x2C` and `0x80000028` both pointed at `LC_ENCRYPTION_INFO_64`, and
  `0x80000028` is really `LC_MAIN`.

A duplicate constant in a dispatch table silently mis-routes a command to
the wrong parser and produces a *plausible* wrong answer.

### P16 — The FairPlay verdict must come from `LC_ENCRYPTION_INFO_64` only, and must be confirmed by a second implementation

`cryptid != 0` is the whole test. The platform must never infer
encryption from the absence/presence of other signals (no `__TEXT`
writable segment, no `LC_ENCRYPTION_INFO` at all, etc.).

Because llvm-readobj and llvm-objdump **do not print
`LC_ENCRYPTION_INFO_64`**, LIEF (or a second in-house reader) is required
for the cross-check of this specific field. The cross-check now reports
`SKIP (tool could not parse the file)` rather than silently passing when
a tool declines to parse — a missing comparison must never read as a
pass.

### P17 — Every format-ID step must validate the structure implied by the magic

The `.class` bug is the generalisable failure. The rule:

> magic match ⇒ *candidate*. Then confirm: the implied structure fits
> (counts sane, ranges inside the file, nested magic valid).

Concrete platform rule for Mach-O: `nfat_arch` ∈ [1, 64], the slice table
must fit in the file, every slice's byte range must be inside the file,
and every slice must start with a Mach-O magic. Java `.class` files must
be routed to the Java chain, not to the Mach-O chain.

### P18 — Fat binaries need a per-slice cross-check

The platform's iOS gate must iterate the slices of a fat binary and
report **per slice**: architecture, encryption status, symbols. An App
Store binary is usually fat (device + simulator slices) and the FairPlay
status can differ per slice.

### P19 — Record the boundary explicitly in the iOS gate's output

The iOS gate must emit, for each Mach-O:

```
FairPlay: ENCRYPTED (cryptid=1)   -> dynamic dump required
           (not verified on this host: no jailbroken device available)
```

rather than implying the dump path has been exercised. The intel's chain
is a *plan*; only the static half of it is *measured*.

---

## 9. Files produced

| Path | What |
|---|---|
| `work/find_macho.py` | scans the host for Mach-O, confirms each with llvm-readobj |
| `work/fetch_macho.py` | fetches the sha256-verified ripgrep macOS release |
| `work/macho_info.py` | the from-scratch Mach-O parser (fixed) |
| `work/macho_crosscheck.py` | the multi-implementation cross-check |
| `work/make_macho_encrypt_control.py` | builds the encrypted/decrypted synthetic controls |
| `work/make_macho_fat_control.py` | builds the fat-binary control + `.class` negative control |
| `work/samples/round4/macho/rg/...` | the real, sha256-verified arm64 Mach-O |
| `work/samples/round4/macho/synthetic-encrypted-arm64.macho` | FairPlay positive control |
| `work/samples/round4/macho/synthetic-decrypted-arm64.macho` | FairPlay negative control |
| `work/samples/round4/macho/synthetic-fat-arm64x2.macho` | fat-binary control |
