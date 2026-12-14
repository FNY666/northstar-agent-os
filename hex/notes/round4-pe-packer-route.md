# Round 4 — PE packer detect → route → validate layer (intel §8.2)

Intel item: "PE 加壳识别 + 脱壳路由（Unpacker / magicmida-rs 为参照）" and
"PE 解析器加 CLR 检测（有 CLR 即判 .NET，走 .NET 路线不走原生反编译）".

Everything below was run on this host. Commands, real outputs and failure
modes are recorded verbatim.

## 0. Authorization basis

| Sample | Source | Authorization basis |
|---|---|---|
| `elevate-shim.exe` | Microsoft Windows Terminal, open-source (MIT) | open-source release |
| `OpenConsole.exe`, `WindowsTerminal.exe` | Windows Terminal, open-source (MIT) | open-source release |
| `elevate-shim.upx.exe` | **produced on this host** by packing the above with UPX 5.3.1 | own file |
| UPX 5.3.1 | github.com/upx/upx release (GPL-2.0) | open-source release |

No third-party packed/malicious PE was downloaded or analysed.

---

## 1. What the platform had, and what it lacked

The platform has `tools/pe_info.py` — a LIEF-based structural summary
(format, arch, entrypoint, sections, imports, exports, signing, PDB). It
answers "what is this file's structure". It does **not** answer:

* is this binary packed?
* if so, which packer?
* what is the cheapest way to unpack it?
* how do I know the unpack worked?

That is exactly the `detect → route → validate` pipeline the intel asks for,
and it is what this receipt adds.

Host: LIEF 1.0.0-d05b3499b (note the API move the existing `pe_info.py`
already documents: `magic`/`bits` live on `optional_header` in 1.x, and
`header.characteristics` is a hex string, so `is_dll` must be tested against
`characteristics_list`).

---

## 2. Installing the unpack route

`upx` is the cheapest possible unpack route and the intel's reference tools
(Unpacker, magicmida-rs) both special-case it first.

```
$ python3 work/install_upx.py
latest UPX release: v5.3.1
fetching upx-5.3.1-arm64_linux.tar.xz 686316 bytes
installed /home/muse-newapi/platform-improve/work/tools/upx/upx 663536 bytes
exit 0
upx 5.3.1
NRV data compression library 0.84
UCL data compression library 1.03
zlib data compression library 1.3.1.1-motley
LZMA SDK version 4.43
```

**UPX publishes a native `arm64_linux` build.** The platform host is arm64,
so the unpack route runs natively — no x86 emulation needed. The installer
prefers `arm64_linux` and falls back to `amd64_linux`.

---

## 3. Failure mode: UPX refuses Control Flow Guard PEs

The first pack attempt failed:

```
$ upx --best --lzma -o out.tmp elevate-shim.exe
    141112 ->     98616   69.88%    win64/pe
Packed 1 file: 0 ok, 1 error.
upx: elevate-shim.exe: CantPackException: GUARD_CF enabled PE files are not
  supported (use --force to disable)
[exit 1]
```

With `--force`:

```
$ upx --best --lzma --force -o out.tmp elevate-shim.exe
    141112 ->     98616   69.88%    win64/pe
Packed 1 file.
[exit 0]
```

**Platform rule:** UPX rejects CFG-enabled PEs outright. Any UPX-based
route must pass `--force` (or the operator will conclude "not UPX" from a
pack error, which is the wrong conclusion — CFG rejection happens on
*unpacking* too, and is a *packer-side* limitation, not evidence about the
file).

---

## 4. The detector

`work/pe_packer_detect.py` implements the intel's signals:

* **section names** — `.UPX0/.UPX1/.UPX2` (UPX), `.aspack`/`.adata` (ASPack),
  `.vmp0/.vmp1` (VMProtect), `.themida`/`.winlice` (Themida),
  `.nsp0/.nsp1` (NsPack), `.enigma1/.enigma2` (Enigma),
  `.MPRESS1/.MPRESS2`, `.petite`, `.packed`, `.RLPack`, `.sforce`, …
* **section entropy > 7.2 bits/byte** (the intel's REWiki number: UPX ≈ 7.9;
  DIE uses > 7.0 as "suspicious")
* **import count < 20** (the intel's number)
* **string markers** — `UPX!`, `__b_a_n_g_c_l_e__check1234567_`, `VMProtect`,
  `Themida`, `WinLicense`, `Enigma protector`, `PEC2`, …
* **CLR detection** — a `CLR_RUNTIME_HEADER` data directory means the file is
  .NET, so the route must go to the .NET chain, never to a native unpacker.

Output is not just a verdict: it is a **ROUTE**, cheapest first.

### 4.1 Baseline on real, unpacked PEs

```
file: elevate-shim.exe
  PE32+ AMD64 dll=False entry=0x7150 base=0x140000000 tls=False nx=True relocs=True
  size=141112  imports=75 in 8 DLLs  clr=False
  sections:
    .text      vsize=0xb0d7  rsize=0xb200  H=6.363
    .rdata     vsize=0x6362  rsize=0x6400  H=4.974
    .data      vsize=0x518   rsize=0x400   H=2.180
    .pdata     vsize=0xbc4   rsize=0xc00   H=4.859
    .rsrc      vsize=0xd328  rsize=0xd400  H=5.491
    .reloc     vsize=0x190   rsize=0x100   H=4.943
  --> family=none detected  confidence=none
  ROUTE:
      -> no cheap static route; treat as native, go to G3/G4
```

`OpenConsole.exe` (71 import DLLs, 7 sections, max entropy 6.40) and
`WindowsTerminal.exe` (58 import DLLs, max entropy 6.30) — both
`family=none detected`. Clean negative controls.

Note the counter bug this exposed and fixed: the first version reported
`imports=71 in 71 DLLs` because it counted import *descriptors* (one per
DLL) instead of import *functions*. LIEF exposes the functions via
`imp.entries`; the fixed version reports `imports=75 in 8 DLLs` for
elevate-shim. A packer detector whose import count is wrong will
mis-trigger the "<20 imports" rule.

### 4.2 Positive control: a real UPX-packed PE

```
file: elevate-shim.upx.exe
  PE32+ AMD64 dll=False entry=0x26ff0 base=0x140000000 tls=False nx=True relocs=True
  size=98616  imports=11 in 8 DLLs  clr=False
  sections:
    UPX0       vsize=0x1f000  rsize=0x0     H=0.000  chars=0xe0000080
    UPX1       vsize=0x8000   rsize=0x7e00  H=7.926  chars=0xe0000040
    .rsrc      vsize=0xe000   rsize=0xd800  H=5.476
  --> family=UPX  confidence=high
      * string 'UPX!': UPX! signature
      * high-entropy sections (>7.2): UPX1=7.93
      * low import count: 11 imports in 8 DLLs
  ROUTE:
      -> upx -d -o <out> <in>   (cheapest, native, exact)
      -> validate: re-run this detector on the output -> family should become
         'none detected' and the import count should rise
      -> if upx -d says 'NotPackedException', the file is not plain UPX
         -> fall through to the dynamic route
```

All three intel signals fire together: section names, entropy 7.93 (the intel
says UPX ≈ 7.9 — exact match), and import count 11 < 20.

### 4.3 A real bug the positive control caught

The first version printed `family=UPX!` and the **wrong route**
("no cheap static route"). The cause: the string-sig table names the family
`"UPX!"` (the literal signature) while the section table names it `"UPX"`, so
the ROUTE lookup missed.

This is exactly why a positive control is required. A detector that only ever
sees clean files will happily ship a broken route forever.

---

## 5. The unpack step

```
$ upx -d -o elevate-shim.unpacked.exe elevate-shim.upx.exe
    141112 <-     98616   69.88%    win64/pe
Unpacked 1 file.
[exit 0]
```

---

## 6. The VALIDATE step — and why "sha256 must match" is the wrong criterion

```
original sha256: 8ceaf93227ddfb4e21f5fca99e1536bd8fd2e0b0121ee4dfacb34f631e43ed2c
unpacked sha256: 25b89c9619f3014818743a964131e897ba62e419fa077b1fb5c2102b311b686d
DIFFERENT
```

The files are **not** byte-identical, yet the unpack is perfectly good.
This is the single most important measured fact in this receipt, because a
platform that validates an unpack with a hash comparison will reject every
correct unpack.

### 6.1 What actually differs

Section-by-section comparison (`work/pe_unpack_diff.py`):

```
  .text      IDENTICAL (45271 bytes)
  .data      IDENTICAL (1024 bytes)
  .pdata     IDENTICAL (3012 bytes)
  .reloc     IDENTICAL (400 bytes)
  .rdata     DIFFERS (25442 bytes, 204 differing positions, first at 0x3e01)
  .rsrc      DIFFERS (54056 bytes, 199 differing positions, first at 0x1c)

import DLLs A: 8  B: 8
import funcs A: 75  B: 75
DLLs with differing function sets: 0
```

Headers (`work/pe_unpack_locate.py`):

```
A entry=0x7150 base=0x140000000    B entry=0x7150 base=0x140000000   (identical)
A TYPES.LOAD_CONFIG_TABLE rva=0x10d70 size=0x140
B TYPES.LOAD_CONFIG_TABLE rva=0x10d70 size=0x140                  (identical)
A TYPES.DEBUG_DIR          rva=0x10eb0 size=0x70
B TYPES.DEBUG_DIR          rva=0x10eb0 size=0x70                  (identical)

checksum field at 0x140: A=0002e651  B=00000000
Security Directory A: ('TYPES.CERTIFICATE_TABLE', '0x20000', '0x2738')
Security Directory B: ('TYPES.CERTIFICATE_TABLE', '0x0',     '0x0')

file sizes: 141112 == 141112
first differing file offset: 0x140
last  differing file offset: 0x12c6d
number of differing file bytes: 413
```

Mapping the differing offsets to their RVA (`work/pe_unpack_locate.py`):

```
section .rdata: differing file offsets 0x3e01..0x6359
   off 0x3e01  rva 0x10e01  covered by: TYPES.LOAD_CONFIG_TABLE
   off 0x3eb4  rva 0x10eb4  covered by: TYPES.DEBUG_DIR
   off 0x62c0  rva 0x132c0  covered by: NO DATA DIRECTORY
section .rsrc: differing file offsets 0x1c..0x26e
   off 0x1c    rva 0x1601c  covered by: TYPES.RESOURCE_TABLE
```

Reading the actual bytes at `.rdata` 0x3eb4 shows the **CodeView debug
directory**: A has `96 1d f2 6a` (a GUID / signature) and B has
`00 00 00 00`, with the surrounding `IMAGE_DEBUG_DIRECTORY` entries
(Size=0x44, Type=0x02) preserved. UPX zeroes the PDB GUID because the
packed file has no PDB.

The `.rsrc` difference is the **resource directory** being rewritten: the
resource *tree* is reordered (A's type-3 (ICON) subtree moves from
offset 0xc8 to 0x80) while the resource *content* is unchanged. UPX
rebuilds the resource directory when it repacks and restores it.

So the 413 differing bytes are:

| What | Why |
|---|---|
| PE checksum field | UPX does not recompute it |
| Authenticode signature | **UPX drops the signature** (Security directory 0x2738 → 0x0) |
| CodeView debug directory | PDB GUID / signature zeroed |
| LOAD_CONFIG / debug structures | same |
| .rsrc directory | reordered by the repack |

### 6.2 The correct acceptance criterion

`work/pe_unpack_validate.py` implements it:

```
REPORT  Authenticode signature: original rva=0x20000 size=0x2738 ->
        unpacked rva=0x0 size=0x0 (LOST)
REPORT  file size: 141112 -> 141112
--------------------------------------------------------------------------
  PASS V1 unpacked parses as a PE                     LIEF parsed elevate-shim.unpacked.exe
  PASS V2 executable section(s) byte-identical        .text -> identical (45271 bytes)
  PASS V3 import table equivalent                     8 DLLs / 75 functions, same sets
  PASS V4 entrypoint + imagebase match                entry 0x7150->0x7150 base 0x140000000->0x140000000
  PASS V5 unpacked executable section is real code    packed 32256 bytes -> unpacked 45271 bytes
--------------------------------------------------------------------------
VERDICT: UNPACK VALIDATED
```

**V1** the output parses as a PE
**V2** the executable section is byte-identical to the original's
**V3** the import table is equivalent (same DLL set, same function sets)
**V4** the entry point and imagebase match
**V5** the output no longer looks packed (executable section grew from the
compressed blob to real code)

and, reported but not required:

**the Authenticode signature is lost.** The platform must say so — an unpacked
binary is no longer signed, and any code that trusts the signature must be
told.

---

## 7. Platform updates proposed from this receipt

### P8 — Add a PE "detect → route → validate" gate

Replace the current "parse the PE" step with three sub-steps that each emit
a verdict:

```
G1  detect   -> family, confidence, reasons          (work/pe_packer_detect.py)
G1  route    -> the cheapest next action               (same tool)
G5  unpack   -> run the route
G5  validate -> V1..V5                               (work/pe_unpack_validate.py)
```

The route must be **ordered by cost**, cheapest first: `upx -d` before any
dynamic unpacker before manual Ghidra OEP work.

### P9 — Never validate a PE unpack with a hash comparison

Measured: a correct `upx -d` output differs from the original in 413 bytes
(checksum, signature, debug GUID, resource directory). The platform must use
V1–V5 and must additionally **report the lost Authenticode signature**.

This is a general rule, not just for UPX: any packer that rewrites the
resource directory or the import table will fail a byte comparison while
producing a perfectly usable binary.

### P10 — `upx` must be a platform tool, invoked with `--force`

`work/install_upx.py` installs the **arm64** build. `upx --force` is required
for CFG-enabled PEs, which are the default for anything built with modern
MSVC.

### P11 — CLR detection must short-circuit the native route

`work/pe_packer_detect.py` reports `clr=<bool>` from the
`CLR_RUNTIME_HEADER` data directory. When it is set, the route must go to
the .NET chain (de4dot → ILSpy → IL), never to a native unpacker. This is
the intel's "PE 解析器加 CLR 检测" requirement, and it belongs in the *same*
tool as the packer detector so the platform cannot route a .NET binary down
the native path by accident.

### P12 — Import counts must count functions, not DLLs

Recorded because the bug was real and would have caused false positives on
the "<20 imports" rule: use `imp.entries`, not `pe.imports`.

### P13 — Record the CLR/.NET chain's own evidence

See `notes/round4-dotnet-chain.md` for the .NET half (de4dot build from
source, ConfuserEx obfuscation, ILSpy C#-vs-IL measurement).

---

## 8. Files produced

| Path | What |
|---|---|
| `work/pe_packer_detect.py` | PE packer detection + route |
| `work/install_upx.py` | installs UPX (prefers the native arm64 build) |
| `work/make_upx_control.py` | builds the UPX positive control end to end |
| `work/pe_unpack_diff.py` | section / import / header diff of original vs unpacked |
| `work/pe_unpack_bytes.py` | locates the differing byte ranges |
| `work/pe_unpack_locate.py` | maps the differing offsets to RVAs and data directories |
| `work/pe_unpack_validate.py` | the V1–V5 validation gate |
| `work/samples/round4/pepack/elevate-shim.upx.exe` | the real UPX-packed PE |
| `work/samples/round4/pepack/elevate-shim.unpacked.exe` | its UPX-unpacked form |
| `work/tools/upx/upx` | UPX 5.3.1 (arm64) |
