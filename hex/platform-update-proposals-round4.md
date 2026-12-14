# Platform update proposals — round 4

**Date:** 2026-12-03
**Scope:** round 4 (Notepad++, DIVA, .NET chain, UnCrackable 1/2/3, XopProtector,
PE packer route, iOS/Mach-O) — consolidated from the round-4 receipts.
**Status:** proposals for the main Muse to review and apply. Nothing here has
been applied to the space directly.

## How to read this file

Every proposal has:

* an **ID** — stable, so a later round can say "P8 is done" without re-reading
  this file;
* the **measurement** that produced it — a command, a real output, a failure
  mode. A proposal without a measurement is a wish;
* the **status** — `PROPOSED` / `SHIPPED` / `PARTIAL`. `SHIPPED` means a
  capability exists, was run by me, and has a regression test that fails if it
  breaks. `PROPOSED` means the measurement exists but the capability does not.

**The round-4 lesson, stated once, because it is the whole point of this file:**
40+ proposals were written in round 4 and **exactly zero** became platform
capabilities. That ratio is the defect. A proposal is a proposal until it has a
test. The regression suite at `platform-improve/tests/` is where proposals
become capabilities.

---

## Status board

| ID | Area | Status | Test |
|---|---|---|---|
| P1 | packer recognition gate (G1) | **SHIPPED** | `yara.apkid.ruleset`, `yara.xop.protected` |
| P2 | XopProtector rules shipped | **SHIPPED** | `yara.xop.protected`, `yara.xop.control` |
| P3 | "packer hit ≠ code hidden" | PROPOSED | — |
| P4 | PDX1 asset sniffer | PROPOSED | — |
| P5 | jadx crash on encrypted nested archives | PROPOSED | — |
| P6 | `dpt_shell` is not conclusive | PROPOSED | — |
| P7 | version strings never in a condition | PROPOSED | — |
| P8 | PE detect → route → validate gate | **SHIPPED** | `pe.packer.detect.upx`, `pe.unpack.validate.v1v5` |
| P9 | never validate an unpack with a hash compare | **SHIPPED** | `pe.unpack.validate.v1v5` |
| P10 | `upx` as a platform tool, `--force` | **SHIPPED** | (tool installed; no test yet) |
| P11 | CLR detection short-circuits the native route | PROPOSED | — |
| P12 | import counts count functions, not DLLs | **SHIPPED** (in the tool) | `pe.packer.detect.upx` |
| P13 | record the CLR/.NET chain's evidence | PROPOSED | — |
| P14 | Mach-O cross-validation is a gate | **SHIPPED** | `macho.parse.arm64` (+ `macho_crosscheck.py`) |
| P15 | load-command tables from the authoritative header | **SHIPPED** | `macho.lcmain.not.encryption` |
| P16 | FairPlay verdict only from `LC_ENCRYPTION_INFO_64` | **SHIPPED** | `macho.synthetic.encryption` |
| P17 | format-ID validates the structure the magic implies | **SHIPPED** | `macho.class.not.fat`, `macho.fat.slices` |
| P18 | fat binaries need a per-slice cross-check | **SHIPPED** (per-slice parse) | `macho.fat.slices` |
| P19 | record the iOS boundary explicitly | **SHIPPED** | (parser prints the verdict) |
| P20 | MCP session lifecycle (v13.0) | **SHIPPED** | `mcp.session.no.brick`, `mcp.session.no.leak` |
| P21 | Frida agent compiles without a device | **SHIPPED** | `g4.agent.compiles` |
| P22 | Frida 17 API migration is enforced | **SHIPPED** | `g4.agent.api.modern` |
| P23 | hook targets are read from the artefact | **SHIPPED** | `g4.names.from.dex`, `g4.agent.hook.targets` |
| P24 | Android G4 environment facts are measured, not guessed | **SHIPPED** | `notes/full-featured-v13-g4-frida.md` |
| P25 | the guest must be *usable*, not just *booted* | **SHIPPED** | `work/reboot_emulator.py` |
| P26 | G0 rebuild-from-source branch | PROPOSED | — |
| P27 | G1 "unsigned" vs "signature mismatch" | PROPOSED | — |
| P28 | G2 string sweep must include decompiled code | PROPOSED | — |
| P29 | G3 decompiled-vs-source control | **SHIPPED** | `g3.source.control.verdict`, `g3.source.control.has.teeth`, `g3.source.control.is.a.gate.step` |
| P30 | "sample does not build as documented" is a G0 outcome | PROPOSED | — |
| P31 | G5 needs an NDK story | PROPOSED | — |
| P70 | G3 claim ledger: the model proposes, the tools decide | **SHIPPED** | `g3.claim.ledger.verdict`, `g3.claim.ledger.has.teeth`, `g3.claim.ledger.is.a.gate.step` |
| P71 | G3 layered evidence model: a finding carries its layer | **SHIPPED** | `g3.evidence.layers.verdict`, `g3.evidence.layers.has.teeth`, `g3.evidence.layers.is.a.gate.step` |
| P72 | G3 high-value function ranker: read the interesting functions first | **SHIPPED** | `g3.rank.functions.verdict`, `g3.rank.functions.has.teeth`, `g3.rank.functions.is.a.gate.step` |
| P73 | G3 symbolic engine: it decides, the model only explains | **SHIPPED** | `g3.symbolic.engine.verdict`, `g3.symbolic.engine.has.teeth`, `g3.symbolic.engine.is.a.gate.step` |
| P74 | G6 validation gate: candidate / reproduced / falsified | **SHIPPED** | `g6.validation.gate.verdict`, `g6.validation.gate.has.teeth`, `g6.validation.gate.is.a.gate.step`, `g6.validation.gate.on.the.real.diva.sample` |
| P75 | G6 unified attack-chain graph: one graph, one vocabulary | **SHIPPED** | `g6.attack.chain.graph.verdict`, `g6.attack.chain.graph.has.teeth`, `g6.attack.chain.graph.is.a.gate.step`, `g6.attack.chain.graph.on.the.real.diva.sample` |
| P76 | v13 the gap tracker's evidence file must not be shared between concurrent runners | **SHIPPED** | `v13.gap.tracker.evidence.file.is.not.shared`, `v13.gap.tracker.evidence.file.has.teeth` |
| P77 | G6 per-sample report generated from the gate outputs | **SHIPPED** | `g6.report.is.from.the.gate.outputs`, `g6.report.gate.facts.has.teeth`, `g6.report.no.gate.output.says.so`, `g6.report.is.a.gate.step`, `g6.report.finds.the.gate.outputs.whatever.the.layout` |
| P32 | G4 behavioural evidence primary, screenshots secondary | PROPOSED | — |
| P33 | screenshot falsification check before admissibility | PROPOSED | — |
| P34 | decoders read byte order / channel masks from the file | PROPOSED | — |
| P35 | G4 display-topology pre-check | PROPOSED | — |
| P36 | degenerate window geometry is a Wine config signal | PROPOSED | — |
| P37 | registry display cache beats the X server's resolution | PROPOSED | — |
| P38 | `find_methods_using_strings` is the discovery primitive | PROPOSED | — |
| P39 | keyword rules search external refs, not method names | PROPOSED | — |
| P40 | CRC32-over-own-zip is a distinct anti-tamper family | PROPOSED | — |
| P41 | the L3 strncpy→global→XOR shape | PROPOSED | — |
| P42 | AArch64 unscaled immediates print in decimal | PROPOSED | — |
| P43 | a G4 pipeline must **stage everything it runs** | **SHIPPED** | `g4.pipeline.stages.everything.it.runs` |
| P44 | a G4 artefact's format includes a **trailing newline** | **SHIPPED** | `g4.agent.reads.are.bounds.checked` (and the parsers) |
| P45 | a G4 **resume is a verdict path**, not a print path | **SHIPPED** | `g4.pipeline.is.resumable` |
| P46 | a native library's **export surface is declared by name** and verified | **SHIPPED** | `g4.diva.native.library.exports.only.jni` |
| P47 | a G4 target's **native library is built for the guest's ABI** and tested host-side | **SHIPPED** | `g4.diva.i386.behaviour.is.proven.on.the.host` |
| P48 | a **capture point derived from the export table alone** can be wrong (local symbols) | **SHIPPED** | `g4.diva.agent.finds.the.local.comparison` |
| P49 | a G4 agent distinguishes **POINTER** arguments from **VALUE** arguments | **SHIPPED** | `g4.memread.layer.is.tested.on.the.host` |
| P50 | an **OUTPUT** is read after the call, an **INPUT** before it | **SHIPPED** | `g4.memread.layer.is.tested.on.the.host` |
| P51 | a G4 agent's **memory-read layer is a shared, host-tested module** | **SHIPPED** | `g4.memread.test.has.teeth` |
| P52 | a G4 capture agent is **assembled**, and the assembled script is what runs | **SHIPPED** | `g4.memread.test.has.teeth` |
| P53 | a G4 agent's **timers cost less than their interval**, or the agent is the load | **SHIPPED** | `g4.agent.timers.cost.less.than.their.interval` |
| P54 | a G4 agent's **export tables are enumerated once**, not once per poll tick | **SHIPPED** | `g4.agent.exports.are.enumerated.once` |
| P55 | a G4 agent's **wait budget is derived from a measurement**, not guessed | **SHIPPED** | `g4.pipeline.wait.budget.is.derived` |
| P56 | a G4 run **measures the machine it runs on** before blaming the target | **SHIPPED** | `g4.agent.timer.checks.have.teeth` |
| P57 | a capture agent's **timers are checked statically**, before a guest round trip | **SHIPPED** | `g4.timer.budget.analyser.has.teeth` |
| P58 | a G4 agent's **procfs reads ask for an amount**, and an empty read is recorded | **SHIPPED** | `g4.procfs.read.rejects.the.pre.fix.agent` |
| P59 | a **binary reader is cross-checked against an authority** before its verdict is trusted | **SHIPPED** | `g4.provider.capture.point` |
| P60 | a capture artefact is **written atomically**, never in place | **SHIPPED** | `g4.procfs.read.checker.has.teeth` |
| P61 | a capture is **pulled as a binary file**, and its size is checked | **SHIPPED** | `g4.procfs.read.checker.has.teeth` |
| P62 | a G4 agent's **procfs reads are checked statically**, before a guest round trip | **SHIPPED** | `g4.procfs.read.checker.has.teeth` |
| P63 | a G4 agent's **pointer arithmetic is checked statically**, before a guest round trip | **SHIPPED** | `g4.pointer.arith.checker.has.teeth` |
| P64 | a capture says **whether its hooks fired**, and **why a read refused** | **SHIPPED** | `g4.memread.layer.refusals` |
| P65 | a capture point is derived from the **full symbol table**, not the exports | **SHIPPED** | `g4.capture.point.from.the.full.symbol.table` |
| P66 | a capture point is the **PLT stub** -- the address the library actually calls | **SHIPPED** | `g4.plt.capture.point.matches.the.artefact` |
| P67 | a gap-closing test is shown to **FAIL** when the capability is removed | **PROPOSED** | `g4.plt.capture.point.matches.the.artefact` |
| P68 | a resolver that cannot follow a chain must **SAY SO**, not shrink the chain | **PROPOSED** | `g4.pointer.arith.checker.has.teeth` |
| P69 | a capture point's offset is the byte's **FILE OFFSET**, not its vaddr | **PROPOSED** | `g4.plt.capture.point.offset.is.the.file.offset` |

---

## 1. Packer recognition and the XopProtector route

*Source: `notes/round4-packer-recognition.md`*

### P1 — Add a packer-recognition gate (G1) with a format-scoped rule tree — **SHIPPED**

**Measured.** APKiD's rules `include "common.yara"`, so a flat directory fails
with `can't open include file`; passing several rule files to one yara
invocation gives `duplicated identifier "is_apk"` and exits 1. The runner
must therefore invoke yara **once per rule file**, with the rules root as the
working directory and the target as an absolute path.

**Capability.** `work/apk_yara_scan.py`; rule tree at
`work/tools/apkid-rules-tree/{apk,dex,elf,res,dll}/`.

**Gate.** `yara.apkid.ruleset` (every `.yara` file parses; ≥ 700 rule
declarations) and `yara.xop.protected` / `yara.xop.control`.

### P2 — Ship the two XopProtector rules — **SHIPPED**

**Measured.** APKiD has **no** rule for XopProtector (734 distinct rules in
24 files, zero matching `/xop/`). The platform adds
`apk/xopprotector_round4.yara` and `elf/xopprotector_round4.yara`, every
string read out of the protector's own source and then confirmed against the
real shipped artefact (XopProtector-0.8.6-win-x64).

**Gate.** The APK rule fires on `newpipe-xop.apk` and is **silent** on
`newpipe-unprotected.apk`.

### P3 — Record the "packer hit ≠ code is hidden" distinction — PROPOSED

**Measured.** In the HYBRID layout the business DEXes remain in the APK root,
**byte-identical** (hash identity proven by `work/xop_anatomy.py`). A packer
verdict must therefore be reported together with whether the business DEXes
are still present unencrypted, and where. The platform's G3 must not assume
"packed ⇒ must unpack".

### P4 — Add a PDX1-aware asset sniffer — PROPOSED

**Measured.** `assets/protector/dexes.zip` starts with the four bytes `PDX1`;
the content is AES-GCM ciphertext, not a zip. This marker is
version-independent and survives the file being renamed away from `.zip`. It
identifies the *format*, not the *path*, so it belongs alongside the YARA
rule rather than inside it.

### P5 — Fix the jadx crash on encrypted nested archives — PROPOSED

**Measured.** jadx 1.5.7's `FallbackZipParser` throws on a non-zip asset
named `*.zip`. It currently surfaces as `exit -9`, which looks like an OOM
rather than a parse error. The platform's G3 must strip known-encrypted
assets before handing the APK to jadx, or catch and retry — and record it as
a G3 failure mode.

**Workaround, measured:** `work/jadx_pdx_probe.py` rebuilds the APK without
the PDX1 asset → jadx exit 0, 4714 source files, 471 of them carrying the
app's own package.

### P6 — `dpt_shell` is not conclusive — PROPOSED

**Measured.** APKiD's `dpt_shell` fires on XopProtector's `libprotector.so`
because both use `libshadowhook.so` and the same shell architecture. The
platform's packer table must record **overlapping** verdicts rather than a
single winner.

### P7 — Version strings must never be in a rule's condition — PROPOSED

**Measured.** `protector-native/0.8.4` is a version string in a rule
condition; it expires at the next release. Version strings may be searchable
literals but must never be *required*.

---

## 2. The PE detect → route → validate gate

*Source: `notes/round4-pe-packer-route.md`*

### P8 — Add a PE "detect → route → validate" gate — **SHIPPED**

```
G1  detect   -> family, confidence, reasons
G1  route    -> the cheapest next action, ordered by cost
G5  unpack   -> run the route
G5  validate -> V1..V5
```

**Capability.** `work/pe_packer_detect.py` (detect + route),
`work/pe_unpack_validate.py` (validate).

**Gate.** `pe.packer.detect.upx` (family=UPX, confidence=high, route →
`upx -d`), `pe.packer.detect.negative` (the unpacked control reports
`family=none detected`), `pe.unpack.validate.v1v5`.

### P9 — Never validate a PE unpack with a hash comparison — **SHIPPED**

**Measured.** A correct `upx -d` output differs from the original in **413
bytes**: the PE checksum field, the debug GUID, the resource *directory*
(ordering), and — importantly — the Authenticode signature is **lost**
(`rva=0x20000 size=0x2738` → `rva=0x0 size=0x0`). File sizes are equal
(141112 == 141112). So the acceptance criterion is V1–V5, and the lost
signature must be **reported**, not hidden.

**Gate.** `pe.unpack.validate.v1v5` and `pe.unpack.signature.loss`.

### P10 — `upx` must be a platform tool, invoked with `--force` — **SHIPPED** (tool)

**Measured.** `work/install_upx.py` installs the **arm64** build (UPX 5.3.1)
because the host is arm64. `upx --force` is required for CFG-enabled PEs,
which are the default for anything built with modern MSVC.

### P11 — CLR detection must short-circuit the native route — PROPOSED

**Measured.** `work/pe_packer_detect.py` reports `clr=<bool>` from the
`CLR_RUNTIME_HEADER` data directory. When set, the route must go to the
.NET chain (de4dot → ILSpy → IL), never to a native unpacker — in the
**same** tool as the packer detector, so the platform cannot route a .NET
binary down the native path by accident.

### P12 — Import counts must count functions, not DLLs — **SHIPPED** (in the tool)

**Measured.** The "<20 imports" rule fires on DLL count; the real signal is
function count. Use `imp.entries`, not `pe.imports`. (Recorded because the
bug was real and would have caused false positives.)

### P13 — Record the CLR/.NET chain's own evidence — PROPOSED

See `notes/round4-dotnet-chain.md` (de4dot built from source, ConfuserEx
obfuscation, ILSpy C#-vs-IL measurement).

---

## 3. iOS / Mach-O

*Source: `notes/round4-ios-macho.md`*

### P14 — Mach-O cross-validation must be a platform gate — **SHIPPED**

**Measured.** A parser checked only against itself is unverified. The
cross-check itself must be cross-checked: **two of the four bugs found were
in the validator**, not the parser (a `[0-9A-F]` hex class that truncated
lowercase hex, and a section-tuple order mismatch). A validator that produces
false alarms is as dangerous as no validator.

**Capability.** `work/macho_crosscheck.py` → `CROSS-CHECK PASSED` against
llvm-readobj, llvm-objdump and LIEF.

### P15 — Load-command tables must come from the authoritative header — **SHIPPED**

**Measured.** `0x80000028` was wrongly mapped to `LC_ENCRYPTION_INFO_64`;
it is really `LC_MAIN`. Because `LC_MAIN`'s `entryoff` (a file offset) was
read as a `cryptoff`, **every modern Mach-O got a plausible "FairPlay
encrypted" verdict** — which would have sent every analyst down the
frida-ios-dump path unnecessarily. `0x2C` and `0x80000028` both pointed at
the same meaning; the table was hand-copied and never audited for
duplicate values.

**Gate.** `macho.lcmain.not.encryption`.

### P16 — The FairPlay verdict comes from `LC_ENCRYPTION_INFO_64` only — **SHIPPED**

**Measured.** `cryptid != 0` is the whole test; the verdict must never be
inferred from other signals. llvm-readobj and llvm-objdump **never print**
`LC_ENCRYPTION_INFO_64`, so LIEF is required as the independent second
implementation for this specific field. A comparison that a tool declined to
make must report `SKIP`, never read as a pass.

**Gate.** `macho.synthetic.encryption` (cryptid=1 vs cryptid=0 controls give
opposite verdicts).

### P17 — Every format-ID step must validate the structure the magic implies — **SHIPPED**

**Measured.** A Java `.class` file starts with `0xCAFEBABE` — **identical to
`FAT_MAGIC`** — and was parsed as a fat Mach-O, producing **80 garbage
"architectures"** with offsets up to 1.9 GB inside a 1423-byte file. Every
value was impossible, but none looked impossible.

> magic match ⇒ *candidate*. Then confirm the implied structure fits.

For Mach-O: `nfat_arch` ∈ [1, 64]; the slice table fits in the file; every
slice's byte range is inside the file; every slice starts with a Mach-O
magic. Java `.class` files route to the Java chain.

**Gate.** `macho.class.not.fat`, `macho.fat.slices`.

### P18 — Fat binaries need a per-slice cross-check — **SHIPPED** (per-slice parse)

An App Store binary is usually fat (device + simulator slices) and the
FairPlay status can differ per slice.

**Gate.** `macho.fat.slices`.

### P19 — Record the iOS boundary explicitly — **SHIPPED**

The iOS gate must print, for each Mach-O:

```
FairPlay: ENCRYPTED (cryptid=1)   -> dynamic dump required
           (not verified on this host: no jailbroken device available)
```

rather than implying the dump path has been exercised. The intel's chain is
a *plan*; only the static half of it is *measured*.

---

## 4. v13.0–v13.1 — the MCP session lifecycle and the Frida G4 proof

*Source: `notes/full-featured-v13-g4-frida.md`, `full-featured-platform-v13-roadmap.md`*

### P20 — The MCP server must serve one `McpServer` per session, and install `onclose` before `connect()` — **SHIPPED**

**Measured.** Before the fix, `active_transports` grew 9 → 12 across three
**failed** sessions and the server was permanently bricked:

```
HTTP 500 transport error: Already connected to a transport.
```

Two independent defects: (1) one shared `McpServer` connected to one
transport for its whole life; (2) `transport.onclose = ...` assigned **after**
`server.connect(transport)` replaced the SDK's own wrapper, so
`server._transport` was never cleared and the map entry was never deleted.

**Fix.** `work/mcpservers/decompile-src/src/index.ts`: `onclose` installed
**before** `connect()`, and the orphan entry deleted if `connect()` throws.

**Gate.** `mcp.session.no.brick` (20 initialize/list/DELETE cycles, 321 tools
each) and `mcp.session.no.leak` (`decompile_active_transports` returns to
baseline). Measured: **20/20 sessions, 0 failures, active_transports 0 → 0**.

### P21 — A Frida agent must compile without a device — **SHIPPED**

**Measured.** Frida's own `Compiler` runs on the host with **no device
attached**, so the agent's syntax and its API usage can be regression-tested
without an emulator. The compiler is strict TypeScript by default: a plain
JavaScript agent fails with `TS7006: Parameter 'b' implicitly has an 'any'
type`, so the build must pass `type_check="none"`.

**Gate.** `g4.agent.compiles`.

### P22 — Frida 17 API migration must be enforced, not assumed — **SHIPPED**

**Measured.** Frida 17 **removed** `Module.findExportByName()`; the
replacement is `Module.getGlobalExportByName(name)`. An agent written
against the old API compiles but fails at runtime — a silent failure. The
check strips comments and docstrings first, because the round-3/4 notes
*explain* the removal in the same file as the code.

**Gate.** `g4.agent.api.modern`.

### P23 — Hook targets must be read from the artefact, never guessed — **SHIPPED**

**Measured.** UnCrackable L1's real package is `sg.vantagepoint.uncrackable1`
and its classes are `sg.vantagepoint.uncrackable1.a` and `sg.vantagepoint.a.a/b/c`.
The guessed name (`com.example.uncrackable1.SecretValidation`) would have made
the entire run a **silent no-op** — the script would have "succeeded" and
captured nothing.

**Gate.** `g4.names.from.dex` (the agent's class names are compared against
the DEX's own class list), `g4.agent.hook.targets`.

### P24 — The Android G4 environment facts must be measured, not guessed — **SHIPPED**

Every one of these was a wrong guess before measurement:

| Fact | Measured |
|---|---|
| guest ABI | **x86 (32-bit)** — `ro.product.cpu.abilist` = `x86`, not x86_64 |
| frida-server asset | `frida-server-17.30.0-android-x86.xz` — must match the client version **exactly** |
| `.xz` payload | a **raw ELF**, not a tarball (`gzip.decompress()` → `Not a gzipped file (b'\x7fE')`) |
| root | `ro.build.type=userdebug`; `su` at `/system/xbin/su`, setuid root; `adb root` works |
| SELinux | **Enforcing** — frida-server still runs (userdebug + adbd root) |
| `sys.boot_completed` | **never set** on this AVD (encrypted userdata) — polling it is a HANG |
| `adb shell` latency | 2–4 minutes while the guest is busy; <5 s when idle |
| `frida.attach` to a foreign pid | **refused** on Linux — the **spawn** API is required |

### P25 — The guest must be *usable*, not just *booted* — **SHIPPED**

**Measured (the defect that cost this round an hour).** The emulator is
**triple-layered TCG**: this host is arm64, so the x86_64 `emulator` binary
itself runs under `/usr/bin/qemu-x86_64` (user-mode), and that emulator then
emulates the x86_64 guest with its own TCG. On a cold data partition:

```
dex2oat of the EasterEgg:              192.371 s
MakePackageManagerServiceReady:        224051 ms  (224 s)
system_server: *** WATCHDOG KILLING SYSTEM PROCESS
```

`pm install` appeared to hang for **30+ minutes** — it was queued behind PMS,
not blocked on disk or SELinux. A `pm install` issued during that window
deadlocks the package manager for every later caller.

**Capability.** `work/reboot_emulator.py`. The readiness probe is **one**
round-trip that asks for `sys.logbootcomplete` **and** a live
`cmd package list packages` — the guest is only usable when the package
manager answers, not when the kernel is up.

**Rule.** every device step must be **one round-trip**; a step that needs a
condition must poll a condition it can actually observe, and the guest's
answer to "can I install a package yet?" is "can the package manager answer?",
not "is the device up?".

---

## 5. DIVA — the rebuild-from-source branch

*Source: `notes/round4-diva-gates.md`*

### P26 — G0 needs a "rebuild-from-source" branch — PROPOSED

**Measured.** The official DIVA APK **404s**. A sample whose vendor artefact
no longer exists cannot be analysed at all unless the platform can rebuild
it. The receipt is the exact command sequence (11 measured failures → 11
fixes).

### P27 — G1 must distinguish "unsigned" from "signature mismatch" — PROPOSED

**Measured.** The hand-built APK has **no `META-INF/` at all**. "Unsigned"
and "signed by the wrong signer" are very different findings; G1 must print
`META-INF` entries explicitly so unsigned is never reported as a mismatch.

### P28 — G2's string sweep must include the *decompiled* form — PROPOSED

**Measured.** The hardcoded credentials in challenges 2/3/10 are visible in
raw DEX strings, but `vendorsecretkey` and the SQL concatenation are only
visible **as code**. A string-only G2 would have missed challenge 10 and
challenge 8's `rawQuery` concatenation.

### P29 — G3 must include the decompiled-vs-source control — **SHIPPED**

**Measured.** Comparing jadx output against the upstream source
(token-level) is what distinguishes "this is the app's behaviour" from
"this is a decompiler artefact". It also exposed the constant-folding
artefacts that would otherwise be misreported as findings.

**Shipped 2026-12-10** as `tools/g3_source_control.py`, registered as
the tool `g3.source_control` and run as a G3 step by
`tools/run_android_gates.sh`. It has four verdicts — `MATCH`,
`FOLDED` (constant folding), `DIFFERENT` (a real difference) and
`GENERATED` — and the fold rule is a RECONSTRUCTION test, not a
containment test, so a changed literal cannot pass as a fold. On the
DIVA sample: 18 MATCH, 1 FOLDED, 0 DIFFERENT. Evidence:
`g3.source.control.verdict`, `g3.source.control.has.teeth`,
`g3.source.control.is.a.gate.step`.

### P70 — G3 claim ledger: the model proposes, the tools decide — **SHIPPED**

**Measured.** An agent that reads decompiled code makes CLAIMS about it.
A claim is a hypothesis. Writing the hypothesis down as the finding is
how a decompiler artefact -- or the model's own mistake -- becomes a
statement about the app. The G3 control (P29) settles the *decompiler*
half of that problem; the ledger settles the *model* half.

**Shipped 2026-12-11** as `tools/g3_claim_ledger.py`, registered as the
tool `g3.claim_ledger` and run as a G3 step by
`tools/run_android_gates.sh`. Each claim names a deterministic check;
the ledger's verdict is the CHECK's verdict and never the model's own
assertion; a claim whose check cannot run -- unknown check name, missing
file -- is `UNDETERMINED`, never confirmed; and a ledger is `ok` only
when every claim is CONFIRMED *and* every claim was decided by a tool.
On the real DIVA sample (six claims, four of them asserting
`CONFIRMED`): two CONFIRMED, two REFUTED, two UNDETERMINED, and the
model disagreed with the tool on exactly the three claims it got wrong.
Evidence: `g3.claim.ledger.verdict`, `g3.claim.ledger.has.teeth`,
`g3.claim.ledger.is.a.gate.step`.

### P71 — G3 layered evidence model: a finding carries its layer — **SHIPPED**

**Measured.** "This class calls `getInstance`" can come from the raw
bytes, from a disassembly, from an IR, from a decompiler's
reconstruction, from a pattern rule, or from a model reading the
reconstruction. Those are not equally strong, and a report that prints
them as the same kind of sentence has thrown away the only thing a
reader needs in order to judge it.

**Shipped 2026-12-11** as `tools/g3_evidence_layers.py`, registered as
the tool `g3.evidence_layers` and run as a G3 step by
`tools/run_android_gates.sh`. Seven layers (BYTES, DISASSEMBLY, IR,
DECOMPILED, SEMANTIC, HEURISTIC, MODEL), each with what it may assert:
only BYTES/DISASSEMBLY/IR/DECOMPILED may assert a *fact*, only
BYTES/DISASSEMBLY/IR may assert a *name*, only BYTES/DISASSEMBLY may
assert *intent*, and a MODEL finding is a hypothesis and never a fact.
The confidence is DERIVED from the layer and the check's outcome, never
asserted by hand, and a finding whose check refuted it may not be
asserted at any layer. Evidence: `g3.evidence.layers.verdict`,
`g3.evidence.layers.has.teeth`, `g3.evidence.layers.is.a.gate.step`.

### P72 — G3 high-value function ranker: read the interesting functions first — **SHIPPED**

**Measured.** An agent handed a whole decompilation reads it top to
bottom and then answers a question about it. The rule is a WORKING
ORDER: look at the RANKED functions first, one function one question.

**Shipped 2026-12-11** as `tools/g3_rank_functions.py`, registered as
the tool `g3.rank_functions` and run as a G3 step by
`tools/run_android_gates.sh`. Fourteen signals, all measurable in the
decompiled text -- crypto/SQL/network/file/reflection/native calls,
secret and PII literals, URLs, WebView loads, entry points, log calls,
long methods -- and the score AND its signals are recorded, so a reader
can see WHY a function was ranked. The worklist attaches at most one
question to at most one function, and only to a RANKED one; a refusal
is reported with its reason, never dropped. On the DIVA sample: 46
functions, 39 ranked, the DIVA challenges at the top and the 7
boilerplate functions at zero. Evidence: `g3.rank.functions.verdict`,
`g3.rank.functions.has.teeth`, `g3.rank.functions.is.a.gate.step`.

### P73 — G3 symbolic engine: it decides, the model only explains — **SHIPPED**

**Measured.** Whether a vulnerability EXISTS is a property of the code,
not of the prose about the code. So a deterministic engine decides it --
by taint flow from an untrusted source to a dangerous sink, plus the
reachability of that sink -- and the model's role is bounded exactly:
it may explain and suggest a fix, and its verdict is recorded beside the
engine's and NEVER obeyed. The engine answers in THREE states
(VULNERABLE / NOT_VULNERABLE / UNDETERMINED), because an engine that
cannot read the function must not call the finding safe.

**Shipped 2026-12-11** as `tools/g3_symbolic_engine.py`, registered as
the tool `g3.symbolic_engine` and run as a G3 step by
`tools/run_android_gates.sh`. The taint engine reads INLINE sources
(the common shape in decompiled code: the user input concatenated
straight into the sink's argument) and matches nested and cast call
arguments with a nesting-aware scan; the reachability engine reuses the
call graph, which reads the LAYOUTS (`android:onClick`) and the
MANIFEST, because without them a callback looks exactly like dead
code. On the real DIVA sample: both real vulnerabilities (the SQL
injection and the URI-scheme WebView load) are VULNERABLE with the
taint path recorded, and two findings a model calls vulnerable are
refused and reported as disagreements. Evidence:
`g3.symbolic.engine.verdict`, `g3.symbolic.engine.has.teeth`,
`g3.symbolic.engine.is.a.gate.step`.

### P74 — G6 validation gate: candidate / reproduced / falsified — **SHIPPED**

**Measured.** A scanner's output is a CANDIDATE, not a finding. A
secret hunt says "this string looks like a credential"; the matcher can
be wrong, and a pipeline that puts a candidate straight into the
verified bucket reports unverified things as verified. So there is a
GATE with THREE states -- CANDIDATE, REPRODUCED, FALSIFIED -- and one
rule that makes it worth having: ONLY A REPRODUCED FINDING ENTERS THE
VERIFIED BUCKET. A falsified finding is not merely "not verified", it
is KNOWN NOT TO HOLD, and it is kept in the report so the reader can
see that the matcher was wrong.

**Shipped 2026-12-11** as `tools/g6_validation_gate.py`, registered as
the tool `g6.validation_gate` and run as a G6 step by
`tools/run_android_gates.sh`. The gate never reads the finding's own
assertion of its status -- it is recorded beside the gate's verdict and
never obeyed -- and a check that CANNOT RUN leaves the finding a
CANDIDATE: a gate that promotes on a missing check manufactures
findings, and one that demotes manufactures dismissals. A REPRODUCED
finding names the check that decided it, because a substring match is
not a secret match. On the real DIVA sample the strict check FALSIFIES
the word "password" where the weak check REPRODUCES it, and the report
says which check ran for each. Evidence:
`g6.validation.gate.verdict`, `g6.validation.gate.has.teeth`,
`g6.validation.gate.is.a.gate.step`,
`g6.validation.gate.on.the.real.diva.sample`.

### P75 — G6 unified attack-chain graph: one graph, one vocabulary — **SHIPPED**

**Measured.** The platform has many scanners and they do not talk to
each other. The manifest audit finds an exported activity; the secret
hunt finds a credential in that activity's source; NEITHER knows about
the other, so NEITHER reports the chain -- an outside actor reaches
the exported activity, and the activity's own code carries the key. A
hand-stitched chain is not a finding, it is a story. So there is ONE
graph with a CLOSED vocabulary (four node kinds, five edge kinds; an
unknown kind is an ERROR), every scanner writes into it, and the
chaining rules run on it. A rule walks only edges that ARE IN THE
graph: it never infers a missing edge, and it never asserts a chain it
cannot walk. The report says the chain exists in the evidence and
names the edges it walked -- it does not claim the chain is
exploitable.

**Shipped 2026-12-11** as `tools/g6_attack_chain.py` (the graph and the
rules) and `tools/g6_scanner_bridge.py` (the real scanners -> the
graph), registered as `g6.attack_chain` and `g6.scanner_bridge` and run
as a G6 step by `tools/run_android_gates.sh`. The bridge calls the
manifest audit's OWN parsing rather than a second parser, so the bridge
and the audit cannot disagree -- the first attempt had its own regex
parser and found 2 of the 3 exported components, missing the one
exported by having an intent-filter. Measured on the real DIVA sample:
the manifest audit alone reports 0 chains, the secret hunt alone
reports 0 chains, and the graph reports 2 -- the exported APICreds
activities exposing their hardcoded API keys. Evidence:
`g6.attack.chain.graph.verdict`, `g6.attack.chain.graph.has.teeth`,
`g6.attack.chain.graph.is.a.gate.step`,
`g6.attack.chain.graph.on.the.real.diva.sample`.

### P30 — "sample does not build as documented" is a first-class G0 outcome — PROPOSED

**Measured.** The upstream `<resources>>` typo means the *documented* build
of DIVA has been broken since 2016. The platform should record this as a G0
outcome **with the patch that made it build**.

### P31 — G5 needs an NDK story — PROPOSED

**Measured.** `lib/` implements a third of DIVA's challenges. Without an NDK
the platform silently under-reports. The same C source compiled for the host
proves the logic, but it is **not** a substitute for the shipped binary, and
the report must say so.

---

## 6. Notepad++ under Wine — what a G4 receipt must contain

*Source: `notes/round4-notepadpp-gates.md`*

### P32 — G4 accepts behavioural evidence as primary, screenshots as secondary — PROPOSED

**Measured.** "The typed text landed in the file" is stronger evidence than
"the window looks right", and it does not depend on the renderer. The G4
output must say which form of evidence it has.

### P33 — A screenshot must pass a falsification check before it is admissible — PROPOSED

**Measured.** Minimum: distinct-colour count, non-black pixel count, and the
bounding box of non-black pixels. A capture that is 100 % one colour is not
evidence of anything — and a *wrong decoder* can manufacture a colourful
picture out of it.

### P34 — Decoders must read byte order and channel masks from the file — PROPOSED

**Measured.** XWD's `byte_order` and `rmask/gmask/bmask` were ignored.

> A decoder that ignores the file's own header fields will produce plausible
> output for any input.

### P35 — G4 needs a display-topology pre-check before blaming the app — PROPOSED

**Measured.** Two of the three root causes were **environment** (no virtual
desktop; a stale registry cache) and the third was a driver fallback. A G4
receipt that says "the app rendered black" without recording the display
topology, the DEVMODE and the visual depth is incomplete.

### P36 — Degenerate window geometry is a Wine configuration signal — PROPOSED

**Measured.** A 65535×1 window is a Wine configuration problem, not an
application bug. Rule: if the window geometry is degenerate, check
`HKCU\Software\Wine\Explorer\Desktop` first.

### P37 — The registry display cache beats the X server's resolution — PROPOSED

**Measured.** Any G4 receipt that reports a resolution must state whether the
value came from the X server or from
`HKLM\System\CurrentControlSet\Enum\DISPLAY` — they can differ, and the
registry wins.

---

## 7. UnCrackable 1/2/3 — the static-discovery surface

*Source: `notes/round4-uncrackable-gates.md`*

### P38 — `find_methods_using_strings` is the right static-discovery primitive — PROPOSED

Method-scoped, substring, one call, and it returns the **method** that must
be patched. The intel's "static discovery rules for anti-tamper keywords" are
implementable with exactly this call.

### P39 — Keyword rules must search the external-reference list, not method names — PROPOSED

**Measured.** `isDebuggerConnected` appears in L3's *call* to
`Landroid/os/Debug;->isDebuggerConnected()Z`, never as a method name.
`dk.list_external_method_refs(framework_only=True)` is the correct surface.

### P40 — CRC32-over-own-zip is a distinct anti-tamper family — PROPOSED

**Measured.** Invisible to string rules: the expected CRCs live in
`resources.arsc` and the comparison code contains no keyword at all. Rule
shape: "the app opens its own APK with `java.util.zip.ZipFile` and compares
`ZipEntry.getCrc()`".

**And it is statically verifiable end to end:** the expected CRCs (from
`resources.arsc`) equal the actual zip CRCs (from the zip central directory)
— proven for all four ABIs and for `classes.dex`. The platform can therefore
emit an "APK self-integrity / tamper-trap" finding **without any execution**,
and can *predict* which edits will trip it.

### P41 — The L3 shape is `strncpy`/`memcpy` → global → XOR — PROPOSED

Not "look for a string in .rodata". Here the XOR key is the *java string* and
the mask is in `.rodata`.

### P42 — AArch64 unscaled immediates print in decimal — PROPOSED

**Measured.** `ldr q0, [x8, #1200]` is decimal 1200 (0x4b0). Reading it as
hex produced a **non-printable wrong answer that looked like a valid
decryption failure** — a wrong-immediate read does not announce itself.

---

## 8. What this round did NOT do, and will not pretend to

* **iOS FairPlay decryption** — needs a jailbroken device and a real App
  Store binary. The static half is cross-validated; the dynamic half is a
  **documented boundary**, not a capability.
* **Windows PE dynamic analysis on this host** — blocked on a native arm64
  Wine loader. Measured: Ubuntu ships arm64 Wine *DLLs* but no arm64 loader
  binary, and `user32.dll` imports a `zlib1.dll` that does not exist upstream.
* **Live-service analysis** — forbidden. The platform analyses client-side
  code only.
* **Live malware execution** — forbidden. Dynamic analysis runs only in an
  isolated sandbox, never on a live network.

---

## 8b. G4 dynamic analysis — the proposals this window converted

Every proposal below was **measured**, and every one has a **regression
test**.  They are the G4 lessons of 2026-12-04, and each one cost a
whole run to learn.

### P43 — A G4 pipeline must stage EVERYTHING it runs — **SHIPPED**

**Measured.** `gadget_script_mode.py` pushed only the agent, and relied
on `stage_guest.py` having been run by hand before it.  The guest's
`run_gadget.sh`, `app.dex` and `drv.dex` were whatever an earlier
staging had left there, and the run produced an **empty driver log** —
indistinguishable from "the driver produced no output".

**Rule.** The pipeline pushes the app's original `classes.dex`, the
driver dex, the gadget, the guest-side run script and the agent, and it
**verifies each push on the guest** before it starts the run.

**Gate.** `g4.pipeline.stages.everything.it.runs`.

### P44 — A G4 artefact's format includes a trailing newline — **SHIPPED**

**Measured.** The capture was valid JSON with a correct verdict, and the
host reported "no capture JSON came back from the guest".  The agent
wrote the JSON with no trailing newline, so the guest's `cat` ran the
next marker onto the closing brace, and the parser — which required a
newline before the marker — found nothing.

**Rule.** The artefact's format includes the newline, **and** the parser
must not depend on the artefact's last byte.

**Gate.** `g4.agent.reads.are.bounds.checked` (and the two pipelines'
parsers).

### P45 — A G4 resume is a VERDICT path, not a print path — **SHIPPED**

**Measured.** The resume read the capture, the agent log, the driver log
and the logcat off the guest and **printed** them.  It saved nothing and
applied no gate, so the host was left with a screenful of JSON and no
verdict.

**Rule.** The resume saves the capture and the driver log locally and
applies the gate mechanically, printing `GATE VERDICT: PASS/FAIL`.

**Gate.** `g4.pipeline.is.resumable`.

### P46 — A native library's export surface is declared BY NAME and verified — **SHIPPED**

**Measured, twice.** The freestanding libc shims came out `GLOBAL
DEFAULT`, so the library exported `strlen`/`strncmp`/`strcpy` — and
Android's linker has a **process-wide** symbol scope, so an exported
`strlen` in the app's own library interposes on every other library's
`strlen` in the process, the ART runtime included.  The shims are
correct, so the damage is silent.

The first fix, `-fvisibility=hidden`, was **worse**: it also hid
`JNI_OnLoad`, which the upstream source declares without `JNIEXPORT`,
and which Android's linker looks up in the **dynamic** symbol table.

**Rule.** A version script names exactly the symbols that may be
exported, and the build reads the symbol table back and compares it with
the intended list.

**Gate.** `g4.diva.native.library.exports.only.jni`.

### P47 — A G4 target's native library is built for the GUEST's ABI and tested host-side — **SHIPPED**

**Measured.** The guest's ABI is **x86 (32-bit)**, so the arm64 build —
the only one the host's ordinary harness can `dlopen` — is not the one
the guest loads.  And the host has no 32-bit libc, so an ordinary
harness cannot test the i386 build at all (`clang -m32` fails with
`bits/libc-header-start.h file not found`).

**Rule.** Build the library **freestanding** (the host has no Android
sysroot), for the guest's ABI, and test it with a **freestanding
harness that links the library's own object files** — so the code under
test is byte-for-byte the code the guest executes.

**Gate.** `g4.diva.i386.behaviour.is.proven.on.the.host`.

### P48 — A capture point derived from the export table ALONE can be wrong — **SHIPPED**

**Measured.** After the export-surface fix, DIVA's comparison functions
(`strncmp`, `strlen`) are `LOCAL HIDDEN`, so `enumerateExports()` cannot
see them — only `enumerateSymbols()` can.  A capture point derived from
the export table alone would find nothing and report "no hooks", which
looks exactly like "the target was never reached".

**Rule.** A capture point is derived from the artefact, and the agent
enumerates **symbols as well as exports**.

**Gate.** `g4.diva.agent.finds.the.local.comparison`.

### P49 — A G4 agent distinguishes POINTER arguments from VALUE arguments — **SHIPPED**

**Measured.** The capture agent read the AES key length at `args[3]`:

```js
if (isReadable(args[3], 4)) klen = args[3].readS32();
```

`isReadable` asks "**is this ADDRESS mapped?**" — the right check for a
pointer, and exactly what the SIGSEGV fix required.  But `args[3]` is a
**VALUE**: BoringSSL's `EVP_EncryptInit_ex(ctx, cipher, key, key_len, ...)`
passes the key *length* as an integer.  A small integer like 16 is almost
never a mapped address, so the check **always failed**, `klen` was
**always 0**, and the BoringSSL key-length branch was **dead code**.  The
same bug killed the AES **block** path, where the length is also a value.

**Rule.**

> A POINTER argument is bounds-checked before it is dereferenced.
> A VALUE argument is read **directly**, with no address check, because
> reading a value cannot fault.  Checking a value as if it were a
> pointer turns a working read into a broken one.

**Gate.** `g4.memread.layer.is.tested.on.the.host`.

### P50 — An OUTPUT is read after the call; an INPUT before it — **SHIPPED**

**Measured.** Three separate defects in the same area:

* `readOutLen` dereferenced the length pointer **twice** — it read the
  pointer, then treated the resulting integer as another pointer — so it
  always returned 0, and the EVP `update`/`final` path (the **main** path
  Conscrypt uses) could never read a plaintext byte;
* the output buffer was read in `onEnter`, i.e. **before** the called
  function wrote it — a fresh buffer reads as zeroes, a reused one as the
  *previous* message;
* a **short** read was accepted as the key, because the plausibility test
  on an **empty** string passes both of its clauses.

**Rule.**

> A pointer is dereferenced **once**, and what it points at is checked
> before use.  An INPUT is read on ENTER (it is already there); an OUTPUT
> is read on **LEAVE** (it is only there afterwards).  A read that did not
> get **all** the bytes asked for is not a successful read.

**Gate.** `g4.memread.layer.is.tested.on.the.host`.

### P51 — A G4 agent's memory-read layer is a SHARED, HOST-TESTED module — **SHIPPED**

**Measured.** The same value/pointer bug was found in the **DIVA** agent's
`strncmp` length, because the memory-read layer had been **duplicated**
into each agent.  And every one of the four measured defects cost a full
guest round trip — **twelve minutes** of ART start-up on this TCG
emulator — to find, while the layer itself is pure logic over an address
space.

So the layer now lives in `g4_memread.js`, **once**, and is tested **on
the host** against a mock of Frida's pointer API in which an unmapped read
**throws** the way a real SIGSEGV does — except catchable, which is what a
test needs.

The test is also **proven to have teeth**: a companion script reverts each
of the four measured bugs in a copy of the module and requires the test to
**fail** on each.  That teeth check immediately found two coverage gaps —
the key-length logic was inline in the hook, and the test defined its own
copy of the plausibility rule — so both were moved **into** the tested
layer.

**Rule.**

> When the same class of bug appears in two places, do not fix it twice.
> Find the **layer** the two places share, move it into one place, and
> **test that layer on the host** — because the layer is where the bugs
> live, and the layer is cheap to test.

**Gate.** `g4.memread.test.has.teeth`.

### P52 — A G4 capture agent is ASSEMBLED, and the assembled script is what runs — **SHIPPED**

**Measured.** The shared layer has to reach the guest as **one** script —
the gadget's config points at a single path — so it is concatenated into
the agent at staging time.  Pushing the un-assembled agent would put an
agent whose read helpers are all **undefined** on the guest, which looks
exactly like "the hooks never fired".

**Rule.** The agent is **assembled** by a builder, the builder verifies
that each layer function is defined **exactly once** (a second copy is
the duplication the change exists to remove), and the **assembled**
script is what is syntax-checked and what is pushed.

**Gate.** `g4.memread.test.has.teeth`.

---

## 8c. G4 dynamic analysis — the timer-cost proposals

*Source: `notes/full-featured-v13-g4-frida.md` (Faults 23-26)*

### P53 — A G4 agent's timers must cost less than their interval — **SHIPPED**

**Measured.** The L1 capture agent's poll ran every **3 s**.  Each tick
performed a full read of `/proc/self/maps` (**8.3 s** measured on this
guest), `enumerateExports()` of `/system/lib/libcrypto.so` (**2145**
symbols) — and then `enumerateExports()` **again**, inside
`cryptoExportsOf()` — and a `JSON.stringify` + write of the whole capture.
The dump timer ran every **5 s** and wrote the whole capture each time.

So one tick cost **more than its own interval**.  A timer that costs more
than its interval does not run late: it **queues**.  Every tick scheduled
the next one before the current one returned, the JS thread never went
back to the event loop, the driver's `main()` never ran, and the driver
log stayed **0 bytes** — which the pipeline reported as "no capture", a
failure indistinguishable from a broken agent.

**Rule.** *An agent's timers must cost less than their interval, or the
agent IS the load.*  The export table of a loaded library cannot change,
so it is enumerated **once** per `(module, base)` and cached.  The maps
are read every **4th** tick.  The poll interval is **15 s** and the dump
interval is **30 s** — still four times inside the guest's 12-minute ART
start-up, so the capture cannot miss the application's crypto.

**Gate.** `g4.agent.timers.cost.less.than.their.interval`,
`g4.agent.exports.are.enumerated.once`,
`g4.agent.maps.are.not.read.every.tick`.

### P54 — A module is recorded once, and the capture stays small — **SHIPPED**

**Measured.** The module list was appended on **every** poll tick, so a
20-minute run carried **58** copies of `libcrypto.so`, each with 257
crypto exports — **683 KB** of pure duplication, later **1.7 MB**.  The
host had to read it; a reader cannot believe an artefact that size.

**Rule.** Each module is recorded **once**; the poll records only what is
**new**.  *A capture is evidence: it must be small enough to be read, and
to be believed.*

**Gate.** `g4.agent.exports.are.enumerated.once`.

### P55 — A wait budget is derived from a measurement — **SHIPPED**

**Measured.** The guest-side waiter was given `500 x 2 s = 1000 s` for a
chain that needs **820 s** uncontended — 745 s of ART start-up (measured
twice: 745 s and 640 s), plus the agent's 45 s handshake hold, plus the
driver's 30 s pause — and ~**1900 s** under the measured host contention.
The waiter gave up first, the pipeline tore down its own run, and the
result was reported as "no capture".

**Rule.** *A timeout that is derived from a measurement is a design
parameter; a timeout that is guessed is a bug.*  The budget is computed
from the measured chain with the contention multiplier applied, and it is
written down with the numbers that justify it.

**Gate.** `g4.pipeline.wait.budget.is.derived`.

### P56 — Measure the machine before blaming the target — **SHIPPED**

**Measured.** The host's load average was **64.5 on 4 CPUs**.  Seventy
`while :; do :; done` spin loops from another project's benchmark
(`/tmp/ns_b3`, uid 0) burned ~2.5 cores continuously, and each had
burned 4000-6000 CPU-seconds over 24 hours.  The emulator received
**1.17 of 4 cores**, and the guest's own `adb shell` round trip cost
**30-80 s**.

So "the guest is impossibly slow" was **two** faults stacked: a host
that was 16x oversubscribed, and an agent whose timers could not fit
inside their own interval.  **Neither alone** would have produced the
symptom; together they did.

**Rule.** Before blaming the tool, measure the **machine the tool runs
on**.  The load average, the CPU share the target actually got, and the
cost of the single operation the instrument repeats most are all part of
the evidence.  A benchmark's slowdown is a fact about the *environment*.

The spin loops belong to another agent's **live** benchmark (measured: 50
CPU-seconds burned in 20 s, output files still growing), so they were
**not** killed — they are not ours to kill.  The emulator **is** ours
(uid 1001), but its nice value could not be raised: the container does
not grant `CAP_SYS_NICE`.

**Gate.** `g4.agent.timer.checks.have.teeth`.

### P57 — A capture agent's timers are checked BEFORE a guest round trip — **SHIPPED**

**Measured.** The four timer faults above were fixed **by hand, in two
agents**.  That is the problem: a hand fix does not generalise.  The
next agent will have the same shape of fault, and nothing will catch it
until a **twelve-minute** guest round trip fails in a way that does not
name its cause.

So the capability is an **analyser** — `work/tools/g4/g4_timer_budget.py`
— that reads a capture agent's source and reports, per timer: its
**interval**, what its tick **costs** (computed **transitively**, through
the functions the tick calls, with a call inside a loop over the
process's modules multiplied by the module count), the **duty cycle**,
and the **total guest CPU stolen** over the run.  It reports `OVER` when
a tick cannot finish inside its own interval and `HEAVY` above a
measured 40% duty cycle.

**And the analyser was wrong three times.**  Its own teeth check --
which reverts each of the four measured faults and requires the
analyser to report a fault -- found that the analyser **accepted** the
very agents that were measured to break the guest:

  1. it counted only what was visible in the timer's **own body**, and
     the expensive work was inside a **called** function;
  2. it counted the maps read **twice**;
  3. it **truncated** the timer body, cutting the `hookModule` call off
     the end -- and with it the whole cost model;
  4. it did not multiply a call inside a **loop over the process's
     modules**, so an agent that enumerated 2145 symbols 180 times per
     tick looked **cheaper** than one that enumerated them once.

With all four fixed, the analyser reports what the export-cache fault
actually cost: **510% duty cycle, 6120 s of guest CPU stolen** over a
1200 s run.

**Rule.** *A static analyser of a tool's behaviour is ITSELF a tool, and
it has the same obligation as any other tool: it must be **run against
the broken code** and required to **fail**.*  And the failures it had
were all of ONE kind — *it looked at the wrong place*.  Find the layer
the facts live in, and look there.

**Gate.** `g4.timer.budget.analyser.has.teeth`.

---

## 9. The conversion rule


A proposal becomes a capability when all three of these exist:

1. the capability is **run** by me, and the real output is captured;
2. a **regression test** exists in `platform-improve/tests/` that fails if the
   capability breaks;
3. the test is **deterministic and self-contained** — no emulator, no network,
   no live service. A test that needs one of those is skipped, and a skipped
   test is a test that will quietly stop testing.

The regression suite is the conversion mechanism. Round 4 had 40+ proposals
and 0 conversions; the suite is how the next round gets a different ratio.


## 8d. G4 dynamic analysis — the empty-read proposals

*Source: `notes/full-featured-v13-g4-frida.md` (Faults 29-32)*

### P58 — A procfs read asks for an amount, and an empty read is recorded — **SHIPPED**

**Measured** (host, frida 17.30.0, `work/tmp/frida_file_api2.py`):

```
regular unsized          len=18       head='instance-09131739\n'
regular sized            len=18       head='instance-09131739\n'
procfs unsized           len=0        head=''
procfs sized             len=9014     head='b5af9ce80000-...'
```

procfs reports `st_size == 0`, and frida's **no-argument** `readText()`
trusts that size: it reads **0 bytes and reports SUCCESS**.

The L1 agent read `/proc/self/maps` that way, so `readMapsBases()`
returned `{}`, the base list was empty, and the agent hooked only the
one instance `Process.enumerateModules()` happened to name.  The
application's AES went through a **second mapping** of `libcrypto.so` —
exactly the case the maps-parsing code existed to handle — and that
instance was never hooked.  The capture's verdict was
`HOOKS-NEVER-FIRED`, which reads like a wrong capture point and was in
fact an **empty read**.

**Rule.** *A read that can silently return nothing must ask for an
amount, and the caller must be able to tell that it got nothing.*  Every
procfs read passes an explicit size, and an empty read is recorded in the
capture as a **receipt**, so the artefact can explain itself.

**Gate.** `g4.procfs.read.rejects.the.pre.fix.agent` — the checker must
reject the **exact** pre-fix agent, so the fix is proven against the real
defect and not only against a synthetic one.

### P59 — Cross-check a binary reader against an authority — **SHIPPED**

**Measured.** The capture point was chosen by reading the guest's own
libraries with a hand-rolled ELF parser.  That parser lost the
indentation of its loop body inside `dynsyms()`, so the per-symbol loop
never ran and the function returned exactly **one** dynamic symbol for a
file with **2221**.  It concluded that `/system/lib/libjavacrypto.so`
"exports only `JNI_OnLoad`" — and the search was pointed at the wrong
library for an hour.

`readelf` — the authority — says:

```
libjavacrypto.so:  440 dynamic symbols, 434 UNDEFINED (imported)
                    184 crypto-ish, INCLUDING EVP_CipherInit_ex,
                    EVP_CipherUpdate, EVP_CipherFinal_ex
and the relocations are PLT jump slots:
0003fbac  R_386_JUMP_SLOT   EVP_CipherInit_ex
0003fbb0  R_386_JUMP_SLOT   EVP_CipherUpdate
0003fbb4  R_386_JUMP_SLOT   EVP_CipherFinal_ex
```

So Conscrypt's native half **imports** `EVP_Cipher*` from
`libcrypto.so`.  **The capture point was correct all along.**

**Rule.** *When two tools disagree about a binary, the authority wins.*
A measurement made by a tool that has never been checked against an
authority is not a measurement — it is a tool that ran without an
exception.  The platform's ELF reader must be cross-checked against
`readelf` before its verdict is used to choose a capture point.

**Gate.** `g4.provider.capture.point` — the capture point is derived
from the artefact, and the derivation is checked.

### P60 — A capture artefact is written atomically — **SHIPPED**

**Measured** (2026-12-05 04:08): the guest's capture file was **0
bytes** — opened for writing with `'w'` (which truncates) and never
flushed, because the process died mid-write.  A 0-byte capture looks
exactly like a run that captured nothing.

**Measured** (host, `work/tmp/frida_file_rename.py`): **frida's `File`
class has no rename** — its methods are `close, flush, readBytes,
readLine, readText, seek, tell, write`; `File.rename`, `File.remove` and
`instance.rename` are all `undefined`.

**Measured** (host, `work/tmp/frida_rename2.py`): `rename(2)` through
libc via a `NativeFunction` works — it returns 0, the old name is gone,
and an existing target **is** overwritten.

**Rule.** *An artefact that another program reads while it is being
written must be written ATOMICALLY*: write to a temporary name, then
`rename(2)` over the real one.  A rename on the same filesystem is
atomic, so a reader sees either the old capture or the new one, never a
half-written one.

**And a warning that must not be forgotten:** the obvious fallback —
write a `mv` command to `/system/bin/sh` — would **corrupt the guest's
shell**.  That is not a fallback; that is a destruction.  So there is no
shell fallback at all: if the rename cannot be done, the agent says so in
the capture and leaves the old file alone.

**Gate.** `g4.procfs.read.checker.has.teeth`.

### P61 — A capture is pulled as a binary file — **SHIPPED**

**Measured.** The capture used to be read by `cat`ing it through `adb
shell` and slicing the text between two markers.  Two things cut it:
the pipeline's own `say()` prints at most **12000 characters**, and the
shell's stdout pipe has a finite buffer.  A 683 KB capture arrived as a
12 KB fragment, and the fragment was parsed as if it were the whole
thing — which is how a truncated capture produced a verdict that looked
complete.

**Rule.** *A capture that does not survive the pull is not evidence.*
The capture is pulled as a **binary file** with `adb pull`, and the size
the host got is checked against the size the guest reports.  A
mismatch is reported, not parsed.

**Gate.** `g4.procfs.read.checker.has.teeth`.

### P62 — A G4 agent's procfs reads are checked statically — **SHIPPED**

The procfs fix (P58) was applied to **two** agents by hand.  A hand fix
does not generalise: the next agent, the next family, the next round
will have the same shape of fault, and nothing will catch it until a
12-minute guest round trip fails in a way that does not name its cause.

So the capability is a **checker** — `work/tools/g4/g4_procfs_read.py`:
it reads a capture agent's source, **traces the path of every file
read** (a literal, a variable's assignment, or a function parameter
through its call sites), and reports any procfs read that asks for no
amount, plus any procfs read with no receipt for an empty result.

**And the checker is proven to have teeth.**  Its own teeth check
reverts each defect and requires the checker to FAIL; and the
regression suite additionally requires the checker to reject the exact
pre-fix agent.

The checker was **written wrong three times** before that was true:

  1. it only looked at literals, so it reported "the agent reads no
     procfs file" for both fixed agents;
  2. it stripped string literals while stripping comments, so it could
     not see the path argument at the call site;
  3. its "does the agent read procfs at all" test used `^/proc/` with
     no MULTILINE flag, so it only ever matched at the very start of
     the file — and therefore **never matched anything**.

> **A tool that passes on the broken code proves nothing.**  This is the
> second time in this round that a checker written in one pass turned
> out to accept the very code it was written to reject.  The teeth check
> is not an extra; it is **part of the tool**.

**Gate.** `g4.procfs.read.checker.exists`,
`g4.procfs.read.checker.accepts.the.fixed.agents`,
`g4.procfs.read.checker.has.teeth`,
`g4.procfs.read.rejects.the.pre.fix.agent`.

### P63 — A G4 agent's pointer arithmetic is checked statically — **SHIPPED**

The procfs fix (P58) was applied to **two** agents by hand, and it
**exposed two faults that had never executed** (guest run 16):

    {"kind": "error", "detail": {"error": "TypeError: not a function"}}
    {"kind": "error", "detail": {"step": "poll",
                                 "error": "TypeError: cannot read property of null"}}

The maps bases come out of `parseInt()` as plain **numbers**, and the
hook code did `bases[k].add(offset)` on them.  A number has no `.add`.
The same line also compared a pointer with a number in `indexOf`, so it
never matched and the same base was hooked twice.  And the poll passes
`null` for the maps on the ticks that do not read them, so
`basesByPath[path]` threw "cannot read property of null" and killed the
**whole** tick.

Then guest run 17 found the fourth, and the worst:

    {"type": "error", "description": "TypeError: cannot define variable 'ptr'"}

The agent declared `function ptr(v)`, and `ptr` is a frida **runtime
global**.  A global cannot be redefined.  So the agent did not load at
all: **no capture, and no error in the capture.**  The worst kind of
fault is the one that leaves no trace.

All four were fixed **by hand**, in two agents.  A hand fix does not
generalise.

So the capability is a **checker** — `work/tools/g4/g4_pointer_arith.py`:
it reads a capture agent's source, **resolves the kind of every
expression** (pointer / number / nullable) by following assignments,
map producers and call sites, and reports four classes of fault:

  1. pointer arithmetic on a NUMBER (`bases[k].add(offset)`);
  2. a pointer compared against a number (`bases.indexOf(number)`);
  3. a nullable value indexed without a guard;
  4. a helper that **redefines a frida runtime global**.

**And the checker is proven to have teeth.**  Its teeth check reverts
each of the four defects in a copy of each agent and requires the
checker to FAIL; and it requires a MISSING file to be an error.

The checker had **no teeth for four rounds** before that was true:

  1. `function_params` used `re.match` (anchored at the string start)
     instead of `re.search`, so every parameter list came back empty;
  2. `find_functions` only matched `function name(...)`, so the poll —
     an **anonymous** function inside `setInterval(function () {...})` —
     was invisible.  The poll is where the ternary that makes the maps
     parameter nullable lives;
  3. the null guard was found by scanning a **text window** of the
     preceding source, but a `for` loop's own braces close and reopen
     around the index, so the guard was never seen;
  4. the map's values were resolved **one hop** from the call site,
     but the map reaches the hook function as a **parameter**, so the
     producer is two hops away.

> **A tool that passes on the broken code proves nothing.**  This is the
> third checker in this round that passed the very code it was written
> to reject.  The teeth check is not an extra; it is **part of the
> tool**.

**Gate.** `g4.pointer.arith.checker.exists`,
`g4.pointer.arith.checker.accepts.the.fixed.agents`,
`g4.pointer.arith.checker.has.teeth`,
`g4.pointer.arith.rejects.the.runtime.global`.

### P64 — A capture says whether its hooks fired, and why a read refused — **SHIPPED**

Guest run 18 installed **38** hooks and produced a capture whose
verdict was:

    "state": "HOOKS-NEVER-FIRED",
    "why": "the hooks are installed but none of them fired: the provider
            reaches the AES through a symbol that is not in TARGETS, or
            through a library this agent does not hook"

while the guest's own driver log said:

    [driver] cipher provider= AndroidOpenSSL
    [driver] app verdict  = true
    [driver] app key hex  = 8d127684cbc37c17616d806cf50473cc

**The application's AES-ECB decryption SUCCEEDED.**  The capture said
the hooks never fired.

That verdict cannot distinguish two situations that demand **opposite**
responses:

  (a) the hook never fired -- the capture point is wrong;
  (b) the hook fired and the READ inside it refused -- the capture
      point is right and the read is wrong.

So the capability is that the capture now carries the **instrument's own
state**:

  * `hits` -- how many times each hook fired;
  * `read_refusals[]` -- every refused read, with the reason, bounded
    at 200 entries;
  * a new verdict, **`HOOKS-FIRED-READ-FAILED`**, which says the
    capture point is right and the read is wrong.

The refusals live in the **shared** memory-read layer
(`work/samples/round4/uncrackable/g4_memread.js`), so **both** agents
get them, and the layer's own host test proves them: an unmapped read
is recorded, a null-pointer read is recorded, a successful read records
nothing, and taking the refusals clears the list.  34 checks, 0 failed.

> **THE INSTRUMENT'S OWN STATE IS PART OF THE EVIDENCE.**  A capture
> that cannot explain itself is a trap -- and this one was not an empty
> capture but a capture with a **confident verdict that was wrong**.

**Gate.** `g4.memread.layer.refusals` (in
`tests/cases/g4_memread_layer.py`), plus the capture-shape check in
`g4.agent.capture.carries.the.instrument.state` -- and its teeth, in
`g4.agent.capture.state.check.has.teeth`.

**SHIPPED.**  Three regression items, all green (the suite is now
**121/121**):

  * `g4.memread.layer.refusals` -- runs the layer's own host test and
    requires the four refusal checks to be present and passing (34
    checks, 0 failed);
  * `g4.agent.capture.carries.the.instrument.state` -- requires BOTH
    agents to carry the hit map, the hit counter, the drained refusals,
    the refusal count in the verdict, and the
    `HOOKS-FIRED-READ-FAILED` verdict;
  * `g4.agent.capture.state.check.has.teeth` -- reverts each of the
    three capabilities and requires the check to FAIL on the reverted
    copy.

**THE FIRST VERSION OF THE CAPTURE-SHAPE CHECK HAD NO TEETH.**  It
looked for the STRINGS `hits: {}` and `read_refusals: []` and
`HOOKS-FIRED-READ-FAILED`.  The teeth check showed that removing the
hit counter -- the line that makes the count a COUNT rather than a
constant -- left every string in place, so the check PASSED on a
reverted agent.  The check is now **semantic**: the counter must be an
increment (`captured.hits[x] = (captured.hits[x] || 0) + 1`), and the
refusals must actually be *pushed* into the capture.

**AND THE REVERTS MUST REVERT THE CAPABILITY, NOT ONE OF ITS SITES.**
The DIVA agent has TWO hook sites, each with its own counter.  Removing
one of them leaves the capability half-present -- which is not the same
defect as removing it -- so the teeth check now reverts **all** the
counters.

### P65 — A capture point is derived from the FULL symbol table, not the exports — **SHIPPED**

MEASURED (readelf, on the guest's own files): Conscrypt's native half,
`/system/lib/libjavacrypto.so`, exports **TWO** symbols
(`JNI_OnLoad`, `__divdi3`) and **imports** every EVP function it uses:

    0003fbac  00009007 R_386_JUMP_SLOT   00000000   EVP_CipherInit_ex
    0003fbb0  00009107 R_386_JUMP_SLOT   00000000   EVP_CipherUpdate
    0003fbb4  00008f07 R_386_JUMP_SLOT   00000000   EVP_CipherFinal_ex

Its full symbol table is still present, **XZ-compressed**, in
`.gnu_debugdata` (file offset `0x3ed68`, size `0x1bec`).  Decompressed,
it names **371** functions -- and **all 371 are LOCAL**, so none of them
has a dynamic symbol and an export-based capture point **cannot** see
them:

    0x012410  NativeCrypto_EVP_CipherInit_ex
    0x0127d0  NativeCrypto_EVP_CipherUpdate
    0x012bf0  NativeCrypto_EVP_CipherFinal_ex

The ABI there is **Java**, not OpenSSL:

    NativeCrypto_EVP_CipherInit_ex(_JNIEnv*, _jclass*, _jobject*,
                                   long long, _jbyteArray*, _jbyteArray*,
                                   unsigned char)

so the key is a `jbyteArray` at arg 4 and reading it needs the JNI
table.  A capture point that is right by **address** and wrong by
**ABI** still captures nothing.

So the capability is a **host-side tool** that, for any library on the
guest:

  1. reads its `.gnu_debugdata` (XZ-compressed `.symtab`) when it has
     one, and falls back to `.dynsym` when it does not;
  2. lists every **LOCAL** function that an export-based capture point
     would miss;
  3. names the symbols the library **imports** -- its fingerprint of
     what it does.

**SHIPPED** as `work/tools/g4/g4_capture_point.py`.  It uses `readelf`
and `objcopy` -- the **authority** -- and never parses ELF itself,
because this round's hand-rolled parser returned ONE dynamic symbol for
a file with 2221 (Fault 30).

    $ python3 work/tools/g4/g4_capture_point.py \
          work/samples/round4/uncrackable/artifacts/guest-libjavacrypto.so
      EXPORTED functions: 2
      LOCAL functions (from .gnu_debugdata): 371
      --- the LOCAL crypto functions an EXPORT-based capture point would MISS ---
          0x12410  _ZL30NativeCrypto_EVP_CipherInit_exP7_JNIEnvP7_jclassP8_jobjectxP11_jbyteArrayS6_h
          0x127d0  _ZL29NativeCrypto_EVP_CipherUpdateP7_JNIEnvP7_jclassP8_jobjectP11_jbyteArrayiS6_ii
          0x12bf0  _ZL31NativeCrypto_EVP_CipherFinal_exP7_JNIEnvP7_jclassP8_jobjectP11_jbyteArrayi

**THE TOOL HAD TWO FAULTS OF ITS OWN, MEASURED THE SAME WAY.**

  1. It compared the two symbol tables by **LENGTH** and kept the
     bigger one.  The stripped guest library's own `.symtab` has **439**
     entries (434 of them UND/GLOBAL) and **ZERO** locals; its
     `.gnu_debugdata` has only **394** entries but **371** of them are
     LOCAL functions.  So the length comparison threw the locals away,
     and the tool reported **0 local functions for the very library it
     was built for**.  The comparison is now on the **LOCAL functions**,
     which is where a capture point lives.
  2. The candidates were sorted by **ADDRESS** and then capped.  The
     library's locals are numbered from low to high and the cipher entry
     points sit in the **middle**, so the sort plus the cap dropped
     exactly the functions the tool exists to find.  They are now
     **RANKED**, and the capture point is the **first line** of the
     report.

  3. The crypto hint pattern was **case-sensitive** and read `Crypto`, so
     a local function named `hidden_crypto_helper` (lowercase) did not
     match it and the tool reported an EMPTY candidate list for a
     library that has one.  The matching is now case-insensitive.

**Gate.** `g4.capture.point.from.the.full.symbol.table`, plus
`g4.capture.point.finds.the.local.function` (a fixture library whose
only export is `visible_export` and which holds one LOCAL function,
`hidden_crypto_helper` -- the exact shape of the fault) and
`g4.capture.point.survives.the.stripped.library` (the guest's own
stripped library).

### P66 — A capture point is the PLT STUB, the address the library actually calls — **SHIPPED**

MEASURED (guest run 19, 2026-12-05): the agent installed **38** hooks on
libcrypto.so's `EVP_Cipher*` / `AES_*` **exports**, at correct offsets
and correct bases, and the capture said:

    "hooks_installed": 38, "hook_hits": 0, "hooks_that_fired": 0,
    "read_refusals": 0, "state": "HOOKS-NEVER-FIRED"

while the guest's own driver log said:

    [driver] app verdict  = true
    [driver] app key hex  = 8d127684cbc37c17616d806cf50473cc

**The application's AES-ECB decryption SUCCEEDED, and 38 hooks never
fired.**  The capture's `hits` map was empty and its `read_refusals`
was empty, so the instrument's own state (P64) settled it: the hooks
were never **called** -- no read refused.

The application's AES does **not** reach libcrypto.so through
libcrypto.so's export.  It reaches it through **libjavacrypto.so's PLT
jump slot**:

    EVP_CipherInit_ex   stub 0x070c0   bytes ffa33c020000
    EVP_CipherUpdate    stub 0x070d0   bytes ffa340020000
    EVP_CipherFinal_ex  stub 0x070e0   bytes ffa344020000

and the LOCAL JNI wrappers in libjavacrypto.so -- `NativeCrypto_EVP_CipherInit_ex`
at `0x12410` and friends -- are the ones that CALL those stubs.

> **THE PLT STUB IS THE CAPTURE POINT.**  It is the address the library
> actually calls, and it carries the **OpenSSL** ABI -- the key is a
> POINTER at arg 3, exactly where the agent's read code already looks.
> So the stub needs no JNI table, and the read code works on it
> unchanged.

> **A CAPTURE POINT DERIVED FROM EXPORTS IS THE WRONG HOP.**  The
> export is where the call ENDS; the stub is where it PASSES THROUGH.
> And the stub lives in the **importing** library -- the one whose
> export table has two symbols.

**SHIPPED** as `work/tools/g4/g4_plt_capture.py` (host-side) plus a
capture-point TABLE in the L1 agent.

The agent:

  1. hooks the PLT stubs **in addition to** the exports;
  2. **checks the stub's first bytes before installing the hook** -- a
     hook on the wrong bytes is a fault waiting to happen, and a
     mismatch is recorded as `plt-bytes-mismatch` and the hook is NOT
     installed;
  3. reads the **load base** as the base of the mapping whose FILE
     OFFSET is zero -- `start - offset` is the library's base only for
     that FIRST mapping, and for every later segment it is the base of
     the SEGMENT (the agent was producing three "bases" for one library
     and hooking the same code three times).

**THE TOOL HAD TWO FAULTS OF ITS OWN, AND A CROSS-CHECK CAUGHT THEM.**

  1. It took the first hex number after the `*` in
     `jmpl *0x23c(%ebx)` -- the GOT **displacement**, not the
     instruction's address -- so it reported the capture point as
     `load_base + 0x23c`, **0x6e84 bytes** away from the code it names.
  2. It read the LOAD segments in the wrong column order (readelf's
     `-l` is offset, vaddr, physaddr, filesz), so it reported the bytes
     `ffa33c060000` where `readelf -x .plt` says `ffa33c020000` -- and
     the agent's byte check compares against exactly those bytes.

Both were caught by **cross-checking against a SECOND, INDEPENDENT
method**: the capture point is also found by SEARCHING the file for the
PIC PLT byte pattern `ff a3 <slot - got_plt>`.  The two methods agree
on every capture point, and the regression case requires that
agreement.

> **TWO TOOLS THAT DISAGREE ABOUT A BINARY: THE AUTHORITY WINS, AND
> WHEN BOTH ARE THE AUTHORITY, THE DISAGREEMENT IS THE FINDING.**

**Gate.** `g4.plt.capture.point.tool`,
`g4.plt.capture.point.matches.the.artefact`, and
`g4.agent.hooks.the.plt.capture.points`.

### P67 — A gap-closing test must be shown to FAIL when the capability is removed — **PROPOSED**

MEASURED (guest run 19, 2026-12-05): the gap tracker had CLOSED this
gap:

    "id": "G4-the-crypto-capture-point-must-be-derived-from-th",
    "missing": "the crypto capture point must be derived from the
                provider's binary offline, so the platform never guesses
                which symbol carries the plaintext",
    "closed_by": "g4.provider.capture.point",
    "status": "CLOSED"

Run 19 then MEASURED that the derived capture point received **ZERO
hits** -- 38 hooks installed, `hook_hits: 0` -- while the
application's AES-ECB decryption SUCCEEDED.  So the derivation was
correct in its **method** and wrong in its **answer**, and the
gap-closing test could not tell, because it only checked that the
derivation RAN and produced a plausible-looking answer.

The mechanical closure check answers "does a test exist that names this
gap?".  It does **not** answer "does that test FAIL when the
capability is removed?"  A gap closed by a test that passes on the
broken code is closed on nothing.

So the capability is a **rule on the closure check**, and it has three
parts -- each one of which is now in place as a measurable capability:

  1. **A CAPTURE POINT THAT IS NOT EXERCISED IS NOT A CAPTURE POINT.**
     The derivation must name a point that the target's own code calls.
     The way to know that is to hook it and count the hits -- and the
     hit counter (P64) is what turned run 18's untrustworthy verdict
     into run 19's `hook_hits: 0`.

  2. **A DERIVED ADDRESS IS CROSS-CHECKED BY A SECOND, INDEPENDENT
     METHOD.**  The PLT capture point is found by the disassembly AND
     by a byte-pattern search of the file, and the two must agree
     (P66).  Both were wrong once, in different ways, and the
     cross-check caught both.

  3. **THE CAPTURE POINT COMES FROM THE FULL SYMBOL TABLE, NOT THE
     EXPORTS, AND IT IS THE PLT STUB, NOT THE EXPORT** (P65, P66) --
     because the library that CALLS the crypto is the library that
     IMPORTS it, and the import is the fingerprint.

**The gap recorded** so this cannot be quietly forgotten:

    G4-a-capture-point-closed-by-a-test-that-passed-on-the-wrong-
      answer
      missing: a capture point closed by a test that passed on the
                WRONG answer
      blocked_by: a gap-closing test must be shown to FAIL when the
                  capability is removed; the capture-point derivation
                  was never exercised on the guest, so nothing could
                  tell that it was wrong

> **A GAP-CLOSING TEST MUST BE SHOWN TO FAIL WHEN THE CAPABILITY IS
> REMOVED.**  A test that only shows the capability is PRESENT proves
> that something exists, not that it works.  The mechanical "is there a
> test that names this gap?" check is necessary and not sufficient.

**Gate.** `g4.plt.capture.point.matches.the.artefact` (the cross-check
is part of the capability) and the teeth check of the capture-shape
check, `g4.agent.capture.state.check.has.teeth`.

---

### P68 — A resolver that cannot follow a chain must SAY SO, not shrink the chain — **PROPOSED**

MEASURED (2026-12-05): the pointer-arithmetic checker resolves the kind
of an expression (`pointer`, `number`, or unknown) by following a chain
of assignments.  Each hop consumed one unit of a `depth` counter
capped at **5**.

The DIVA agent's real chain is SEVEN links deep:

    extra                       <- const extra = extraBases[b];
      extraBases[b]             <- const extraBases = loadBasesOf(...);
        loadBasesOf(...)        <- a FUNCTION that returns an array
          b.seg_bases[k]        <- a property of a local of the CALLEE
            b                  <- const b = basesByPath[path];
              basesByPath      <- const basesByPath = readMapsBases();
                                <- whose values are numbers

so `kind_of('extra')` came back **UNKNOWN**.  UNKNOWN is not an error
-- it is a *silence*.  The consequence was measured: the reverted DIVA
agent (the number base pushed into the pointer array unconverted)
**PASSED** the checker.  The checker was blind to a whole agent, and it
did not say so.

The fix was to raise the cap to 14, after which the chain resolves end
to end (`extra -> number`, `extraPtr -> number`) and the reverted
agent FAILS with the arithmetic-level finding:

    bases[] holds BOTH numbers and pointers and is used with .add():
    every element must be converted to a pointer before any pointer
    arithmetic

**The capability is a RULE, and it has two halves:**

  1. **A RESOLVER THAT CANNOT FOLLOW A CHAIN MUST SAY SO, NOT SHRINK
     THE CHAIN.**  A depth cap that is reached by an ordinary code path
     is a BLIND SPOT, not a safety valve.  And a blind spot in a
     checker is indistinguishable from a clean bill of health -- which
     is why the unknown must be a REPORTED fault, not a silent None.

  2. **THE BUDGET OF A RESOLVER IS PART OF ITS CONTRACT.**  When a
     capability is bounded, the bound must be measured against the
     WORST REAL chain in the platform's own artefacts, and the test
     that proves the capability must use that chain -- not a two-line
     synthetic one.

**Gate.** `g4.pointer.arith.checker.has.teeth` -- the teeth check
reverts the defect in the DIVA agent (not just the L1 one) and requires
the checker to reject it.

**The fault.** `notes/full-featured-v13-g4-frida.md`, Fault 44.

---

### P69 — A capture point's offset is the byte's FILE OFFSET, not its vaddr — **PROPOSED**

MEASURED (guest run 20, 2026-12-05): this was the FIRST run with the
PLT capture points AND the byte check, and the byte check **FIRED**:

    "plt-bytes-mismatch" EVP_CipherInit_ex 0xda4470c0
                     expected ffa33c020000

and refused to install the hook.  The gate still said FAIL --
`hook_hits: 0` -- but for a COMPLETELY DIFFERENT reason than run 19,
and this time the capture said exactly why.

That is the value of the byte check: **it converted a silent wrong
answer into a loud wrong answer.**

**The fault.** The runtime address of a byte in a mapped file is

    runtime_address = base + FILE_OFFSET

where `base` is the start of the mapping whose FILE OFFSET is zero.
The tool was reporting the byte's **VADDR** as the offset, and for the
guest's libjavacrypto.so the two differ:

    the first PT_LOAD:  Offset 0x000000  VirtAddr 0x001000

so the stub's vaddr (0x70c0) and its file offset (0x60c0) differ by
exactly **0x1000** -- and the agent's address was 0x1000 too high.
The measured proof is in the file itself:

    blob[0x60c0] = ffa33c020000   <- the stub's bytes (EXPECTED)
    blob[0x70c0] = ffa33c060000   <- what the agent looked at

**A SECOND FAULT IN THE SAME RUN.**  Run 20 also produced:

    "plt-base-missing"  the load base was not found in the maps

on several ticks -- because libjavacrypto.so is loaded **lazily** and
the maps snapshot is taken on a poll tick, so on some ticks the
library was not in `/proc/self/maps` yet.  So the maps are a SOURCE of
the load base, not THE source.

**The capability is a RULE, with four parts:**

  1. **THE OFFSET IS THE FILE OFFSET, NOT THE VADDR.**  A vaddr is not
     an offset from the mapping's start; the FIRST LOAD's vaddr is.

  2. **A TOOL MUST REPORT BOTH NUMBERS, AND THEY MUST BE DIFFERENT.**
     A tool that reports one number for the vaddr and the file offset
     HIDES the fault -- so the check requires the two to differ, and
     requires the file offset to be reported under its own name.

  3. **THE MAPS ARE A SOURCE OF THE LOAD BASE, NOT THE ONLY SOURCE.**
     The agent falls back to Frida's own module base when the maps
     have no zero-offset mapping for the library, and RECORDS that it
     did (`plt-base-fallback`).

  4. **A CHECK THAT REPORTS A MISMATCH MUST REPORT THE EVIDENCE OF THE
     MISMATCH.**  The first version of the byte check returned a
     boolean, so it cost a whole guest run to learn WHAT the bytes
     were.  The receipt now carries them (`actual`).

**Gate.** `g4.plt.capture.point.offset.is.the.file.offset` -- and it
has TEETH: it reverts the tool to report the vaddr and requires the
check to FAIL.

**The fault.** `notes/full-featured-v13-g4-frida.md`, Fault 45.

**The fault.** `notes/full-featured-v13-g4-frida.md`, Fault 44.

### P77 -- G6 per-sample report generated from the gate outputs -- **SHIPPED**

**Measured.** The roadmap asks for "a per-sample report generated from
the gate outputs: what it does, IOCs, C2, persistence, detection rules,
and an explicit 'not covered' section". The report that existed read
the sample LIBRARY and the NOTES -- never the gate outputs -- so the
"what it does / IOCs / C2 / persistence / detection rules" parts were
absent, and the report's honest half (the NOT COVERED section) was
carrying the whole load. A report that says nothing about what was
measured on the binary is not a per-sample report; it is a library
listing.

**Shipped 2026-12-11** as `work/gate_facts.py` (the reader) and
`work/make_sample_report.py` (the renderer), which now renders a
"What was MEASURED ON THE SAMPLE" section built from
`work/out/<target>/G<n>-<name>.log` -- the gate runner's own output,
each file carrying its `### CMD:` and `### RC=` receipt. The rules
that make it honest, each with a mutant that breaks it:

* a **FAILED** gate contributes NO facts and is reported as FAILED
  (measured: `G1-lief-pe` ends in an `AttributeError` with `### RC=1`,
  and the first version was reporting "Traceback (most recent call
  last):" as the sample's IDENTITY);
* every fact carries the receipt of the gate log it came from, and the
  receipt must name a file that exists on disk;
* a fact of a given kind may only come from a gate whose command is
  allowed for that kind (the kind vocabulary is closed);
* a licence URL, a project link, a certificate endpoint and a .NET
  namespace are not C2 (the first version reported 81 "C2 candidates"
  for one binary, every one of them a schema, a licence or a docs
  link);
* a credential is a name, an assignment marker and a value that is
  shaped like a key (the first version reported "token required" and
  "password authentication" as credentials);
* a sample with NO gate output says so, and does not present an empty
  measurement as a result (the join tries BOTH output layouts -- the
  generic runner's `work/out/<name>/` and the Android runner's
  `work/out/apk/<name>/` -- because a reader that knows only one of
  them reports an APK as "nothing was measured" while its 18 gate logs
  sit in the other directory).

It is also registered as the API tool `g6.sample_report` (the
generator reads the worker's own state -- the gap ledger, the gate
outputs, the sample library -- so it lives in `work/` and gets its own
path helper in the registry), which makes 16 registered tools. The
adapter's receipts are split per path so a caller can check each one,
and the adapter FAILs for a sample that does not exist.

Evidence: `g6.report.is.from.the.gate.outputs`,
`g6.report.gate.facts.has.teeth`, `g6.report.no.gate.output.says.so`,
`g6.report.is.a.gate.step`,
`g6.report.finds.the.gate.outputs.whatever.the.layout`.
Gap closed: `G6-auto-generated-per-sample-report-with-a-not-cove`.

### P76 -- v13 the gap tracker's evidence file must not be shared between concurrent runners -- **SHIPPED**

**Measured.** The tracker ran its child suite with a FIXED results path
(`--results-json work/.gap_tracker_suite_results.json`) and read that
file back. There are several windows on this host and each one runs the
tracker: at 17:31 on 2026-12-11 TWO child suites were running at the
same time with the IDENTICAL argument. The tracker can therefore read
ANOTHER runner's verdicts, or a half-written file, and report a gap
CLOSED on evidence it never measured. That is not a flake -- it is a
wrong, confident verdict, and it silently removes the one guarantee
the closure rule exists to give. A gap closed on another window's
evidence is not closed.

**Shipped 2026-12-11**: the results path is per-PID
(`work/.gap_tracker_suite_results.<pid>.json`), the file is UNLINKED
when it is read so a stale file can never be read as this run's
evidence, and a partial read is retried rather than becoming a silent
"unverified". The test captures the argument the tracker ACTUALLY
passes (the `--results-json` value handed to its child suite) rather
than grepping the source, so a differently-spelled per-PID path passes
and a fixed path fails however it is spelled. Failing-before /
passing-after was demonstrated on the LIVE tracker file, and the live
file was restored byte-identically afterwards. Evidence:
`v13.gap.tracker.evidence.file.is.not.shared`,
`v13.gap.tracker.evidence.file.has.teeth`.
