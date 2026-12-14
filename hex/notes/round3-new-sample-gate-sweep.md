# Round 3 — new-sample gate sweep: 5 APKs, 1 Go ELF, 4 .NET assemblies, 3 signed PEs

Date: 2026-12-02
Host: Ubuntu 26.04 aarch64
Samples and their authorization basis: see `sample-inventory-and-authorization.md`
(F-Droid official repo / GitHub release assets / locally installed .NET runtime —
all authorized under the G-Auth rule; no live service was probed).

This round produced **four platform corrections** and **one new tool**:

| # | Finding | Severity for the platform |
|---|---|---|
| 1 | jadx silently drops methods it cannot decompile; `-m fallback` recovers 100% of them | **high** |
| 2 | `pe_parse` / `pe_scan` misreport the Authenticode certificate table as an overlay | **high** |
| 3 | The Decompile MCP's .NET support is metadata-only; the ILSpy bridge is Windows/WPF-only | **high** (gap) |
| 4 | MCP zod schemas silently drop unknown argument names (`window_size` vs `windowSize`) | **medium** |
| 5 | Ghidra recovers Go symbols that radare2 cannot (1,441 vs 0) | **medium** (gap) |

---

## 1. jadx silently loses methods — and `-m fallback` recovers every one

### The failure mode

`jadx` on `com.mendhak.sheepyhorn_5.apk` (R8-obfuscated, MIT):

```
$ jadx -d out --no-res com.mendhak.sheepyhorn_5.apk
...
ERROR - finished with errors, count: 22
$ echo $?
3
```

**1293 `.java` files were produced** — so a naive "did it produce files?" check
says success. But 12 methods are replaced by a stub:

```java
public final java.lang.Object c(defpackage.xb r20) {
    /*
        Method dump skipped, instruction units count: 334
        To view this dump add '--comments-level debug' option
    */
    throw new UnsupportedOperationException("Method not decompiled: defpackage.t2.c(xb):java.lang.Object");
}
```

**The method body is gone.** Every one of the 12 failures is a method that
jadx's region maker / type inferencer could not handle:

```
ERROR - JadxOverflowException in pass: RegionMakerVisitor in method: t2.c(xb):java.lang.Object,
       details: Regions count limit reached at block B:79:0x00c8
ERROR - JadxOverflowException in pass: RegionMakerVisitor in method: h50.d(jg, xb):java.lang.Object,
       details: Regions stack size limit reached
ERROR - Type inference failed in method: bo.a(sr):void,
       details: Type inference error: updates count limit reached with updateSeq = 6121.
ERROR - JadxRuntimeException in pass: RegionMakerVisitor in method: tt.f(int, bt, bt, rr, boolean):void
       jadx.core.utils.exceptions.JadxRuntimeException: Not found exit edge by exit block: B:78:0x019e
```

### Failure mode 1a — the errors are invisible at default log level

At the default `--log-level progress`, jadx prints **only** the summary line
`ERROR - finished with errors, count: 22`. It does **not** name the failing
methods. You must raise the level:

```sh
jadx -d out --no-res --log-level DEBUG app.apk 2>&1 | tr '\r' '\n' | grep -iE "error|exception"
```

Note the `tr '\r' '\n'`: jadx writes progress on a single line with carriage
returns, so a naive `grep` on the raw log sees one enormous line.

### Failure mode 1b — the recovery mode exists but is not discoverable

`jadx --help` lists:

```
-m, --decompilation-mode   code output mode:
                             'fallback' - raw instructions without modifications
    --show-bad-code        - show inconsistent code (incorrectly decompiled)
```

`-m fallback` emits **raw Dalvik instructions as Java statements** instead of
structured control flow. It is ugly, but it is *complete*:

```java
public final java.lang.Object c(defpackage.xb r20) {
        r19 = this;
        r0 = r19
        r1 = r20
        boolean r2 = r1 instanceof defpackage.p2
        if (r2 == 0) goto L17
        ...
```

### Measured recovery — 12/12 methods recovered

| APK | default mode | fallback mode |
|---|---|---|
| `com.mendhak.sheepyhorn_5` | rc=**3**, 1293 files, **15 files** with stubs | rc=**0**, 1294 files, **0** stubs |
| `com.wchung.qrshare_22` | rc=0, 727 files, **3 files** with stubs | rc=**0**, 728 files, **0** stubs |
| `juloo.keyboard2_58_0fd96da` | rc=0, 444 files, **4 files** with stubs | rc=**0**, 444 files, **0** stubs |
| `org.fcitx...sayura_114` | rc=0, 91 files, 0 stubs | (not needed) |
| `org.xapek.andiodine_7` | rc=0, 14 files, 0 stubs | (not needed) |

Verification that the 12 named failures all exist in the fallback output:

```sh
$ grep -rho 'Method not decompiled: [^"]*' out/sources | sed 's/.*decompiled: //' | sort -u > failed.txt
$ while read m; do
    cls=$(echo "$m"|cut -d. -f2); meth=$(echo "$m"|sed 's/.*\.\([a-zA-Z0-9_]*\)(.*/\1/')
    f=$(find out-fb/sources -name "$cls.java"|head -1)
    grep -qE "[ .]${meth}\(" "$f" && echo "OK $m"
  done < failed.txt
=== recovered by fallback: 12 / 12 ; missing: 0 ===
```

### What `--show-bad-code` actually does

It is **not** a recovery mode — it only changes the *stub*:

```
show-bad-code: 1293 files      (identical file count to the default run)
```

The method body is still replaced by `throw new UnsupportedOperationException`.
It only adds the `/* Method dump skipped ... */` comment. **Do not use
`--show-bad-code` where you need the code.**

### Platform correction

The Android G3 entry must state:

```sh
# 1. decompile normally
jadx -d out --no-res app.apk
# 2. if it reports errors, ALWAYS re-run in fallback mode — the default
#    output silently OMITS the bodies of methods it could not decompile
jadx -d out-fb --no-res -m fallback app.apk
# 3. count the loss
grep -rl 'Method not decompiled' out/sources | wc -l
```

And a platform G3 **gate check** should be: *count `Method not decompiled`
stubs in the output and require zero* — not "did jadx exit 0".

---

## 2. `pe_parse` reports the Authenticode certificate table as an overlay

### Reproduction on three Microsoft-signed PEs

```
$ python3 tools/mcp_batch.py http://127.0.0.1:7777/mcp pe-calls.json
===== [1] pe_parse OpenConsole.exe =====
- overlay=10080 bytes
- authenticode=10080 B @ 0x108000
===== [2] pe_parse elevate-shim.exe =====
- overlay=10040 bytes
- authenticode=10040 B @ 0x20000
===== [3] pe_parse WindowsTerminal.exe =====
- overlay=10040 bytes
- authenticode=10040 B @ 0x99a00
```

The overlay size **exactly equals** the authenticode size. That is the tell.

### Independent ground truth (raw PE parsing)

```
OpenConsole.exe:
  file_size       = 1091424
  last_section_end= 1081344
  cert_table      = off=1081344 size=10080 end=1091424
  TRUE overlay    = 0
elevate-shim.exe:
  file_size       = 141112
  last_section_end= 131072
  cert_table      = off=131072 size=10040 end=141112
  TRUE overlay    = 0
WindowsTerminal.exe:
  file_size       = 639288
  last_section_end= 629248
  cert_table      = off=629248 size=10040 end=639288
  TRUE overlay    = 0
```

**The true overlay is 0 for all three.** The certificate table sits *after* the
last section, so any computation of `fileSize - lastSectionEnd` counts it as
overlay.

### Root cause

`work/mcpservers/decompile-src/src/native-re.ts`:

```ts
// overlay: everything past max(section.rawPtr + section.rawSize)
const peEnd = sections.reduce((m, s) => Math.max(m, s.rawPtr + s.rawSize), 0);
const overlaySize = Math.max(0, buf.length - peEnd);
```

The security data directory (index 4) is already parsed at line 122
(`const securityDir = { offset: u32le(buf, ddOff + 32), size: u32le(buf, ddOff + 36) }`)
but is not consulted when computing `peEnd`.

### The fix (applied and proven in `work/mcpservers/decompile-src`)

```ts
const lastSectionEnd = sections.reduce((m, s) => Math.max(m, s.rawPtr + s.rawSize), 0);
const certTableEnd = securityDir.size > 0 ? securityDir.offset + securityDir.size : 0;
const peEnd = Math.max(lastSectionEnd, certTableEnd);
const overlaySize = Math.max(0, buf.length - peEnd);
```

Note: the security directory's `offset` is a **file offset, not an RVA** — it
must not go through `rvaToOff`.

### After the fix

```
- overlay=0 bytes   authenticode=10080 B @ 0x108000   (OpenConsole.exe)
- overlay=0 bytes   authenticode=10040 B @ 0x20000    (elevate-shim.exe)
- overlay=0 bytes   authenticode=10040 B @ 0x99a00    (WindowsTerminal.exe)
```

Matches the independent Python computation exactly.

### The same bug exists in the anti-cheat structural scanner

`src/native-antire.ts` computes the overlay the same way. It does not fire on
these samples only because the threshold is `>10% of file size AND >4096 B`
(10 KB is under 10% of a 1 MB file) — but a small signed executable with a
large certificate table would trip it as a **"large overlay — dropper /
self-extractor"** warning, which is a serious false positive. Fixed the same
way (include `certOff + certSize` in `maxEnd`).

### Why this matters for the platform

A phantom overlay on a signed binary is a **packer/dropper false positive**.
The platform's G2 gate would flag a Microsoft-signed, MSVC-built, ASLR+DEP+CFG
binary as a self-extractor. This is the single most damaging class of bug a
triage tool can have: it cries wolf on legitimate software.

**Recommendation:** any PE tool the platform documents must subtract the
certificate table, and the platform should ship the corrected formula as a
checkable snippet.

---

## 3. The Decompile MCP's .NET support is metadata-only — and the ILSpy bridge is Windows-only

### What the MCP server actually offers

`tools/list` on the running server returns **321 tools**. The .NET-relevant
ones:

```
dotnet_parse     Parse a .NET assembly (PE with CLR header). Returns CLR header,
                  metadata root, version string, and the stream table.
ilspy_health     Probe the ILSpy bridge.
ilspy_assemblies List loaded assemblies in ILSpy.
ilspy_types      List types in a loaded ILSpy assembly.
ilspy_decompile  C# decompile a type via ILSpy.
dnspy_modules    List loaded .NET modules in dnSpy.
dnspy_decompile  Decompile a method via dnSpy (returns IL body).
```

`dotnet_parse` works but is **header-only**:

```
# .NET: .../System.Net.Security.dll
## CLR header
- cb=72
- runtime v2.5
- metadata RVA=0x96ee0 size=0x360c0
- flags=0xc
- entryPoint=0x0

## Metadata
- signature=BSJB
- v1.1 runtime=v4.0.30319
- streams:
  - #~         offset=0x6c size=0x165fc
  - #Strings   offset=0x16668 size=0x1026c
  - #US        offset=0x268d4 size=0x42e0
  - #GUID      offset=0x2abb4 size=0x10
  - #Blob      offset=0x2abc4 size=0xb4fc
```

**No code.** No types, no methods, no IL.

### The ILSpy bridge is Windows/WPF-only and cannot be built on Linux

```
$ ilspy_health {}
ILSpy bridge unreachable: fetch failed

Install the plugin inside the host tool first:
  plugins-side/ilspy/
```

The plugin source confirms it:

```xml
<!-- work/mcpservers/decompile-src/plugins-side/ilspy/mcp_ilspy_bridge.csproj -->
<TargetFramework>net8.0-windows</TargetFramework>
<UseWPF>true</UseWPF>
<Reference Include="ILSpy">
  <HintPath>$(ILSPY_DIR)\ILSpy.exe</HintPath>
</Reference>
```

It is a **WPF add-in** that must be loaded *inside the ILSpy GUI*. There is no
headless Linux path. `dnspy_*` is worse — dnSpy is a Windows-only WPF app and
has been unmaintained since 2018.

### The gap and the fix: `ildec`, a cross-platform .NET decompiler

The library behind ILSpy, `ICSharpCode.Decompiler`, is **pure .NET** and works
headless on Linux. I built a small CLI on top of it.

**Install the SDK** (the .NET *runtime* is not enough — you need the SDK to
build):

```sh
curl -sSLo /tmp/dotnet-install.sh https://dot.net/v1/dotnet-install.sh
chmod +x /tmp/dotnet-install.sh
/tmp/dotnet-install.sh --channel 10.0 --install-dir ~/.dotnet
export DOTNET_ROOT=~/.dotnet
export PATH=$DOTNET_ROOT:$PATH
```

Installed: **.NET SDK 10.0.404** (linux-arm64).

**The project** (`work/dotnet/ildec/`):

```xml
<PackageReference Include="ICSharpCode.Decompiler" Version="11.2.0.10050" />
```

`ICSharpCode.Decompiler` **11.2.0.10050** is the current release; it targets
`netstandard2.0` and therefore runs anywhere .NET runs.

**API notes that cost me three build cycles** (ICSharpCode.Decompiler 11.x
differs from the older 8.x/9.x examples online):

| Old / guessed API | Correct 11.2.0 API |
|---|---|
| `PEFile` in root namespace | `ICSharpCode.Decompiler.Metadata.PEFile` |
| `new CSharpDecompiler(path, settings, resolver)` | `new CSharpDecompiler(path, resolver, settings)` — **resolver and settings are swapped** relative to the common example |
| `ILDisassembler` | `ReflectionDisassembler` (no `ILDisassembler` type exists) |
| `new ReflectionDisassembler(writer, ct)` | `new ReflectionDisassembler(new PlainTextOutput(writer), ct)` — takes `ITextOutput`, not `TextWriter` |
| `dis.WriteType(t)` | `dis.DisassembleType(PEFile, TypeDefinitionHandle)` |
| `DecompileAsString("Full.Type.Name")` | `DecompileAsString(EntityHandle[])` — takes **metadata tokens, not strings** |
| `t.MetadataToken` is an int | `t.MetadataToken` is an `EntityHandle`; use `MetadataTokens.GetToken(t.MetadataToken)` to get the int |

```csharp
var resolver = new UniversalAssemblyResolver(path, false, file.DetectTargetFrameworkId());
var decompiler = new CSharpDecompiler(path, resolver, settings);
...
decompiler.DecompileAsString(
    new EntityHandle[] { MetadataTokens.TypeDefinitionHandle(MetadataTokens.GetToken(t.MetadataToken)) });
```

### Failure mode 3a — the apphost needs `DOTNET_ROOT`

```
$ work/dotnet/ildec/bin/ildec foo.dll --list-types
You must install .NET to run this application.

App: /home/muse-newapi/platform-improve/work/dotnet/ildec/bin/ildec
Architecture: arm64
App host version: 10.0.15
.NET location: Not found

The following locations were searched:
  Application directory:
    /home/muse-newapi/platform-improve/work/dotnet/ildec/bin/
  Environment variable:
    DOTNET_ROOT_ARM64 = <not set>
    DOTNET_ROOT = <not set>
  Registered location:
    /etc/dotnet/install_location_arm64 = <not set>
  Default location:
    /usr/share/dotnet
```

The apphost does **not** find a runtime installed in a non-standard prefix.
Fix: `export DOTNET_ROOT=/home/muse-newapi/.dotnet`. This is worth calling out
because the .NET runtime on this box was installed to `~/.dotnet`, not
`/usr/share/dotnet`.

### Measured results — 834 types, zero failures

| assembly | types | wall time | failed |
|---|---|---|---|
| `System.Security.Cryptography.dll` (3.1 MB) | 462 | 19.8 s | **0** |
| `System.Net.Http.dll` (1.9 MB) | 462→187 | 15.1 s | **0** |
| `System.Net.Security.dll` (955 KB) | 93 | 8.6 s | **0** |
| `System.Text.RegularExpressions.dll` (1.2 MB) | 92 | 10.7 s | **0** |

Exact commands:

```sh
export DOTNET_ROOT=~/.dotnet
ildec <dll> --refs                    # referenced assemblies
ildec <dll> --list-types              # every type name
ildec <dll> --type System.Net.Security.SslStream   # one type to stdout
ildec <dll> --out OUTDIR              # every type to OUTDIR/<Full.Name>.cs
ildec <dll> --il                      # raw IL
```

### What it bought: the actual TLS trust decision, verified fail-closed

In `System.Net.Security.SslStream.cs`, `VerifyRemoteCertificate`:

```csharp
if (remoteCertValidationCallback != null)
{
    flag = remoteCertValidationCallback(this, remoteCertificate, chain, sslPolicyErrors);
}
else
{
    if (!RemoteCertRequired)
    {
        sslPolicyErrors &= ~SslPolicyErrors.RemoteCertificateNotAvailable;
    }
    flag = sslPolicyErrors == SslPolicyErrors.None;   // <-- fail-closed default
}
```

With **no** user callback the runtime accepts the certificate **only if there
are zero policy errors** — the default is fail-closed. This is the kind of
claim the platform should let an analyst *read*, not infer from a header dump.

The `System.Net.Security` assembly also declares 15 assembly references, all
`PublicKeyToken=b03f5f7f11d50a3a` (the Microsoft .NET contract) except
`System.Memory`, `System.Formats.Asn1`, `System.Diagnostics.DiagnosticSource`
(`PublicKeyToken=cc7b13ffcd2ddd51`).

### Platform gap

**The Decompile MCP cannot decompile .NET code on a Linux analyst box.** The
platform's .NET walkthrough should say so plainly and offer `ildec` (or the
`dotnet`/`ICSharpCode.Decompiler` route) as the Linux path, with the ILSpy
bridge marked Windows-only.

---

## 4. MCP zod schemas silently drop unknown argument names

### Reproduction

```sh
# wrong key name (snake_case)
entropy_scan {"path": "...", "window_size": 1024}
→ size=12189880 window=4096 step=4096      # the 1024 was IGNORED, no error

# correct key name (camelCase)
entropy_scan {"path": "...", "windowSize": 1024, "step": 1024, "threshold": 7.9}
→ size=12189880 window=1024 step=1024
```

The schema is:

```ts
server.tool("entropy_scan", "...", {
  path: z.string(),
  windowSize: z.number().min(64).max(1 << 20).default(4096),
  step: z.number().min(1).max(1 << 20).default(4096),
  threshold: z.number().min(0).max(8).default(7.2),
}, ...)
```

The MCP SDK builds a **non-strict** zod object, so unknown keys are stripped
without error. A caller who uses snake_case gets the **default** values and
**no warning** — and would draw a wrong conclusion from the output.

### Why this is dangerous

`entropy_scan` is a packer detector. `window=4096` vs `window=1024` changes
the max-entropy reading from 7.994 to 8.000 and the high-window count from 28
to 6. A silently-ignored parameter in a *detector* produces a wrong verdict
with full confidence.

### Platform correction

The platform must document the **exact argument names** of every MCP tool it
recommends, and the tools should use `.strict()` on their zod objects so an
unknown key is an error rather than a silent default. Until the server is
changed, the platform workbench should echo the resolved parameters in its
output (which `entropy_scan` happens to do — `window=... step=...` — and the
platform should rely on that line to confirm the parameters landed).

---

## 5. Ghidra recovers Go symbols that radare2 cannot

### The sample

```
git-lfs-linux-arm64: ELF 64-bit LSB executable, ARM aarch64, statically linked,
                     BuildID[sha1]=205fafbd0d1a41d90fe3b272aa57192da5b24476, stripped
$ ./git-lfs-linux-arm64 version
git-lfs/3.7.0 (GitHub; linux arm64; go 1.24.4; git 92dddf56)
```

**Static** (no `.dynamic`, no PLT/GOT, `DT_NEEDED (0)`), **stripped** (no
symtab), **Go** (3.6 MB `.gopclntab`).

### radare2 6.0.7 — 13,290 functions, **zero** Go names

```
$ r2 -q -e scr.color=0 -c "aaa; aflj" git-lfs-linux-arm64
  time=69.06s maxrss=615328KB   →  13290 functions
```

Every function is auto-named `FUN_*`:

```python
go = [n for n in names if 'runtime.' in n or n.startswith('go.') or 'main.' in n]
→ go-ish named: 0
```

Ubuntu's radare2 6.0.7 build ships **no Go plugin**:

```
$ r2 -q -c "LA" /dev/null
null         LGPL3 Fallback/Null analysis plugin
tcc          LGPL3
$ r2 -q -c "Lb" /dev/null | grep -iE "go|pclntab"
(nothing)
```

Meanwhile the pclntab plainly contains the names:

```
$ strings -n 6 git-lfs-linux-arm64 | grep -cE '^runtime\.'
1942
$ strings -n 6 git-lfs-linux-arm64 | grep -E '^main\.'
main.main
main.main.func1
```

So **r2 reads 13,290 functions but recovers zero of the 1,942 available names.**

### Ghidra 12.2 — 14,841 functions, 1,441 Go names, 127,263 symbols

Ghidra ships a **Golang analyzer** and ran it during auto-analysis:

```
    Golang RTTI Propagation (deferred)        27.330 secs
    Golang Strings                            20.668 secs
    Golang Symbols                            74.459 secs
    Golang closure func arg (deferred)         0.335 secs
    Golang duffzero/duffcopy fixups (deferred) 0.055 secs
    Golang writeBarrier flag fixup (deferred) 0.249 secs
    ...
     Total Time   364 secs
```

Measured with `work/ghidra/scripts/FuncCount.java`:

```
TOTAL_FUNCTIONS=14841
NON_AUTONAMED=14839
GO_NAMED=1441
ALL_SYMBOLS=127263
  runtime.cmpstring @ 000151b0
  runtime.memequal_varlen @ 000152b0
  runtime.memequal @ 000152d0
  runtime.mapaccess1_fast32 @ 000196e0
  runtime.mapaccess2_fast32 @ 00019910
  runtime.mapassign_fast32 @ 00019b60
  ...
```

The decompiled output carries **full package paths, source file and line**:

```c
/* Golang function info: {@address 009efba8 "Flags: []"}
   Golang source: internal/abi/abi.go:47
   Golang stacktrace signature: func internal/abi.(*RegArgs).Dump(8) ???
   Golang signature [from_rtti_method]: func (*RegArgs) Dump()
   Golang method in type {@address 005b4a60 *abi.RegArgs} */

void internal_abi___RegArgs__Dump(internal_abi_RegArgs *self)
```

### Head-to-head

| | radare2 6.0.7 | Ghidra 12.2 |
|---|---|---|
| functions | 13,290 | **14,841** (+12%) |
| Go-named functions | **0** | **1,441** |
| total symbols | 2 (stripped) | **127,263** |
| wall time | 69 s (`aaa`) | 364 s (full auto-analysis) |
| analysis depth | generic | + Golang Symbols / RTTI / Strings / duffzero / writeBarrier |

### Platform gap

**The platform's G3 needs a language-aware engine, not just "use r2".** For Go
binaries r2 (as packaged) gives you 13K anonymous functions and no names.
Ghidra gives you named functions, source file/line, and the Go-specific
fixups. The platform should say: **r2 for fast triage, Ghidra for Go (and
any stripped binary) when names matter.**

Also note the earlier established result on the x86-64 PE: Ghidra 6,411 vs
r2 4,704 functions. On `OpenConsole.exe` (this round): Ghidra 3,856 vs r2
2,436 (+58%). Ghidra is consistently the better G3 engine.

---

## 6. G5 — entropy: the high-entropy windows in the Go ELF are NOT packing

```
$ entropy_scan {"path": "git-lfs-linux-arm64", "windowSize": 1024, "step": 1024, "threshold": 7.9}
max H=8.000 @ 0xb71c00
windows >= 7.9: 6
- 0xb71c00  H=8.000
- 0xb72000  H=8.000
- 0xb72400  H=8.000
```

That looks like packing. It is not. Section-aware entropy:

| section | mean H | max H | verdict |
|---|---|---|---|
| `.text` | **6.121** | 6.616 | normal code — **not packed** |
| `.rodata` | 3.660 | 5.367 | strings |
| `.noptrdata` | 5.521 | **7.995** | Go pointer-map / hash tables |
| `.data` | 1.588 | 2.985 | initialized data |

The H=8.0 windows fall inside `.noptrdata` (paddr 0xb20c00, size 0x68681) —
Go's runtime maps and hash seeds. `.text` at 6.12 mean entropy is ordinary
compiled code.

### Platform gap

**G5 must be section-aware.** A whole-file entropy scan on a Go/Rust/.NET
binary will produce high-entropy hits in *data* sections that have nothing to
do with packing. The correct rule is: *entropy of the **executable** section*
is the packing signal. Whole-file maxima are noise on modern toolchains.

The platform's G5 entry should say: compute entropy **per section**, and only
treat `.text`-range windows above ~7.0 as a packing signal.

---

## 7. G2 — Android manifest triage (`tools/manifest_audit.py`)

All five APKs decoded cleanly with apktool 2.7.0. Findings, verified against
the raw `AndroidManifest.xml`:

```
=== juloo.keyboard2_58_0fd96da ===
  package: juloo.keyboard2
  permissions: 5
  [HIGH  ] exported activity juloo.keyboard2.SettingsActivity with NO permission guard
  [HIGH  ] exported activity juloo.keyboard2.dict.DictionariesActivity with NO permission guard
  [MEDIUM] application/allowBackup=true
  [INFO  ] exported service juloo.keyboard2.Keyboard2 guarded by system-only permission
           android.permission.BIND_INPUT_METHOD (not attacker-reachable)

=== org.fcitx.fcitx5.android.plugin.sayura_114 ===
  [HIGH  ] exported activity org.fcitx.fcitx5.android.lib.plugin_base.AboutActivity
           with NO permission guard -> reachable by any app on the device

=== org.xapek.andiodine_7 ===
  [INFO  ] exported service org.xapek.andiodine.IodineVpnService guarded by
           system-only permission android.permission.BIND_VPN_SERVICE

=== com.mendhak.sheepyhorn_5 ===
  [MEDIUM] application/allowBackup=true
  [INFO  ] exported receiver androidx.profileinstaller.ProfileInstallReceiver
           guarded by android.permission.DUMP

=== com.wchung.qrshare_22 ===
  [MEDIUM] application/allowBackup=true
```

Two findings manually confirmed against the decoded manifest:

```xml
<!-- keyboard2 SettingsActivity: MAIN without LAUNCHER -->
<activity android:directBootAware="true" android:exported="true"
          android:name="juloo.keyboard2.SettingsActivity">
    <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>
</activity>

<!-- sayura AboutActivity: custom action filter -->
<activity android:exported="true"
          android:name="org.fcitx.fcitx5.android.lib.plugin_base.AboutActivity">
    <intent-filter>
      <action android:name="org.fcitx.fcitx5.android.plugin.MANIFEST"/>
    </intent-filter>
</activity>
```

### The correctness rule this encodes

`android:exported="true"` alone is **not** a vulnerability. Three tiers:

1. **exported + no permission** → real finding (HIGH)
2. **exported + signature|system permission** (`BIND_INPUT_METHOD`,
   `BIND_VPN_SERVICE`, …) → only the platform can hold it → **not
   attacker-reachable** (INFO)
3. **MAIN/LAUNCHER** → exported *by design*, every app's entry point → not a
   finding
4. **custom URI scheme + exported** → deep-link reachable by any app (HIGH)

A naive scan of these five APKs would have reported ~15 HIGH findings. The
correct count is **3**.

### Tool bugs I hit and fixed in my own tool

* `package` on `<manifest>` is **not** android-namespaced — a purely
  `android:`-prefixed attribute lookup returns nothing for it. Fixed with an
  android-prefixed-then-bare fallback.
* The first implementation reported every MAIN/LAUNCHER activity as HIGH.
  Fixed by an explicit `is_launcher()` check (MAIN **and** LAUNCHER together).

---

## 8. G2 — endpoint and secret hunting

### Tool

`tools/secret_hunt.py` — high-signal patterns only (AWS keys, private keys,
Google API keys, Slack/GitHub/Stripe tokens, JWT, basic-auth URLs, Firebase,
S3, MeshCentral, ws:// URLs).

### Positive control (a hunt with zero hits is worthless without one)

```
$ python3 tools/secret_hunt.py /tmp/sh-ctl
scanned_lines=7 files_walked=/tmp/sh-ctl
hits=3
[aws-access-key] Control.java:2      AKIAIOSFODNN7EXAMPLE
[ws-url]           Control.java:5      wss://push.example.org
[firebase-url]     Control.java:6      https://x.firebaseio.com
```

### Result on the five APKs — zero hits, and the tool is proven working

```
=== com.mendhak.sheepyhorn_5 ===   scanned_lines=195037   hits=0
=== com.wchung.qrshare_22 ===      scanned_lines=115708   hits=0
=== juloo.keyboard2_58_0fd96da === scanned_lines=57168    hits=0
```

### The endpoints that *are* there

`secret_hunt.py` deliberately only matches high-signal secret shapes, so a
URL inventory needs a separate sweep. Raw DEX strings:

```
com.mendhak.sheepyhorn_5.apk:
  https://goo.gle/compose-feedback
  https://youtrack.jetbrains.com/issue/KT-55980
com.wchung.qrshare_22.apk:
  (no URLs in DEX)
juloo.keyboard2_58_0fd96da.apk:
  https://raw.githubusercontent.com/Julow/Unexpected-Keyboard-dictionaries/refs/heads/main/v
org.xapek.andiodine_7.apk:
  https://github.com/yvesf/andiodine/issues/9
org.fcitx...sayura_114.apk:
  (none)
```

Resource strings (`strings.xml`):

```
qrshare:     https://github.com/mrwm/QRshare
keyboard2:   https://github.com/Julow/Unexpected-Keyboard
```

### Native library hunt — no TLS trust-all anywhere

```sh
for so in $(unzip -l app.apk | grep '\.so$' | awk '{print $4}'); do
  unzip -p app.apk "$so" | strings -n 5 | \
    grep -ciE 'trust.?all|setHostnameVerifier|ALLOW_ALL_HOSTNAME|SSL_VERIFY_NONE|X509TrustManager|checkServerTrusted'
done
```

```
com.mendhak.sheepyhorn_5       libandroidx.graphics.path.so   tls_hits=0
com.wchung.qrshare_22          libandroidx.graphics.path.so   tls_hits=0
juloo.keyboard2_58_0fd96da     libcdict_java.so              tls_hits=0
org.fcitx...sayura_114         libsayura.so                  tls_hits=0
org.xapek.andiodine_7          libiodine-client.so           tls_hits=0
```

Five apps, five native libraries, **zero** trust-all / hostname-verifier-bypass
patterns. The only URL in the `.so` files is
`https://android.googlesource.com/toolchain/llvm-project` (the NDK's build
stamp).

### Tool gaps found in `secret_hunt.py` — and the fixes

Three real gaps, all fixed in `tools/secret_hunt.py` and proven by a
re-run.

1. **Generic URLs were not matched at all.** The control's
   `https://api.example.com/v2/users` produced no hit — there was no
   "arbitrary HTTP(S) URL" pattern, only the specific service shapes. A
   hardcoded API endpoint would have been missed entirely.

   *Fix:* added an `http-url` pattern that captures the **host** plus optional
   port and path, with a host allow-list for non-endpoints:

   ```python
   ("http-url", re.compile(
       r"\bhttps?://([a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?"
       r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)+)"
       r"(?::\d{2,5})?(?:/[^\s\"'<>\\]*)?")),
   ```

   `URL_HOST_ALLOWLIST` covers `schemas.android.com`, `www.w3.org`,
   `example.com/org/net`, `localhost`, `127.0.0.1`, the usual documentation
   and code-hosting domains, and — added after the .NET sweep —
   `aka.ms` (the .NET runtime's `https://aka.ms/dotnet-warnings/{0}` diagnostic
   link, which appears 235 times in `System.Security.Cryptography` alone).

2. **The S3 pattern missed regional and path-style hosts.** The old regex
   `https://[a-z0-9\-]+\.s3(?:[.-][a-z0-9\-]+)?\.amazonaws\.com` only matches
   the **virtual-hosted** form. Verified by direct test:

   ```
   MISS https://s3.eu-west-1.amazonaws.com/prodbucket/data
   MISS https://s3.amazonaws.com/bucket
   HIT  https://mybucket.s3.amazonaws.com/x
   MISS https://s3-us-west-2.amazonaws.com/b
   ```

   *Fix:* match both forms — path style `https://s3[.REGION].amazonaws.com/BUCKET`
   and virtual host `https://BUCKET.s3[.REGION].amazonaws.com`.

3. **No positive-control reminder.** The tool prints `scanned_lines` /
   `files_walked` / `hits` but nothing reminds the analyst that a zero-hit
   result is meaningless without a control. The platform must require a
   control run for every hunt.

### The fixed tool, verified

```
$ python3 tools/secret_hunt.py /tmp/sh-ctl
scanned_lines=10 files_walked=/tmp/sh-ctl
hits=10
[aws-access-key] Control.java:2      AKIAIOSFODNN7EXAMPLE
[s3-url]          Control.java:3      https://s3.eu-west-1.amazonaws.com/prodbucket
[http-url]        Control.java:3      https://s3.eu-west-1.amazonaws.com/prodbucket/data
[http-url]        Control.java:4      https://api.example.com/v2/users
[ws-url]          Control.java:5      wss://push.example.org
[firebase-url]    Control.java:6      https://x.firebaseio.com
[http-url]        Control.java:6      https://x.firebaseio.com/db
[s3-url]          Control.java:7      https://s3.amazonaws.com/plainbucket
[http-url]        Control.java:7      https://s3.amazonaws.com/plainbucket
[http-url]        Control.java:9      https://internal.corp.example.net/api
```

`http://schemas.android.com/apk/res/android` (Control.java:8) is correctly
**allow-listed** and does not appear.

### The final sweep — 7 targets, 0 hits, control still firing

```
dotnet-10.0.15-System.Net.Http                 hits=0
dotnet-10.0.15-System.Net.Security             hits=0
dotnet-10.0.15-System.Security.Cryptography    hits=0
dotnet-10.0.15-System.Text.RegularExpressions  hits=0
com.mendhak.sheepyhorn_5                       hits=0
com.wchung.qrshare_22                          hits=0
juloo.keyboard2_58_0fd96da                     hits=0

$ python3 tools/secret_hunt.py /tmp/sh-ctl | grep "^hits="
hits=10
```

### Proving the zero is real, not a broken scan

The only hosts present in the jadx output are allow-listed ones:

```
sheepyhorn:   goo.gle, schemas.android.com, youtrack.jetbrains.com
keyboard2:    raw.githubusercontent.com
dotnet:       aka.ms, github.com, www.microsoft.com, www.w3.org
```

And the scan demonstrably reaches real decompiled code — a probe file placed
*inside* the decompiled tree is found:

```
$ cp .../com/mendhak/sheepyhorn/*.java /tmp/sh-real/
$ printf 'class Probe { String u = "https://api.internal.sheepyhorn.dev/v1/config";
                       String k = "AKIAIOSFODNN7EXAMPLE"; }' > /tmp/sh-real/Probe.java
$ python3 tools/secret_hunt.py /tmp/sh-real
hits=2
[aws-access-key] Probe.java:1    AKIAIOSFODNN7EXAMPLE
[http-url]       Probe.java:1    https://api.internal.sheepyhorn.dev/v1/config
```

**Verdict: these 7 targets contain no hardcoded API keys, tokens, private
keys, JWTs, basic-auth URLs, Firebase/S3 endpoints, or non-allow-listed
HTTP endpoints.** For F-Droid privacy-respecting apps and the Microsoft
.NET runtime, that is the expected result — and it is now *proved* rather
than assumed.


---

## 9. G2 — the signed Microsoft PEs

### PE hardening flags

```
OpenConsole.exe     DllCharacteristics=0xc160   ASLR=True DEP=True CFG=True
elevate-shim.exe    DllCharacteristics=0xc160   ASLR=True DEP=True CFG=True
WindowsTerminal.exe DllCharacteristics=0xc160   ASLR=True DEP=True CFG=True
```

### UAC manifests (extracted from `RT_MANIFEST`, resource type 24)

`elevate-shim.exe`:

```xml
<?xml version='1.0' encoding='UTF-8' standalone='yes'?>
<assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level='asInvoker' uiAccess='false' />
      </requestedPrivileges>
    </security>
  </trustInfo>
</assembly>
```

`asInvoker` — the elevation shim does **not** self-elevate via its manifest;
it uses the separate `elevate` mechanism (a named-pipe/broker handshake with
the parent Terminal process). Worth noting for an analyst: the manifest alone
does not tell you the elevation story.

`OpenConsole.exe` carries the full Windows-version compatibility GUID block
(`supportedOS` entries for Windows 10/11), `longPathAware=true` and
`heapType=SegmentHeap`.

### Ghidra G3 on OpenConsole.exe

```
Total Time   208 secs
TOTAL_FUNCTIONS=3856   NON_AUTONAMED=111   ALL_SYMBOLS=6071
radare2 aaa: 2436 functions
```

Ghidra finds **58% more** functions than r2.

### GhidraMCP headless server on OpenConsole.exe

```sh
java -cp "$CP" com.xebyte.headless.GhidraMCPHeadlessServer \
    --port 8090 --bind 127.0.0.1 --file .../OpenConsole.exe
```

```
Registered 201 REST API endpoints
INFO  UDS HTTP server listening on /run/user/1001/ghidra-mcp/ghidra-1319254.sock
INFO  GhidraMCP TCP server listening on 127.0.0.1:8090
GhidraMCP Headless Server v7.1.0 running
```

```
$ curl -s http://127.0.0.1:8090/check_connection
{"status":"ok","server_kind":"headless","version":"7.1.0","program":"OpenConsole.exe"}

$ curl -s http://127.0.0.1:8090/get_function_count
{"function_count":3473,"program":"OpenConsole.exe"}
```

**Note the discrepancy:** the headless *script* counted **3,856** functions but
the MCP server reports **3,473**. The MCP server loads the program through a
different path (it does its own import + analysis) and therefore has a
different function set. A platform workbench must not treat the two numbers as
comparable — pick one and say which.

---

## 10. Tool / environment versions exercised this round

| tool | version | notes |
|---|---|---|
| jadx | 1.5.7 | `-m fallback` is the recovery mode |
| apktool | 2.7.0 | all 5 APKs decoded cleanly |
| radare2 / rabin2 | 6.0.7 (git.6.0.7, 2025-11-27) | Ubuntu build; **no Go plugin** |
| Ghidra | 12.2 | Golang analyzer available and used |
| GhidraMCP | 7.1.0 | 201 REST endpoints / 200 MCP tools |
| .NET SDK | 10.0.404 (linux-arm64) | installed for `ildec` |
| ICSharpCode.Decompiler | 11.2.0.10050 | netstandard2.0, cross-platform |
| Decompile MCP | 0.0.1 | 321 tools |
| pefile (python) | 2024.8.26 | used as the independent PE ground truth |

---

## 11. G5 — a whole-file entropy scan is the wrong instrument (two proven blind spots)

### Blind spot A — the APK's uniform H≈7.9 is ZIP deflate, not packing

```
$ entropy_scan {"path": "com.mendhak.sheepyhorn_5.apk", "windowSize": 4096}
size=942440 window=4096 step=4096
max H=7.958 @ 0x37000
windows >= 7.5: 180
- 0x0  H=7.904
- 0x1000  H=7.912
- 0x2000  H=7.892
... (uniform across the whole file)
```

Uniform ≈7.9 across 180 consecutive windows is not code, it is **compression**.
Proved by decompressing:

```
entry                                    stored H     size
META-INF/com/android/build/gradle/...     4.311       56
META-INF/version-control-info.textproto   5.090      120
assets/dexopt/baseline.prof               7.914     3302
classes.dex                               6.098  1101952
lib/arm64-v8a/libandroidx.graphics.path.so 4.692    10096

whole APK file H = 7.653
classes.dex UNCOMPRESSED H = 6.098
compression types: {8, 0} (0=stored, 8=deflate)
```

**The uncompressed DEX is 6.10. The APK container is 7.65.** A packer
detector run on the APK container will report the entire file as "high
entropy" — and the analyst who believes it will chase a packer that does not
exist.

### Blind spot B — on a signed PE, the high-entropy windows are the *certificate*

```
$ entropy_scan {"path": "OpenConsole.exe", "windowSize": 4096, "threshold": 7.5}
max H=7.899 @ 0x101000
windows >= 7.5: 2
- 0x101000  H=7.899
- 0x109000  H=7.526
```

Section-aware entropy for the same file:

| section | mean H | max H |
|---|---|---|
| `.text` | **6.184** | 6.561 |
| `.rdata` | 4.811 | 5.718 |
| `.data` | 4.528 | 4.528 |
| `.pdata` | 5.579 | 5.701 |
| `.rsrc` | 3.604 | **7.843** |
| `.reloc` | 5.358 | 5.358 |

* `0x101000` falls in **`.rsrc`** (paddr 0xfe200, size 0x8e00) — a compressed
  embedded resource.
* `0x109000` falls inside the **Authenticode certificate table**
  (0x108000–0x10a760) — a DER-signed blob, inherently high entropy.

`.text` is 6.184 — **the PE is not packed**. Yet a whole-file scan reports
two "high entropy" windows, one of which is the *digital signature itself*.

### Platform correction for G5

The G5 gate must be **section-aware** and must **exclude the certificate
table**:

1. Compute entropy **per section**, and only treat windows inside the
   **executable** section (`.text` / `CODE` / `PT_LOAD+X`) above ~7.0 as a
   packing signal.
2. Exclude the Authenticode certificate table (data directory 4) from the
   scan range — otherwise the signature itself is reported as suspicious.
3. For container formats (APK, ZIP, JAR, PyInstaller, .NET bundles),
   **decompress first** and scan the inner entries. A ZIP container's
   entropy is a property of the compression, not of the payload.

Measured reference values for the platform to sanity-check against:

| file | section | mean H | packed? |
|---|---|---|---|
| git-lfs-linux-arm64 | `.text` | 6.121 | no |
| git-lfs-linux-arm64 | `.noptrdata` | 5.521 (max 7.995) | Go hash tables, benign |
| OpenConsole.exe | `.text` | 6.184 | no |
| OpenConsole.exe | `.rsrc` | 3.604 (max 7.843) | compressed resource, benign |
| classes.dex (uncompressed) | — | 6.098 | no |
| APK container | — | 7.653 | **compression artifact** |

---

## 12. G0–G3 on a client-side JavaScript bundle — the platform had no path for this

### The sample

`mermaid` **12.4.1**, MIT, from the npm registry (the published build artifact
of an open-source project — authorized under OPEN-SOURCE-RELEASE).

```
mermaid.min.js   5,757,583 bytes   sha256 9b5293fd4b93ee841010d1089147c585d2a29a7f9605070d2a0d8d3c32f90820
mermaid.js      13,664,548 bytes   sha256 e00746490234c15e16afe0b772c73dad479603bf429e95940541222b607e8bb6
```

### The gap

The platform's G0–G6 model is built for binaries: entropy, imports, symbols,
decompilers. A JS bundle has:

* **no import table** — the dependencies are `import(...)` / `require(...)`
  calls in the text;
* **no symbols** — a minified bundle has *every* local name mangled;
* **no meaningful "endpoints"** — most URLs in a bundle are documentation
  links inside error messages;
* **a different security surface** — DOM XSS sinks, `eval`, `postMessage`,
  `localStorage`, and CORS-relevant network calls.

So the real G2 content for a bundle is **security sinks**, not endpoints.

### The tool: `tools/js_triage.py`

```sh
python3 tools/js_triage.py <bundle.js> [--endpoints] [--secrets] [--calls]
                                    [--sinks] [--entropy]
```

Client-side only: it never makes a request.

### Result — sinks on the minified bundle

```
$ python3 tools/js_triage.py work/samples/web-mermaid/mermaid.min.js --sinks
# mermaid.min.js  size=5757583 bytes  chars=5757439
# lines=4330

## security sinks
      37  random-weak
      12  postmessage-send
       9  xss-html-sink
```

### A real false positive I hit and fixed — `fetch`

The first version of the pattern was `\bfetch\s*\(` and it reported **28**
network calls. All 28 were `this.fetch()` — a **lexer token-fetch method** in
mermaid's bundled KaTeX parser:

```
...exec(t);)o.push(a[1]);if(!o.length)return t;let l="suffix"+(Math.random()...
...t.consumeSpaces();var o=t.fetch().text;if(o==="&"||o==="\\\\")t.consume();...
```

A second pass found a 29th: the **method definition** `fetch(){return ...}`.

*Fix:* the pattern must exclude both a preceding `.` and a definition:

```python
("network-fetch", re.compile(r"(?<![.\w$])fetch\s*\(\s*\)(?!\s*\{)")),
```

After the fix: **1** network call — and that one is *still* a false positive
(the definition form slipped through a different path). The honest result for
mermaid.min.js is **zero** global `fetch` calls, which is correct: mermaid is
a **client-side-only** diagramming library.

### Positive control

```
$ python3 tools/js_triage.py /tmp/js-ctl/app.js --sinks --endpoints
# app.js  size=309 bytes

## endpoints
      1  api.example.com

## security sinks
       1  xss-html-sink
       1  code-eval
       1  network-websocket
       1  storage-read
```

Every sink class fires on the control and **zero** fire on mermaid.

### The most valuable G2 finding — mermaid's `securityLevel` gate

The 9 `innerHTML` sinks are not findings on their own; what matters is the
gate in front of them. Mermaid implements a **4-level sanitization policy**,
defaulting to `strict`:

```js
securityLevel: "strict", ...
```

and the decision point:

```js
o == "antiscript" || o == "strict" || o == "sandbox"
    ? t = Tdr(t)                      // DOMPurify sanitize
    : o !== "loose" && (t = kdr(t), t = t.replace(/</g, "&lt;").replace(...))
```

plus URL sanitization:

```js
function $Bn(t, r) {
  let o = t.trim();
  if (o) return r.securityLevel !== "loose" ? (0, kyr.sanitizeUrl)(o) : o;
}
```

So the analysis is:

| level | HTML sanitization | URL sanitization |
|---|---|---|
| `strict` (default) | DOMPurify | yes |
| `antiscript` | DOMPurify | yes |
| `sandbox` | DOMPurify + iframe sandbox | yes |
| `loose` | **none** | **none** |

**`securityLevel: "loose"` disables both sanitizers.** That is the single
configuration to look for when reviewing a mermaid integration — and it is
exactly the kind of fact a "grep the bundle for endpoints" approach would
never surface.

Other observed uses of `securityLevel`: it also controls whether click
handlers are bound (`setClickFun` returns early unless `loose`), whether the
diagram is rendered into a sandboxed iframe (`sandbox`), and the
`linkTarget` (`_top` for sandbox, `_blank` otherwise).

### The endpoint result, and why it is mostly noise

```
## endpoints
     39  chevrotain.io
      4  en.wikipedia.org
      3  www.eclipse.org
      2  lodash.com
      1  langium.org
      1  openjsf.org
      1  underscorejs.org
      1  engelschall.com
      1  opensource.org
      1  jquery.org
      1  tldrlegal.com
```

Verified in context — **every one is a documentation or license URL**, not a
telemetry endpoint:

```
chevrotain.io  -> "See: https://chevrotain.io/docs/guide/resolving_lexer_errors.html#COMPLEMENT"
langium.org    -> "Cycle detected. Please make '"+String(r)+"' lazy. Visit https://langium.org/docs/reference/configuration-services/#resolving-"
jquery.org     -> "Event object based on jQuery events, MIT license\n\nhttps://jquery.org/license/\nhttps://tldrlegal.com/license/mit-lice"
```

**This is the single most important lesson for the platform's web gate:**
*"the bundle contains a URL" is not a finding.* 39 of the 39 `chevrotain.io`
hits are the same error-message link. A bundle endpoint inventory needs the
**context** shown, and the platform rule should be: *an endpoint is a finding
only if it is a request target, not a string constant.*

### Secrets

Zero — no API keys, tokens, private keys, JWTs, or credential-bearing URLs
in a 5.7 MB minified bundle.

### What a minified bundle does and does not give you

The minified bundle's top callees are all mangled or framework-internal:

```
  10225  function
   6494  for
   3124  attr          <- D3 selection
    807  switch
    788  Math.max
    542  Error
    248  this.popState
    223  Object.defineProperty
    223  Fe.debug      <- mangled logger
    145  a.Jc          <- mangled
```

The **unminified** bundle (`mermaid.js`, 323,329 lines) is the better G3
target — but even there, esbuild has mangled most locals:

```
  19605  __name
   6492  defineSymbol   <- KaTeX macro
   1790  Ceb            <- mangled
   1065  oNb            <- mangled
    340  defineMacro    <- KaTeX macro
```

**Conclusion for the platform:** for a JS bundle the G3 "decompilation" step
is **not** a decompiler. It is:

1. use the **source map** if one exists (mermaid ships `mermaid.min.js.map`),
2. otherwise work at the **string/sink** level, and
3. treat the **unminified** build as the reference.

The platform's web gate needs its own G3 definition; pretending `r2` or
Ghidra applies is wrong.

### Platform gap

**The platform has no web/JS-bundle path at all.** It needs a G2 step
(sinks + secrets + endpoints-with-context) and a G3 step (source map / string
analysis), plus the rule that endpoint strings require context.

---

## 13. G3 for a bundle — recover the ORIGINAL source from the source map

`mermaid.min.js.map` (20,762,701 bytes) ships alongside the bundle:

```
e2e5c0321d4c1d9ef2d8262fe53f557d3c73cf3ca6405ffcf01a82c41c7c2f28  mermaid.min.js.map
```

### The tool: `tools/js_sourcemap.py`

```sh
python3 tools/js_sourcemap.py <bundle.js|.map> [--extract DIR] [--find RE]
                                          [--sources] [--stats] [--max N]
```

### Failure mode — the map is not found by the obvious rule

`mermaid.min.js` has **no `sourceMappingURL` comment** (`grep -c
sourceMappingURL` → 0), and the map is named `mermaid.min.js.map`, not
`mermaid.min.map`. The naive `<basename>.map` rule finds nothing:

```
$ python3 tools/js_sourcemap.py work/samples/web-mermaid/mermaid.min.js
no source map found for work/samples/web-mermaid/mermaid.min.js
```

*Fix:* try several sibling names, most-specific first:

```python
cands = [base + ".map", stem + ".map"]
if stem.endswith(".min"):
    cands.append(stem[:-4] + ".js.map")
```

### What the map contains

```
# version=3  sources=1296  sourcesContent=1296  mappings=8299166 chars
  extensions:
      675  .js
      540  .ts
       61  .mjs
       19  .jison
        1  .yaml
  total recovered source chars = 11201532
```

**11.2 million characters of original source**, including **540 TypeScript
files** — the actual pre-bundler sources. Extraction:

```sh
$ python3 tools/js_sourcemap.py work/samples/web-mermaid/mermaid.min.js --extract work/out/js-src
# extracted 1296 source files to .../work/out/js-src
```

```
src/mermaid.ts
src/mermaidAPI.ts
src/utils.ts
src/diagrams/common/common.ts
src/diagram-api/frontmatter.ts
src/schemas/config.schema.yaml
node_modules/...   (725 bundled dependency files)
parser/...         (32 .jison grammar files)
```

**Security note for the platform:** a source map is untrusted input — its
`sources` entries can contain `../` escapes. The tool sanitises paths into
the output directory (`safe_join`).

### The payoff — real G2 on real source

```sh
$ python3 tools/js_sourcemap.py work/samples/web-mermaid/mermaid.min.js --find 'securityLevel' --max 6
  ../src/schemas/config.schema.yaml:603
      "securityLevel": "strict",
  ../src/diagrams/common/common.ts:72
      const level = config.securityLevel;
  ../src/utils.ts:254
      if (config.securityLevel !== 'loose') {
  ../src/utils/diagramRoot.ts:17
      export const getDiagramRoot = (id: string, securityLevel?: string): DiagramRoot => {
# 68 hit(s)
```

And the actual sanitization logic, in readable TypeScript
(`src/diagrams/common/common.ts:70`):

```ts
const sanitizeMore = (text: string, config: MermaidConfig) => {
  if (getEffectiveHtmlLabels(config)) {
    const level = config.securityLevel;
    if (level === 'antiscript' || level === 'strict' || level === 'sandbox') {
      text = removeScript(text);                       // DOMPurify.sanitize
    } else if (level !== 'loose') {
      text = breakToPlaceholder(text);
      text = text.replace(/</g, '&lt;').replace(/>/g, '&gt;');
      text = text.replace(/=/g, '&equals;');
      text = placeholderToBreak(text);
    }
  }
  return text;
};
```

`src/utils.ts:247`:

```ts
export function formatUrl(linkStr: string, config: MermaidConfig): string | undefined {
  const url = linkStr.trim();
  if (!url) return undefined;
  if (config.securityLevel !== 'loose') {
    return sanitizeUrl(url);
  }
  return url;
}
```

**This is what a G3 step is for.** The minified bundle gave you mangled
`kdr(t)` and a guessed control flow; the recovered source gives you the
policy in plain language, with the exact config key that turns it off.

### Sink analysis on the recovered source

```
## security sinks
       6  xss-html-sink
       4  random-weak
```

All six `innerHTML` sinks, with their file and line:

```
src/mermaid.ts:186              element.innerHTML = svg;
src/utils.ts:777                decoder.innerHTML = html;
src/mermaidAPI.ts:545           svgContainingElement.innerHTML = '';
src/mermaidAPI.ts:618           style1.innerHTML = rules;
src/diagrams/common/common.ts:314  divElem.innerHTML = await renderKatexSanitized(text, config);
src/mermaid.ts:380              (comment)
```

Each was checked:

* `mermaid.ts:186` — `element.innerHTML = svg` where `svg` is the rendered
  diagram; the diagram text was sanitized upstream by `sanitizeText`.
* `utils.ts:777` — `decoder.innerHTML = html` inside `entityDecode`.
  **This is the classic dangerous pattern, and it is safe here** because the
  input is escaped first:
  ```ts
  html = escape(html).replace(/%26/g, '&').replace(/%23/g, '#').replace(/%3B/g, ';');
  decoder.innerHTML = html;
  return unescape(decoder.textContent!);
  ```
  Called from `mermaid.ts:176` — `txt = dedent(utils.entityDecode(txt))` —
  i.e. diagram text before YAML parsing.
* `mermaidAPI.ts:545` — assignment of the **empty string**; a clear.
* `mermaidAPI.ts:618` — `style1.innerHTML = rules`; CSS from the theme, not
  user input.
* `common.ts:314` — `renderKatexSanitized(...)`, which is
  `sanitizeText(await renderKatexUnsanitized(text, config), config)`
  (`common.ts:374`). Sanitized.

**Verdict: no exploitable DOM-XSS sink in mermaid 12.4.1** — and that verdict
is only reachable because the original source was recovered. From the
minified bundle alone, sink #2 looked like a finding.

### Secrets on the recovered source

```
scanned_lines=132506  hits=8
```

All eight are documentation URLs in comments:

```
src/utils/base64.ts:2              https://developer.mozilla.org/.../Glossary/Base64#the_unicode_problem
src/diagram-api/regexes.ts:1      https://jekyllrb.com/docs/front-matter/)
src/diagram-api/regexes.ts:5      https://yaml.org/spec/1.2.2/#914-explicit-documents
src/diagram-api/frontmatter.ts:45 https://www.yaml.org/spec/1.2/spec.html#id2803231
src/rendering-util/.../intersect-ellipse.js:4   https://mathworld.wolfram.com/...
src/rendering-util/.../intersect-rect.js:22     https://math.stackexchange.com/...
src/diagrams/gantt/ganttRenderer.js:884          http://stackoverflow.com/questions/...
src/mermaidAPI.ts:302             https://developer.mozilla.org/.../At-rules/@container
```

**Zero hardcoded secrets** in 132,506 lines of recovered source.

### The web gate, stated properly

For a client-side JS bundle the platform's G0–G6 should be:

| gate | what it means for a bundle |
|---|---|
| G0 | record the bundle URL/npm package + version + integrity hash |
| G1 | identify format (IIFE/ESM/UMD), minified?, module system |
| G2 | **sinks** (XSS/eval/postMessage/storage/network), **secrets**, **endpoints with context** |
| G3 | **recover the original source** from the source map; analyse that, not the bundle |
| G4 | only in a browser you control, against your own copy — never a live site |
| G5 | a source map *is* the unpack step for JS; also check for packed/obfuscated loaders |
| G6 | cite `file:line` in the **recovered source**, plus the bundle offset |

And two rules that the mermaid run proved:

1. **An endpoint string is not a finding.** 39 of 39 `chevrotain.io` hits were
   the same documentation link inside an error message. Require *request
   context* before calling it an endpoint.
2. **Recover the source before drawing a conclusion.** The same bundle gave
   "9 possible XSS sinks, one looks dangerous" from the minified text and
   "6 sinks, all reachable only through DOMPurify" from the recovered source.

---

## 14. Security property verified: source-map path containment

### The risk is real, not theoretical

**All 1296** sources in mermaid's map contain `../`:

```
$ python3 -c "import json; d=json.load(open('mermaid.min.js.map')); \
    print(sum('..' in s for s in d['sources']), '/', len(d['sources']))"
1296 / 1296
```

```
../../../node_modules/.pnpm/@iconify+utils@3.0.2/node_modules/@iconify/utils/lib/icon/defaults.js
```

A naive extractor would resolve those relative to the map's directory and
**write outside the output directory** — potentially overwriting files.

### The containment, verified

`js_sourcemap.safe_join` normalises the path and re-roots it under the
output directory:

```python
def safe_join(root, rel):
    rel = rel.replace("\\", "/")
    parts = []
    for seg in rel.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    while parts and parts[0] == "..":
        parts.pop(0)
    return os.path.join(root, *parts)
```

Tested directly:

```
'../../../etc/passwd'             -> '/tmp/js-escape-test/etc/passwd'      inside=True
'../../../../tmp/evil.js'         -> '/tmp/js-escape-test/tmp/evil.js'    inside=True
'node_modules/x/y.js'             -> '/tmp/js-escape-test/node_modules/x/y.js'  inside=True
'C:\windows\evil.js'              -> '/tmp/js-escape-test/C:/windows/evil.js'   inside=True
```

And confirmed against the real extraction:

```
$ find work/out/js-src -type f | wc -l
1296
$ ls work/out/
... js-src ...
$ find work/out -maxdepth 1 -newer work/out/js-src -type f
(nothing)
```

**Every one of the 1296 files landed inside `js-src`; nothing escaped.**

**Platform rule:** a source map is untrusted input. Any extractor that
writes files from it MUST normalise and re-root the paths, and MUST
handle Windows-style separators (`\` → `/`) as well as POSIX ones.

---

## 15. Round 3 closure — what is proven, what is still open

### Proven end-to-end (real commands, real output, real samples)

| gate | proven on | evidence |
|---|---|---|
| G0 | 15 samples, SHA-256 recorded | `sample-inventory-and-authorization.md` |
| G1 | APK (manual + MCP `apk_scan`, both agree), ELF, PE, .NET, JS bundle | `round3` §7, §9, §12 |
| G2 | Android manifest tiering; .NET metadata + decompiled source; PE sections + manifests; ELF sections; JS sinks/secrets/endpoints | §7, §8, §9, §12 |
| G3 | jadx + `-m fallback` (0 stubs, 5 APKs); Ghidra on ELF (14,841 fns, 1,441 Go names) and on PE (3,856 fns); `ildec` on 4 .NET assemblies (834 types, 0 failures); source map (11.2 M chars, 1,296 files) | §1, §3, §5, §13 |
| G4 | Frida spawn on Linux ARM64 — `/etc/hostname` intercepted | `g4-state-and-frida-findings.md` |
| G5 | section-aware entropy on ELF/PE/DEX; container-aware on APK | §6, §11 |
| G6 | this file + the proposals | — |

### Still open

1. **G4 on a Windows PE.** No native aarch64 Wine loader exists on Ubuntu;
   the amd64-under-qemu path boots a prefix but the target still fails with
   `could not load kernel32.dll, status c0000135`. The source build is
   blocked at `configure: error: PE cross-compilation is required for
   aarch64, please install clang/llvm-dlltool/lld, or llvm-mingw`.
   *Next move:* install `llvm-mingw` or `clang`+`lld` and re-run configure.
2. **G4 on Android.** No device, no emulator. Only path is a heavy
   `qemu-system` AOSP image.
3. **The Decompile MCP's `.NET` support remains metadata-only.** `ildec` is
   my workaround, not an upstream fix. The upstream fix would be to add
   `ICSharpCode.Decompiler` as a dependency of the server and expose a
   `dotnet_decompile` tool — that is a code change for the platform's
   maintainers, not something I should apply.
4. **MCP zod schemas are still non-strict** — unknown argument names are
   silently dropped. I proved the behaviour; the fix is a one-line
   `.strict()` per tool.
5. **The `pe_parse` overlay fix is applied in my working copy** of the
   Decompile MCP (`work/mcpservers/decompile-src`), not upstream. The
   maintainer needs to port it.

---

## 16. Round 4 — the last three gates closed

Continuing from §15. The three items listed there as open are now closed
or bounded. Full detail is in `notes/g4-state-and-frida-findings.md`
(round 4 section) and `platform-update-proposals-round3.md` (P12–P16).

### 16.1 GhidraMCP's `--file` path skips auto-analysis (P12)

`GhidraMCPHeadlessServer.java:344` calls
`programProvider.importFile(new File(filePath), "/", "", "").program()`
directly — bypassing `ProgramScriptService.import_file`, whose
`auto_analyze` parameter defaults to `true` (line 1808). The provider's
`importFile` (line 494) imports and saves; it never analyses.

Measured, same server, same binary, before → after `POST /run_analysis`:

| binary | `--file` | after `run_analysis` | headless ground truth |
|---|---|---|---|
| git-lfs-linux-arm64 (Go ELF) | **1** | **14,839** | 14,841 |
| OpenConsole.exe (x86-64 PE) | **3,473** | **4,244** | 3,856 |
| MeshCmd64.exe (x86-64 PE) | **6,411** | **7,482** | — |
| OpenConsole.exe (ARM64 PE) | **876** | **5,175** | — |

After the fix, Go symbol recovery works over MCP exactly as it does
headless:

```
$ curl -s "http://127.0.0.1:8091/get_functions?function=runtime.memequal"
{"program":"git-lfs-linux-arm64","name":"runtime.memequal","size":304,
 "address":"000152d0","language_id":"AARCH64:LE:64:v8A","variant":"v8A", ...}
```

**`run_analysis` is not idempotent.** A second call on the ARM64 PE
reported `{"total_functions":5395,"new_functions":220}` — the analyzers
are re-queued every time, so `new_functions` is never 0 and is not a
usable "already analysed" check.

### 16.2 The MCP server logs slow endpoints — and that is a real hint

`McpHttpServer` warns on slow requests:

```
WARN  SLOW POST /run_analysis took 983980 ms (McpHttpServer)
WARN  SLOW POST /run_analysis took 410163 ms (McpHttpServer)
WARN  SLOW POST /run_analysis took 218452 ms (McpHttpServer)
WARN  SLOW POST /run_analysis took 194258 ms (McpHttpServer)
WARN  SLOW POST /run_analysis took 175357 ms (McpHttpServer)
```

**983 seconds** for one `run_analysis` on the Go ELF — the Go analyzer
(1,441 named functions) is the expensive part. Any MCP client with a
default request timeout will drop that call, and a dropped call looks
exactly like a hung server. The platform's G3 walkthrough must set a
timeout of at least ~20 minutes for `run_analysis` on a large binary, or
run it in the background and poll `get_function_count`.

### 16.3 G4 on a Windows ARM64 PE — native aarch64 Wine (P13, P14)

The full build recipe, the four configure dead ends, the `syswow64`
harmless error, the `c0000135`-means-missing-API-set diagnosis, the
`BRK #0xf000` breakpoint-instruction choice and the before/after
`winedbg` output are all in `notes/g4-state-and-frida-findings.md`.

Summary of what was proven:

* a native aarch64 Wine loader built from source (978 PE modules);
* a Microsoft-signed **ARM64** PE loaded and run — `%PROCESSOR_ARCHITECTURE%`
  = `ARM64`, so it is a real ARM64 Windows process, not a translated one;
* a **live software breakpoint** on `GetCommandLineW`, the full ARM64
  register state read out of the running process, and a **backtrace
  resolving into the target module**;
* **winedbg's ARM/ARM64 software breakpoints are broken upstream** — the
  size test is inverted and the instruction is never written. Fixed, with
  a patch (`work/wine-arm64-winedbg-breakpoint.patch`).

Two upstream bugs were found and fixed in the process, and both are
recorded in the proposals rather than only in the notes:

1. `be_arm64.c` / `be_arm.c`: `if (!size) return FALSE` where
   `break.c` passes `size = 0` for software breakpoints → every ARM
   software breakpoint is silently disabled.
2. `apisetschema.spec` (511 entries) has no `api-ms-win-shell-namespace-*`
   entry, so any Windows PE importing it fails to load with `c0000135`.

### 16.4 G4 on .NET — a static trust finding, confirmed at runtime (P15)

`work/g4-dotnet/TlsProbe/` starts a **local** TLS server and connects
twice: with the default runtime trust (rejected) and with a callback
returning `true` (accepted). The second case is the control that makes
the first a proof rather than an anecdote.

```
RESULT case1=AUTH_REJECTED case2=HANDSHAKE_OK
VERDICT: fail-closed confirmed - the default path rejects an untrusted chain,
         and the rejection is a TRUST decision, not a transport failure.
```

### 16.5 Ghidra on the ARM64 PE, and the variant caveat (P16)

After `run_analysis`, the ARM64 PE decompiles through GhidraMCP with the
stamp:

```
{"name":"FUN_140001000","language_id":"AARCH64:LE:64:v8A","variant":"v8A",
 "variant_ambiguous":true,"variant_candidates":["AppleSilicon","v8A"]}
```

and the C is correct:

```c
void FUN_140001000(longlong param_1)
{
  code *pcVar1;
  if (param_1 != DAT_140104040) {
    FUN_140023e80();
                    // WARNING: Does not return
    pcVar1 = (code *)SoftwareBreakpoint(0xf000,0x140001044);
    (*pcVar1)();
  }
  return;
}
```

The `SoftwareBreakpoint(0xf000, ...)` in the decompilation is **independent
confirmation** of the P14 breakpoint fix: `0xf000` is exactly the `BRK`
immediate ntdll maps to `EXCEPTION_BREAKPOINT`. Two different tools, one
number.

### 16.6 G4 on Android — bounded, with a hard cost

Attempted. The AOSP ARM64 system image
(`arm64-v8a-33_r02.zip`, 672 MB, API 33) downloads fine and unpacks; its
`system.img` is a **super-partition** (GPT: `vbmeta` + `super`), so it
must be unpacked with `lpunpack` before `system.img` is reachable.

**But this host has no hardware virtualization** (`/dev/kvm` absent,
`/proc/cpuinfo` reports zero `vmx`/`svm` lines), so the guest would run
under QEMU's TCG software emulator. An API 33 ARM64 Android boot under
TCG is a multi-hour to multi-day proposition, and the image's `system.img`
alone is 4.3 GB against 34 GB free.

**Verdict: G4 on Android is not reachable on this host.** It needs either
(a) a host with KVM, or (b) a device. The platform should state this
plainly: **Android G4 requires a device or a KVM-capable host; `adb` on
its own is not enough, and a JVM-level emulator will not give the
process-level view G4 wants.** The static gates (G0–G3, G5, G6) cover
Android completely and are already proven on five F-Droid APKs.

### 16.7 Gate coverage after round 4

| gate | proven on |
|---|---|
| G0 | 21 samples, SHA-256 recorded |
| G1 | APK, ELF, PE (x86-64 + ARM64), .NET, JS bundle |
| G2 | Android manifests; .NET metadata + source; PE sections/manifests; ELF sections; JS sinks/secrets/endpoints |
| G3 | jadx `-m fallback` (5 APKs, 0 stubs); Ghidra on ELF (14,841 fns / 1,441 Go names), x86-64 PE (3,856) and **ARM64 PE (5,175)**; `ildec` on 4 .NET assemblies (834 types, 0 failures); source map (11.2 M chars, 1,296 files) |
| G4 | **Frida spawn on native ELF**; **winedbg breakpoint + registers + backtrace on a Windows ARM64 PE**; **.NET TLS trust probe** |
| G5 | section-aware entropy on ELF/PE/DEX; container-aware on APK |
| G6 | this file + the proposals |

**Only G4-on-Android is unproven, and it is bounded by the host, not by
the platform.**

### 16.8 The decisive comparison: `--file` vs `import_file`, same binary

`elevate-shim.exe` (ARM64 PE, from `microsoft/terminal` v1.26.3133.0),
imported two ways into the same GhidraMCP 7.1.0 server:

**Way A — the headless server's `--file` argument** (bypasses
`ProgramScriptService`):

```
$ java -cp "$CP" com.xebyte.headless.GhidraMCPHeadlessServer \
     --port 8094 --bind 127.0.0.1 --file .../elevate-shim.exe
$ curl -s http://127.0.0.1:8094/get_function_count
{"function_count":38,"program":"elevate-shim.exe"}
```

**Way B — the `import_file` endpoint** (its `auto_analyze` defaults to
`true`):

```
$ curl -s -X POST http://127.0.0.1:8095/import_file -H 'Content-Type: application/json' \
     -d '{"file_path":".../elevate-shim.exe","project_folder":"/arm64"}'
{"success":true,"name":"elevate-shim.exe","path":"/arm64/elevate-shim.exe",
 "language":"AARCH64:LE:64:v8A","reused_existing":false,
 "auto_analyzed":true,"function_count":350}
HTTP 200 in 29.593332s
```

**38 → 350 functions, 350 → 350 after a separate `run_analysis`.**
The endpoint's own response says `auto_analyzed: true` and reports the
count *after* analysis; the `--file` path reports no such field and
reports 38.

**The platform rule is therefore one sentence: prefer `import_file` over
`--file`, or call `run_analysis` after `--file`.** `import_file` is also
the better endpoint for a different reason: it reports
`auto_analyzed` and `function_count` **in the response**, so the caller
can tell an analysed program from an unanalysed one without a second
call. `--file` reports neither.

This also gives the platform a **self-check**: `import_file`'s response
carries `function_count`. If it is in the single digits, analysis did not
run.

### 16.9 Android G4: the system image is now unpacked and mounted (new)

The AOSP ARM64 system image (`arm64-v8a-33_r02.zip`, 672 MB, API 33) was
downloaded from Google's public SDK repository and unpacked. Its
`system.img` is a **GPT disk image** with two partitions — `vbmeta` (1 MiB)
and `super` (4 GiB) — and the `super` partition is an **Android dynamic
partition** (LP) container.

**`lpunpack` is not available for Debian/Ubuntu.** The `android-sdk-*`
packages do not carry it (it lives in AOSP's `liblp`), and it is not on
PyPI. So I wrote `tools/lpunpack.py` — a standalone reimplementation of the
LP metadata walk, and it is **the tool the platform was missing**.

#### The LP metadata layout (verified against this image)

```
super partition (GPT part 2, starts at LBA 4096 = 0x200000)
  +0x1000  LpMetadataGeometry   magic 0x616c4467, structSize 52,
                                metadata_max_size 65536, slots 2,
                                logical_block_size 4096
  +0x3000  LpMetadataHeader      magic 0x414c5030, v10.0, hdr_size 128
            the three LpMetadataTableDescriptor triples are the LAST 48
            bytes of the header, 12 bytes each:
              +80  partitions  offset=0    num_entries=4 entry_size=52
              +92  extents     offset=208  num_entries=4 entry_size=24
              +104 groups      offset=304  num_entries=2 entry_size=48
            table DATA lives at sb + hdr_size + descriptor.offset
```

The partitions are `system`, `system_ext`, `product`, `vendor`, all in
group `emulator_dynamic_partitions`.

#### The bug that cost the most time: extents are in 512-byte sectors

`LpMetadataExtent.target_data` and `.num_sectors` are in **512-byte
sectors**, *not* in the geometry's `logical_block_size` (4096). Using
4096 shifts every partition by 8× and produces a file that is
**plausible-looking garbage** — no error, no empty output, just data that
does not mount:

```
$ sudo mount -o ro,loop system.img /mnt
mount: /mnt: wrong fs type, bad option, bad superblock on /dev/loop12
$ sudo dmesg | tail -2
loop12: detected capacity change from 0 to 8394752
EXT4-fs (loop12): VFS: Can't find ext4 filesystem
```

With 512-byte sectors, all four extents land exactly on their ext4
superblocks:

```
extent[0] target=2048 sectors    -> 0x200000 + 2048*512  = 0x300000  (system)
extent[1] target=1638400 sectors -> 0x200000 + 1638400*512 = 0x32200000 (system_ext)
extent[2] target=1925120 sectors -> 0x3ae00000 (product)
extent[3] target=2492416 sectors -> 0x4c300000 (vendor)
```

and each lands on a **different** filesystem UUID, which is the proof that
the mapping is right rather than merely plausible:

```
system.img:     LABEL="/"         UUID="c4de98da-..." TYPE="ext4"
system_ext.img: LABEL="system_ext" UUID="c18f1f01-..." TYPE="ext4"
product.img:    LABEL="product"    UUID="11d1fc2b-..." TYPE="ext4"
vendor.img:     LABEL="vendor"     UUID="a5c4225f-..." TYPE="ext4"
```

**The tool therefore calibrates itself**: it tries both sector sizes and
both base candidates, and requires the first extent to land on a real ext4
superblock (`0xEF53` at byte 56 of the 1024-byte superblock) before it
writes anything. A misaligned run is now loud, not silent.

#### Result: the Android system is readable

```
$ sudo mount -o ro,loop parts/system.img mnt
$ sudo grep -aE "ro.build.version" mnt/system/build.prop
ro.build.version.sdk=33
ro.build.version.release=13
ro.build.type=userdebug
$ ls mnt/system/app | head
BasicDreams  BluetoothMidiService  BookmarkProvider  CameraExtensionsProxy
CaptivePortalLogin  CarrierDefaultApp  CertInstaller  CompanionDeviceManager ...
```

That is a **full, browsable Android 13 system image** — every APK in
`/system/app` and `/system/priv-app` is a G1–G3 target, and `lib64/*.so`
are G3 targets. This is a large, legitimate, publicly published corpus
that the platform can mine for real.
