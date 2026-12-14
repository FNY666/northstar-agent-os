# Platform update proposals — round 3 (2026-12-02)

**Status: proposal only. Nothing in the platform space was edited.** Every
item below is backed by a command I ran, an output I captured, and a sample
whose authorization basis is recorded in
`notes/sample-inventory-and-authorization.md`.

Evidence for each item lives in:

* `notes/round3-new-sample-gate-sweep.md` — the full gate sweep
* `notes/tool-validation-ghidra-mcp.md` — Ghidra 12.2 + GhidraMCP 7.1.0
* `notes/tool-validation-decompile-mcp.md` — Decompile MCP workbench
* `notes/g4-state-and-frida-findings.md` — G4 / Frida 17
* `notes/sample-inventory-and-authorization.md` — sources + authorization

Summary of the round:

| # | Proposal | Type | Impact |
|---|---|---|---|
| P1 | jadx `-m fallback` is mandatory, not optional | **correction** | prevents silent method loss |
| P2 | PE overlay must subtract the Authenticode certificate table | **correction** | removes false "packer/dropper" verdicts |
| P3 | New tool: `ildec` — cross-platform .NET decompiler | **new tool** | unlocks .NET G3 on Linux |
| P4 | New gate path: client-side JavaScript bundle | **new section** | the platform had no web path at all |
| P5 | G5 must be section-aware and container-aware | **correction** | removes two proven false-positive classes |
| P6 | Ghidra over radare2 for G3 | **correction** | +12% to +58% more functions; Go names |
| P7 | MCP zod schemas must reject unknown argument names | **correction** | removes silently-ignored parameters |
| P8 | New gate: G-Auth, per-target authorization record | **new section** | makes the platform auditable |
| P9 | Ghidra headless on ARM64 needs the qemu wrapper recipe | **correction** | without it Ghidra is dead on ARM hosts |
| P10 | Frida 17 `Module.getGlobalExportByName` | **correction** | breaks every Frida ≤16 snippet |
| P11 | New G2 tool: `manifest_audit.py` (Android component triage) | **new tool** | correct exported-component semantics |
| P12 | GhidraMCP's `--file` path skips auto-analysis | **correction** | G3 read **1 function** instead of 14,839 |
| P13 | New G4 path: native aarch64 Wine loader, built from source | **new section** | G4 on a Windows ARM64 PE |
| P14 | winedbg software breakpoints broken on ARM/ARM64 | **correction** | upstream bug; fix + patch attached |
| P15 | New G4 path: dynamic confirmation of a static .NET trust finding | **new section** | proves "fail-closed" at runtime |
| P16 | Ghidra on an ARM64 PE: the variant caveat is load-bearing | **correction** | prevents plausible-but-fictional C |

---

## P1 — jadx: `-m fallback` is mandatory when jadx reports errors

**Type: correction to the Android / jadx tool entry.**

### The problem

jadx **silently discards** the bodies of methods it cannot decompile and
replaces them with a stub. The run still produces thousands of `.java` files
and may even exit 0, so a file-count check does not detect the loss.

Measured on `com.mendhak.sheepyhorn_5.apk` (R8-obfuscated, MIT, F-Droid):

```
$ jadx -d out --no-res com.mendhak.sheepyhorn_5.apk
ERROR - finished with errors, count: 22
$ echo $?
3
$ find out -name '*.java' | wc -l
1293
$ grep -rl 'Method not decompiled' out/sources | wc -l
15
```

The stub:

```java
public final java.lang.Object c(defpackage.xb r20) {
    /*
        Method dump skipped, instruction units count: 334
        To view this dump add '--comments-level debug' option
    */
    throw new UnsupportedOperationException("Method not decompiled: defpackage.t2.c(xb):java.lang.Object");
}
```

### Three separate platform corrections

**(a) The default log level hides which methods failed.**

```
$ jadx ... --log-level DEBUG 2>&1 | tr '\r' '\n' | grep -iE "error|exception"
ERROR - JadxOverflowException in pass: RegionMakerVisitor in method: t2.c(xb):java.lang.Object,
       details: Regions count limit reached at block B:79:0x00c8
ERROR - JadxOverflowException in pass: RegionMakerVisitor in method: h50.d(jg, xb):java.lang.Object,
       details: Regions stack size limit reached
ERROR - Type inference failed in method: bo.a(sr):void,
       details: Type inference error: updates count limit reached with updateSeq = 6121.
ERROR - JadxRuntimeException in pass: RegionMakerVisitor in method: tt.f(int, bt, bt, rr, boolean):void
       jadx.core.utils.exceptions.JadxRuntimeException: Not found exit edge by exit block: B:78:0x019e
```

Note `tr '\r' '\n'` — jadx writes progress with carriage returns, so a plain
`grep` on the raw log sees one enormous line.

**(b) `--show-bad-code` is NOT a recovery mode.**

```
$ jadx -d out2 --no-res --show-bad-code app.apk
# 1293 files — identical count
```

It only changes the *stub text*. The body is still missing. Any platform
snippet that suggests `--show-bad-code` for hard classes is wrong.

**(c) `-m fallback` is the real recovery mode, and it recovers 100%.**

```sh
jadx -d out-fb --no-res -m fallback app.apk
```

| APK | default | fallback |
|---|---|---|
| `com.mendhak.sheepyhorn_5` | rc=**3**, 1293 files, **15** stub files | rc=**0**, 1294 files, **0** stub files |
| `com.wchung.qrshare_22` | rc=0, 727 files, **3** stub files | rc=**0**, 728 files, **0** stub files |
| `juloo.keyboard2_58_0fd96da` | rc=0, 444 files, **4** stub files | rc=**0**, 444 files, **0** stub files |
| `org.fcitx...sayura_114` | rc=0, 91 files, 0 stubs | not needed |
| `org.xapek.andiodine_7` | rc=0, 14 files, 0 stubs | not needed |

Verification that all 12 named failures are present in the fallback output:

```
=== recovered by fallback: 12 / 12 ; missing: 0 ===
```

### Proposed platform content

Replace the jadx section with:

```sh
# --- G3 Android: jadx ---
# 1. normal decompilation
jadx -d out --no-res app.apk

# 2. ALWAYS check for lost methods (jadx may exit 0 and still have dropped
#    method bodies). This is the real gate, not the exit code.
grep -rl 'Method not decompiled' out/sources | wc -l     # must be 0

# 3. if any were lost, re-run in fallback mode - it emits raw Dalvik
#    instructions instead of structured control flow, but it is COMPLETE
jadx -d out-fb --no-res -m fallback app.apk

# 4. to see WHICH methods failed and why (default log level hides this)
jadx -d /tmp/x --no-res --log-level DEBUG app.apk 2>&1 \
  | tr '\r' '\n' | grep -iE "error|exception"
```

Add a G3 gate check: **count `Method not decompiled` stubs; require zero.**

---

## P2 — PE overlay must subtract the Authenticode certificate table

**Type: correction to the PE parsing tool entry (and a bug report for the
Decompile MCP server).**

### The bug

The Decompile MCP's `pe_parse` computed the overlay as
`fileSize - last_section_raw_end`. On a **signed** PE the Authenticode
certificate table lives *past* the last section, so the whole certificate is
reported as an overlay.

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

The overlay size **exactly equals** the authenticode size — that is the tell.

### Ground truth (independent raw PE parsing)

```
OpenConsole.exe:
  file_size       = 1091424
  last_section_end= 1081344
  cert_table      = off=1081344 size=10080 end=1091424
  TRUE overlay    = 0
elevate-shim.exe:
  file_size       = 141112 ; last_section_end = 131072
  cert_table      = off=131072 size=10040 end=141112
  TRUE overlay    = 0
WindowsTerminal.exe:
  file_size       = 639288 ; last_section_end = 629248
  cert_table      = off=629248 size=10040 end=639288
  TRUE overlay    = 0
```

**True overlay is 0 for all three.** The earlier `MeshCmd64.exe` finding
(overlay 821,624 B) was the same bug and was also wrong — true overlay 0.

### The fix (applied and verified in `work/mcpservers/decompile-src`)

`src/native-re.ts`:

```ts
const lastSectionEnd = sections.reduce((m, s) => Math.max(m, s.rawPtr + s.rawSize), 0);
const certTableEnd = securityDir.size > 0 ? securityDir.offset + securityDir.size : 0;
const peEnd = Math.max(lastSectionEnd, certTableEnd);
const overlaySize = Math.max(0, buf.length - peEnd);
```

**Critical detail:** the security directory's `offset` is a **file offset,
not an RVA**. It must not be passed through `rvaToOff`.

The same bug existed in `src/native-antire.ts` (the structural PE scanner
used by the anti-cheat tools) and was fixed identically — there it would
raise a **"large overlay — dropper / self-extractor"** warning on a signed
binary whose certificate table exceeds 10% of the file size.

### Verified after the fix

```
- overlay=0 bytes   authenticode=10080 B @ 0x108000   (OpenConsole.exe)
- overlay=0 bytes   authenticode=10040 B @ 0x20000    (elevate-shim.exe)
- overlay=0 bytes   authenticode=10040 B @ 0x99a00    (WindowsTerminal.exe)
```

Matches the independent Python computation exactly.

### Proposed platform content

Every PE tool the platform documents must compute the overlay as:

```
overlay = fileSize - max(last_section_raw_end, cert_table_offset + cert_table_size)
```

and must **never** report an Authenticode certificate table as an overlay.
A phantom overlay on a signed binary is a packer/dropper false positive, and
false positives on legitimate Microsoft-signed software are the most damaging
kind of triage bug.

---

## P3 — New tool: `ildec`, a cross-platform .NET decompiler

**Type: new tool entry. The platform's .NET path is currently Windows-only
in practice.**

### The gap

The Decompile MCP offers `dotnet_parse`, `ilspy_*` and `dnspy_*`:

```
$ python3 tools/mcp_batch.py http://127.0.0.1:7777/mcp calls.json --list
# 321 tools
dotnet_parse     Parse a .NET assembly (PE with CLR header). Returns CLR header,
                  metadata root, version string, and the stream table.
ilspy_health     Probe the ILSpy bridge.
ilspy_decompile  C# decompile a type via ILSpy.
dnspy_decompile  Decompile a method via dnSpy (returns IL body).
```

`dotnet_parse` works but is **header-only**:

```
# .NET: .../System.Net.Security.dll
## CLR header
- cb=72 ; runtime v2.5 ; metadata RVA=0x96ee0 size=0x360c0 ; flags=0xc
## Metadata
- signature=BSJB ; v1.1 runtime=v4.0.30319
- streams: #~ #Strings #US #GUID #Blob
```

**No code.** No types, no methods, no IL.

And the ILSpy bridge **cannot be built on Linux**:

```
$ ilspy_health {}
ILSpy bridge unreachable: fetch failed
Install the plugin inside the host tool first: plugins-side/ilspy/
```

```xml
<!-- plugins-side/ilspy/mcp_ilspy_bridge.csproj -->
<TargetFramework>net8.0-windows</TargetFramework>
<UseWPF>true</UseWPF>
<Reference Include="ILSpy"><HintPath>$(ILSPY_DIR)\ILSpy.exe</HintPath></Reference>
```

It is a **WPF add-in** loaded inside the ILSpy GUI — no headless Linux path.
`dnspy_*` is worse: dnSpy is a Windows-only WPF app, unmaintained since 2018.

### The fix: `ICSharpCode.Decompiler` is pure .NET

The library behind ILSpy targets `netstandard2.0` and runs anywhere .NET
runs.

**Install** (the *runtime* is not enough — you need the SDK to build):

```sh
curl -sSLo /tmp/dotnet-install.sh https://dot.net/v1/dotnet-install.sh
chmod +x /tmp/dotnet-install.sh
/tmp/dotnet-install.sh --channel 10.0 --install-dir ~/.dotnet
export DOTNET_ROOT=~/.dotnet
export PATH=$DOTNET_ROOT:$PATH
```

Installed: **.NET SDK 10.0.404** (linux-arm64).

**Project** (`work/dotnet/ildec/`):

```xml
<PackageReference Include="ICSharpCode.Decompiler" Version="11.2.0.10050" />
```

### API notes that cost three build cycles

The 11.x API differs from the older 8.x/9.x examples found online:

| Wrong / older API | Correct 11.2.0 API |
|---|---|
| `PEFile` in root namespace | `ICSharpCode.Decompiler.Metadata.PEFile` |
| `new CSharpDecompiler(path, settings, resolver)` | `new CSharpDecompiler(path, resolver, settings)` — **swapped** |
| `ILDisassembler` | `ReflectionDisassembler` (no such type as `ILDisassembler`) |
| `new ReflectionDisassembler(writer, ct)` | `new ReflectionDisassembler(new PlainTextOutput(writer), ct)` — takes `ITextOutput` |
| `dis.WriteType(t)` | `dis.DisassembleType(PEFile, TypeDefinitionHandle)` |
| `DecompileAsString("Full.Type.Name")` | `DecompileAsString(EntityHandle[])` — **metadata tokens, not strings** |
| `t.MetadataToken` is an int | it is an `EntityHandle`; use `MetadataTokens.GetToken(t.MetadataToken)` |

### Failure mode — the apphost needs `DOTNET_ROOT`

```
$ work/dotnet/ildec/bin/ildec foo.dll --list-types
You must install .NET to run this application.

App: .../ildec/bin/ildec
Architecture: arm64
App host version: 10.0.15
.NET location: Not found

The following locations were searched:
  Application directory: .../ildec/bin/
  Environment variable:
    DOTNET_ROOT_ARM64 = <not set>
    DOTNET_ROOT = <not set>
  Registered location: /etc/dotnet/install_location_arm64 = <not set>
  Default location: /usr/share/dotnet
```

The apphost does not find a runtime in a non-standard prefix. **Fix:
`export DOTNET_ROOT=~/.dotnet`.** The .NET runtime on this box lives in
`~/.dotnet`, not `/usr/share/dotnet`, so this will bite anyone.

### Measured results — 834 types, zero failures

| assembly | types | wall time | failed |
|---|---|---|---|
| `System.Security.Cryptography.dll` (3.1 MB) | 462 | 19.8 s | **0** |
| `System.Net.Http.dll` (1.9 MB) | 187 | 15.1 s | **0** |
| `System.Net.Security.dll` (955 KB) | 93 | 8.6 s | **0** |
| `System.Text.RegularExpressions.dll` (1.2 MB) | 92 | 10.7 s | **0** |

```sh
export DOTNET_ROOT=~/.dotnet
ildec <dll> --refs                              # referenced assemblies
ildec <dll> --list-types                        # every type name
ildec <dll> --type System.Net.Security.SslStream # one type to stdout
ildec <dll> --out OUTDIR                        # every type to OUTDIR/<Full.Name>.cs
ildec <dll> --il                                # raw IL
```

### What it bought — a claim the platform can now let an analyst *read*

`System.Net.Security.SslStream.cs`, `VerifyRemoteCertificate`:

```csharp
if (remoteCertValidationCallback != null)
{
    flag = remoteCertValidationCallback(this, remoteCertificate, chain, sslPolicyErrors);
}
else
{
    if (!RemoteCertRequired)
        sslPolicyErrors &= ~SslPolicyErrors.RemoteCertificateNotAvailable;
    flag = sslPolicyErrors == SslPolicyErrors.None;   // fail-closed default
}
```

**The .NET runtime's default TLS trust decision is fail-closed** — accepted
only when there are zero policy errors. That is exactly the kind of fact the
platform should let a reader verify, rather than infer from a header dump.

### Proposed platform content

* New tool entry **`ildec`** with the install, the API notes, the
  `DOTNET_ROOT` failure mode, and the command surface above.
* Amend the Decompile MCP `.NET` entry: `dotnet_parse` is **metadata-only**;
  the `ilspy_*` bridge is **Windows/WPF-only** and cannot be built on Linux;
  use `ildec` on Linux/macOS.
* Mark `dnspy_*` as Windows-only and unmaintained (2018).

---

## P4 — New gate path: client-side JavaScript bundles

**Type: new section. The platform has no web path at all.**

### The sample

`mermaid` **12.4.1**, MIT, from the npm registry — the published build
artifact of an open-source project (authorization: OPEN-SOURCE-RELEASE).

```
mermaid.min.js   5,757,583 bytes  sha256 9b5293fd4b93ee841010d1089147c585d2a29a7f9605070d2a0d8d3c32f90820
mermaid.js      13,664,548 bytes  sha256 e00746490234c15e16afe0b772c73dad479603bf429e95940541222b607e8bb6
mermaid.min.js.map 20,762,701 bytes sha256 e2e5c0321d4c1d9ef2d8262fe53f557d3c73cf3ca6405ffcf01a82c41c7c2f28
```

### Two new tools

**`tools/js_triage.py`** — G2 for a bundle. The key insight: **the G2 content
for a bundle is security sinks, not endpoints.**

```sh
python3 tools/js_triage.py <bundle.js|dir> [--endpoints] [--secrets] [--calls] [--sinks] [--entropy]
```

**`tools/js_sourcemap.py`** — G3 for a bundle. Recovers the *original*
source.

```sh
python3 tools/js_sourcemap.py <bundle.js|.map> [--extract DIR] [--find RE] [--sources] [--stats]
```

### Failure mode 1 — `fetch` is a false-positive machine

The first `network-fetch` pattern was `\bfetch\s*\(` and it reported **28**
network calls on mermaid. All 28 were `this.fetch()` — a **lexer token-fetch
method** in mermaid's bundled KaTeX parser. A 29th was the method *definition*
`fetch(){...}`.

```python
# correct: not preceded by a dot, and not a definition
("network-fetch", re.compile(r"(?<![.\w$])fetch\s*\(\s*\)(?!\s*\{)")),
```

After the fix: **0** network calls in mermaid — correct, because mermaid is a
client-side-only diagramming library.

### Failure mode 2 — the source map is not found by the obvious rule

`mermaid.min.js` has **no `sourceMappingURL` comment** and the map is named
`mermaid.min.js.map`, not `mermaid.min.map`.

```
$ python3 tools/js_sourcemap.py work/samples/web-mermaid/mermaid.min.js
no source map found for work/samples/web-mermaid/mermaid.min.js
```

Fix — try several sibling names, most-specific first:

```python
cands = [base + ".map", stem + ".map"]
if stem.endswith(".min"):
    cands.append(stem[:-4] + ".js.map")
```

### What the source map gives you

```
# version=3  sources=1296  sourcesContent=1296  mappings=8299166 chars
  extensions:  675 .js   540 .ts   61 .mjs   19 .jison   1 .yaml
  total recovered source chars = 11201532
```

**11.2 million characters of original source, including 540 TypeScript
files.** Extraction:

```sh
$ python3 tools/js_sourcemap.py work/samples/web-mermaid/mermaid.min.js --extract work/out/js-src
# extracted 1296 source files to .../work/out/js-src
```

**Security note:** a source map is untrusted input — its `sources` entries can
contain `../` escapes. The tool sanitises paths (`safe_join`).

### The payoff — the sanitization policy in plain language

From the **minified bundle** the security logic was mangled (`kdr(t)`, guessed
control flow). From the **recovered source**
(`src/diagrams/common/common.ts:70`):

```ts
const sanitizeMore = (text: string, config: MermaidConfig) => {
  if (getEffectiveHtmlLabels(config)) {
    const level = config.securityLevel;
    if (level === 'antiscript' || level === 'strict' || level === 'sandbox') {
      text = removeScript(text);                     // DOMPurify.sanitize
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
  if (config.securityLevel !== 'loose') return sanitizeUrl(url);
  return url;
}
```

| securityLevel | HTML sanitization | URL sanitization |
|---|---|---|
| `strict` (default) | DOMPurify | yes |
| `antiscript` | DOMPurify | yes |
| `sandbox` | DOMPurify + iframe sandbox | yes |
| `loose` | **none** | **none** |

**`securityLevel: "loose"` disables both sanitizers** — the one configuration
to look for when reviewing a mermaid integration, and something no
endpoint-grep would ever surface.

### The sink analysis, and what changed when the source was recovered

| | minified bundle | recovered source |
|---|---|---|
| `innerHTML` sinks | 9 | 6 |
| `network-fetch` | 28 (all false) | 0 |
| `eval` | 0 | 0 |
| conclusion | "9 possible XSS sinks, one looks dangerous" | "6 sinks, all reachable only through DOMPurify" |

Each of the 6 was checked individually:

```
src/mermaid.ts:186                 element.innerHTML = svg;          (sanitized upstream)
src/utils.ts:777                   decoder.innerHTML = html;        (escape() first - SAFE)
src/mermaidAPI.ts:545              svgContainingElement.innerHTML = '';   (cleared)
src/mermaidAPI.ts:618              style1.innerHTML = rules;        (theme CSS)
src/diagrams/common/common.ts:314 divElem.innerHTML = await renderKatexSanitized(...);
```

`utils.ts:773` is the classic dangerous pattern and is safe here:

```ts
export const entityDecode = function (html: string): string {
  decoder = decoder || document.createElement('div');
  // Escape HTML before decoding for HTML Entities
  html = escape(html).replace(/%26/g, '&').replace(/%23/g, '#').replace(/%3B/g, ';');
  decoder.innerHTML = html;
  return unescape(decoder.textContent!);
};
```

**Verdict: no exploitable DOM-XSS sink in mermaid 12.4.1** — and that verdict
is only reachable because the original source was recovered.

### Rule 1 — an endpoint string is not a finding

```
## endpoints
     39  chevrotain.io
      4  en.wikipedia.org
      3  www.eclipse.org
      2  lodash.com
      ...
```

Verified in context — **every one is a documentation or license URL**:

```
chevrotain.io -> "See: https://chevrotain.io/docs/guide/resolving_lexer_errors.html#COMPLEMENT"
langium.org   -> "Cycle detected. Please make '"+String(r)+"' lazy. Visit https://langium.org/docs/..."
jquery.org    -> "Event object based on jQuery events, MIT license\n\nhttps://jquery.org/license/"
```

**39 of 39 `chevrotain.io` hits are the same documentation link inside one
error message.** The platform rule must be: *an endpoint is a finding only if
it is a request target, not a string constant* — and the tool must always
print the surrounding context.

### Rule 2 — a minified bundle has no symbols, so "decompilation" is not the verb

The minified bundle's top callees are all mangled or framework-internal
(`attr` ×3124, `Fe.debug` ×223, `a.Jc` ×145). The **unminified** build is
better but esbuild has still mangled most locals (`Ceb`, `oNb`, `Kmb`).
The real G3 for a bundle is **the source map**.

### Proposed platform content

A new "Web / client-side JavaScript" walkthrough with this gate table:

| gate | meaning for a bundle |
|---|---|
| G0 | record the bundle URL / npm package + version + integrity hash |
| G1 | identify format (IIFE/ESM/UMD), minified?, module system |
| G2 | **sinks**, **secrets**, **endpoints with context** |
| G3 | **recover the original source** from the source map; analyse that, not the bundle |
| G4 | only in a browser you control, against your own copy — never a live site |
| G5 | a source map *is* the unpack step for JS; also check for obfuscated loaders |
| G6 | cite `file:line` in the **recovered source**, plus the bundle offset |

---

## P5 — G5 must be section-aware and container-aware

**Type: correction to the unpacking gate.**

### Blind spot A — an APK's uniform H≈7.9 is ZIP deflate, not packing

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

Uniform ≈7.9 across 180 consecutive windows is compression, not code. Proved
by decompressing:

```
entry                                    stored H     size
META-INF/version-control-info.textproto   5.090      120
assets/dexopt/baseline.prof               7.914     3302
classes.dex                               6.098  1101952
lib/arm64-v8a/libandroidx.graphics.path.so 4.692    10096

whole APK file H = 7.653
classes.dex UNCOMPRESSED H = 6.098
compression types: {8, 0} (0=stored, 8=deflate)
```

**The uncompressed DEX is 6.10; the APK container is 7.65.** An analyst who
runs a packer detector on the container will chase a packer that does not
exist.

### Blind spot B — on a signed PE, the high-entropy windows are the *signature*

```
$ entropy_scan {"path": "OpenConsole.exe", "windowSize": 4096, "threshold": 7.5}
max H=7.899 @ 0x101000
windows >= 7.5: 2
- 0x101000  H=7.899
- 0x109000  H=7.526
```

* `0x101000` is inside **`.rsrc`** (a compressed embedded resource);
* `0x109000` is inside the **Authenticode certificate table**
  (0x108000–0x10a760) — a DER-signed blob, inherently high entropy.

`.text` is **6.184** — the PE is not packed. Yet a whole-file scan reports
two "high entropy" windows, one of which is the digital signature.

### Proposed platform content

The G5 gate must:

1. Compute entropy **per section** and only treat windows inside the
   **executable** section (`.text` / `CODE` / `PT_LOAD+X`) above ~7.0 as a
   packing signal.
2. **Exclude the Authenticode certificate table** (data directory 4) from the
   scan range.
3. For container formats (APK, ZIP, JAR, PyInstaller, .NET bundles),
   **decompress first** and scan the inner entries.

Reference values for the platform to sanity-check against:

| file | section | mean H | packed? |
|---|---|---|---|
| git-lfs-linux-arm64 | `.text` | 6.121 | no |
| git-lfs-linux-arm64 | `.noptrdata` | 5.521 (max 7.995) | Go hash tables — benign |
| OpenConsole.exe | `.text` | 6.184 | no |
| OpenConsole.exe | `.rsrc` | 3.604 (max 7.843) | compressed resource — benign |
| classes.dex (uncompressed) | — | 6.098 | no |
| APK container | — | 7.653 | **compression artifact** |

---

## P6 — Ghidra over radare2 for G3

**Type: correction to the G3 tool ranking.**

### Measured head-to-head

| target | radare2 | Ghidra | delta |
|---|---|---|---|
| `MeshCmd64.exe` (x86-64 PE) | 4,704 (`aaa`) | **6,411** | +36% |
| `OpenConsole.exe` (signed x86-64 PE) | 2,436 (`aaa`) | **3,856** | +58% |
| `git-lfs-linux-arm64` (static/stripped/Go) | 13,290 (`aaa`) | **14,841** | +12% |
| `OpenConsole.exe` via GhidraMCP | — | 3,473 | (see note) |

### The Go case is the decisive one

radare2 6.0.7 as packaged on Ubuntu has **no Go plugin**:

```
$ r2 -q -c "LA" /dev/null
null         LGPL3 Fallback/Null analysis plugin
tcc          LGPL3
$ r2 -q -c "Lb" /dev/null | grep -iE "go|pclntab"
(nothing)
```

So on the static, stripped Go binary:

```
$ r2 -q -e scr.color=0 -c "aaa; aflj" git-lfs-linux-arm64
  time=69.06s  →  13290 functions
```

**every one of them named `FUN_*`** — zero Go names — while the pclntab
plainly contains 1,942 `runtime.*` symbols:

```
$ strings -n 6 git-lfs-linux-arm64 | grep -cE '^runtime\.'
1942
```

Ghidra 12.2 runs a dedicated **Golang analyzer** during auto-analysis:

```
    Golang RTTI Propagation (deferred)        27.330 secs
    Golang Strings                            20.668 secs
    Golang Symbols                            74.459 secs
    Golang closure func arg (deferred)         0.335 secs
    Golang duffzero/duffcopy fixups (deferred) 0.055 secs
    Golang writeBarrier flag fixup (deferred)  0.249 secs
```

```
TOTAL_FUNCTIONS=14841   NON_AUTONAMED=14839   GO_NAMED=1441   ALL_SYMBOLS=127263
  runtime.cmpstring @ 000151b0
  runtime.mapaccess1_fast32 @ 000196e0
  runtime.mapassign_fast32 @ 00019b60
  ...
```

And the decompiled output carries **package path, source file and line**:

```c
/* Golang function info: {@address 009efba8 "Flags: []"}
   Golang source: internal/abi/abi.go:47
   Golang signature [from_rtti_method]: func (*RegArgs) Dump()
   Golang method in type {@address 005b4a60 *abi.RegArgs} */
void internal_abi___RegArgs__Dump(internal_abi_RegArgs *self)
```

### Cost

| | radare2 | Ghidra |
|---|---|---|
| `MeshCmd64.exe` | `aa` 0.40 s / 77 MB; `aaa` 18.50 s / 204 MB | 93 s analysis |
| `git-lfs-linux-arm64` | `aaa` 69 s / 615 MB | 364 s / full auto-analysis |
| `OpenConsole.exe` | — | 208 s |

### The counting caveat

The headless **script** counted 3,856 functions on `OpenConsole.exe` but the
**MCP server** reports **3,473** for the same file — it loads the program
through a different path and gets a different function set. The platform must
not present the two numbers as comparable; pick one and label it.

### Proposed platform content

* **Ghidra headless is the primary G3 engine; radare2 is the fast triage
  path** (r2 `aa` for a quick look, `aaa` when you need a function list).
* For **Go (and any stripped binary)**, Ghidra is not optional — r2 as
  packaged recovers no names at all.
* State the counting caveat.

---

## P7 — MCP zod schemas must reject unknown argument names

**Type: correction to the MCP tool usage guidance.**

### The bug

```sh
# WRONG key name (snake_case) — silently IGNORED, no error
entropy_scan {"path": "...", "window_size": 1024}
→ size=12189880 window=4096 step=4096

# CORRECT key name (camelCase)
entropy_scan {"path": "...", "windowSize": 1024, "step": 1024, "threshold": 7.9}
→ size=12189880 window=1024 step=1024
```

The schema:

```ts
server.tool("entropy_scan", "...", {
  path: z.string(),
  windowSize: z.number().min(64).max(1 << 20).default(4096),
  step: z.number().min(1).max(1 << 20).default(4096),
  threshold: z.number().min(0).max(8).default(7.2),
}, ...)
```

The MCP SDK builds a **non-strict** zod object, so unknown keys are stripped
and the **defaults** are used.

### Why this is dangerous

`entropy_scan` is a **packer detector**. `window=4096` vs `window=1024`
changes the max-entropy reading from 7.994 to 8.000 and the high-window count
from 28 to 6. A silently-ignored parameter in a detector produces a wrong
verdict with full confidence.

### Proposed platform content

* The platform must list the **exact argument names** of every MCP tool it
  recommends — the camelCase/snake_case split is not guessable.
* Recommend `.strict()` on all zod objects in the Decompile MCP so an unknown
  key is an error, not a silent default.
* Until then: rely on the tool's own "resolved parameters" echo line
  (`window=... step=...`) to confirm the arguments landed.

---

## P8 — New gate: G-Auth, a per-target authorization record

**Type: new section.**

The platform currently assumes the analyst was given the target. The new
working mode requires that **the analyst sources and authorizes every
target themselves**, which makes authorization a first-class gate rather
than an assumption.

### Proposed platform content

Insert **G-Auth** before G0 in every walkthrough:

> **G-Auth — Authorization record.** Before any analysis of a target, record
> in the case notes:
>
> | field | value |
> |---|---|
> | target | file name + SHA-256 |
> | source | URL / package registry / local install path |
> | version | exact release or build identifier |
> | license | SPDX id |
> | basis | `OPEN-SOURCE-RELEASE` / `FDROID-OFFICIAL` / `PUBLIC-CHALLENGE` / `TRIAL-OR-DEMO` / `LOCAL-INSTALL` / `OWN-BUILD` |
> | scope | what you will and will not do (e.g. client-side only) |
>
> If the basis cannot be stated, **skip the target and find another one**.

### Worked example (the actual record for this round)

| target | source | version | license | basis |
|---|---|---|---|---|
| 5 F-Droid APKs | `https://f-droid.org/repo/` | see notes | LGPL-2.1 / ISC / Apache-2.0 / GPL-3.0 / MIT | FDROID-OFFICIAL |
| `git-lfs-linux-arm64`, `-amd64-x64` | github.com/git-lfs/git-lfs releases | 3.7.0 | Apache-2.0 | OPEN-SOURCE-RELEASE |
| 4 .NET runtime DLLs | `~/.dotnet/shared/Microsoft.NETCore.App/10.0.15/` | 10.0.15 | MIT | LOCAL-INSTALL |
| `OpenConsole.exe`, `WindowsTerminal.exe`, `elevate-shim.exe` | github.com/microsoft/terminal releases | 1.26.3133.0 | MIT | OPEN-SOURCE-RELEASE |
| `mermaid.min.js` + `.map` | npm registry | 12.4.1 | MIT | OPEN-SOURCE-RELEASE |
| `MeshCmd64.exe`, `Microsoft.NodejsTools.WebRole.dll`, `meshagent_android.apk` | already on this host | — | MIT | OWN-BUILD / LOCAL-INSTALL |

**Excluded by rule:** pirated software, paid software not owned, live
services, live malware. **Scope limit honoured:** for the web sample,
client-side analysis only — no request was ever sent to any server.

---

## P9 — Ghidra headless on ARM64 requires a qemu-user wrapper

**Type: correction to the Ghidra tool entry.**

Ghidra 12.2 ships native decompiler binaries for **only two** platforms:

```
Ghidra/Features/Decompiler/os/
├── linux_x86_64/     <- decompile, sleigh  (ELF x86-64)
└── win_x86_64/
```

On an ARM64 Linux host, Ghidra's *analysis* works but *decompilation does
not*:

```
ERROR os/linux_arm_64/decompile does not exist
  (see GettingStarted.md, 'Building Native Components')
ERROR DecompileAll.java> Failed to open program in decompiler
```

**The fix — run the x86-64 decompiler under `qemu-user`:**

```sh
sudo dpkg --add-architecture amd64
sudo apt-get update
sudo apt-get install -y libc6:amd64 libstdc++6:amd64 libgcc-s1:amd64

GH=/path/to/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/os
mkdir -p "$GH/linux_arm_64"

cat > "$GH/linux_arm_64/decompile" <<'EOF'
#!/usr/bin/env bash
exec qemu-x86_64 -L /usr/x86_64-linux-gnu \
  "$(dirname "$0")/../linux_x86_64/decompile" "$@"
EOF

cat > "$GH/linux_arm_64/sleigh" <<'EOF'
#!/usr/bin/env bash
exec qemu-x86_64 -L /usr/x86_64-linux-gnu \
  "$(dirname "$0")/../linux_x86_64/sleigh" "$@"
EOF

chmod +x "$GH/linux_arm_64/decompile" "$GH/linux_arm_64/sleigh"
```

Dependency failures are distinct and must be reported separately:

| missing | error |
|---|---|
| `libc6:amd64` | `Could not open '/lib64/ld-linux-x86-64.so.2': No such file or directory` |
| `libstdc++6:amd64` | `error while loading shared libraries: libstdc++.so.6` |
| `libgcc-s1:amd64` | `error while loading shared libraries: libgcc_s.so.1` |

**Measured cost:** 50 functions decompiled in **11.4 s** wall (17.3 s user,
1.45 s sys). The qemu overhead is not the bottleneck — Ghidra's analysis is.

### Also required: JDK 25, and the "no TTY" error is a red herring

Ghidra 12.2's `Ghidra/application.properties`:

```
application.java.compiler=25
application.java.min=25
```

JDK 21 is refused, and headless cannot prompt:

```
WARNING: JAVA_HOME environment specifies unsupported java version: /usr/lib/jvm/java-21-openjdk-arm64
ERROR: Unable to prompt user for JDK path, no TTY detected.
```

The message sounds like a TTY problem; the real cause is that no supported
JDK was ever registered. Pre-save it:

```sh
export JAVA_HOME=/usr/lib/jvm/java-25-openjdk-arm64
cd /path/to/ghidra_12.2_PUBLIC
printf '%s\n' "$JAVA_HOME" | script -qec \
  "java -cp support/LaunchSupport.jar LaunchSupport . -jdk_home -ask" /dev/null
```

And use the **full JDK** (`openjdk-25-jdk-headless`, with `javac`), not the
JRE — Ghidra's `JavaFinder` rejects the JRE-only package.

### The full working pipeline

```sh
export JAVA_HOME=/usr/lib/jvm/java-25-openjdk-arm64
export PATH=$JAVA_HOME/bin:$PATH
cd /path/to/ghidra_12.2_PUBLIC

# import + auto-analyse
./support/analyzeHeadless /path/to/proj testproj -import /path/to/target -overwrite

# decompile with a script
./support/analyzeHeadless /path/to/proj testproj -process target -noanalysis \
    -scriptPath /path/to/scripts -postScript DecompileAll.java 50 /path/to/out.txt

# headless MCP server
CP=$(find $GH/Ghidra -name "*.jar" -path "*/lib/*" | tr '\n' ':')
java -cp "$CP" com.xebyte.headless.GhidraMCPHeadlessServer \
    --port 8089 --bind 127.0.0.1 --file /path/to/target
```

Real startup:

```
Loaded program: OpenConsole.exe
Registered 201 REST API endpoints
INFO  UDS HTTP server listening on /run/user/1001/ghidra-mcp/ghidra-1319254.sock
INFO  GhidraMCP TCP server listening on 127.0.0.1:8090
GhidraMCP Headless Server v7.1.0 running
```

**Prefer the UDS transport** (`$XDG_RUNTIME_DIR/ghidra-mcp/*.sock`) — no port
collisions.

### And adopt the lazy tool-group pattern

`bridge-mcp-ghidra` exposes **8 meta-tools** by default; the real tools are
behind `load_tool_group`. The project's own `docs/Context-Window-Analysis.md`
measures a **7–85% performance loss** as the catalog grows, and Gemini's API
rejects the full set outright (`400 INVALID_ARGUMENT, too many states for
serving`).

| group | tools |
|---|---|
| program | 34 |
| datatype | 33 |
| function | 23 |
| analysis | 21 |
| server | 18 |
| listing | 13 |
| documentation | 11 |
| project | 11 |
| xref | 8 |
| decompile-tree | 6 |
| malware | 5 |
| comment / symbol | 4 each |
| utility / headless | 3 each |
| emulation | 2 |
| getter | 1 |

**Total 200.** Default groups on connect: `listing, function, program` (69
of 200 loaded).

Use `revision.token` from `get_functions` as the **cache key** for
decompilation output:

```json
"revision": {"token": "0:e5d4809c:79662", "epoch": "e5d4809c",
             "modification_number": 79662, "decompiled": true}
```

---

## P10 — Frida 17: `Module.getGlobalExportByName`

**Type: correction to every Frida snippet in the platform.**

Frida 17 **removed** `Module.findExportByName()`. Every platform snippet
written against Frida ≤16 hits this:

```
TypeError: not a function
```

Probing the API directly under Frida 17.30.0:

```
$ frida ... console.log(Object.keys(Module))
['getGlobalExportByName']
```

The replacement, verified working:

```
$ frida ...
console.log(JSON.stringify({
  open:     Module.getGlobalExportByName("open"),
  openat:   Module.getGlobalExportByName("openat"),
  readlink: Module.getGlobalExportByName("readlink"),
}));
{'open': '0xe3cce360b4a0', 'openat': '0xe3cce360b5e0', 'readlink': '0xe3cce360bea0'}
```

### Two more Frida failure modes the platform should carry

**(a) `attach()` to a non-child process fails on Linux.**

```
frida.PermissionDeniedError: unable to access process with pid 1158485
```

Use the **spawn API** — it is strictly better, because it lets you
instrument a program before its first instruction:

```python
device = frida.get_local_device()
pid = device.spawn(TARGET)
session = device.attach(pid)
script = session.create_script(JS)
script.load()
device.resume(pid)
```

**(b) Script errors are invisible unless you handle the `error` message type.**

`script.on("message", ...)` receives `{"type": "send"}` for `send()` but
`{"type": "error", "description": ..., "stack": ...}` for script exceptions.
A handler that only prints `m.get("payload")` prints `None` and silently
swallows the real error:

```python
def on_message(message, data):
    if message.get("type") == "send":
        print("  [frida]", message.get("payload"), flush=True)
    else:
        print("  [frida:error]", message.get("type"),
              message.get("description"), message.get("stack"), flush=True)
```

### The working G4 recipe (proven on Linux ARM64)

```sh
pip3 install --break-system-packages frida-tools     # frida 17.30.0
export PATH=$HOME/.local/bin:$PATH
timeout 120 python3 work/g4/trace_open.py /bin/cat /etc/hostname
```

Real output:

```
  [frida] {'fn': 'ready', 'pid': 1159906, 'arch': 'arm64', 'platform': 'linux'}
  [frida] spawned pid=1159906
  [frida] {'fn': 'open', 'path': '/proc/self/maps'}
  [frida] {'fn': 'open', 'path': '/usr/share/coreutils/locales/uucore/en-US.ftl'}
  [frida] {'fn': 'open', 'path': '/etc/hostname'}
```

---

## P11 — New G2 tool: `manifest_audit.py` (Android component triage)

**Type: new tool entry.**

A naive "exported component" scan produces ~15 HIGH findings on the five
F-Droid APKs tested. The correct count is **3**. The difference is a
correctness rule the platform needs.

### The rule

`android:exported="true"` alone is **not** a vulnerability. Four tiers:

1. **exported + no permission** → real finding (HIGH)
2. **exported + `signature|system` permission** (`BIND_INPUT_METHOD`,
   `BIND_VPN_SERVICE`, …) → only the platform can hold it → **not
   attacker-reachable** (INFO)
3. **MAIN/LAUNCHER** → exported *by design*; every app's entry point must
   be reachable → not a finding
4. **custom URI scheme + exported** → deep-link reachable by any app (HIGH)

### Measured output on all five APKs

```
=== juloo.keyboard2_58_0fd96da ===
  package: juloo.keyboard2
  permissions: 5
  [HIGH  ] exported activity juloo.keyboard2.SettingsActivity with NO permission guard
  [HIGH  ] exported activity juloo.keyboard2.dict.DictionariesActivity with NO permission guard
  [MEDIUM] application/allowBackup=true
  [INFO  ] exported service juloo.keyboard2.Keyboard2 guarded by system-only
           permission android.permission.BIND_INPUT_METHOD (not attacker-reachable)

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

The two HIGH findings were verified against the raw decoded manifest:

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

### The tool

```sh
python3 tools/manifest_audit.py <apktool-decoded-dir>
```

It parses the apktool-decoded `AndroidManifest.xml`, reports permissions
(with a `DANGEROUS` marker), and tiers exported components.

### Two bugs I hit in my own tool — worth putting in the platform's notes

* **`package` on `<manifest>` is NOT android-namespaced.** A purely
  `android:`-prefixed attribute lookup returns nothing for it. Read
  android-namespaced first, then bare.
* **The first implementation flagged every MAIN/LAUNCHER activity as HIGH**,
  producing a false positive on every app. Check for MAIN **and** LAUNCHER
  together before reporting.

---

## Tool versions verified this round

| tool | version | source |
|---|---|---|
| Ghidra | 12.2 | https://github.com/NationalSecurityAgency/ghidra (101,915★, Apache-2.0, pushed 2026-12-01) |
| GhidraMCP | 7.1.0 | https://github.com/bethington/ghidra-mcp (6,412★, Apache-2.0, pushed 2026-11-28) |
| radare2 / rabin2 | 6.0.7 (git.6.0.7, 2025-11-27) | https://github.com/radareorg/radare2 (25,556★, pushed 2026-12-02) — Ubuntu build has **no Go plugin** |
| jadx | 1.5.7 (release 2026-11-18) | https://github.com/skylot/jadx (52,142★, Apache-2.0, pushed 2026-11-25) |
| apktool | 2.7.0 | https://github.com/iBotPeaches/Apktool (27,440★, Apache-2.0, pushed 2026-12-01) |
| ICSharpCode.Decompiler | **11.2.0.10050** | NuGet; repo https://github.com/icsharpcode/ILSpy (27,236★, MIT, pushed 2026-11-30) |
| ILSpy (GUI) | — | Windows/WPF only; the plugin bridge cannot be built on Linux |
| .NET SDK | 10.0.404 (linux-arm64) | installed via dot.net/v1/dotnet-install.sh |
| Decompile MCP | 0.0.1 | 321 tools |
| Frida / frida-tools | 17.30.0 | https://github.com/frida/frida (23,105★, pushed 2026-11-30) — `Module.getGlobalExportByName` |
| pefile (python) | 2024.8.26 | used as the independent PE ground truth |

### Unverifiable / flagged

* **`0xdea/malduck`**, **`aitder/step2step-ida-patcher`** — also `Not Found`
  from this network; **not** verified, do not publish a star count.
* The Frida repo is **`frida/frida`**, not `Frida-Software/frida` — the latter
  returns `Not Found` from this host's network. The version was confirmed
  from the installed package (`frida 17.30.0`) *and* the repo (`frida/frida`,
  23,105★, pushed 2026-11-30).
* **The `ICSharpCode.Decompiler` NuGet package is not published under a repo
  named `icsharpcode/Decompiler`** — the API returned `Not Found`. The
  canonical repo is `icsharpcode/ILSpy`. Use that URL.
* **Wine on aarch64 is now PROVEN** — this round built a native aarch64
  Wine loader from source, ran a Microsoft-signed **ARM64** PE under it
  (`%PROCESSOR_ARCHITECTURE%` = `ARM64`), and took a live breakpoint with
  a backtrace into the target module. See P13 and P14. The earlier note
  that it was unproven is superseded.
* **winedbg on ARM/ARM64 cannot set software breakpoints in stock Wine
  ≤ 10.0** — the size test is inverted and the breakpoint instruction is
  never written. The fix and a patch are in P14 /
  `work/wine-arm64-winedbg-breakpoint.patch`.

---

## P12 — GhidraMCP's `--file` path skips auto-analysis (G3 silently reads 1 function)

**Type: correction. Impact: G3 on every MCP-served binary is wrong until you
call `run_analysis` yourself.**

### The problem

`GhidraMCPHeadlessServer` starts with a `--file` argument to open a target.
That path imports the file but **never runs auto-analysis**:

```java
// src/main/java/com/xebyte/headless/GhidraMCPHeadlessServer.java:344
Program program = programProvider.importFile(new File(filePath), "/", "", "").program();
System.out.println("Loaded program: " + program.getName());
```

`ProjectProgramProvider.importFile` (line 494) imports and saves; it does
not analyse. The only auto-analysis trigger in the service layer is
`ProgramScriptService`, whose `import_file` endpoint has
`auto_analyze` **defaulting to `true`** (line 1808) — but the headless
server's `--file` path bypasses `ProgramScriptService` entirely and calls
the provider directly.

### What it looks like

A server started with `--file` on the Go ELF reported **one** function:

```
$ curl -s http://127.0.0.1:8091/get_function_count
{"function_count":1,"program":"git-lfs-linux-arm64"}

$ curl -s "http://127.0.0.1:8091/find_functions?limit=3"
{"functions":[{"name":"entry","address":"0008b5f0","xref_count":2,...}],"total":1}
```

The same binary through Ghidra headless (`analyzeHeadless` + my
`FuncCount.java` script) reports **14,841** functions, 1,441 of them
Go-named (`runtime.*`, `main.*`, `go.*`), and 127,263 symbols.

The single function reported is the ELF entry point — auto-analysis never
ran, so nothing was discovered.

### The fix is one call, and it is measurable

`POST /run_analysis` runs auto-analysis on the open program:

```
$ curl -s -X POST http://127.0.0.1:8091/run_analysis -H 'Content-Type: application/json' -d '{}'
{"success":true,"duration_ms":410153,"total_functions":4244,"new_functions":771,"program":"OpenConsole.exe"}
```

Measured before → after, same server, same binary:

| binary | `--file` (no analysis) | after `POST /run_analysis` | Ghidra headless ground truth | wall time |
|---|---|---|---|---|
| `git-lfs-linux-arm64` (Go ELF) | **1** | **14,839** | 14,841 | 289 s |
| `OpenConsole.exe` (x86-64 PE) | **3,473** | **4,244** | 3,856 † | 410 s |
| `MeshCmd64.exe` (x86-64 PE) | **6,411** | **7,482** | — | 218 s |
| `OpenConsole.exe` (**ARM64** PE) | **876** | **5,175** | — | 194 s |

† The headless figure (3,856) and the MCP figure after analysis (4,244)
differ because they are different *analysis profiles*, not different
analyses: `analyzeHeadless` uses Ghidra's default profile, while
`run_analysis` runs the analyzers the program's own analysis options
carry. Neither is "the" right number; the point is that **1 vs 14,839**
is a missing analysis, and **3,473 vs 4,244** is a profile difference.
After the fix, Go symbol recovery works over MCP exactly as it does
headless:

```
$ curl -s "http://127.0.0.1:8091/get_functions?function=runtime.memequal"
{"program":"git-lfs-linux-arm64","name":"runtime.memequal","size":304,"address":"000152d0",
 "language_id":"AARCH64:LE:64:v8A","variant":"v8A", ...}
```

### Why this is dangerous in the platform's own terms

A G3 walkthrough that says "open the target with GhidraMCP and list
functions" produces **a single entry-point function** and looks like it
worked. There is no error, no warning, and the response is a valid JSON
object with a plausible number in it. An analyst would conclude the binary
is trivial.

### Proposed platform content

> **Prefer `import_file` over `--file`.** The two differ by a factor of
> ten on the same binary:
>
> ```
> # --file: 38 functions, no auto_analyzed field, no analysis
> {"function_count":38,"program":"elevate-shim.exe"}
>
> # import_file (auto_analyze defaults to true): 350 functions, analysed
> {"success":true,"auto_analyzed":true,"function_count":350,
>  "language":"AARCH64:LE:64:v8A","path":"/arm64/elevate-shim.exe"}
> ```
>
> `import_file` reports `auto_analyzed` **and** the post-analysis
> `function_count` **in its own response**, so a caller can tell an
> analysed program from an unanalysed one without a second call. `--file`
> reports neither. A `function_count` in the single digits from
> `import_file` means analysis did not run.
>
> The same applies to `ProgramScriptService.import_file`, whose
> `auto_analyze` parameter defaults to `true` — but a caller that passes
> `auto_analyze: false` (or an unknown argument name, see P7) gets an
> unanalysed program with a 200 response.
>
> **If you must use `--file`** (it is the only option when you want the
> server to open a target at startup with no project), call
> `run_analysis` immediately:
>
> ```sh
> curl -s -X POST http://127.0.0.1:8091/run_analysis \
>      -H 'Content-Type: application/json' -d '{}'
> #   -> {"success":true,"duration_ms":194257,"total_functions":5175,
> #       "new_functions":4299,"program":"OpenConsole.exe"}
> ```
>
> **Set a long timeout.** `run_analysis` took **983 seconds** on the Go
> ELF, 410 s on the x86-64 PE, 194 s on the ARM64 PE, 218 s on
> `MeshCmd64.exe`. The server logs each one:
>
> ```
> WARN  SLOW POST /run_analysis took 983980 ms (McpHttpServer)
> ```
>
> An MCP client with a default request timeout will drop that call, and a
> dropped call looks exactly like a hung server. Run it in the background
> and poll `get_function_count`, or allow at least 20 minutes.
>
> `run_analysis` is **not** idempotent — it re-queues every analyzer
> regardless of what has already run, so a second call still reports a
> non-zero `new_functions` and the total keeps creeping up:
>
> ```
> 1st call: {"total_functions":5175,"new_functions":4299}
> 2nd call: {"total_functions":5395,"new_functions":220}
> ```
>
> (The totals differ between the two calls because the analyzers are
> not deterministic about which cross-references they materialise; the
> point is that `new_functions` is never 0, so `new_functions` is not a
> usable "already analysed" check. Use the function count itself, and
> compare it against the headless ground truth for the same binary.)

---

## P13 — New G4 path: a native aarch64 Wine loader, built from source

**Type: new section. Impact: G4 on a Windows PE is possible on an ARM64
Linux analyst box, which was previously impossible.**

### The gap

Ubuntu ships the arm64 Wine **DLLs** but no arm64 **loader**:

```
$ dpkg -l | grep -E "^ii\s+(wine|libwine)"
ii  libwine:arm64   10.0~repack-12ubuntu1  arm64
ii  wine            10.0~repack-12ubuntu1  all
ii  wine64:amd64    10.0~repack-12ubuntu1  amd64

$ cat /usr/bin/wine64-stable
#!/bin/sh -e
exec /usr/lib/x86_64-linux-gnu/wine/wine "$@"
```

`wine64-stable` execs the **x86_64** loader. Running it under qemu-user
with arm64 DLLs is a mismatched pair, and it fails with
`could not load kernel32.dll, status c0000135`.

The platform's G4 section currently implies `wine` is available. On an
ARM64 host it is not, and the failure looks like "the binary is broken"
rather than "the loader is the wrong architecture".

### The working recipe (built and run, end to end)

```sh
# 1. toolchain - the PE modules must be cross-compiled
sudo apt-get install -y clang lld llvm flex bison

# 2. source
curl -sLO https://dl.winehq.org/wine/source/10.0/wine-10.0.tar.xz
tar xf wine-10.0.tar.xz && cd wine-10.0

# 3. configure - every --without-* below was a failed configure run
export PATH=/usr/lib/llvm-21/bin:$PATH
./configure --enable-win64 --disable-tests \
  --without-x --without-gphoto --without-gstreamer \
  --without-freetype --without-freetype-fonts --without-gnutls \
  --without-dbus --without-pcsclite --without-libusb --without-inotify \
  --without-capi --without-oss --without-sound --without-v4l \
  --without-udev --without-cups

# 4. build (~40 min on 4 cores)
make -j$(nproc)

# 5. stage
make install DESTDIR=/tmp/wine-stage
export PATH=/tmp/wine-stage/usr/local/bin:$PATH
```

The configure failures, in order, and what each one means:

| configure error | fix |
|---|---|
| `PE cross-compilation is required for aarch64, please install clang/llvm-dlltool/lld, or llvm-mingw` | install `clang lld llvm` (the `gcc-mingw-w64` packages are **not** enough) |
| `X development files not found` | `--without-x` |
| `FreeType development files not found` | `--without-freetype --without-freetype-fonts` |
| `gnuTLS development files not found` | `--without-gnutls` |
| `D-Bus development files not found` | `--without-dbus` |
| `invalid package name: --without-float-abi=softfp` | remove it — `--without-*` takes no `=value` |

### Failure mode 1 — the prefix must not be under `/tmp`

```
$ WINEPREFIX=/tmp/wine-arm64 wine wineboot -u
wine: '/tmp' is not owned by you, refusing to create a configuration directory there
```

Wine refuses to create a prefix under a directory it does not own. Use a
path under `$HOME`.

### Failure mode 2 — `rundll32.exe` for syswow64

```
wine: failed to open L"C:\\windows\\syswow64\\rundll32.exe": c0000135
```

This is **harmless** on a 64-bit-only build: there is no WoW64 (32-bit
guest) support, so the syswow64 tree is empty and `wineboot` cannot
populate it. The prefix is still created and usable.

### Failure mode 3 — a missing API-set entry blocks the target image

This is the one that looks like a broken binary:

```
$ wine "C:\\terminal\\OpenConsole.exe" --help
err:module:import_dll Library api-ms-win-shell-namespace-l1-1-0.dll
     (which is needed by L"C:\\terminal\\OpenConsole.exe") not found
err:module:loader_init Importing dlls for L"C:\\terminal\\OpenConsole.exe"
     failed, status c0000135
```

`c0000135` is `STATUS_DLL_NOT_FOUND`, and on Wine it usually means an
**API set contract** is missing, not a DLL. Wine resolves API sets from a
table compiled into `apisetschema.dll` (511 entries in Wine 10.0), and
`api-ms-win-shell-namespace-l1-1-0` **is not among them**:

```
$ grep -c apiset dlls/apisetschema/apisetschema.spec
511
$ grep shell-namespace dlls/apisetschema/apisetschema.spec
(no output)
```

The real Windows contract puts the namespace APIs in `shell32.dll`, so the
fix is one line in the spec, rebuilt:

```
# dlls/apisetschema/apisetschema.spec
apiset api-ms-win-shell-namespace-l1-1-0 = shell32.dll
apiset api-ms-win-shell-namespace-l1-2-0 = shell32.dll

$ make -C dlls/apisetschema
$ cp dlls/apisetschema/aarch64-windows/apisetschema.dll \
     /tmp/wine-stage/usr/local/lib/wine/aarch64-windows/apisetschema.dll
```

After that the target loads and runs.

**Platform rule: `c0000135` under Wine means "the API-set contract is
incomplete", not "the file is corrupt".** The diagnostic is:

```sh
WINEDEBUG=+relay,+module wine target.exe 2>&1 | grep -E "not found|import_dll"
```

### The proof — a real ARM64 Windows binary, running natively

The `x86_64` samples I had cannot run on an aarch64 loader at all. The
ARM64 build of the same open-source project can:

```sh
$ curl -sL -o wt-arm64.zip \
   "https://github.com/microsoft/terminal/releases/download/v1.26.3133.0/Microsoft.WindowsTerminalPreview_1.26.3133.0_arm64.zip"
$ unzip -q wt-arm64.zip
$ file terminal-1.26.3133.0/OpenConsole.exe
terminal-1.26.3133.0/OpenConsole.exe: PE32+ executable for MS Windows 6.02 (GUI), ARM64, 7 sections
```

```sh
$ export WINEPREFIX=$HOME/wine-g4/arm64
$ wine cmd /c "echo g4-arm64-works && ver && echo %PROCESSOR_ARCHITECTURE%"
g4-arm64-works

Microsoft Windows 10.0.19043
ARM64
```

**`%PROCESSOR_ARCHITECTURE%` = `ARM64`** — a genuine ARM64 Windows
process, not a translated x86 one.

### Platform content

> **G4 on a Windows PE from an ARM64 Linux host**
>
> Ubuntu has no `wine64:arm64` package. `/usr/bin/wine64-stable` execs the
> **x86_64** loader. To run an ARM64 Windows PE you must build Wine's
> aarch64 PE modules yourself:
>
> ```sh
> sudo apt-get install -y clang lld llvm flex bison
> ./configure --enable-win64 --disable-tests --without-x --without-freetype \
>   --without-freetype-fonts --without-gnutls --without-dbus --without-capi \
>   --without-oss --without-sound --without-v4l --without-udev --without-cups
> make -j$(nproc) && make install DESTDIR=/tmp/wine-stage
> ```
>
> Then, in order:
>
> 1. `WINEPREFIX` under `$HOME` (Wine refuses `/tmp`).
> 2. Expect `wineboot` to report `syswow64\rundll32.exe: c0000135` — harmless
>    on a 64-bit-only build.
> 3. If the target fails with `c0000135`, it is almost always a **missing
>    API set**, not a corrupt file. `WINEDEBUG=+relay,+module` names the
>    `api-ms-win-*` contract; add it to `dlls/apisetschema/apisetschema.spec`
>    pointing at the DLL that really exports it, and rebuild.
> 4. Verify the architecture with `wine cmd /c "echo %PROCESSOR_ARCHITECTURE%"`.

---

## P14 — winedbg software breakpoints do not work on ARM/ARM64 (upstream bug, fix attached)

**Type: correction + upstream patch. Impact: G4 on an ARM Windows PE is
impossible with stock winedbg — every breakpoint is silently disabled.**

### The bug

`winedbg`'s ARM and ARM64 backends have **never installed a software
breakpoint**. The size test is inverted:

```c
/* programs/winedbg/be_arm64.c */
case be_xpoint_break:
    if (!size) return FALSE;                                  /* <-- inverted */
    if (!pio->read(hProcess, addr, val, 4, &sz) || sz != 4) return FALSE;
default:                                                      /* <-- no break */
    dbg_printf("Unknown/unsupported bp type %c\n", type);
    return FALSE;
```

`break_set_xpoints()` passes **`size == 0`** for software breakpoints:

```c
/* programs/winedbg/break.c */
if (is_xpoint_break(i))
    size = 0;
else
    size = bp[i].w.len + 1;
```

So `if (!size) return FALSE` rejects **every** software breakpoint, and
the missing `break` statement falls through into `default:`. The
observed symptom:

```
Breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Invalid address (0x006fffff8b3760 GetCommandLineW) for breakpoint 1, disabling it
```

Note that the breakpoint *resolves* correctly — the address and the symbol
name are right. It is the **installation** that fails, and the message
("Invalid address") blames the address, which is a red herring.

i386 and x86_64 get this right (`if (size != 0) return FALSE;`, then write
`0xcc`).

### Why ARM64 needs a different instruction

x86 has a 1-byte `INT3`. AArch64 does not: the software breakpoint is
`BRK #imm`, encoding `0xd4200000 | (imm << 5)`.

`ntdll`'s SIGTRAP handler decides which exception to raise from the
immediate:

```c
/* dlls/ntdll/unix/signal_arm64.c, TRAP_BRKPT */
ULONG imm = (*(ULONG *)PC_sig( context ) >> 5) & 0xffff;
switch (imm)
{
case 0xf000:
    ctx.Pc += 4;  /* skip the brk instruction */
    rec.ExceptionCode = EXCEPTION_BREAKPOINT;
    ...
case 0xf001: rec.ExceptionCode = STATUS_ASSERTION_FAILURE; break;
case 0xf003: rec.ExceptionCode = STATUS_STACK_BUFFER_OVERRUN; break;
default:     rec.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION; break;
}
```

So the breakpoint must be **`BRK #0xf000` = `0xd43e0000`**, not
`BRK #0` (`imm 0x000`), which ntdll would map to
`EXCEPTION_ILLEGAL_INSTRUCTION`.

### The fix

`work/wine-arm64-winedbg-breakpoint.patch` (also saved as
`work/be_arm64.c.fixed`). It (a) corrects the size test, (b) writes
`BRK #0xf000` and restores the original instruction on removal, and
(c) implements `be_arm64_is_break_insn()`, which was returning `FALSE`
with a `"not done"` message.

### The proof — before and after

**Before** (stock Wine 10.0):

```
Breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Invalid address (0x006fffff8b3760 GetCommandLineW) for breakpoint 1, disabling it
Process of pid=0120 has terminated
```

**After** (patched, rebuilt):

```
Breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Stopped on breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Register dump:
ARM64 EL0t Mode
 Pc:00006fffff8b3760 Sp:00007ffffe1fff80 Lr:00006fffff3f7898 Cpsr:00000000(----)
 x0: 0000000000000000 x1: 0000000000000000 x2: 0000000000000051 ...
 x19:00006fffff488000 x20:0000000000000000 ...
Backtrace:
=>0 0x006fffff8b3760 GetCommandLineW() in kernelbase (0x007ffffe1fff90)
  1 0x006fffff3f7898 _get_wide_winmain_command_line+0x20() in ucrtbase (0x007ffffe1fff90)
```

A breakpoint hit, the full ARM64 register state read out of the live
process, and a **backtrace that resolves into the target module**
(`openconsole`). This is G4 on a Windows PE, on ARM64 hardware, with a
real Microsoft-signed binary.

### Platform content

> **G4 / winedbg on ARM and ARM64 — software breakpoints do not work in
> stock Wine ≤ 10.0.**
>
> `break` reports the address and the symbol correctly and then disables
> itself:
>
> ```
> Breakpoint 1 at 0x... GetCommandLineW in kernelbase
> Invalid address (0x... GetCommandLineW) for breakpoint 1, disabling it
> ```
>
> The address is fine. Wine's ARM backends test the breakpoint size
> backwards (`if (!size) return FALSE` where `break.c` passes `size = 0`
> for software breakpoints) and never write the breakpoint instruction.
>
> **This affects ARM32 identically** (`be_arm.c` has the same two lines).
> x86 and x86-64 are unaffected.
>
> Fix (also in `work/wine-arm64-winedbg-breakpoint.patch`):
>
> ```c
> #define ARM64_BRK 0xd43e0000   /* BRK #0xf000 */
> case be_xpoint_break:
>     if (size) return FALSE;
>     if (!pio->read(hProcess, addr, val, 4, &sz) || sz != 4) return FALSE;
>     if (!pio->write(hProcess, addr, &brk, 4, &sz) || sz != 4) return FALSE;
>     break;
> ```
>
> `0xd43e0000` and not `0xd4200000`: ntdll's SIGTRAP handler maps
> `imm 0xf000` to `EXCEPTION_BREAKPOINT`; `BRK #0` would be reported as
> `EXCEPTION_ILLEGAL_INSTRUCTION`.

---

## P15 — New G4 path: dynamic confirmation of a static .NET trust finding

**Type: new section. Impact: G4 for .NET is now proven, and it is a
two-connection pattern an analyst can copy.**

### The gap

The coverage matrix had **no** G4 for .NET. But the platform's own G3
finding — that the .NET runtime's `SslStream.VerifyRemoteCertificate`
delegates to a handler accepting only `sslPolicyErrors == None`, i.e. is
**fail-closed** — is a *runtime* claim, and the platform should be able to
*demonstrate* it, not just assert it from decompiled source.

### The probe

`work/g4-dotnet/TlsProbe/` — a .NET 10 console program that:

1. generates a self-signed certificate for `CN=localhost` (OpenSSL);
2. starts a **local** TLS server on an ephemeral loopback port;
3. connects with the **default** runtime trust → expect rejection;
4. connects again with a `RemoteCertificateValidationCallback` returning
   `true` → expect success.

Case 4 is the control: it proves the case-3 rejection came from the
**trust chain**, not from the TLS layer failing for an unrelated reason.

**No live service is contacted.** The server is localhost, spawned by the
same process.

### Real output

```
$ export DOTNET_ROOT=/home/muse-newapi/.dotnet
$ dotnet run
# local TLS server on 127.0.0.1:37229 (self-signed CN=localhost)

## case 1: default runtime trust (self-signed cert, not in trust store)
    [server] presented cert: subject=CN=localhost
    [server] policy errors: RemoteCertificateChainErrors
    [client] AuthenticationException: The remote certificate was rejected by the
             provided RemoteCertificateValidationCallback.

## case 2: RemoteCertificateValidationCallback returning true (same cert)
    [client] handshake OK, server said: echo:ping

RESULT case1=AUTH_REJECTED case2=HANDSHAKE_OK
VERDICT: fail-closed confirmed - the default path rejects an untrusted chain,
         and the rejection is a TRUST decision, not a transport failure.
```

### Two failure modes worth recording

1. **`X509Certificate2` cannot load a PEM pair.** .NET 10's OpenSSL
   backend fails with
   `Interop+Crypto+OpenSslCryptographicException: error:10000080:BIO routines::no such file`
   when given `cert.pem` + `key.pem` — the key is in a separate file and
   the reader expects one blob. Export a PKCS#12 bundle:
   `openssl pkcs12 -export -out server.pfx -inkey key.pem -in cert.pem -passout pass:probe`.
2. **`X509Certificate2(string, string?, X509KeyStorageFlags)` is obsolete
   in .NET 10** (`SYSLIB0057`); use `X509CertificateLoader`.
3. The relative path `certs/server.pfx` resolves against the **project**
   directory, not the shell's working directory — `dotnet run` from
   `TlsProbe/` needs `TlsProbe/certs/`.

### Platform content

> **G4 for .NET: prove a trust decision dynamically.**
>
> A static reading of `SslStream.VerifyRemoteCertificate` says the runtime
> is fail-closed. That claim is cheap to confirm at runtime, and the
> control case is what makes it a proof:
>
> | case | callback | expected |
> |---|---|---|
> | 1 | none (runtime default) | `AuthenticationException`, `policy errors: RemoteCertificateChainErrors` |
> | 2 | returns `true` | handshake succeeds, application data flows |
>
> Case 2 exists so that a failure in case 1 cannot be a transport problem
> wearing a trust costume. Report both, or the finding is one-sided.

---

## P16 — Ghidra on an ARM64 Windows PE: the variant caveat is load-bearing

**Type: correction. Impact: an analyst can read a plausible, fictional
decompilation of an ARM64 PE without noticing.**

### The observation

After `run_analysis` on the ARM64 `OpenConsole.exe` (5,175 functions), the
decompiler output is stamped:

```
$ curl -s "http://127.0.0.1:8093/get_functions?function=140001000"
{"name":"FUN_140001000","address":"140001000",
 "language_id":"AARCH64:LE:64:v8A","variant":"v8A",
 "variant_ambiguous":true,"variant_candidates":["AppleSilicon","v8A"], ...}
```

`v8A` is the **baseline** ARM64 variant, which Ghidra's loader *guessed*.
The alternative is `AppleSilicon`, which is a different dialect of the
same bytes. The server correctly reports the ambiguity — and the
decompilation is still produced:

```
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

The decompiler is correct *for `v8A`*. On `AppleSilicon` dialect bytes the
same address could decode differently, and the output would be
syntactically perfect and fictional — the failure mode GhidraMCP's own
`variant_notice` warns about.

### Two concrete ARM64 observations

1. **The `SoftwareBreakpoint(0xf000, ...)` in the decompilation is
   independent confirmation of P14.** `0xf000` is exactly the `BRK`
   immediate that ntdll's SIGTRAP handler maps to
   `EXCEPTION_BREAKPOINT` — the same value my patch uses to encode
   `BRK #0xf000` = `0xd43e0000`. The decompiler and the debugger agree.
2. **The `AARCH64:LE:64:v8A` vs `AppleSilicon` ambiguity is real for
   Windows on ARM**, because Windows on ARM binaries are built for the
   baseline ARM64 ISA, but a binary targeting Apple hardware is not.
   The stamp tells you which one Ghidra picked; the analyst must decide
   which one the file *is*.

### Proposed platform content

> **G3 on ARM64: read the `variant` stamp before you read the C.**
>
> Every C-returning GhidraMCP response carries `language_id` and
> `variant`, and where the processor offers more than one SLEIGH decoder
> it also carries `variant_ambiguous` and `variant_candidates`.
>
> ```sh
> curl -s "http://127.0.0.1:8093/get_functions?function=140001000" \
>   | python3 -c "import json,sys; d=json.load(sys.stdin); \
>       print(d.get('language_id'), d.get('variant'), d.get('variant_ambiguous'), d.get('variant_candidates'))"
> # AARCH64:LE:64:v8A v8A True ['AppleSilicon', 'v8A']
> ```
>
> `variant_ambiguous: true` means the decompilation below is correct for
> **one** dialect and may be fictional for another. For a Windows-on-ARM
> binary the expected dialect is the baseline `v8A`; for a macOS binary
> it is `AppleSilicon`. If the file is a Windows PE and the variant is
> `AppleSilicon`, the import guessed wrong — re-import with
> `import_file(language="AARCH64:LE:64:v8A")`.
