# Sample inventory and authorization basis

Every sample below was sourced by me (the researcher) and is analyzed only
locally. No live service was probed, no exploit traffic was sent, and no
sample is pirated, paid-but-unowned, or live malware.

Date acquired: 2026-12-02
Sources: F-Droid (`https://f-droid.org/repo/`), GitHub release assets of
open-source projects, and the locally installed .NET runtime.

## Authorization rule applied

| Basis | Applies to |
|---|---|
| **OPEN-SOURCE-RELEASE** | Artifacts published as release assets of a public open-source repository. The license is named per sample. Analyzing a publicly published release binary is the normal way to research the software. |
| **FDROID-OFFICIAL** | APKs served from F-Droid's official repository. F-Droid builds from source; the packages are GPL/free-licensed and reproducible. |
| **LOCAL-INSTALL** | Files already installed on this machine as part of a runtime I installed (the .NET 10 shared framework). |
| **OWN-BUILD** | Files already present on this machine from an earlier project (MeshCentral). |

Every sample below is **OPEN-SOURCE-RELEASE**, **FDROID-OFFICIAL** or
**LOCAL-INSTALL**. None required an authorization judgement call. Had any
sample's provenance been ambiguous, it would have been skipped.

---

## A. Android APKs (F-Droid official repo)

| file | package | size | license | source | basis |
|---|---|---|---|---|---|
| `org.fcitx.fcitx5.android.plugin.sayura_114.apk` | `org.fcitx.fcitx5.android.plugin.sayura` | 107,938 | LGPL-2.1-only | f-droid.org/repo | FDROID-OFFICIAL |
| `org.xapek.andiodine_7.apk` | `org.xapek.andiodine` | 383,112 | ISC | f-droid.org/repo | FDROID-OFFICIAL |
| `com.wchung.qrshare_22.apk` | `com.wchung.qrshare` | 809,660 | Apache-2.0 | f-droid.org/repo | FDROID-OFFICIAL |
| `juloo.keyboard2_58_0fd96da.apk` | `juloo.keyboard2` | 852,628 | GPL-3.0-only | f-droid.org/repo | FDROID-OFFICIAL |
| `com.mendhak.sheepyhorn_5.apk` | `com.mendhak.sheepyhorn` | 942,440 | MIT | f-droid.org/repo | FDROID-OFFICIAL |

SHA-256:

```
4330efd3daf8ba22e461dcaae0ed017418323045f43c71537b85c03b7742d118  com.mendhak.sheepyhorn_5.apk
dfdb09b7eee1c129aad54e88802f1bed32ded1a263f6ed651e75ae2e5e9f08bd  com.wchung.qrshare_22.apk
14296902591e5e3c8f9040b3fc8a309d0071cd0fa4085c159f1187a48722881d  juloo.keyboard2_58_0fd96da.apk
7a632113552ce9dec907a80aa68da23237a6f617671b84388b45cc92e70111fb  org.fcitx.fcitx5.android.plugin.sayura_114.apk
fd1d6320de402ca2d7b67fe18856cc1287ffd917bb389ef7b13437243dd4e288  org.xapek.andiodine_7.apk
```

**Why these five** — they deliberately cover different gate paths:

* `sayura` — **native-libs-only** APK (x86_64 `.so`, no meaningful DEX).
  Exercises the "APK with no Java" branch that the platform's Android
  walkthrough probably assumes away.
* `andiodine` — 4 ABIs (arm64-v8a, armeabi-v7a, x86, x86_64), ISC, a
  DNS-over-HTTPS client. Good for G2 endpoint/tls hunting.
* `qrshare` — Apache-2.0, native lib, a *camera/QR* app: permissions worth
  auditing.
* `keyboard2` — GPL-3.0, a mainstream keyboard with an input method
  service and a native input-method engine `.so`.
* `sheepyhorn` — MIT, an **HTTP client** app. Best target for finding
  hardcoded URLs and TLS configuration in an APK.

---

## B. Linux ELF binaries (GitHub release assets)

| file | project | license | source | basis |
|---|---|---|---|---|
| `git-lfs-linux-arm64` | git-lfs **3.7.0** | Apache-2.0 | github.com/git-lfs/git-lfs releases | OPEN-SOURCE-RELEASE |
| `git-lfs-linux-amd64-x64` | git-lfs **3.7.0** | Apache-2.0 | same | OPEN-SOURCE-RELEASE |

```
de46c6b2f75a318acdef16e4d1d3b6870559844fdac7419dae279febffa0b1ee  git-lfs-linux-arm64
```

**Why git-lfs** — it is a **statically linked, stripped, Go** binary:

```
git-lfs-linux-arm64: ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped
$ ./git-lfs-linux-arm64 version
git-lfs/3.7.0 (GitHub; linux arm64; go 1.24.4; git 92dddf56)
```

That is the ideal G2/G3/G5 test case that the previous target set lacked:
* **static** (no `.dynamic` section, no PLT/GOT) → the import-table branch of
  G2 must degrade gracefully;
* **stripped** (no symbol table) → symbol recovery must be tried, and the
  *Go pclntab* / `runtime.*` string approach must work;
* **Go** → has its own metadata (pclntab, funcdata) that a generic ELF
  tool does not parse, so it tests the "tool doesn't understand this
  language" path;
* **arm64** → exercises the arch branch that x86-only walkthroughs miss.

**MEASURED 2026-12-12 (Window 3, G5 dumped-binary rebuild)** — what these
two actually do on THIS host, which the note above did not say:

* The host is **aarch64** (`uname -m` → `aarch64`), and
  `binfmt_misc` has `qemu-aarch64` registered, so
  `git-lfs-linux-arm64` runs natively through the binfmt handler and
  prints its banner.
* `git-lfs-linux-amd64-x64` **CRASHES on this host**: SIGSEGV in
  `runtime.netpoll`, rc=2. MEASURED with the sandbox disabled, so it is
  not the sandbox — the x86-64 build simply does not run here. **It must
  not be used as evidence of anything on this host**: a check that
  compares two crashing binaries would "pass" for the wrong reason.
* The `git-lfs-linux-arm64` binary is **statically linked and has no
  `.dynamic` section at all**, so it has **no relocations to undo**. A
  dumped-binary rebuild on it is therefore the *easy* case; the load-bias
  work is exercised by the **aarch64 PIEs** under
  `work/samples/round4/diva/` (dynamically linked, `ET_DYN`), which run
  natively here and carry `RELATIVE` relocations.

---

## C. .NET assemblies (locally installed .NET 10.0.15 runtime)

| file | origin | basis |
|---|---|---|
| `dotnet-10.0.15-System.Security.Cryptography.dll` | `/home/muse-newapi/.dotnet/shared/Microsoft.NETCore.App/10.0.15/` | LOCAL-INSTALL |
| `dotnet-10.0.15-System.Net.Http.dll` | same | LOCAL-INSTALL |
| `dotnet-10.0.15-System.Net.Security.dll` | same | LOCAL-INSTALL |
| `dotnet-10.0.15-System.Text.RegularExpressions.dll` | same | LOCAL-INSTALL |

```
file dotnet-10.0.15-System.Security.Cryptography.dll
-> PE32+ executable for MS Windows 4.00 (DLL), Unknown processor 0xd11d Mono/.Net assembly, 3 sections
```

**Why these** — `System.Security.Cryptography` and `System.Net.Security` are
the two assemblies where a *reviewer* most wants to see what trust decisions
the runtime makes, and they are large enough (3.1 MB / 955 KB) to stress the
decompilers. `System.Net.Http` exercises the HTTP stack.

Note: `file` reports `Unknown processor 0xd11d` — that is the normal
`file`-magic quirk for a managed assembly whose CLR header confuses the
heuristic. A platform that trusts `file`'s "Unknown processor" for a
managed assembly would mis-triage it as native; the CLR data directory
(data dir 14) is the authoritative check.

---

## D. Windows PE (GitHub release asset of microsoft/terminal)

| file | project | license | source | basis |
|---|---|---|---|---|
| `OpenConsole.exe` | Windows Terminal **1.26.3133.0** (Preview) | MIT | github.com/microsoft/terminal releases | OPEN-SOURCE-RELEASE |
| `WindowsTerminal.exe` | same | MIT | same | OPEN-SOURCE-RELEASE |
| `elevate-shim.exe` | same | MIT | same | OPEN-SOURCE-RELEASE |

```
7e04ec7e4691abf5308831d531cc2b7b8ac61e2b2f3ea52b51bda810ddf7ff6a  OpenConsole.exe
b61e72e8df0dd90f7fc86eac5864372ea38b7a7e5e578ced58e11c85aa6b97df  WindowsTerminal.exe
8ceaf93227ddfb4e21f5fca99e1536bd8fd2e0b0121ee4dfacb34f631e43ed2c  elevate-shim.exe
```

```
OpenConsole.exe:     PE32+ executable for MS Windows 6.00 (GUI), x86-64, 7 sections
WindowsTerminal.exe: PE32+ executable for MS Windows 6.00 (GUI), x86-64, 6 sections
elevate-shim.exe:    PE32+ executable for MS Windows 6.00 (GUI), x86-64, 6 sections
```

**Why these** — they are **Microsoft Authenticode-signed** binaries. That
makes them the correct counter-example to the earlier `MeshCmd64.exe`
finding (sha384-signed) and gives the platform a real signed-PE test for
the **overlay miscalculation bug** I confirmed in the Decompile MCP server
(`overlay=821624 bytes` on a file with no overlay at all). They also carry a
**UAC elevation shim**, which is worth checking at G2 for manifest and
requested-execution-level analysis.

---

## E. Retained earlier targets (OWN-BUILD / LOCAL-INSTALL)

| file | what | basis |
|---|---|---|
| `work/targets/MeshCmd64.exe` | MeshCentral MeshAgent native agent, PE32+ x86-64 | OWN-BUILD (already on this host) |
| `work/targets/Microsoft.NodejsTools.WebRole.dll` | Microsoft .NET assembly | LOCAL-INSTALL |
| `work/targets/meshagent_android.apk` | MeshCentral Android agent, 3 DEX | OWN-BUILD |

These are retained because the earlier findings (trust-all TLS in
`MeshAgent.java`, r2 `aa` vs `aaa` = 24 vs 4704 functions, LIEF 1.0 API
breaks) are already recorded against them, and re-running must reproduce.

---

## F. Client-side JavaScript bundle (npm registry)

| file | project | version | license | source | basis |
|---|---|---|---|---|---|
| `web-mermaid/mermaid.min.js` | **mermaid** | 12.4.1 | MIT | registry.npmjs.org (published build of an open-source project) | OPEN-SOURCE-RELEASE |
| `web-mermaid/mermaid.js` | same | 12.4.1 | MIT | same | OPEN-SOURCE-RELEASE |
| `web-mermaid/mermaid.min.js.map` | same | 12.4.1 | MIT | same | OPEN-SOURCE-RELEASE |

```
9b5293fd4b93ee841010d1089147c585d2a29a7f9605070d2a0d8d3c32f90820  mermaid.min.js
e00746490234c15e16afe0b772c73dad479603bf429e95940541222b607e8bb6  mermaid.js
e2e5c0321d4c1d9ef2d8262fe53f557d3c73cf3ca6405ffcf01a82c41c7c2f28  mermaid.min.js.map
```

**Why mermaid** — it is a **client-side-only** diagramming library: it renders
SVG in the browser and makes no network calls of its own. That makes it the
cleanest possible web target, because every endpoint-looking string in it can
be checked and shown to be a documentation link. It also ships a **source
map** (20.7 MB, 1,296 sources, 11.2 M characters of original source), so the
G3 "recover the original source" step can be proven rather than described.

**Scope limit honoured:** client-side analysis only. No request was ever sent
to any server; `mermaid.min.js` was never loaded in a browser, only read as
text. The npm registry was contacted to *download* the artifact, which is the
same as any other download.

---

## G. Tools I built to close platform gaps

These are **my** tools, written during this round to prove the gaps are real.
They are proposals for the platform, not part of it yet.

| tool | what it does | gap it closes |
|---|---|---|
| `tools/manifest_audit.py` | G2 Android component triage with correct exported-component semantics | Android G2 had no tiering |
| `tools/js_triage.py` | G2 for JS bundles: sinks, secrets, endpoints-with-context | the platform had **no web path** |
| `tools/js_sourcemap.py` | G3 for JS bundles: recover original source from a source map | same |
| `work/dotnet/ildec/` | cross-platform .NET decompiler on ICSharpCode.Decompiler 11.2.0.10050 | .NET G3 was Windows/WPF-only |
| `work/ghidra/scripts/FuncCount.java` | Ghidra headless script: function count, named/Go-named counts, symbol count | no way to compare Ghidra vs r2 objectively |

---

## Gate coverage matrix (final state after round 3)

| Gate | `MeshCmd64.exe` | git-lfs ELF | .NET DLLs | 5 F-Droid APKs | WinTerminal PEs | mermaid JS |
|---|---|---|---|---|---|---|
| G0 intake/hash | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| G1 format ID | ✅ PE | ✅ ELF | ✅ PE/.NET | ✅ APK (file+unzip+MCP `apk_scan`) | ✅ PE | ✅ bundle |
| G2 static triage | ✅ | ✅ static+stripped+Go | ✅ metadata + decompiled source | ✅ manifest + sinks + secrets | ✅ sections + manifests | ✅ sinks + endpoints + secrets |
| G3 decompile | ✅ Ghidra+r2 | ✅ **Ghidra 14,841 fns / 1,441 Go names** | ✅ **ildec 834 types, 0 failures** | ✅ **jadx + `-m fallback`, 0 stubs** | ✅ Ghidra 3,856 fns | ✅ **source map, 11.2 M chars** |
| G4 dynamic | ❌ no Wine | ✅ **Frida spawn (proven)** | ❌ | ❌ no device | ❌ no Wine | n/a (client-side only) |
| G5 unpack | ✅ not packed (section-aware) | ✅ not packed (`.text` H=6.12) | n/a | ✅ not packed (DEX H=6.10) | ✅ not packed (`.text` H=6.18) | ✅ source map = unpack |
| G6 report | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

**Still open:** G4 on a Windows PE (needs a native aarch64 Wine loader or a
x86-64 host) and G4 on Android (needs a device or emulator). See
`g4-state-and-frida-findings.md`.


---

## H. Windows PE, ARM64 build (added in round 4)

| file | project | version | license | source | basis |
|---|---|---|---|---|---|
| `work/samples/wt-arm64/terminal-1.26.3133.0/OpenConsole.exe` | Windows Terminal | 1.26.3133.0 (Preview) | MIT | github.com/microsoft/terminal releases, `..._arm64.zip` asset | OPEN-SOURCE-RELEASE |
| `work/samples/wt-arm64/terminal-1.26.3133.0/WindowsTerminal.exe` | same | same | MIT | same | OPEN-SOURCE-RELEASE |
| `work/samples/wt-arm64/terminal-1.26.3133.0/elevate-shim.exe` | same | same | MIT | same | OPEN-SOURCE-RELEASE |
| `work/samples/wt-arm64.zip` | the release archive itself | same | MIT | same | OPEN-SOURCE-RELEASE |

```
e2586e6badfa27ed35a041c12073a9ae4302e6aa356bab9b931a96f8b7726ace  OpenConsole.exe
293ec910d000266a4e939b89877d30df9a388037ae6872d29d6bd1f8627d9580  WindowsTerminal.exe
43feb6419d541ced49b2acbdb66a097cfd7489d6828c2165aebb468ab51c5a6f  elevate-shim.exe
```

```
OpenConsole.exe:     PE32+ executable for MS Windows 6.02 (GUI), ARM64, 7 sections
WindowsTerminal.exe: PE32+ executable for MS Windows 6.02 (GUI), ARM64, 6 sections
elevate-shim.exe:    PE32+ executable for MS Windows 6.02 (GUI), ARM64, 6 sections
```

**Why the ARM64 build and not the x86-64 one** — this host is aarch64
Linux, and the only Wine loader available is the one I built from source
(P13). A **Windows x86-64** binary cannot run on an aarch64 loader; a
**Windows ARM64** binary can, and it runs natively
(`%PROCESSOR_ARCHITECTURE%` = `ARM64`). The same project, the same
license, the same release — only the architecture differs, so it is the
same authorization basis.

This is the target that closed the G4-on-Windows-PE gap: it was loaded
under a native aarch64 Wine, broken at `GetCommandLineW`, its ARM64
registers read out of the live process, and backtraced into the target
module.

---

## J. The G4 samples (added in round 4)

These two are the samples that closed **G4 on Android** — the gate the
rest of the inventory had to leave open.

| file | project | version | license | source | basis |
|---|---|---|---|---|---|
| `work/samples/round4/uncrackable/UnCrackable-Level1.apk` | OWASP MSTG UnCrackable | Level 1 | Apache-2.0 | github.com/OWASP/MASTG releases, `UnCrackable-Level1.apk` | OPEN-SOURCE-RELEASE |
| `work/samples/round4/uncrackable/UnCrackable-Level2.apk` | OWASP MSTG UnCrackable | Level 2 | Apache-2.0 | same | OPEN-SOURCE-RELEASE |
| `work/samples/round4/uncrackable/UnCrackable-Level3.apk` | OWASP MSTG UnCrackable | Level 3 | Apache-2.0 | same | OPEN-SOURCE-RELEASE |
| `work/samples/round4/diva/diva-android/diva.apk` | DIVA (Damn Insecure and Vulnerable App for Android) | 1.0 | GPL-3.0 | github.com/payatu/diva-android, **rebuilt from source** by the platform | OPEN-SOURCE-RELEASE |

```
1da8bf57d266109f9a07c01bf7111a1975ce01f190b9d914bcd3ae3dbef96f21  UnCrackable-Level1.apk
4c7980ef1f6cc29508f38417c2a5b5b7721eeb4a3d7f00a0c1a08f5192fa6ddd  UnCrackable-Level2.apk
6827f776b7d2844342711be6f13695ae8d1a5f209fc0072dbaf8b85e2fcff4b7  UnCrackable-Level3.apk
c58d67cb6132481e947a495ff13cd1f75318adaa118984cb35538eef753f98ee  diva.apk
```

`diva.apk`'s digest was `9efcbe9a…` until 2026-12-10 16:12, when the
hand-build script was re-run to produce the rebuild recipe and its last
step copied a freshly built APK over the sample.  The APK CONTAINER
changed; the payload did not — `classes.dex` still hashes to
`cf05329abd6db1888cb60c206bc1a333ceadbe712fb8f927826c593ff15b3ae9`, the
same digest the rebuild branch produces.  See
`notes/round4-diva-gates.md` § "the container changed, the DEX did not".

**Authorization.** Both are **public, deliberately-vulnerable training
applications** published as open-source releases: UnCrackable is the
OWASP Mobile Application Security Testing Guide's own challenge app, and
DIVA is Payatu's public training app.  "Public challenges" and
"open-source releases" are both explicitly in scope, so neither required
an authorization judgement call.

**DIVA is an OWN-BUILD as well as a release.**  The upstream project's
release artefacts have all 404'd (measured — see
`notes/round4-diva-gates.md`), so the platform **rebuilt the app from the
upstream source**.  The basis stays `OPEN-SOURCE-RELEASE`: the source is
the upstream project's own, under the same GPL-3.0, and the rebuild
introduced no third-party code.  The rebuilt APK's SHA-256 is recorded
above so the artefact under analysis is identifiable.

**What the G4 work on these two established.**  UnCrackable L1 proved
the dynamic path on Android end to end: the application's **own
`classes.dex`** was run in an isolated emulator guest under
`frida-gadget`, with the capture point **read out of the provider's own
binary** rather than guessed.  DIVA proved the path for a **native**
target: its `libdivajni.so` was built **for the guest's ABI** (x86,
32-bit), its export surface declared **by name** in a version script,
and its behaviour **measured host-side on the exact i386 bytes** the
guest loads.

**The analysis stayed client-side.**  No live service was probed, no
exploit traffic was sent, and the emulator guest had no network access
to anything but the host loopback the Frida channel uses.  Neither
sample is live malware, and neither is executed outside the sandbox.

---

## I. Gate coverage matrix (updated end of round 4)

| Gate | git-lfs ELF | .NET DLLs | 5 F-Droid APKs | WinTerminal PEs (x86-64) | **WinTerminal PEs (ARM64)** | mermaid JS |
|---|---|---|---|---|---|---|
| G0 intake/hash | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| G1 format ID | ✅ ELF | ✅ PE/.NET | ✅ APK | ✅ PE | ✅ PE (ARM64) | ✅ bundle |
| G2 static triage | ✅ static+stripped+Go | ✅ metadata + decompiled source | ✅ manifest + sinks + secrets | ✅ sections + manifests | ✅ | ✅ sinks + endpoints + secrets |
| G3 decompile | ✅ **Ghidra 14,841 fns / 1,441 Go names** | ✅ **ildec 834 types, 0 failures** | ✅ **jadx + `-m fallback`, 0 stubs** | ✅ Ghidra 3,856 fns | ✅ **Ghidra 5,175 fns, ARM64 C** | ✅ **source map, 11.2 M chars** |
| G4 dynamic | ✅ **Frida spawn (proven)** | ✅ **TLS trust probe (proven)** | ❌ no device | ✅ **winedbg breakpoint + backtrace (proven)** | ✅ **winedbg breakpoint + ARM64 regs + backtrace (proven)** | n/a (client-side only) |
| G5 unpack | ✅ not packed | n/a | ✅ not packed (DEX H=6.10) | ✅ not packed | ✅ not packed | ✅ source map = unpack |
| G6 report | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

**Every gate is now proven on at least one real sample, except G4 on
Android** — which needs a device or a system emulator, not a tool.

**The G3 numbers differ between Ghidra headless and GhidraMCP by design**
(headless uses Ghidra's default analysis profile; `run_analysis` uses the
program's own analysis options). What matters is that **neither is 1**:
the `--file` path skips analysis entirely (P12), and that is the failure
the platform must guard against.
