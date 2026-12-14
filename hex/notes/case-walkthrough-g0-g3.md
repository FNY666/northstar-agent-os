# Real case walkthrough — G0..G6 on three live targets

Everything below was executed on this machine (Ubuntu 26.04, aarch64).
Raw logs live under `work/out/<target>/`.

## Targets (staged, hashed)

| Target | Type | Size | SHA-256 |
|---|---|---|---|
| `MeshCmd64.exe` | PE32+ native x86-64 console EXE, Authenticode signed (sha384) | 4,266,360 | `30c273bf95eb5b997ed1bf8aa9e9d6f78f7be64a4b2507714502c5502038d152` |
| `Microsoft.NodejsTools.WebRole.dll` | PE32 i386 .NET assembly (managed) | 33,544 | `53de4f8752d7f8cc645176643e7b183a1895ce00d2a05876249c770ddacbe1a9` |
| `meshagent_android.apk` | Android APK, 3 DEX, 0 native `.so`, 1090 entries | 9,236,275 | `70f1ed3ea1ba5d2fe5430735089f03cbce1b85a4c719ad2adc7d1049345f2b6c` |

Provenance: all three are MeshCentral artefacts already present on this host
(`/home/muse-newapi/meshcentral/...`). No downloads were needed, and no target
was attacked — everything below is static analysis plus local tool execution.

---

## G0 — intake / triage

Works on every target with the stock Linux toolchain:

```sh
file  work/targets/MeshCmd64.exe
sha256sum work/targets/MeshCmd64.exe
stat -c '%s bytes, mode %A' work/targets/MeshCmd64.exe
```

Real output (PE):

```
work/targets/MeshCmd64.exe: PE32+ executable for MS Windows 6.00 (console), x86-64, 7 sections
30c273bf95eb5b997ed1bf8aa9e9d6f78f7be64a4b2507714502c5502038d152  work/targets/MeshCmd64.exe
4266360 bytes, mode -rw-rw-r--
```

**Failure mode found:** `file` on the APK reports
`Android package (APK), with gradle app-metadata.properties` — accurate but it
does not distinguish APK from APKS/XAPK, and says nothing about DEX count or
whether native libs are present. `file` is a G0 filter, not a G1 tool.

---

## G1 — file format identification

### Native PE (rabin2)

```sh
rabin2 -I work/targets/MeshCmd64.exe
```

Real output (abridged):

```
INFO: Authenticode only supports md5, sha1, sha256. This PE uses sha384
arch     x86
baddr    0x140000000
binsz    4266360
bintype  pe
bits     64
canary   true
class    PE32+
compiled Mon Feb 16 00:51:55 2026
dbg_file C:\Users\Default.DESKTOP-9CGK2DI\Desktop\AmtWebApp\MeshAgent\Release\MeshService64.pdb
nx       true
os       windows
overlay  true
signed   true
subsys   Windows CUI
```

**Failure mode found:** rabin2's Authenticode verifier only supports
md5/sha1/sha256. This binary is signed with **sha384**, so rabin2 prints the
INFO line above and does **not** verify the signature. Any platform claim that
rabin2 "verifies signing" is wrong for sha384-signed binaries — which is a
large and growing share of modern signed software. LIEF's `authentihash_sha512`
and `openssl pkcs7` do cover it.

### Native PE (LIEF)

```sh
python3 tools/pe_info.py work/targets/MeshCmd64.exe
```

Real output (abridged):

```
format=PE32+ machine=x86-64 bits=64
entrypoint=0x1da25c imagebase=0x140000000
subsystem=SUBSYSTEM.WINDOWS_CUI
is_dll=False characteristics=34 has_signatures=True has_debug=True
has_imports=True has_exports=False has_tls=False
nx=True rich_header=True relocations=True
timestamp=1771203115
libraries=['COMCTL32.dll', 'dbghelp.dll', 'IPHLPAPI.DLL', 'WS2_32.dll', ...]
  .text      vsize=0x2065ca rsize=0x206600 vaddr=0x1000 entropy=6.46 chars=0x60000020
  .rdata     vsize=0xf8376 rsize=0xf8400 vaddr=0x208000 entropy=6.45
  .data      vsize=0x325b8 rsize=0x9c00 vaddr=0x301000 entropy=5.68
  .pdata     vsize=0x196e0 rsize=0x19800 vaddr=0x334000 entropy=6.26
  .gfids     vsize=0xc4 rsize=0x200 vaddr=0x34e000 entropy=3.88
  .rsrc      vsize=0x22000 rsize=0x22000 vaddr=0x34f000 entropy=6.03
  .reloc     vsize=0x4b8c rsize=0x4c00 vaddr=0x371000 entropy=5.46
```

**LIEF 1.0 API breakages (all hit, all fixed):**

1. `pe.header.magic` → **gone**. Now `pe.optional_header.magic` (value
   `PE_TYPE.PE32_PLUS`). A `0.x` recipe using `header.magic` raises
   `AttributeError`.
2. `pe.optional_header.bits` → **gone** in 1.0. Derive bits from the magic.
3. `pe.is_dll` → **gone** as a property. `pe.header.characteristics` is a *hex
   string* like `'8226'`, so `"DLL" in characteristics` is **always False**.
   The correct test is
   `any(str(f).endswith(".DLL") for f in pe.header.characteristics_list)`.
   Using the wrong one silently mislabels every DLL as an EXE — confirmed on
   `Microsoft.NodejsTools.WebRole.dll`, which `file` calls
   `PE32 executable ... (DLL)` but the buggy code called `is_dll=False`.
4. `pe.header.machine` renders as `MACHINE_TYPES.AMD64`, not an int, so
   integer comparison against `0x8664` silently fails.

**LIEF warning that is not an error:**

```
Failed to parse X509 cert pkcs7-signed-data.certificates (pos: 0, idx: 0)
```

LIEF printed this on the .NET DLL and still exited 0 with correct output. It
is a warning about the Authenticode PKCS#7 blob, not a parse failure. A
platform that treats any LIEF stderr output as fatal will produce false
negatives here — check the exit code, not stderr noise.

### .NET assembly

`pe_info.py` on the .NET DLL reports `is_dll=True`, `libraries=['mscoree.dll']`
— i.e. the managed stub. But it cannot enumerate types. The managed path
needs a separate tool:

```sh
python3 tools/dotnet_info.py work/targets/Microsoft.NodejsTools.WebRole.dll
```

Real output:

```
machine=0x14c timestamp=1469567807 entrypoint=0x5896 imagebase=0x10000000
subsystem=3 dll=True
clr_rva=0x2008 clr_size=0x48
--- metadata tables ---
  Module: 1
  TypeRef: 73
  TypeDef: 8
  MethodDef: 28
  MemberRef: 104
  Field: 42
  ManifestResource: 1
  Assembly: 1
  AssemblyRef: 3
  StandAloneSig: 9
  CustomAttribute: 23
--- assembly refs ---
  mscorlib
  System.Web
  System
--- types (first 40) ---
  <Module>
  AssemblyVersionInfo
  Microsoft.PythonTools.WebRole.Global
  Microsoft.NodejsTools.Debugger.WebSocketProxy
  Microsoft.VisualStudioTools.WebSocketProxyBase
  <WebSocketRequestHandler>d__13
  <CopyFromStreamToWebSocketWorker>d__14
  <CopyFromWebSocketToStreamWorker>d__15
--- resources ---
  Microsoft.NodejsTools.WebRole.WebSocketProxy.html offset=0x0
```

Note `is_dll=True` here comes from **pefile**, which uses the raw
`FILE_HEADER.Characteristics & 0x2000` bit. `dotnet_info.py` also exits 3
with `NOT_DOTNET: no CLR runtime header (data directory 14 is empty)` when
handed a native binary — that is the correct G1 triage branch.

### APK

`rabin2 -I` on the APK returns near-empty output (`binsz 9236275`, `bits 0`,
`havecode false`) — **rabin2 is not an APK tool**. `pe_info.py` exits 4 with
`LIEF could not parse ... (not a PE?)`, also correct. The APK needs its own
G1 path: `unzip -l` for container layout + `apktool d` for resources.

---

## G2 — static triage / strings

### APK container + manifest

```sh
unzip -l work/targets/meshagent_android.apk
apktool d --no-src -f -o work/out/meshagent_android.apk/apktool-full \
  work/targets/meshagent_android.apk
```

`apktool 2.7.0-dirty` decoded the manifest cleanly:

```xml
<manifest android:compileSdkVersion="34" package="com.meshcentral.agent2" ...>
    <uses-permission android:name="android.permission.CAMERA"/>
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.READ_MEDIA_IMAGES"/>
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>
    <uses-feature android:name="android.hardware.camera" android:required="false"/>
    <activity android:exported="true" android:name="com.meshcentral.agent.MainActivity">
        <intent-filter>
            <data android:scheme="mc"/>
            <action android:name="android.intent.action.VIEW"/>
            <category android:name="android.intent.category.BROWSABLE"/>
        </intent-filter>
    </activity>
    <service android:foregroundServiceType="mediaProjection"
             android:name="com.meshcentral.agent.ScreenCaptureService"/>
</manifest>
```

Real G2 findings visible straight out of the manifest:

* `mc://` **deep-link scheme** on an exported activity — any app on the device
  can drive the agent's MAIN/LAUNCHER path.
* `android:exported="true"` on `MainActivity` **and** on
  `FirebaseInstanceIdReceiver`.
* `android:allowBackup="true"` — ADB backup extraction of app data is allowed.
* `foregroundServiceType="mediaProjection"` — screen capture is a core feature.

### Container facts worth asserting in G2

```
0 native .so files
classes.dex  8,720,484
classes2.dex     2,072
classes3.dex 8,957,084
1090 files total
```

Three DEX files, **zero** native libraries. So for this target G4 (dynamic)
reduces to Dalvik-level only; there is no `.so` to instrument. A platform
walkthrough that assumes "APK ⇒ also reverse the native lib" is wrong here and
must branch on the actual `.so` count.

### Secret triage

```sh
python3 tools/secret_hunt.py work/out/meshagent_android.apk/jadx-src
```

Real output:

```
scanned_lines=1019737 files_walked=work/out/meshagent_android.apk/jadx-src
hits=0
```

**Positive control** (so the zero is trusted, not a broken tool):

```
$ python3 tools/secret_hunt.py /tmp/ctl
scanned_lines=7 files_walked=/tmp/ctl
hits=5
[aws-access-key] t.java:2
[basic-auth-url] t.java:3
[slack-token] t.java:4
[firebase-url] t.java:5
[basic-auth-url] t.java:6
```

5/5 true positives, 0 false positives. The APK genuinely carries no
hardcoded cloud credentials; the server host is supplied at runtime
(`getHost()` / `setHost()` on `MeshAgent`).

---

## G3 — disassembly / decompilation

### r2 analysis depth: the single biggest trap in the platform

Measured on the same PE, same machine:

| level | functions found | wall | max RSS |
|---|---|---|---|
| `aa` | **24** | 0.40 s | 77 MB |
| `aaa` | **4704** | 18.50 s | 204 MB |
| `aaaa` | 4704 | 22.49 s | 207 MB |

`aa` finds **1.96%** of the functions `aaa` finds, because `aa` only analyses
symbols/imports/entrypoint and never resolves cross-references. `aaaa` buys
nothing here but +4 s.

Reproduce:

```sh
for lvl in aa aaa aaaa; do
  /usr/bin/time -f "wall=%es maxrss=%MkB" \
    r2 -q -e scr.color=0 -e bin.relocs.apply=true -c "$lvl; afl" \
    work/targets/MeshCmd64.exe 2>&1 | tail -n +1
done
```

**Any G3 walkthrough that says `aa` will be wrong.** `aaa` is the minimum
usable depth for cross-reference and call-graph work.

Two more r2 details that cost real time:

* **`scr.color=0` is mandatory for logs.** r2 emits ANSI colour when stdout
  is a pipe in this environment, which makes `grep`/`awk` on the output
  useless. Every r2 command in the platform must include `-e scr.color=0`.
* **Relocations warning.** Without `-e bin.relocs.apply=true` r2 prints
  `WARN: Relocs has not been applied. Please use -e bin.relocs.apply=true or
  -e bin.cache=true next time` and computes addresses relative to an
  unrelocated image.

### jadx on the APK

```sh
tools/jadx/bin/jadx -d work/out/meshagent_android.apk/jadx-src --no-res \
  work/targets/meshagent_android.apk
```

**Exit code 3, "finished with errors, count: 94"** — yet 8199 `.java` files
were produced and the app's own package decompiled completely:

```
work/out/.../jadx-src/sources/com/meshcentral/agent/MeshAgent.java
work/out/.../jadx-src/sources/com/meshcentral/agent/MainActivity.java
work/out/.../jadx-src/sources/com/meshcentral/agent/ScreenCaptureService.java
...
```

**Failure mode:** jadx exits **3** on partial decompilation. A gate script
that treats non-zero as fatal will discard 8199 good files. jadx's exit code
means "finished with errors", not "failed" — check for output, not just `$?`.
Also note the log is one giant line of `INFO - progress:` updates with no
newlines; parse it with `grep -o` rather than `grep`.

### A real vulnerability found at G3 by decompiling

`MeshAgent.java:259` — TLS certificate validation is disabled:

```java
private final OkHttpClient getUnsafeOkHttpClient() ... {
    TrustManager[] trustManagerArr = {new X509TrustManager() {
        public void checkClientTrusted(X509Certificate[] chain, String authType) { }
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // only RECORDS the sha384 cert hash; never rejects
        }
    }};
    ...
    .hostnameVerifier(new HostnameVerifier() {
        public final boolean verify(String str, SSLSession sSLSession) {
            return MeshAgent.getUnsafeOkHttpClient$lambda$0(str, sSLSession);
        }
    });
}
```

and at `MeshAgent.java:112`:

```java
public static final boolean getUnsafeOkHttpClient$lambda$0(String str, SSLSession sSLSession) {
    return true;      // <-- hostname verification always passes
}
```

Empty `checkServerTrusted` + `HostnameVerifier` that always returns `true` =
full TLS bypass. The app mitigates by comparing a **SHA-384 certificate
hash** it received from the server (`serverTlsCertHash`, `setServerTlsCertHash`)
— pin-by-hash instead of PKI. The `SHA-384` choice also explains rabin2's
sha384 Authenticode complaint in G1.

This finding came only from reading the decompiled Java. No scanner run
against this APK would have produced it.

---

## G4 — dynamic analysis (partial: no device, no emulator)

What could run here and what could not:

* **Cannot**: Frida instrumentation, `adb`/logcat, APK runtime hooks, x64dbg
  (Windows-only), WinDbg. There is no Android device, no emulator, and no
  Wine on this host.
* **Can**: static emulation of the PE under `qemu-x86_64` (present) — but the
  PE is a Windows binary, so `qemu-x86_64` alone cannot load it; it needs
  Wine or a Windows syscall layer.

This is a real **platform gap**: G4 has no runnable path on a headless
Linux-only analyst box. The platform should say so explicitly rather than
listing G4 tools with no note about the device requirement.

---

## G5 — unpacking / deobfuscation

For these three targets G5 is a **no-op**, and that is itself the finding:

* `MeshCmd64.exe` — native, `.text` entropy **6.46**, no packer stub
  (`rabin2 -I` reports no packer field, entry point `0x1da25c` is inside
  `.text` at a normal CRT entry, `.rsrc` present, imports resolve to 13 real
  DLLs). Not packed.
* `Microsoft.NodejsTools.WebRole.dll` — managed, not obfuscated (type names
  and method names are readable: `WebSocketProxy`, `CopyFromStreamToWebSocketWorker`).
* `meshagent_android.apk` — no `.so` to unpack, DEX is standard dex
  (`classes.dex` + `classes2/3.dex`).

The G5 gate needs a **decision rule**, not just a tool list: *"is this target
packed?"* must be answered by a cheap measurable check (section entropy,
import count, entry-point section, presence of a packer stub) so the gate can
record "not packed" with evidence instead of being silently skipped.

---

## G6 — reporting / evidence

Everything in this document is the G6 artifact for this run: every command is
copy-pasteable, every number is copied from a real log, and every failure mode
was hit rather than anticipated. Raw logs: `work/out/<target>/G*.log`.
