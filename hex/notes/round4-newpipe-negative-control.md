# Round 4 — NewPipe v0.29.3 (the pack's NEGATIVE CONTROL) through G0–G3

**Date:** 2026-12-02 (round 4)
**Target:** <https://github.com/TeamNewPipe/NewPipe/releases/tag/v0.29.3> — `NewPipe_v0.29.3.apk`
**Authorization basis:** OPEN-SOURCE-RELEASE (GPL-3.0), official GitHub release asset.
**Why this sample exists:** the pack says "阴性结果也要记，平台不能只在有漏洞的样本上显得灵"
— a clean, popular, large app. If the platform's toolchain manufactures findings here, it is
a false-positive machine. **This sample's job is to make the platform look bad if it deserves to.**

## G0 — intake

```
size    16,980,865 bytes
sha256  0ab2b9b5103bd3173cb4540f9a2fe660d93a44ac17254e7d13b26d1d8f012192
zip entries  1325
dex      classes.dex 10,779,896 | classes2.dex 1,089,316 | classes3.dex 641,816
native   8 libs: {arm64-v8a,armeabi-v7a,x86,x86_64}/libandroidx.graphics.path.so (7–11 kB)
         {arm64-v8a,armeabi-v7a,x86,x86_64}/libsqliteJni.so (1.14–1.28 MB)
```

## G2 — static triage (dexllm 0.35.0)

```
[dexllm] load: 169.5 ms   (3 dex)
[dexllm] load_status: {"mode":"isolated","complete":true,"matches_art":true,
                        "loaded_dex_count":3,"rejected":[]}
[dexllm] classes=11501  methods=79636   (59 ms)
[dexllm] verify_report: all 3 dex valid=true, art_open=true, 0 art_deviations
```

dexllm handled a 17 MB / 3-dex / 79.6 k-method APK in **169 ms**. That is the real scale number the
intel never gave; the intel's "28 ms" was for a toy APK.

### FINDING 1 — dexllm's IOC extractor is a **false-positive machine** on a clean app

```
denoise=False: 332 indicators  (urls=188 ips=1 domains=142 emails=1 onion=0)   530 ms
denoise=True : 286 indicators  (urls=172 ips=1 domains=112 emails=1 onion=0)   301 ms
```

Sample of the `urls` bucket (denoise=True) — these are **not URLs**:

```
'http://'
'http://.css'
'http://.jpg|right|thumb|.js'
'http://An'
'http://Descriptionrelatively'
'http://UA-Compatible'
'http://according'
'http://addEventListenerresponsible'
'http://applicationslink'
'http://ator'
'http:// cript'
'http://dictionaryperceptionrevolutionfoundationpx;height:successfulsupportersmillenniumhis'
'http://encoding='
'http://imEnglish'
'http://interested'
'http://interpretation'
'http://link'
'http://mathematicsmargin-top:eventually'
'http://px'
'http://s;text-align:centerfont-weight:'
'http://staticsuggested'
'http://whether'
'http://wà¸'
'http://xt/css'
'http://www.hortcut'
'http://www.interpretation'
'http://www.text-decoration:underthe'
'https://aIn'
'https://default.url'
```

The `domains` bucket contains `'the.com'`, `'thing.org'`, `'tos.org'`, `'vnd.net'`, `'window.open'`,
`'symbol.search'`, `'www.style'`, `'www.world'`, `'well.yahoo'`, `'resolution.id'`, `'workspec.id'`,
`'2fwww.in'`, `'www.style'`.

**Root cause (measured):** dexllm scans *value strings* with loose regexes. NewPipe ships
a **word-list** string (`'timedownlifeleftbackcodedatashowonlysitecityopenjustlikefreeworktextyear…'`)
and a **locale/DTD corpus** (`http://www.w3.org/…`, `http://javax.xml.XMLConstants/property/…`), plus
the **Mozilla Rhino JavaScript engine's** day/month names. Concatenating tokens out of those
produces "URL-like" strings that no URL regex should accept.

**Verdict: dexllm's `extract_iocs` is NOT usable as a platform finding source without a
second-stage validator.** The platform must not ship it as-is. The `denoise` flag removes only
46/332 (14%) of the noise — it drops `res` package names, not this class of artefact.

**What IS usable:** the same 286 indicators, **filtered to those whose referencing method belongs
to the app's own package**, are almost all real (see the app-scoped list in the artifacts section).
So the *signal* is real; the *precision* is not. The platform rule should be:
**an IOC is a finding only if the referencing method is in the app's own package AND the value
survives a syntactic URL/host check (scheme + registrable host with a real TLD).**

### FINDING 2 — the anti-tamper keyword rules produce **false positives on substring matches**

The intel/brief says to add static discovery rules for `isDebuggerConnected`, `TracerPid`,
`ptrace`, `fopen/strstr/MD5_Init`, `System.loadLibrary`, `BaseDexClassLoader`, `frida`, `xposed`.
Run literally against NewPipe, on a clean app:

```
HIT isDebuggerConnected   ext=1
HIT frida                 str=3
HIT xposed                str=3
clean TracerPid / /proc/self/status / ptrace / test-keys / Superuser.apk
clean daemonsu / magisk / busybox / /system/xbin/su / substrate
```

Every one of the three HITs is a **false positive**:

* **`isDebuggerConnected`** — the single external ref is a *call* from
  `Lorg/acra/builder/ReportBuilder;->build(Lorg/acra/builder/ReportExecutor;)V`.
  **ACRA** (the Android Crash Report library) calls `Debug.isDebuggerConnected()` to attach
  "debugger connected" to the crash report. It is not an anti-debug check; it is a crash reporter
  collecting a diagnostic. Confirmed via `find_call_sites_to` → 1 call site, caller = `ReportBuilder.build`.
* **`frida`** — 3 hits, all substring artefacts:
  - `org/mozilla/javascript/NativeDate;->date_parseString` → the string
    `'am;pm;monday;…;friday;saturday;…'` contains **"frida"**.
  - `androidx/core/util/PatternsCompat;-><clinit>` and `org/brotli/dec/Dictionary$DataHolder;-><clinit>`
    → the same string constant pool entries / a Unicode regex.
* **`xposed`** — 3 hits, same shape:
  - `com/google/android/material/textfield/DropdownMenuEndIconDelegate;->onEditTextAttached` →
    the string **`'EditText needs to be an AutoCompleteTextView if an Exposed Dropdown Menu is being used.'`**
    contains **"xposed"**.

**Measured match semantics (dexllm `find_methods_using_strings`):**

| kw | match_type | ignore_case | hits |
|---|---|---|---|
| `frida` | contains | False | 3 |
| `frida` | contains | True | 4 |
| `frida` | equals | False/True | 0 |
| `FRIDA` | contains | False | 1 |
| `FRIDA` | contains | True | 4 |
| `Exposed` | contains | False | 1 |
| `Exposed` | contains | True | 4 |

So `match_type="equals"` **works** and suppresses both artefacts (0 hits for `frida`), but it also
suppresses the real thing when the app stores a longer string containing the keyword.
**There is no "word-boundary" match mode.** The platform therefore needs its own matcher:
a keyword rule must require the keyword to be a *delimiter-bounded token* in the string
(`\bfrida\b`), not a substring.

**Also measured:** `find_methods_using_strings` is **substring, not token**, and it matches a method if
ANY of its strings contains the keyword. `list_method_strings` on a hit returns the exact offending
string — that is the disambiguation step the platform must make mandatory
(**"a keyword hit must be shown with its containing string"**), because "frida" alone tells you nothing.

### FINDING 3 — `list_external_method_refs` needs a companion call to be meaningful

`M in ext` was **False** for `Landroid/os/Debug;->isDebuggerConnected()Z` in one query and the ref
appeared in the list in another — because `list_external_method_refs` returns
`ExternalMethodRef` objects whose `str()` form differs from the plain descriptor. **The platform
must compare on the object's own descriptor field, not on `str(obj)`**, or it will silently
miss refs. `find_call_sites_to(descriptor)` is the reliable primitive and additionally gives the
**caller** — which is what a platform finding actually needs ("this method calls the anti-debug API").

## G3 — decompilation (jadx 1.5.7) — the scale test, and a real failure

### Attempt 1 — default invocation: **SIGKILL (-9) at 448 s**

```
jadx -d OUT --no-res -q NewPipe_v0.29.3.apk
  exit = -9   (killed by SIGKILL — the OOM killer)
  elapsed = 448.3 s
  partial output: 7,228 .java files
```

Host: `MemTotal 24.5 GB`, `MemAvailable 7.7 GB` at the time. The default jadx heap is
`DEFAULT_JVM_OPTS` (no `-Xmx`), so the JVM sizes its heap at 1/4 of RAM ≈ 6 GB — but with 4
decompiling threads and 79.6 k methods it still exceeded the cgroup limit and the kernel killed it.
**A platform gate that runs `jadx` with no heap bound on a large APK will die mid-run and leave a
partial output tree that looks like success.** The platform must (a) set an explicit `-Xmx`,
(b) set `--threads-count` explicitly, (c) treat a non-zero exit as failure, and (d) **delete the
partial output** rather than analyse it.

### Attempt 2 — bounded JVM: **succeeds in 37 s**

```
JADX_OPTS=-Xmx5g jadx -d OUT --no-res --threads-count 4 NewPipe_v0.29.3.apk
  exit = 3    elapsed = 37.1 s    7,720 .java files
```

**Exit 3, not 0.** jadx reports `ERROR - finished with errors, count: 155` (156 on a re-run —
**the count is not deterministic**). With `--log-level DEBUG` the 244 ERROR lines break down as:

| kind | count | example |
|---|---|---|
| `Type inference failed` (update limit) | many | `androidx.cardview.widget.CardView.1.pathStringToNodes` — "updates count limit reached with updateSeq = 9221" |
| `JadxOverflowException` (regions stack size limit) | many | `androidx.compose.foundation.text.input.internal.selection.TextFieldSelectionState.detectTouchMode` |
| `Types fix failed` | some | `okio.Options.Companion.Pager-eLwUrMk` |
| `JadxRuntimeException` (RegionMakerVisitor / IfRegionVisitor / LoopRegionVisitor) | some | `androidx.compose.ui.node.NodeChain.structuralUpdate` |

By top-level package: **androidx 110, org 18, com 8, kotlinx 7, android 6, coil3 5, okio 2, none 88**.
**Only 6 of the 244 error lines touch the app's own package `org.schabi.newpipe`** — and those 6 are
3 distinct methods (each logged twice):
`org.schabi.newpipe.extractor.utils.jsextractor.EcmaScriptTokenStream.getToken` (region overflow),
`org.schabi.newpipe.player.mediabrowser.MediaBrowserPlaybackPreparer$extractLocalPlayQueue$1.apply`
(runtime exception), and the `MediaBrowserPlaybackPreparer` lambda.

**Verdict: on a large modern Kotlin/Compose app, jadx's errors are overwhelmingly in *library*
code, not app code.** A platform gate that reports "jadx: 155 errors" as a finding about the
target is **wrong**; the errors must be attributed to the app's own package before they mean
anything. This is a concrete, measurable platform rule.

### Output coverage

```
dexllm says the app has 1,431 classes in org.schabi.*
jadx emitted 947 of them  ->  484 missing (34%)
   e.g. App$Companion, ExitActivity$Companion, MainActivity$$ExternalSyntheticLambda1/2,
        MainActivity$1 ...
```

**The missing 484 are Kotlin `object`/`companion`/`synthetic` classes** — jadx emits the *outer*
class and folds the nested/synthetic ones in. A platform rule "count the classes jadx produced"
will under-report by ~34% on Kotlin apps. The correct denominator is the dex's own class count
(dexllm: 11,501) or the jadx-reported class total, **not the file count on disk**.

### The decompiled app source IS usable

Scanning only `org/schabi/**` for `http(s)://` literals yields the app's real endpoint set —
`https://api-v2.soundcloud.com/…`, `https://bandcamp.com/api/…`, `https://media.ccc.de/…`,
`https://charts.youtube.com/…`, `https://i.ytimg.com/vi/`, `https://framatube.org`,
`https://keepandroidopen.org/`, `https://github.com/TeamNewPipe/NewPipe/issues`, …
plus **library** strings that leaked into app code (`http://schemas.android.com/apk/preferencesearch`,
`http://xmlpull.org/v1/doc/features.html#…`).

**So the correct scoping primitive is the package prefix, not the file.** A platform finding must
say "in `org.schabi.newpipe.extractor.services.*`" — package-scoped, not file-scoped.

## G4/G5/G6

* **G4** — not run (no Android execution target on this host; same host limit as round 3).
* **G5** — **not applicable**: `verify_report()` says all three dex files are valid and
  `art_open=true` with zero ART deviations. NewPipe is not packed, not obfuscated.
* **G6** — see this file; the platform's G6 report for a clean app must say
  "0 findings, 3 library-side decompile errors, 286 raw IOC candidates of which N are app-scoped".

## Net result for the platform (negative control, as designed)

| platform capability | result on a clean app | verdict |
|---|---|---|
| dexllm load (17 MB, 3 dex) | 169 ms, 0 deviations | ✅ excellent |
| dexllm class/method census | 11,501 / 79,636 | ✅ |
| dexllm IOC extraction | 286 indicators, ~140 of them garbage | ❌ **unusable raw** |
| dexllm content-provider detection | 0 | ✅ correct silence |
| dexllm verify_report | 3/3 valid | ✅ |
| keyword anti-tamper rules (literal substring) | 3 false positives | ❌ **needs word-boundary matching** |
| `find_call_sites_to` attribution | correctly attributed the ACRA hit | ✅ |
| jadx 1.5.7 default invocation | **SIGKILL at 448 s**, partial output | ❌ **needs -Xmx + threads-count** |
| jadx 1.5.7 bounded invocation | 37 s, 7,720 files, exit 3, 155 errors (only 3 in app code) | ⚠️ usable with attribution rule |
| jadx class coverage vs dex | 947/1431 app classes (34% folded) | ⚠️ denominator must come from the dex |

**The platform is NOT "灵" on a clean app by default.** Three of its natural rule shapes produce
false positives on NewPipe. That is exactly what this control was supposed to reveal, and it is
the most valuable result of the round.

## Artifacts

```
work/samples/round4/newpipe/
  NewPipe_v0.29.3.apk
  scale_test.py         (dexllm census, IOC, keyword sweep, jadx run)
  followup.py           (call-site attribution, IOC noise, memory ceiling)
  followup2.py, followup3.py, followup4.py   (match semantics matrix)
  jadx_scale.py, jadx_err.py, jadx_errors3.py (jadx memory / error classification)
  jadx_census.py        (error-by-package, file census)
  app_census.py         (app-scoped class + endpoint census)
  jadx-debug-log.txt    (full jadx DEBUG log, 4,245 lines)
  jadx-out-A/           (7,720 .java)
```
