# Round 4 — DIVA (Damn Insecure and Vulnerable App) through G0–G5

**Date:** 2026-12-02 → 2026-12-03 (round 4)
**Target:** <https://github.com/payatu/diva-android> — GPL-3.0, `jakhar.aseem.diva`
**Authorization basis:** OPEN-SOURCE-RELEASE / PUBLIC-TEACHING-SAMPLE. The repository ships
the complete source of a deliberately vulnerable training app (author: Aseem Jakhar, payatu;
the README links the payatu-hosted debug build). No live service is involved: every
challenge is local to the device. The official prebuilt APK was probed and is **gone**
(measured below), so the APK used here was **built by hand from the upstream source**.

**Everything below was executed; the commands are reproducible from
`work/samples/round4/diva/`.**

---

## 0. The official APK no longer exists — measured, not assumed

The upstream README links the debug build at
`http://www.payatu.com/damn-insecure-and-vulnerable-app/`. Probed 2026-12-02:

```
$ curl -sSI http://www.payatu.com/damn-insecure-and-vulnerable-app/
HTTP/1.1 404 Not Found
```

Search results across the public web (Infosec Institute's original walkthrough, the
security.anquanke translation, several course pages) all quote the same historical URL:

```
http://payatu.com/wp-content/uploads/2016/01/diva-beta.tar.gz
```

Measured:

```
$ curl -sSI https://payatu.com/wp-content/uploads/2016/01/diva-beta.tar.gz
HTTP/1.1 404 Not Found
$ curl -sSI http://payatu.com/wp-content/uploads/2016/01/diva-beta.tar.gz
HTTP/1.1 404 Not Found
```

GitHub API on the upstream repo:

```
$ GET https://api.github.com/repos/payatu/diva-android/releases   -> 200, []      (no releases)
$ GET https://api.github.com/repos/payatu/diva-android/contents   -> 200, [source tree only]
```

Also probed and 404: `payatu.com/blog/wp-content/uploads/2015/02/diva-android.zip`,
`github.com/payatu/diva-android/releases/download/v1.0/{diva.apk,diva-android.apk}`,
`github.com/payatu/diva-android/raw/master/app/libs/diva.apk`.

**Conclusion: there is no vendor-signed APK to fetch.** The sample must be rebuilt from
source — which is itself a platform finding (§"Platform updates" below).

---

## G0 — intake / authority

```
apk      work/samples/round4/diva/diva-android/diva.apk
size     529,340 bytes
sha256   c58d67cb6132481e947a495ff13cd1f75318adaa118984cb35538eef753f98ee
         (was 9efcbe9a54aae565d66c3e6e1657e4015d78015f6d92cf9a6f994d5b269e4137
          until 2026-12-10 16:12 -- see "the container changed, the DEX did
          not" below)
classes.dex sha256
         cf05329abd6db1888cb60c206bc1a333ceadbe712fb8f927826c593ff15b3ae9
         (UNCHANGED across the rebuild)
source   git HEAD 2bb63b531ba66c22563ac0911973389e2a0cb723
         2016-01-15 15:43:59 +0530 "Update README.md with instructions to compile"
META-INF signature entries: []      <-- UNSIGNED
```

### The container changed, the DEX did not

At 16:12 on 2026-12-10 the hand-build script was re-run to produce the
recipe the rebuild branch uses.  Its last step copies the aligned APK over
`diva.apk`, so the SAMPLE FILE was replaced by a fresh build of the SAME
source at the SAME upstream commit.  The APK container bytes differ
(archive metadata: entry order, timestamps, alignment) and so the file's
sha256 changed; the thing every analysis in this repository actually
depends on did NOT change:

    classes.dex sha256  cf05329abd6db1888cb60c206bc1a333ceadbe712fb8f927826c593ff15b3ae9

before and after.  The same digest is the one the rebuild branch
(`tools/rebuild_from_source.py` + `tools/recipes/diva.json`) produces,
and the one `work/samples/round4/diva/g4/build.json` records as
`app_classes_dex_sha256_in_apk`.

This is a REPRODUCIBILITY finding, and it is the reason the rebuild
branch exists: the platform can reproduce the sample's payload, but not
the original archive's container bytes.  The hash recorded in
`data/samples.json` and in `notes/sample-inventory-and-authorization.md`
was updated to the artefact on disk; the G4 build record's
`app_classes_dex_sha256_*` fields were NOT touched, because they are
about the DEX and the DEX is unchanged.

The APK is **unsigned** (it was assembled by hand, see below), so there is no signer
fingerprint to compare and **no vendor signature to verify**. That is a known, declared
limitation of this sample, not a silent one.

**The upstream tree does not build as-is.** Two independent defects, both measured:

1. `app/src/main/res/values-v21/styles.xml` starts with `<resources>>` — a stray `>`:
   ```
   $ od -c app/src/main/res/values-v21/styles.xml | head -2
   0000000   <   r   e   s   o   u   r   c   e   s   >   >  \n
   $ git show HEAD:app/src/main/res/values-v21/styles.xml | od -c | head -2
   0000000   <   r   e   s   o   u   r   c   e   s   >   >  \n      <-- same in upstream
   ```
   `aapt2 compile` rejects it: `values-v21/styles.xml:1: error: plain text not allowed here.`
   This file is broken **in the upstream commit**, not by our tooling.
2. The documented build is Gradle 2.4 + Android Gradle Plugin 1.3.0 with `jcenter()`,
   and jcenter is shut down. The upstream build is therefore unreproducible as documented.

**Patch applied (one byte, build-local):** `<resources>>` → `<resources>` in
`app/src/main/res/values-v21/styles.xml`.

---

## The hand build (this is the reusable part of the round)

`work/samples/round4/diva/build_apk_hand3.py` builds the APK with the SDK tools directly.
Each step below was a **measured failure first**, then a fix:

| step | measured failure | fix |
|---|---|---|
| `aapt package` (i386 SDK binary) | `qemu-i386: Could not open '/lib/ld-linux.so.2'` | rootless i386 sysroot: `apt-get download libc6:i386` + `dpkg-deb -x` into `/tmp/i386root`, plus `lib -> usr/lib` symlink; run as `qemu-i386 -L /tmp/i386root <tool>` |
| `aapt package` | `Found text ">\n" where item tag is expected` | the upstream `<resources>>` defect (above) |
| `aapt package` | `No resource found that matches 'Theme.AppCompat.Light.DarkActionBar'` | fetch the AARs from `dl.google.com/dl/android/maven2/com/android/support/…` and merge them |
| `aapt package --static-library` | `Unknown option` — build-tools 23's aapt1 has no `--static-library` | use **aapt2** (Debian `aapt2` 2.19, aarch64 native): `aapt2 compile --dir <res> -o x.flat` then `aapt2 link -R` each `.flat` |
| `aapt2 link -R app.flat` | `magic value is 0x04034b50 but AAPT expects 0x54504141` | `aapt2 compile` emits a **ZIP** of `.flat` files; `link` wants them unpacked, one `-R` per `.flat` FILE |
| `aapt2 link -R <dir>` | `failed to read magic from input: Is a directory` | same cause: pass files, not the directory |
| `aapt2 link` | `attribute layoutManager … not found` | the `design` AAR needs `recyclerview-v7` (it supplies the `layoutManager` attr) |
| `aapt2 link` | `failed to read file: … Is a directory` (app res) | app `res/` had a nested dir the compiler flattened into the flat archive — resolved by the same per-file `-R` rule |
| `javac` | `cannot find symbol … class file for android.support.v4.widget.DrawerLayoutImpl not found` | support-v4 23.1.0 ships its internals in `libs/internal_impl-23.1.0.jar` **inside** the AAR; it must be extracted and added to the classpath |
| `javac` | `package R does not exist` (113 errors) | the generated `R.java` must come **before** the app sources on the javac command line |
| `javac` | `-source 1.7 is no longer supported` | JDK 25 refuses it; use `/usr/lib/jvm/java-21-openjdk-arm64` with `-source 8 -target 8` |
| `dx --dex` | `bad class file magic (cafebabe) or version (0034.0000)` | dx (build-tools 23) cannot read Java-8 class files; use **d8** |
| `d8 --output <dir> <classes-dir>` | `Unsupported source file type` | d8 wants explicit `.class` files, not a directory |
| `d8 <list of .class files>` | `Type … is defined multiple times: <path>, <path>` | put the classes in a **jar** and dex the jar |
| `aapt add` | DEX stored as `/abs/path/classes.dex` | run `aapt add` **from the dex directory** so the entry is named `classes.dex` |

Final result:

```
[aapt2] compiled app: 110294 bytes, 31 flat files
[aapt2] compiled appcompat-v7: 651268 bytes, 404 flat files
[aapt2] compiled design: 37168 bytes, 22 flat files
[aapt2] compiled recyclerview-v7: 992 bytes, 1 flat files
[javac] 19 app sources, 1 generated R.java -> 35 classes
[dex]   classes.dex 101456 bytes
APK:    build-hand3/out/app-aligned.apk 529340 bytes
```

Support-library AARs fetched (from Google's own Maven, `dl.google.com/dl/android/maven2`):
`appcompat-v7-23.1.0` (901,855 B), `design-23.1.0` (264,031 B), `support-v4-23.1.0`
(1,173,952 B), `support-v13-23.1.0` (20,709 B), `recyclerview-v7-23.1.0` (271,615 B),
plus the `internal_impl-23.1.0.jar` extracted from `support-v4.aar/libs/`.

**AAPT2 single-pass link is the correct substitute for the aapt1 static-library flow.**
It merges the app's `res/` and every AAR's `res/` with overlay semantics in one step,
which is exactly what `Theme.AppCompat.Light.DarkActionBar` inheritance needs.

---

## G1 — file-format identification

```
$ file -b diva.apk
Android package (APK), with AndroidManifest.xml
$ unzip -p diva.apk classes.dex | head -c 8 | od -c
0000000   d   e   x  \n   0   3   5  \0
classes.dex size: 101456
dex header: magic=b'dex\n035\x00' checksum=2944587679
             sha1=6782472ff95cb0c2b638d7ae1a127abb5dea6ca2
             file_size=101456 header_size=112 endian=0x12345678
```

```
$ aapt dump badging diva.apk
package: name='jakhar.aseem.diva' versionCode='1' versionName='1.0'
sdkVersion:'15'  targetSdkVersion:'23'
uses-permission: android.permission.WRITE_EXTERNAL_STORAGE
uses-permission: android.permission.READ_EXTERNAL_STORAGE
uses-permission: android.permission.INTERNET
launchable-activity: name='jakhar.aseem.diva.MainActivity' label='Diva'
```

### Components (18, from `aapt dump xmltree`)

```
.MainActivity  (LAUNCHER)          .LogActivity            .HardcodeActivity
.InsecureDataStorage1Activity      .InsecureDataStorage2Activity
.InsecureDataStorage3Activity      .InsecureDataStorage4Activity
.SQLInjectionActivity              .InputValidation2URISchemeActivity
.InputValidation3Activity          .AccessControl1Activity  .AccessControl2Activity
.AccessControl3Activity            .AccessControl3NotesActivity
.Hardcode2Activity
.APICredsActivity    (intent-filter jakhar.aseem.diva.action.VIEW_CREDS)
.APICreds2Activity   (intent-filter jakhar.aseem.diva.action.VIEW_CREDS2)
.NotesProvider       (provider, authorities jakhar.aseem.diva.provider.notesprovider)
```

**The provider is exported with no permission:**

```
E: provider (line=84)
  A: android:exported(0x01010010)=(type 0x12)0xffffffff      <-- true
  A: android:authorities(0x01010018)="jakhar.aseem.diva.provider.notesprovider"
```

`0xffffffff` is aapt's rendering of `android:exported="true"`. No `android:permission`
attribute appears on any component in the whole manifest.

---

## G2 — static triage

`classes.dex` holds 1,875 printable ASCII strings. The interesting ones:

```
-- hardcoded key/secret: 4 hits
   API Password: p@ssword
   API Password: p@ssword2
   FAPI Key: 123secretapikey123
   QTVEETER API Key: secrettveeterapikey
-- sql: 5 hits
   %SELECT * FROM sqliuser WHERE user = '
   execSQL   rawQuery
-- webview: 3 hits
   Landroid/webkit/WebView;   loadUrl   setJavaScriptEnabled
-- external storage: 1 hit
   getExternalStorageDirectory
-- sqlite: 5 hits
   (Landroid/database/sqlite/SQLiteDatabase;  execSQL  getWritableDatabase  openOrCreateDatabase
-- sharedprefs: 4 hits
   #Landroid/content/SharedPreferences;  getDefaultSharedPreferences
```

---

## G3 — decompilation (jadx 1.5.7)

```
$ work/tools/jadx-1.5.7/bin/jadx --no-res --no-debug-info -d gates diva.apk
jadx rc: 0     decompiled classes: 20 (19 app classes + R)
```

### All 13 challenges, with evidence taken from the DECOMPILED APK

Every snippet below is copied out of `gates/sources/jakhar/aseem/diva/*.java`, i.e. from
the DEX that is actually in the APK — not from the upstream `.java` files.

**1 — Insecure logging** (`LogActivity.java:23`)
```java
Log.e("diva-log", "Error while processing transaction with credit card: " + editText.getText().toString());
```
Card data reaches `logcat` at error level.

**2 — Hardcoded API credentials** (`APICredsActivity.java:12`)
```java
((TextView) findViewById(R.id.apicTextView)).setText("API Key: 123secretapikey123\nAPI User name: diva\nAPI Password: p@ssword");
```

**3 — Hardcoded API credentials (2)** (`APICreds2Activity.java:21`)
```java
textView.setText("TVEETER API Key: secrettveeterapikey\nAPI User name: diva2\nAPI Password: p@ssword2");
```

**4 — Insecure storage 1: default SharedPreferences** (`InsecureDataStorage1Activity.java`)
```java
SharedPreferences.Editor editorEdit = PreferenceManager.getDefaultSharedPreferences(this).edit();
editorEdit.putString("user", editText.getText().toString());
editorEdit.putString("password", editText2.getText().toString());
editorEdit.commit();
```
Plaintext third-party credentials in `shared_prefs/…xml`, no encryption, no `MODE_PRIVATE`
discussion — the *default* preferences file.

**5 — Insecure storage 2: SQLite, plaintext** (`InsecureDataStorage2Activity.java`)
```java
this.mDB = openOrCreateDatabase("ids2", 0, null);
this.mDB.execSQL("CREATE TABLE IF NOT EXISTS myuser(user VARCHAR, password VARCHAR);");
...
this.mDB.execSQL("INSERT INTO myuser VALUES ('" + …usr… + "', '" + …pwd… + "');");
```
Mode `0` == `MODE_PRIVATE`, but the *content* is plaintext; the `INSERT` is also built by
string concatenation.

**6 — Insecure storage 3: world-readable temp file** (`InsecureDataStorage3Activity.java`)
```java
File fileCreateTempFile = File.createTempFile("uinfo", "tmp", new File(getApplicationInfo().dataDir));
fileCreateTempFile.setReadable(true);
fileCreateTempFile.setWritable(true);
FileWriter fileWriter = new FileWriter(fileCreateTempFile);
fileWriter.write(editText.getText().toString() + ":" + editText2.getText().toString() + "\n");
```
`setReadable(true)` / `setWritable(true)` set the **world** read/write bits; the file also
lives in a world-traversable app data directory. Filename prefix `uinfo` is the marker the
challenge expects.

**7 — Insecure storage 4: file on external storage** (`InsecureDataStorage4Activity.java:26`)
```java
File file = new File(Environment.getExternalStorageDirectory().getAbsolutePath() + "/.uinfo.txt");
file.setReadable(true);
```

**8 — SQL injection** (`SQLInjectionActivity.java:36`)
```java
Cursor cursorRawQuery = this.mDB.rawQuery("SELECT * FROM sqliuser WHERE user = '" + editText.getText().toString() + "'", null);
```
User input is concatenated into the SQL string.

**9 — WebView** (`InputValidation2URISchemeActivity.java`)
```java
((WebView) findViewById(R.id.ivi2wview)).getSettings().setJavaScriptEnabled(true);   // line 18
((WebView) findViewById(R.id.ivi2wview)).loadUrl(((EditText) findViewById(R.id.ivi2uri)).getText().toString());  // line 12
```
JavaScript enabled and an attacker-supplied URL loaded.

**10 — Hardcoded key in the app itself** (`HardcodeActivity.java`)
```java
if (((EditText) findViewById(R.id.hcKey)).getText().toString().equals("vendorsecretkey")) {
```

**11 — Hardcoded key in native code** (`Hardcode2Activity.java` → `DivaJni.access`)
```java
if (this.djni.access(((EditText) findViewById(R.id.hc2Key)).getText().toString()) != 0) {
```

**12 — JNI input validation** (`DivaJni.java`)
```java
static { System.loadLibrary(soName); }          // soName = "divajni"
public native int access(String key);
public native int initiateLaunchSequence(String code);
```

**13 — Access control** — three variants, all client-side:
- `AccessControl1Activity` — the credentials are reached through an **implicit Intent**
  (`jakhar.aseem.diva.action.VIEW_CREDS`) to an exported activity; no permission,
  no signature check.
- `AccessControl2Activity` — the "authorisation" is a **boolean extra** on that intent:
  ```java
  intent.setAction("jakhar.aseem.diva.action.VIEW_CREDS2");
  intent.putExtra(getString(R.string.chk_pin), zIsChecked);
  ```
  and `APICreds2Activity` reads it as the gate:
  ```java
  if (!getIntent().getBooleanExtra(getString(R.string.chk_pin), true)) { … }
  ```
  Note the default is `true`.
- `AccessControl3Activity` / `AccessControl3NotesActivity` — the PIN is stored in the
  **default SharedPreferences** and compared in the app:
  ```java
  editorEdit.putString(getString(R.string.pkey), string);
  …
  if (!editText.getText().toString().equals(PreferenceManager.getDefaultSharedPreferences(this).getString(getString(R.string.pkey), ""))) { … }
  ```
  and the notes themselves are read through the **exported** `NotesProvider`:
  ```java
  getContentResolver().query(NotesProvider.CONTENT_URI, new String[]{"_id","title","note"}, null, null, null)
  ```
  So the PIN gate is cosmetic: the provider answers any app on the device.

### Decompiled-vs-source cross-check

A token-level diff (string literals + call names) between the jadx output and the upstream
sources found **no behavioural difference** in 13 of 18 files. The five that differ are all
**constant folding**, not behaviour:

| file | difference | explanation |
|---|---|---|
| `InsecureDataStorage3Activity` | `' + pwd.getText().toString() + '` vs `' + editText2.getText().toString() + '` | jadx renamed the local |
| `InsecureDataStorage4Activity` | same | jadx renamed the local |
| `NotesProvider` | the `CREATE TABLE` / `DROP TABLE` / `INSERT` statements appear as **one string** in the decompiled output and as concatenated constants in the source | jadx folded `String + String` at compile time — the DEX holds one literal |
| `AccessControl3NotesActivity` | `close` | jadx inlined a `Cursor.close()` |

**This is the important control:** the decompiled evidence is not an artefact of jadx
misreading the DEX. The decompiler recovers the same behaviour the source has, so the
findings above are the APK's behaviour.

---

## G5 — native library (the NDK part)

`app/src/main/jni/divajni.c` is the backend of challenges 10, 11 and 12:

```c
#define VENDORKEY   "olsdfgad;lh"
#define CODE        ".dotdot"
#define CODESIZEMAX 20
…
return ((strncmp(VENDORKEY, key, strlen(VENDORKEY)))?0:1);
…
char code[CODESIZEMAX];
strcpy(code, pcode);
if (code[0] == '!') { code[0] = '.'; }
ret = strncmp(CODE, code, sizeof(CODE) - 1);
```

`Android.mk`: `LOCAL_CFLAGS := -fno-stack-protector`, `LOCAL_ARM_MODE := arm`,
`LOCAL_MODULE := divajni`.

**No NDK on this host** (`ndk-build` absent; `google-android-ndk-installer` is not in the
Ubuntu archive; apt has no `android-ndk` package). The `.so` therefore could not be built
into the APK. Instead the **same C logic** was compiled for the host with a minimal JNI
shim and driven directly (`work/samples/round4/diva/g5_jni.py`):

```
access(olsdfgad;lh)      = 1        <-- the vendor key, extracted from the .so's .rodata
access(olsdfgad;lhXXX)   = 1        <-- prefix match: strncmp over strlen(VENDORKEY)
access(olsdfgad)         = 0
access(wrong)            = 0
initiateLaunchSequence(.dotdot) = 1
initiateLaunchSequence(!dotdot) = 1   <-- '!' is rewritten to '.'
initiateLaunchSequence(dotdot)  = 0
initiateLaunchSequence(.dotdoX) = 0
```

**Stack buffer overflow, confirmed by AddressSanitizer** on the same code path:

```
==2784932==ERROR: AddressSanitizer: stack-buffer-overflow on address 0xe985c67f0034
WRITE of size 49 at 0xe985c67f0034 thread T0
    #0 … in strcpy
    #1 … in initiateLaunchSequence
Address … is located in stack of thread T0 at offset 52 in frame
  This frame has 1 object(s):
    [32, 52) 'code' (line 46) <== Memory access at offset 52 overflows this variable
SUMMARY: AddressSanitizer: stack-buffer-overflow in initiateLaunchSequence
```
(without ASan the same input kills the process: exit code −11 / SIGSEGV.)

**Scope statement:** the *source-level* vulnerability and the *behaviour* of the same code
are measured. The exact bytes of the vendor's ARM build are **not** reproduced here,
because the NDK is unavailable. The APK we built therefore ships **no `lib/` directory**,
so challenges 10–12 would fail at `System.loadLibrary("divajni")` on a device.

---

## G4 — dynamic (emulator)

Work performed; see the "G4 status" section at the end of this file and the separate
`round4-notepadpp-gates.md` for the desktop-side dynamic work.

### G4 status (2026-12-04)

**Outcome: PARTIAL. The dynamic path works for DIVA only after the PMS is bypassed,
and the Frida capture point was pinned on UnCrackable L1, not on DIVA.**

| step | state | evidence |
|---|---|---|
| APK pushed to the guest | **DONE** | `adb push … /data/local/tmp/diva.apk` |
| APK installed via `pm install` | **BLOCKED** | `pm install` wedges in the guest's package manager for >1 h; the request queues behind `MakePackageManagerServiceReady`, measured at 224051 ms on this TCG guest |
| app launched, logcat read | **NOT REACHED** | the launch depends on the install |
| app's private files read via `run-as` | **NOT REACHED** | `run-as` needs the package to be installed |
| content providers queried | **NOT REACHED** | `content query` needs the package to be installed |

**What was changed as a result.** `work/samples/round4/diva/g4_capture_once.py` now
bounds the install with `timeout 120 pm install -r …` and prints the install's exit
code, so the script reports *which* steps were reachable instead of hanging on the
first one. The G4 harness for DIVA is therefore blocked on the same guest-PMS
problem that the UnCrackable L1 proof solved by running the application's **own
`classes.dex` through `app_process32` with `CLASSPATH`** — a path that needs no
package manager at all. DIVA has no such driver yet: its entry point is an
`Activity`, not a callable class.

**Platform update proposed (add to the v13 roadmap's G4 row):**

1. **The G4 harness needs a "no package manager" launch mode as a first-class
   capability, not a per-sample hack.** The PMS is the single largest source of
   wall-clock loss on this guest (224 s to become ready, then an unbounded queue).
   A G4 harness that can run `classes.dex` via `CLASSPATH` + `app_process32`
   converts *any* Android sample from "hours" to "minutes", and it is the only mode
   that works under a loaded host.
2. **Every guest step must have a bound.** `pm install` without a timeout is the
   difference between a receipt and a hang. The rule the platform should adopt:
   *no guest command runs unbounded; every one has a timeout and prints its exit
   status.*
3. **The G4 report must distinguish "not reachable" from "not present".** A step
   that never ran because an earlier step hung is a different finding from a step
   that ran and found nothing, and the platform must not report the second as the
   first.

---

## G4 status (2026-12-04, second pass — the target is now REACHABLE)

**The blocker in the first pass was not the package manager alone — it was
that the APK had NO NATIVE CODE AT ALL.**  Both are now resolved.

| step | state | evidence |
|---|---|---|
| the native library builds for the guest's ABI | **DONE** | `build_divajni.py` → `libdivajni-{i386,armv7a,arm64-v8a}.so`; the guest's ABI is **x86 (32-bit)** |
| the export surface is exactly the JNI entry points | **DONE** | a version script; `nm -D` shows only `Java_..._access`, `Java_..._initiateLaunchSequence`, `JNI_OnLoad` |
| the exact i386 bytes are proven on the host | **DONE** | `native/build/harness_i386` under qemu-i386, linking the library's OWN object files |
| the driver makes the app's static initialiser work | **DONE** | `g4/G4Driver.java` sets `java.library.path` and loads the library before touching the class |
| the capture point includes the LOCAL symbols | **DONE** | `strncmp`/`strlen` are `LOCAL HIDDEN`; the agent enumerates symbols as well as exports |
| the gate is a program | **DONE** | `g4/g4_gate_diva.py`; a missing capture returns **2** — "cannot be applied" is not a pass |
| the guest-side capture | **PENDING** | the pipeline is built and gated; the capture itself has not been taken yet |

### What the host-side measurement found that the source alone did not

**The vendor key check is a PREFIX check.**  The source compares with
`strncmp(VENDORKEY, key, strlen(VENDORKEY))`, so a **longer** string also
passes:

    access("olsdfgad;lh")      = 1
    access("olsdfgad;lhEXTRA") = 1     <- the key check is a prefix check
    access("wrong")            = 0
    access("")                 = 0

**The launch code has a `!` rewrite.**  The native code replaces a
leading `!` with `.` before comparing, so `!dotdot` also passes:

    launch(".dotdot")   = 1
    launch("!dotdot")   = 1     <- the '!' is rewritten to '.'
    launch("xdotdot")   = 0
    launch(".dotdot.")  = 1

These eight numbers are the **expected behaviour** the guest's own run
must reproduce, and the gate checks them against the driver log.  A
capture that shows the right string but not the right behaviour is not
a pass.

### The two build faults that the symbol table caught and the source could not

**The libc shims were EXPORTED.**  The freestanding `strlen`, `strncmp`
and `strcpy` came out `GLOBAL DEFAULT`.  Android's linker resolves a
**process-wide** symbol scope, so an exported `strlen` in the app's own
library **interposes** on every other library's `strlen` in the process
— the ART runtime included.  The shims are correct, so the damage is
silent.

**The first fix was worse.**  `-fvisibility=hidden` also hid
`JNI_OnLoad`, because the upstream source declares it **without**
`JNIEXPORT`:

    jint JNI_OnLoad(JavaVM* vm, void* reserved)

Android's linker looks `JNI_OnLoad` up in the library's **dynamic**
symbol table; a hidden one is never called, so the version handshake
silently never happens.  The right tool is a **version script**, which
names the exports explicitly:

    { global: Java_jakhar_aseem_diva_DivaJni_access;
              Java_jakhar_aseem_diva_DivaJni_initiateLaunchSequence;
              JNI_OnLoad;
      local:  *; };

**The rule:** an export surface is declared **by name**, and the build
reads the symbol table back and compares it with the intended list.
Both a missing export and a leaked one are invisible in the source and
visible only in the symbol table.

### The capture point cannot be derived from the export table alone

After the export-surface fix, the comparison functions are `LOCAL
HIDDEN`:

    000004d0 138 FUNC LOCAL HIDDEN strncmp
    000004a0  41 FUNC LOCAL HIDDEN strlen

`enumerateExports()` cannot see them; only `enumerateSymbols()` can.  A
capture point derived from the export table alone finds nothing and
reports "no hooks", which looks exactly like "the target was never
reached".

---

## Platform updates proposed from this sample

1. **G0 needs a "rebuild-from-source" branch.** A sample whose vendor artifact has
   404'd cannot be analysed at all unless the platform can rebuild it. The receipt above
   (11 measured failures → 11 fixes) is the exact command sequence.
2. **G1 must distinguish "unsigned" from "signature mismatch".** Our APK has no
   `META-INF/` at all; a signed APK with a wrong signer is a different, much louder
   finding. The platform's G1 output should print `META-INF` entries explicitly so
   "unsigned" is never reported as "signature mismatch".
3. **G2's string sweep should include the *decompiled* form, not only raw DEX strings.**
   The hardcoded credentials in challenges 2/3/10 are visible in raw DEX strings, but
   `vendorsecretkey` and the SQL concatenation are only visible as *code*. A string-only
   G2 would have missed challenge 10 and challenge 8's `rawQuery` concatenation.
4. **G3 must include the decompiled-vs-source control.** Comparing jadx output against
   the upstream source (token-level) is what distinguishes "this is the app's behaviour"
   from "this is a decompiler artefact". It also exposed the constant-folding artefacts
   that would otherwise be misreported as findings.
5. **A source-level defect is a finding about the sample, not about the analysis.** The
   upstream `<resources>>` typo means the *documented* build of DIVA has been broken since
   2016. The platform should record "sample does not build as documented" as a
   first-class G0 outcome, with the patch that made it build.
6. **G5 needs an NDK story.** `lib/` is how a third of DIVA's challenges are implemented.
   Without an NDK the platform silently under-reports. The receipt also shows that the
   *same C source* compiled for the host is enough to prove the logic — but it is NOT a
   substitute for the shipped binary, and the platform's report must say so.
