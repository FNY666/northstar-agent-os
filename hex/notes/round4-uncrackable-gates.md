# Round 4 — OWASP UnCrackable Level 1/2/3 through G0–G6

**Date:** 2026-12-02 (round 4, platform self-iteration window)
**Analyst:** platform window (Muse's own workbench)
**Target source:** <https://github.com/OWASP/owasp-mstg> — `Crackmes/Android/Level_0{1,2,3}/UnCrackable-Level{1,2,3}.apk`
**Authorization basis:** OPEN-SOURCE-RELEASE / public challenge. The MSTG repository is Apache-2.0 and OWASP
publishes these APKs *as teaching crackmes*; the pack's rule ("只从官方页下，别用第三方 APK 站") was honoured —
all three bytes came from `raw.githubusercontent.com/OWASP/owasp-mstg/master/...`, no third-party APK mirror.
Downloaded over HTTPS with `urllib.request.urlretrieve`; no third-party repack.

## G0 — intake / triage

| file | size | md5 | sha1 | sha256 |
|---|---|---|---|---|
| UnCrackable-Level1.apk | 66,651 | `6aa29e071a3e12f5122a3cfe2354a53c` | `85a5cf85a6b31cd020ee9d4a55b805a8dc6770cc` | `1da8bf57d266109f9a07c01bf7111a1975ce01f190b9d914bcd3ae3dbef96f21` |
| UnCrackable-Level2.apk | 901,022 | `f9f31bfe8df27eb74cdb8f14fd7c85df` | `f9b4d88a7e0c99f3007579622be9255ca26833ff` | `4c7980ef1f6cc29508f38417c2a5b5b7721eeb4a3d7f00a0c1a08f5192fa6ddd` |
| UnCrackable-Level3.apk | 1,460,555 | — | — | `6827f776b7d2844342711be6f13695ae8d1a5f209fc0072dbaf8b85e2fcff4b7` |

Real command (the download + hash step is the platform's G0 script):

```
python3 - <<'EOF'
import urllib.request, hashlib, os
base=".../round4/uncrackable"
for lvl in (1,2,3):
    u=f"https://raw.githubusercontent.com/OWASP/owasp-mstg/master/Crackmes/Android/Level_0{lvl}/UnCrackable-Level{lvl}.apk"
    urllib.request.urlretrieve(u, os.path.join(base,f"UnCrackable-Level{lvl}.apk"))
EOF
```

Zip structure (G0 payload census):

* **L1** — 13 entries, `classes.dex` **5,528 B**. No `lib/`, no `assets/`. A stub app.
* **L2** — 414 entries, `classes.dex` **720,084 B**, `lib/{arm64-v8a,armeabi-v7a,x86,x86_64}/libfoo.so` (13.9–14.4 kB each).
* **L3** — `classes.dex` **1,934,860 B**, `lib/{arm64-v8a,armeabi-v7a,x86,x86_64}/libfoo.so`
  (22,084–26,816 B), plus a stray `lib/arm64-v8a/.DS_Store` (6,148 B) — a macOS packaging artefact,
  harmless but a good "ZIP hygiene" signal.

## The DEX engine question: dexllm 0.35.0 vs androguard 4.1.4

The intel/brief claims for dexllm: "APK load ~28 ms (~100× androguard), per-method decompile 4.5× faster".
Measured on this host (aarch64, Python 3.14.4), same file, same clock:

```
# dexllm
dk = dexllm.DexKit(APK)     -> 0.7 ms   (warm: 0.8 ms, second run 7.5 ms first-call)
dk.list_classes()            -> 7
dk.list_methods()            -> 55

# androguard
apk = AG(APK)                -> 17.5 ms
d   = DEX(apk.get_dex())     ->  3.0 ms
classes 7, methods 55
```

**Finding: the "~100× faster than androguard" claim does not reproduce as stated.**
dexllm loads in **0.7 ms** vs androguard's **20.5 ms** (APK open + DEX parse) = **~29×**, not 100×.
Against androguard's DEX parse alone (3.0 ms) it is ~4×. The 28 ms figure in the intel is also wrong for
this file: dexllm's *whole* load (open zip + parse dex + index) is **0.7 ms**, 40× faster than the intel's
own quoted number. Both intel numbers are off in opposite directions; the tool is much faster than claimed
on load and much less differentiated than claimed *relative to androguard*.

Method-level decompile: dexllm's `decompile_method` returned in **0.1–2.7 ms** per method
(the two crypto helpers: 0.6 ms and 2.7 ms). androguard's decompiler was not compared directly —
it needs `androguard decompile` CLI + a separate JADX-backed path; recorded as **not measured** rather
than assumed.

**Failure mode found (important for the platform):** `dexllm.extract_iocs()` raised
`ModuleNotFoundError: No module named 'tldextract'` on a clean install — **tldextract is an undeclared
runtime dependency** of the IOC extractor. The platform's DEX-engine install recipe must include it or
the IOC feature fails at call time, not at import time. Second failure mode: `dexllm` ships no wheels for
this platform for the C++ core — pip **built the wheel from source** (2.0 MB, cp314-cp314-linux_aarch64).

## G1 — file format ID

* APKs are ZIP + binary `AndroidManifest.xml` + `resources.arsc` + `classes.dex`.
* L1 `classes.dex` is **5,528 B** — the app's entire logic.
* L2/L3 native code is **ELF 64-bit LSB, AArch64** (`lief`: `machine=ARCH.AARCH64`, `entry=0x8a0` for L2,
  `0xe10` for L3), with `.note.android.ident` (NDK r19c-era clang 7.0.2, "Android (4751641 based on r328903)").

L2 `libfoo.so` (arm64-v8a) section table (LIEF, G1):

```
.note.gnu.build-id 36  .hash 168  .dynsym 552  .dynstr 308  .gnu.version 46
.gnu.version_r 32   .rela.dyn 72   .rela.plt 264  .plt 208
.text 1528 (entropy 5.222)  .rodata 16 (3.453)  .eh_frame_hdr 964  .eh_frame 2920
.note.android.ident 152  .fini_array 16  .dynamic 464  .got 120  .data 8  .bss 8
```

imports (11): `__cxa_atexit __cxa_finalize __stack_chk_fail _exit fork getppid
pthread_create pthread_exit ptrace strncmp waitpid`

L3 `libfoo.so` (arm64-v8a): `.text` 9,876 B, `.rodata` 149 B, `.init_array` 8 B; imports 19 —
adds `fopen fgets fclose strstr strncpy raise usleep malloc __android_log_print`.

## G2 — static triage / strings

`dexllm` value strings for L1 (25 total) — the whole secret surface in one list:

```
'AES/ECB/PKCS7Padding', 'AES', 'PATH', ':', 'su', 'test-keys',
'/system/app/Superuser.apk', '/system/xbin/daemonsu', '/system/etc/init.d/99SuperSUDaemon',
'/system/bin/.ext/.su', '/system/etc/.has_su_daemon', '/system/etc/.installed_su_daemon',
'/dev/com.koushikdutta.superuser.daemon/',
'This is unacceptable. The app is now going to exit.', 'OK',
'Root detected!', 'App is debuggable!', 'Success!', 'This is the correct secret.',
'Nope...', "That's not it. Try again.",
'8d127684cbc37c17616d806cf50473cc',
'5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=', 'CodeCheck', 'AES error:'
```

`dexllm.extract_iocs(dk, with_xref=True)` → **all five categories empty** (`urls/ips/domains/emails/onion`).
Correct here — L1 has no network IOCs. `detect_content_providers(dk, with_xref=True)` → `[]`. Correct here too.
**This is the "negative result" case the pack asks for: dexllm's IOC/provider features produced no
false positives on a clean app.**

`dexllm.find_methods_using_strings([...])` is **substring-matched and method-scoped** — this is the
cheapest static-discovery primitive the platform should adopt:

```
'su'      -> 2  [a/c;->a()Z, a/c;->c()Z]        # PATH scan + su file list
'test-keys' -> 1  [a/c;->b()Z]
'Superuser.apk' -> 1 [a/c;->c()Z]
'8d127684cbc37c17616d806cf50473cc' -> 1 [uncrackable1/a;->a(String)Z]
'AES/ECB/PKCS7Padding' -> 1 [a/a;->a([B[B)[B]
```

**Failure mode:** `find_methods_by_name("isDebuggerConnected", match_type="contains")` returns **0**,
and `find_methods_using_strings(["/proc/self/status"])` returns 0 — correct for L1, but it shows
`find_methods_by_name` searches *method names defined in the app*, not methods *called by* the app.
For "does the app call `Debug.isDebuggerConnected`" the right primitive is
`list_external_method_refs()` (L1: 37 refs, framework-only) or `find_call_sites_to()`.
**A platform rule that searches for `isDebuggerConnected` as a method name will miss every real app** —
the anti-tamper keyword must be searched in the *external-reference* list.

## G3 — decompilation

### Level 1 — secret in the DEX (AES-ECB)

`dexllm` decompiled every class. The chain:

```
MainActivity.verify(View)
  -> sg.vantagepoint.uncrackable1.a.a(String)Z
        key = hexdecode("8d127684cbc37c17616d806cf50473cc")     [a.b(String)->byte[]]
        ct  = Base64.decode("5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=")
        pt  = AES/ECB/PKCS7Padding decrypt(key, ct)             [sg.vantagepoint.a.a(byte[],byte[])]
        return input.equals(new String(pt))
```

Solved offline (`decrypt_l1_secret.py`):

```
key  : 8d127684cbc37c17616d806cf50473cc (16 bytes)
ct   : e5426215cb5b9a06c3a0b5e6a4bd769a49e8f074f82eff1d95ab7c17147618e7 (32 bytes)
plaintext (secret): 'I want to believe'
```

**UnCrackable L1 secret = `I want to believe`.**

Cross-check performed: the AES key is **not** md5/sha1/sha256 of the secret, of `p4ssw0rd`, or of any of
13 salted/prefixed variants I tried (`key_derivation_probe2.py`: "no trivial hash match found"). The key is
an opaque literal in the dex — the platform should say **"the key is a literal; do not assume a KDF"**.

L1's other gates (all static, all found):
* **Root detection**: `a/c.a()` scans `$PATH` for `su`; `a/c.b()` checks `Build.TAGS.contains("test-keys")`;
  `a/c.c()` checks 7 known su paths.
* **Debuggable check**: `a/b.a(ctx)` → `getApplicationInfo().flags & 2` (FLAG_DEBUGGABLE).
* Result: `onCreate` shows "Root detected!" / "App is debuggable!" and `System.exit(0)`.

### Level 2 — secret in native code (aarch64)

DEX side: `CodeCheck.bar(byte[])` is `native`; `System.loadLibrary("foo")`.
Native side (`libfoo.so`, arm64-v8a), disassembly via `aarch64-linux-gnu-objdump -d`:

* `Java_..._MainActivity_init` (0xd8c) sets a global byte at 0x1300c to 1.
* `Java_..._CodeCheck_bar` (0xdac):
  * checks that global; if not set → returns 0 (so **the native init must run first** — a sequencing trap),
  * gets the java string via JNI `GetStringUTFChars` (vtable offset 1472) and its length
    via `GetStringUTFLength` (offset 1368),
  * **`cmp w0, #0x17`** → the secret is **23 characters**,
  * `strncmp(user, stackbuf, 0x17)`.

The 23-byte stack buffer is **assembled at runtime on the stack**, not stored contiguously:
`ldr q0, [x8, #3744]` loads 16 bytes from `.rodata+0xea0` = `"Thanks for all t"`, and
`mov w8,#0x6568 / movk w8,#0x6620,lsl#16` (= `"he f"`) + `mov w9,#0x7369` + `mov w10,#0x68` append
`"he fish"`. Reconstructed: **`Thanks for all the fish`**.

**UnCrackable L2 secret = `Thanks for all the fish`** (23 chars = 0x17 ✓).

Native imports show the anti-debug surface: `ptrace fork getppid waitpid pthread_create` — the classic
**fork + ptrace(PTRACE_TRACEME) self-attach** anti-debug, done in a child thread
(0x323c region). A debugger that attaches to the parent breaks the child's ptrace attach.

### Level 3 — secret split across DEX + native XOR, with anti-tamper

DEX side (`dexllm`):
* `MainActivity.onCreate` → `verifyLibs()` then `init("pizzapizzapizzapizzapizz".getBytes())`,
  then an `AsyncTask` that spins `while (!Debug.isDebuggerConnected()) sleep(100)`.
* `verifyLibs()` computes the **ZIP CRC32** of each `lib/<abi>/libfoo.so` and of `classes.dex` and compares
  them against values stored in `res/values/strings.xml` (resource ids 2131427371 / 2131427369 /
  2131427380 / 2131427381) and against `baz()` (a native function returning the expected classes.dex CRC).
  Any mismatch sets `tampered = 31337`.
  **This is the CRC-integrity anti-tamper rule in the intel's list — the platform's static rule set needs
  "reads its own APK as a zip and compares CRC32" as a first-class detection signature.**
* `CodeCheck.bar(byte[])` native; `check_code(String)` → `bar(str.getBytes())`.

Native side (`libfoo.so` arm64-v8a):
* exports: `Java_..._CodeCheck_bar` (0x33a4), `Java_..._MainActivity_init` (0x3310),
  `Java_..._MainActivity_baz` (0x3398), `_Z8megaInitv` (0xfa4), `_Z7goodbyev` (0x3080), `_Z4randv` (0xe4c).
* `baz()` returns `0x018110e3` = **25,235,683** — which is exactly the ZIP CRC32 of `classes.dex` in this
  APK (verified with `zipfile.getinfo("classes.dex").CRC` = 25,235,683). **Verified end-to-end.**
* The four per-ABI expected CRCs live in `res/values/strings.xml` and were confirmed against the real
  zip entries with `aapt d --values resources`:

  | resource | id | expected | actual zip CRC32 | match |
  |---|---|---|---|---|
  | `string/arm64_v8a` | 0x7f0b0029 | 1608485481 | 1608485481 | ✓ |
  | `string/armeabi_v7a` | 0x7f0b002b | 881998371 | 881998371 | ✓ |
  | `string/x86` | 0x7f0b0034 | 1618896864 | 1618896864 | ✓ |
  | `string/x86_64` | 0x7f0b0035 | 2856060114 | 2856060114 | ✓ |

  **The static rule "the expected CRC is stored in the APK's own resources" is therefore fully
  self-verifying: a platform rule can extract the expected CRC from `resources.arsc` and compare it with
  the zip entry's CRC — no execution required.**
* `init()`: `strncpy((char*)0x15038, <java string>, 0x18)` → copies the 24-byte runtime key
  `"pizzapizzapizzapizzapizz"` into a global.
* `bar()`: requires the init counter at 0x15054 to equal **2**; calls `megaInit(&stackbuf)`;
  then **`input[i] == key[i] ^ stackbuf[i]`** for i in 0..0x18 (24 bytes).
* `megaInit()` (0xfa4, ~2 KB of opaque code) ends by copying 24 bytes of **`.rodata`** into the output
  buffer:
  `ldr q0, [x8, #1200]` → **the immediate is decimal 1200 = 0x4b0**, so the source is `.rodata + 0x4b0`
  = `.rodata[0:16]`, and `ldr d1, [x9, #1216]` = `.rodata[0x10:0x18]` = `.rodata[16:24]`.
  **Gotcha recorded: in `ldr q0, [x8, #imm]`, the 12-bit immediate is unscaled and the assembler prints
  it in DECIMAL — `1200` is 0x4b0, not 0x1200. Reading it as hex gives the wrong 24 bytes and a
  non-printable "secret".**
* `.rodata[0:24]` = `1d0811130f1749150d0003195a1d1315080e5a00`.

XOR: `"pizzapizzapizzapizzapizz"` ⊕ `.rodata[0:24]` =

```
6d616b696e67206f7761737020677265617420616761696e  =  "making owasp great again"
```

**UnCrackable L3 secret = `making owasp great again`.**

L3's anti-analysis surface (all found statically, no emulator):
* `/proc/self/maps` read (`fopen`/`fgets`/`strstr`) searching for **`frida`** and **`xposed`**;
  on hit → `__android_log_print(..., "Tampering detected! Terminating...")` then `_exit`.
* `ptrace`/`fork`/`getppid`/`waitpid` anti-debug (child-thread self-attach), `_exit(0)` on tracer.
* `Debug.isDebuggerConnected()` polling in the DEX (`AsyncTask`).
* CRC32 integrity check over the APK's own zip entries.

## G4 — dynamic analysis

**Not performed on this host — and the reason is a host limitation, not a platform gap.**
The pack's own note says UnCrackable is "最小、最干净的 G4/G5 靶子". There is no Android device, no
emulator (no KVM on this host — round 3 already established the AOSP ARM64 image cannot boot an
accelerated VM), and no `frida-server` target. Every level above was therefore solved **statically**,
which is itself a finding: **L1/L2/L3 are all solvable without G4** — a dynamic-only methodology would
over-buy. What G4 would add is *behavioural evidence* (the "Root detected!" dialog path, the
`/proc/self/maps` frida/xposed scan, the CRC log lines), not the secret.

**Recorded G4 failure mode:** the platform has no Android execution target on this host. Round 3's
Android ARM64 image gets the kernel to `init` and then fails on the DT fstab (see
`notes/g4-state-and-frida-findings.md`); that remains the blocking dependency for any Android G4 work.
**Consequence for the platform: the G4 gate must be declared "host-bounded" for Android samples, not
"not run".** A gate that says "not run" hides the difference between "this sample needs no dynamic
analysis" and "this host cannot execute Android".

## G5 — unpacking / deobfuscation

**Not applicable.** All three APKs are unobfuscated, unpacked, unprotected releases:
`verify_report()` from dexllm on L1 → `[{"dex_id":0,"name":"classes.dex","valid":true,"art_open":true,
"art_deviations":[]}]` — the dex matches what ART would open, so `mode="runtime"` and `mode="isolated"`
agree and no unpack is needed. No packer signature (APKiD-style) present; `.text` entropy is 5.2 (L2) /
5.3 (L3) — far below the >7.2 packed threshold.

## G6 — reporting / evidence

See `notes/round4-sample-pack-results.md` §1 for the consolidated per-sample gate table, and this
file for the evidence itself.

## What this sample teaches the platform (candidate platform updates)

1. **`find_methods_using_strings` is the right static-discovery primitive** — method-scoped, substring,
   one call, and it directly returns the *method* that must be patched (the intel's
   "static discovery rules for anti-tamper keywords" are implementable with this exact call).
2. **Keyword rules must search the external-reference list, not method names.** `isDebuggerConnected`
   appears in L3's *call* to `Landroid/os/Debug;->isDebuggerConnected()Z`, never as a method name.
   `dk.list_external_method_refs(framework_only=True)` is the correct surface.
3. **CRC32-over-own-zip is a distinct anti-tamper family** and is invisible to string rules: the expected
   CRCs live in `resources.arsc`, and the comparison code contains no keyword at all. Rule shape:
   "app opens its own APK with `java.util.zip.ZipFile` and compares `ZipEntry.getCrc()`".
   **And it is statically verifiable end-to-end**: expected CRCs (from `resources.arsc`) == actual zip
   CRCs (from the zip central directory) — proven for all four ABIs and for `classes.dex`.
   The platform can therefore emit an "APK self-integrity / tamper-trap" finding **without any execution**,
   and can *predict* which edits will trip it.
4. **The "secret in native, split across a runtime-written global" pattern (L3) needs the
   `strncpy`/`memcpy`→global→XOR shape**, not just "look for a string in .rodata". The XOR key here is
   the *java string*, and the mask is in `.rodata`.
5. **ARM64 immediate decoding gotcha**: `ldr q0, [x8, #1200]` is decimal 1200 (0x4b0). This produced a
   *non-printable* wrong answer that looked like a valid decryption failure — a wrong-immediate read does
   not announce itself. The platform's disassembly-reading rules must state that AArch64 12-bit
   unscaled immediates print in decimal.

## Artifacts

```
work/samples/round4/uncrackable/
  UnCrackable-Level{1,2,3}.apk            (official OWASP bytes)
  decrypt_l1_secret.py                    (L1 AES solve — prints 'I want to believe')
  key_derivation_probe.py, key_derivation_probe2.py   (negative KDF checks)
  l2_native.py                            (LIEF ELF identity + strings + JNI exports)
  l2_disasm.py, l2_disasm.txt             (objdump -d of libfoo.so arm64)
  l3_dex.py, l3_app.py                    (dexllm decompile of the L3 app classes)
  l3_disasm.py, l3_disasm.txt             (objdump -d of L3 libfoo.so arm64)
  l3_rodata.py, l3_solve.py, l3_verify.py (the L3 XOR solve)
  L2-extract/, L3-extract/                (extracted .so files + hashes)
work/samples/round4/bench_dexllm.py       (dexllm vs androguard benchmark)
work/samples/round4/static_surface.py     (the static-discovery surface probe)
```
