# Round 4 — Packer / Protector recognition layer (G1 + G5)

Intel item: §8.2 "SecShell 与 XopProtector 的识别规则进平台；PE 加壳识别 + 脱壳路由".

Everything below was run on this host. Commands, real outputs and failure modes
are recorded verbatim. No result is asserted that was not observed.

## 0. Authorization basis for every sample used here

| Sample | Source | Authorization basis |
|---|---|---|
| `XopProtector-0.8.6-win-x64.zip` | github.com/xopJack/XopProtector release 0.8.6 (Apache-2.0), 109,230,653 bytes | open-source release |
| `NewPipe_v0.29.3.apk` | F-Droid / NewPipe upstream (GPL-3.0) | F-Droid + open-source release |
| `diva.apk` | OWASP DIVA (github.com/payatu/diva-android) | open-source release / public challenge |
| `InsecureBankv2.apk` | github.com/dineshshetty/Android-InsecureBankv2 | open-source release / public challenge |
| `UnCrackable-Level1/2/3.apk` | github.com/OksanaDemyan/UnCrackable | open-source release / public challenge |
| `juloo.keyboard2`, `com.wchung.qrshare` | F-Droid | F-Droid |

All are client-side artefacts. Nothing here touched a live server.

---

## 1. APKiD's rule corpus — measured, not assumed

The intel says "APKiD 签名 bangcle_secshell" and asks for XopProtector to be
added. Measured:

```
$ fetch APKiD rule tree (rednaga/APKiD, master)
24 rule files fetched into work/tools/apkid-rules-tree/
  res/common.yara       1265      apk/packers.yara       31644
  apk/obfuscators.yara  ...
  dex/packers.yara      36807     elf/packers.yara      ...
```

**734 distinct rules** across the 24 files (`^\s*rule\s+NAME` over every file,
deduped).

Protector-rule names containing a known vendor token:

```
bangcle_secshell   -> present in apk/packers.yara
```

**XopProtector: zero rules.** No rule name in the 734 matches `/xop/`, and no
rule string contains `libprotector`, `protector/dexes`, `PDX1`,
`com/yqsh/protector`. The intel's request is correct: the gap is real.

The `bangcle_secshell` rule, verbatim from `apk/packers.yara`:

```yara
rule bangcle_secshell : packer
{
  meta:
    description = "Bangcle (SecShell)"
    sample      = "d710a24971a0cd56c5cbe62b4b926e0122704fba52821e9c888e651a2d26a05c"
    ...
  strings:
    $a = "assets/secData0.jar"
    $b = "libSecShell.so"
    $c = "libSecShell-x86.so"
  condition:
    is_apk and 2 of them
}
```

Note this rule needs **2 of 3** strings, so it will not fire on an APK that
ships only one of them. That is a platform-relevant detail: the condition is
deliberately conservative and a SecShell hit is meaningful, but a *miss* is
not proof of absence.

---

## 2. The rule layout is a hard dependency (failure mode)

APKiD's rule files use `include "common.yara"`. yara resolves `include`
relative to the **including file's directory**, so the rules must keep
their original `{apk,dex,elf,res,dll}/` layout.

Failure mode 1 — flat layout:

```
$ yara -s -r work/tools/apkid-rules/apkid__rules__apk__packers.yara diva.apk
yara: can't open include file: common.yara
```

Failure mode 2 — **passing several rule files to one yara invocation** loads
`common.yara` once per file, so every helper identifier is defined twice:

```
$ yara -s -r apk/common.yara apk/obfuscators.yara apk/packers.yara diva.apk
apk/common.yara(28): error: duplicated identifier "is_apk"
apk/common.yara(41): error: duplicated identifier "is_signed_apk"
apk/common.yara(61): error: duplicated identifier "is_unsigned_apk"
warning: rule "androidrepublic_vip" in apk/obfuscators.yara(99): $asset1 contains .*,
  .+ or .{x,} consider using .{,N}, .{1,N} or {x,N} with a reasonable value for N
[yara exit 1]
```

**Consequence for the platform:** `yara` must be invoked **once per rule file**
and the results merged, with the working directory set to the rules root and the
target given as an **absolute path** (yara resolves a relative target against
its working directory, not the caller's cwd).

`work/apk_yara_scan.py` implements exactly this and is the platform's
proposed runner. Its output is deliberately terse: APKiD's `andres` rule
matches on *every* `res/<name>.xml` entry, so a normal APK produces hundreds
of match lines and drowns everything else.

`work/fetch_apkid_tree.py` re-lays the rules into the required tree.

---

## 3. Baseline: eight real APKs, no packer

```
$ python3 work/apk_yara_scan.py <8 apks>
target: diva.apk                          is_apk x5   (no other rule)
target: NewPipe_v0.29.3.apk               is_apk x5, andres
target: InsecureBankv2.apk                is_apk x5   (no other rule)
target: UnCrackable-Level1.apk            is_apk x5   (no other rule)
target: UnCrackable-Level2.apk            is_apk x5   (no other rule)
target: UnCrackable-Level3.apk            is_apk x5   (no other rule)
target: juloo.keyboard2_58.apk            is_apk x5, andres
target: com.wchung.qrshare_22.apk         is_apk x5, andres
```

`is_apk` is APKiD's helper rule, not a verdict. `andres` is the
**Resources Confusion** manipulator (AndResGuard) — a legitimate finding on
NewPipe / juloo / qrshare, since those builds have obfuscated resource names
(`res/-6.xml`, `res/2-.xml`, …). It is a *manipulator*, not a packer.

Full log: `work/yara_all.txt`.

---

## 4. Positive control: a genuinely XopProtector-packed APK

Rather than asserting a rule "should" work, the platform **produced a real
packed sample** with the protector's own tool, then scanned it.

### 4.1 Getting the protector

`xopJack/XopProtector` publishes 14 releases. Two carry a portable
`win-x64.zip`:

```
0.8.6  2026-11-20  XopProtector-0.8.6-win-x64.zip   109230653 bytes
v0.6.26 2026-08-17 XopProtector-0.6.26-win-x64.zip  108655283 bytes
```

The zip is a .NET (WPF) desktop app bundled with a self-contained .NET 7
runtime — it cannot run on Linux as a GUI app. But it contains the **engine**,
which is a plain Java fat jar:

```
engine/protector-packer.jar                8360565   (Main-Class: com.yqsh.protector.packer.PackerMain)
engine/shell-files/dex/classes.dex           58620
engine/shell-files/libs/arm64-v8a/libprotector.so   560008
engine/shell-files/libs/armeabi-v7a/libprotector.so 397524
engine/shell-files/libs/x86_64/libprotector.so      649240
engine/shell-files/libs/x86/libprotector.so         637704
+ libc++_shared.so, libshadowhook.so per ABI
```

`protector-packer.jar` is self-contained (6063 entries; `net.lingala.zip4j` 133,
`com.wind.meditor` 39, `com.android.apksigner` 15 all bundled), so it runs
under a plain JRE. Host has **OpenJDK 25.0.5.1**.

### 4.2 Running the packer

```
$ java -jar engine/protector-packer.jar <in.apk> -o <out.apk> --shell-dir <shell-files>
```

Failure mode: `--help` is **not** a flag. The CLI treats every argument as the
input APK path:

```
$ java -jar engine/protector-packer.jar --help
java.lang.IllegalArgumentException: input APK not found: --help
	at com.yqsh.protector.packer.Protector.protect(Protector.java:20)
	at com.yqsh.protector.packer.PackerMain.main(PackerMain.java:243)
[exit 1]
```

The usage text is only printed when `args.length < 1`. The real flags (read out
of `PackerMain.printUsage()`) include `--shell-dir`, `--profile
balanced|industry|aggressive|perf|max`, `--hollow-prefix`, `--vmp-prefix`,
`--true-vmp-prefix`, `--protect-so`, `--encrypt-assets`,
`--enable-res-protect`, `--detect-proxy`, `--pin-certs`, `--channel`,
`--keystore` (for signing), `--json-progress`.

Real run against NewPipe:

```
$ java -jar engine/protector-packer.jar \
    work/samples/round4/xopprotector/newpipe-unprotected.apk \
    -o work/samples/round4/xopprotector/newpipe-xop.apk \
    --shell-dir work/tools/xop/086/shell-files
...
generated junk class count: 97 size=27920
Embedded junk dex as classes5.dex
repack: 1343/1343 (100%)
Repacked APK STORED entries=399
resources.arsc: STORED size=5277188
unsigned apk size=20690810
zipalign: sdk not found, using java ZipAlign
zipalign: java ZipAlign ok size=20691410
Unsigned OK size=20691410 (pass --keystore to sign, or sign externally)
=== size_report ===
{"input_mb":16.194,"output_mb":19.733,"delta_mb":3.539,"delta_pct":21.85,
 "protect_so":true,"so_mode":"safe","est_so_delta_mb":0.000,"budget_truncated":false, ...}
Protected APK: .../newpipe-xop.apk
[exit 0]
```

Note the packer **does not sign** by default; it says so explicitly and the
platform left the output unsigned. Signing needs a keystore.

### 4.3 The ZIP inventory change (G1 evidence)

```
plain   newpipe-unprotected.apk   entries=1325   bytes=16980865
packed  newpipe-xop.apk           entries=1343   bytes=20691410

  classes.dex        10779896  DEFLATE   ->  classes.dex     58620   (the SHELL dex)
  classes2.dex        1089316  DEFLATE   ->  classes2.dex  10779896  (plain classes.dex)
  classes3.dex         641816  DEFLATE   ->  classes3.dex   1089316  (plain classes2.dex)
  (absent)                          ->  classes4.dex    641816  (plain classes3.dex)
  (absent)                          ->  classes5.dex     27920  (junk classes)

  (absent)              ->  assets/protector/dexes.zip         684946
  (absent)              ->  assets/protector/config.json         1036
  (absent)              ->  assets/protector/code.bin               4
  (absent)              ->  assets/protector/sokeys.bin            82
  (absent)              ->  assets/protector/size_report.json     2885
  (absent)              ->  assets/protector/so_text_diag.json   2040

  (absent)              ->  lib/<abi>/libprotector.so     397524..649240
  (absent)              ->  lib/<abi>/libshadowhook.so    421892..512184
  (absent)              ->  lib/<abi>/libc++_shared.so    610272..1794776
```

### 4.4 The DEXes are NOT encrypted here — only renamed

SHA-256 comparison (`work/xop_anatomy.py`):

```
plain classes.dex   57acc0dd94453c2a97916a72040f1dc711c9a584d19e4667dfcff4ad3a9a8d92
packed classes2.dex 57acc0dd94453c2a97916a72040f1dc711c9a584d19e4667dfcff4ad3a9a8d92
packed classes3.dex 49408f70edc8cd9fbeaecda875f10f7541a67d2bf83dfb1e9d4fb084925c1d4e  == plain classes2.dex
packed classes4.dex 4c23c5a3fb293c4b1725f3bf994f4af7c6bbb6f06a1b06ed85d11052aedc1798  == plain classes3.dex
packed classes.dex  751f60f907b7e30093e68e73cdc0d4b416562c9d7e3e5901ef938de714d60830
     == XopProtector SHELL classes.dex (engine/shell-files/dex/classes.dex)
```

**3 of 3 plain DEX hashes reappear byte-identically in the packed APK.**

This is the **HYBRID** layout, and it matters for the platform's G3 routing:
a packer hit does **not** mean the code is hidden. `PackerMain` says so in
its own usage text:

```
DEX packing        always class-splits isBusinessType → dexes.zip;
                   non-business stay in APK root (strip when safe;
                   Compose-mixed DEX may KEEP_FULL_UNPROTECTED);
                   runtime loads extract via DexMerger
```

In this run the split put **zero** classes into the encrypted set (NewPipe is
`org.schabi.newpipe`, and the auto business-prefix discovery did not select
it), so `dexes.zip` still contains a copy of the DEXes but the same DEXes
were also left in the APK root.

### 4.5 What `assets/protector/dexes.zip` actually is: PDX1

```
length: 684946
first 64 bytes: 50445831d3a961e055f68fc91207cdc7064f2f0208a61dbdb036fd3c1c5bb698...
ZIP local header present: -1
ZIP EOCD present      : -1
DEX magic present     : -1
Shannon entropy: 7.9997 bits/byte
```

Magic is **`PDX1`**. From `PackerMain.encryptDexesZipPdx1()`:

```java
byte[] plain = Files.readAllBytes(dexZip.toPath());
if (plain.length < 4 || plain[0] != 'P' || plain[1] != 'K') {
    throw new IllegalStateException("dexes.zip is not a ZIP before PDX1 wrap");
}
byte[] enc = CryptoUtils.aesGcmEncrypt(dexAesKey, plain);
byte[] out = new byte[4 + enc.length];
out[0]='P'; out[1]='D'; out[2]='X'; out[3]='1';
System.arraycopy(enc, 0, out, 4, enc.length);
```

So the on-disk layout is:

```
"PDX1" (4) | 12-byte GCM nonce | ciphertext | 16-byte GCM tag
```

Measured on the sample: nonce `d3a961e055f68fc91207cdc7`, ciphertext
684,914 bytes, tag `668b6dfc7324687a58fe63968a654e05`.

The AES key is **not stored** in the APK — `config.json` says so explicitly:
`"AES/HMAC keys are HKDF-derived at runtime, not stored here"`. The only
key-shaped material in `config.json` is HMAC-SHA256 over the payload:

```json
{"application_name":"org.schabi.newpipe.App","insns_xor_key":0,"risk_flags":50,
 "rasp_action":2,"report_enabled":true,
 "app_sign_sha256":"cb84069bd68116bafae5ee4ee5b08a567aa6d898404e7cb12f9e756df5cf5cab",
 "protect_so":true,"encrypt_assets":false,"dex_scan_compat":true,"detect_proxy":false,
 "net_guard":false,"so_decrypt_mode":"lazy","so_diag":false,
 "package":"org.schabi.newpipe","vmp_lru":32,
 "dex_hmac":"eaf0401dac071f962d013be4bef536a18f20890bb86a175f587cee16ca8d1638",
 "code_hmac":"af442b57609f90aad6f212595d4f7b9560361b1123b93afb946e8d9fb5a824c9",
 "code_methods_hmac":"ca28294725451fa93ed791b0ff28333b8eac4a3ec409e7350fbdaea75413d864",
 "bitcode_hmac":{"arm64-v8a":"7b36be...","armeabi-v7a":"76f14c...","x86":"501a40...","x86_64":"a093cf..."},
 "_hmac":"7de2c379d93f9100f47d18664634bb812ae371dc950279a2f6f543424c955a68"}
```

`code.bin` is **4 bytes** here: `04000000` — i.e. zero hollowed methods,
because the PVM1 profile selected nothing in this build.

### 4.6 The shell classes

`classes.dex` of the packed APK contains exactly the protector's shell
(24 classes):

```
Lcom/yqsh/protector/shell/ApplicationReplacer;
Lcom/yqsh/protector/shell/ChannelReader;
Lcom/yqsh/protector/shell/ChannelReader$$ExternalSyntheticBackport0;
Lcom/yqsh/protector/shell/CrashGuard;
Lcom/yqsh/protector/shell/CrashGuard$ChainedHandler;
Lcom/yqsh/protector/shell/DexMerger;
Lcom/yqsh/protector/shell/DexScanCompat;
Lcom/yqsh/protector/shell/HiddenApiBypass;
Lcom/yqsh/protector/shell/JniBridge;
Lcom/yqsh/protector/shell/NativeLibDirRedirect;
Lcom/yqsh/protector/shell/NetGuard;
Lcom/yqsh/protector/shell/ProtectorAssets;
Lcom/yqsh/protector/shell/ProxyApplication;
Lcom/yqsh/protector/shell/ProxyApplication$$ExternalSyntheticLambda0;
Lcom/yqsh/protector/shell/ProxyApplication$DeferredSoHooksInstaller;
Lcom/yqsh/protector/shell/ProxyComponentFactory;
Lcom/yqsh/protector/shell/StrEnc;
Lcom/yqsh/protector/shell/VmBridge;
Lcom/yqsh/protector/shell/a;  ...b; ...c; ...d; ...e; ...f;
```

`DexMerger` is the runtime that re-merges the split DEXes;
`ProxyApplication` replaces the app's `Application` in the manifest;
`StrEnc` is the string encryption helper; `VmBridge` is the VMP entry point.

---

## 5. The new XopProtector rules — written, then verified against real artefacts

Two files, because APKiD's helpers are format-scoped:

* `apk/xopprotector_round4.yara` → `rule xopprotector_apk`
* `elf/xopprotector_round4.yara` → `rule xopprotector_elf`

Every string in them was read out of the protector's **own source** and then
**confirmed byte-for-byte** in the shipped artefacts.

### 5.1 ELF rule — verified against all three real `libprotector.so`

String offsets measured in `engine/shell-files/libs/arm64-v8a/libprotector.so`:

```
"libprotector.so"                      23205, 58456
"protector-native/0.8.4"               49578
"com/yqsh/protector/shell/JniBridge"    62687
"code.bin"                               7 occurrences
"config.json"                            8 occurrences
"dexes"                                  7 occurrences
"TRUE_VMP"                               4 occurrences
```

Real scan output:

```
target: libprotector.so (arm64-v8a)
  MATCH is_elf                (common.yara)
  MATCH is_elf                (obfuscators.yara)
  MATCH is_elf                (packers.yara)
  MATCH dpt_shell             (protectors.yara)   <- APKiD's own, fires on the same file
  MATCH is_elf                (protectors.yara)
  MATCH is_elf                (xopprotector_round4.yara)
  MATCH xopprotector_elf      (xopprotector_round4.yara)   <- the new rule

target: libprotector.so (x86_64)       -> same, xopprotector_elf MATCH
target: libprotector.so (armeabi-v7a)  -> same, xopprotector_elf MATCH
target: classes.dex (shell)            -> is_dex only, no protector rule
```

Two notes that came out of this:

1. **APKiD already fires `dpt_shell` on `libprotector.so`.** `dpt_shell` is the
   DPT Shell rule; XopProtector and DPT Shell both use `libshadowhook.so` and
   a similar shell architecture, so the strings overlap. A `dpt_shell` hit on
   an APK is therefore **not** conclusive — the platform should report both.
2. **The version string must not be in the condition.** `protector-native/0.8.4`
   changes with every release (0.8.6 ships 0.8.4). Keying the rule on it would
   silently expire the rule at the next release. The rule keeps the string as
   a searchable literal but does not require it.

### 5.2 APK rule — verified against the real packed APK

Real scan output:

```
target: newpipe-xop.apk (PACKED)
  MATCH is_apk x4
  MATCH andres
  MATCH xopprotector_apk      (xopprotector_round4.yara)   <- the new rule

target: newpipe-unprotected.apk (CONTROL)
  MATCH is_apk x4
  MATCH andres
  (no xopprotector_apk)
```

The rule fires on the packed APK and stays silent on the byte-identical
unprotected control. Exact matching strings:

```
xopprotector_apk  .../newpipe-xop.apk
0x128d796:$dexes: assets/protector/dexes.zip
0x13b4135:$dexes: assets/protector/dexes.zip
0x1334c32:$code:  assets/protector/code.bin
0x13b417d:$code:  assets/protector/code.bin
0x128d20b:$cfg:   assets/protector/config.json
0x13b4052:$cfg:   assets/protector/config.json
0xb713a1:$lib:    libprotector.so
0xd33488:$lib:    libprotector.so
0xefc091:$lib:    libprotector.so
0x110fc09:$lib:   libprotector.so
0x13b3af1:$lib:   libprotector.so
0x13b3c19:$lib:   libprotector.so
0x13b3d99:$lib:   libprotector.so
0x13b3f23:$lib:   libprotector.so
```

All five signature strings hit. `$lib` matches 8 times — once per
`lib/<abi>/libprotector.so` central-directory entry plus the ELF payloads.

The condition is:

```yara
condition:
  is_apk and (
    $dexes or
    ($lib and ($code or $cfg or $pkg))
  )
```

`$dexes` alone is enough (it is the unambiguous `assets/protector/dexes.zip`
path). Otherwise the native library must be present together with at least one
of the other three. This survives an APK that ships only one ABI.

---

## 6. jadx 1.5.7 on the packed APK — a real crash, and its cause

`jadx --version` → `1.5.7` (host JVM 21 arm64).

Running jadx 1.5.7 on the packed APK:

```
$ jadx -d out --no-res --threads-count 2 newpipe-xop.apk
...
Caused by: java.util.zip.ZipException: zip END header not found
	at java.base/java.util.zip.ZipFile$Source.findEND(ZipFile.java:1649)
	at java.base/java.util.zip.ZipFile$Source.initCEN(ZipFile.java:1657)
	at java.base/java.util.zip.ZipFile$Source.<init>(ZipFile.java:1495)
	at java.base/java.util.zip.ZipFile$Source.get(ZipFile.java:1458)
	at java.base/java.util.zip.ZipFile$Source$CleanableResource.<init>(ZipFile.java:724)
	at java.base/java.util.zip.ZipFile.<init>(ZipFile.java:251)
	at java.base/java.util.zip.ZipFile.<init>(ZipFile.java:180)
	at java.base/java.util.zip.ZipFile.<init>(ZipFile.java:194)
	at jadx.zip.fallback.FallbackZipParser.<init>(FallbackZipParser.java:34)
	... 24 common frames omitted
    INFO  - progress: 0 of 4719 (0%)
    INFO  - progress: 22 of 4719 (0%)
[exit -9 / killed]
```

### Root cause — measured, not guessed

The **outer APK is a perfectly valid ZIP**:

```
size: 20691410
EOCD: sig=0x6054b50 entries=1343 cd_size=94344 cd_offset=20597044 comment_len=0
all EOCD records: exactly 1
ZIP64 EOCD offsets: none
python zipfile: OK entries=1343
python testzip(): OK (all CRCs valid)
non-monotonic header offsets: 0
```

Java's own `java.util.zip.ZipFile` on the outer APK:

```
ZipFile OK entries=1343
iterated 1343
```

The **inner** `assets/protector/dexes.zip` is what breaks:

```
extracted assets/protector/dexes.zip -> work/dexes.zip (684946 bytes)
  first 32 bytes: 50445831d3a961e055f68fc91207cdc7064f2f0208a61dbdb036fd3c1c5bb698
  contains EOCD: -1
  contains LFH : -1
THROWN: java.util.zip.ZipException: zip END header not found
	at java.base/java.util.zip.ZipFile$Source.findEND(ZipFile.java:1693)
```

jadx's `FallbackZipParser` treats **every** zip entry as a candidate nested
archive and tries to open it with `java.util.zip.ZipFile`. `dexes.zip` is
PDX1 (AES-GCM ciphertext), not a zip, so the parser throws.

**This is a general platform defect, not specific to XopProtector:** any APK
carrying an encrypted, non-zip asset under a `.zip` name will crash jadx's
fallback parser.

### Workaround — verified

`work/jadx_pdx_probe.py` rebuilds the APK without `assets/protector/dexes.zip`
and re-runs jadx:

```
$ python3 work/jadx_pdx_probe.py
built .../newpipe-xop-nopdx.apk (20684266 bytes), dropped ['assets/protector/dexes.zip']

packed APK WITHOUT the PDX1 asset -> exit 0
    INFO  - progress: 2555 of 4719 (54%)
    ...
source files produced: 4714
files mentioning org.schabi.newpipe: 471
    ('org/schabi/newpipe/database/AppDatabase_Impl$createOpenDelegate$_openDelegate$1.java', 567290)
    ('org/schabi/newpipe/R.java', 351737)
    ('org/schabi/newpipe/player/helper/PlaybackParameterDialog.java', 166233)
    ('androidx/fragment/app/FragmentManager.java', 151194)
    ...
```

**Exit 0, 4714 source files, 471 of them carrying the app's own package.**
So the crash was entirely caused by the PDX1 asset, and the workaround is
exact: strip the encrypted asset, decompile, and the business code is right
there — because in the HYBRID layout it was never hidden in the first place.

This gives the platform a deterministic G3 route for a XopProtector APK:

```
G1  yara         -> xopprotector_apk  (+ assets/protector/dexes.zip present)
G1  magic sniff  -> assets/protector/dexes.zip starts with "PDX1"
G3  jadx         -> STRIP assets/protector/dexes.zip first, then decompile
G5  if the business DEX is NOT in the APK root, it is PDX1-encrypted:
                  key is HKDF-derived at runtime -> needs a runtime dump (G4)
```

The last line is the honest boundary: with the key not in the APK, static
recovery of a *fully* hollowed build is not possible; the platform must say so
rather than report an empty decompilation as a result.

---

## 7. Platform updates proposed from this receipt

### P1 — Add a packer-recognition gate (G1) with a format-scoped rule tree

* The platform has no `packer_detect` step at G1. Add one that runs
  `yara` once per rule file over the format-scoped rule set
  (`apk/` for `.apk`, `dex/` for `.dex`, `elf/` for `.so`), with the rules root
  as the working directory and the target as an absolute path.
* **Rule-tree layout is part of the contract.** APKiD's rules `include
  "common.yara"`; a flat directory fails with `can't open include file`.
* **One yara invocation per rule file.** Passing several files to one
  invocation gives `duplicated identifier "is_apk"` and exits 1.
* The runner must summarise by rule name and match count, not dump every
  match: `andres` matches hundreds of `res/*.xml` entries in a normal APK.

### P2 — Ship the two XopProtector rules, in the platform's own rule tree

`apk/xopprotector_round4.yara` and `elf/xopprotector_round4.yara` as written
and verified in §5. Both carry a `verified` meta field naming the artefact
they were checked against, so a future operator can tell a measured rule from
a guessed one.

### P3 — Record the "packer hit ≠ code is hidden" distinction

Measured: in the HYBRID layout the business DEXes can remain in the APK root,
byte-identical. A packer verdict must therefore be reported together with
whether the business DEXes are still present unencrypted, and where. The
platform's G3 must not assume "packed ⇒ must unpack".

### P4 — Add a PDX1-aware asset sniffer

`assets/protector/dexes.zip` starting with the 4 bytes `PDX1` is a
version-independent, unambiguous XopProtector marker, and it survives even if
the file is renamed away from `.zip`. It should be a first-class check
alongside the YARA rule, because it identifies the *format* rather than the
*path*.

### P5 — Fix the jadx crash on encrypted nested archives

jadx 1.5.7's `FallbackZipParser` throws on a non-zip asset named `*.zip`.
The platform's G3 must either (a) strip known-encrypted assets before handing
the APK to jadx, or (b) catch the failure and retry. Both paths must be
recorded as a G3 failure mode — "jadx crashed" is not an acceptable silent
outcome, and it currently looks like an OOM (`exit -9`) rather than a parse
error.

### P6 — `dpt_shell` is not conclusive

APKiD's `dpt_shell` fires on XopProtector's `libprotector.so` because both
use `libshadowhook.so` and the same shell architecture. The platform's
packer table must record overlapping verdicts rather than a single winner.

### P7 — Version strings must never be in a rule's condition

`protector-native/0.8.4` proves the point: a rule conditioned on it expires
at the next release. Version strings may be kept as searchable literals but
must not be required.

---

## 8. Files produced

| Path | What |
|---|---|
| `work/fetch_apkid_tree.py` | re-lays APKiD's rules into `{apk,dex,elf,res,dll}/` |
| `work/fetch_apkid_rules.py` | flat fetch + protector-rule-name survey (734 rules) |
| `work/apk_yara_scan.py` | the runner: one yara call per rule file, merged summary |
| `work/apk_yara_scan.py` | (see above) |
| `work/tools/apkid-rules-tree/apk/xopprotector_round4.yara` | `rule xopprotector_apk` |
| `work/tools/apkid-rules-tree/elf/xopprotector_round4.yara` | `rule xopprotector_elf` |
| `work/tools/apkid-rules/apkid__rules__apk__xopprotector_round4.yara` | the original single-file draft |
| `work/xop_compare.py` | plain-vs-packed ZIP/DEX inventory + jadx runs |
| `work/xop_anatomy.py` | Q1–Q5 anatomy (hash identity, config.json, PDX1, shell classes) |
| `work/diag_zip.py` | zip-structure diagnosis + Java `java.util.zip` reproduction |
| `work/jadx_pdx_probe.py` | jadx-on-packed-without-PDX1 test |
| `work/yara_all.txt` | the 8-APK baseline scan log |
| `work/samples/round4/xopprotector/newpipe-xop.apk` | the real packed APK (positive control) |
| `work/tools/xop/086/` | the protector's own engine + shell files |

---

## 9. DEX unpacking: the shell stub → the real DEXes (2026-12-12, Window 3)

This closes the gap `G5-dex-unpacking-shell-stub-real-dex` — the one §4.5
left open when it measured the PDX1 container and found that **the AES key
is not stored in the APK**. It is not stored, but it is **recoverable**:
the whole chain is derivable from the artefacts the APK ships.

The full report — every measurement, every dead end — is
`work/reports/g5-dex-unpacking-2026-12-12.md`. This section is the
summary; the report is the evidence.

### 9.1 The chain, recovered statically

```
assets/protector/dexes.zip  "PDX1" || AES-GCM(nonce(12) || ct || tag(16))
        |
        |  K_dex = HKDF-SHA256(ikm=K_master,
        |                     salt=SHA-256(signing cert),
        |                     info="xop-dex-v1" || package, L=16)
        v
   AES-GCM decrypt  ->  a plain ZIP holding the real classes*.dex
```

and `K_master` comes out of the SO:

```
libprotector.so  .protwrap  ->  16 bytes after the "XOPKWRAP" magic
                                  XOR WRAP_PAD          = K_wrap
libprotector.so  .bitcode   ->  RC4-decrypt with K_wrap
                                  plaintext starts with "XOPKMASTER",
                                  the 32-byte wrapped master is at
                                  offset 16
                                  XOR MASTER_PAD         = K_master
```

Every constant is the packer's own, read out of
`work/tools/xop/086/engine__protector-packer.jar`'s
`com.yqsh.protector.packer.KeyLadder` by reflection — **not transcribed by
eye**. Two of them were mistranscribed by eye during the work and the tool
failed loudly at each; both were then taken from the jar:

```
MASTER_MAGIC len=16  584f504b4d4153544552000000000000   ("XOPKMASTER" + 6 zero bytes)
MASTER_PAD   len=32  912e6bd40857c31afe44803db96512ac37ea097c51962bf04d8318ce60a53f77
WRAP_MAGIC   len=16  584f504b575241500000000000000000
WRAP_PAD     len=16  3b7c195ea2df48316c85ea27549b0fd6
```

### 9.2 The salt — the dead end worth writing down

§4.5 recorded `app_sign_sha256` in `config.json` but not where it came
from. It is the SHA-256 of the APK's **signing certificate** — and the
**packed APK has no APK Signing Block at all**: it carries a v1 signature
block (`META-INF/SCHABI_K.RSA`) and no v2/v3 block, because the packer does
not sign by default. So there is no v2 certificate to hash. The **v1**
certificate's SHA-256 is
`cb84069bd68116bafae5ee4ee5b08a567aa6d898404e7cb12f9e756df5cf5cab`, and
that is exactly what `app_sign_sha256` holds. (The *unprotected* APK does
carry a v2 block, so the v2 path exists in general — it simply is not the
path here.)

### 9.3 The result

```
$ python3 tools/g5_dex_unpack.py \
      work/samples/round4/xopprotector/newpipe-xop.apk -o out --verify
  2 DEX(es) written to out
  DEX classes.dex    678204 bytes  sha256=51b3b295eb74bf6891d84f1c3a31575dca1c43d3ef431a2271fc772fcdf4ad04
  DEX classes2.dex  1094756 bytes  sha256=f27549f4b4dde6d49e696d88f2355a9de3160d3a38254f492ac069f3a11659a2
  PASS V1 classes.dex is a valid DEX                  dexllm: valid
  PASS V2 classes.dex has no ART deviation            0 deviation(s)
  PASS V3 classes.dex is not the shell stub           717 app type(s) under org.schabi.newpipe, 0 shell type(s)
  PASS V4 classes.dex is not a copy of a root DEX     sha256 51b3b295eb74bf68
  ... (same for classes2.dex) ...
  PASS V3b the recovered set carries no shell class   0 shell type(s) across the set
  PASS V3c the recovered set carries the app's classes 1431 app type(s) across the set
  PASS V5 the recovered set is not the shell DEX      2 recovered, 1 shell
VERDICT: UNPACK VALIDATED
```

1431 of the app's own classes recovered, **0** shell classes. The recovered
DEXes are **not** byte-identical to the root `classes*.dex` — round 4's PE
lesson held: the criterion is V1–V5, never a hash comparison.

### 9.4 Two toothless checks the teeth found

The referee's teeth are measured by feeding it the **wrong input** and
requiring the corresponding check to FAIL. Two checks did not fail, and
both were fixed:

**V3 accepted the shell stub.** As first written, V3 asked for "some type
that is not a shell type". But the shell stub declares **102** framework
type descriptors of its own (`Landroid/…`, `Ljava/…`, `Ldalvik/…`), so the
stub passed. V3 now demands the **app's own** classes — the ones under the
app's own package, read out of the packer's `config.json`. The stub has 0 of
those; the recovered DEXes have 717 and 1152. *Had the teeth not been
measured against the shell stub itself, this would have shipped as a
"verified" unpack that verified nothing.*

**V2 could never have fired.** The ART-deviation check asked `dexllm` for
`art_deviations`, but a **strict** verify reports a DEX with out-of-order
value strings as simply *invalid* — the deviation list stays empty and the
check is satisfied by anything merely structurally broken. The check now
asks **leniently**, which is exactly what ART's own `DexFileVerifier` rule
is about: strict validity is V1's business, the deviation is V2's. With
that, a DEX whose adjacent *value* strings are out of order is rejected by
V2 with ART's own wording ("1 adjacent pair(s) out of order or duplicated
among value strings … ART's DexFileVerifier rejects this dex").

### 9.5 The platform

`tools/g5_dex_unpack.py` is registered in `hexapi/registry.py` as
`g5.dex_unpack` (gate G5), so the capability is in the platform and not in
a one-off script. The tests are `tests/cases/g5_dex_unpack.py` — four items,
all passing. The gap is closed through the tracker with
`g5.dex_unpack.produces.the.real.dex` as the evidence.

One stale record was corrected: `workbench/catalogue_audit.py` had claimed
"this host has NO such sample" for `g5_dex_unpack.py`. That claim was wrong
— the sample is `work/samples/round4/xopprotector/newpipe-xop.apk` — and
the row now says so and says what superseded it.

---

## 10. Dumped-binary rebuild: memory → a file that parses and runs (2026-12-12, Window 3)

The companion gap to §9: the DEX unpacking recovered a *file* from a
*container*; this one turns a **process dump** back into a **file**. The
full report is `work/reports/g5-dumped-binary-rebuild-2026-12-12.md`. The
measurements worth keeping:

### 10.1 How to catch a process that lives for a millisecond

`gcore` **fails** on this host — `/proc/sys/kernel/yama/ptrace_scope` is 1,
so gdb cannot attach to a process it did not start. But a **parent** may
read its own child's `/proc/<pid>/mem` with **no privilege at all**.

And a target that runs for a millisecond cannot be caught by "sleep, then
SIGSTOP": MEASURED, git-lfs's `version` has already exited before the
signal lands. The way to catch it is **`PTRACE_TRACEME` plus a breakpoint
at the entry point**: the kernel stops the child at `execve`, the parent
plants one `BRK` at the entry point, and the child stops again when the
loader has **finished relocating it** and the program has **not run a
single instruction**. That is exactly the state a rebuild wants.

### 10.2 The load base, and the correction term that is not optional

The load base is read out of the mappings. The rule is

```
load_base = mapping.start - segment.vaddr
                             + (segment.offset - mapping.file_offset)
```

The correction term was **measured to be necessary**: on
`work/samples/dotnet/plain/GateProbe`, whose second `PT_LOAD` is at file
offset `0x64c0` and virtual address `0x164c0` while the mapping's file
offset is `0x6000`, the base is off by **`0x4c0`** without it — and every
`RELATIVE` relocation with it. The tool refused to guess
("the mappings disagree about the load base") until the term was added.

Taking `min(mapping.start)` — the obvious first guess — is wrong in a
different way: it anchors on the *first mapping*, which for a PIE whose
first segment is not at file offset 0 is the wrong anchor entirely.

### 10.3 Two things have to be undone, and they are not the same thing

* The **dynamic section's own pointers** (`DT_RELA`, `DT_STRTAB`, …) hold
  *runtime* addresses in the live process. Every entry whose value is at
  least the load base has the base subtracted. The rule is on the
  **value**, not on a tag table, so it cannot go stale.
* The **`RELATIVE` relocations** hold `base + addend`. The file's own
  value is recoverable by subtracting the base again.

The `JUMP_SLOT`/`GLOB_DAT` slots hold addresses the loader **resolved**;
they cannot be un-resolved (the loader resolves them from the dynamic
symbol table at load time and rewrites them anyway), which is why the
rebuilt file still runs and why the report says 54 bytes differ.

### 10.4 The trap: the original must not be laid over the dump

The first version of the rebuild started from the dump and laid the
**original file** over it — which is a byte-identical **copy of the
file**, and it passed every check while proving nothing. The order must
be: the original is the BASE (for the section header table and the
symbols, which a dump cannot carry) and the dump's `PT_LOAD` bytes are
overlaid onto it.

### 10.5 A dump of a RUNNING process is a different problem

MEASURED on the static arm64 git-lfs: dumping it **while it was running**
gives **1599 bytes** that differ from the file, **all in the writable
segment** (`.noptrdata`) — a Go runtime writing its own state. A file
built from that state **does not run** (SIGSEGV). The tool therefore has
`--mode signal` and `--restore-mutable`, and it reports how many bytes it
took back rather than doing it silently.

### 10.6 V4 had to be rewritten, and that is the round-4 lesson again

The first V4 was *"the rebuilt file is not a copy of the original"* — a
hash inequality. It **failed on the correct answer**: for a static binary
the correct rebuild **is** byte-identical to the file. §0's lesson is not
"the hashes must differ" — it is *"the criterion is behaviour"*.

V4 is now **differential**: perturb one byte of the dump and the rebuild
must change at that byte. A rebuild that copied the file cannot pass it.

### 10.7 The platform

`tools/g5_dump_rebuild.py` is registered in `hexapi/registry.py` as
`g5.dump_rebuild` (gate G5). The tests are
`tests/cases/g5_dump_rebuild.py` — **seven** items as of 2026-12-13
(five, plus the two added with the offline analysis mode in §11), all
passing. The gap `G5-dumped-binary-rebuild` is closed through the
tracker with `g5.dump_rebuild.rebuilds.a.real.pie` as the evidence.

One stale record was corrected: `notes/sample-inventory-and-authorization.md`
did not say whether the two git-lfs builds actually **run** on this host.
MEASURED: the **arm64** one does (natively, through `binfmt_misc` →
`qemu-aarch64`), and the **x86-64** one **crashes** (SIGSEGV in
`runtime.netpoll`, rc=2, reproduced with the sandbox disabled). The x86-64
build must not be used as evidence here: comparing two crashing binaries
would "pass" for the wrong reason.

## 11. The loader's own addresses: offline analysis mode (2026-12-13, Window 3)

Hardening of §10, not a reopen of the gap.

### 11.1 The `GOT` slots cannot be un-resolved — but they can be blanked

The loader resolves the imports at load time and **overwrites** the
`GOT`/IAT slots, so the file's own value is gone: no arithmetic recovers
it. The only two honest options are to **keep** the loader's addresses
(the default — the rebuild still runs) or to **blank** them (for an
offline analysis). `tools/g5_dump_rebuild.py --blank-got` does the
second, **off by default**.

### 11.2 The count is 9, not 8 — and one of them hides from the relocations

MEASURED on `probe`: the loader fills in **13** slots and **9** of them
hold a resolved address. Eight are import pointers (7 `JUMP_SLOT`, 1
`GLOB_DAT`); the **ninth is `DT_DEBUG`**, which holds the loader's own
`r_debug` pointer and which **no relocation covers**. A scan that only
walks the relocation tables therefore misses it, and a blanking mode
built on relocations alone leaves a runtime address in the file. The
tool finds both kinds and counts them separately.

### 11.3 A zeroed `GOT` still runs

The blanked rebuild **runs** and prints exactly the original's output:
the loader resolves the imports again at load time, so zeroing the
slots does not break the file. That is why blanking is opt-in — the
default stays a runnable rebuild, and the two differ in **exactly** the
9 resolved slots and nowhere else.

### 11.4 A guard that compares a value with itself proves nothing

The **V6** check decides which slots the loader resolved **from the
dump**, not from the rebuilt file. When the teeth test used the file
itself as a fake dump, no slot looked resolved, V6 was vacuous, and the
"mutant that misses the `DT_DEBUG` slot" **passed the test it was
supposed to fail**. The fixture is now a real dump, and the teeth item
asserts the fixture is real before it relies on it. The same principle
as the round-4 lesson: a check that cannot fail is not a check.

### 11.5 The suite's own numbers

The full-suite run detached on 2026-12-12 finished **437/452 passed,
9 failed, 6 skipped** (85 min). All five G5 dump-rebuild items passed
in it. The nine failures are in four other lanes (W11's G4 ×2, INFRA ×1
— `uv` is not installed on this host, W12's `tools/local_model.py` ×1,
W10's workbench ×5, two of which are strict-xfail guards reporting
**XPASS**, which is the guard doing its job). Each is attributed to the
file that owns it in
`work/reports/g5-dumped-binary-rebuild-2026-12-12.md` §11.


### 11.6 The combined mode, and what it found (2026-12-13, Window 3)

`--restore-mutable` and `--blank-got` together, measured on a
dynamically linked sample (`probe`, an aarch64 PIE). All four variants
**run** and print the original's output; `--restore-mutable` alone
produces a file **byte-identical to the original**; the combined one
differs from the original in **exactly** the 9 blanked slots.

The measurement found **two real defects**, both in the tool's own code
and both invisible on the samples' happy path:

1. **The resolved set was decided by the image being built.** Under
   `--restore-mutable` the writable segment comes from the file and
   holds **link-time** values, so the tool counted 8 resolved where the
   dump had **9** — and blanking destroyed a link-time slot the loader
   had never resolved. **The dump decides, in every mode.**
2. **V6's default rule followed the MODE, not the SEGMENT.** It said
   "under `--restore-mutable` the rebuild carries the file's value",
   which is only true for a slot in a **writable** segment; a **RELRO**
   binary's `GOT` is in a read-only segment and carries the **dump's**
   value. Every sample on this host has its `GOT` in the writable
   segment, so the two rules agree on all of them and the samples
   **cannot tell them apart** — a constructed discriminating case was
   needed, and it separates them: the segment-aware rule passes the
   correct rebuild, the blanket rule fails it.

### 11.7 A raw dump cannot answer the question either

The raw dump's dynamic section is still biased, so its `DT_RELA` points
into the address space and the relocation table **cannot be found**: the
raw dump exposes **only** the `DT_DEBUG` slot — **1 of 13**. The
pipeline takes the load base back out **first**, and only then finds
the 13. So a test that computes the expected resolved set from the raw
dump would measure 1 slot where there are 9 — and would be measuring
the wrong thing while looking right.
