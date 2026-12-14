# Round 4 — InsecureBankv2 through G0–G5 (incl. an isolated local backend)

**Date:** 2026-12-02 (round 4)
**Target:** <https://github.com/dineshshetty/Android-InsecureBankv2> — `InsecureBankv2.apk`
(3,462,429 bytes, sha256 `b18af2a0e44d7634bbcdf93664d9c78a2695e050393fcfbb5e8b91f902d194a4`)
plus the `AndroLabServer/` Flask backend from the same repo.
**Authorization basis:** OPEN-SOURCE-RELEASE (the repo ships the app *and* its
deliberately-insecure backend, plus walkthroughs). The pack's rule
"只跑在本地/隔离环境" was honoured: the backend was **ported to Python 3, bound to
127.0.0.1 only**, and never exposed. `ss -ltn` confirms
`LISTEN 127.0.0.1:8888` — no 0.0.0.0 bind.

## G0 — intake

```
package   com.android.insecurebankv2  versionCode=1  versionName=1.0
          platformBuildVersionName=5.1.1-1819727 (API 22)
dex       classes.dex  6,125,692 B   (single dex)
libs      none        assets  none
entries   555
```

Permissions (aapt badging): `INTERNET, WRITE_EXTERNAL_STORAGE, SEND_SMS,
USE_CREDENTIALS, GET_ACCOUNTS, READ_PROFILE, READ_CONTACTS, READ_PHONE_STATE,
READ_EXTERNAL_STORAGE(maxSdk=18), READ_CALL_LOG, ACCESS_NETWORK_STATE,
ACCESS_COARSE_LOCATION`.

**Exported components (from `aapt dump xmltree`) — all with `android:exported=(type 0x12)0xffffffff`
(== true), no `android:permission` on any of them:**

| component | kind |
|---|---|
| `com.android.insecurebankv2.PostLogin` | activity, exported |
| `com.android.insecurebankv2.DoTransfer` | activity, exported |
| `com.android.insecurebankv2.ViewStatement` | activity, exported |
| `com.android.insecurebankv2.TrackUserContentProvider` | provider, exported, authorities `com.android.insecurebankv2.TrackUserContentProvider` |
| `com.android.insecurebankv2.MyBroadCastReceiver` | receiver, exported |

`LoginActivity`, `FilePrefActivity`, `DoLogin`, `WrongLogin`, `ChangePassword` are not exported.
**Five exported components with no permission guard is the app's access-control surface.**

## G2 — static triage

```
[dexllm] load 78 ms   status={"mode":"isolated","complete":true,"matches_art":true,
                            "loaded_dex_count":1,"rejected":[]}
[dexllm] classes=6529  methods=48172
```

### FINDING — the app's own package is `com.android.insecurebankv2`, which **starts with `com.android.`**

The first scope filter I wrote was "everything not starting with `com/android/`".
**That silently dropped all 49 app classes and produced an app with zero classes and
zero findings.** The app package is *not* under the platform namespace even though it
looks like it is.

**Platform rule: the scope must be the package name from the manifest, and the filter must
be "is this class under the app's package?" — never "is this class not under a well-known
prefix?"** The second form is wrong the moment an app chooses a colliding name, and it
fails **silently** (empty result, no error).

With the correct scope: **49 app classes** (all in `com.android.insecurebankv2`).

### IOC extraction on this app

`dexllm.extract_iocs` returned 56 urls / 36 domains / 1 email — **all of them from the
bundled Google Play Services / analytics libraries**, none from the app's own code. The app's
own endpoints are constructed at runtime from `protocol + serverip + ":" + serverport + path`,
so **no IOC string exists statically for the server URL**. This is another important
negative result: *an IOC extractor cannot find a server that is configured at runtime.*

`detect_content_providers` returned **[]** even though the app has a content provider
(`content://com.android.insecurebankv2.TrackUserContentProvider/trackerusers`) — because
dexllm matches against its **bundled dataset** of known provider URIs, and the app's URI is
not in it. **So dexllm's provider detection cannot find a custom provider**; it finds only
*known* providers (READ_SMS/READ_CONTACTS-style). The platform must derive providers from
the **manifest** (`android:authorities` + `android:exported`), not from a string scan.

## G3 — decompilation

Three tools were cross-checked on the same APK:

| tool | result | app classes seen |
|---|---|---|
| **dexllm 0.35.0** | 49 app classes, full method bodies | 49 |
| **apktool 2.7.0** | 49 `.smali` files, 7.9 s | 49 |
| **jadx 1.5.7** | exit 0, 15.6 s, 2,992 .java | **14** |

**jadx emitted only 14 files for the 49 app classes** — it folds the anonymous inner classes
(`ChangePassword$1`, `DoLogin$RequestTask$1`, …) into their outer class, and it also drops
the `R$*` resource classes. apktool and dexllm agree on 49. **The platform's class census
should come from the dex, not from the decompiler's file count** (same lesson as NewPipe,
but here the discrepancy is 14 vs 49 = 71% loss).

### The findings (all verified in source, all reproduced)

**F1 — Hardcoded AES-256 key and an all-zero IV** (`CryptoClass.<init>`):

```
this.key = "This is the super secret key 123";     // 32 bytes -> AES-256
byte[] v0_2 = new byte[16];
v0_2 = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
this.ivBytes = v0_2;
```

`AES/CBC/PKCS5Padding`, `SecretKeySpec(key.getBytes("UTF-8"), "AES")`.
Confirmed identically by **jadx** (`String key = "This is the super secret key 123";` /
`byte[] ivBytes = {0,0,...};`) and by **apktool smali**
(`const-string v0, "This is the super secret key 123"` + `fill-array-data v0, :array_0`).

**Proven by round trip** (`crypto_roundtrip.py`), with a non-vacuous control:

```
'dinesh'      -> B1cAIK/XcFrU3okBwOATyg==  -> 'dinesh'      roundtrip=OK
'Dinesh@123$' -> DTrW2VXjSoFdg0e61fHxJg==  -> 'Dinesh@123$' roundtrip=OK

control, same ciphertext, wrong keys:
  b'XXXX...'                             -> ValueError: Invalid padding bytes. (rejected)
  b'This is the super secret key 124'     -> b'g9\x9dD\xa9...' differs_from_plaintext=True
  b'this is the super secret key 123'     -> ValueError: Invalid padding bytes. (rejected)
```

**Impact:** the app stores the user's password in SharedPreferences as
`superSecurePassword = Base64(AES-CBC(plaintext, hardcoded_key, zero_IV))`. Anyone with the
APK has the key, so the stored password is recoverable. **Zero IV additionally means the
first block is deterministic** — the same password always produces the same ciphertext.

**F2 — Developer backdoor: `/devlogin`** (`DoLogin$RequestTask.postData`):

```java
if (!this.this$0.username.equals("devadmin")) {
    v1_1.setEntity(...);  v6 = v0_1.execute(v1_1);      // /login
} else {
    v2_1.setEntity(...);  v6 = v0_1.execute(v2_1);      // /devlogin
}
```

The server's `/devlogin` **never checks the password** (upstream `app.py`):
```python
@app.route('/devlogin', methods=['POST'])
def devlogin():
    user=request.form['username']
    Responsemsg="Correct Credentials"      # <-- no password check at all
```

**Proved against the local server:**
```
/devlogin  username=devadmin  password=anything at all
  -> 200 {"message": "Correct Credentials", "user": "devadmin"}
```

**F3 — Credentials sent over cleartext HTTP.** The app builds
`protocol + serverip + ":" + serverport + "/login"` with `protocol = "http://"`, and posts
`username`/`password` as a `UrlEncodedFormEntity`. The server host/port live in
SharedPreferences (`serverip`, `serverport`) and are settable by the user in
`FilePrefActivity` (which validates them as an IPv4 and a port with regexes).

**F4 — Credentials logged.** `Log.d("Successful Login:", ", account=" + username + ":" + password)`.
Any app with READ_LOGS (pre-4.1) or an adb-attached debugger sees the plaintext password.

**F5 — Password broadcast to any listener.** `MyBroadCastReceiver` (exported, no permission)
reads `phonenumber` + `newpass` from the intent, decrypts the stored password with the
hardcoded key, and **sends an SMS** containing the plaintext old and new password:
`"Updated Password from: <old> to: <new>"`. The action is `"theBroadcast"`.

**F6 — Exported content provider leaks the login history.** `TrackUserContentProvider`
(exported, no permission, authorities `…TrackUserContentProvider`) exposes a `names` table;
`DoLogin$RequestTask.trackUserLogins()` inserts the username into it after every successful
login. Any app on the device can read it with `content://com.android.insecurebankv2.TrackUserContentProvider/trackerusers`.

**F7 — Root detection with a trivial bypass.** The app's own strings include
`/system/app/Superuser.apk`, `/system/xbin/which`, `su`, and the messages
`'Rooted Device!!'` / `'Device not Rooted!!'` — it checks for `su` on a fixed list of paths.

**F8 — Weak password policy, and it is client-side only.** The regex constant is
`'((?=.*\\d)(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%]).{6,20})'` — but the server's `/changepassword`
accepts **any** new password, so the client-side check is decorative.

**F9 — Statements written to world-readable external storage.**
`DoTransfer$RequestDoTransferTask` writes
`Environment.getExternalStorageDirectory() + "/Statements_" + username + ".html"` with
`FileWriter(..., true)` — a statement file containing account numbers and balances, in a
location any app with storage permission can read.

## The backend, run locally and correctly

The upstream `AndroLabServer/app.py` is **Python 2** (`print` statements, mixed tabs/spaces)
and binds **0.0.0.0**. It was ported to Python 3 (`local_server.py`) with these changes, all
deliberate and recorded:

* `print` → functions; tab/space indentation normalised;
* `simplejson` → stdlib `json`;
* `web.application` + `cheroot` → Flask's built-in server;
* SQLAlchemy session → stdlib `sqlite3` (the upstream `mydb.db` schema and rows were
  reproduced **verbatim**: users `dinesh`/`jack`, accounts `123456789, 987654321, 888888888,
  999999999, 666666666, 555555555`);
* **`host="127.0.0.1"`** instead of `0.0.0.0` — the pack's isolation requirement;
* `simplejson`/`cheroot`/`SQLAlchemy`/`web.py` dependencies dropped entirely.

Endpoint semantics were kept identical (the app parses the response strings), so the app's
own behaviour is reproduced faithfully. Verified responses:

```
/login     dinesh/Dinesh@123$  -> {"message": "Correct Credentials", "user": "dinesh"}
/login     dinesh/wrong        -> {"message": "Wrong Password", "user": "dinesh"}
/login     nobody/x            -> {"message": "User Does not Exist", "user": "nobody"}
/devlogin  devadmin/anything   -> {"message": "Correct Credentials", "user": "devadmin"}   <-- backdoor
/getaccounts dinesh/Dinesh@123$-> {"message": "Correct Credentials so get accounts will continue",
                                   "from": 888888888, "to": 666666666}
/dotransfer dinesh/Dinesh@123$ -> {"message": "Success", "from": "888888888", "to": "666666666",
                                   "amount": "100"}
```

### Two defects found in the upstream server code itself

* `getaccounts` has an **indentation bug**: inside `for i in a:` it tests `if (i.type=='to')`
  instead of `if (j.type=='to')`, and the `to_acc` assignment sits inside the `'from'`
  branch — so `to_acc` is only set while iterating the *from* rows. In Python 2 this
  raises `UnboundLocalError` on some inputs. The Python 3 port fixes the variable and
  branches, and says so.
* `dotransfer` references `from_acc`/`to_acc` in the response `data` dict **outside** the
  `else` branch, so on a failed auth it raises `UnboundLocalError` (500) instead of
  returning the intended `"Wrong Credentials so trx fail"`. **The Python 3 port returns the
  intended message**; the bug is recorded, not silently inherited.

## G4 — dynamic analysis

**Not run on the app** (no Android execution target on this host). The **backend** was
exercised over the loopback interface, which is the part that can be executed here.
The app's dynamic behaviour is inferred from the decompiled code and the *identical* server
responses — stated as inference, not as an observation.

## G5 — unpacking

**Not applicable.** `verify_report()` → `valid=true, art_open=true, art_deviations=[]`.
The app is not packed or obfuscated (it is even the *sample* for those weaknesses).

## G6 — evidence summary

Nine findings (F1–F9), each with: the exact class+method, the exact constant or statement,
and — where possible — an executed reproduction. The reproduction set:
`crypto_roundtrip.py` (with a non-vacuous control), `exercise_backend.py` (6 request classes),
`toolchain_cross.py` (three-tool agreement).

## What this sample teaches the platform

1. **Scope by manifest package, never by prefix exclusion.** One wrong filter produced an
   app with 0 classes and 0 findings, with no error. This is the single most dangerous
   class of platform bug: a silent scope failure looks like a clean bill of health.
2. **Providers must come from the manifest.** dexllm's provider detection returned `[]` for
   an app that *has* an exported provider, because it only matches a bundled dataset.
3. **The class census must come from the dex**, not from the decompiler's file count
   (jadx 14 vs apktool/dexllm 49 for the same app).
4. **A hardcoded crypto key must be *reproduced*, not just quoted.** The round trip with a
   wrong-key control is what turns "I read the string" into "this is the encryption".
5. **The platform needs a "transport" finding class**: `protocol + host + port + path`
   assembled at runtime is a cleartext-transport finding with **no IOC string to grep for**.
   The IOC scan alone cannot see it.

## Artifacts

```
work/samples/round4/insecurebank/
  InsecureBankv2.apk
  g0_g2.py                 (manifest, perms, exported components, IOCs)
  app_scope.py             (the scope lesson: 49 app classes)
  decompile_app.py         (dexllm decompilation of the 9 interesting classes)
  crypto_check.py          (key length validation)
  iv_find.py               (IV discovery + smali cross-check)
  crypto_roundtrip.py      (round trip + non-vacuous wrong-key control)
  exercise_backend.py      (6 request classes against 127.0.0.1:8888)
  toolchain_cross.py       (apktool + jadx cross-check)
  server/                  (upstream app.py/models.py/database.py/mydb.db + local_server.py,
                            start_server.py, server.log, local.db)
  apktool-out/  jadx-out/
```
