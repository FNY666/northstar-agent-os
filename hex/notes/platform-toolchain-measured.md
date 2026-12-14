# The platform's toolchain, as measured

**Date measured:** 2026-12-04
**Rule:** a tool earns its place only after it has been run by the platform, with the
exact command and the real output recorded. This file is that record. It is not a
wishlist; every version below was executed on this host.

---

## 1. Frida

| what | version | how it was measured |
|---|---|---|
| frida (python module, system python 3.14) | **17.30.0** | `python3 -c "import frida; print(frida.__version__)"` |
| latest on PyPI at the time of writing | **17.30.2** | `python3 -m pip index versions frida` → `Available versions: 17.30.2, 17.30.1, 17.30.0, …` |

**Correction to an earlier note.** An earlier version of this file said "PyPI
latest 17.30.1". That was true when it was written; the index now says **17.30.2**.
The installed version is still **17.30.0**. The two must match — the client and
the server/gadget — or the session refuses to connect.

**Correction to a second earlier note.** An earlier note claimed "intel's 17.28.0
is the latest". It is not: `17.28.1` and everything above it through `17.30.2`
exist. Any statement about "the newest frida" that cites a version older than the
PyPI index is stale and must be re-measured, not reused.

### Frida 17 API changes that broke earlier code (all measured)

| old API | 17 API | symptom when the old one is used |
|---|---|---|
| `Module.findExportByName(mod, name)` | `Module.getGlobalExportByName(name)` | the function is not a function / throws |
| `frida.get_remote_device("host:port")` | `frida.get_device_manager().add_remote_device(addr)` | argument error — 17 takes no positional address |
| `frida.get_device(name)` | `frida.get_device_manager().add_remote_device(addr)` | same |

### Two frida behaviours that cost real time

1. **A `TransportError: timeout was reached` from `script.load()` does NOT mean the
   script failed.** The client RPC has a ~25 s budget; the agent may still have
   loaded and run fine. **The rule is: when `script.load()` times out, go and read
   the agent's own log on the guest before concluding anything.**
2. **The device manager caches remote devices per address, and a failed
   connection poisons the cache.** Before retrying, call
   `dm.remove_remote_device(address)`, then `dm.add_remote_device(address)` again.

### `Interceptor` rules (measured on this host)

* `Interceptor.flush()` is **required** after attaching. Relocations are applied
  lazily, so hooks installed in a tight loop are not live until it is called.
* **Never do I/O inside a hook.** Logging inside a `memcpy` hook calls
  `File.write`, which calls `memcpy`, which re-enters the hook. The unbounded
  recursion starved the target thread so badly that the target never reached the
  code under analysis. The agent now uses a reentrancy guard and does no I/O in
  `onEnter`.

### `frida.Compiler` — device-free agent regression testing

```python
frida.Compiler().build(path, project_root=..., type_check="none")
```

compiles an agent without a device, so the agent's *syntax and API use* can be
regression-tested on a host with no guest attached.

---

## 2. jadx

| what | version | how it was measured |
|---|---|---|
| jadx | **1.5.7** | `work/tools/jadx-1.5.7/bin/jadx --version` → `1.5.7` |

It is **not** on `PATH`; the platform invokes it by its absolute path under
`work/tools/jadx-1.5.7/bin/`. A capability that shells out to `jadx` must use
that path, or it fails with `FileNotFoundError`.

---

## 3. ghidra-mcp (the decompile server)

The bridge pins `mcp>=1.28.1,<2.0.0`. The host's default python is **3.14**,
which the bridge does not support, and the 3.12 venv
(`work/venv-ghidra312/bin/python`) is the one that runs the suite.

Full list of the five blockers that were removed, and the runner that carries
them: `work/run_ghidra_tests.py` (see its docstring) and
`tests/cases/infra_ghidra.py`.

Measured result after the fixes: **1564 tests, 0 failures, 0 errors, 13 skipped.**

---

## 4. The Android guest (API 28, `diva28` AVD)

| fact | measured value |
|---|---|
| host arch | arm64 |
| emulator binary | x86_64, run under `/usr/bin/qemu-x86_64` |
| guest ABI | **x86 (32-bit)** |
| acceleration | none — no `/dev/kvm`; TCG only |
| `sys.boot_completed` | **never set** (encrypted userdata) — polling it is a HANG |
| `sys.logbootcomplete` | `1` once the framework is up — this is the flag to use |
| `MakePackageManagerServiceReady` | 224051 ms (224 s) |
| `dex2oat` of the EasterEgg | 192.371 s |
| `adb shell` cost | minutes when the guest is busy, <5 s when idle |
| JCE provider | **AndroidOpenSSL** (Conscrypt), native half `/system/lib/libjavacrypto.so`, **dlopen'd lazily** |

### The guest readiness gate

Three properties, **asked in ONE `adb shell` round-trip**, because each round-trip
costs minutes:

```
getprop sys.logbootcomplete; echo ---; cmd package list packages 2>&1 | head -3; echo ---; touch /data/local/tmp/.probe 2>&1 && echo WRITE_OK && rm -f /data/local/tmp/.probe
```

The write probe is not optional. After a long, heavily contended session the
guest's `/data` partition went **read-only** while `adb shell` still answered and
`sys.logbootcomplete` was still `1` — so the first two properties said "usable"
and every `adb push` then failed with

```
remote secure_mkdirs failed: Read-only file system
```

which looks like a permissions problem rather than a dead guest.

### `pm install` is a trap on this guest

It wedges in the package manager for over an hour. The path that works needs no
package manager at all:

```
CLASSPATH=/data/local/tmp/app.dex:/data/local/tmp/drv.dex \
  app_process32 /system/bin <your.class.Name>
```

runs a class in the guest's ART against the application's **own unmodified
`classes.dex`**.

---

## 5. Where the crypto capture point comes from (and why)

The Frida agent does not guess which function carries the plaintext or the key.
It reads the answer out of the provider's binary:

* `readelf -r /system/lib/libjavacrypto.so` → the provider calls the EVP layer
  through its PLT;
* `llvm-objdump -d` → the call sites;
* the provider's own log strings → the argument order.

Measured on this guest:

```
0003fbac  R_386_JUMP_SLOT  EVP_CipherInit_ex
0003fbb0  R_386_JUMP_SLOT  EVP_CipherUpdate
0003fbb4  R_386_JUMP_SLOT  EVP_CipherFinal_ex

EVP_CipherInit_ex(%p, %p, %p, %p, %d)   -> (ctx, type, impl, key, iv)
EVP_CipherUpdate(%p, %p, %d, %p, %d)    -> (ctx, out, outlen, in, inlen)
EVP_CipherFinal_ex(%p, %p, %d)          -> (ctx, out, outlen)
```

So: **the key is argument 3 of `EVP_CipherInit_ex`** (16 bytes for AES-128), and
**the plaintext is the output buffer of `EVP_CipherUpdate` and `EVP_CipherFinal_ex`**
(argument 1), with the lengths in argument 2.

The analyzer that does this is
`work/samples/round4/uncrackable/analyze_provider.py`; it is regression-guarded
by `tests/cases/g4_provider.py`, and the provider library it reads is vendored at
`work/samples/round4/uncrackable/artifacts/libjavacrypto.so`
(sha256 `065b3ee1099fa8462ab64e4764825c9564477341c7835021b05dd551ca93547d`)
so the check needs no live guest.

## 6. The frida-gadget on this guest — everything measured, in order

All of these were measured on 2026-12-04 against the guest's
`frida-gadget` (17.30.0, x86, Android API 28, TCG under qemu-x86_64).

### 6.1 The guest's logcat is the authority, and it is silent about everything else

The gadget's failures are only visible in ONE place:

    logcat -d | grep -i frida

The host-side symptom of every one of them is the SAME:

    frida.TransportError: the connection is closed

So the platform's rule is: **when a frida operation fails, read the
guest's logcat before theorising.** The host cannot tell a protocol bug
from a syntax error in the agent.

### 6.2 A syntax error in the agent is silent on the host and costs hours

MEASURED: the agent had a NESTED block comment —

    /* ... cipher.init(2 /* DECRYPT */, secretKeySpec) ... */

JavaScript has no nested comments, so the outer comment ended at the
inner `*/` and the rest of the header became code. The guest said:

    F Frida : Failed to start: Script(line 18): SyntaxError: unexpected token in expression: ','

and the host saw only "the connection closed", with **no agent log, no
capture file, and no other symptom**. That single character cost hours
of protocol archaeology.

**RULE: every agent is syntax-checked on the host before it is pushed.
`node --check agent.js` costs one second; the alternative costs hours.**

### 6.3 `interaction.type` must be `script`, not `listen`, for a sandbox

The gadget config that WORKS for a sandbox:

    {"interaction":{"type":"script","path":"/data/local/tmp/g4_agent.js"},
     "runtime":"qjs"}

With `"type":"listen"` the gadget opens a socket and the frida client
can attach (measured: the client enumerates the process and the attach
succeeds) — but `create_script()` / `script.load()` ends with the
gadget closing the connection, with **nothing** in the guest's log. The
same happens with a trivial `console.log('x')` script, so it is not
about the agent's size or content.

With `"type":"script"` the gadget loads the agent ITSELF at process
start, with no host client involved at all. For a sandbox that is the
right mode anyway: the instrumentation is part of the run, not
something attached from outside. The GO-file handshake still holds: the
agent installs its hooks and writes `/data/local/tmp/GO` before the
driver is allowed to call the application.

`"runtime":"qjs"` is REQUIRED: `"runtime":"v8"` makes the gadget fail
to come up at all (measured: the attach never connects). The Android
gadget binary contains the string "QuickJS runtime not available due to
build configuration", and QuickJS is what it does have.

### 6.4 `session` must be the bare string `"listen"`, not an object

MEASURED: `"session":{"type":"listen"}` and `"session":{"type":"script"}`
both break the attach; `"session":"listen"` works.

### 6.5 The gadget needs a warm-up window, and a readiness PROBE consumes the slot

MEASURED, precisely:

    t=+0s .. +5s   the handshake is closed with ZERO bytes
    t=+8s and later   HTTP/1.1 101 Switching Protocols

The zero-byte close is reported by the frida client as
`TransportError: connection closed` — indistinguishable from a
protocol bug.

And worse: the gadget's listen socket accepts exactly ONE client. A
readiness probe that opens a handshake **takes the very slot the frida
client needs**. Measured: with the probe in front of the attach, every
attach failed; with the probe removed and the wait replaced by a fixed
warm-up, the attach succeeded on the first try.

**RULE: a readiness gate must not consume the resource it gates. Wait,
then let the real client be first through the door.**

### 6.6 The frida client attaches DIRECTLY to the adb-forwarded port only through a relay

MEASURED: attaching to `127.0.0.1:27043` (the adb-forwarded guest port)
failed every time; the SAME attach through a local VERBATIM byte relay
succeeded on the first try. The relay must forward bytes verbatim — an
earlier relay that decoded and re-encoded the WebSocket frames stripped
the client's MASK, and the gadget correctly rejected the unmasked
frames with close 1002.

### 6.7 The EVP ABI: `outl` is a POINTER, and `type` is a POINTER

MEASURED against the guest's own libcrypto.so (2145 exports):

    EVP_CipherInit_ex(ctx, type, impl, key, iv)   key  = args[3]
    EVP_CipherUpdate(ctx, out, outl, in, inl)     plain = args[1], len = *outl
    EVP_CipherFinal_ex(ctx, out, outl)            plain = args[1], len = *outl

`outl` is an `int *`. Reading the argument slot itself yields the
address, not the length — the length guard then rejects it and the
plaintext is never captured. And `type` is a `const EVP_CIPHER *`, not
an int.

### 6.8 The guest is slow; the number of `adb shell` calls IS the cost

MEASURED: one `adb shell` on this guest costs **30-80 s** (and up to
530 s when the guest is busy). A host-side polling loop (even polling a
file) issues dozens of round trips and blows any sane timeout. The wait
must run GUEST-SIDE, and the report must come back in the SAME call.

MEASURED, and the most important number on this page: **from the
process start to the driver's `main` the guest needs ~12 MINUTES.**
The logcat says it exactly:

    19:05:26  D AndroidRuntime: >>>>>> START com.android.internal.os.RuntimeInit
    19:17:52  D AndroidRuntime: Calling main entry sg.vantagepoint.uncrackable1.Driver

12 minutes of ART startup under TCG. Two consequences:

  * a G4 run's timeout must be counted in TENS OF MINUTES, not
    seconds; a run with a 200 s wait cannot possibly work, and the
    symptom is an empty capture file, which looks like a hook
    problem;
  * the wait must be keyed on the DRIVER's output (`app verdict`), not
    on the capture file — the capture file appears as soon as the hooks
    are installed, which is much earlier.

And a THIRD consequence, which cost a whole run: the agent must dump
the capture REPEATEDLY, not once. The first version of the agent
dumped the capture exactly once, 60 s after loading — which is 11
minutes BEFORE the application does any crypto. The hooks had fired;
nobody wrote the result down. The capture file on the guest looked
exactly like a capture in which the hooks never fired.

### 6.9 The guest's crypto libraries -- measured, and they are BORINGSSL

MEASURED (2026-12-04) by pulling the guest's libraries and reading them
on the HOST (`work/samples/round4/uncrackable/pull_crypto_libs.py`):

| Library | EVP_Cipher* | EVP_Encrypt*/Decrypt* | raw AES block fns |
|---|---|---|---|
| `/system/lib/libcrypto.so` (1198396 B) | **yes** | **yes** | **yes** (`AES_ecb_encrypt`, `AES_decrypt`, ...) |
| `/system/lib/libssl.so` (341424 B) | no | **yes** | no |
| `/system/lib/libjavacrypto.so` (265792 B) | **yes** | no | no |
| `/system/lib/libcrypto_utils.so` (5988 B) | no | no | no |
| `/system/lib/libchrome-crypto.so` (10436 B) | no | no | no (SHA256 only) |

So the guest's `libcrypto.so` is **BoringSSL**: it exports BOTH the
OpenSSL general family (`EVP_Cipher*`) and the `EVP_Encrypt*`/
`EVP_Decrypt*` family AND the raw AES block functions.  Which one the
provider actually uses is an EMPIRICAL question, and the answer on this
guest is: **none of the EVP hooks fired.**

And the reason is ORDERING, not the symbol names:

**Conscrypt's native half (`libjavacrypto.so`) is dlopen'd LAZILY.**  It
is NOT in the process when the agent installs its hooks -- the very
library that does the AES appears only when the provider is first used.
So "hook every module that is there now" provably misses it.

The agent therefore (a) hooks the raw AES block functions as well, and
(b) **keeps polling**: every 3 s it re-enumerates the modules and hooks
any crypto module that has appeared since, and the driver pauses between
"the provider is loaded" and "the application runs" so that poll has time
to fire.

### 6.10 A corrected mistake: THREE map entries are NOT three instances

MEASURED: `/proc/PID/maps` showed `/system/lib/libcrypto.so` at three
addresses, and the first reading was "the library is mapped three times,
so the hook must cover all three".  **That reading was wrong.**  The
three entries are the three SEGMENTS of ONE mapping (r--, r-x, rw-);
the load base is the address of the FIRST segment.  The host analysis
that produced the "three instances" claim had taken the start address of
each segment instead of subtracting the segment's file offset.

The rule: **the load base of a mapping is `start - file_offset`, not
`start`.**  `readMapsBases()` in the agent now does the subtraction.

### 6.9 The gadget's config file name

The gadget binary contains the bare string `.config` and **no**
`frida-gadget.config` string, but `/data/local/tmp/frida-gadget.config`
IS honoured (measured: changing `runtime` or `session` changes the
gadget's behaviour, so the file is definitely read). The name is
assembled at runtime from the library's own name.
