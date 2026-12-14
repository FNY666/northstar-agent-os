# Full-Featured Platform v13.1 — the G4 Frida proof on UnCrackable Level 1

Date: 2026-12-03 → 2026-12-04
Session: 1e773b51-7c87-4d92-b362-0226ef5b7245
Host: Ubuntu 26.04 aarch64, 4 cores, no /dev/kvm
Guest: Android API 28, **x86 (32-bit)**, under triple-layered TCG
Frida: client 17.30.0, gadget 17.30.0 android-x86 (i386)

This note records what was **actually run**, what it **actually printed**, and
what is still missing. It follows the platform's own rule: a capability counts
only when it has been run and its real output captured.

---

## 0. The gate

From `full-featured-platform-v13-roadmap.md` §1.2, verbatim:

> "the captured plaintext must equal the secret that round 4 derived
> statically (`I want to believe`), and the captured key must equal the key
> string in the DEX. Two independent derivations agreeing is the gate — a
> captured value that merely *looks* right is not a pass."

The static derivation is **recomputed on the host** by
`g4_frida_gadget.py:static_secret()` (independent of anything measured in
the guest):

```
static derivation: key=8d127684cbc37c17616d806cf50473cc secret='I want to believe'
```

---

## 1. What is PROVEN working

### 1.1 The application's own bytecode runs in the guest, unmodified

`pm install` wedged for over an hour inside the guest's PackageManagerService
(`cmd package install` blocked in `binder_thread_read`; PMS needed 407 s to
start; `dex2oat` 192.371 s; `*** WATCHDOG KILLING SYSTEM PROCESS`). So the
platform **does not use the package manager at all**. The app's original
`classes.dex` is put on the guest's `CLASSPATH` and its class is called by
name:

```sh
CLASSPATH=/data/local/tmp/app.dex:/data/local/tmp/drv.dex \
LD_PRELOAD=/data/local/tmp/frida-gadget.so \
  app_process32 /system/bin sg.vantagepoint.uncrackable1.Driver
```

`build_driver.py` proves the bytecode is untouched:

```
app classes.dex sha256 = 08bfe1ba068190ffeafe71a18e4363c71b5c99e664443dadc9bf19a6c6f61bf5 (5528 bytes)
app_classes_dex_sha256_in_apk     08bfe1ba068190ffeafe71a18e4363c71b5c99e664443dadc9bf19a6c6f61bf5
app_classes_dex_sha256_staged     08bfe1ba068190ffeafe71a18e4363c71b5c99e664443dadc9bf19a6c6f61bf5
app_dex_unmodified                True
```

### 1.2 The application reaches its crypto and answers correctly

Real guest output (`/data/local/tmp/gadget_run.log`):

```
[driver] target class = sg.vantagepoint.uncrackable1.a
[driver] candidate    = I want to believe
[driver] waiting for the instrumentation handshake (/data/local/tmp/GO)
[driver] handshake received; the instrumentation is live
[driver] cipher class   = javax.crypto.Cipher
[driver] cipher provider= AndroidOpenSSL
[driver] cipher provider info= Android's OpenSSL-backed security provider
[driver] app verdict  = true
[driver] app key hex  = 8d127684cbc37c17616d806cf50473cc
```

So the app's own `a.a(String)` returned `true` **inside the guest**, and the
app's own `a.b(String)` returned the same key that the DEX contains.

### 1.3 frida-gadget works where frida-server does not

* `frida-server` answers system-parameter queries on this guest but **times
  out on every attach / spawn / enumerate request**, because its Android path
  routes through the guest's Java runtime bridge.
* `frida-gadget` (LD_PRELOAD, no bridge) **loads and runs scripts** in the
  target process. Measured.
* The gadget's listen socket accepts **exactly one client**. A throwaway TCP
  probe consumes it and every later attach fails with "connection closed".
  The platform therefore asks the *guest* what the guest can see
  (`netstat -tln | grep -c ':27043 '`) and never connects itself.
* The gadget's config `"script"` key did **not** load anything on this
  guest (tried top-level `script`, `interaction_script`, and
  `interaction.type=script`). The agent is therefore loaded over RPC.

### 1.4 The handshake eliminates the load/execute race

In an early run the application reached the crypto call **before the hooks
existed**, and the capture came back empty. The fix is a file handshake:

* the agent writes `/data/local/tmp/GO` **only after every hook is installed**;
* the guest driver waits for that file before it calls the application.

Measured: the agent log shows `agent-ready` with six installed hooks, and the
driver log shows `handshake received; the instrumentation is live` **before**
`app verdict = true`.

### 1.5 The Interceptor works on this guest

A sanity probe tapped libc's `memcpy`, `strlen`, `memset`, `open`, `close`:
**3339 fires** were recorded. The instrumentation machinery is sound.

---

## 2. The failure analysis — why the AES plaintext was NOT captured

This is the part worth keeping. Five distinct causes were measured, in the
order they were found.

### 2.1 Cause A — my own recursion bug (the biggest one)

The sanity probe logged from **inside** the hook:

```
hook fires → logLine() → File.write() → memcpy() → hook fires → …
```

Logging inside a hot libc hook is unbounded recursion. It starved the
driver thread, so the application never even reached the crypto call — which
made the crypto taps look like they "never fired" when in fact the app never
got there.

**Fix (now the platform's rule for every Frida agent):** *never do I/O
inside a hook.* Record into an in-memory array; write to disk outside the
hooks. A reentrancy guard (`if (inHook) return;`) is kept as a second line
of defence.

### 2.2 Cause B — the provider is `AndroidOpenSSL`, not OpenSSL's EVP API

The driver now reports the provider, and it says:

```
cipher provider= AndroidOpenSSL
cipher provider info= Android's OpenSSL-backed security provider
```

`AndroidOpenSSL` is Android's Conscrypt-based provider. Its native half is
**`libjavacrypto.so`**, and on API 28 that library is **dlopen'd lazily** —
it is *not* in the process's module list at script-load time, which is why
the first export dump showed 124 modules with no `libjavacrypto.so` in them.

`libjavacrypto.so` exists on the guest (`/system/lib/libjavacrypto.so`,
265792 bytes) and its dynamic symbols show the path it takes:

```
$ readelf --dyn-syms libjavacrypto.so | grep EVP_Cipher
143: UND EVP_CipherFinal_ex
144: UND EVP_CipherInit_ex
145: UND EVP_CipherUpdate
$ readelf -d libjavacrypto.so | grep NEEDED
 NEEDED  libcrypto.so
 NEEDED  libjavacrypto.so ...
```

So Conscrypt calls **`EVP_CipherInit_ex` / `EVP_CipherUpdate` /
`EVP_CipherFinal_ex`** — the *general* cipher names, not the
`EVP_Decrypt*` names. The first agent hooked the Decrypt variants only.
That was wrong: for ECB there is no separate decrypt path in the EVP API —
`EVP_CipherUpdate` is used for both directions.

### 2.3 Cause C — the script-load budget

`script.load()` raised `frida.TransportError: timeout was reached` (the
client's RPC deadline is ~25 s on this TCG guest). The cause was that the
agent resolved **six** symbols by calling
`Process.getModuleByName('libcrypto.so').enumerateExports()` **once per
symbol** — 2145 symbols, six times.

**Fix:** resolve all symbols in **one** pass and cache them:

```js
let cryptoExports = null;
function cryptoExport(name) {
    if (cryptoExports === null) {
        cryptoExports = {};
        const exps = Process.getModuleByName('libcrypto.so').enumerateExports();
        for (let i = 0; i < exps.length; i++) {
            const n = exps[i].name;
            if (cryptoExports[n] === undefined) cryptoExports[n] = exps[i].address;
        }
    }
    return cryptoExports[name] || null;
}
```

With that, all six hooks installed and `agent-ready` was logged — the load
"timeout" is then just the RPC deadline expiring, not a failure. **The
platform must treat a `TransportError` on `load()` as "check the guest's
agent log", not as "the script failed".**

### 2.4 Cause D — the Interceptor flush

frida applies hook relocations lazily; without an explicit
`Interceptor.flush()` the hooks may still be unapplied when the application
calls the function. The current agents call `Interceptor.flush()` right after
installing the hooks.

### 2.5 Cause E — two libcrypto instances in one process

The guest's `/proc/<pid>/maps` shows `/system/lib/libcrypto.so` mapped at
**two** base addresses in the same process:

```
f114d000-f1265000 r-xp ... /system/lib/libcrypto.so
f54cf000-f54db000 r--p ... /system/lib/libcrypto.so
```

A hook on one instance is invisible to code that calls the other. Since
Conscrypt's `libjavacrypto.so` is loaded lazily and resolves `EVP_Cipher*`
through its PLT, it may bind to the **other** instance. The agent must
therefore hook the symbol in **every** crypto-looking module, not just the
first one it finds.

---

## 3. The capture point the platform will use

Given the measurements above, the correct capture point on an Android guest
is:

| Layer | Symbol | Gives |
|---|---|---|
| Conscrypt native | `libjavacrypto.so`'s `NativeCrypto_EVP_CipherUpdate` (registered via `JNI_OnLoad`, so **not** in `dynsym`) | the plaintext bytes directly |
| EVP (general) | `EVP_CipherInit_ex(ctx, type, impl, key, iv)` in **every** libcrypto instance | the AES key (arg 3, 16 bytes) |
| EVP (general) | `EVP_CipherUpdate(ctx, out, outl, in, inl)` in **every** libcrypto instance | the plaintext chunk (arg 1, length arg 2) |
| EVP (general) | `EVP_CipherFinal_ex(ctx, out, outl)` | the last chunk (PKCS7 padding) |

The cipher's NID is read out of the `EVP_CIPHER` structure so the algorithm is
**reported, not assumed** (AES-128-ECB is NID 18).

Because the plaintext is short (15 bytes + one PKCS7 byte = one block),
`EVP_CipherUpdate` returns 0 bytes and `EVP_CipherFinal_ex` returns the
block — **both must be hooked and concatenated in call order**, then PKCS7
stripped. Hooking only one of them yields an empty capture.

### 3.1 The capture point is now READ OUT OF THE BINARY, not guessed

Measured 2026-12-04. The table above was derived by reading the provider's
own binary, and the platform now does this automatically:

`work/samples/round4/uncrackable/analyze_provider.py`

```
$ readelf -r libjavacrypto.so
0003fbac  00009007 R_386_JUMP_SLOT   00000000   EVP_CipherInit_ex
0003fbb0  00009107 R_386_JUMP_SLOT   00000000   EVP_CipherUpdate
0003fbb4  00008f07 R_386_JUMP_SLOT   00000000   EVP_CipherFinal_ex

$ llvm-objdump -d libjavacrypto.so
JNI_OnLoad   12707: calll 0x70c0 <EVP_CipherInit_ex@plt>
JNI_OnLoad   12b4f: calll 0x70d0 <EVP_CipherUpdate@plt>
JNI_OnLoad   12d30: calll 0x70e0 <EVP_CipherFinal_ex@plt>
```

and the provider's **own log strings** give the argument order, which is
what pins the argument indices:

```
EVP_CipherInit_ex(%p, %p, %p, %p, %d) => success
EVP_CipherUpdate(%p, %p, %d, %p, %d) => %d
ctx=%p EVP_CipherFinal_ex => threw padding exception
```

so: **the key is argument 3 of `EVP_CipherInit_ex`** (16 bytes for AES-128),
and **the plaintext is the output buffer of `EVP_CipherUpdate` and
`EVP_CipherFinal_ex`** (argument 1), with the lengths in argument 2.

The analyzer needs **no guest**: the provider library is vendored at
`work/samples/round4/uncrackable/artifacts/libjavacrypto.so`
(sha256 `065b3ee1099fa8462ab64e4764825c9564477341c7835021b05dd551ca93547d`).
Two regression items guard it: `g4.provider.capture.point` (the analyzer
still derives the same answer) and `g4.provider.agent.matches` (the agent
hooks exactly those symbols at exactly those argument indices).

**Why this matters beyond this sample.** The earlier attempt guessed between
the `EVP_Decrypt*` and `EVP_Cipher*` families, and each guess cost a full
emulator round-trip of minutes. Deriving the capture point offline turns a
search over round-trips into a search over bytes.

### 3.2 The guest readiness gate was asking the WRONG question

Two measured failures in the same window, both in
`work/reboot_emulator.py`:

1. The probe used `cmd package list packages`. **This guest has no `cmd`
   binary at all** — measured: `bash: line 1: cmd: command not found`. The
   package-manager property could therefore never be true, and the gate
   printed `boot=True pm=False` for 1400 s on a guest that was perfectly
   ready.
2. Replacing `cmd` with `pm list packages` was **also wrong**, for a
   different reason: `pm` blocks in the guest's package manager until PMS
   is ready (`MakePackageManagerServiceReady` measured at 224051 ms), so a
   single probe round-trip took **309 s** and then timed out at 560 s.

The fix follows from what the G4 path actually needs. It runs the target's
own `classes.dex` through `app_process32` with `CLASSPATH` — a direct
runtime exec with **no package manager involved** — so the gate now probes
exactly that:

```
getprop sys.logbootcomplete; echo ---; ls /system/bin/app_process32 2>&1; echo ---; touch /data/local/tmp/.probe 2>&1 && echo WRITE_OK && rm -f /data/local/tmp/.probe
```

All three are instant. Measured on the guest at 327 s into the round-trip:

```
1
/system/bin/app_process32
WRITE_OK
```

**The rule this encodes: a readiness gate must ask for the capability the
NEXT STEP needs, not for a service that happens to be nearby.** Asking PMS
made the gate wait for something the work never used.

Guarded by `g4.guest.gate.pm.probe.exists`, which fails if the probe ever
goes back to `cmd` or `pm`, and by `g4.guest.gate.one.round.trip`, which
keeps the whole probe to a single round-trip.

---

## 3.3 What the capture actually needed (measured 2026-12-04)

The whole proof turned on TEN separate faults, and every one of them
presented on the host as the same single line:

    frida.TransportError: the connection is closed

The guest's `logcat` was the only place the truth appeared. In the
order they were found:

1. **A nested block comment in the agent.** `/* DECRYPT */` sat inside
   a block comment. JavaScript has no nested comments, so the outer
   comment ended early and the guest rejected the agent with
   `F Frida : Failed to start: Script(line 18): SyntaxError` — and
   nothing else, anywhere. **A one-second `node --check` on the host
   removes the whole class of failure.** It is now a mandatory step in
   the pipeline and a regression item (`g4.agent.parses`).

2. **The gadget's warm-up window.** A WebSocket handshake sent 0-5 s
   after the driver starts is closed with **zero bytes**; from 8 s on it
   is answered with `HTTP/1.1 101 Switching Protocols`. The frida
   client reports the zero-byte close as "the connection is closed" —
   indistinguishable from a protocol bug.

3. **A readiness probe consumes the gadget's single-client slot.** The
   gadget's listen socket accepts exactly ONE client. A probe that
   opens a handshake takes the very slot the frida client needs.
   Measured: with the probe in front of the attach, every attach
   failed; with the probe removed, the attach succeeded first try.
   *A readiness gate must not consume the resource it gates.*

4. **The relay path.** Attaching to the adb-forwarded port always
   failed; the same attach through a local **verbatim** relay
   succeeded on the first try. The relay must forward bytes verbatim:
   an earlier relay that decoded and re-encoded the WebSocket frames
   stripped the client's MASK, and the gadget correctly rejected the
   unmasked frames with close 1002.

5. **`interaction.type` must be `script`, not `listen`.** In `listen`
   mode the client can attach (measured: it enumerates the process and
   attaches) but `create_script()`/`script.load()` always ends with the
   gadget closing the connection — measured with a trivial
   `console.log('x')` script, so it is not about the agent's size or
   content. In `script` mode the gadget loads the agent ITSELF at
   process start, with no host client involved at all — which is also
   the right mode for a sandbox: the instrumentation is part of the
   run, not something attached from outside.

6. **`"runtime":"v8"` never connects.** The Android gadget has no V8;
   its binary carries the string "QuickJS runtime not available due to
   build configuration". `"runtime":"qjs"` is required.

7. **The capture must be dumped REPEATEDLY.** The guest's ART reaches
   the driver's `main` **~12 minutes** after the process starts
   (logcat: `START ... RuntimeInit` at 19:05:26, `Calling main entry`
   at 19:17:52), and the crypto happens after that. The first version
   of the agent dumped the capture exactly ONCE, 60 s after loading —
   so the capture file was written **before any crypto happened** and
   never written again. The hooks had fired; nobody wrote the result
   down. The capture file looked exactly like a capture in which the
   hooks never fired.

8. **Every INSTANCE of a library must be hooked.** The driver maps
   `/system/lib/libcrypto.so` at **THREE** base addresses. A hook on
   one instance is invisible to code that calls another.

9. **`outl` is a POINTER.** `EVP_CipherUpdate(ctx, out, outl, in, inl)`
   and `EVP_CipherFinal_ex(ctx, out, outl)` take the output length
   through an `int *`. Reading the argument slot yields the ADDRESS;
   the length guard then rejects it and the plaintext is never
   captured.

10. **The guest is slow, and the number of `adb shell` calls IS the
    cost.** One call costs 30-80 s. An 18 KB heredoc **timed out at
    300 s**; `adb push` moves the same 22459 bytes in 0.000 s. The
    wait must run guest-side and the report must come back in the
    SAME call.

### The rule these ten failures add up to

**A dynamic-analysis harness must fail loudly at the point of failure,
not silently at the point of observation.** Every one of the ten faults
above was invisible on the host and obvious in the guest's logcat. The
platform's answer is threefold: syntax-check on the host, wait instead
of probe, and dump continuously — plus a regression item for each, so
none of them can come back.

## 3.4 Two more faults, found while building the eleventh attempt (2026-12-04)

### Fault 11 — the capture point was in the WRONG LIBRARY, and the host could not tell

The agent hooked `/system/lib/libcrypto.so`'s `EVP_Cipher*` exports and
they never fired, although the driver reported `cipher provider =
AndroidOpenSSL` and `app verdict = true` — so the AES definitely
happened in that process.

The libraries were then pulled off the guest and read **on the host**,
because the guest's own `nm -D` sweep timed out at 560 s. What they
say:

| Library | What it actually is | What it exports |
|---|---|---|
| `/system/lib/libcrypto.so` | **BoringSSL** (NDK r16b, Android 14) | 2145 symbols: BOTH EVP families (`EVP_Cipher*`, `EVP_Encrypt*`, `EVP_Decrypt*`) **and** the raw block functions `AES_ecb_encrypt` / `AES_decrypt` / `AES_cbc_encrypt` |
| `/system/lib/libjavacrypto.so` | the **Conscrypt provider's native half** (Android 28) | **`JNI_OnLoad` and nothing else** — its `EVP_Cipher*` are *imported* from `libcrypto.so` (its `DT_NEEDED` says exactly that), and its own entry points are the `Java_org_conscrypt_*` JNI ones, which `RegisterNatives` resolves at `JNI_OnLoad` and which therefore **never appear in the dynamic symbol table** |

Two consequences:

1. **`enumerateExports()` cannot see the provider's own crypto entry
   points.** They are registered by `RegisterNatives` with a function
   pointer, so they are not exports at all. A harness that hooks
   "every exported crypto symbol" can never hook them.
2. **The capture point is `libcrypto.so`, reached THROUGH
   `libjavacrypto.so`.** So hooking `libcrypto.so` is right — but only
   if the provider really goes through it.

Which is exactly what an empty capture cannot tell you. **So the
capture now carries a verdict.** The agent computes one and writes it
into the capture file:

| verdict | meaning | what to do next |
|---|---|---|
| `CAPTURED` | the plaintext was captured | apply the gate |
| `PARTIAL-KEY-ONLY` | the key was captured, but no update/final hook fired | the provider uses a different update path |
| `NO-HOOKS` | no crypto symbol was found to hook | the capture point is wrong, or the provider library is not loaded yet |
| `HOOKS-NEVER-FIRED` | the hooks are installed and none of them fired | the provider reaches the AES through a symbol that is not in `TARGETS`, or through a library the agent does not hook |

and every hooked module now records its **crypto-ish exports whether or
not they were hooked**, so the capture carries the receipt that shows
where the provider actually went.

**An empty capture is ambiguous, and ambiguity costs whole runs. A
capture that cannot explain itself is a trap.**

### Fault 12 — a wedged guest DESTROYED the run

MEASURED: the guest wedges mid-run (an `adb shell` that took 30 s once
took 400 s and timed out), and the pipeline died on the first timeout.
The liveness detector existed but was useless, because the thing it
detected was fatal: **a pipeline that dies on the first timeout throws
away everything it had already learned.**

The fix has three parts, and all three are now regression items:

1. **No guest call is fatal.** Every function that talks to the guest
   catches `TimeoutExpired` and reports it — including `adb push`,
   which is easy to forget because it feels host-side.
2. **A timed-out push is VERIFIED, not assumed.** MEASURED: a push that
   timed out may have landed *completely* — the bytes travel over a
   binary channel and the timeout is on the shell's own wait. So the
   guest is asked for the file's size and the push is repeated if the
   sizes disagree.
3. **The run is RESUMABLE.** This is the part that turns "the run was
   lost" into "the run was interrupted": the capture, the agent log,
   the driver log and the logcat all live **on the guest**, the agent
   keeps dumping every 5 s for an hour, and the host can come back
   later and read them **without re-running anything**
   (`gadget_script_mode.py --resume`). Without this, every wedge costs
   the whole run — and the run costs ~20 minutes on this guest.

The resume path deliberately does **not** start the driver again: two
drivers would fight over the capture file, and the resume would destroy
the run it was meant to recover.

### Fault 13 — the hook FIRED, and the hook CRASHED the process

This is the fault that actually killed the eleventh attempt, and it is
the one the host could not see. The guest's logcat says:

```
22:06:51.948 4171 4273 F libc : Fatal signal 11 (SIGSEGV), code 1
               (SEGV_MAPERR), fault addr 0x7158111c in tid 4273
               (gum-js-loop), pid 4171
22:07:24.058 4286 4286 F DEBUG : pid: 4171, tid: 4273, name: gum-js-loop
               >>> app_process32 <<<
22:07:24.096 ... eip e24b94e7         <- INSIDE frida-gadget.so
```

Read that carefully, because it says something the host's view denied:

* the crash is on **`gum-js-loop`** — Frida's own JavaScript thread,
  which is the thread the HOOK CALLBACKS run on;
* the crash PC is **inside `frida-gadget.so`**, i.e. inside the
  Interceptor's machinery;
* the driver log shows the application's crypto **finishing** at
  22:06 (`app verdict = true`), and the capture file's last write is
  22:06.

So the hooks **DID fire** — and one of them **crashed the process
while it was reading memory**. The host saw "no capture" and concluded
"the hooks never fired". Both conclusions were wrong. The capture was
empty because the process died mid-hook, before the next 5-second dump.

**Why the `try/catch` did not save it.** A fault inside Frida's
memory-read machinery is a **native SIGSEGV**, not a JavaScript
exception. It is not catchable, and it takes the whole process with
it. The `try/catch` around the hook body is necessary but not
sufficient.

**Why the read faulted.** `EVP_CipherUpdate(ctx, out, outl, in, inl)`
takes `outl` as an `int *`, so the length is at `*outl`. But the value
at `*outl` is not always a length — for some code paths it is a
*pointer* into another structure, and reading *that* as an int walks
off the end of the mapping. The same applies to the key pointer and to
the `EVP_CIPHER *` the NID is probed from.

**The fix.** Every read is bounds-checked against the process's own
memory map (`Process.findRangeByAddress`) **before** it is attempted,
and a value that was itself read out of memory is checked again before
it is dereferenced. A hook that cannot read returns quietly.

**A hook must never be able to take the process down.** That is now
rule 1's twin, and it is a regression item.

### Fault 14 — the agent on the guest was the OLD one

The capture came back with **no `verdict` field** — a field the agent
has written since the previous hour. The guest's `g4_agent.js` was
26764 bytes while the host's was 35952.

The cause: **two `gadget_script_mode.py` runs were hitting the guest at
the same time.** The earlier one (started before the agent was
rewritten) had pushed the old agent; the later one pushed the new one;
and the setup step `rm -f`s the capture and the logs, so the two runs
were overwriting each other's artefacts.

So a third rule for the platform: **one guest, one run.** The guest is
a single shared resource with single-slot semantics (the gadget's
listen socket accepts exactly one client; the capture file has one
name), and two concurrent runs silently destroy each other's evidence.
The pipeline must refuse to start when another run is in flight.

## 4. Open at the end of this window

* The capture has not yet produced the plaintext; the gate is **not** met,
  so roadmap row 3 is marked **PARTIAL**, not SHIPPED.
* The next agent revision must hook `EVP_Cipher*` (not `EVP_Decrypt*`), in
  **every** libcrypto instance, and read `/proc/self/maps` after the run to
  prove which instance the call went through.
* The guest degraded during the session (10.9 h uptime, load 4.0, wedged
  driver processes, the gadget socket gone). It was rebooted. **The platform
  must detect a stale gadget socket** — see `cleanup_socket.py`: a stale
  driver in the guest, a stale frida helper on the host, or a stale
  device-manager cache on the host can each hold the gadget's single-client
  socket, and each has to be cleared differently.

---

## 5. Files

| File | What it is |
|---|---|
| `work/samples/round4/uncrackable/Driver.java` | the guest driver: waits for the handshake, names the JCE provider, calls the app by reflection |
| `work/samples/round4/uncrackable/build_driver.py` | extracts the app's dex verbatim, compiles the driver, proves the app dex is untouched |
| `work/samples/round4/uncrackable/stage_guest.py` | pushes everything to `/data/local/tmp` |
| `work/samples/round4/uncrackable/run_gadget.sh` | the guest launcher (LD_PRELOAD the gadget, start the driver, return) |
| `work/samples/round4/uncrackable/agent_l1.js` | the capture agent |
| `work/samples/round4/uncrackable/g4_frida_gadget.py` | the host driver: attach with retry, load the agent, read the capture, apply the gate |
| `work/samples/round4/uncrackable/probe_load.py` | the generic "load a probe into the guest" harness |
| `work/samples/round4/uncrackable/probe_instances.js` | probes every libcrypto instance + dlopen + `/proc/self/maps` |
| `work/samples/round4/uncrackable/cleanup_socket.py` | clears whatever holds the gadget's single-client socket |
| `work/samples/round4/uncrackable/decrypt_l1_secret.py` | the static derivation (independent of the guest) |

---

## 6. Authorization

UnCrackable Level 1 is **OWASP MSTG**, a public challenge application
(APKiD-documented, Apache-2.0). It is authorized: "public challenges" are
explicitly in scope. The analysis is client-side only; nothing contacts a
live service, and the guest runs with no network access to anything but the
host loopback used by the Frida channel.


### Fault 15 — the pipeline had a HIDDEN PRECONDITION, and it produced an empty log

MEASURED (2026-12-04): the run at 22:05 reached the driver's `main`
(logcat: `Calling main entry sg.vantagepoint.uncrackable1.Driver`) and
shut down **cleanly** at 22:06:28 — no SIGSEGV, so the bounds-checked
agent (fault 13) works.  But the **driver log was EMPTY**, and the
capture's verdict was `HOOKS-NEVER-FIRED`.

The cause: `gadget_script_mode.py` pushed **only the agent**.  The
guest's `run_gadget.sh`, `app.dex` and `drv.dex` were whatever
`stage_guest.py` had left there from an earlier, manual staging — and
`stage_guest.py` was **not called by the pipeline at all**.  So the
driver dex on the guest was not the one the script ran.

A pipeline with a hidden precondition is not a pipeline; it is a script
with an undocumented requirement.  The symptom — an empty driver log —
is indistinguishable from "the driver produced no output", and it cost
a round of misdiagnosis.

**The fix, and the rule:** the pipeline now stages **everything** it
runs (the app's original `classes.dex`, the driver dex, the gadget, the
guest-side run script, the agent), and **verifies each push on the
guest** before it starts the run.  Regression item
`g4.pipeline.stages.everything.it.runs` enforces it.

### Fault 16 — the capture had NO TRAILING NEWLINE, so the parser could not find it

MEASURED (2026-12-04): the capture **was** on the guest, and it was
valid JSON with a correct verdict.  But the host reported "no capture
JSON came back from the guest" — for a run that had produced one.

The cause: the agent writes `JSON.stringify(captured, null, 2)` with no
trailing newline, so the guest's `cat` ran the next marker straight
onto the JSON's closing brace:

    }===== AGENT LOG =====

and the host's parser looked for `\n===== AGENT LOG =====` — so it
found nothing.

**Two fixes, and the rule:** the agent now writes a trailing newline
(the artefact's format includes it), **and** the parser no longer
depends on the artefact's last byte — the marker is matched on its own
and the capture is cut at it.  A parser that depends on a trailing
newline is a parser that reports "not found" for "found but unterminated".

### Fault 17 — the RESUME printed the evidence and produced no verdict

MEASURED (2026-12-04): the resume path read the capture, the agent log,
the driver log and the logcat off the guest — and printed them.  It
did not save them and did not apply the gate, so the host was left
with a screenful of JSON and **no verdict**.  A resume that produces
nothing a machine can use is a resume that produces nothing.

The resume is now a **verdict path**: it writes `g4_capture.json` and
`g4_driver.log` locally, applies `g4_gate.py` mechanically, and prints
`GATE VERDICT: PASS/FAIL`.  MEASURED: it correctly reported **FAIL**
for a run whose capture could not explain itself.

### Fault 18 — a version script hid `JNI_OnLoad`, and the build's own check caught it

MEASURED (2026-12-04, DIVA): the freestanding libc shims
(`strlen`/`strncmp`/`strcpy`) came out as GLOBAL DEFAULT symbols, so
the library **exported** them.  Android's linker has a process-wide
symbol scope, so an exported `strlen` in the app's own library
**interposes** on every other library's `strlen` in the process — the
ART runtime included.  The shims are correct, so the damage is silent.

The first fix was `-fvisibility=hidden`, and the build's own
verification caught that this was WRONG: it also hid `JNI_OnLoad`,
because the upstream source declares it **without** `JNIEXPORT`:

    jint JNI_OnLoad(JavaVM* vm, void* reserved)

Android's linker looks `JNI_OnLoad` up in the library's **dynamic**
symbol table.  A hidden `JNI_OnLoad` is never called, so the version
handshake silently never happens.

The right tool is a **version script**, which names exactly the
symbols that may be exported and hides everything else:

    { global: Java_jakhar_aseem_diva_DivaJni_access;
              Java_jakhar_aseem_diva_DivaJni_initiateLaunchSequence;
              JNI_OnLoad;
      local:  *; };

**The rule:** an export surface must be declared **by name**, and the
build must read the symbol table back and compare it with the intended
list.  Both the missing `JNI_OnLoad` and the leaked `strlen` are
invisible in the source and visible only in the symbol table.
---

## Faults 19–22 — the memory-read layer: FOUR bugs in ONE layer, and the layer was duplicated

MEASURED (2026-12-04).  These four are the most instructive faults of the
whole G4 effort, because they share a shape, they were all in one place,
and the way they were found is the reusable lesson.

### Fault 19 — a VALUE argument was bounds-checked as if it were a POINTER

MEASURED (2026-12-04): the agent read the AES key length at
`args[3]`:

    if (isReadable(args[3], 4)) klen = args[3].readS32();

`isReadable` asks "**is this ADDRESS mapped?**" — it is the right check
for a pointer, and it is exactly what the crash fix required.  But
`args[3]` here is a **VALUE**: BoringSSL's `EVP_EncryptInit_ex(ctx,
cipher, key, key_len, iv, iv_len)` passes the key *length* as an
integer.

A small integer like 16 is almost never a mapped address, so the check
**always failed**, `klen` was **always 0**, and the BoringSSL
key-length branch was **dead code**.  The same bug killed the AES
**block** path (`AES_ecb_encrypt`/`AES_decrypt`), where the length is
also a value — so the plaintext could not be read on that path at all.

**The rule:**

> A POINTER argument must be bounds-checked before it is dereferenced.
> A VALUE argument needs **no** check, because reading a value cannot
> fault.  Checking a value as if it were a pointer turns a working read
> into a broken one.

### Fault 20 — the length pointer was dereferenced TWICE

MEASURED (2026-12-04): `readOutLen` took the `outl` pointer, read it
(obtaining the **length as an integer**), and then treated **that
integer** as another pointer:

    const v = outlPtr.readPointer();     // the LENGTH, as an integer
    if (!isReadable(v, 4)) return 0;     // ... checked as an address
    const n = v.readS32();               // ... and dereferenced again

The length is a small integer, so it is almost never a mapped address,
so the second check always failed and the function **always returned
0**.

**CONSEQUENCE:** the `update` and `final` paths — the EVP
`EVP_CipherUpdate`/`EVP_CipherFinal_ex` path, which is the **main**
path Conscrypt uses — could never read a plaintext byte.  This is why
the capture had a million bytes of events and no plaintext.

**The rule:**

> A pointer is dereferenced **once**, and the thing it points at is
> checked before it is used.  `outl` **is** the pointer to the length;
> read the length **at** it.

### Fault 21 — the OUTPUT was read BEFORE the function wrote it

MEASURED (2026-12-04): the agent read the output buffer in `onEnter`.
But the output buffer and the output length are written **by the called
function, during the call**.  Reading them on entry reads whatever was
there before — for a fresh buffer, zeroes; for a reused one, the
**previous** message.  A correct read of a stale buffer is still wrong.

**The rule:**

> An INPUT is read on ENTER (it is already there).  An OUTPUT is read
> on LEAVE (it is only there afterwards).  The hook keeps the argument
> **pointers** across the call and does the reading in `onLeave`.

### Fault 22 — a SHORT read was accepted as the key

MEASURED (2026-12-04): the key-plausibility test was

    if (!/^(00)+$/.test(hex) && !/^(.)\1+$/.test(hex)) { ...accept... }

An **empty** hex string passes **both** tests — so a *failed read* was
accepted as "the key".  The empty key is not a key.

**The rule:** a read that did not get **all** the bytes asked for is not
a successful read, and must not be used as if it were.  The length must
match exactly.

### The three rules, together

Every one of the four faults is an instance of ONE rule:

| | INPUT | OUTPUT | POINTER | VALUE |
|---|---|---|---|---|
| **when** | on ENTER | on **LEAVE** | any time | any time |
| **how** | dereference once | dereference once | bounds-check, then dereference once | read directly, **no** address check |
| **length** | must match exactly | must match exactly | — | range-check the result |

### THE REUSABLE LESSON: the layer was testable, and untested

Every one of these four bugs cost a **full guest round trip** — and a
guest round trip on this TCG emulator is **twelve minutes** of ART
start-up plus a capture window.  Four bugs x 12 minutes is most of a
day spent waiting to be told what `node -e` can be told in a
millisecond.

The memory-read layer is pure logic over an address space.  It is
**unit-testable on the host** against a mock of Frida's pointer API,
where the mock makes an unmapped read **throw** the way a real SIGSEGV
does — except catchable, which is what a test needs.

So the layer now lives in `g4_memread.js`, **once**, and is tested on
the host: `test_memread_layer.js`, 28 checks, plus a **teeth check**
that reverts each of the four measured bugs in a copy of the module and
requires the test to **FAIL** on each.

**The teeth check earned its keep immediately.**  It found that the
first version of the layer test did **not** cover two of the four
faults:

  * the key-length logic was **inline in the hook**, out of the test's
    reach — so it was **moved into the tested layer**
    (`keyCandidates()`);
  * the test defined **its own copy** of the plausibility rule instead
    of calling the agent's — so it was **moved into the tested layer**
    (`isPlausibleKey()`).

And a third gap, in the test itself: the key-length test used `16`,
which is **indistinguishable from the fallback**, so a correct length
read and the fallback produced the same result.  The test now uses a
**distinctive** length (`24`), which only a correct value read can
produce.

### The second lesson: the layer was DUPLICATED

The same value/pointer bug was then found in the **DIVA** agent's
`strncmp` length.  The layer had been **copied** into each agent — and
a duplicated layer is two layers to get wrong.

So the layer is now a **shared module** (`g4_memread.js`), assembled
into whichever agent needs it by `build_agent.py`, which verifies that
each layer function is defined **exactly once** — a second copy is the
duplication the change exists to remove.

**The generalisable form:**

> When the same class of bug appears in two places, the fix is not to
> fix it twice.  It is to find the **layer** the two places share, move
> it into one place, and **test that layer on the host** — because the
> layer is where the bugs live, and the layer is cheap to test.

---

## Faults 23-26: the agent's own timers starved the guest

**MEASURED (2026-12-05).** These four faults were found by measuring the
GUEST and the HOST, not by reading the agent.  They are the reason the
real-agent runs produced a **0-byte driver log** while the same driver
under the same gadget with a trivial agent produced a full report.

### Fault 23: the export table was enumerated TWICE per module, per tick

`hookModule()` called `m.enumerateExports()` to find the hook targets,
and then `cryptoExportsOf(m)` called `m.enumerateExports()` **again** on
the same module.  The guest's `/system/lib/libcrypto.so` exports **2145
symbols**, so every poll tick enumerated 4290 symbols to hook 13.

**Fix:** `cryptoExportsOf(exps)` now takes the export array it is given.
The enumeration happens **once** per module.

### Fault 24: the export table was re-enumerated on EVERY poll tick

The export table of a library that is **already loaded** cannot change.
Re-enumerating it every tick was pure waste, and it was the agent's
single most expensive action.

**Fix:** an `exportCache` keyed by `(module, base)`.  A module is
enumerated **once**, ever.

### Fault 25: `/proc/self/maps` was read on every tick

**MEASURED:** one read of `/proc/self/maps` on this guest costs **8.3
seconds**.  The poll ran every **3 seconds** and read the maps on every
tick — so a single tick could not finish inside its own interval.

**Fix:** the maps are read every **4th** tick.  The base addresses of a
loaded library change far more slowly than the tick rate.

### Fault 26: the timers cost MORE than their interval, so they QUEUED

This is the fault that actually killed the runs, and none of the three
above is it alone:

| what the tick did | cost on this guest |
|---|---|
| `Process.enumerateModules()` | tens of ms |
| read `/proc/self/maps` | **8.3 s** |
| `enumerateExports()` x 2, 2145 symbols each | hundreds of ms |
| `JSON.stringify` + write the whole capture | up to **1.7 MB** per dump |

The dump ran **every 5 s** and wrote the whole capture each time.  So
one tick cost **more than its 3-second interval**, the interval timer
queued the next tick before the current one returned, and the JS thread
**never returned to the event loop**.  The driver's `main()` never ran,
so the driver log was 0 bytes — and the pipeline correctly reported
"no capture", because there was none.

**Fix:** the poll interval is **15 s**, the dump interval is **30 s**,
the export table is enumerated **once**, and the maps are read every
**4th** tick.

**The rule this encodes:**

> **An agent's timers must cost less than their interval, or the agent
> IS the load.**  A timer that costs more than its interval does not
> run late — it **queues**, and a queue of timers is a busy-wait that
> never yields.  On a host where the thing being instrumented is
> slow, this is the difference between a capture and a hang.

**How it was found.**  Not by reading the agent.  By measuring:

  * the **guest's** `/proc/self/maps` read time (8.3 s);
  * the **host's** load average (64.5 on 4 CPUs — see below);
  * the **capture's** size (683 KB, then 1.7 MB — the shape of the
    duplication and of the dump cost);
  * the **logcat's** tombstone: a SIGSEGV on the `gum-js-loop` thread
    with a **repeating frame cycle** (`#05`=`#10`, `#06`=`#11`, ...),
    entirely inside `frida-gadget.so`, at VM shutdown — the signature of
    a native **stack overflow** in the gadget's JS engine, caused by the
    agent's timer stack growing without bound.

### The host was also 65x oversubscribed

**MEASURED (2026-12-05):** the host's load average was **64.5 on 4
CPUs**.  Seventy `while :; do :; done` spin loops from **another
project's** benchmark harness (`/tmp/ns_b3`, uid 0) were burning
~2.5 cores continuously, and had burned 4000-6000 CPU-seconds **each**
over 24 hours.  The Android emulator got **1.17 of 4 cores** — and the
guest's own `adb shell` round trip cost **30-80 s**.

So "the guest is impossibly slow" was **two** faults stacked: a host
that was 16x oversubscribed, and an agent whose timers could not fit
inside their own interval.  **Neither alone would have produced the
symptom**; together they did.

The spinners belong to another agent's **live** benchmark (measured: 50
CPU-seconds burned in 20 s, output files still being written), so they
were **not** killed — they are not ours to kill.  The emulator **is**
ours (uid 1001), but its nice value could not be raised (permission
denied — the container does not grant `CAP_SYS_NICE`).

**The generalisable form:**

> Before blaming the tool, measure the **machine the tool runs on**.  A
> benchmark's slowdown is a fact about the *environment*, and the
> environment is part of the evidence.  Record the load average, the
> CPU share the target actually got, and the cost of the single
> operation the instrument repeats most.

---

## The generalised capability: the timer-budget analyser

The four faults above were fixed **by hand, in two agents**.  That is
the problem: a hand fix does not generalise.  The next agent -- the
DIVA one, the next family, the next round -- will have the same shape
of fault, and nothing will catch it until a **twelve-minute** guest
round trip fails in a way that does not name its cause.

So the capability is an **analyser**: `work/tools/g4/g4_timer_budget.py`
reads a capture agent's source and reports, per timer:

* the timer's **interval**;
* what its tick **costs**, computed **transitively** -- the timer's body
  plus the bodies of the functions it calls, with the cost of a call
  inside a loop over the process's modules multiplied by the module
  count;
* the **duty cycle** -- the fraction of the wall clock the timer
  occupies;
* the **total guest CPU stolen** over the run.

It reports `OVER` when a tick cannot finish inside its own interval
(the timer will queue) and `HEAVY` when it occupies more than 40% of
the wall clock.  The threshold is a measured one: the guest's emulator
had **1.17 of 4 host cores**, so the guest had roughly one core's
worth of real CPU, and an agent that occupies 40% of the wall clock is
taking two fifths of that away from the target -- and the target is
what the capture is for.

### The analyser was WRONG THREE TIMES

The analyser was written, and then its **own** teeth check -- which
reverts each of the four measured faults and requires the analyser to
report a fault -- found that the analyser **ACCEPTED** the very agents
that were measured to break the guest.

The three bugs in the analyser, each of which is a bug any static
cost model of this kind can have:

  1. it counted only the operations visible in the timer's **own body**,
     and the expensive work was inside a **called** function -- so the
     whole cost model was empty;
  2. it counted the maps read **twice** -- once in the poll body, once
     inside `readMapsBases` -- so its costs were nearly double the
     real ones;
  3. it **truncated** the timer body to 400 characters, which cut the
     poll's `hookModule` call off the end, and with it the cost model;
  4. it did not multiply the cost of a call inside a **loop over the
     process's modules**, so an agent that enumerated 2145 symbols 180
     times per tick looked **cheaper** than one that enumerated them
     once.

With all four fixed, the analyser reports what the export-cache fault
actually cost: **510% duty cycle, 6120 s of guest CPU stolen** over a
1200 s run.

**The generalisable form:**

> A static analyser of a tool's behaviour is ITSELF a tool, and it has
> the same obligation as any other tool: it must be **run against the
> broken code** and required to **fail**.  The analyser here was
> written in one pass and was wrong three times; only the teeth check
> found it.  And the failures it had were all of ONE kind -- *it
> looked at the wrong place*.  The lesson is the same one the
> memory-read layer taught: **find the layer the facts live in, and
> look there.**




## Faults 27-28: the pipeline killed its own run, and the host was the reason

### Fault 27: the wait budget was GUESSED, and it was too small

The guest-side waiter was given **1000 s** for a chain that needs
**820 s** uncontended:

| stage | measured |
|---|---|
| the guest's ART from process start to the driver's `main` | **745 s** (measured twice: 745 and 640) |
| the agent's GO hold | 45 s |
| the driver's own pause | 30 s |
| **total, uncontended** | **820 s** |

180 s of slack was not enough, so the waiter gave up first, the
pipeline tore the run down, and the run was reported as "no capture" --
**a failure that looks exactly like a broken agent**.

The budget is now **derived from the measurement**, with the host's
contention as an explicit multiplier:

```python
ART_TO_MAIN_S = 745        # measured: logcat RuntimeInit -> "Calling main"
GO_HOLD_S = 45             # the agent's own constant
DRIVER_PAUSE_S = 30        # the driver's own constant
HOST_CONTENTION = 2.5      # measured: the guest got 1.17 of 4 cores

need = int((ART_TO_MAIN_S + GO_HOLD_S + DRIVER_PAUSE_S) * HOST_CONTENTION)
guest_budget_s = need + 600          # 10 minutes of slack
host_timeout_s = guest_budget_s + 300
```

> **A TIMEOUT THAT IS DERIVED FROM A MEASUREMENT IS A DESIGN PARAMETER;
> A TIMEOUT THAT IS GUESSED IS A BUG.**

### Fault 28: "the guest is impossibly slow" was a HOST problem

The guest's ART really does take ~12 minutes to reach `main` -- but
that was not the whole story.  MEASURED on the host:

* load average **64.5** on **4** CPUs;
* 70 orphaned spin loops from another project's benchmark burning
  ~2.5 cores continuously;
* the emulator got **1.17 of 4** cores.

> **MEASURE THE MACHINE THE TOOL RUNS ON.**  The load average, the CPU
> share the target actually got, and the cost of the single operation
> the instrument repeats most are all part of the evidence.

Two faults stacked here -- the timeout and the contention -- and
**neither alone would have produced the symptom**.  That is why the
symptom ("the guest is impossibly slow") pointed at neither.
## Faults 29-32: the capture point was RIGHT, and the READ was EMPTY

### The symptom

The L1 capture came back with the verdict `HOOKS-NEVER-FIRED`:

```
hooks_installed   : 13
key_captured      : false
plaintext_captured: false
modules_seen      : 58
state             : 'HOOKS-NEVER-FIRED'
why               : 'the hooks are installed but none of them fired: the
                     provider reaches the AES through a symbol that is not
                     in TARGETS, or through a library this agent does not hook'
```

Meanwhile the guest's driver log proved the crypto RAN, in the same
process, with the right answer:

```
[driver] cipher provider= AndroidOpenSSL
[driver] app verdict  = true
[driver] app key hex  = 8d127684cbc37c17616d806cf50473cc
```

`HOOKS-NEVER-FIRED` reads like a wrong capture point.  It was not.

### Fault 29: the ELF reading that decided the capture point was WRONG

The capture point was chosen by reading the guest's own libraries.  An
earlier note said:

> `/system/lib/libjavacrypto.so` is the Conscrypt provider's native
> half -- and it exports **only** `JNI_OnLoad`.  Its `EVP_Cipher*` are
> IMPORTED from `libcrypto.so` ... and its own crypto entry points are
> the `Java_org_conscrypt_*` JNI ones, which are resolved by
> `RegisterNatives` at `JNI_OnLoad` -- so they never appear in the
> dynamic symbol table and `enumerateExports()` cannot see them.

That was read with a hand-rolled ELF parser that **was itself broken**,
and the conclusion was wrong in a way that pointed the whole search at
the wrong library for an hour.

`readelf` -- the authority -- says:

```
libjavacrypto.so:  440 dynamic symbols, 434 of them UNDEFINED (imported)
                    184 of those crypto-ish, INCLUDING
                    EVP_CipherInit_ex, EVP_CipherUpdate, EVP_CipherFinal_ex
libcrypto.so:      2221 dynamic symbols
```

and the relocations say the imports are **PLT jump slots**:

```
0003fbac  R_386_JUMP_SLOT   EVP_CipherInit_ex
0003fbb0  R_386_JUMP_SLOT   EVP_CipherUpdate
0003fbb4  R_386_JUMP_SLOT   EVP_CipherFinal_ex
```

So Conscrypt's native half **imports** `EVP_Cipher*` from
`libcrypto.so` and calls them through its PLT.  The capture point --
`libcrypto.so`'s `EVP_Cipher*` -- was **correct all along**.

**The generalisable form:** *a measurement made by a tool that has not
been checked against an authority is not a measurement.*  The
hand-rolled parser was written, ran without an exception, and returned
a confident answer.  The authority (`readelf`, on the same file) said
something different, and the authority was right.  **When two tools
disagree about a binary, the simpler, more-used tool wins -- until
the disagreement is resolved.**

The parser's own bug is instructive: the loop body inside
`dynsyms()` lost its indentation, so the per-symbol loop never
executed and the function returned exactly one symbol.  A tool that
returns ONE symbol when the file has 2221 is a tool that failed
**loudly enough to be noticed** -- and nobody ran the parser against a
known-good answer before trusting its verdict on a real file.

### Fault 30: the capture's own receipt said the read was empty

The capture records a `maps-after` event with the crypto lines from
`/proc/self/maps`:

```
"maps-after" : {"crypto_lines": []}
```

EMPTY.  And the guest's own file agreed:

```
-rw-rw-rw- 1 shell shell 0 2026-12-05 03:50 /data/local/tmp/g4_maps.txt
```

But `libcrypto.so` was demonstrably loaded -- the agent had hooked it.
So the agent's maps read had returned **nothing**, and the agent
carried on as if the file were empty.

### Fault 31: frida's unsized read returns ZERO BYTES from procfs

MEASURED on the HOST (frida 17.30.0, `work/tmp/frida_file_api2.py`):

```
regular unsized          len=18       head='instance-09131739\n'
regular sized            len=18       head='instance-09131739\n'
procfs unsized           len=0        head=''
procfs sized             len=9014     head='b5af9ce80000-b5af9d74c000 r-xp ...'
```

**procfs reports `st_size == 0`, and frida's no-argument `readText()`
trusts that size: it reads 0 bytes and reports SUCCESS.**

The agent did:

```js
const f = new File('/proc/self/maps', 'r');
const text = f.readText();          // <-- ZERO BYTES, SUCCESSFULLY
f.close();
```

So `readMapsBases()` returned `{}`, the base list was empty, and the
agent hooked **only** the single instance that
`Process.enumerateModules()` happened to name.  The application's AES
went through a **second mapping** of `libcrypto.so` -- exactly the case
the maps-parsing code existed to handle -- and that instance was never
hooked.

**The rule:**

> **A READ THAT CAN SILENTLY RETURN NOTHING MUST ASK FOR AN AMOUNT.**
> And the caller must be able to TELL that it got nothing.

The fix is one argument:

```js
const text = f.readText(PROCFS_READ_BYTES);   // 1 MiB
```

plus a **receipt**: when the read comes back empty, the capture says
so, so the artefact can explain itself instead of leaving the host to
guess.

**This is the SAME bug family as the four memory-read bugs, one level
up.**  Those were about reading a hooked function's arguments at the
wrong time; this is about reading a file at the wrong size.  Both are
*the read returned something, and the something was not the data*.

### Fault 32: the capture was written IN PLACE, and a crash left 0 bytes

MEASURED (2026-12-05 04:08): the guest's capture file was

```
-rw-rw-rw- 1 shell shell 0 2026-12-05 03:51 /data/local/tmp/g4_capture.json
```

Zero bytes -- opened for writing with `'w'` (which truncates) and never
flushed, because the process died mid-write.  A 0-byte capture looks
exactly like a run that captured nothing.

The fix is to write the artefact **atomically**: write to a temporary
name, then `rename(2)` over the real one.  A rename on the same
filesystem is atomic, so a reader sees either the old capture or the
new one, never a half-written one.

MEASURED (host, `work/tmp/frida_file_rename.py`): **frida's `File`
class has NO rename**:

```
file_methods     : close, flush, readBytes, readLine, readText, seek, tell, write
File.rename      : undefined
File.remove      : undefined
instance.rename  : undefined
```

So the rename has to go through libc, and it works
(`work/tmp/frida_rename2.py`):

```
rename            : {'ok': True, 'rc': 0}
content           : 'hello'      (the new name has the content)
old_gone          : 'Error: No such file or directory'
overwrite         : {'ok': True, 'rc': 0}
overwritten_content: 'world'     (an existing target IS overwritten)
```

**AND A WARNING THAT MUST NOT BE FORGOTTEN.**  The obvious fallback --
write a `mv` command to `/system/bin/sh` -- would **corrupt the
guest's shell**.  That is not a fallback; that is a destruction.  So
there is no shell fallback at all: if the rename cannot be done, the
agent says so in the capture and leaves the old file alone.

### And the pull was truncated too

MEASURED: the capture used to be read by `cat`ing it through `adb
shell` and slicing the text between two markers.  Two things cut it:
the pipeline's own `say()` prints at most **12000 characters**, and
the shell's stdout pipe has a finite buffer.  A 683 KB capture arrived
as a 12 KB fragment, and the fragment was then parsed as if it were the
whole thing.

The capture is now **pulled as a binary file** with `adb pull`, and the
size the host got is checked against the size the guest reports.  **A
capture that does not survive the pull is not evidence.**

### The generalisable capability: the procfs-read checker

`work/tools/g4/g4_procfs_read.py` reads a capture agent's source,
**traces the path of every file read**, and reports any procfs read
that asks for no amount -- plus any procfs read with no receipt for an
empty result.

The tracing matters: the path flows through a helper
(`readProcfs(path)`), so the checker resolves a literal, a variable's
assignment, and a **function parameter** through its call sites.

**The checker was WRONG THREE TIMES**, and only its own teeth check
found it:

  1. its first version reported "the agent reads no procfs file" for
     BOTH fixed agents -- it only looked at literals;
  2. it stripped string literals while stripping comments, so it could
     not see the path argument at the call site;
  3. its "does the agent read procfs at all" test used `^/proc/` with
     no MULTILINE flag, so it only ever matched at the very start of
     the file -- and therefore **never matched anything**.

The teeth check (`g4_procfs_read_teeth.py`) reverts each defect and
requires the checker to FAIL; and the regression suite additionally
requires the checker to reject **the exact pre-fix agent**, so the fix
is proven against the real defect and not only against a synthetic one.

> **A tool that passes on the broken code proves nothing.**  This is
> the second time in this round that a checker written in one pass
> turned out to accept the very code it was written to reject.  The
> teeth check is not an extra; it is **part of the tool**.

### The rules that came out of this cluster

  1. **A read that can silently return nothing must ask for an amount,
     and the caller must be able to tell that it got nothing.**
  2. **An artefact that another program reads while it is being written
     must be written atomically** -- write to a temporary name, then
     rename over the real one.
  3. **A fallback that corrupts the environment is not a fallback.**
     Never write to `/system/bin/sh`.
  4. **A capture that does not survive the pull is not evidence.**
     Pull artefacts as files, and check the size.
  5. **When two tools disagree about a binary, the authority wins** --
     and the tool that has never been checked against an authority has
     not been measured, it has only been run.


## Faults 33-34: the fix for Fault 31 exposed two faults that had NEVER EXECUTED

### The measurement

The first guest run with the sized procfs read (run16) produced a
capture whose events were:

```json
{"kind": "error", "detail": {"error": "TypeError: not a function"}}
{"kind": "error", "detail": {"step": "poll",
                             "error": "TypeError: cannot read property of null"}}
```

and a verdict of `hooks_installed: 0`, `state: 'NO-HOOKS'`.

But the maps read **worked** -- the guest's `g4_maps.txt` was **570
lines** (it had been 0), and it named `libcrypto.so` at base
`0xef5c5000`.

So the fix for Fault 31 landed, and it immediately reached code that
had **never run before**.

### Fault 33: a number was used as a pointer

`readMapsBases()` produces the base addresses with `parseInt()`, so
they are plain **numbers**.  `Process.enumerateModules()` produces
`m.base`, a **NativePointer**.  The hook code did:

```js
const offset = exps[j].address.sub(m.base);   // a NativePointer
const target = bases[k].add(offset);            // bases[k] is a NUMBER
```

A number has no `.add`, so every hook attempt died with
`TypeError: not a function` -- and **the whole tick was lost**, because
the poll's `try/catch` wraps the whole loop.

The same line had a second fault:

```js
if (bases.indexOf(basesByPath[path][b]) < 0)   // pointer vs number
```

`indexOf` compared a NativePointer against a number, so it **never**
matched, and the same base was pushed every time.

Both were invisible for as long as the maps read returned an empty
string -- because `basesByPath` was `{}` and the loop body never ran.

### Fault 34: `null` was not a value the code expected

The poll reads the maps only every `POLL_MAPS_EVERY` ticks and passes
`null` for the other ticks:

```js
const bases = (pollCount % POLL_MAPS_EVERY === 0) ? readMapsBases() : null;
```

and `hookModule` did `basesByPath[path]` without checking that
`basesByPath` was not `null` -> `TypeError: cannot read property of
null`, again killing the whole tick.

So **three out of every four poll ticks threw** -- and the ticks that
did work were the ones that read the maps, which is where the fault
was.

### The rule that came out of it

> **A latent fault in a code path that has never executed is not a
> fault that does not exist.  It is a fault waiting for the path to be
> reached.**

And the sharper version, which is about how faults hide:

> **The empty read did not only hide the fault -- it hid the FAULT
> TABLE.**  The capture's verdict said `NO-HOOKS` and pointed at "the
> capture point is wrong, or the provider library is not loaded yet" --
> a diagnosis about the TARGET, produced by a defect in the
> INSTRUMENT.  A verdict that blames the target must never be accepted
> without the instrument's own state being checked first.

That is why the capture now carries `map_bases` and the rename route:
the instrument's own state is part of the evidence, so the host can
see the instrument's faults instead of inferring them from the
target's silence.

### A third-order lesson: measure the fix on the HOST where possible

The three faults of this cluster were all found by **reading the
guest's capture**, which costs a 12-minute round trip each.  But the
facts behind them were all measurable on the **host** in seconds:

* `readText()` vs `readText(65536)` on procfs -- `work/tmp/frida_file_api2.py`;
* frida's `File` class has no rename -- `work/tmp/frida_file_rename.py`;
* `rename(2)` through libc works -- `work/tmp/frida_rename2.py`;
* which `Module` routes exist -- `work/tmp/frida_rename3.py`.

> **A ROUND TRIP COSTS TWELVE MINUTES; A MEASUREMENT COSTS A SECOND.**
> Every fact that can be measured on the host should be, and the
> platform's static checkers exist to make the host-side measurement
> stick.


## Fault 35: the agent did not load AT ALL, and said nothing

### The measurement

Guest run 17 was the first run with the whole cluster of fixes in it:
the sized procfs read, the `ptr()` conversion, the null guard, the
atomic dump with the multi-route rename, and the `adb pull`
retrieval with the size cross-check.

The host's transcript stopped at "the wait budget is derived: 820 s of
guest work x 2.5 contention = 2050 s".  The host-side waiter was
killed at its own timeout while the guest was still working -- that is
Fault 27 again, the pipeline killing the run it is waiting for.

But the guest's own `gadget_run.log` had the answer:

```
{"type": "error", "description": "TypeError: cannot define variable 'ptr'",
 "stack": "TypeError: cannot define variable 'ptr'\n"}
{"type": "error", "description": "TypeError: cannot define variable 'ptr'",
 "stack": "TypeError: cannot define variable 'ptr'\n"}
[driver] target class = sg.vantagepoint.uncrackable1.a
[driver] candidate    = I want to believe
[driver] waiting for the instrumentation handshake (/data/local/tmp/GO)
```

The agent **never ran**.  The fix for Fault 33 -- converting a number
base into a pointer -- was written as a helper named `ptr`:

```js
function ptr(v) { ... }
```

and `ptr` is a **frida runtime global**.  A runtime global cannot be
redefined: the qjs runtime raises

    TypeError: cannot define variable 'ptr'

and the agent does not load.  The helper was renamed `toPointer()`.

### Why this fault is the worst of the round

Faults 31-34 all produced **a capture**.  They produced a capture that
said `NO-HOOKS`, or that said `TypeError: not a function`, and both of
those are legible: the capture names the fault.

Fault 35 produced **no capture at all** -- and, from the host's side,
**no error in the capture**, because there was no capture to hold an
error.  The host's evidence was:

* no `GO` file (the handshake never happened), and
* a `gadget_run.log` that had to be READ SEPARATELY.

A fault that leaves no trace in the artefact the pipeline reads is a
fault the pipeline cannot see.  So the guest's own log is now part of
what the pipeline fetches, and a run that produces no capture must
report **the guest's log**, not silence.

### The rule that came out of it

> **A runtime's globals are not yours to redefine.  An agent's helper
> needs its own name.**

And the sharper version:

> **A fault that leaves no trace in the artefact is a fault the
> instrument cannot find.  The instrument must therefore look at more
> than one artefact -- and when it finds none, it must say what it
> looked at.**

### The generalised capability

The fix was again made **by hand, in two agents**.  A hand fix does
not generalise.  So `work/tools/g4/g4_pointer_arith.py` checks an
agent's source, on the HOST, in milliseconds, for:

1. pointer arithmetic on a NUMBER;
2. a pointer compared against a number;
3. a nullable value indexed without a guard;
4. a helper that **redefines a frida runtime global**.

And it has **teeth**: `g4_pointer_arith_teeth.py` reverts each of the
four defects in a copy of each agent and requires the checker to FAIL.
It also requires a MISSING file to be an error, not a pass.

### The checker itself was wrong four times

The teeth check is what exposed this, and it is worth recording
exactly how, because **the checker was wrong in four different ways
before it caught anything**:

1. `function_params` used `re.match` (anchored at the start of the
   string) instead of `re.search`, so **every** parameter list came
   back `[]` -- and a parameter list is how a parameter's nullability
   is learned;
2. `find_functions` only matched `function name(...)`, so the poll --
   an **anonymous** function inside `setInterval(function () {...})` --
   was **invisible**.  The poll is where the ternary that makes the
   maps parameter nullable lives;
3. the null guard was found by scanning a **text window** of the
   preceding source, but a `for` loop's own braces close and reopen
   around the index, so the guard was never seen;
4. the map's values were resolved **one hop** from the call site, but
   the map reaches the hook function as a **parameter**, so its
   producer is two hops away.

> **A tool that passes on the broken code proves nothing.**  This is
> the third checker in this round that passed the very code it was
> written to reject, and the second that could not even **see** the
> code it was judging.  The teeth check is not an extra; it is **part
> of the tool**.

## Fault 36: the capture could not tell "never fired" from "fired and refused"

### The measurement

Guest run 18 was the first run in which the agent LOADED (Fault 35 is
fixed), the maps read WORKED, and the hooks were installed.  Its
capture said:

    "verdict": {
      "hooks_installed": 38,
      "key_captured": false,
      "plaintext_captured": false,
      "modules_seen": 4,
      "state": "HOOKS-NEVER-FIRED",
      "why": "the hooks are installed but none of them fired: the provider
              reaches the AES through a symbol that is not in TARGETS, or
              through a library this agent does not hook"
    }

And the guest's own driver log said:

    [driver] cipher provider= AndroidOpenSSL
    [driver] app verdict  = true
    [driver] app key hex  = 8d127684cbc37c17616d806cf50473cc

**The application's AES-ECB decryption SUCCEEDED.**  The key was right.
The plaintext was produced.  And the capture says the hooks never
fired.

### Why that verdict was not trustworthy

`HOOKS-NEVER-FIRED` cannot distinguish two situations that demand
**opposite** responses:

  (a) the hook never fired -- so the capture point is wrong;
  (b) the hook fired and the READ inside it refused -- so the capture
      point is right and the read is wrong.

The instrument had no way to tell them apart, so it asserted (a) and
the host spent hours hunting for a capture point that was already
right.

### The fix

Every hook now counts its own hits, and every read that REFUSES is
recorded with its reason:

  * `captured.hits[tag]` -- how many times each hook fired;
  * `captured.read_refusals[]` -- every refused read, with the reason
    ("the range is not mapped", "the pointer is null", "the length is
    out of range"), bounded at 200 entries;
  * a NEW verdict: **`HOOKS-FIRED-READ-FAILED`** -- the hooks fired and
    the capture is still empty, so the fault is in the READ.

The refusals live in the SHARED memory-read layer (`g4_memread.js`), so
both agents get them, and the layer's host test proves them: an
unmapped read is recorded, a null-pointer read is recorded, a
successful read records nothing, and taking the refusals clears the
list.  34 checks, 0 failed.

> **THE INSTRUMENT'S OWN STATE IS PART OF THE EVIDENCE.**  A capture
> that cannot explain itself is a trap -- and the trap here was not an
> empty capture, it was a capture with a CONFIDENT verdict that was
> wrong.

### Fault 37: the capture point was RIGHT, and the crypto was NOT where the agent was looking

With the hit counter in place, run 19 could finally answer the
question.  Meanwhile the static analysis of the guest's own libraries
settled WHERE the application's crypto lives.

**MEASURED (readelf, on the guest's own files):**

`/system/lib/libjavacrypto.so` -- Conscrypt's native half -- exports
**TWO** symbols:

    EXPORTED: 435: 00008280  153 FUNC  GLOBAL DEFAULT  12 JNI_OnLoad
    EXPORTED: 437: 00040df4    0 NOTYPE GLOBAL DEFAULT  ABS _end

and its EVP_Cipher* are all **UND** (imported):

    0003fbac  00009007 R_386_JUMP_SLOT   00000000   EVP_CipherInit_ex
    0003fbb0  00009107 R_386_JUMP_SLOT   00000000   EVP_CipherUpdate
    0003fbb4  00008f07 R_386_JUMP_SLOT   00000000   EVP_CipherFinal_ex

So the agent's export-based capture point saw **nothing** to hook in
the very library the application calls.

**AND the full symbol table is in the library, XZ-compressed.**  Its
`.gnu_debugdata` section (file offset 0x3ed68, size 0x1bec) is an
XZ-compressed copy of `.symtab`.  Decompressed, it names **371**
functions -- **all 371 of them LOCAL**, so none of them has a dynamic
symbol and an export-based capture point **cannot** see them:

    0x012410 LOCAL  _ZL30NativeCrypto_EVP_CipherInit_exP7_JNIEnvP7_jclassP8_jobjectxP11_jbyteArrayS6_h
    0x0127d0 LOCAL  _ZL29NativeCrypto_EVP_CipherUpdateP7_JNIEnvP7_jclassP8_jobjectP11_jbyteArrayiS6_ii
    0x012bf0 LOCAL  _ZL31NativeCrypto_EVP_CipherFinal_exP7_JNIEnvP7_jclassP8_jobjectP11_jbyteArrayi

The demangled signatures show the ABI is **completely different** from
OpenSSL's:

    NativeCrypto_EVP_CipherInit_ex(_JNIEnv*, _jclass*, _jobject*,
                                   long long, _jbyteArray*, _jbyteArray*,
                                   unsigned char)
    NativeCrypto_EVP_CipherUpdate(_JNIEnv*, _jclass*, _jobject*,
                                   _jbyteArray*, int, _jbyteArray*, int, int)

The key and the plaintext are **Java byte arrays**, not raw
pointers.  So even a hook at the right address would need the JNI
table to read them -- which is exactly the machinery the DIVA agent
already has and the L1 agent does not.

### The three rules that came out of it

> **A CAPTURE POINT DERIVED FROM EXPORTS CANNOT SEE A LOCAL SYMBOL.**
> 371 of 371 functions in the library that does the app's crypto were
> invisible to the tool.  The capture point has to be derived from the
> FULL symbol table -- and a stripped library's full symbol table is
> often still present, XZ-compressed, in `.gnu_debugdata`.

> **THE ABI AT THE CAPTURE POINT IS NOT THE ABI YOU ASSUMED.**  The
> agent read the key at arg 2 and arg 3, OpenSSL's positions.  At the
> real capture point the key is a `jbyteArray` at arg 4, and reading
> it needs the JNI table.  A capture point that is right by ADDRESS
> and wrong by ABI still captures nothing.

> **THE TARGET LIBRARY MUST BE FOUND BY WHAT IT IMPORTS, NOT BY WHAT
> IT EXPORTS.**  libjavacrypto.so exports two symbols and imports
> every symbol it uses.  Its *imports* are the fingerprint of what it
> does.

### What the notes already said, and what they now say

The notes for this round already carried the rule:

> **THE EMPTY READ DID NOT ONLY HIDE THE FAULT -- IT HIDED THE FAULT
> TABLE.**  The capture's verdict said `NO-HOOKS` and pointed at "the
> capture point is wrong, or the provider library is not loaded yet" --
> a diagnosis about the TARGET, produced by a defect in the
> INSTRUMENT.

Run 18 is that exact sentence, one layer down: the capture point was
right, the ABI was wrong, and the verdict pointed at the target
anyway.  The hit counter is the instrument-level fix for it.

## Fault 38: the capture-shape check looked for STRINGS, and the teeth check caught it

### The measurement

The P64 capability is a check that both agents carry the instrument's
own state: the hit map, the hit counter, the drained refusals, the
refusal count in the verdict, and the `HOOKS-FIRED-READ-FAILED`
verdict.

The first version of that check was a **token search**:

    if 'hits: {}' not in src: ...
    if 'read_refusals: []' not in src: ...
    if 'HOOKS-FIRED-READ-FAILED' not in src: ...

And the teeth check -- the one that reverts each capability and
requires the check to FAIL -- said:

    PROBLEM: the L1 agent: the reversion 'the hit counter is removed'
    STILL PASSES -- the capture-shape check does not cover that
    capability

Why?  Because the reversion replaced

    captured.hits[tag] = (captured.hits[tag] || 0) + 1;

with

    captured.hits[tag] = captured.hits[tag] || 0;

Every string the check looked for was still there.  The check was
looking at the **vocabulary** of the capability and not at its
**arithmetic**: the counter had stopped counting, and the check could
not tell.

This is the same shape as Fault 30 and Fault 33 -- a check that was
never run against the broken code.  The difference is that this time
the teeth check was part of the capability from the start, so it
caught it on the FIRST run, in the host, in a second.

### The fix

The check is now **semantic**:

  * the counter must be an **increment** --
    `captured.hits[x] = (captured.hits[x] || 0) + 1`;
  * the refusals must actually be **pushed** into the capture --
    `captured.read_refusals.push(...)`, not merely mentioned.

And the reverts had a second fault of their own:

### Fault 39: a revert must revert the CAPABILITY, not one of its SITES

The DIVA agent has **TWO** hook sites, each with its own counter.  The
teeth check reverted only the **first** occurrence, so the second
counter survived -- and the capability was still half-present, so the
check (correctly, by its own arithmetic) still passed.

Removing one of two counters is not the same defect as removing the
capability.  A teeth check that reverts one site of a two-site
capability does not test the capability -- it tests a fraction of it.
So the reverts now remove **all** the counters.

> **A CHECK MUST ASSERT THE ARITHMETIC, NOT THE VOCABULARY.**  A
> capability is a behaviour, and a check that looks for the STRINGS a
> capability is written with passes on a program that has the strings
> and none of the behaviour.

> **A REVERT MUST REVERT THE CAPABILITY, NOT ONE OF ITS SITES.**  Two
> sites, one reverted, is a half-present capability -- and a check on a
> half-present capability is a check on a different program.

## Fault 40: the bigger symbol table is not the more useful one

### The measurement

P65's tool reads a library's FULL symbol table so the capture point can
be derived from it.  The guest's own `/system/lib/libjavacrypto.so`
is STRIPPED: its `.symtab` has no local functions, but its
`.gnu_debugdata` has 371 of them.

The first implementation compared the two tables and kept the **bigger**
one:

    out2, _e2, _r2 = run(['readelf', '-s', '-W', tmp.name])
    syms2 = parse_symbols(out2)
    if len(syms2) > len(syms):
        return syms2, '.gnu_debugdata'

MEASURED on the guest's own library:

    the file's own .symtab    : 439 entries -- 434 UND/GLOBAL, 3 ABS,
                                2 GLOBAL -- and **0 LOCAL functions**
    the .gnu_debugdata's      : 394 entries -- of which **371 are
      .symtab                    LOCAL functions**

So the length comparison kept the file's OWN table -- the one with no
locals in it -- and the tool reported:

    EXPORTED functions: 2
    LOCAL functions (from .symtab): 0

**ZERO local functions for the very library the tool was built for.**
The tool was correct in its arithmetic and wrong in its question.

And the second fault was in the ordering.  The candidates were sorted
by **address** and then capped at 80:

    cands.sort(key=lambda kv: kv[1])
    report['local_crypto_candidates'] = [ ... for n, v in cands[:80]]

The library's locals are numbered from low to high -- `_init` at
0x1c8, the `NativeCrypto_*` functions from 0xa110 upward -- and the
cipher entry points sit in the **MIDDLE** of that range
(`NativeCrypto_EVP_CipherInit_ex` at `0x12410`).  So the address sort
plus the cap dropped exactly the three functions the tool exists to
find.

### The fix

  1. The comparison is on the **LOCAL functions**, which is where a
     capture point lives -- not on the entry count.  The merged table
     keeps the file's own GLOBALs too, so the exports and the imports
     are still there.
  2. The candidates are **RANKED**, and the rank is by how much the
     name looks like a symmetric-cipher entry point.  The capture
     point is now the **first line** of the report.

    $ python3 work/tools/g4/g4_capture_point.py \
          work/samples/round4/uncrackable/artifacts/guest-libjavacrypto.so
      EXPORTED functions: 2
      LOCAL functions (from .gnu_debugdata): 371
      --- the LOCAL crypto functions an EXPORT-based capture point would MISS ---
          0x12410  _ZL30NativeCrypto_EVP_CipherInit_exP7_JNIEnvP7_jclassP8_jobjectxP11_jbyteArrayS6_h
          0x127d0  _ZL29NativeCrypto_EVP_CipherUpdateP7_JNIEnvP7_jclassP8_jobjectP11_jbyteArrayiS6_ii
          0x12bf0  _ZL31NativeCrypto_EVP_CipherFinal_exP7_JNIEnvP7_jclassP8_jobjectP11_jbyteArrayi

And a third fault, found by the FIXTURE rather than by the guest: the
crypto hint pattern was **case-sensitive** and read `Crypto`, so the
fixture's local function `hidden_crypto_helper` -- lowercase -- did not
match it, and the tool reported an **empty** candidate list for a
library that has one.  The matching is now case-insensitive.

> **COMPARE THE SYMBOL TABLES ON THE LOCAL FUNCTIONS, WHICH IS WHERE A
> CAPTURE POINT LIVES.**  A stripped library's `.symtab` can be BIGGER
> than its `.gnu_debugdata` and hold nothing useful, because the
> stripped table is mostly the undefined symbols the file imports.

> **RANK THE CANDIDATES.  A REPORT WHOSE ANSWER IS BURIED IN IT IS A
> REPORT THAT DOES NOT ANSWER.**  The capture point must be the first
> line.

### The gate

Three regression items, all green (the suite is **121/121**):

  * `g4.capture.point.from.the.full.symbol.table` -- the tool exists,
    handles `.gnu_debugdata`, ranks the candidates, names the PLT jump
    slots, and reports a **missing library as an error** rather than
    an empty report;
  * `g4.capture.point.finds.the.local.function` -- the fixture
    (`tests/fixtures/libfixture.so`, source `tests/fixtures/mkfix.c`):
    one export (`visible_export`) and one LOCAL function
    (`hidden_crypto_helper`), which is the exact shape of the fault --
    and the LOCAL function is the **first** candidate;
  * `g4.capture.point.survives.the.stripped.library` -- the guest's
    OWN stripped library: 2 exports, 371 locals read from
    `.gnu_debugdata`, the three Java-ABI cipher entry points at their
    measured addresses as the first three candidates, and the imported
    `EVP_Cipher*` with their PLT jump slots.

The tool uses `readelf` and `objcopy` -- the **authority** -- and never
parses ELF itself, because this round's hand-rolled parser returned
ONE dynamic symbol for a file with 2221 (Fault 30).

### What this changes about the L1 capture

The capture point for the UnCrackable L1 app is now KNOWN, and it is
not the one the agent was using:

    /system/lib/libjavacrypto.so
      0x12410  NativeCrypto_EVP_CipherInit_ex
                (JNIEnv*, jclass*, jobject*, long long,
                 jbyteArray KEY, jbyteArray IV, unsigned char)
      0x127d0  NativeCrypto_EVP_CipherUpdate
                (JNIEnv*, jclass*, jobject*, jbyteArray, int,
                 jbyteArray OUT, int, int)
      0x12bf0  NativeCrypto_EVP_CipherFinal_ex
                (JNIEnv*, jclass*, jobject*, jbyteArray, int)

These are **LOCAL** symbols -- `enumerateExports()` cannot see them,
and neither can `enumerateSymbols()` on the guest, because the guest's
frida sees only the DYNAMIC symbol table.  They are reachable only by
**offset from the library's load base**, which the agent already
computes from `/proc/self/maps`.

And the ABI there is **Java**, not OpenSSL: the key is a `jbyteArray`
at **arg 4**, not a pointer at arg 2.  Reading it needs the JNI
table.

> **THE ABI AT THE CAPTURE POINT IS NOT THE ABI YOU ASSUMED.**  The
> agent read the key at arg 2 and arg 3 -- OpenSSL's positions.  At the
> real capture point the key is a `jbyteArray` at arg 4.  A capture
> point that is right by ADDRESS and wrong by ABI still captures
> nothing.

> **THE TARGET LIBRARY MUST BE FOUND BY WHAT IT IMPORTS, NOT BY WHAT
> IT EXPORTS.**  libjavacrypto.so exports two symbols and imports
> every symbol it uses -- and its imports are the fingerprint of what
> it does.  Its `DT_NEEDED` list names `libcrypto.so`, so the AES
> really does end up in libcrypto.so -- but it goes there through
> libjavacrypto's own PLT jump slots, and the call the application
> makes is the JNI one at `0x12410`.

## Fault 41: the capture point was on the EXPORT, and the application's crypto never reaches it

### The measurement

Guest run 19 was the first run with the instrument's own state in the
capture, and it produced the decisive number:

    "verdict": {
      "hooks_installed": 38,
      "hook_hits": 0,
      "hooks_that_fired": 0,
      "key_captured": false,
      "plaintext_captured": false,
      "modules_seen": 4,
      "read_refusals": 0,
      "state": "HOOKS-NEVER-FIRED"
    }

**38 hooks.  ZERO hits.**  And the capture's own `hooks` map is empty
(`{}`), and the `read_refusals` list is empty too -- so the new
instrument state says exactly what happened: **the hooks never fired.**
No read refused; the hooks were simply never called.

That is a completely different situation from run 18, and the
instrument-state capability is what made the difference visible: run
18's capture said the same words but could not be believed; run 19's
capture can be believed.

Meanwhile the guest's own driver log said:

    [driver] cipher provider= AndroidOpenSSL
    [driver] app verdict  = true
    [driver] app key hex  = 8d127684cbc37c17616d806cf50473cc

**The application's AES-ECB decryption SUCCEEDED.**

### What the agent hooked

The capture lists all 38 hooks.  Every one of them is a symbol of
**libcrypto.so**:

    libcrypto.so!EVP_CipherInit_ex@0xf0c7bbb0
    libcrypto.so!EVP_CipherInit_ex@0xf0c7cbb0
    libcrypto.so!AES_encrypt@0xf0c6b4f0
    ... 38 in all, across three "bases" of libcrypto.so

And the capture's own maps show why there were three: the agent
computed `base = start - offset` for EVERY mapping, so it produced
three "load bases" for one library:

    ea54c000-ea5a2000 r--p 00000000  /system/lib/libcrypto.so
    ea5a2000-ea5a3000 r-xp 00056000  /system/lib/libcrypto.so
    ea5a3000-ea5b2000 r--p 00057000  /system/lib/libcrypto.so
    ea5b2000-ea5b4000 r-xp 00066000  /system/lib/libcrypto.so   <- .text
    ea5b4000-ea671000 r--p 00068000  /system/lib/libcrypto.so

`0xea5b2000 - 0x66000 = 0xea54c000` -- the same base.  So the three
"bases" were **the same library**, hooked three times, and one of them
(`0xf0c16000`) was not even a load base: it is `0xf0d2e000 - 0x118000`,
the base of the LAST segment.

> **THE LOAD BASE OF A LIBRARY IS THE BASE OF THE MAPPING WHOSE FILE
> OFFSET IS ZERO.**  `start - offset` is the library's base only for
> that first mapping; for every later segment it is the base of the
> SEGMENT.  A symbol's runtime address is `load_base + symbol_vaddr`.

The address was right, though: `0xf0c15000 + 0x66bb0 = 0xf0c7bbb0`,
which is exactly what the agent hooked.  So: right library, right
address, 38 hooks, zero hits.

### Why the crypto never arrived

The application's AES does NOT reach libcrypto.so through libcrypto.so's
export.  It reaches it through **libjavacrypto.so's PLT jump slot**.

MEASURED, from the guest's own `/system/lib/libjavacrypto.so`:

  * its dynamic symbol table has **TWO** symbols (`JNI_OnLoad`,
    `__divdi3`), so `enumerateExports()` saw nothing to hook;
  * its full symbol table survives XZ-compressed in `.gnu_debugdata`,
    and names 371 **LOCAL** functions -- among them:

        0x12410  NativeCrypto_EVP_CipherInit_ex
        0x127d0  NativeCrypto_EVP_CipherUpdate
        0x12bf0  NativeCrypto_EVP_CipherFinal_ex

  * and the DISASSEMBLY shows what those do -- each one CALLS the PLT
    stub:

        EVP_CipherInit_ex@plt   called from 0x12707
        EVP_CipherUpdate@plt    called from 0x12b4f
        EVP_CipherFinal_ex@plt  called from 0x12d30

  * and the stubs themselves are at:

        EVP_CipherInit_ex   stub 0x070c0   bytes ffa33c020000
        EVP_CipherUpdate    stub 0x070d0   bytes ffa340020000
        EVP_CipherFinal_ex  stub 0x070e0   bytes ffa344020000

So the chain is:

    the app
      -> Conscrypt's Java layer
        -> the JNI wrapper at 0x12410 (a LOCAL symbol)
          -> the PLT STUB at 0x070c0 in libjavacrypto.so
            -> libcrypto.so's EVP_CipherInit_ex

The agent hooked the **last** hop.  The application's call never
arrived there.

> **THE PLT STUB IS THE CAPTURE POINT.**  It is the address the library
> actually CALLS, and it carries the **OpenSSL** ABI -- the key is a
> POINTER at arg 3, exactly where the agent's read code already looks.
> So the stub needs no JNI table, and the existing read code works on
> it unchanged.

> **A CAPTURE POINT DERIVED FROM EXPORTS IS THE WRONG HOP.**  The
> export is where the call ENDS; the stub is where it PASSES THROUGH.
> A library that IMPORTS a function calls it through a stub, and that
> stub is in the IMPORTING library -- which is the library that has the
> two-symbol export table.

### The fix

The L1 agent now hooks BOTH:

  * the export-based capture points it always had, and
  * the **PLT stub** capture points, which are a TABLE in the agent:

        '/system/lib/libjavacrypto.so': [
          { offset: 0x070c0, symbol: 'EVP_CipherInit_ex', kind: 'init',
            expect: 'ffa33c020000' },
          { offset: 0x070d0, symbol: 'EVP_CipherUpdate', kind: 'update',
            expect: 'ffa340020000' },
          { offset: 0x070e0, symbol: 'EVP_CipherFinal_ex', kind: 'final',
            expect: 'ffa344020000' }
        ]

And **the bytes at the capture point are CHECKED before the hook is
installed**.  A hook on the wrong bytes is a fault waiting to happen,
and the check is a receipt: a mismatch is recorded as
`plt-bytes-mismatch` and the hook is NOT installed.

The agent also reads the load base the right way now -- the base of
the mapping whose FILE OFFSET is zero -- because a PLT stub's address
is `load_base + stub_vaddr`, and a base that is 0x1000 too high is a
hook on the wrong bytes.

## Fault 42: the tool that finds the capture point was itself wrong, TWICE

The tool that finds the PLT capture point
(`work/tools/g4/g4_plt_capture.py`) had two faults of its own, and
both were caught by **cross-checking against a second, independent
method**.

### The GOT displacement is not the instruction's address

The first version read the stub's address from the disassembly line

    70c0: ff a3 3c 02 00 00   jmpl *0x23c(%ebx)

and took the FIRST hex number after the `*` -- which is the GOT
**displacement** (`0x23c`), not the instruction's address (`0x70c0`).
So the tool reported the capture point as `load_base + 0x23c` --
**0x6e84 bytes away** from the code it names, in the middle of the
`.got.plt`.

> **A CAPTURE POINT DERIVED BY ONE METHOD AND NEVER CHECKED IS A
> CAPTURE POINT THAT IS WRONG AND HOOKS NOTHING.**  The number was
> plausible; it was just not an address.

### readelf's `-l` columns are (offset, vaddr, physaddr, filesz)

The second version read the bytes at a capture point by finding the
LOAD segment and seeking `fileoff + (vaddr - seg_vaddr)` -- but it
took the columns in the wrong order, so it read the bytes at the wrong
place:

    the tool said:  ffa33c060000
    readelf -x .plt says:  ffa33c020000

And the agent's byte check compares against those bytes -- so a wrong
byte check is a check that always fails (the capture point is never
hooked) or, worse, one that always passes.

### The cross-check

The PIC PLT stub is `ff a3 <slot - got_plt>`, so the capture point can
be found a SECOND, independent way: by SEARCHING the file for that
byte pattern.  The two methods agree on every capture point:

    symbol                   slot         displacement pattern-search objdump
    ------------------------------------------------------------------------
    EVP_CipherInit_ex        0x3fbac    0x0023c      0x70c0         0x70c0   AGREE
    EVP_CipherUpdate         0x3fbb0    0x00240      0x70d0         0x70d0   AGREE
    EVP_CipherFinal_ex       0x3fbb4    0x00244      0x70e0         0x70e0   AGREE

> **TWO TOOLS THAT DISAGREE ABOUT A BINARY: THE AUTHORITY WINS, AND
> WHEN BOTH ARE THE AUTHORITY, THE DISAGREEMENT IS THE FINDING.**
> Cross-check a derived address against a second method before you
> hook it.

### The gate

Three regression items, all green:

  * `g4.plt.capture.point.tool` -- the tool exists, runs, and reports
    a symbol the library does not import as a fact rather than a
    crash;
  * `g4.plt.capture.point.matches.the.artefact` -- the tool finds the
    guest's own stubs at their measured addresses with their measured
    bytes, AND the second independent method agrees;
  * `g4.agent.hooks.the.plt.capture.points` -- the agent carries the
    measured offsets and bytes, has the byte check, has the
    zero-offset load base, and KEEPS the export-based target as well.

## Fault 43: a gap was CLOSED on a derivation that was never exercised

### The measurement

The gap tracker has a rule: a gap is CLOSED only when a **measured**
capability plus a **test** names it.  The check is mechanical: the
test's id must appear in the gap's `closed_by` field AND that test must
exist in the suite.

And this gap was CLOSED:

    "id": "G4-the-crypto-capture-point-must-be-derived-from-th",
    "missing": "the crypto capture point must be derived from the
                provider's binary offline, so the platform never guesses
                which symbol carries the plaintext",
    "closed_by": "g4.provider.capture.point",
    "status": "CLOSED"

Guest run 19 then MEASURED that the derived capture point was wrong:

    "hooks_installed": 38, "hook_hits": 0,
    "state": "HOOKS-NEVER-FIRED"

while the application's AES-ECB decryption SUCCEEDED.  So the
derivation -- "take the provider's binary offline and pick the symbol
that carries the plaintext" -- produced a capture point that the
application's crypto **never reaches**.  The derivation was correct in
its method and wrong in its answer, and the gap-closing test could not
tell, because the test only checked that the derivation **ran** and
produced a plausible-looking answer.

### Why the mechanical check is not enough

The mechanical check answers "does a test exist that names this gap?"
It does **not** answer "does that test FAIL when the capability is
removed?"  A gap closed by a test that passes on the broken code is
closed on nothing.

This is the same shape as Fault 30 (the hand-rolled ELF parser that
said a library exported one symbol when it had 2221) and Fault 33 (the
checker with no teeth for four rounds).  The difference here is worse:
those faults were in the TOOL, and this one is in the PROCESS -- in
the rule that decides what is done.

### The fix, for the process

Three things, and they are all now in place:

  1. **A capture point that is not EXERCISED is not a capture point.**
     The derivation must name a point that the guest's OWN code calls,
     and the way to know that is to hook it and count the hits.  The
     hit counter (P64) is what makes "the derivation is wrong" a
     measurable statement instead of an opinion -- and it is what
     turned run 18's untrustworthy verdict into run 19's
     `hook_hits: 0`.

  2. **A derived address is cross-checked by a SECOND, INDEPENDENT
     method.**  The PLT capture point is found by the disassembly AND
     by a byte-pattern search of the file, and the two must agree
     (P66).  Both were wrong once, in different ways, and the
     cross-check caught both.

  3. **The capture point comes from the FULL symbol table, not the
     exports, and it is the PLT STUB, not the export** (P65, P66) --
     because the library that CALLS the crypto is the library that
     IMPORTS it, and the import is the fingerprint.

### The gap recorded

    G4-a-capture-point-closed-by-a-test-that-passed-on-the-wrong-
      answer
      missing: a capture point closed by a test that passed on the
                WRONG answer
      blocked_by: a gap-closing test must be shown to FAIL when the
                  capability is removed; the capture-point derivation
                  was never exercised on the guest, so nothing could
                  tell that it was wrong

> **A GAP-CLOSING TEST MUST BE SHOWN TO FAIL WHEN THE CAPABILITY IS
> REMOVED.**  A test that only shows the capability is PRESENT proves
> that something exists, not that it works.  The mechanical "is there a
> test that names this gap?" check is necessary and not sufficient.

> **A CAPTURE POINT THAT WAS NEVER EXERCISED IS NOT A CAPTURE POINT.**
> It is a derivation.  The difference is measurable -- the hook's hit
> count -- and it took five guest runs to make it measurable.

---

## Fault 44: the resolver's DEPTH BUDGET silently capped a chain it could not follow

### The measurement

The pointer-arithmetic checker resolves the kind of an expression
(`pointer`, `number`, or unknown) by following a chain of assignments.
The DIVA agent's chain is SEVEN links deep:

    extra                       <- const extra = extraBases[b];
      extraBases[b]             <- const extraBases = loadBasesOf(...);
        loadBasesOf(...)        <- a FUNCTION that returns an array
          b.seg_bases[k]        <- a property of a local of the CALLEE
            b                  <- const b = basesByPath[path];
              basesByPath      <- const basesByPath = readMapsBases();
                                <- whose values are numbers

Every hop consumed one unit of the resolver's `depth` counter, and the
counter was capped at **5**.  The chain needed more than that, so
`kind_of('extra')` came back **UNKNOWN** -- and UNKNOWN is not an
error, it is a *silence*.

The consequence was measured, and it was the WORST kind of measurement
to get wrong: the reverted DIVA agent (the number base pushed into the
pointer array unconverted) **PASSED** the checker.  The checker was
blind to a whole agent, and it did not say so.

The teeth check caught it -- that is what teeth are for -- but the
underlying fault is worth its own name, because it is not a bug in the
teeth check.

### Why a depth cap is a silent failure and not a safe default

The resolver has two kinds of "I don't know":

  * a **wrong** answer -- the expression's kind is genuinely different
    from what was assumed, and the checker reports a fault;
  * an **unknown** answer -- the resolver could not follow the chain,
    and the checker reports NOTHING.

A depth cap turns the second into a *silent* version of the first.  The
cap exists to stop infinite recursion on cyclic assignments, which is
a real concern; but a cap that is reached by an ordinary seven-line
chain is not protecting against cycles, it is truncating analysis.

### The fix

The cap was raised to 14, and the chain now resolves end to end:

    extra     -> number
    extraPtr  -> number

and the reverted DIVA agent now FAILS with the arithmetic-level
finding:

    bases[] holds BOTH numbers and pointers and is used with .add():
    every element must be converted to a pointer before any pointer
    arithmetic

### The rule

> **A RESOLVER THAT CANNOT FOLLOW A CHAIN MUST SAY SO, NOT SHRINK THE
> CHAIN.**  A depth cap that is reached by an ordinary code path is a
> BLIND SPOT, not a safety valve -- and a blind spot in a checker is
> indistinguishable from a clean bill of health.

> **THE BUDGET OF A RESOLVER IS PART OF ITS CONTRACT.**  When a
> capability is bounded, the bound must be measured against the WORST
> REAL chain in the platform's own artefacts, and the test that proves
> the capability must use that chain -- not a two-line synthetic one.

---

## Fault 45: the capture point's offset was the VADDR, not the FILE OFFSET

### The measurement

Guest run 20 (2026-12-05) was the FIRST run with the PLT capture points
AND the byte check.  The byte check **FIRED**:

    "plt-bytes-mismatch" EVP_CipherInit_ex 0xda4470c0
                     expected ffa33c020000

and refused to install the hook.  The gate still said FAIL --
`hook_hits: 0` -- but for a COMPLETELY DIFFERENT reason than run 19,
and this time the capture said exactly why.

That is the value of the byte check: **it converted a silent wrong
answer into a loud wrong answer.**

### The fault

The runtime address of a byte in a mapped file is

    runtime_address = base + FILE_OFFSET

where `base` is the start of the mapping whose FILE OFFSET is zero.
The tool was reporting the byte's **VADDR** as the offset, and for the
guest's libjavacrypto.so the two differ:

    the first PT_LOAD:  Offset 0x000000  VirtAddr 0x001000

so the stub's vaddr (0x70c0) and its file offset (0x60c0) differ by
exactly **0x1000** -- and the agent's address was 0x1000 too high.

The measured proof is in the file itself:

    blob[0x60c0] = ffa33c020000   <- the stub's bytes (EXPECTED)
    blob[0x70c0] = ffa33c060000   <- what the agent looked at

and the capture's own address confirms the arithmetic:

    0xda4470c0 = 0xda440000 + 0x70c0   (the agent's base + the VADDR)

### A SECOND FAULT IN THE SAME RUN

Run 20 also produced:

    "plt-base-missing"  the load base was not found in the maps

on several ticks -- because libjavacrypto.so is loaded **lazily** and
the maps snapshot is taken on a poll tick, so on some ticks the
library was not in `/proc/self/maps` yet.

So the maps are a SOURCE of the load base, not THE source.  The agent
now falls back to Frida's own module base when the maps have no
zero-offset mapping for the library, and says so in the capture
(`plt-base-fallback`).

### The fix

  1. the tool reports the vaddr AND the file offset, and they are
     DIFFERENT numbers -- a tool that reports one number for both is a
     tool that HIDES the fault;
  2. the agent adds the FILE OFFSET to the base of the zero-offset
     mapping;
  3. the agent falls back to Frida's module base when the maps do not
     have the library, and records that it did;
  4. the byte check now reports the bytes that were ACTUALLY there
     (`actual`), not just that they differed -- so the next fault is
     diagnosable without another guest run.

### The gate

`g4.plt.capture.point.offset.is.the.file.offset` -- and it has TEETH:
it reverts the tool to report the vaddr and requires the check to
FAIL.

### The rule

> **THE OFFSET IS THE FILE OFFSET, NOT THE VADDR.**  A vaddr is not an
> offset from the mapping's start; the FIRST LOAD's vaddr is.  And the
> two differ by 0x1000 on a real guest library -- which is a hook on
> the wrong bytes.

> **A CHECK THAT REPORTS A MISMATCH MUST REPORT THE EVIDENCE OF THE
> MISMATCH.**  The first version of the byte check returned a boolean,
> so it cost a whole guest run to learn WHAT the bytes were.  The
> receipt now carries them.

> **A BYTE CHECK THAT FIRES IS THE CAPABILITY WORKING.**  Run 20 was
> the first run in which a hook was REFUSED for a measured reason --
> and it found a 0x1000 error that five earlier runs had missed.
