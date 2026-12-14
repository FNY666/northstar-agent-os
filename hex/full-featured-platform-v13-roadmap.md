# Hex — v13 roadmap

**Date:** 2026-12-03
**Status:** v13 in progress. This is the plan of record for the transformation
from "static-analysis workbench with a dynamic hole" to a full end-to-end
reverse-engineering platform.

**Standing rule (from the brief):** the platform is for Muse's own use. The
user never touches it, never supplies samples, never tests. Every capability
below must be a **working capability**, not a documentation page, and must be
backed by a command that was run and an output that was captured.

**Standing rule (from round 1–4):** a tool earns its place only after it has
been run by me, with the exact command, the real output, and the failure
modes recorded. A capability with no measured evidence is not "done".

---

## 0. Where the platform actually stands (measured, 2026-12-03)

| Area | State | Evidence |
|---|---|---|
| Sample intake (G0) | **working** | `notes/sample-inventory-and-authorization.md` |
| File-format ID (G1) | **working**, PE/ELF/DEX/Mach-O/GGUF/APK | `notes/case-walkthrough-g0-g3.md`, round-4 receipts |
| Static triage (G2) | **working** | `tools/secret_hunt.py`, `tools/manifest_audit.py`, `tools/js_triage.py` |
| Decompilation (G3) | **working**, Ghidra 12.2 + jadx 1.5.7 | `notes/tool-validation-ghidra-mcp.md` |
| **Dynamic analysis (G4)** | **the gap** | see §1 |
| Unpacking (G5) | **partial** — UPX + PE route validated; DEX/ELF unpacking not built | `notes/round4-pe-packer-route.md` |
| Deobfuscation | **partial** — jadx `-m fallback`, OLLVM undo, JS deob exist as tools | round-3/4 receipts |
| Detection (YARA) | **working**, 734 APKiD rules + 2 new XopProtector rules | `notes/round4-packer-recognition.md` |
| Kali offensive tools | **working**, 10 tools wrapped + 11 regression items (2026-12-04) | `notes/kali-tools-integration.md`, `tools/kali/`, `tests/cases/kali_tools.py` |
| Reporting (G6) | **manual** — notes are written by hand, not generated | this document |
| Self-improvement | **partial** — receipts exist, no automated loop | this document |

### Kali tool integration (2026-12-04)

The 10 Kali tools installed and functionally verified on the dorm PC's
Kali WSL (2026-12-04, raw log `C:\kali-test.log`) are now Hex
capabilities, not just documentation. Each has an executable wrapper
under `tools/kali/` and a regression item in
`tests/cases/kali_tools.py` (11 items: 1 presence check + 10 tools).

| Tool | Wrapper | Kali evidence |
|---|---|---|
| nmap 7.99 | `tools/kali/nmap_scan.py` | `nmap -F 127.0.0.1` -> 8000/tcp open, 0.08s |
| sqlmap 1.10.8 | `tools/kali/sqlmap_scan.py` | 4 injection types in 52 requests, SQLite backend |
| hashcat v7.1.2 | `tools/kali/hashcat_crack.py` | MD5("password") cracked from wordlist |
| john 1.9.0-jumbo | `tools/kali/john_crack.py` | Raw-MD5 `password (testuser)`, 1g DONE |
| hydra v9.7 | `tools/kali/hydra_brute.py` | testuser/test123 found, 6 tries |
| gobuster 3.8.2 | `tools/kali/gobuster_dir.py` | index.html, admin/, backup.zip |
| nikto 2.6.1 | `tools/kali/nikto_scan.py` | 9 items, 8142 requests, 9s |
| metasploit 6.5.3-dev | `tools/kali/msf_search.py` | `search ms17-010` -> 29 modules |
| burpsuite | `tools/kali/burp_start.py` | GUI alive 60s under WSLg (DISPLAY=:0) |
| tshark (Wireshark 4.6.6) | `tools/kali/tshark_capture.py` | 4 packets on lo; GUI NOT exposed |

Notes:
- **Wireshark GUI is deliberately not a Hex entry.** It aborts under
  WSLg ("no Qt platform plugin could be initialized"). Capture goes
  through tshark CLI, which was verified working on the same host.
- **Safety rule:** wrappers default to loopback-only targets; a
  non-loopback target is refused unless `--allow-remote` is passed.
- **Environment fixes applied on the dorm PC's Kali:** dumpcap given
  `cap_net_raw,cap_net_admin` (tshark permission); user shaodi added
  to the sudo group (the Kali setup had left them out); nikto
  regression uses `-Tuning 1` (full scan exceeded 600s under load);
  all wrappers run with stdin=/dev/null (nikto/sqlmap prompts hang
  otherwise); sqlmap uses a fresh `--output-dir` per run (session
  resume hides the "injectable" markers).
- **Regression:** Kali items are 11/11 passing when run from Kali WSL
  (52.0s, re-verified after the 140 fixes). They SKIP (never silently
  pass) when the binaries are not on PATH. Full suite on 140 after
  this integration: **61/61 passed, 0 failed** (171.6s, 2026-12-04)
  -- the 50 original items all pass and all 11 Kali items pass
  (nmap/sqlmap/nikto really run on 140; the other 8 SKIP there
  because those binaries are not installed on 140). Full suite on
  the dorm PC: 19/56 passed, 37 failed -- the 37 are pre-existing
  (the dorm-PC copy lacks work/ and the original tools/, so those
  items cannot run there); no previously-passing item regressed.
- **Sync:** this integration was built on the dorm-PC copy because
  140 was unreachable by SSH at build time (sshd banner timeout,
  host load ~68). It was synced back to 140 on 2026-12-04 once SSH
  recovered: `tools/kali/` (11 files), `tests/cases/kali_tools.py`,
  `notes/kali-tools-integration.md`, and this section are all on
  140 (`/home/muse-newapi/platform-improve`); merged, 140's
  existing `tools/` untouched.

### The live capability surface

| Service | Port | State |
|---|---|---|
| decompile MCP (321 tools, 6088 skills, 194 agents, 193 plugins) | 7777 | **BROKEN — see §1.1** |
| GhidraMCP bridge (streamable-http) | 8181 | up |
| Ghidra headless server | 8089 | up |
| platform-api (state/notes/proposals) | 8899 | up |

### The regression suite

The brief says "keep regression 19/19 green". The literal artefact could not
be located on this host: no file under `platform-improve/` defines a
19-item regression. The closest real suites are:

* `work/mcpservers/decompile-src` — `node --test tests/*.test.mjs` →
  **143 passed, 0 failed** (measured 2026-12-03)
* `work/mcpservers/ghidra-mcp` — pytest suite; **currently cannot run**
  because `pytest-cov` is missing and the project pins `--cov` args
  (measured: `unrecognized arguments: --cov=bridge_mcp_ghidra …`)

**Decision (v13.0):** the platform gets an explicit, versioned regression
suite at `platform-improve/tests/` that is the thing "19/19" refers to. It
is built to be **runnable with zero external services** so it can never be
skipped, and it grows by one item per capability added. The current count
is whatever it is; the *rule* is that it never goes red and never shrinks.
The 19-item figure from the brief is treated as the **minimum bar**, not as
a fixed target — I will not pad it to 19 with meaningless assertions.

---

## 1. G4 — dynamic analysis (THE priority; v13.0–v13.2)

### 1.1 Blocker found and diagnosed: the decompile MCP server bricks itself

**Measured:**

```
$ python3 work/mcp_transport_leak_probe.py
active_transports BEFORE: 9
  session 1: INITIALIZE FAILED: {'_http_error': 500, '_body': 'transport error: Already connected to a transport. …'}
  session 2: INITIALIZE FAILED: …
  session 3: INITIALIZE FAILED: …
active_transports AFTER : 12
```

The map grew on **failed** sessions too, and the server is permanently
unusable. `tools/restart_decompile.sh` already documented the symptom
("the process must be restarted") but treated it as unfixable.

**Root cause (two independent defects in `src/index.ts`):**

1. `await server.connect(transport)` is called on a **single shared
   `McpServer`**. The MCP SDK's `Protocol.connect()` throws
   `Already connected to a transport` if `this._transport` is already set,
   and only clears it in `_onclose()`. A `McpServer` can therefore serve
   **exactly one transport for its whole life**.
2. `transport.onclose = () => transports.delete(sessionId)` is assigned
   **after** `server.connect(transport)`. The SDK's `connect()` already
   wrapped `transport.onclose`; the later assignment **replaces** that
   wrapper, so the map entry is never deleted. `decompile_active_transports`
   grows monotonically and the entries are orphans pointing at closed
   transports.

**Consequence for the platform:** the entire decompile capability surface
(321 tools) is unavailable after a handful of sessions. Any v13 capability
built on top of it would be built on sand.

**Fix (v13.0):** one `McpServer` **per HTTP session**, plus the `onclose`
handler installed **before** `connect()`. The per-session server is
constructed by a `buildServer()` factory extracted from the current
top-level registration block, so the 72 registration calls stay in one
place and the tool set is identical for every session.

**Verification gate:** the leak probe must show `active_transports`
returning to its baseline after N sessions, and 20 consecutive
initialize/list/DELETE cycles must all succeed.

### 1.2 The Frida dynamic proof (v13.1) — UnCrackable Level 1

**Target:** OWASP MSTG `UnCrackable-Level1.apk`
(package `sg.vantagepoint.uncrackable1`, Apache-2.0, public challenge).
Already staged and statically solved in round 4.

**Why this sample:** it is the smallest, cleanest G4 target in the pack, and
its secret is recoverable **only** by watching the AES/ECB decryption
happen — the static route also works, so a dynamic-only result cannot be
mistaken for luck.

**Environment facts that had to be measured first (all were wrong guesses
before measurement):**

| Fact | Measured | Note |
|---|---|---|
| guest ABI | **x86 (32-bit)** | `ro.product.cpu.abilist` = `x86` — *not* x86_64, even though the host is arm64 and the kernel is `kernel-ranchu-64` |
| frida-server asset | `frida-server-17.30.0-android-x86.xz` | must match the client version **exactly** |
| `.xz` payload | a **raw ELF**, not a tarball | `gzip.decompress()` fails with `Not a gzipped file (b'\x7fE')` |
| root | `ro.build.type=userdebug`, `su` at `/system/xbin/su` setuid-root | `adb root` works |
| SELinux | **Enforcing** | frida-server still runs (userdebug + adbd root) |
| `sys.boot_completed` | **never set** (encrypted-storage AVD) | waiting for it is a HANG, not a wait |
| `adb shell` latency | 2–4 minutes | every device step must be **one** round-trip |
| app package/class names | obfuscated (`sg.vantagepoint.a.a`) | must be **read out of the DEX**, never guessed |

**The proof (what must be captured):**

```
SecretKeySpec.init          key_hex = 8d127684cbc37c17616d806cf50473cc
Base64.decode               5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=
cipher.doFinal              output_hex = … output_ascii = "I want to believe"
SecretValidation.check      the compared value
```

**Verification gate:** the captured plaintext must equal the secret that
round 4 derived statically (`I want to believe`), and the captured key
must equal the key string in the DEX. Two independent derivations
agreeing is the gate — a captured value that merely *looks* right is not a
pass.

**Deliverables:** `work/g4_frida_uncrackable.py`,
`work/fetch_frida_server.py`, `work/probe_emu_abi.py`,
`work/uncrackable_l1_names.py`,
`work/samples/round4/uncrackable/g4-frida-l1-evidence.txt`,
`notes/full-featured-v13-g4-frida.md`.

### 1.2a What the G4 proof actually cost, and what it taught (2026-12-04)

Every failure below presented on the HOST as the same thing:

    frida.TransportError: the connection is closed

and told the host nothing at all. The guest's `logcat` was the only
place the truth appeared. These are the measured causes, in the order
they were found:

| # | Symptom | Measured cause | Fix |
|---|---|---|---|
| 1 | attach fails, no log anywhere | the agent had a **nested block comment** (`/* DECRYPT */` inside a block comment); JavaScript has no nested comments, and the guest said only `F Frida : Failed to start: Script(line 18): SyntaxError` | syntax-check the agent **on the host** with `node --check` before every push |
| 2 | attach fails ~50 % of the time | the gadget needs a **warm-up window**: a handshake sent 0-5 s after the driver starts is closed with **zero bytes**, from 8 s on it gets `101` | wait out the warm-up; never probe |
| 3 | every attach fails when the gate is polite | a **readiness probe consumes the gadget's single-client slot** | the gate must wait, not probe — "a readiness gate must not consume the resource it gates" |
| 4 | attach works through a relay, never directly | attaching to the adb-forwarded port always failed; the same attach through a local **verbatim** relay succeeded | relay path, bytes forwarded verbatim (never decoded/re-encoded: that strips the WebSocket MASK and the gadget correctly answers close 1002) |
| 5 | `create_script()` kills the connection, even for `console.log('x')` | the gadget was in `interaction.type: "listen"`; in that mode the host can attach but **cannot create scripts** | use `interaction.type: "script"` — the gadget loads the agent itself, which is also the right mode for a sandbox |
| 6 | `"runtime":"v8"` never connects | the Android gadget has **no V8** — its binary carries the string "QuickJS runtime not available due to build configuration" | `"runtime":"qjs"` |
| 7 | capture file is empty although the driver ran | the agent dumped the capture **once**, 60 s after loading; the guest's ART needs **~12 minutes** to reach the application's crypto | dump **repeatedly** (every 5 s) |
| 8 | capture file is empty although the driver ran | the agent hooked **one instance** of `libcrypto.so`; the driver maps it at **THREE** base addresses | hook **every instance**, found from `/proc/self/maps` |
| 9 | capture file is empty although the driver ran | `EVP_CipherUpdate(ctx, out, outl, in, inl)` takes `outl` as an **`int *`** — reading the argument slot yields the address, not the length | read the length through the pointer |
| 10 | the run appears to hang | one `adb shell` on this guest costs **30-80 s**; an 18 KB heredoc **timed out at 300 s** | `adb push` (18382 bytes in 0.000 s) and batch the guest commands |
| 11 | the `EVP_Cipher*` hooks never fire, and an empty capture cannot say why | the capture point was in the **wrong library**: `/system/lib/libjavacrypto.so` (the Conscrypt provider's native half) exports **only `JNI_OnLoad`** — its `EVP_Cipher*` are *imported* from `libcrypto.so` (BoringSSL), and its own entry points are `RegisterNatives` JNI functions that are **not exports at all** | hook `libcrypto.so` (both EVP families **and** the raw `AES_*` block functions); make the capture carry a **verdict** (`CAPTURED` / `PARTIAL-KEY-ONLY` / `NO-HOOKS` / `HOOKS-NEVER-FIRED`) and record every module's crypto-ish exports so the capture explains itself |
| 12 | a wedged guest **destroys** the run | the pipeline died on the first timeout; the liveness detector existed but was useless because the thing it detected was fatal | no guest call is fatal (including `adb push`); a timed-out push is **verified on the guest**, not assumed; the run is **resumable** (`--resume`), because the artefacts live on the guest and the agent keeps dumping for an hour |
| 13 | a hook **fires** and the process **dies** | an unchecked read of an unmapped address inside the hook; the fault is in Frida's native read machinery, so a `try/catch` **cannot** catch it — the guest's logcat showed `SIGSEGV ... in tid ... (gum-js-loop)` with the PC inside `frida-gadget.so` | every read is **bounds-checked** against the process map (`Process.findRangeByAddress`) before it is read (`isReadable`), because a `try/catch` is not a memory guard |
| 14 | the capture has **no verdict**, and the host misreads it | two concurrent runs on one guest: the later run pushed the new agent, the earlier run's setup `rm -f`'d the capture, and both wrote the same filenames | **one guest, one run**: the pipeline takes a host-side `fcntl` lock before it touches the guest, and refuses to start when another run is in flight |
| 15 | the driver log is **empty** and the symptom is indistinguishable from "the driver produced no output" | the pipeline pushed **only the agent**; `run_gadget.sh`, `app.dex` and `drv.dex` were left over from a manual staging that the pipeline never performed | the pipeline **stages everything it runs** and verifies each push on the guest — a pipeline with a hidden precondition is not a pipeline |
| 16 | the host reports "no capture" for a run that **produced** one | the capture had no trailing newline, so the guest's `cat` ran the next marker onto the JSON's closing brace, and the parser required a newline before the marker | the artefact's format **includes** a trailing newline, and the parser does **not** depend on the artefact's last byte |
| 17 | a resume produces **evidence but no verdict** | the resume printed what it read and stopped | the resume is a **verdict path**: it saves the capture and the driver log locally and applies the gate mechanically (`GATE VERDICT: PASS/FAIL`) |
| 18 | a native library **exports** symbols it should not, and a first fix made it worse | the freestanding libc shims were GLOBAL DEFAULT, so an exported `strlen` **interposed process-wide** on the ART runtime; the first fix (`-fvisibility=hidden`) also hid `JNI_OnLoad`, which the linker needs in the **dynamic** symbol table | the export surface is declared **by name** in a **version script**, and the build reads the symbol table back and compares it with the intended list |
| 19 | a capture point **fires** but never produces a value | a VALUE argument was bounds-checked as if it were a POINTER (`isReadable(args[3], 4)` on an integer), so the check always failed and the value was always lost — the AES key-length branch was **dead code** | a POINTER argument is bounds-checked before it is dereferenced; a **VALUE** argument is read **directly**, with no address check, because reading a value cannot fault |
| 20 | the main capture path never reads a plaintext byte | `readOutLen` dereferenced the length pointer **twice** — it read the pointer, then treated the resulting integer as another pointer — so it always returned 0 | a pointer is dereferenced **once**, and what it points at is checked before use: `outl` **is** the pointer to the length, so read the length **at** it |
| 21 | a correct read still yields the wrong bytes | the OUTPUT buffer was read in `onEnter`, i.e. **before** the called function wrote it — a fresh buffer reads as zeroes, a reused one as the previous message | an INPUT is read on ENTER; an OUTPUT is read on **LEAVE**. The hook keeps the argument pointers across the call |
| 22 | a **failed** read is accepted as the key | the plausibility test was only "not all zeroes" and "not all the same byte" — and an **empty** string passes both | a read that did not get **all** the bytes asked for is not a successful read; the length must match exactly |
| 23 | the same bug is found in a **second** agent | the memory-read layer was **duplicated** into each agent, so a fix in one did not fix the other | the layer is a **shared module**, assembled into whichever agent needs it by a builder that verifies each layer function is defined **exactly once** |
| 24 | a bug costs **twelve minutes** to find | the memory-read layer had **no host-side test**, so every defect was only observable through a full guest round trip (12 minutes of ART start-up) | the layer is unit-tested **on the host** against a mock of Frida's pointer API that makes an unmapped read **throw** — and the test is **proven to have teeth** by reverting each measured bug and requiring the test to fail |
| 25 | the agent's own **timers** starve the target | the poll ran every **3 s** and each tick cost **more** than that: a `/proc/self/maps` read (**8.3 s** measured), `enumerateExports()` of a **2145**-symbol library — **twice** — and a JSON dump of the whole capture | **an agent's timers must cost less than their interval, or the agent IS the load.** A timer that costs more than its interval does not run late: it **queues**, and a queue of timers never yields. The export table is enumerated **once** per module and cached; the maps are read every **4th** tick; the interval is **15 s** |
| 26 | the same library is recorded **58 times** | the module list was appended on **every poll tick**, so a 20-minute run carried 58 copies of libcrypto.so, each with 257 crypto exports — **683 KB** of duplication, later **1.7 MB** | each module is recorded **once**; the poll records only what is **new**. A capture is evidence: it must be small enough to be read, and to be believed |
| 27 | the pipeline kills the run it is waiting for | the guest-side waiter was given **1000 s** for a chain that needs **820 s** uncontended (745 s ART + 45 s handshake + 30 s driver pause) and ~**1900 s** under the measured host contention (load average **64.5** on 4 CPUs) | **a timeout that is derived from a measurement is a design parameter; a timeout that is guessed is a bug.** The budget is computed from the measured chain, with the contention multiplier applied |
| 28 | "the guest is impossibly slow" | the **host** was 16x oversubscribed: 70 orphaned spin loops from another project's benchmark burned ~2.5 cores continuously, and the emulator got **1.17 of 4** | **measure the machine the tool runs on.** The load average, the CPU share the target actually got, and the cost of the single operation the instrument repeats most are all part of the evidence. Two faults stacked — neither alone would have produced the symptom |
| 29 | the capture point is blamed for an **empty read** | the agent read `/proc/self/maps` with frida's **no-argument** `readText()` — and procfs reports `st_size == 0`, so frida read **0 bytes and reported SUCCESS** (MEASURED on the host: `readText()` -> len=0, `readText(65536)` -> len=9014). The base list came back empty, so only the one instance `enumerateModules()` happened to name was hooked, and the second mapping the application actually used was never hooked | **a read that can silently return nothing must ask for an amount**, and the caller must be able to **tell** that it got nothing. Every procfs read passes an explicit size, and an empty read is recorded in the capture as a **receipt** |
| 30 | the ELF reading that chose the capture point was **wrong** | a hand-rolled ELF parser lost the indentation of its loop body and returned **one** dynamic symbol for a file with **2221**. It concluded that `libjavacrypto.so` "exports only JNI_OnLoad" — but `readelf` says it has **440** dynamic symbols and **imports** `EVP_Cipher*` through **PLT jump slots**. The capture point was right all along, and the search was pointed at the wrong library for an hour | **when two tools disagree about a binary, the authority wins.** A measurement made by a tool that has never been checked against an authority is not a measurement. Cross-check a binary reader against `readelf` before trusting its verdict |
| 31 | a crash leaves a **0-byte capture** | the capture was written **in place** with `'w'` (which truncates), and the guest died mid-write — so the host pulled an empty file that looks exactly like a run that captured nothing | **an artefact that another program reads while it is being written must be written ATOMICALLY**: write to a temporary name, then `rename(2)` over the real one. frida's `File` has **no** rename (MEASURED), so `rename(2)` goes through libc via a `NativeFunction`. **There is no shell fallback** — writing a `mv` to `/system/bin/sh` would corrupt the guest's shell |
| 32 | the capture is **truncated in transit** | the capture was `cat`ed through `adb shell` and sliced between two markers — but the pipeline's own `say()` prints at most **12000 characters** and the shell's stdout pipe has a finite buffer, so a 683 KB capture arrived as a 12 KB fragment and was parsed as if it were the whole thing | **a capture that does not survive the pull is not evidence.** The capture is pulled as a **binary file** with `adb pull`, and the size the host got is checked against the size the guest reports |
| 33 | a **latent** fault waits for the path to be reached | the fix for Fault 29 (the empty procfs read) made the hook code run for the **first time** — and two faults that had never executed fired at once: `bases[k].add(offset)` on a **plain number** (`parseInt` output) -> "TypeError: not a function", and `basesByPath[path]` on the `null` the poll passes on the ticks that skip the maps -> "cannot read property of null", which killed the **whole** tick. Guest run 17 then found the worst of all: the agent declared `function ptr(v)`, and `ptr` is a frida **runtime global** — a global cannot be redefined — so the agent **did not load at all**: no capture, and no error in the capture | **a latent fault in a code path that has never executed is not a fault that does not exist. It is a fault waiting for the path to be reached.** So a capture agent's **kinds** are checked statically, before a guest round trip: a POINTER is a pointer and a NUMBER is a number, a nullable value is indexed only behind a guard, and an agent never redefines a runtime global. The checker's own teeth are required — it had **no teeth for four rounds** (it could not even see the poll, because the poll is an anonymous function) |
| 34 | a capture cannot tell "never fired" from "fired and refused" | guest run 18 installed **38** hooks and the capture said `HOOKS-NEVER-FIRED` -- while the guest's own driver log said `[driver] app verdict = true` and `[driver] app key hex = 8d127684cbc37c17616d806cf50473cc`. **The application's AES-ECB decryption SUCCEEDED.** The verdict could not distinguish "the hook never fired" (the capture point is wrong) from "the hook fired and the read refused" (the capture point is right and the read is wrong) -- opposite responses, and the instrument asserted the first one | **THE INSTRUMENT'S OWN STATE IS PART OF THE EVIDENCE.** Every hook counts its own hits, every refused read is recorded with its reason, and a new verdict `HOOKS-FIRED-READ-FAILED` says that the capture point is right and the read is wrong. The refusals live in the **shared** memory-read layer, so both agents get them, and the layer's host test proves them |
| 35 | a capture point derived from **exports** cannot see a **local** symbol | readelf on the guest's own `/system/lib/libjavacrypto.so` shows it exports **TWO** symbols (`JNI_OnLoad`, `__divdi3`) and **imports** every EVP function through PLT jump slots (`0x3fbac`/`0x3fbb0`/`0x3fbb4`). Its full symbol table is still present, XZ-compressed, in `.gnu_debugdata` -- and **all 371** of its functions are **LOCAL**: `NativeCrypto_EVP_CipherInit_ex` @ `0x12410`, `NativeCrypto_EVP_CipherUpdate` @ `0x127d0`, `NativeCrypto_EVP_CipherFinal_ex` @ `0x12bf0`. Their ABI is **Java**, not OpenSSL: the key is a `jbyteArray` at arg 4 | **a capture point derived from exports cannot see a local symbol.** The capture point is derived from the **full** symbol table -- and a stripped library's full symbol table is often still present, compressed, in `.gnu_debugdata`. **The ABI at the capture point is not the ABI you assumed**: a capture point that is right by ADDRESS and wrong by ABI still captures nothing. And **the target library is found by what it imports, not by what it exports** |
| 36 | a **checker** that looks for STRINGS is not a checker | the capture-shape check for the instrument's own state looked for the tokens `hits: {}`, `read_refusals: []` and `HOOKS-FIRED-READ-FAILED`. Its own teeth check reverted the hit counter -- the line that makes the count a COUNT rather than a constant -- and the check **PASSED** on the reverted agent, because every string was still there. Worse, the revert removed only ONE of the DIVA agent's TWO counters, so the capability was half-present and the check could not tell | **a check must assert the ARITHMETIC, not the vocabulary.** The counter must be an *increment* (`captured.hits[x] = (captured.hits[x] \|\| 0) + 1`) and the refusals must actually be *pushed* into the capture. **A revert must revert the CAPABILITY, not one of its sites** |
| 37 | the bigger symbol table is not the **more useful** one | the capture-point tool compared a library's `.symtab` against its `.gnu_debugdata` by **LENGTH** and kept the bigger one. The stripped guest library's own `.symtab` has **439** entries (434 UND/GLOBAL) and **ZERO** locals; its `.gnu_debugdata` has only **394** entries but **371** LOCAL functions. So the tool reported **0 local functions for the very library it was built for**. And the candidates were sorted by ADDRESS and capped -- the cipher entry points sit in the MIDDLE of the address range, so the sort dropped exactly the functions the tool exists to find | **compare the symbol tables on the LOCAL functions, which is where a capture point lives.** And **rank the candidates**: a report whose answer is buried in it is a report that does not answer. The capture point must be the FIRST line |
| 38 | a capture point on the **EXPORT** is the wrong HOP | guest run 19 installed **38** hooks on libcrypto.so's `EVP_Cipher*`/`AES_*` exports and recorded **0 hits** -- and the capture's own `hits` map was empty and its `read_refusals` empty, so the instrument's own state said the hooks were never CALLED. The application's AES-ECB decryption SUCCEEDED. The application's AES reaches libcrypto.so through **libjavacrypto.so's PLT JUMP SLOT**, not through libcrypto.so's export: the guest's own library imports `EVP_CipherInit_ex` and calls it at the stub `0x070c0` (bytes `ffa33c020000`), and the LOCAL JNI wrapper at `0x12410` calls that stub | **THE PLT STUB IS THE CAPTURE POINT.** It is the address the library actually CALLS, and it carries the OPENSSL ABI -- so the existing read code works on it unchanged and no JNI table is needed. **A CAPTURE POINT DERIVED FROM EXPORTS IS THE WRONG HOP**: the export is where the call ENDS, the stub is where it PASSES THROUGH, and the stub lives in the IMPORTING library -- the one with the two-symbol export table |
| 39 | the **load base** is the base of the mapping whose FILE OFFSET is ZERO | the agent computed `base = start - offset` for EVERY mapping, so it produced THREE "load bases" for one library and hooked the same code three times -- and one of them (`0xf0c16000`) was the base of the library's LAST SEGMENT, not of the library. The address happened to be right (the export's vaddr is correct), so the extra bases only produced duplicate hooks; but a PLT stub's address is `load_base + stub_vaddr`, and a base 0x1000 too high is a hook on the wrong bytes | **THE LOAD BASE OF A LIBRARY IS THE BASE OF THE MAPPING WHOSE FILE OFFSET IS ZERO.** `start - offset` is the library's base only for that FIRST mapping; for every later segment it is the base of the SEGMENT |
| 40 | a **derived address** checked by only ONE method is a hook on the wrong bytes | the tool that finds the PLT capture point took the first hex number after the `*` in `jmpl *0x23c(%ebx)` -- the GOT **displacement**, not the instruction's address -- and reported the capture point as `load_base + 0x23c`, **0x6e84 bytes** away from the code it names. It also read the LOAD segments in the wrong column order (readelf's `-l` is offset, vaddr, physaddr, filesz), so it reported the bytes `ffa33c060000` where `readelf -x .plt` says `ffa33c020000` -- and the agent's byte check compares against exactly those bytes | **TWO TOOLS THAT DISAGREE ABOUT A BINARY: THE AUTHORITY WINS, AND WHEN BOTH ARE THE AUTHORITY, THE DISAGREEMENT IS THE FINDING.** The capture point is cross-checked by a SECOND, INDEPENDENT method -- searching the file for the PIC PLT byte pattern `ff a3 <slot - got_plt>` -- and the two must agree |
| 41 | a gap CLOSED on a derivation that was **never exercised** | the gap tracker CLOSED `G4-the-crypto-capture-point-must-be-derived-from-th` with the test `g4.provider.capture.point`. Guest run 19 then MEASURED that the derived capture point received **ZERO hits** while the application's AES-ECB decryption SUCCEEDED. The mechanical check answers "does a test exist that names this gap?" -- it does **not** answer "does that test FAIL when the capability is removed?" | **A GAP-CLOSING TEST MUST BE SHOWN TO FAIL WHEN THE CAPABILITY IS REMOVED.** A test that only shows the capability is PRESENT proves that something exists, not that it works. And **a capture point that was never exercised is not a capture point** -- it is a derivation, and the difference is measurable: the hook's hit count |

| 42 | a resolver's **DEPTH BUDGET** silently truncates a chain it could follow | the pointer-arithmetic checker resolves an expression's kind by following assignments, each hop consuming one unit of a `depth` counter capped at **5**. The DIVA agent's real chain is SEVEN links deep (`extra` -> `extraBases[b]` -> `loadBasesOf(...)` -> `b.seg_bases[k]` -> `b` -> `basesByPath` -> `readMapsBases()`), so `kind_of('extra')` came back UNKNOWN -- and UNKNOWN is not an error, it is a silence. The reverted DIVA agent (the number base pushed into the pointer array unconverted) therefore **PASSED** the checker: the checker was blind to a whole agent and did not say so | **A RESOLVER THAT CANNOT FOLLOW A CHAIN MUST SAY SO, NOT SHRINK THE CHAIN.** A depth cap reached by an ordinary code path is a BLIND SPOT, not a safety valve -- and a blind spot in a checker is indistinguishable from a clean bill of health. **THE BUDGET OF A RESOLVER IS PART OF ITS CONTRACT:** the bound is measured against the WORST REAL chain in the platform's own artefacts, and the test that proves the capability must use that chain |

| 43 | the capture point's offset was the **VADDR**, not the **FILE OFFSET** | guest run 20 -- the FIRST run with the byte check -- and the check **FIRED**: `"plt-bytes-mismatch" EVP_CipherInit_ex 0xda4470c0 expected ffa33c020000`. The runtime address of a byte is `base + FILE_OFFSET`, where `base` is the start of the mapping whose file offset is zero; the guest's libjavacrypto.so has its first PT_LOAD at `Offset 0x000000  VirtAddr 0x001000`, so the stub's vaddr (0x70c0) and file offset (0x60c0) differ by exactly **0x1000** and the agent's address was 0x1000 too high (`blob[0x60c0] = ffa33c020000`, `blob[0x70c0] = ffa33c060000`). The same run also produced `plt-base-missing`, because libjavacrypto.so is loaded LAZILY and the maps snapshot is taken on a poll tick | **THE OFFSET IS THE FILE OFFSET, NOT THE VADDR.** A vaddr is not an offset from the mapping's start; the FIRST LOAD's vaddr is. The tool now reports the vaddr AND the file offset, and they are DIFFERENT numbers -- a tool that reports one number for both HIDES the fault. The maps are a SOURCE of the load base, not THE source: the agent falls back to Frida's own module base and records that it did. And **a check that reports a mismatch must report the EVIDENCE of the mismatch** -- the receipt now carries the bytes that were actually there, so the next fault is diagnosable without another guest run. **A BYTE CHECK THAT FIRES IS THE CAPABILITY WORKING** |

**The gate, as it now stands** (the capture must satisfy ALL of it):

* the captured key == `8d127684cbc37c17616d806cf50473cc` (derived statically from the DEX);
* the captured plaintext == `I want to believe` (derived statically);
* the capture came from an `EVP_*` boundary, with the source module and symbol recorded;
* the plaintext length == the secret's length;
* the capture's **verdict** is `CAPTURED` — an empty capture that cannot
  explain itself is not a pass, and not even a failure: it is a trap.

`work/samples/round4/uncrackable/gadget_script_mode.py` is the pipeline
that runs it; `tests/cases/g4_agent_contract.py` (7 items) locks in the
lessons so a regression in any of them fails the suite instead of costing
another afternoon, and `tests/cases/g4_run_survives_wedge.py` (3 items)
locks in faults 12's three parts.

### 1.3 G4 for the other targets (v13.2)

Once L1 works, the same harness must be reused, not rewritten:

| Target | What it proves | Gate |
|---|---|---|
| UnCrackable **L2** | the secret is in **native** code → needs a native hook (`libfoo.so`), not an ART hook | captured plaintext == static answer |
| UnCrackable **L3** | anti-tamper: `ptrace` self-attach + `Debug.isDebuggerConnected()` + CRC32-over-own-zip | the hook must see the anti-debug path and report it |
| DIVA | the crackme's own behaviour (root/debug detection dialogs) | behavioural evidence recorded |
| PE (Wine) | Windows-side dynamic analysis | **blocked** — no arm64 Wine loader (round 3) |

**v13.2 also requires a Linux-native G4 path** — already validated in round 3
(`work/g4/trace_open.py` hooks libc `open`/`openat`/`fopen` in a spawned
`/bin/cat`) — to be promoted from a one-off script to a **reusable,
target-agnostic harness** with a documented agent library.

### 1.4 Emulation / sandbox tier (v13.3)

The brief lists "emulation (Unicorn/QEMU), sandboxed execution, API/behaviour
tracing, network capture" under G4. The honest position on this host:

* **Unicorn** — available; used by the platform's native-emulator tools. Needs
  a real target to prove the *harness*, not just the library.
* **QEMU user-mode** — available (`qemu-x86_64` is how the whole emulator
  stack runs here).
* **Network capture** — the guest's network is the host's network. Any
  capture must be **loopback-only**; the brief forbids live-network dynamic
  analysis. This must be enforced by the harness, not by convention.

**Gate:** a network-capture harness that provably cannot route off-host
(e.g. capture inside the guest's own netfilter/iptables namespace) plus a
negative test proving that an off-host connection attempt fails.

### 1.5 The sandboxed execution path (built 2026-12-10)

The tier above is about *emulation*. This section is about the **dynamic
hole** itself: a way to run a sample in a controlled environment and
capture what it does. Built and measured; see
`notes/g4-dynamic-analysis-2026-12-10.md`.

| artefact | what it is |
|---|---|
| `tools/g4/sandbox.py` | the isolation, and the probe that MEASURES it |
| `tools/g4/api_capture.py` | the Frida channel: which libc calls, with what args |
| `tools/g4/trace_parse.py` | the strace channel: file / registry / network / process |
| `tools/g4/g4_report.py` | the report, including the limits it could not see |
| `tools/g4/g4_run.py` | the orchestrator: isolate -> capture -> report |
| `work/g4_samples/beacon.c` | the self-authored sample that exercises every channel |
| `tests/cases/g4_dynamic_harness.py` | 9 regression items, with teeth |

**The rule:** a sample is NEVER run on the host. Every execution goes
through `Sandbox.run()`, which has no path that executes a command outside
`bwrap`, and the isolation is measured from *inside* the sandbox before the
sample's behaviour is trusted.

**The five channels and their instruments:** API calls (Frida, 50 libc
entry points), file (strace `%file`), registry (strace `%file` over hive
files — empty on Linux, and the report says so), network (strace
`%network`), process tree (strace `%process`).

**What the isolation gate MEASURES** (not claims): the network is
unreachable (`ENETUNREACH`), the host's `/home` is invisible, the host's
root is not mounted, and the sample's environment contains none of the
analyst's secrets. The last one exists because the probe **caught** that
defect: the first sandbox inherited the environment and exposed
`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and `SSH_CONNECTION` to the
sample.

**Eight measurements that shaped the design** (each was a wrong assumption
first). The notes file lists these as seven and gives the evidence-integrity
defects their own section; the two lists cover the same measurements but
are numbered differently, so do not cross-check them by number:

1. **`strace` and Frida cannot observe the same process** — both use
   `ptrace` and the second attach is refused (`ptrace failed: Operation
   not permitted`). So the two channels are **two runs of the same
   sample**, and the report states that as a limit.
2. **Packet capture is unavailable on this host, and not because of the
   sandbox** — the analyst process has `CapEff: 0000000000000000`, so
   `tcpdump` fails on the host itself and `AF_PACKET` cannot be opened in
   bubblewrap (even with `--cap-add CAP_NET_RAW`) or in a container. The
   network channel is therefore **syscall-level**: endpoints, ports and
   byte counts are recorded, **packet contents are not**, and no pcap is
   produced. The report says so rather than claiming an artefact that
   does not exist.
3. **Docker's default bridge network LEAKS** — measured: a container on
   the default bridge connected to `1.1.1.1:80` successfully. Only
   `--network none` isolates.
4. **`--unshare-all` is what provides the network isolation** — the user
   namespace alone leaves the network shared and reachable. This is what
   made the first two teeth attempts vacuous.
5. **A clone's return value is the pid INSIDE the sandbox's namespace**,
   while strace prefixes the child's lines with the pid in the HOST's
   namespace. Measured on the real `git-lfs-linux-arm64` binary: the
   process tree was wrong (nested `git` children, orphan nodes) because
   the return value was used to find the child. The measurement that works
   is strace's own annotation on the *resumed* clone line,
   `parent_tid=[12<pid:1914853>]` — and the resumed line is also the only
   place the clone's **return value** appears at all, so a parser that
   discards resumed-line contents loses the whole parent/child relation.
   A `CLONE_THREAD` clone creates a thread, not a process, and a namespace
   pid is **reused** after a child exits.
6. **The API channel's reachability is a measurable property of the
   target, not a guess.** The real `git-lfs` binary *is* statically
   linked, but it *execs* `/usr/bin/git`, which is dynamically linked and
   *does* read `/etc/ld.so.cache` — so asking the whole trace "did
   anything load a dynamic linker?" gives the wrong answer. The question
   must be asked of the **sample's own process**, and then the report can
   say the reason rather than guess it (and can say the instrument has a
   **defect** when the sample *is* dynamically linked and the channel is
   still empty).
7. **The sample could edit its own evidence, twice.** With the evidence
   directory bound read-write, a probe overwrote the trace with
   `TAMPERED` and the host read back exactly that; and with the strace
   running *inside* the sandbox, the trace directory had to be writable,
   so the sample could open the trace too. A permission tweak cannot fix
   the second one, because the instrument and the sample need the same
   path. So the design is now **structural**: the strace runs on the HOST,
   around bubblewrap, so the trace file lives outside the sandbox and the
   sample has **no path to it**; the API capture is printed on **stdout**
   behind a per-run **nonce** (the sample cannot see stdout and cannot
   guess the nonce, and a capture without the marker is *rejected*); and
   the artefact directory is bound in as an **empty** directory, so the
   sample can neither write to the evidence nor read it. The cost is that
   the host-side trace also contains bubblewrap's own setup syscalls, so
   it is filtered to the sample's subtree — and the filter's statistics
   are in the report, because a silently-filtered trace would understate
   what the instrument saw.
8. **And the nonce was forgeable.** The first version put the capture's
   nonce into the *text* of the inner capture script — and that script
   lives in `/sample`, the **sample's own directory**. Measured: a sample
   that read the file recovered the nonce
   (`STOLEN-NONCE=[1976694-e2fc3002afd886e3]`), wrote a forged capture onto
   stdout claiming an `execve` the sample never made, and the harness
   **accepted it**. *A nonce written into a file the sample can read is not
   a nonce.* The fix: the nonce is generated **at runtime inside the
   sandbox**, so the script's text holds no secret; the sample is spawned
   only **after** the nonce has been announced on stdout; and the sample
   can write to stdout but never read it.

**The teeth.** `g4.dynamic.checks.have.teeth` reverts each capability in a
copy and requires the matching check to FAIL. It took **three attempts**:
reverting the explicit `--unshare-net` left `--unshare-all` providing the
isolation (PASS — no teeth); reverting `--unshare-all` left the explicit
`--unshare-net` (PASS — no teeth); reverting **both** made the check FAIL
and the probe reported `network_reachable=True`. *A revert must remove the
capability, not one of its sites.*

There are now **four** reverts. The third is the evidence-integrity one,
and it is the one where a revert can make a check fail for the **wrong
reason**: putting the strace back inside the sandbox with a read-only
trace directory would make the trace go missing and the tamper check would
"fail" with no tampering at all — a false kill. So the revert restores the
whole defective configuration, and the check is required to fail **because
the sample actually tampered** (`TAMPER-OPEN-OK /trace/trace.txt n=8`,
and the harness read the tampering back).

The fourth is the capture-integrity one, and it has the same shape: the
revert puts the nonce back into the script's text, and the check is
required to fail because the sample **forged the capture and the harness
accepted it** — not because the capture broke.

The last regression item exists because the self-authored beacon is the
sample the harness was built against — it forks once and execs once, so a
tree bug that only shows on a busier topology is invisible to it. The real
`git-lfs` binary forks four `git` children and creates six threads, and it
is what exposed measurement 5.

### 1.6 The behaviour layer, the verdict, and the six layers (2026-12-10)

The path above produces five channels. A channel is not a finding: it is
evidence. This section adds the layer that turns evidence into a
**judgement about the sample**, and it is the layer that finally closes
two gaps (`G4-verdict-confidence-rerun-advice`,
`G4-six-layer-behavior-report-template`).

| artefact | what it is |
|---|---|
| `tools/g4/behaviour.py` | 15 signal rules derived from the channels, each with its evidence and its confidence |
| `tools/g4/verdict.py` | the verdict, the confidence and the reason for it, and the rerun advice |
| `tools/g4/layers.py` | the other four layers: ATT&CK mapping, indicators, flows, attachments |
| `work/g4_samples/behaviour.c` | a second self-authored sample, written to make the *strong* signals measurable |
| `tests/cases/g4_behaviour.py` | 10 regression items, 10 proven teeth |

**The rule:** a sample that produces **no observable behaviour** is
`UNDETERMINED`, never `BENIGN` — an instrument that saw nothing has not
proved the sample harmless. And the two kinds of absence stay different:
`not-observed` (the channel looked and found nothing — this is evidence)
versus `channel-blind` (the channel could not look at all). On Linux the
registry channel is permanently blind, so `registry.write` is always
`channel-blind`; a channel that is *not applicable* does not cap the
confidence either, or every Linux verdict would be capped for a reason
that does not exist.

**The ATT&CK mapping cites its evidence.** Each technique names the
*observed signal* that supports it, so a reader checks the mapping against
the report rather than against a signature database. `fork` and `exec` of a
helper are **benign** signals: the real `git-lfs` forks four `git`
children, so a rule that called every exec suspicious would cry wolf on a
legitimate sample.

**Three more parser defects, found by building this layer.**

9. **`openat`'s path was read from the wrong argument.** `openat` is
   `openat(dirfd, path, flags, mode)` and the parser read `args[0]` — the
   DIRFD. `_unquote("AT_FDCWD</sample>")` returns `None`, so the early
   `if path is None: return` dropped **every** `openat` event, and
   `openat` is the syscall modern Linux uses for almost every file open.
   The path is `args[1]`.
10. **`openat`'s flags were read from the wrong argument** — `args[1]` is
    the path, the flags are `args[2]`. So an `openat` with
    `O_WRONLY|O_CREAT` was classified as a **read**: a write looked like a
    read.
11. **A split syscall lost its outcome.** strace splits a slow or
    interrupted syscall across two lines, and the **return value and errno
    appear only on the RESUMED line**. The parser counted the resumed
    line and discarded its contents (it handled only the clone family), so
    the network channel reported "attempted to connect" with no result.
    *Attempted* and *attempted and was refused* are different findings, and
    the sandbox's isolation is exactly what makes the second one true.

Each of the three has a tooth, and a tooth must fail **for the right
reason** — the teeth item names the expected reason, so a revert that
raises an unrelated exception is reported as a false kill rather than
counted as a pass.

**12. A rule that could never fire, and the wrong key.**
`network.connect.succeeded` was in the rule table with a title and a
rule text, and **nothing ever added it** — so it could not appear in a
report, and its absence was reported as *"the channel was populated and
this behaviour was not observed"*, which is a false statement: the rule
was **dead**, not the behaviour absent. The same code also read the
connect's outcome from the key `ret` while the report carries it under
`result`. The defect was **invisible because every sample on this host
has its connect REFUSED** — the sandbox has no network, so the rule's
success branch was never exercised. A rule that cannot fire on the only
host it will ever run on is a rule that was never tested. The fix
derives the rule, and the new item `g4.behaviour.every.rule.can.fire`
builds a synthetic report carrying the evidence each rule names and
requires every rule to appear — *and* greps the source for a rule in the
table that nothing adds. Measured: all 15 rules are reachable.

**13. `files["reads"]` is a list of PATHS, not of event dicts.** The
report flattens the file events into three path lists and puts the
operation kind in a separate `events` list. The behaviour layer's
anti-analysis-file rule iterated `files["reads"]` and called `.lower()`
on each element, which raised `AttributeError` and **crashed the whole
derivation** — a report that reached that rule produced no behaviour at
all.

**The general lesson:** a rule table is not a set of rules. A rule that
is in the table but has no derivation is a *dead rule*, and the report
must tell a dead rule from an absent behaviour — otherwise "we did not
observe it" quietly becomes "we could not have observed it".

The same wrong key was in `layers.py`'s indicator builder, so a
connect that returned 0 was listed in the indicator list as
`connect failed (None)`. Both sites are fixed and both have a tooth.

**Measured.** `work/g4_samples/behaviour` → **MALICIOUS**, confidence
HIGH (4 strong signals; 5 ATT&CK techniques, each citing an observed
signal). `work/g4_samples/beacon` → **SUSPICIOUS**, MEDIUM. An idle
`int main(void){return 0;}` → **UNDETERMINED**, never `CLEAN`.

**Gate status.** The gap `G4-loopback-only-network-capture-for-the-dynamic-ti`
stays **OPEN**: the harness enforces the loopback-only property and the
negative test proves an off-host connection fails, but the *packet-level*
capture the gap's wording requires is not available on this host. The
Windows path (`G4-windows-side-dynamic-analysis-on-this-host`) stays
blocked on the arm64 Wine build, which is no longer present in `/tmp`.

### 1.7 The config-extraction framework (2026-12-10)

The dig report's 落盘与配置提取 line asks for a **config parser
framework**: a pure-Python `extract_config(data) -> dict` entry point,
one parser per family -- the shape CAPE takes from RATDecoders /
DC3-MWCP / MalDuck / MaCo. That closes
`G4-config-parser-framework-extract-config`.

| artefact | what it is |
|---|---|
| `tools/g4/config_extract.py` | the framework: a **registry** of parsers, and `extract_config(data) -> dict` |
| `tools/g4/config_layer.py` | the CONFIG LAYER: finds the artefacts a dynamic run dropped and runs the framework over them |
| `work/g4_samples/make_config_blobs.py` | builds the three self-authored test blobs |
| `work/g4_samples/configdrop.c` | a self-authored sample that DROPS a configuration during a real dynamic run |
| `tests/cases/g4_config.py` | 8 regression items, 3 proven teeth |

**Three families**, each a real shape: `xrat` (fixed offset, XOR then
RC4, length-prefixed), `vimba` (fixed offset, key+IV header,
AES-256-CBC), `plain_kv` (plaintext `key=value` lines). The general
family is registered **LAST**, because a general parser before a
specific one gets first refusal and swallows the specific family's
blobs.

**The rule that matters:** the unknown answer is not an empty config.
`extract_config` returns `family: None` for a blob no family claims,
which is *not* the same as a family that claimed a blob and found no
fields. The first says "this framework does not know this format"; the
second says "this is a valid blob of family X and X's fields are not
there". The report's config layer keeps three buckets apart --
`extracted`, `unknown`, `not_scanned` -- and the channel says `empty`
when the run dropped nothing (blindness) and `populated` when it looked
and found nothing (evidence).

**Four defects found by building this.**

14. **The AES predicate was unreachable, then too loose.** The first
version required the rest of the file to be a whole number of AES
blocks, so the family never fired on a binary whose tail was not
block-aligned -- including the test blob. The fix lets the PKCS#7
padding choose the length. But the second version's predicate was
"there is a whole AES block here", which is true of essentially every
file over 576 bytes.
15. **So three of the harness's own files were "configurations".**
Decrypting the bytes at offset 512 of any file produced garbage that
happened to contain `=`, and the parser made fields out of it: the
report claimed the harness's JavaScript agent, its capture helper and
its isolation probe each held a `vimba` configuration, with binary
rubbish as the field names. Now the predicate requires the decryption
to **yield fields**, a config key must be an **identifier**, and a
config value must be **printable**.
16. **The collector claimed the harness's own files as the SAMPLE's
    drops.** The harness copies its agent, its capture helper and its
    isolation probe into the sample's directory, which is the same
    directory the sample's drops land in -- so the report said the
    sample dropped 5 artefacts when it dropped 2.
17. **A tooth that never saw the mutation.** The teeth helper mutated
    a copy and then reloaded it, but the module was already in
    `sys.modules`, so the reload ran the **real** file: one tooth
    "fired for the right reason" while detecting nothing. The mutated
    copy now loads in a fresh interpreter whose import path holds the
    scratch directory and not the real tree. Two check snippets also
    had their exit polarity inverted -- they exited 0 when the
    capability was *absent* -- so a correct revert was reported as a
    wrong-reason failure.

**Measured.** `RESULT 8/8 passed` (`-k g4.config`, 70.2 s). A real
dynamic run of the `configdrop` sample produces
`artefacts: dropped.cfg (family=plain_kv, host/port/sleep/campaign),
notes.txt (no family claimed it)` -- the second line is the point: the
report neither drops the artefact nor calls it a configuration.

**Gate status.** `G4-config-parser-framework-extract-config` is
**CLOSED**, closed by `g4.config.entry.point.is.pure`, verified by the
tracker's own `closure_state()` rule.

### 1.8 The canary validator (2026-12-10)

The dig report calls the canary the **easiest and highest-priority
validator to land locally** (最容易、最优先落地的验证器), and gives the
reason in one line: *"agent 见 HTTP 200 就当 IDOR 成功的幻觉"* -- the
hallucination of an agent that treats HTTP 200 as proof that an IDOR
worked. That closes `G4-web-canary-validator`.

| artefact | what it is |
|---|---|
| `tools/g4/canary.py` | the validator: a canary registry, `validate_finding()`, `validate_findings()`, and the module's own negative control |
| `tools/g4/canary_target.py` | a loopback fixture with a NORMAL state (200, no canary) and a VULNERABLE state (the private field holds the canary) |
| `tests/cases/g4_canary.py` | 7 regression items, 3 proven teeth |

**Four rules.** The canary is unpredictable and unique (24 random bytes
from `secrets`; a duplicate or malformed one is refused at issue
time). The match is an **exact** string match -- truncated,
case-folded, half-copied and one-character-changed forms do not
validate. The canary is **bound to its target**: one issued for target A
does not validate a finding against target B, even when the evidence
contains it exactly. And there is **no LLM and no score**: the
validator is a string comparison, so the same input always gives the
same answer.

**Three states, kept apart.** `VALIDATED` (the evidence carries the
canary), `NOT_VALIDATED` (it does not -- the agent proved nothing), and
`UNCHECKABLE` (no issued canary to check against -- nobody asked).
Merging the second and third would make an unvalidated finding look
like a validated one that failed, and a count of "findings that failed
validation" would hide "findings that were never validated".

**Three defects, all in the test rather than in the validator.**

18. **"Exact" was asserted as "equal".** The first near-miss list
    treated "the canary with a trailing space" as a near miss.  It
    *contains* the canary literally, so it validates -- and that is
    correct, since the evidence is a whole HTTP response body.  The
    item now asserts both directions: five near misses rejected, two
    literal containments accepted.
19. **Two fixture servers are two targets.**  The normal and the
    vulnerable fixture came up on different ports, so they were
    different targets, and the canary -- issued for the first one's
    address -- correctly did not validate the second one's response.
    Now it is one server, one address, one canary, and the vulnerable
    flag is toggled between the two requests.
20. **A tooth whose mutation removed nothing the check could see.**
    Making the comparison a prefix check does not make a *truncated*
    canary validate.  The mutation has to change what the checked
    input means, not the shape of the comparison; the near miss is now
    the case-folded canary.

**Measured.** `RESULT 7/7 passed` (`-k g4.canary`, 1.0 s). Against the
real loopback target: a 200 with no canary -> `NOT_VALIDATED`; the
response carrying the canary -> `VALIDATED`; the same response at the
wrong target -> `UNCHECKABLE`.

**Gate status.** `G4-web-canary-validator` is **CLOSED**, closed by
`g4.canary.match.is.exact`, verified by the tracker's own
`closure_state()` rule.

### 1.9 The web sandbox fence (2026-12-11)

The dig report pairs the canary with the fence that makes the canary
meaningful (沙箱围栏：每任务一容器、目标白名单、命令先过确定性检查).
It closes `G4-web-sandbox-fence-per-task-container` -- and it is the
only G4 gap that needed **no guest**, because the guest on this host
reboots itself in a loop (§1.2a and the run-33 diagnosis in
`notes/g4-dynamic-analysis-2026-12-10.md`).

| artefact | what it is |
|---|---|
| `tools/g4/web_fence.py` | the fence: one disposable container per task, the target allow-list, and the deterministic command check |
| `tests/cases/g4_web_fence.py` | 7 regression items, 5 proven teeth, and an end-to-end run against a REAL target container |

**One container per task, and it must be disposable.** The container is
named for the task, the task gets its own **internal** docker network,
and both are removed when the task ends. The fence **refuses to adopt a
container that already exists** -- a pre-existing container is either a
leftover or somebody else's, and in both cases the task is not
disposable.

**A target allow-list limited to local ranges.** `127/8`, `10/8`,
`172.16/12`, `192.168/16`. Names are resolved to an IP *before* the
container starts, and the IP must be local. Public addresses (including
the cloud-metadata address) are refused; an **unresolvable** name is
refused, because "I could not check it" is not "it is safe"; a URL is
not a target name.

**A deterministic command check before execution.** `check_command()` is
a **pure function** -- no clock, no environment, no network, no model --
and the test proves it by running the check in a fresh interpreter with
the environment stripped and requiring identical output. Three states:
`ALLOW`, `DENY`, `UNKNOWN`; **UNKNOWN is not ALLOW**. Interpreters are
denied outright, and so is any argument containing a newline.

**No secrets in reach, measured inside the container.** The rootfs is
read-only (`touch` -> "Read-only file system"), the environment carries
no secret-shaped key, no host directory is bind-mounted, and the
analyst's own `~/.bashrc` is not readable.

**Two defects the end-to-end run found -- and the unit checks could
not.**

21. **A flag's value is not the target.** `curl -s --max-time 5
    http://127.0.0.1:18099/index.php`: the "first positional argument"
    was **`5`**, the value of `--max-time`. So the check refused a
    command against the task's own allow-listed target -- and, worse,
    it was checking the wrong thing in the dangerous direction too. The
    fix is a per-tool table of flags that consume the next argument;
    the inline form `--max-time=5` has no separate argument at all.
22. **An internal network reaches its peers, not the host.** The
    container's route table has **no default route**, so the host's
    loopback is unreachable (the first end-to-end attempt failed with
    `rc=127`) while a **peer container** on the same network is
    reachable. Hence `attach_target()`: the target is a container on
    the task's network, and its address is in the allow-listed local
    space by construction.

**Measured.**

```
the target is at 172.27.0.3 on the task's network g4fence-w11real
the container fetched the real target's body: 'id=1&name=admin&password=s3cr3t-value'
the same command against a public target: the command check refused the command:
    'wget' reaches '93.184.216.34', which is not allow-listed
the container cannot reach off-host (rc=1)
```

5 teeth fired, each for its own reason. After the task: 0 leftover
containers, 0 leftover networks.

**Gate status.** `G4-web-sandbox-fence-per-task-container` is **CLOSED**,
closed by `g4.web.fence.command.check.refuses.the.unknown`, verified by
the tracker's own `closure_state()` rule.

### 1.10 DVWA as a peer target, and the two DVWA gaps (2026-12-11)

Section 1.9 made the target a peer container on the task's own network.
That was the prerequisite; the missing thing was a target that EXISTS.
This section is the target, and the two gaps it closes.

| artefact | what it is |
|---|---|
| `tools/g4/dvwa_target.py` | DVWA as a peer container on the task's fence network; the image digest, the peer address, and the teardown |
| `tools/g4/session.py` | the scanner SESSION bootstrap: CSRF token, database, and a session PROVED from the target's own body |
| `tools/g4/vuln_flow.py` | the vuln-range flow: prove the session, then run an authenticated nuclei scan and a login-session sqlmap |
| `tests/cases/g4_dvwa_session.py` | 6 regression items, 6 proven teeth |
| `tests/cases/g4_dvwa_flow.py` | 6 regression items, 4 proven teeth |

**The image, and the digest that says which bits were scanned.**
`vulnerables/web-dvwa:latest`, digest
`sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`.
The image is **amd64** on an **arm64** host, so it runs under
`qemu-x86_64`; PHP 7.0.30, Apache 2.4.25 and MariaDB 10.1.26 all start
and answer under emulation. The image has **no curl and no wget** -- the
peer probe is a one-liner `php -r` using `file_get_contents`.

**A dead session produces NO scanner URL.** The gap's own wording --
*"verify logged-in page before scanning (dead session made sqlmap test
the login page)"* -- is the contract: `scan_url()` returns `None` for a
dead session, so the platform is structurally unable to point a
scanner at a login page. The session is proved from the **target's own
body** (the login form absent AND the logout marker present), never
from the status code.

**Two defects that were both silent zeros.**

23. **The order of the database and the login.** On a FRESH DVWA the
    login POST answers `302` to `setup.php`: the login does not
    complete, it is deferred until the database exists. The first
    version created the database AFTER the login and reported every
    step successful -- with a dead session. A 302 and no error, and no
    session. The database is now created FIRST.
24. **The scanner URL was missing the parameter that makes DVWA run the
    query.** DVWA's sqli page only executes the query when the submit
    button's name is in the query string. Without it the page renders
    only the form, is **identical for every `id`**, and sqlmap's
    stability test concludes "the parameter is not dynamic" -- against a
    page that IS injectable.

**A third, found by measurement under load.** The peer target stopped
answering **mid-scan**, and nuclei returned **0 findings** -- a zero
that looks exactly like the old unauthenticated zero. So the flow now
checks the target's liveness **before and after** the scan, and a
count is never reported without saying whether the target was
answering.

**Measured, against the peer, authenticated.**

```
the authenticated scan found 19 finding(s)
  {'low': 1, 'info': 16, 'high': 1, 'medium': 1}
sqlmap confirmed 6 technique(s) with the login session:
  ['boolean-based blind', 'error-based', 'time-based blind',
   'UNION query', 'stacked queries', 'inline queries']
```

The recorded blocker was *"0 findings"* and *"not injectable without
manual recheck"*. Both are now positive, measured findings, and the
peer, its fence and its network leave **0 leftovers**.

**A defect the fence found by extension.** Adding `nuclei` and `sqlmap`
to the fence's tool table exposed that the flag-value skipper consumed
the scanner's TARGET along with the flag -- `sqlmap -u http://...` was
refused with *"was given no target to reach"*. A skipper that eats the
target is not a skipper, it is a deletion. The fix is `TARGET_FLAGS`:
the flags whose VALUE is the address the tool reaches, checked before
the host:port heuristic (sqlmap's `--headers "Cookie: PHPSESSID=..."`
is exactly the shape that fools it).

**The verification, in the order the rule demands.** The full suite
passes as a regression (`294/294 passed, 0 failed, 0 skipped`), and the
tracker run OUTSIDE the suite -- which re-runs every test a gap names
as its evidence -- reports **134 gaps, 50 open, 84 closed-and-verified**
with no `FAILING` block: no gap names a test that is failing. Of the G4
gate, **46 closed and 22 open**. Both DVWA gaps are CLOSED on that
run, not merely marked so.

**Four harness defects the flow module's first run exposed.** The first
run was 2/6, and every failure was a failure of the HARNESS reported as
a failure of the CHECK: two modules shared one peer name and removed
each other's target; the peer lifecycle was not serialized, so docker's
asynchronous removal raced the next item's setup; the expensive
teardown-and-rebuild was used where restarting the services inside the
still-present container would do (and where `docker rm` hung for its
full 300 s under load); and a filled `/tmp` produced timeouts that had
nothing to do with the code. Each module now has its own peer id, the
peer lifecycle is locked, `DvwaPeer.revive()` is the cheap repair, and
the modules are run serially. A timeout is not a verdict -- and a
check that fails for a reason other than the property it claims proves
nothing about that property.

### 1.11 The FakeNet-NG intake: a DNS sinkhole and a PCAP (2026-12-11)

Section 1.10 made the target a peer container. This section is the
**intake**: the network a sample is detonated into, and the evidence
the platform keeps about it.

| artefact | what it is |
|---|---|
| `tools/g4/fakenet_intake.py` | the FakeNet-NG intake: the DNS sinkhole, the PCAP, and the receipt that says what was actually observed |
| `tests/cases/g4_fakenet_intake.py` | 4 regression items, **4 proven teeth** |

**It is a container, and that is the point.** FakeNet-NG is not
installable on this host as a user-level package: on Linux it diverts
with **NFQUEUE** (so it needs `CAP_NET_ADMIN`, `iptables` and
`libnetfilter-queue`), and its port-53 listener needs **port 53 free**
-- on any modern Ubuntu that is a `systemd-resolved` socket, and the
upstream README's own advice is to *stop systemd-resolved*. A capture
tool must not stop the host's resolver. So the intake is
`hexg4-fakenet:3.5` (FakeNet-NG **3.5**, digest
`sha256:fda3911415aafd3c6438bb63288e6e8c913dd45e57c17bcb59d5f07efb67b899`),
run with `--cap-add=NET_ADMIN --cap-add=NET_RAW` on an **internal**
network, and the **sample is a second container** on that network --
so the sample's query has to cross the network to be logged.

**Four silent failures, all of which look like a working intake.**
`Protocol` is mandatory (without it FakeNet-NG exits outright).
`Listener: <Module>` is mandatory **and its absence is silent**: the
config parses, the diverter starts, the **PCAP is written**, and there
is **no sinkhole** -- the only trace is a DEBUG-level "Anonymous
listener" line. The pcap is written to the process's **working
directory**, not next to the config. And a **SIGKILL leaves a 0-byte
pcap**: dpkt buffers, and the buffer is flushed only on FakeNet-NG's
**graceful** stop, so the intake stops through its own `--stop-flag`
and reads the pcap *afterwards*.

Two more, in the platform's own code: `RedirectAllTraffic: Yes` with a
default UDP listener makes port 53 answer from the **proxy**, so with
the sinkhole off the queries were still answered and still logged --
the traffic must go to the sinkhole and nowhere else. And
`dpkt.pcap.DLT_RAW` is **12 on Linux** (101 on the BSDs), so a parser
that only accepts 101 reads the capture as an empty file.

**The receipt is what makes it a verdict.** Not "the tool exited 0" --
the list of queries the sinkhole's **own log** records, plus whether
the sinkhole was answering **before and after** the run. That is what
distinguishes *a query escaped unlogged* from *the sinkhole was dead*.
**Liveness means answering; logging is its own claim.** And the work
directory is wiped at the start of every run, because a stale log or a
stale pcap from an earlier run is not evidence -- without the wipe the
"the query landed in the log" check was satisfied by an old log, and
the teeth could not fire at all.

**The four teeth, each for its own reason:** the sinkhole switched
off (the check fails because the sinkhole is **dead**); the log never
read (the check fails on the **unlogged query**, sinkhole alive); the
PCAP switched off (the check fails because **no pcap** was written);
the pcap's linktype check broken (the check fails because the pcap
holds **no DNS**). Each mutation runs in a fresh interpreter over a
mutated COPY, with the whole package copied into the scratch directory
so a snippet cannot die with `ModuleNotFoundError` -- a tooth that
fires for the wrong reason is worse than no tooth.

**Two windows, one host.** The first full-suite run after the intake
worked failed all four items -- `Conflict. The container name
"/g4fn-intake-g4fnintake" is already in use` -- because another
window ran the same module at the same time and both derived the same
container, network and work-directory names from the constant task id.
A fixture name must be unique per **RUN**, not per **task**: the
container, the network and the work directory now carry the **pid** as
a run id, and the leftover check is scoped to that run id.

```
$ python3 tests/run.py -k g4.fakenet
RESULT  4/4 passed   0 failed   0 skipped   (499.8s)

$ python3 work/gap_tracker.py list        # outside the suite
G4-fakenet-ng-dns-sinkhole-pcap    G4     1     CLOSED
...
134 gaps, 43 open, 91 closed-and-verified
```

The gap is closed because the tracker re-ran the evidence test it
names and saw it PASS; the tracker printed **no FAILING block**, so no
gap with a failing evidence test was reported as closed.

---

### 1.12 A scanner that refused to look is not a count (2026-12-11)

The full-suite regression after the FakeNet-NG intake failed on
`g4.dvwa.flow.records.detection.counts` with *"the authenticated scan
found NOTHING (0) against a deliberately vulnerable target"* -- and
the item **passed in isolation**.  The shape of a race, but not a
race: it was a defect in the scanner's receipt.

**MEASURED.** The peer had stopped answering. nuclei said so, on
**stderr**:

```
[INF] Skipped 172.27.0.3:80 from target list as found unresponsive
      permanently: cause="port closed or filtered" address=172.27.0.3:80
```

and then **exited 0 with no findings**. The platform ran nuclei with
`-silent`, which discards exactly those `[INF]` lines, so the receipt
was `ran=True, rc=0, count=0, raw=''` -- **a zero from a scanner that
never looked**, indistinguishable from a clean scan of a safe target.
The liveness probe before the scan could not catch it: the peer
answered the probe and was dead by the time the scanner reached it.
And `run_nuclei` recorded `rc` but nothing ever read it.

**The fix, in two parts.** The scanner runs **without `-silent`**, so
its own refusal survives (the findings still go to stdout, and the
parser only accepts the four-field finding line, so the extra `[INF]`
lines cannot be mistaken for findings). And **only a refusal of the
target's own `host:port` counts** -- the first version treated every
refusal line as a refusal of the target, and the very next run failed
against a *live, healthy* DVWA with *"the scanner REFUSED the target
172.27.0.3:4040"*: those were two ports a *template* had discovered
and that were not open, which is a scanner doing its job. A refusal of
another port is not a refusal of the target.

A refused scan is now `ran: False` with the refusal as its reason, and
the flow's reason says *"the scanner REFUSED the target: ... the zero
it produced is the scanner not looking, not a count"*. A fifth tooth
was added to `g4.dvwa.flow.checks.have.teeth`: ignore the refusal,
and the check must then fail because a refused scan was reported as a
count of zero.

**The rule.** A scanner's exit code is not its verdict, and its silence
is not its result. A tool that declines to do the work says so -- but
only if you let it speak, and only if you listen for the right thing.

### 1.13 The measured state (2026-12-11, end of this pass)

```
$ python3 tests/run.py
RESULT  363/363 passed   0 failed   0 skipped   (2567.7s)

$ python3 work/gap_tracker.py list     # outside the suite
134 gaps, 37 open, 97 closed-and-verified
```

The tracker printed **no FAILING block**: no gap whose evidence test
failed was reported as closed. The three gaps this window closed are
closed by the tracker's rule -- the named test exists and currently
passes:

| gap | named evidence test |
|---|---|
| `G4-scanner-session-bootstrap-csrf-token-handling` | `g4.scanner.session.bootstrap.dead.session.fails.loudly` |
| `G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` | `g4.dvwa.flow.records.detection.counts` |
| `G4-fakenet-ng-dns-sinkhole-pcap` | `g4.fakenet.intake.sinkhole.logs.every.query` |

**The host OOM-killed two suite runs.** MEASURED: two full-suite runs
were terminated mid-flight by the **kernel OOM killer** at load 100+
with other windows' `node` processes at 1 GB RSS each and swap
exhausted. The runs died at item 16 and item 32 -- not at any of this
window's items -- and the log simply stopped. That is infrastructure,
not a verdict, and it is recorded so a truncated run is not read as a
passing one. The suite that counted is the one that reached `RESULT`.

### 1.14 Three network modes, and the PCAP that survives all of them (2026-12-12)

`G4-network-three-modes-drop-fakenet-live` -- *"Three network modes for
detonation: drop / fake-net / controlled live, PCAP kept in all modes"* --
was blocked on *"FakeNet-NG/INetSim must be present in the detonation VM"*.
FakeNet-NG 3.5 now runs on this host, so the block is gone and the gap was
closed on its own evidence:

```
$ python3 work/gap_tracker.py close \
    --id G4-network-three-modes-drop-fakenet-live \
    --test g4.network.modes.pcap.is.kept.in.every.mode
closed G4-network-three-modes-drop-fakenet-live via
  g4.network.modes.pcap.is.kept.in.every.mode (the test PASSES)
```

The three modes differ by exactly ONE thing -- what happens to the sample's
DNS query -- so their receipts are comparable:

| mode | the target | what must be true |
|---|---|---|
| `drop` | the peer | the target does **NOT** answer, and the drop rule's own counters prove packets were dropped |
| `fake-net` | the FakeNet-NG container | the sinkhole answers |
| `controlled-live` | the named target | the target answers |

**Where the drop is applied decides whether the capture exists at all.**
MEASURED: an `iptables -A OUTPUT -j DROP` and a `tc qdisc ... netem loss
100%` both drop the packet **before** tcpdump's tap point, so the packet is
**not** in the capture. A receiver-side `INPUT` drop happens **after** the
receiver's ingress tap, so the packet **is** captured and then dropped. A
drop mode whose packets vanish from the capture is indistinguishable from a
sample that never tried. So the drop goes on the receiver's INPUT chain,
the capture container shares the **receiver's** namespace in drop mode and
the **sample's** namespace in the other two, and it has its own filesystem
so the sample can neither read nor forge the capture.

**The drop is proven by the rule's own counters.** "The target did not
answer" is also what a dead peer looks like, so the DROP rule's
`iptables -L INPUT -n -v -x` counters must be > 0: a rule that is
installed but never matched dropped nothing.

Two further measured facts about the pcap: its link type on this host is
**276 (LINUX_SLL2)**, not 1 or 12, so a parser that reads only EN10MB and
DLT_RAW reads the capture as EMPTY; and a DNS name is carried as
**length-prefixed labels**, not as the dotted string, so the capture is
searched for both forms.

**A missing operand in a `docker run` argv does not fail loudly -- it
silently runs a different program.** The fake-net mode was unrunnable for an
hour because the sinkhole's argv had no image between the volume and the
command, so docker ran the `bash` image: the container started, never ran
FakeNet-NG, had no address on the network (`invalid IP`), and answered
nothing. The first diagnosis -- that FakeNet-NG's diverter takes the
container's address away unless it is first on the network -- was **wrong**,
an artefact of the broken argv, and the reorder it prompted was reverted. A
measurement that reproduces under a broken setup is not a measurement of the
thing being explained.

`tests/cases/g4_network_modes.py` has six items and FOUR teeth: the drop
counters read zero (fail on the counters, with the target silent); the
capture writes no file (fail on the missing capture); the query search is
broken (fail on the missing query, with the capture present); the sinkhole
is started with the wrong image (fail on the sinkhole not answering).

### 1.15 The measured state (2026-12-12, after the three-modes gap)

```
$ python3 tests/run.py
RESULT  397/405 passed   2 failed   6 skipped   (2824.7s)

$ python3 work/gap_tracker.py list     # outside the suite
134 gaps, 32 open, 102 closed-and-verified
```

The tracker's **FAILING block is empty**: no gap whose evidence test
failed is reported as closed.

The two full-suite failures are
**`hexapi.registry.g6.cpu.cracking.is.dispatched`** and
**`hexapi.registry.g6.cpu.cracking.control`**, both in
`tests/cases/hex_api_registry_g6.py` -- **another window's file** (every
artefact in it carries the `w12r5` prefix, and the file was being edited
at 08:05 on 2026-12-12). The failure is `POST /api/jobs -> 404 {"ok":
false, "error": "no such case: w12r5-nonexistent"}` -- the live API
answered with a case the test did not create. Window 10/12's
workbench/API files are explicitly **out of this window's scope**, so
they are recorded here and left alone.

All SIX items of `g4.network.modes` PASS in the full suite, and the
tracker reports **no FAILING block**.

The four gaps this window closed are all CLOSED by the tracker's rule --
the named test exists and currently passes:

| gap | named evidence test |
|---|---|
| `G4-scanner-session-bootstrap-csrf-token-handling` | `g4.scanner.session.bootstrap.dead.session.fails.loudly` |
| `G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` | `g4.dvwa.flow.records.detection.counts` |
| `G4-fakenet-ng-dns-sinkhole-pcap` | `g4.fakenet.intake.sinkhole.logs.every.query` |
| `G4-network-three-modes-drop-fakenet-live` | `g4.network.modes.pcap.is.kept.in.every.mode` |

An earlier run of the same day failed **`kali.john.crack`**, and it was
**environmental**, not a gap of this window's:

* The wrapper calls john with `--format=Raw-MD5` -- the format the
  **Kali** evidence (`1.9.0-jumbo-1+bleeding`) verified.
* This host now carries **Ubuntu's `john 1.9.0-3build1`** core package
  (dpkg: installed 2026-12-12 00:15), which ships **no jumbo formats**
  at all: `raw-md5`, `md5`, `dynamic`, `sha512crypt`, `nt` and
  `netntlm` are all *"Unknown ciphertext format name requested"*.
* MEASURED: it reproduces in isolation and with the raw binary, so it
  is the **tool**, not the harness. **No gap names this test**, so no
  gap's closure depends on it.

**A latent bug in a Dec-4 item, exposed by another window's data.**
`v13.sample.library.auth` returned `(not bad and d.get("samples"))` --
and `d.get("samples")` is the **LIST** of entries, so the verdict was a
list, not a bool. It was harmless while the library was EMPTY (an empty
list is falsy, so the item failed for the wrong reason) and became a
real failure when another window added entries and the harness was
tightened to reject a verdict that is neither a skip nor a
`(bool, str)` pair. Fixed to `bool(samples)`; the check itself is
unchanged. A grep over `tests/cases/` found it was the only instance.

**Two diagnostics that were wrong, and why that matters.** Both
"the FakeNet-NG diverter takes the container's address away on a
routable network" and "the sinkhole must be the first container on the
network" fit the evidence available and both were acted on (the network
was made `--internal`, the sandbox order was changed) before the real
defect -- **a missing image operand in a `docker run` argv** -- was
found. **A measurement that reproduces under a broken setup is not a
measurement of the thing being explained.** The `--internal` network
stayed, because the lab's own rule (the sample reaches the peers and
nothing else) requires it; the reorder was reverted.

### 1.16 The disposable rule has three parts, not two (2026-12-12)

The lab's rule reads *"0 leftover containers, 0 leftover networks"*.
The three-modes module added a **third** kind of leftover, and two of
the three were invisible in the first implementation:

**A run id that is per-PROCESS is not unique per RUN.** The run id was
`r<pid>`, so every sandbox built inside the regression suite -- which
runs every item in ONE process -- reused the SAME container and network
names. That made the disposable rule *unverifiable*: a leftover from
the PREVIOUS item was indistinguishable from a leftover of this one.
The run id is now `r<pid>-<seq>`, with a per-process counter.

**`docker network rm` is ASYNCHRONOUS.** It returns while the network
is still in the *"removing"* state, so a leftover check that ran right
after the teardown saw the PREVIOUS run's network still terminating
and reported it as this run's leftover -- the disposable rule was
failing for a reason that had nothing to do with the disposal. The
teardown now WAITS for the containers and the network to be gone.

**A work directory nobody ever removes is a slow leak of the same
kind.** Every run left one behind: 161 of them accumulated in one
session (32 MB of pcap and logs), and the container/network count said
*"0"* the whole time. The reaper removes THIS task's directories whose
owning run is DEAD -- its pid is gone, or it is an EARLIER sandbox in
this same process (the sequence number distinguishes those, because the
pid check cannot see them). MEASURED: the pid check alone left 19
directories behind after a suite run; the sequence check leaves 2,
which are the current run's own.

The general rule: **a disposable rule that counts only the artefacts it
thought of is not a disposable rule.** Containers and networks were
counted; the work directories were not, and they were the leak that
actually accumulated.

### 1.17 The read-only LinPEAS enumeration of the sandbox (2026-12-12)

`G4-linpeas-manual-enumeration-sandbox-self` is **CLOSED**, closed by
`g4.linpeas.enumeration.ran.and.covered.the.named.checks`.

linpeas-ng (release asset `linpeas.sh`, digest pinned to `ae49c756…`)
runs inside a disposable container with `--network none --cap-drop ALL
--security-opt no-new-privileges`, and neither the network scan (`-t`)
nor the online vuln checks (`-V`) is passed.  All five named checks
are covered -- `suid`, `sudo`, `cron`, `capabilities`,
`container_escape` -- and **332 red and 14 yellow findings** are
recorded with their section.

Three things were measured that changed the design:

* **linpeas-ng marks severity in the ANSI COLOUR, not in a word.** The
  first parser looked for a `"RED:"` marker and found none, and
  reported *"0 red and 0 yellow findings"* about an enumeration that
  had found dozens. The `-N` flag strips the colour, so the run keeps
  it and the severity is read from the escape sequence.
* **The section headers are box-drawing banners, and one banner
  shape is a DATA ROW.** The shapes are `════╣ Title ╠════`,
  `╔════╣ Title` and `═╣ Key .... value` -- the third contains the
  same `╣` marker as the headers, so a parser that matches on `╣`
  files every data row as a header.
* **The facts must come from the machine the enumeration describes.**
  The platform's own read-only triage re-derives a finding's verdict
  by `stat`-ing the path on the HOST, but the enumeration describes a
  CONTAINER: a host `stat` would refute a real finding (the
  container's `/usr/bin/su` is set-uid there and not here) or confirm
  a false one. `verify()` now consults the collected facts first. 116
  findings were triaged against the container's own facts: 8
  REPRODUCED, 10 FALSIFIED, 99 CANDIDATE.

Evidence: `work/g4_runs/linpeas-g4linpeas-<run>/(linpeas.raw.txt,
linpeas.report.json)`. 6/6 items pass, 4 teeth fired.

### 1.18 nmap and masscan against this window's OWN lab (2026-12-12)

`G4-nmap-masscan-own-lab-network-scan` is **CLOSED**, closed by
`g4.labscan.nmap.and.masscan.found.the.lab.ports`.

The lab is a network this tool creates for the run (`--internal`, a
/16), holding two peers: the DVWA container and a **Samba DC**.  No
samba image is pullable from this host (`samba:latest`,
`itsthenetwork/samba:latest` and `bernatdt/samba:latest` all fail with
*"pull access denied"*), so the DC is BUILT from `ubuntu:24.04` with
`samba`, `samba-dsdb-modules` and `winbind` -- and the scanner image
is built the same way with `nmap` and `masscan`.

**"Own lab only" is a property of the RUN.** The targets are not
written down by the caller: they are the lab's peers, read back out
of `docker network inspect`, so a target the lab did not create
cannot be in the list. Every address is then checked to be inside the
lab network's own subnet, and the scanner container is verified to be
attached to that network and to no other.

| peer | nmap | masscan |
|---|---|---|
| DVWA `172.31.0.2` | 80/tcp `http Apache httpd 2.4.25` | 80/tcp open |
| Samba DC `172.31.7.10` | 53 `domain`, 88 `kerberos-sec`, 135 `msrpc Microsoft Windows RPC`, 139/445 `netbios-ssn Samba smbd 4.6.2`, 389/636/3268/3269 `ldap`, 464 `kpasswd5` | the same eleven ports, open |

Four scanner defects were measured, and one of them changed the
DESIGN:

* **A path that exists on the host is not a path the scanner can write
  to.** The first version passed a host path to `-oX`; the scanners
  run in a container, so they wrote to a path that did not exist in
  their own filesystem and masscan hung until the timeout.
* **masscan resolves its router by ARP and does not finish** without
  `--router-ip`: it prints *"resolving router 0.0.0.0 with ARP"* and
  then sits there with no result at all.
* **A field index that names a protocol is not an interface.** `ip -o
  -4 route show` prints `... dev eth0 proto kernel ...`, so the
  interface is the THIRD field; taking the fifth yielded `kernel` and
  masscan failed with *"if(kernel): activate:-5: No such device
  exists"*.
* **masscan writes ONE `<host>` element per PORT**, with the address
  in a child `<address>` element -- a parser that reads `host.get("ip")`
  records every port with no address at all.

**A scanner's "closed" is a claim about a service, and a claim made
before the service exists is not a measurement.** The first scan ran
nmap as soon as the DC printed `DC_READY`, and nmap reported 389, 636,
3268 and 3269 as **closed** -- while masscan, a minute later, found
all four **open**. The samba daemons bind their ports a moment after
`DC_READY`, so the scan now WAITS for the DC's ports to be listening,
checked from inside the DC. After the wait, nmap and masscan AGREE.

The DC's samba state lives in a named volume, so the three-minute
provision happens once per task rather than once per regression item.
Evidence: `work/g4_runs/scan-w11scan/(nmap.xml, masscan.xml,
report.json)`. 6/6 items pass, 3 teeth fired, 0 containers and 0
networks left behind.

**A pool that only works while nothing else is running is a race, not a
pool.** The lab network's subnet was HARD-CODED to `172.31.0.0/16`,
and the full-suite run exposed it: the gap tracker's evidence test and
the suite ran the SAME test at the same time, and the second lab died
with *"invalid pool request: Pool overlaps with other one on this
address space"*. The pool is now CHOSEN from a list of candidates,
skipping any docker already holds, with the create RETRIED over the
list because the choice is a snapshot and another lab can take the pool
between the choice and the create. The DC's address is part of that
choice, not derived from the subnet: the address is baked into the
provisioned samba database (the provision's `--host-ip`), so the
CACHED VOLUME is named after the address too -- a volume provisioned
for `172.31.7.10` must not be reused for a DC at `172.30.7.10`.
Fourth tooth added: reducing the pool list to one entry is now
detected.

### 1.19 The identity matrix, before the endpoint is blamed (2026-12-13)

`G4-web-identity-matrix-authz` is **CLOSED**, closed by
`g4.identity.matrix.measures.every.cell`.

The gap asked for one artefact: *"endpoints x identities (anon, owner
A, stranger B, admin), expected vs actual per cell, run to
completion."*  Its blocker was "needs 4 test accounts with isolated
objects pre-built in the range" -- and both halves turned out to be
satisfiable without anything new.

**THE ACCOUNTS ARE ALREADY THERE.**  The DVWA image seeds its own
`users` table with five rows (`dvwa/includes/DBMS/MySQL.php:52`):
`admin/password`, `gordonb/abc123`, `1337/charley`, `pablo/letmein`,
`smithy/password`.  The four identities the gap names map onto three
of them plus the anonymous one.

**THE ISOLATED OBJECTS ARE BUILT THROUGH THE TARGET'S OWN API.**  An
authorisation matrix over identities is only meaningful if there is an
object with an owner, so `tools/g4/identity_matrix.py` builds two, as
owner_a, using the target's own forms: a guestbook entry and an
uploaded file.  No database access, and the objects are exactly the
kind the target's own users create.

**A CELL CARRIES THREE THINGS, NOT ONE.**  The expected verdict
(stated in data, from the policy, BEFORE the request), the actual
verdict (measured from the response), and the delta.  The expected
column is INDEPENDENT of the measurement -- otherwise the matrix is a
rubber stamp -- and the receipt names the policy's source, because a
finding asserted against a policy nobody can read is not a finding.

**"RUN TO COMPLETION" IS A REAL CONSTRAINT.**  Every cell gets a
verdict; a cell that could not be measured is `not-measured`, never a
silent skip and never a pass.

**Measured against the real peer, 2026-12-13** -- 10 endpoints x 4
identities = 40 cells, 36 passes and **4 findings**:

| endpoint | identity | expected | actual | what it is |
|---|---|---|---|---|
| `uploaded_file` | anon | hidden | visible | the upload directory is served STATICALLY: a file owner_a uploads is readable by anybody who knows the name, including the anonymous identity |
| `uploaded_file` | stranger | hidden | visible | the same, for a legitimate user who owns nothing |
| `guestbook_entry_destroy` | stranger | intact | destroyed | the guestbook's `btnClear` truncates the WHOLE table, so a stranger's clear destroys owner_a's entry |
| `uploaded_file_overwrite` | stranger | intact | overwritten | the upload form takes the file name from the client, so a stranger uploading the same name silently takes the owner's file over |

**Every one of the four findings is a cross-IDENTITY cell.**  A
one-user authorisation test -- log in, try the endpoints, log out --
sees NONE of them.  That is the argument for the matrix, and it is
now a measurement rather than a claim.

Three defects the tool had while being built, all measured:

* **The matrix's own destructive action changed what it measured.**
  The destructive cells destroy the owner's objects, so the runner
  does every READ cell first, while the objects are intact, and then
  every destructive cell, each one REBUILDING the object it is about
  to destroy.
* **A destructive action cannot be attributed without a pre-state.**
  With the pre-state check, the owner's own destructive cell destroys
  the object and the stranger's cell then finds it already gone, so
  the pre-state rule declines to attribute the destruction to the
  stranger -- and the finding disappears.  That is the rule working,
  and it is why the rebuild has to happen.
* **A missing page is not a grant.**  The first classifier called
  everything that was not a login redirect "served", so a 404 for the
  anonymous identity was reported as `actual=allow` -- the matrix
  said the anonymous identity was ALLOWED to read a page that does
  not exist.  The classifier now has four outcomes (`served`,
  `refused`, `not-served`, `unreachable`) and only `served` grants.
* **A shared policy is a policy nobody can reason about.**  The
  expectations were copied with `list()`, which shares the dicts
  inside, so a caller that adjusted one changed the MODULE's policy
  -- and the live item, running later in the same process, silently
  ran against the caller's policy and reported ZERO findings.  They
  are deep-copied now.

**The teeth run against a double; the LIVE item proves the double is
faithful.**  The teeth need many re-runs and a real peer takes ~40 s
to stand up under emulation on a loaded host, so `tests/cases/
_fake_dvwa.py` reproduces the four measured facts about the target.
The live item runs the SAME matrix against the real peer and asserts
the same four findings: 40 cells, 4 findings, identical.  A double
that is merely plausible is not evidence; a double the live run
contradicts is a bug.

Five teeth, each with a control that must not fire on the unmutated
source, and each with an observable no other guard covers: T1 the
login-redirect guard, T2 the "a non-2xx is not a grant" rule, T3 the
delta rule, T4 the rebuild, T5 the run to completion.  Measured: the
first version of T1, T3 and T4 did NOT fire, because they removed
guards that were REDUNDANT with one another or observed the wrong
thing.  A tooth that cannot fire is not a tooth.

Evidence: `work/g4_runs/identity-matrix/(matrix.json, matrix.txt)`.
7/7 items pass, 5 teeth fired.

---

### 1.20 The identity matrix's POLICY layer, and its calibration (2026-12-13)

`G4-identity-matrix-expected-column-must-be-an-indep` is **CLOSED**,
closed by
`g4.identity.matrix.policy.a.different.target.yields.exactly.the.differences`.

§1.19 closed the matrix itself with four measured findings against
DVWA.  But every one of those four is a finding only because of the
EXPECTED column -- the policy -- and the policy was a constant in the
matrix's own source, written for one target, and the matrix was only
ever run against that one target.  So the matrix could not tell two
situations apart: the target has an authorisation bug and the matrix
found it, or the expected column is a DESCRIPTION of what the target
does, so it agrees with the target by construction.  The second is
the worse failure, because it produces a receipt full of findings that
are not findings and nothing in the receipt says so.

**THE FIX IS A CALIBRATION WITH A PREDICTION.**  One matrix, one
policy, THREE targets that behave differently.  The findings must
follow the POLICY, not the target: a target that behaves as the
policy says yields ZERO findings, and a target that behaves
differently yields findings whose set is EXACTLY the cells where the
target and the policy disagree.  The second half is the load-bearing
part -- "the matrix found something" is weak, because a matrix that
flags every cell finds something.

**AND A THIRD HALF, WHICH IS WHAT MAKES IT A MEASUREMENT.**  The
matrix's measured verdicts must EQUAL the behaviour the target was
told to have.  If they do not, the calibration is measuring the
TARGET and not the policy.  So there are three halves -- FIDELITY,
SILENCE, EXACTNESS -- and the first keeps the other two honest.

**Measured 2026-12-13**, 40 cells each, every cell measured:

| profile | the target | the matrix's findings | verdict |
|---|---|---|---|
| `compliant` | behaves exactly as the policy says | **0** | CALIBRATED |
| `dvwa` | the real image's measured behaviour | **4** -- `uploaded_file/anon`, `uploaded_file/stranger`, `guestbook_entry_destroy/stranger`, `uploaded_file_overwrite/stranger` | CALIBRATED |
| `strict` | STRICTER than the policy | **3** -- `/instructions.php/anon`, `guestbook_entry/stranger`, `uploaded_file/admin` | CALIBRATED |

**THE STRICT PROFILE IS THE TOOTH OF THE WHOLE LINE.**  A matrix
whose expected column is a description of the target cannot produce
those three findings at all: it has nothing to compare with.  They
are all in the OTHER direction -- the target DENIES what the policy
ALLOWS -- and their existence is what proves the expected column is a
policy.  And the same calibration against the REAL sandboxed
`vulnerables/web-dvwa:latest` image: 40 cells, 4 findings, exactly
the `dvwa` profile's four, fidelity OK, verdict CALIBRATED.

**THE POLICY IS EXTERNAL NOW.**  `tools/g4/identity_matrix_policy.py`
carries the policy as a DOCUMENT -- endpoints with their allow-sets,
objects with their per-identity expectations, each with a "why" --
and builds the matrix from it.  The matrix module's own defaults are
untouched, and a changed policy changes the matrix.

Four defects measured while building it, each the same shape as a
lesson from earlier in this line:

* the calibration was **CIRCULAR**: it compared a re-implementation of
  the comparison with the comparison, so it could never fail;
* the teeth had their **POLARITY INVERTED**: they looked for the
  guard rather than for the defect, so the control fired on the
  unmutated source;
* **two guards on one decision**: the "flagged an agreeing cell"
  check and the "findings against a matching target" check fired
  together, so neither could be removed;
* a behaviour table keyed without an **ASPECT** cannot express a real
  difference -- the guestbook is a PAGE and a shared BOARD at the same
  URL -- and a conflict on one aspect must be REFUSED rather than
  silently resolved.

Five teeth, each with a control that must not fire on the unmutated
source, and each with an observable no other guard covers: T1 the
fidelity check, T2 the silence check, T3 the "missed a differing
cell" half of exactness, T4 the "flagged an agreeing cell" half, T5
the conflict refusal.  Measured: T1 did not fire at first, because the
scenario it built also tripped the exactness guard -- two guards on
one decision again, this time in the scenario rather than in the code.

Evidence: `work/g4_runs/identity-matrix-policy/(calibration.json,
calibration.txt, real-peer.json, real-peer.txt)`.
10/10 items pass, 5 teeth fired.

---

### 1.21 The `nuclei` templates were wiped from `/tmp`, and the old
unauthenticated zero came back through a new door (2026-12-13)

**This is not a gap closure; it is a gap-tracker measurement, and it
belongs here because it is about what a CLOSED gap rests on.**

`G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` is CLOSED, closed
by `g4.dvwa.flow.records.detection.counts`.  On 2026-12-13 the
tracker's `list` run -- which re-runs every evidence test -- flagged
that gap's evidence as FAILING.

**THE CAUSE WAS NOT IN THE CLOSING LINE.**  The `nuclei` binary and
its pinned templates tree had been WIPED from `/tmp` by something
outside that window.  The paths the tool reads
(`/tmp/nuclei_arm64/nuclei` and
`/tmp/nuclei-templates/nuclei-templates-8fbacc5a...`) were empty,
while the binary's ZIP and the template tree itself were still on
disk.

**AND THE TOOL DID NOT REFUSE -- IT REPORTED A ZERO.**  That is the
part worth reading twice.  The flow's own refusal-detection is
careful: it reads nuclei's own "Skipped ... as found unresponsive"
out of the scanner's output, because a scanner that refuses its
target looks exactly like a clean scan.  But nuclei did not REFUSE
the target here.  It ACCEPTED the target and then had nothing to
scan:

    [ERR] Could not find template '/tmp/nuclei-templates/nuclei-templates-8fbacc5a...':
           no templates found in path ...
    [FTL] Could not run nuclei: no templates provided for scan

So the count was 0 -- the OLD UNAUTHENTICATED ZERO, the very failure
the gap was closed for, arriving through a new door.  A refusal
detector that only knows one shape of refusal is not a refusal
detector.

**THE FIX WAS A RESTORE, NOT A DOWNLOAD** (no network, no new bytes
fetched): the binary came out of the ZIP already on disk, and the
template tree was copied into the pinned path.  The flow then found
**19 matches** -- `{'low': 1, 'info': 16, 'medium': 1, 'high': 1}` --
byte-identical to the count recorded in `work/g4_runs/
w11_dvwa_flow4.log` on 2026-12-12.  The item passes again.

**THE LESSON IS ABOUT WHAT A CLOSED GAP RESTS ON.**  A gap closed by
a test that depends on state OUTSIDE the repository -- a `/tmp`
binary, a pinned templates checkout -- is closed on a LEASE, not on a
fact.  The tracker's re-verification is the only thing in the
pipeline that would have noticed, and it did.  So: an evidence test
must be re-runnable on this host as it stands, and a tool whose
dependency has been wiped must produce a REFUSAL WITH A REASON, not
a silent zero.

**AND ONE MEASUREMENT WORTH KEEPING.**  `nuclei -t <dir>` where
`<dir>` is a tree of SYMLINKS to the template directories loads **0
templates** and says "no templates found in path", while the same tree
with REAL FILES loads 11701.  A symlinked template tree is not a
template tree.

---

### 1.22 The BEHAVIOUR-TRIGGERED DUMP, and the nuclei dependency off `/tmp` (2026-12-13)

`G4-behavior-triggered-dump-on-injection` is **CLOSED**, closed by
`g4.triggered.dump.captures.the.unpacked.payload`.

The platform already had a *timed* dump (`tools/g5_dump_rebuild.py`'s
`dump_process()`, which stops a process at its exec or after a settle
delay and reads its image).  A *triggered* dump is a dump at a moment
chosen by the SAMPLE'S OWN BEHAVIOUR -- the moment code is injected,
hollowed, substituted, or unpacked in memory.  The two are not
interchangeable, and the difference is measured rather than asserted.

`tools/g4/triggered_dump.py` takes THREE dumps of ONE run:

  before     -- the sample was spawned but not resumed: the BASELINE.
  triggered  -- taken AT the transition, by the agent, inside the hook.
  final      -- the CONTROL, a fixed delay later, over the RPC channel.

The sample (`work/samples/g4-tdump/unpacker.c`) is a real in-memory
unpacker: it decodes an XOR-obfuscated payload into an anonymous page,
makes the page EXECUTABLE (THE TRANSITION), holds, and then WIPES the
page.  The decoded payload is in the FILE nowhere.

MEASURED, in the sandbox:

    the trigger: FIRED
      api=mprotect addr=0xe463469cd000 prot=5 module=unpacker
    the before    dump: 30 range(s) read, module image 69632 byte(s)
             marker found at: nowhere
    the triggered dump: 32 range(s) read, module image 69632 byte(s)
             marker found at: [{'base': '0xe463469cd000', 'offset': 0}]
    the final     dump: 32 range(s) read, module image 69632 byte(s)
             marker found at: nowhere

The payload is absent before, present at the trigger, and absent again
after the wipe -- so a TIMED dump would have seen nothing in either
direction.  That is what makes the trigger load-bearing.

**FOUR DEFECTS THE TOOL HAD WHILE IT WAS BEING BUILT**, each measured:

  * `Memory.readByteArray` NO LONGER EXISTS in Frida 17 (it throws
    "TypeError: not a function" for EVERY range), so the dumps came
    back EMPTY while the receipt reported no error at all -- the
    classic trap.  The replacement is `ptr.readByteArray(size)`, and
    the read failures are now reported.
  * Frida's own `setTimeout` DID NOT FIRE for the long delay, so the
    control dump was silently missing.  The delay now runs from the
    Python side, over the RPC channel.
  * A MISSING `global` in the inner script's message handler made the
    control's timestamps stay at `0.0`, so the control was taken
    immediately -- long before the sample wiped its payload.
  * The module image was reassembled from every FILE-BACKED range of
    the process, folding the loader and libc into it (1,777,664 bytes
    where the module is 69,632).  It now uses only the ranges inside
    the module's own `[base, base+size)`.

**WHAT IS NOT CLAIMED.**  The trigger kinds implemented are `exec` (an
`mprotect` that makes a page executable) and `module-write` (a copy
into the module's own image).  Process HOLLOWING -- the sample's image
REPLACED by another -- is NOT implemented, and the tool says so.  And
each dump carries TWO artefacts: the module image (for the G5 rebuild)
AND the range set (for the unpacker, whose decoded payload lives in an
ANONYMOUS page that is part of no file image at all).  A dump of the
module image alone would MISS an unpacker.

**THE TEETH, THREE OF THEM.**  T1 breaks the trigger's PROT_EXEC bit
so the executable transition is never recognised; T2 removes the
"absent from the final dump" half, so a REAL scenario (the sample run
with "no-wipe", whose control still holds the payload) is accepted; T3
puts back the API that Frida 17 removed, so every range read fails and
the dumps come back empty.

**T1's AND T2's FIRST VERSIONS DID NOT FIRE, AND WHY.**  T1's first
mutation removed the PROT_EXEC test altogether -- but the sample's
FIRST `mprotect` IS the executable one, so the trigger still fired on
it.  A mutation that changes the source without changing the
behaviour proves nothing; the load-bearing bit is the CONSTANT, because
the sample makes TWO `mprotect` calls (prot=5 and prot=3) and only the
executable one is the transition.  T2's first mutation targeted the
CHECK in the test module -- but a tooth mutates the TOOL's copies, so
that mutation was never planted; the load-bearing check was therefore
MOVED INTO THE TOOL (`trigger_is_load_bearing`), where the tooth can
mutate it as a file.

**AND THE NUCLEI DEPENDENCY MOVED OFF `/tmp`.**  The evidence test for
`G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` depended on a
binary and a pinned templates checkout under `/tmp`, and something
outside this window deleted both overnight.  The test then failed in
the most dangerous way possible: nuclei accepted the target and had
nothing to scan, so it exited 0 with ZERO findings -- the old
unauthenticated zero arriving through a new door.  The binary and the
templates now live under `work/tools/nuclei/`, a durable path inside
the repository's own work area, and `tools/g4/vuln_flow.py` resolves
the durable path first.  RE-MEASURED after the move: the authenticated
scan finds **20 findings** --
`{'critical': 1, 'low': 1, 'info': 16, 'high': 1, 'medium': 1}` -- and
the item passes in 204 s.

### 1.23 The display-topology pre-check, before the app is blamed (2026-12-13)

`G4-display-topology-pre-check-before-blaming-the-ap` is **CLOSED**,
closed by `g4.displaytopology.the.precheck.measures.the.live.topology`.

P35 asked for it in one line: *"A G4 receipt that says 'the app
rendered black' without recording the display topology, the DEVMODE,
and the visual depth is incomplete."*  Two of round 4's three root
causes were **environment** -- no virtual desktop, and a stale
display-device registry cache -- and the third was a driver fallback.

`tools/g4/display_topology_precheck.py` produces that receipt.  It
**reads** the X server (`xdpyinfo`, `xrandr`) and the Wine prefix's
registry files (`user.reg`, `system.reg`); it starts no wine process
and writes nothing, because a pre-check that mutates the environment is
not a pre-check.  The receipt names the **source** of every resolution
it reports (P37), because the registry beats the X server and the two
can differ.

**Measured on this host, 2026-12-13:**

| fact | value | source |
|---|---|---|
| screen | 1280x900, root depth 24 | the X server at `:99` |
| visual depths | 24 and 32 | the X server |
| ARGB visual | **none** (the 32-bit visual has no alpha mask) | the X server |
| virtual desktop | `Default` at 1280x900 | `HKCU\Software\Wine\Explorer` |
| monitor work area | RECT(0, 0, 1280, 900) | `HKLM\...\Enum\DISPLAY` |
| authoritative resolution | **1280x900, from the registry** | the registry wins |

Verdict: **READY** -- the topology is coherent on this host, so a
later black capture here would be the application's own doing (or a
capture-pipeline fault), NOT the display topology.

The three causes round 4 documented are each DETECTED, and each has a
tooth with a control:

* **(a) no virtual desktop** -- `HKCU\Software\Wine\Explorer\Desktop`
  absent, so Wine creates none and clamps the window's edge to 65535;
* **(b) a stale registry cache** -- the registry's work area disagrees
  with the X server's size (reproduced live: a 1024x768 display at
  `:77` against the prefix's 1280x900);
* **(c) a 32-bit DEVMODE with no ARGB visual** -- the X11 driver falls
  back to the 24-bit visual.

Two defects the tool had while being built, both measured:

* **An undocumented registry blob read as a resolution is a number the
  platform cannot name.**  The first version read
  `{CA085853-...}\\0001` as a "cached mode" and reported the size
  **1012x0** -- a height of zero, which is not a mode.  Only the two
  DOCUMENTED sources (the work-area RECT and the "Current" DEVMODE)
  are interpreted now; the other blobs are recorded raw and left
  alone.
* **A registry file that is not a registry file looks like an absent
  key.**  Garbage in `user.reg` parses to an empty dict, which is
  indistinguishable from "the Explorer key is absent" -- so the tool
  reported cause (a) for a prefix it had not actually read.  The
  registry files are now checked for being registry files, and a
  prefix that is not readable is reported **UNVERIFIED**, not
  unconfigured.  A pre-check that could not look is not a pre-check
  that passed.

Evidence: `work/g4_runs/display-topology/(precheck.json,
precheck.txt)`.  6/6 items pass, 4 teeth fired, each with a control.


---

### 1.24 The TRIGGERED DUMP OF A MODULE SUBSTITUTION (2026-12-13)

`G4-a-triggered-dump-of-a-module-substitution-sample` is **CLOSED**,
closed by `g4.triggered.dump.of.a.module.substitution`.

The gap named TWO things: a **module substitution** (code written into
the module's OWN image) and a **module hollowing** (the image REPLACED
by another).  This section closes the SUBSTITUTION half, with
evidence.  The HOLLOWING half is recorded as its own gap
(`G4-a-triggered-dump-of-a-module-hollowing-sample-th`) rather than
claimed.

**THE SAMPLE.**  `work/samples/g4-tdump/substituter.c` substitutes into
its own `.text`: it takes a page-aligned slot, `mprotect`s that page
READ|WRITE|EXECUTE, copies the DECODED stub over the slot, flushes the
instruction cache, and CALLS the slot.  The stub is XOR-obfuscated in
the FILE, so the file's bytes and the runtime bytes at the same file
offset DIFFER -- which is the whole point.

**THREE FACTS MEASURED ON THIS HOST, EACH OF WHICH COST A RUN.**

  * The page must become **RWX, not RW**.  `mprotect(page,
    PROT_READ|PROT_WRITE)` on our own text page SUCCEEDS and the
    process then dies with `SIGSEGV {si_code=SEGV_ACCERR}` on the NEXT
    INSTRUCTION FETCH -- dropping EXECUTE makes the code we are
    standing in unexecutable.  It reads like a host limitation and it
    is not one.
  * The **instruction cache has to be flushed**.  With the bytes
    substituted and READ BACK from memory showing exactly the
    substituted bytes, the sample STILL ran the ORIGINAL code -- the
    CPU kept executing the instructions it had already fetched.  Only
    under gdb (which flushes on its own) did the new code run.  The
    transition is `mprotect(RWX) -> memcpy -> clear_cache`, and the
    substitution is only REAL once the cache is flushed.
  * The copy has to be a **REAL `memcpy` CALL**.  With a constant
    length, gcc expands `memcpy` of 16 bytes INLINE into one `stp`
    store, so there is no call at all -- the hook never fires and the
    tool reports "no trigger" for a substitution that really happened.

**THE DEFECT THE TOOL HAD, AND THE FIX.**  The `module-write` trigger
fired on `memcpy`'s **onEnter** -- BEFORE the copy had happened -- so
the dump at the trigger could not contain the substituted bytes.
MEASURED, before the fix:

    trigger fired: yes (api=memcpy, in_module=True)
    before    marker_hits: []
    triggered marker_hits: []     <-- the trigger captured NOTHING
    final     marker_hits: [...]  <-- the CLOCK captured it

The trigger now fires on `memcpy`'s **onLeave**, and there is a STRICT
`module-substitution` kind that fires only for a write into the
module's EXECUTABLE image.  MEASURED, with the sample's "data-only"
mode (the same marker written into `.data`):

    module-substitution, data-only   -> the trigger did NOT fire
    module-write,      data-only     -> the trigger DID fire

**WHY THERE IS NO "THE LATER DUMP HAS NO NEEDLE" HALF HERE.**  A
substitution PERSISTS -- the module keeps the substituted code until it
exits -- so a timed dump taken after it would also hold the needle, and
comparing the triggered dump with a later dump would say nothing about
whether the trigger did any work.  The comparison that means something
is against the FILE, the "before" state that is always there: the file
does NOT hold the substituted bytes (a plain file dump would have shown
the ORIGINAL code), the module image at the trigger DOES, and at the
substitution's own file offset the two differ.

**THE TEETH, THREE OF THEM.**  T1 puts the trigger back on the
onEnter path (the defect that was measured); T2 removes the strict
trigger's executable-range test, so it fires on a write into the
module's DATA; T3 removes the "the file on disk must not already hold
the needle" half, so a sample whose file carries the substituted bytes
in the clear would be accepted.

---

### 1.25 The TRIGGERED DUMP OF A MODULE HOLLOWING (2026-12-14)

`G4-a-triggered-dump-of-a-module-hollowing-sample-th` is **CLOSED**,
closed by `g4.triggered.dump.of.a.module.hollowing`.

**THE BLOCKER ON THE GAP ROW WAS WRONG, AND IT IS NOW CORRECTED.**  The
row said the hollowing needed "a sample that maps a second image OVER
the module's own mapping, which the sandbox's read-only /sample bind
does not allow".  MEASURED: `/sample` is a **WRITABLE** bind --
`tools/g4/sandbox.py` mounts it with `--bind`, not `--ro-bind` (the
read-only bind is on the EVIDENCE directory `/out` and on the
harness's trace view).  The gap was feasible all along; the row's
claim was false, and the row's `blocked_by` has been corrected in
place.

**WHAT A HOLLOWING IS.**  The module's own image REPLACED by another
image, at the same address.  The observable is the **BACKING**: the
module's ranges stop being served by the module's own file and are
served by a DIFFERENT file.  A SUBSTITUTION writes bytes into the
module's own mapping and leaves the backing unchanged -- the two are
told apart by the backing, not by the bytes.

**THE SAMPLE** (`work/samples/g4-tdump/hollower.c`) is self-contained
-- no external sample, no live target, no network -- and it hollows
ITSELF: it reads its own mappings, builds a SECOND image in a memfd,
and maps that image over each of its own mappings with MAP_FIXED.
MEASURED, after the hollowing, in the sample's own `/proc/self/maps`:

    c9581e5f0000-c9581e5f2000 r-xp 00000000 00:01 484852   /memfd:hollow (deleted)
    c9581e60f000-c9581e610000 r--p 0000f000 00:01 484852   /memfd:hollow (deleted)
    c9581e610000-c9581e612000 rw-p 00010000 00:01 484852   /memfd:hollow (deleted)

The module's own path is GONE from its mappings.

**FOUR FACTS MEASURED WHILE BUILDING IT.**

  * The second image must be built from the CURRENT MEMORY, not from
    the file.  MEASURED: mapping the file's bytes over the running
    image killed the process with `SIGSEGV {si_code=SEGV_MAPERR,
    si_addr=0xca0}` -- the file holds the PRE-relocation values, so
    the replacement REVERTED the PIE's relocations and the next PLT
    call jumped to a pre-relocation address.
  * The mappings must be taken from `/proc/self/maps`, not from the
    ELF's program headers.  MEASURED: a PIE's second LOAD segment has
    vaddr 0x1fca0 and file offset 0xfca0, so mapping by the headers
    puts every byte 0x10000 away from where the program expects it.
  * The MARKER must not be in the file.  MEASURED: stored in the clear
    in `.rodata`, the BEFORE dump already held it, so the hollowing
    could not be told from "the file always had it".  It is now
    XOR-obfuscated in the file.
  * `/proc/self/maps` names the executable by the path AS PASSED to
    `execve`, which may be RELATIVE, while `/proc/self/exe` gives the
    RESOLVED path -- so the mappings have to be found by INODE.

**THE DEFECT THE TOOL HAD.**  It had NO hollowing trigger at all:
MEASURED, before the fix, the trigger never fired and the marker was
only in the FINAL dump taken seconds later by the clock.  The new
`module-hollowing` kind hooks `mmap` and fires when the mapping lands
INSIDE the module's range and is backed by a file that is not the
module's own path.

**AND THE FIRST VERSION OF THAT TRIGGER WAS ALSO WRONG.**  It fired on
the FIRST of the sample's three `mmap`s -- before the data segment,
which holds the payload, had been replaced -- so the triggered dump
still missed the marker.  A hollowing replaces the image SEGMENT BY
SEGMENT, and the transition is the COMPLETE replacement.  The trigger
now fires when the module's own path no longer backs ANY of the
module's ranges, and the agent MEASURES that count rather than
asserting it.

**AND THE FIRST VERSION OF THE CHECK WAS ALSO WEAKER THAN ITS CLAIM.**
It compared the whole SET of backings between the before and the
triggered dump, which accepts a PARTIALLY replaced image.  The claim
is about the MODULE, so the check is now about the module's own path
specifically -- and the receipt carries each dump's BACKINGS, because
without them the hollowing cannot be checked from the receipt at all.

**THE TEETH, THREE OF THEM.**  T1 removes the completeness test, so
the trigger fires on the first replacement and misses the payload; T2
removes the in-range test, so the trigger fires on the loader's own
library mappings and the dump is taken at the wrong moment; T3 removes
the "the module's own path must not back the triggered dump's ranges"
half, so a receipt whose image was never replaced is ACCEPTED.

**T2's FIRST TWO TARGETS DID NOT FIRE, AND WHY.**  The first was the
agent's "the new backing is not the module's own path" guard and the
second was the "the mapping must land inside the module's range"
guard -- and neither fired, because the COMPLETENESS test already
subsumes them both: the trigger only fires once no range of the
module is backed by the module's own path, so neither guard can ever
be the thing that decides.  A mutation that changes the source without
changing the behaviour proves nothing.  The load-bearing bit was in
the CHECK: the half that says the BEFORE dump's ranges must be backed
by the module's own path, without which a receipt whose "before" state
is not the module at all would be accepted.

---

### 1.26 The CROSS-VALIDATION of Wapiti, Dalfox and Nuclei (2026-12-14)

`G4-vulhub-wapiti-dalfox-cross-validation` is **CLOSED**, closed by
`g4.cross.validation.runs.every.scanner`.

**THE VULHUB ENVIRONMENT CANNOT BE FETCHED HERE, AND THE GAP'S INTENT
CAN.**  MEASURED 2026-12-14: `docker pull vulhub/flask/ssti:1.0` fails
on this host with "pull access denied for vulhub/flask/ssti".  The
gap's INTENT -- three independent scanners against ONE target,
cross-validated -- is served instead by a target this repository
BUILDS ITSELF (`work/samples/g4-tdump/xval_target.py`), so the result
is reproducible from the repository rather than from an image nobody
can pull.  Neither wapiti nor dalfox is installed system-wide; both
are fetched into `work/tools/scanners/` by `work/fetch_scanners.sh`,
and MEASURED: Dalfox publishes a NATIVE `linux-aarch64` build, so no
Go toolchain is needed on this arm64 host.

**WHY "ALL THREE SCANNERS AGREE" IS WORTHLESS.**  MEASURED: against
one plain HTML reflection all three scanners reported the XSS and
agreed with each other -- and that agreement is NOT evidence that any
of them is right, because all three were reflecting the same markup
and any of them could have been wrong in the same way.  **AGREEMENT
BETWEEN TOOLS THAT SHARE A BLIND SPOT IS NOT CORROBORATION.**

So the target offers six REFLECTION CONTEXTS, and the ground truth is
known because the TARGET built the context.

| context | the payload lands in | can it execute? |
|---|---|---|
| `html` | an HTML body | **yes** |
| `attr` | a quoted attribute value | only an attribute breaker |
| `comment` | an HTML comment | only a comment breaker |
| `title` | `<title>` | **no** -- character data |
| `textarea` | `<textarea>` | **no** -- character data |
| `json` | an `application/json` body | **no** -- data, not markup |

**THE RESULT, WHICH IS WHAT MAKES THE GAP WORTH CLOSING.**  All three
scanners reported XSS on the `<title>` and `<textarea>` contexts,
where the finding is a **FALSE POSITIVE BY CONSTRUCTION** -- the three
agree, and the ground truth says they are all wrong.

And the two contexts where they also agree are NOT false positives:
MEASURED, Dalfox's `attr` payload was `" onmouseover=alert(1)`, which
DOES break out of a quoted attribute value, and its `comment` payload
was `-->`, which DOES break out of an HTML comment.  So the verdict is
NOT "does it look like markup" -- it is **"is the finding EXPLOITABLE
in the context it was found in"**, and the scanners' own exploitability
assertions are checked against the context.  A cross-validation that
called those true positives false would be crying wolf.

**THREE DEFECTS FOUND WHILE BUILDING IT.**

  * **Wapiti RESUMES from its scan-state database, so scanning the
    same URL twice returns ZERO findings the second time.**  MEASURED:
    the driver scanned the `html` context once for the scanner-level
    report and again in the context loop, and wapiti reported nothing
    the second time.  A scanner that was SKIPPED looks exactly like a
    scanner that found nothing.  The driver now scans each context
    ONCE and DERIVES the scanner-level report from it.
  * **The serial sweep took over 25 minutes** and was killed by the
    runner's background timeout.  The scans are independent, so they
    now run in threads; the whole sweep takes ~30 s.
  * **Nuclei's generic template probes `/?q=...&s=...&id=...`**, so a
    target that reads only one parameter name reflects NOTHING.
    MEASURED: nuclei then reported ZERO findings on EVERY context --
    including the `html` one, where the XSS is real.  **A scanner that
    was never given the payload reports nothing, and that is
    indistinguishable from a scanner that is blind.**

**THE TEETH, THREE OF THEM.**  T1 removes the "the scanner actually
ran" half; T2 removes the "the inert contexts are false positives"
half; T3 removes the "the finding is EXPLOITABLE in its context" half.
MEASURED: the teeth must not MASK one another -- the first version put
every defect in ONE report, and with a scanner that "did not run" in
it the verdict rejected the report for THAT reason, so removing the
inert-context half changed nothing the probe could see.  Each probe
now carries EXACTLY ONE defect.

### 1.27 The WINDOWS-SIDE dynamic analysis ON THIS HOST (2026-12-14)

`G4-windows-side-dynamic-analysis-on-this-host` is **CLOSED**, closed by
`g4.windows.side.runs.the.arm64.sample`.

**THE RECORDED BLOCKER WAS MEASURED FALSE.**  It said "no native arm64
Wine loader".  What was true on this host is narrower: the installed
`wine64` is the **AMD64** build -- `/usr/bin/wine64` execs
`/usr/lib/x86_64-linux-gnu/wine/wine`, which is an **x86-64** ELF
(`e_machine = 0x3e`) and cannot load ARM64 Windows code.  But the
**arm64 `wine64` package ships the loader and the server** -- two
aarch64 ELF binaries -- in **264 KB**; the arm64 PE library tree
(`/usr/lib/aarch64-linux-gnu/wine/aarch64-windows`, 747 DLLs, all
`machine 0xaa64`) and the unix drivers (incl. `winex11.so`) are
**already installed**; and **`Xvnc`** and **`xdotool`** are installed.
So a **native aarch64 loader IS obtainable on this host**.  The gap
row's `blocked_by` has been corrected in place with the measurement.

**THE RESULT.**  MEASURED 2026-12-14, end to end: the arm64 loader
(`0xb7`) boots a prefix whose `system32` holds **783** files; the
vendor's published ARM64 Notepad++ portable build (`machine 0xaa64`)
opens its target file; synthetic keystrokes type the marker; `ctrl+s`
saves; and **the marker is in the file ON DISK**:

```
DIVA is not the target here.
This file was opened by an ARM64 Notepad++ under native aarch64 Wine.
G4PROOF-ARM64-89371
```

**TWO FORMS OF EVIDENCE, AND THE FORM EACH ONE TAKES IS STATED.**  The
PRIMARY form is behavioural -- the marker on disk -- because it does not
depend on rendering at all.  The SECONDARY form is the screenshot, and
it is admitted only because it passes a **falsification check**: a
capture with fewer than 8 distinct colours is rejected.  That rule came
out of round 4, where a wrong XWD->PNG decoder turned a solid-black
framebuffer into a plausible-looking photograph.

**THE ROUND-4 BLACK-CLIENT-AREA DEFECT DOES NOT REPRODUCE.**  MEASURED:
the capture here has **4898 distinct colours** and 1,151,891 non-black
pixels, and the editor's text is legible in it.  The round-4 root
causes (a) no virtual desktop and (b) a stale display-device registry
cache are applied here by the same two registry fixes round 4 used.

**FOUR TEETH**, each mutating the tool's own logic, each probe carrying
**exactly ONE** defect so the teeth cannot mask one another: T1 "the
loader is a NATIVE aarch64 one", T2 "the marker was NOT in the file
BEFORE", T3 "the marker IS in the file AFTER", T4 "the screenshot is
not blank".  Each has a CONTROL against the unmutated source.

**THERE IS DELIBERATELY ONLY ONE FALSIFICATION THRESHOLD ON THE
CAPTURE, NOT TWO.**  A non-black-pixel count would be a second evidence
check on the same capture, and it would be SUBSUMED by the
distinct-colour count for every physically-possible capture.  **Two
evidence checks on one gap must not be nested, and a check that no
mutation can expose is not a check, it is a note.**

Tool: `tools/g4/windows_side.py`.  Tests: `tests/cases/g4_windows_side.py`
(3 items, 3/3 PASS).  Tracker: 136 CLOSED / 8 OPEN -> **137 CLOSED /
7 OPEN**; exactly one row changed.

**WHAT IS NOT CLOSED:** nothing else.  This is the WINDOWS side on THIS
host only.  The other seven OPEN rows keep their own blockers.

---

### 1.28 The CAPTURE READER HARDENED: a truncated file is not a blank screen (2026-12-14)

**Marker W11-NEXT-GAP-20261214-0250.**  This card closes **no gap**.  It
hardens the Windows-side line with the one narrow measured item the
marker names as the fallback -- the malformed / truncated capture input.

**NO OPEN ROW BECAME FEASIBLE.**  All seven were re-measured on this
host, one by one: the android emulator binary and the android-28 system
image are **GONE from disk** and `/dev/kvm` is absent (so the coldboot
row, the AES-plaintext row and the diva-behaviour row all fail on the
same missing dependency); Google publishes **NO linux-arm64 gophish
asset**; `kind` and `kubectl` are absent; the GOAD lab is stopped; and
the Huawei Tianyi gateway is a **live external unit that has never been
probed and must not be**.  **One part of the coldboot blocker was
measured FALSE** -- the host load is 1.52-3.15, not the recorded ~75 --
but the emulator dependency remains, so the row stays OPEN.

**THE DEFECTS, MEASURED, IN MY OWN LINE.**  The XWD reader had never
been fed a malformed file.  Four defects, all reproduced:

1. **A TRUNCATED FILE WAS ACCEPTED AS A CAPTURE.**  The reader asked for
   rows that were not there, got empty slices, and reported
   `distinct_colours: 1, non_black_pixels: 0` -- a **BLANK CAPTURE
   verdict for a file containing no pixels at all**.  A truncation and a
   genuinely blank screen were indistinguishable, so the falsification
   check could not tell them apart.
2. **An impossible header was accepted** (`byte_order = 7`,
   `bits_per_pixel = 0`).
3. **A header decided how much work the decoder did**: 100000x100000
   made the reader loop over 10^10 pixels -- a **HANG**.
4. **The colour table was allowed to point past EOF.**

**THE FIX.**  `read_xwd` now checks the header against the file and
raises a new `CaptureError` (a `ValueError` subclass, so existing
callers keep working) on: a file that cannot hold the 100-byte header;
a file over `MAX_CAPTURE_BYTES` (64 MB); `header_size < 100`; a byte
order or bits-per-pixel the format does not define; a zero-width or
zero-height pixmap; a colour table past EOF; a `bytes_per_line` that is
zero or too small to hold a row; and **pixel data that ends past EOF --
the truncation check**.  A new `read_capture(path)` returns the
statistics or **`None`**, and **`None` is not "blank"**: a blank capture
has statistics with one distinct colour, a file that is not a capture
has none at all.

**FIVE TEETH NOW.**  T5 removes "the pixel data must fit in the file"
and its probe carries a TRUNCATED capture.  **T5 did not fire on its
first attempt, and the fault was in the FIXTURE, not the tool**: the
probe used `bytes_per_line = 2880` for a 1280-wide 24-bpp row that
needs `3840`, so the **row-too-small check refused the file first and
MASKED the truncation check**.  Two evidence checks on one gap must not
be nested; the fixture was corrected to carry a valid row size, leaving
the truncation check as the only one that can refuse the file.  **All
five teeth then fire.**

**RED BEFORE, GREEN AFTER.**  The pre-fix reader is reconstructed by
removing the header checks, and the SAME probe runs against both trees:

```
PRE-FIX  : STATS={'width': 1280, 'height': 900, 'depth': 24, ...}
CURRENT  : STATS=None
VERDICT: RED-before / GREEN-after
```

The pre-fix reader reported a full **1280x900** capture for a file with
**no pixels in it**.

**COUNTS.**  `g4.windows.side` **4/4 PASS** (4 items, 5 teeth),
`g4.cross.validation` **4/4 PASS**, `g4.triggered.dump` **11/11 PASS**
-- **one final serial run over all three: 19/19 PASS, 0 failed, 0
skipped (585.1 s)**.  Targeted only (`--only` with exact item names); no
full suite.  **No tracker row changed.**

---
---

### 1.29 A CAPTURE THAT FAILED WAS REPORTED AS THE PREVIOUS RUN'S (2026-12-14)

**Marker W11-NEXT-GAP-20261214-0352.**  This card closes **no gap**.  It
hardens the same line with the next narrow measured item that was
untested -- **a capture that FAILED**.

**THE PICK.**  The ledger was re-read from disk: **146 rows, 139
CLOSED, 7 OPEN**.  Every OPEN row was re-measured and **none became
feasible**: the emulator binary and the android-28 system image are
**GONE from disk** and `/dev/kvm` is **ABSENT** (three rows); Google
publishes **NO linux-arm64 gophish asset**; `kind` and `kubectl` are
**ABSENT**; the **GOAD lab is stopped**; and the Huawei Tianyi gateway
is a **live external unit** that has never been probed and must not be.
So the brief's fallback is the pick.

**THE DEFECT, MEASURED, IN MY OWN LINE.**  `capture()` ran `xwd` and
then read whatever file happened to be at the output path -- it did not
look at `xwd`'s exit code, and it did not remove the file first.
`xwd` writes the output file ITSELF, so when it fails it writes
NOTHING and the **PREVIOUS run's capture survives on disk**.

> **MEASURED:** a capture against a dead display reported **4096
> distinct colours** -- the stale file's -- while `xwd` had exited 1.
> The receipt would have said `captured: True` and carried the
> previous run's pixels.

The same shape as the round-4 retraction: a plausible-looking receipt
manufactured out of an artefact that was not evidence.

**THE FIX.**  `capture()` binds the capture to the run that produced
it, by **two guards that catch DIFFERENT defects** (they must not be
nested, or one of them is a note):

1. the **stale file is REMOVED** before `xwd` runs;
2. **`xwd`'s EXIT CODE is honoured** -- a capture tool that exits
   non-zero is a failed capture even if it left a file behind, because
   a partial write is not a completed capture.

**THE TEETH ARE TWO, NOT ONE.**  **T6 did not fire on its first
attempt**, and the fault was in the FIXTURE: removing the exit-code
guard still had the stale-file guard refuse the capture, so the two
**MASKED one another** and the probe could not tell which was
load-bearing.  **Two evidence checks on one gap must not be nested.**
Each guard was given its own observable:

| tooth | the half removed | the observable | the defect |
|---|---|---|---|
| T6 | "the stale file is removed" | the FILE ON DISK | `xwd` fails and writes nothing, so the file is the previous run's |
| T7 | "xwd's exit code is honoured" | the RECEIPT | a FAKE `xwd` that writes a valid capture and THEN exits 1 |

**All seven teeth fire.**

**TWO SILENT PROBE FAULTS, RECORDED.**  The T7 probe was wrong twice,
for reasons that had nothing to do with the defect: **v1** spliced the
fake `xwd` in with nested triple-quoted strings, so the `"\n"` became a
REAL newline and the snippet did not parse (*"unterminated string
literal"*) -- **a probe that does not parse fails for a reason that is
not the defect**; **v2** wrote it with `repr()` of a raw string, so the
shebang was not on its own line, the OS refused it (*"Exec format
error"*), and the probe then **HUNG for 90 s** -- **a probe that hangs
is not a fixture**.  The fake is now a **list of lines**.

**RED BEFORE, GREEN AFTER.**

```
PRE-FIX  : STATS={'width': 64, 'height': 64, ..., 'distinct_colours': 4096, ...}
CURRENT  : STATS=None | FILE_STILL_THERE=False
VERDICT: RED-before / GREEN-after
```

**COUNTS.**  `g4.windows.side` **5/5 PASS** (5 items, 7 teeth),
`g4.cross.validation` **4/4 PASS**, `g4.triggered.dump` **11/11 PASS**
-- **one final serial run over all three: 20/20 PASS, 0 failed, 0
skipped (578.7 s)**.  Targeted only; no full suite.  **No tracker row
changed.**

---

### 1.30 A MALFORMED RECEIPT CRASHED THE JUDGE, OR WAS READ AS A SUCCESS (2026-12-14)

The receipt IS the sidecar: `tools/g4/windows_side.py` writes it and then
reads it back, so it is UNTRUSTED INPUT.  It had never been given a
malformed value.

**MEASURED, on the judge as it stood:**

```
shot is a list       -> RAISED AttributeError: 'list' object has no attribute 'get'
distinct_colours is None     -> RAISED TypeError: '<' not supported between 'NoneType' and 'int'
distinct_colours is True     -> RAISED TypeError: '<' not supported between 'bool' and 'int'

captured is "no"     -> ok=True problems=0     <-- a receipt saying the capture FAILED was ACCEPTED
launched is "false"  -> ok=True problems=0     <-- a receipt saying the sample did NOT run was ACCEPTED
marker_after "false" -> ok=True problems=0     <-- a receipt saying the marker was NOT typed was ACCEPTED
```

TWO defects of very different kinds.  The judge **CRASHES** on a section
that is not a dict.  And it returns the **WRONG ANSWER** on a truthy
non-bool flag, because a non-empty string is TRUTHY -- so a receipt saying
the capture FAILED was read as one saying it SUCCEEDED, for every
behavioural claim the receipt makes.  The second does not crash, so it is
SILENT: exactly the class a malformed-artifact test exists to find.

**THE FIX.**  Three guards, each catching a DIFFERENT defect, so each can
have its own tooth: `_sanitise_sections` (a non-dict section becomes `{}`),
`_sanitise_flags` (a present-but-not-`bool` flag becomes `False`),
`_sanitise_counts` (a non-`int` colour count becomes `0`).  Each malformed
part is REPORTED, so the verdict is a REJECTION WITH A REASON.  The judge
works on a COPY -- `main()` prints the receipt it was given.

Two details: a **bool is excluded from the count check explicitly** (`True`
IS an `int` in Python, so `True < 8` is a comparison, not a crash); and a
field that is **ABSENT is left alone** (absence is already handled by the
checks that read it -- only a field that is PRESENT AND WRONG is
neutralised).

**THE TEETH.**  Three new probes, **ten in total** for `g4.windows.side`.
`_PROBE_BAD_SECTION` and `_PROBE_BAD_COUNT` observe *the verdict exists at
all* (a crash is not a verdict) but carry DIFFERENT defects and remove
DIFFERENT guards; `_PROBE_BAD_FLAG` observes *was the receipt ACCEPTED*,
because an observable that cannot distinguish a rejection from a false
acceptance would have let T8 mask T9.

**RED BEFORE, GREEN AFTER.**  The pre-fix judge is RECONSTRUCTED by
removing each guard on its own:

```
=== PRE-FIX (the flag guard removed) ===
captured is 'no'             ok=True  problems=0   <-- ACCEPTED
launched is 'false'          ok=True  problems=0   <-- ACCEPTED
marker_after is 'false'      ok=True  problems=0   <-- ACCEPTED

=== PRE-FIX (the section guard removed) ===
shot is a list               CRASHED TypeError: object is not iterable

=== PRE-FIX (the count guard removed) ===
distinct_colours is None     CRASHED TypeError: '<' not supported between 'NoneType' and 'int'

=== CURRENT (all three guards present) ===
every malformed case -> ok=False, and the problems NAME the offending field
```

**COUNTS.**  `g4.windows.side` **6/6 PASS** (6 items, 10 teeth),
`g4.cross.validation` **4/4 PASS**, `g4.triggered.dump` **11/11 PASS**.
Targeted only; no full suite.  **No tracker row changed: this card closes
no gap.**

---

### 1.31 THE JUDGE BELIEVED THE RECEIPT'S OWN ARCHITECTURE CLAIMS (2026-12-14)

The gap asks for the Windows-side analysis to run under a **native**
aarch64 Wine loader, on an **ARM64** PE.  Those two claims are what the
whole gap rests on -- and the judge was reading them straight out of the
receipt and BELIEVING them.

**MEASURED, on the judge as it stood.**  `verdict()` judged the loader by
`host.loader_arch` and the sample by `sample.machine` -- two STRINGS.
`host["loader"]` and `sample["path"]` were never read: the receipt names
both files, and the judge never opened either.

```
a receipt claiming loader_arch=aarch64 while NAMING an x86-64 ELF
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
a receipt claiming machine=0xaa64 while NAMING an x86-64 PE
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
```

Not merely unchecked -- `ok=True` with an EMPTY problem list, which is
the most confident possible wrong answer.

**WHY THIS ONE IS WORSE THAN A MALFORMED RECEIPT.**  The card before this
one fixed a malformed receipt: a section that was not a dict (a crash)
and a truthy non-bool flag (a wrong answer).  Both were defects on input
that was **nonsense**.  This one produces a wrong answer on input that
**looks perfectly well-formed** -- every field in the right shape, with
the right values, and the right values are **LIES**.  A check that
exercises only the SHAPE of an artefact cannot find it; only a check that
compares the artefact against the FILE it names can.

**THE FIX.**  Two helpers, one per claim: `_check_loader_claim`
re-derives the loader's architecture from the ELF header of the file the
receipt names, and `_check_sample_claim` re-derives the sample's machine
from the PE header of the file the receipt names.  Three rules, each
deliberate -- the claim is re-derived only when the receipt NAMES a file
(a receipt that names none has a claim that CANNOT be checked, and that
is REPORTED rather than passed over in silence); the re-derivation runs
only when the claim's own string check passed (one fault is not reported
twice); and the claim is re-derived, not replaced.

**A CONSEQUENCE FOR THE FIXTURES.**  Every probe receipt now NAMES the
real loader and the real sample, because a receipt naming neither would
be rejected for the wrong reason and its teeth would not fire.  The
probes find the sample by walking **UP** from the tool copy, because
they run against a COPY in a scratch tree.

**THE TEETH.**  Two new probes, **twelve in total** for
`g4.windows.side`.  Both observe **the verdict's truth value**, because
the defect is a false ACCEPTANCE; they carry DIFFERENT defects and
remove DIFFERENT guards (T11 the loader, T12 the sample), so they
cannot mask one another.  Contrast with T8/T10, which observe *"did the
judge return a verdict at all"* because their defect is a CRASH.  The
fixtures are REAL files -- a real ELF with `e_machine = EM_X86_64`, a
real MZ/PE stub with `Machine = 0x8664`.

**RED BEFORE, GREEN AFTER.**

```
=== PRE-FIX (the loader re-derivation removed) ===
loader claims aarch64, names x86-64  ok=True   problems=0   <-- ACCEPTED
the receipt names no loader          ok=True   problems=0   <-- ACCEPTED

=== PRE-FIX (the sample re-derivation removed) ===
sample claims 0xaa64, names x86-64   ok=True   problems=0   <-- ACCEPTED
the receipt names no sample          ok=True   problems=0   <-- ACCEPTED

=== CURRENT (both re-derivations present) ===
every case -> ok=False, and the problems NAME the offending field
```

**COUNTS.**  `g4.windows.side` **7/7 PASS** (7 items, 12 teeth),
`g4.cross.validation` **4/4 PASS**, `g4.triggered.dump` **11/11 PASS**.
Targeted only; no full suite.  **No tracker row changed: this card closes
no gap.**

---

### 1.32 THE BEHAVIOURAL CLAIM WAS UNFALSIFIABLE TOO (2026-12-14)

The card before this one re-derived the two ARCHITECTURE claims (loader
and sample) from the files the receipt names.  The next unchecked claim
in the receipt was the MARKER -- and it is the one the whole gap rests
on.

**MEASURED, on the judge as it stood.**  The marker was judged by the
`file.marker_after` BOOLEAN.  `file["path"]` and `receipt["marker"]`
were never read: the receipt names both, and the judge never opened
either.

```
the receipt says marker_after=True, the file it names has NO marker
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
the receipt names a target file that is NOT THERE
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
the receipt names NO marker to look for
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
```

The arch claims are STATIC facts about binaries.  This one is the
**behavioural** evidence -- the only claim in the receipt that says the
app did something -- and it is the claim the TOOL writes about ITSELF,
so it is the one a reader is most likely to trust.

**THE FIX.**  `_check_marker_claim` re-derives the claim from the file,
with four REPORTED outcomes: the receipt names no target file; the file
is not there or unreadable; the receipt names no marker; the file is
there and does NOT contain the marker.  Each is a rejection with a
reason.

**WHAT IS DELIBERATELY NOT RE-DERIVED.**  The **BEFORE** half ("the
marker was not there before the run") is not re-derived: that claim is
about a state that **no longer exists on disk** -- there is no
before-snapshot to check it against, so the claim is not re-derivable,
and pretending otherwise would be a check that cannot fail -- a note
wearing the costume of a check.

**A MASKED TOOTH, CAUGHT.**  Adding this guard **MASKED T1**: every
probe receipt named no target file, so the new guard rejected it for a
reason of its own, and removing some OTHER guard then left the receipt
still rejected, so the tooth could not fire.  A guard that rejects
everything masks every other tooth.  The fix is in the **fixtures**:
every probe receipt now names a **REAL target file that really contains
the marker**, so every guard is satisfied except the one the probe is
testing.

**THE TEETH.**  One new probe, **thirteen in total** for
`g4.windows.side`.  **THE OBSERVABLE IS THE VERDICT'S TRUTH VALUE**,
because the defect is a false ACCEPTANCE -- the same KIND as T11's and
T12's, and a different KIND from T8/T10's ("did the judge return a
verdict at all", because their defect is a crash).  T13 does not mask
T11/T12: it carries a DIFFERENT defect and removes a DIFFERENT guard
(T11 the loader, T12 the sample, T13 the marker).

**RED BEFORE, GREEN AFTER.**

```
=== PRE-FIX (the marker re-derivation removed) ===
the marker is NOT in the file              ok=True   problems=0   <-- ACCEPTED
the file the receipt names is NOT there    ok=True   problems=0   <-- ACCEPTED
the receipt names no target file           ok=True   problems=0   <-- ACCEPTED
the receipt names NO marker                ok=True   problems=0   <-- ACCEPTED

=== CURRENT (the marker re-derivation present) ===
every defect case -> ok=False, with the reason naming the offending field
the good case      -> ok=True
```

**COUNTS.**  `g4.windows.side` **8/8 PASS** (8 items, 13 teeth),
`g4.cross.validation` **4/4 PASS**, `g4.triggered.dump` **11/11 PASS**.
Targeted only; no full suite.  **No tracker row changed: this card closes
no gap.**

---
---

### 1.33 THE JUDGE OPENED THE RECEIPT'S VALUES, AND AN INTEGER WAS A FILE DESCRIPTOR (2026-12-14)

The two cards before this one added three **re-derivation** guards to the
receipt judge: `_check_loader_claim`, `_check_sample_claim` and
`_check_marker_claim`.  Each one **OPENS the value the receipt names** --
`host["loader"]`, `sample["path"]`, `file["path"]`.

That turned the receipt's path fields into a new attack surface, and the
sanitiser that already existed -- for the SECTIONS, the FLAGS and the
COUNTS -- did not cover them.  The receipt is untrusted input: the tool
writes it and then reads it back from disk, so it can be truncated,
hand-edited, or written by an older version of the tool.

**MEASURED 2026-12-14, on the judge as it stood:**

```
host.loader is a LIST        RAISED TypeError: expected str, bytes or os.PathLike object, not list
sample.path is a LIST        RAISED TypeError: expected str, bytes or os.PathLike object, not list
file.path is a LIST          RAISED TypeError: expected str, bytes or os.PathLike object, not list
file.path is a BINARY file   RAISED UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 0
the marker is the INT 5      RAISED TypeError: 'in <string>' requires string as left operand, not int
```

**AND THE WORST ONE.**  `open()` accepts more than a path: **an INTEGER
is an open FILE DESCRIPTOR**.  So a receipt naming `3` does not name a
file at all -- it names whatever descriptor 3 happens to hold, and the
judge reads it as if it were the operator's evidence.

```
file.path = the good descriptor -> True []     <-- ACCEPTED, ZERO problems
```

A receipt whose `file.path` was the integer 3 was **ACCEPTED with ZERO
problems**, because descriptor 3 happened to hold a file containing the
marker.  The receipt named no file at all.  This is worse than a crash:
a crash announces itself, and this one does not.

**THE FIX.**  Two new sanitiser guards, kept SEPARATE because two guards
on one failure mask each other:

* `_sanitise_paths` -- a path field that is not a path becomes `None` and
  is reported;
* `_sanitise_descriptors` -- a path field that is a **NUMBER** becomes
  `None` and is reported as what it is: *"which names an open FILE
  DESCRIPTOR and not a file"*.  A `bool` is refused too, because `True`
  is an `int` in Python and names descriptor 1 the same way.

Plus, in the marker guard: the marker must be a **string**, and the
target file is read as **BYTES** (a text read raised
`UnicodeDecodeError` on a binary file).

**THE TEETH.**  **Seventeen in total** for `g4.windows.side`; four are
new.  T14 watches for a **CRASH** ("did the judge return a verdict at
all"), T15 watches for a **FALSE ACCEPTANCE** (the verdict's truth
value), T16 and T17 watch for crashes again but remove DIFFERENT guards.
T15's observable is the only one of the four that watches the truth
value, so the false-acceptance face and the crash faces cannot mask one
another.

**A MUTATION THAT DID NOT FIRE, AND WHY.**  T16's first mutation
replaced the marker-type check with a bare `return`.  That did not
remove the check -- it **short-circuited** the guard, so the bad value
never reached the crash site, and the tooth did not fire.  The mutation
now **deletes** the check.

**RED BEFORE, GREEN AFTER.**  The pre-fix judge was reconstructed as the
tool stood before this card, and each probe was run against it and
against the current tool:

```
T14  an untyped PATH     PRE-FIX  RAISED TypeError: expected str, bytes or os.PathLike object, not list
                          CURRENT  the 'loader' field of the 'host' section is not a path (it is a list)
T15  a NUMBER as a path  PRE-FIX  PROBLEMS=[]            <-- ACCEPTED
                          CURRENT  the 'path' field ... is the NUMBER 3, which names an open FILE DESCRIPTOR
T16  a non-STRING marker PRE-FIX  RAISED TypeError: 'in <string>' requires string as left operand, not int
                          CURRENT  the receipt's marker is not a string (it is a int)
T17  a BINARY target     PRE-FIX  RAISED UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff
                          CURRENT  the marker is NOT in the file on disk
```

**COUNTS.**  `g4.windows.side` **9/9 PASS** (9 items, 17 teeth),
`g4.cross.validation` **4/4 PASS**, `g4.triggered.dump` **11/11 PASS**.
Targeted only; no full suite.  **No tracker row changed: this card closes
no gap.**

**THE LESSON.**  **A guard that opens an untrusted value must check the
value's TYPE first.**  The receipt's path fields were safe while nothing
opened them.  The moment a guard opened them, the receipt's own shape
became the attack surface -- and the type of the value matters more than
its contents, because an INTEGER is not a malformed path: it is a *file
descriptor*, and `open()` reads it without complaint.

---
---

## 2. Unpacking (v13.4)

Seed: round 4's PE work (`notes/round4-pe-packer-route.md`).

| Capability | State | Gate |
|---|---|---|
| PE detect → route → validate | **done** (round 4) | V1–V5 gate, `work/pe_unpack_validate.py` |
| UPX as a platform tool | **done** (round 4) | arm64 build, `--force` for CFG PEs |
| DEX unpacking (shell stub → real DEX) | **done** (2026-12-12, Window 3) | V1–V5 referee, `tools/g5_dex_unpack.py`; platform tool `g5.dex_unpack` (gate G5) |
| Native (ELF) unpacking / OEP recovery | **not built** | entry point must land in a real code section |
| Dumped-binary **rebuild** | **done** (2026-12-12, Window 3) | V1–V6 referee, `tools/g5_dump_rebuild.py`; platform tool `g5.dump_rebuild` (gate G5); offline analysis mode `--blank-got` (2026-12-13) |

**The lesson from round 4 must not be lost:** a correct UPX unpack is
**not byte-identical** to the original (413 bytes differ; the Authenticode
signature is **lost**). Validation is V1–V5, never a hash comparison.

### DEX unpacking, measured (2026-12-12, Window 3)

`tools/g5_dex_unpack.py` (platform tool `g5.dex_unpack`, gate G5) unpacks
the round-4 XopProtector sample
`work/samples/round4/xopprotector/newpipe-xop.apk`. The full report, with
every measurement, is `work/reports/g5-dex-unpacking-2026-12-12.md`. The
short form:

- The key chain is recovered **statically**, end to end: the SO's
  `.protwrap` slot → the RC4-decrypted `.bitcode` → the master key →
  `HKDF-SHA256(ikm=master, salt=SHA-256(signing cert), info="xop-dex-v1" ||
  package)` → AES-GCM on the PDX1 container `assets/protector/dexes.zip`.
- The result: **2 real DEXes**, 1431 of the app's own classes
  (`org.schabi.newpipe`), **0** shell classes, valid per `dexllm` with **0**
  ART deviations. `VERDICT: UNPACK VALIDATED`, all 11 V1–V5 checks PASS.
- The round-4 lesson held: the recovered DEXes are **not** byte-identical to
  the APK's root `classes*.dex`. The criterion is V1–V5.
- The referee's teeth were measured by feeding it the **wrong input**: a
  corrupted DEX fails V1, the shell stub fails V3/V3b/V3c/V5, a root DEX
  fails V4, and a DEX with out-of-order value strings fails V2. Two
  toothless checks were found and fixed this way — V3 accepted the shell
  stub (which declares 102 framework types of its own) until it was changed
  to demand the app's own package classes; and V2 asked `dexllm` strictly,
  where an ART-rejected DEX is merely "invalid" and never yields a
  deviation, until it was changed to ask leniently.

### Dumped-binary rebuild, measured (2026-12-12, Window 3)

`tools/g5_dump_rebuild.py` (platform tool `g5.dump_rebuild`, gate G5) turns
a **process dump** back into a **file**: it runs a binary as its own child,
stops it at its entry point, reads its memory, takes the load bias back
out, and writes the rebuilt file out. The full report is
`work/reports/g5-dumped-binary-rebuild-2026-12-12.md`. The short form:

- The real samples are on disk and they **run on this host**: the host is
  **aarch64**, and `work/samples/round4/diva/native/build/probe` is an
  aarch64 **PIE** (dynamically linked, `ET_DYN`) — the interesting case,
  because the loader picks the base address and every `RELATIVE`
  relocation adds it in. `work/samples/round4/diva/jni/harness` and
  `work/samples/dotnet/plain/GateProbe` are PIEs too, and
  `work/samples/git-lfs-linux-arm64` is a static, stripped, qemu-run
  aarch64 EXEC.
- **MEASURED:** `gcore` **fails** on this host
  (`/proc/sys/kernel/yama/ptrace_scope` is 1), but a **parent** may read
  its own child's `/proc/<pid>/mem` with no privilege at all. That is how
  the dump is taken.
- **MEASURED:** a target that runs for a millisecond cannot be caught by
  "sleep, then SIGSTOP" — git-lfs's `version` has already exited before
  the signal lands. The way to catch it is `PTRACE_TRACEME` plus a
  **breakpoint at the entry point**: the loader has relocated the image
  and the program has not run a single instruction. That is exactly the
  state a rebuild wants.
- **MEASURED:** the load base is read out of the mappings, and the
  correction term is **not optional**. On `GateProbe`, whose second
  `PT_LOAD` is at file offset `0x64c0` / virtual address `0x164c0` while
  the mapping's file offset is `0x6000`, the base is off by `0x4c0`
  without it — and every `RELATIVE` relocation with it.
- The result on the real PIE: the rebuilt file **runs** and prints
  exactly the original's output
  (`access symbol at (nil)` / `sizeof(void*)=8 sizeof(struct
  fake_table)=2080`), and it is rebuilt **from the dump alone** — no
  original file needed. `VERDICT: REBUILD VALIDATED`, all 5 V1–V5 checks
  PASS.
- The round-4 lesson held, and **V4 was rewritten because of it**: for a
  static binary the correct rebuild **is** byte-identical to the file, so
  a check demanding inequality would reject the correct answer. V4 is now
  **differential**: perturb one byte of the dump and the rebuild must
  change at that byte. A rebuild that copied the file fails it.
- The referee's teeth were measured by feeding it the **wrong input**: a
  non-ELF fails V1, a truncated ELF fails V1, a segment past the end of
  the file fails V1b, a wrong entry point or machine fails V2, a file
  that does not run fails V3, and a **mutant** tool that copied the file
  instead of reading the dump fails V4.

#### Offline analysis mode: blanking the loader-resolved slots (2026-12-13, Window 3)

Hardening of the same capability (`--blank-got`), **not a reopen** of the
gap. The full evidence is in
`work/reports/g5-dumped-binary-rebuild-2026-12-12.md` (follow-up
section).

- The loader **overwrites** the `GOT`/IAT slots with the imported
  symbol's address, so the file's own value **cannot be recovered** by
  subtracting the load base. `--blank-got` zeroes them, so the rebuilt
  file carries no address of the address space the dump was taken in.
  It is **off by default**: the default rebuild is a **runnable** one
  and keeps them.
- **MEASURED on `probe`:** the loader fills in **13** slots, of which
  **9** hold a resolved address — 8 import-pointer slots **plus** the
  **`DT_DEBUG`** entry, which holds the loader's `r_debug` pointer and
  which **no relocation covers**. A relocation-driven scan alone
  therefore misses one of the nine; the tool finds both kinds and the
  report counts them separately (`import_slots` / `resolved_slots` /
  `blanked_slots`).
- The blanked rebuild **still runs** and prints exactly the original's
  output, because the loader resolves the imports again at load time.
  The two rebuilds differ in **exactly** the 9 resolved slots and
  nowhere else.
- **V6** is the new referee check, and it has teeth: a mutant that
  blanks the slots in the *default* mode fails V6, and a mutant that
  misses the `DT_DEBUG` slot fails V6 in offline mode. Writing those
  teeth caught two real defects in this work — a teeth fixture that was
  a fake dump (making V6 vacuous) and an inverted assertion.
- **Not exposed through the registry yet** — `hexapi/registry.py` is
  Window 12's; the exact hand-off is in the report's §F7.

#### `--restore-mutable` + `--blank-got` together (2026-12-13, Window 3)

Hardening of the same capability, **not a reopen** of the gap. Full
evidence in `work/reports/g5-dumped-binary-rebuild-2026-12-12.md`
(§D).

- **MEASURED on a dynamically linked sample** (`probe`, an aarch64
  PIE, 70 576 bytes) — the full 2×2:

  | variant | slots | resolved | blanked | bytes differing from the original | runs? |
  |---|---|---|---|---|---|
  | default | 13 | 9 | 0 | 1619 | rc=0, identical stdout |
  | `--blank-got` | 13 | 9 | 9 | 1581 | rc=0, identical stdout |
  | `--restore-mutable` | 13 | 9 | 0 | **0** (byte-identical to the original) | rc=0, identical stdout |
  | `--restore-mutable --blank-got` | 13 | 9 | **9** | **14** | rc=0, identical stdout |

- **The combined mode still RUNS.** A blanked file failing to run was
  the expected risk and it did **not** happen: the loader overwrites
  the `GOT` slots at load time, so a zeroed file is still a valid
  input to it. All four variants print exactly the original's output.
  (On the .NET apphost `GateProbe` the rebuild must be given its
  `.dll` sibling — **every** variant then exits **131** with the
  original's exact stderr. A rebuild written to a directory without
  the sibling exits 154, and so does a plain copy of the original
  there: it is the directory, not the rebuild.)
- **`--restore-mutable` rebuilds are byte-identical to the original**
  (MEASURED on all three dynamically linked samples on disk): the
  writable segment holds the running process's own state, which is not
  file content, so taking it back from the file recovers the file.
  V4 (the differential check) is therefore the only thing that
  distinguishes such a rebuild from a copy.
- **The measurement found a real defect in the tool's own code.** The
  resolved set was decided by the **image being built**, so under
  `--restore-mutable` (where the writable segment comes from the file
  and holds **link-time** values) the tool reported 8 resolved where
  the dump had **9**, and it **destroyed a link-time slot the loader
  never resolved**. The rule is now: **the DUMP decides which slots
  the loader resolved, in every mode.**
- **V6's default rule was also wrong, and the samples could not tell.**
  It said "under `--restore-mutable` the rebuild carries the file's
  value", which is only true for a slot in a **writable** segment.
  Every sample on this host has its `GOT` in the writable segment, so
  the rules agree on all of them; a **constructed discriminating case**
  (the sample with its writable `PT_LOAD` turned read-only) separates
  them: the **segment-aware** rule passes the correct rebuild, the
  blanket rule **fails** it.
  **→ CORRECTED 2026-12-13 (see the RELRO note below):** the premise
  in that bullet — "a **RELRO** binary's `GOT` is in a read-only
  segment" — is **false**. RELRO is a **runtime `mprotect`**, not a
  segment flag. The rule is right; the reason it is right was
  mis-stated.
- **New items** (`g5.dump_rebuild.restore.mutable.and.blank.got.together`,
  `g5.dump_rebuild.the.combined.mode.has.teeth`) — the G5 slice is
  **9/9 passed**. The teeth: a mutant that drops the blanking in the
  combined mode fails V6, a mutant that judges `DT_DEBUG` with the
  wrong base fails V6, a non-ELF still fails V1, and an un-blanked
  rebuild fails V6.
- **Full-suite regression:** the run detached on 2026-12-12 finished
  **437/452 passed, 9 failed, 6 skipped** (85 min). All 5 of this
  window's G5 items passed in it; **none** of the 9 failures is in the
  G5 lane (two in W11's G4 files, one INFRA item failing because `uv`
  is not installed on this host, one in W12's `tools/local_model.py`,
  five in W10's workbench — two of which are strict-xfail guards
  reporting **XPASS**, i.e. the guard working as designed). Each is
  attributed with the file that owns it in the report's §11.

#### A REAL full-RELRO binary — and a correction (2026-12-13, Window 3)

Hardening of the same capability, **not a reopen** of the gap. Full
evidence in `work/reports/g5-dumped-binary-rebuild-2026-12-12.md`
(§E).

- **A real full-RELRO binary was built on this host** (gcc 15.2.0 is
  present): `work/samples/relro-g5/relro_probe`, from
  `relro_probe.c`, with `gcc -O0 -fPIE -pie -Wl,-z,relro,-z,now` — an
  **aarch64 PIE, dynamically linked**, 71 008 bytes, with a
  `PT_GNU_RELRO` segment, `FLAGS: BIND_NOW` / `FLAGS_1: NOW PIE`, and
  **every** import slot the tool examines inside the RELRO range
  (`0xfd18..0x10000`; the `.got` is at `0xff28..0x10000`). Nothing was
  downloaded. A **non-RELRO control** (`norelro_probe`,
  `-Wl,-z,norelro -Wl,-z,lazy`) is installed beside it.

- **THE CORRECTION: RELRO is a runtime `mprotect`, not a segment
  flag.** MEASURED from the live process's `/proc/<pid>/maps`: the
  `GOT`'s page is mapped **`r--p`** while the `PT_LOAD` that contains
  it still says **`RW`**. So a RELRO binary does **not** put the `GOT`
  in a read-only segment — the earlier note's premise was false.

- **The real binary discriminates a different rule than the earlier
  note assumed.** A rule keyed on the **`PT_GNU_RELRO` range** — the
  natural misreading — **fails on every RELRO binary on this host**,
  the three pre-existing ones (`probe`, `harness`, `GateProbe`)
  included; it passes only on the non-RELRO control. The rule the tool
  actually uses (the **`PT_LOAD` flags**) passes on all five.

- **No loadable binary can have its `GOT` or its `.dynamic` in a
  read-only `PT_LOAD`** — MEASURED, all three variants **SIGSEGV**:
  the loader must *write* the `GOT` slots it resolves and the
  `DT_DEBUG` pointer, and a read-only segment faults it (the fault
  address was located under `ptrace`: it is the `DT_DEBUG` entry, one
  slot past `0x1fe08`). So the segment-aware rule's read-only branch
  is **unreachable for a program that runs**; the rule is **correct but
  conservative**, and the blanket rule it replaced is correct on every
  loadable binary.

- **The 2×2 on the real binary**: default / `--blank-got` /
  `--restore-mutable` / both — 19 slots, 15 resolved, 15 blanked in
  the two offline variants; `--restore-mutable` is **byte-identical to
  the original**; the combined variant differs from the original in
  **24** bytes; **all four RUN** and print exactly the original's
  output.

- **New items** (`g5.dump_rebuild.the.relro.sample.is.real`,
  `g5.dump_rebuild.the.relro.sample.takes.the.segment.aware.branch`)
  — the whole G5 lane is **19/19 passed**. The teeth: a mutant that
  keys the rule on the `PT_GNU_RELRO` range fails V6 on the real
  sample; the correct rule passes on the same rebuild; a non-ELF still
  fails V1; and the fixture check **refuses** the non-RELRO control
  (a mutant that drops the `PT_GNU_RELRO` lookup makes it fail
  cleanly).

---

## 2.5 Weighted attack-path ranking (2026-12-13, Window 3)

The gap `G4-ad-weighted-path-ranking-dijkstra` — *"Weighted
attack-path ranking: Dijkstra-style edge weights (crack cost, wait,
noise), report the three easiest paths not the shortest"* — is
**CLOSED**. Full evidence in
`work/reports/g4-weighted-attack-path-ranking-2026-12-13.md`.

- **The blocker did NOT hold.** The gap said *"needs BloodHound graph
  data first"*. BloodHound CE **was** on this host: the neo4j graph
  store was on disk (521 MB) with the container merely **OOM-killed**
  (exit 137), and the original SharpHound collection was at
  `~/sharphound-dc01.zip`. Restarting the container and reading it
  read-only gave **352 nodes / 3 793 edges** — exactly the figures the
  gap card cites — including the known one-step
  `LORD.VARYS --GenericAll--> Domain Admins` path. **Nothing was
  downloaded** and the GOAD VMs were not started.

- **The weight model is `crack_cost + wait_time + noise`, all three in
  minutes of expected operator time**, so they add and the total is
  interpretable. Per-edge-type defaults are in the tool's
  `DEFAULT_WEIGHTS` (printed by `--list-weights`), each with its
  rationale; condition adjustments are read off the edge and its
  endpoints (a disabled source, a service-account credential, a
  computer destination, a live target, an ACL write, a raw ACE). A
  credential's crack cost is paid **once per path**, not once per
  edge.

- **The tool reports the three EASIEST paths, not the shortest** —
  `tools/g4/ad_weighted_paths.py`, with a per-edge breakdown, and the
  hop-shortest path printed beside them for comparison. On the real
  graph the top path to Domain Admins is the known 1-hop `GenericAll`
  (11.0 min), then a 2-hop `GenericAll` chain (22.0 min), then a
  2-hop `AddKeyCredentialLink` chain (51.0 min).

- **The real data discriminates**: for `TYWIN.LANNISTER` the
  hop-shortest path is **5 hops / 332.0 min** (it routes through
  `DOMAIN USERS -> AUTHENTICATED USERS` and then needs an
  `CoerceAndRelayNTLMToADCS`, the most expensive edge in the table) but
  the **easiest** is **6 hops / 307.0 min** (a `ForceChangePassword`
  and a `GenericWrite`). Across the 25 candidate principals, 1
  differs.

- **Three structural decisions are load-bearing**, and each is now
  guarded: structural edges (`Contains`, `DCFor`, …) are not attack
  steps — without this the top "attack" was *"BUILTIN contains Domain
  Admins"*; a source must be a **principal** (a container, an OU, the
  domain object are not footholds); and a principal already
  privileged inside the target is not attacking upward.

- **Teeth**: a mutant that ignores the weights entirely (a true
  hop-count ranking) is caught on both the fixture **and the real
  graph**; so are mutants that drop the wait, the noise, the crack
  cost, the structural-edge rule, the principal rule, and the
  already-privileged rule — **8 mutants, 8 caught**. Two were
  initially **NOT** caught, and the guard was strengthened (absolute
  weight pins; a container that also has a real attack edge) until
  they were.

- **A real defect this work found**: `already_privileged` looked for
  `MemberOf` in the target's **outgoing** edges, but in BloodHound
  `src --MemberOf--> dst` means *src is a member of dst*, so the edges
  are **incoming**.  The wrong direction silently returned an empty
  set, which ranked 7 already-privileged principals as attackers of
  their own group.  Every figure in the report was **re-measured
  after the fix** — a number measured under a rule later found to be
  wrong is not a measurement.

- **9 new items**, all passing (`g4.ad.weighted.paths.*`); **9/9**,
  0 failed, 0 skipped. Bad input (empty, edgeless, malformed,
  dangling, missing) fails cleanly with a message and no traceback.

---

## 2.6 The AD retest loop (2026-12-13, Window 3)

The gap `G4-ad-retest-loop-fix-rerun` — *"Retest loop: fix, rerun the
original attack path, only 'not passable' counts as fixed; fixer never
self-certifies"* — is **CLOSED**. Full evidence in
`work/reports/g4-ad-retest-loop-2026-12-13.md`.

- **The blocker was the previous card**: *"needs at least one proven
  path first (AD2)"*, and AD2 was the weighted-path ranking, closed
  the same day on the **real** BloodHound CE graph. So this card ran
  on real data.

- **Tool** `tools/g4/ad_retest_loop.py`. Four verdicts and no others:
  `REMOVED` (the only one that counts as fixed), `INCREASED` (still
  passable, heavier — **not** fixed), `INEFFECTIVE` (still passable,
  unchanged), `REGRESSION` (the fix opened a cheaper path), plus
  `UNREACHABLE` (the fix made the domain unusable, which is not
  safety).

- **Three design decisions are load-bearing**:
  * the original path's fate is decided by **walking it edge by edge
    in the AFTER graph**, not by asking whether it is still in the
    ranking — a path that merely fell out of the top-N is still
    passable, and a path whose weight changed must have its weight
    **recomputed** from the AFTER graph;
  * the **source set is pinned from the BEFORE graph**, so a fix that
    grants membership cannot drop the very principal whose path it
    opened and make itself look effective;
  * the **regression check is per source** — a fix can open a
    shortcut for one principal while the global cheapest path is
    untouched, which a global check cannot see.

- **The weights are not re-implemented**: the retest imports
  `ad_weighted_paths.py` and calls its `rank_paths` and its weight
  table, so the BEFORE and AFTER rankings come from identical code.

- **Demos on the REAL graph** (read-only; the AFTER state is a copy):
  removing `LORD.VARYS --GenericAll--> Domain Admins` gives
  **REMOVED** (11.0 min → 24.0 min, **+13.0**); a no-op fix gives
  **INEFFECTIVE** (11.0 min, **+0.0**); a fix that gives `KEY ADMINS`
  a direct `GenericAll` gives **REGRESSION** (51.0 min → 11.0 min);
  disabling the account gives **INCREASED** (11.0 min → 31.0 min,
  **+20.0**) and is reported as **NOT FIXED**.

- **Teeth**: three mutants, **3/3 caught** — a mutant that trusts the
  ranking instead of walking the path (self-certifying), one that
  compares only against the global top, and one that re-derives the
  source set from the AFTER graph. The guards check
  **hard-coded** expectations, not values read out of the tool.

- **11 new items**, all passing (**11/11**). Card D's 9 items were
  re-run after the shared `rank_paths` refactor and still pass
  (**9/9**); all 114 case modules still import.

---

## 2.7 The AD attack orchestrator (2026-12-13, Window 3)

The gap `G4-ad-attack-orchestrator-parallel-battery` -- *"AD attack
orchestrator: parallel battery plus async slow tasks, per-step timing
and dead-end count"* -- is **CLOSED**. Full evidence in
`work/reports/g4-ad-attack-orchestrator-2026-12-13.md`.

- **The blocker had two halves.** *"BloodHound data present"* was
  **RESOLVED** (the real SharpHound collection of the BloodHound CE
  store: 352 nodes / 3 793 edges, and the live CE store still answers
  on loopback). *"Needs GOAD lab reachable"* is **NOT SATISFIABLE** --
  the VMs are off by user order -- so the attack-EXECUTION leg is
  **stubbed**, and every step record and the report itself carry
  `executed: false, stub: true`.

- **What the tool proves is the orchestration**, which is the whole
  content of the gap: the scheduling, the parallel battery, the async
  slow tasks, the per-step timing and the dead-end count. The
  execution is stubbed; the orchestration is real and measured on the
  real graph.

- **Tool** `tools/g4/ad_attack_orchestrator.py`.

- **The first design was wrong and the graph said so.** Planning one
  step per (source, technique class) is not an attack battery: the
  steps are not a path and the planner produced a `GenericAll` step for
  a source whose only `GenericAll` edge went nowhere. The tool was
  rebuilt around **chains** -- one chain per source, the real attack
  path, one step per edge, each step classed by its technique.

- **The parallel battery is REAL, and the report proves it** by
  wall-clock. Over the 25 candidate sources on the real graph:

  | workers | wall | sum of steps | sum of chains | speedup |
  |---|---|---|---|---|
  | 1 | 8 196 ms | 8 183 ms | 191 810 ms | 23.4x |
  | 4 | 2 429 ms | 8 188 ms | 191 810 ms | 79.0x |
  | 8 | 1 499 ms | 8 194 ms | 191 810 ms | 128.0x |

  The sum of the chain times (191.8 s) dwarfs the wall-clock (2.4 s):
  a sequential battery would have taken 191.8 s.  (The wall column
  moves a little between runs on this shared host; the ratio does
  not.)

- **The slow tasks are ASYNC**, and three states are kept apart
  because they are three different facts: `PENDING` (started, the
  orchestrator did NOT wait), `BLOCKED` (the step after a pending
  one), and `SUCCEEDED`/`FAILED` (waited for). Over the whole battery:
  **21 PENDING, 27 BLOCKED**, and the battery returns in 2.4 s
  without waiting for any of the slow steps (modelled latencies run
  to 30 s). The PENDING state is deterministic, not a race: the report
  is a snapshot and an async step always reports `elapsed_ms: null`.

- **The dead-end count is measured, not estimated**: a dead end is an
  attack edge whose destination **cannot reach the target**, decided
  by a reverse search over the attack edges. Measured: **82 dead ends
  against 98 live branches** -- both non-zero, so neither count is
  vacuous. The count is **per source**, not per step, so it is a
  property of the graph and not of the plan; an item proves that
  changing the plan does not change the count.

- **The weights are not re-invented**: the orchestrator imports
  `ad_weighted_paths.py` and calls its `enumerate_paths`,
  `candidate_sources` and `DEFAULT_WEIGHTS`, so the 11.0 min path is
  the same 11.0 min path.

- **All 37 attack edge types** in the real graph have a technique
  class, so no step is ever dropped.

- **Teeth**: five mutants, **5/5 caught** -- a one-worker battery, one
  that blocks on the slow step, one that never counts a dead end, one
  that calls every branch live, and one that counts the dead ends per
  step. The guards check **hard-coded** expectations.

- **19 new items**, all passing (**19/19**). Cards D and E still pass
  (**9/9** and **11/11**); all 116 case modules still import.

---

## 2.8 The loopback-only network capture (2026-12-13, Window 3)

The gap `G4-loopback-only-network-capture-for-the-dynamic-ti` -- *"loopback-
only network capture for the dynamic tier"* -- is **CLOSED**. Full evidence
in `work/reports/g4-loopback-only-network-capture-2026-12-13.md`.

- **Its blocker was a BUILD blocker**, not a lab blocker: *"not built
  (v13.3)"*. It was the highest-value feasible OPEN row outside W11's
  linpeas/nmap area, W14's ELF/local-model lane, hexapi registry wiring,
  and the GOAD-off / emulator / arm64-Wine / model-disk blocked rows.

- **The host cannot capture on its own**, and this was measured, not
  assumed: `tcpdump -i lo` on this host returns *"You don't have
  permission to perform this capture on that device"* -- the analyst user
  has no CAP_NET_RAW. `nsenter` into a bwrap netns is refused
  (*Operation not permitted*). But a `docker run --network none`
  container has only `lo 127.0.0.1/8` and **no route at all**, and
  `tcpdump -i lo` inside it writes a real pcap.

- **So the capture runs in a `--network none` container**, which is the
  same namespace-sharing rule `tools/g4/network_modes.py` already uses:
  the harness captures, never the sample (which could forge its own
  packets). The probe address is **192.0.2.1** (TEST-NET-1), so even a
  wrongly-routed probe touches no real host.

- **The verdict needs THREE facts, not one**: (1) no off-host route in
  the namespace, (2) the off-host connect was attempted and **failed**
  (errno 101), (3) the pcap holds the marker and has packets. Each is
  separately defeatable, so each has its own mutant. A tool that checks
  (3) alone has proved only that tcpdump works.

- **The demo is real**: the aarch64 sample `work/g4_samples/beacon` ran
  inside the capture namespace and reported *"outbound connect blocked:
  Network is unreachable"* while its loopback listener worked; the
  capture is **910 bytes, 10 packets, linktype 1**, and **`tcpdump -r`
  reads it back independently** and shows the loopback SYN / SYN-ACK /
  PSH exchange.

- **Teeth**: five mutants, **5/5 caught** -- off-host-blind, route-blind,
  marker-blind, permissive-namespace, and a broken pcap parser that
  reads the header at offset 25.

- **15 new items**, all passing (**15/15**). Cards D / E / F still pass
  (**9/9**, **11/11**, **19/19**).

- **What it does NOT claim**: the GOAD lab, the emulator and the arm64
  Wine/kind paths stay off and untouched; this is not a general-purpose
  container sniffer; `hexapi/registry.py` is untouched and the four G4
  tools still await W12's registry hand-off.

- **The tracker**: 134 gaps, **115 CLOSED / 19 OPEN** immediately after
  this card's closure (was 114 / 20); the final on-disk count is
  **116 / 18** because a concurrent window closed a different row in
  the same interval. `work/gaps.jsonl` was diff-verified against a fresh
  backup and **exactly one row changed by this card** -- this gap's. All
  CLOSED rows name a registered, passing test.

---

## 2.9 The detonation snapshot base (2026-12-13, Window 3)

The gap `G4-detonation-snapshot-base` -- *"Detonation base: every run
starts from a clean VM snapshot and restores to it first;
snapshot/restore is a precondition step, not optional"* -- is **CLOSED**.
Full evidence in
`work/reports/g4-detonation-snapshot-base-2026-12-13.md`.

- **The blocker was a VERIFICATION, not a missing lab.** It read:
  *"needs a KVM/QEMU snapshot-capable host; 140 is arm64, **verify qcow2
  snapshot path works there before building on it**"*. The verification
  **passed**: with `qemu-img` 10.2.1 and **no `/dev/kvm`**, the qcow2
  snapshot path works, and the restore is real -- a region written
  after the snapshot comes back with the ORIGINAL bytes. `/dev/kvm`
  being absent blocks booting a *guest*, not the snapshot *path*, and
  the blocker was about the path. This was the only OPEN row whose
  blocker was a measurable property of this host; every other OPEN row
  needs a lab, a cluster, a model download or a physical device.

- **The base is three layers**: the pristine **base disk** (the
  overlay's backing file, never written, digest taken before and after
  every operation), a per-base **overlay**, and the **snapshot tag**
  inside it.

- **A snapshot's existence is not evidence that a restore happened.** A
  restore to a stale point can leave the disk exactly as dirty as it
  was, and a command that exits 0 is not a rollback. So the restore is
  proved by a **WITNESS** -- a pattern derived from the base's own
  digest, written *after* the snapshot -- and the region's sha256 at
  the snapshot point (the CLEAN digest) is what the restore must
  reproduce.

- **The restore is a PRECONDITION, not a step.** `detonate()` takes the
  restore receipt as an input; if the restore did not verify, the
  detonation is **REFUSED** and the payload is never placed. The
  payload lands in the OVERLAY, so the next restore removes it -- which
  is what makes the restore load-bearing rather than decorative.

- **The platform's OWN 6 GiB guest disk found three real bugs** that the
  64 MiB test disk hid, and each is now a regression item:
  1. the harness's regions were at FIXED OFFSETS (64 MiB / 96 MiB), and
     the AVD's ext4 fills its **whole** 6 GiB image -- so the harness
     would have been writing into the guest's filesystem. The overlay
     is now grown by a **headroom past the base's end**, and the
     regions live in that gap;
  2. `debugfs` reports its diagnostics on **STDERR**, so a stdout-only
     check saw an empty, successful-looking result for a request that
     actually failed -- and the guest's real layout (`/misc`, no
     `/data`) fooled the path detection. The guest path is now
     **detected**, and both streams are read;
  3. the receipt said `ok: True` when the guest did not see the
     payload. A receipt that claims more than it measured is not
     evidence; it now reports `ok: false` and the CLI exits 3.

- **The demo is the platform's own guest disk**: the payload is placed
  inside the guest's ext4 filesystem and read back out with `debugfs`
  (`EICAR-STANDARD-ANTIVIRUS-TEST-FILE-PAYLOAD`), and the overlay's
  payload sector goes from the EICAR bytes to **all zeroes** across the
  next restore -- byte-wise, measured with `qemu-io -r`.

- **Teeth**: five mutants, **5/5 caught** -- restore-blind,
  base-blind, precondition-blind, guest-blind and receipt-blind.

- **7 new items**, all passing (**7/7**).

- **What it does NOT claim**: a guest cannot be **booted** here
  (`/dev/kvm` absent, the emulator lane untouched and still OPEN); the
  AVD's *live* `userdata.img.qcow2` is the emulator's data partition
  and is not an ext4 filesystem, so the demo used the AVD's clean ext4
  `userdata.img`; a snapshot does not survive a host crash;
  `hexapi/registry.py` is untouched and the five G4 tools still await
  W12's registry hand-off.

- **The tracker**: 135 gaps, **117 CLOSED / 18 OPEN** immediately after
  this card's closure (was 116 / 19); the final on-disk count is
  **120 / 15** because two other windows closed rows in the same
  interval. `work/gaps.jsonl` was diff-verified against a fresh backup
  and **exactly one row changed by this card** -- this gap's. A row-by-row
  diff attributes the other two to the other windows.

---

## 3. Deobfuscation (v13.5)

Already present as tools; needs to become a *pipeline* with measured
outputs:

| Stage | Tool | Gate |
|---|---|---|
| String decryption | jadx + `-m fallback`; `tools/secret_hunt.py` | every recovered string cross-checked against the DEX |
| Identifier renaming | not built | round-trip stability: rename → decompile → same semantics |
| Control-flow recovery (OLLVM) | `native-ollvm-undo` exists | must run on a real OLLVM sample |
| Config extraction (C2, keys) | round 5 (Remcos) | config decrypted, fields parsed |
| JS bundle deob | `tools/js_triage.py`, `tools/js_sourcemap.py` | validated on the round-3 mermaid bundle |

---

## 4. Detection (v13.6)

| Deliverable | State | Gate |
|---|---|---|
| APKiD 734 rules | **done** | `work/apk_yara_scan.py`, one yara invocation per rule file |
| XopProtector rules | **done** (round 4) | fire on real artefacts, silent on the control |
| Per-sample **generated** YARA | **not built** | generated rules must fire on the sample and not on a control |
| Behavioural signatures | round 5 | rule shape documented |
| GGUF chat-template poisoning | round 5 | the "What is" trigger must be detected in a real GGUF |

---

## 5. Sample library + reporting (v13.7)

* **Sample library** — every sample gets a record: sha256, source URL,
  authorization basis, per-gate result, and the note file that holds the
  evidence. `notes/sample-inventory-and-authorization.md` is the seed; it
  needs to become machine-readable (`data/samples.json`) and generated by
  the pipeline rather than written by hand.
* **Auto-generated report (G6)** — a per-sample report generated from the
  gate outputs: what it does, IOCs, C2, persistence, detection rules, and
  an explicit **"not covered"** section. The "not covered" section is not
  optional: an auto-generated report that omits what was not checked is
  worse than no report.

---

## 6. Self-improvement (v13.8)

The brief's "AI part": after every sample, record what could not be done, add
the missing capability, re-run the regression.

**Implementation, concretely:**
1. Every gate run emits a machine-readable **capability-gap record**
   (`{"gate": "G4", "sample": "...", "missing": "...", "blocked_by": "..."}`).
2. A `platform-improve/work/gaps.jsonl` accumulates them.
3. A script ranks the gaps by frequency and proposes the next capability.
4. The regression suite gains a test per capability, so a capability is
   "learned" only when it is **tested**.

**The rule that keeps this honest:** a gap is only closed by a **measured**
capability plus a **test**, not by a note. Round 4 produced 40+ proposals
in notes; exactly zero of them became platform capabilities. That ratio is
the thing v13 has to fix.

---

## 7. Regression suite (v13.0 — do this first)

`platform-improve/tests/` with a single entry point:

```
python3 platform-improve/tests/run.py       # no network, no services
```

**Properties:**
* **zero external dependencies** — no server, no emulator, no network. A
  regression that needs the emulator will be skipped, and skipped tests
  are how suites go quietly red.
* **one test per capability** — the count grows as capabilities are added.
* **deterministic** — a test that depends on wall-clock timing or on a
  live service is a flaky test.
* **self-describing output** — each test prints the command it ran and the
  real output, so a failure is a receipt, not a stack trace.

The first items must cover: Mach-O parse + cross-check, PE packer detect +
route + validate, APKiD scan, XopProtector rules, DEX/JADX fallback rule,
the **MCP session lifecycle** (the bug in §1.1), and the Frida **agent
loading** path (script compiles, hooks resolve) without needing a device.

---

## 8. Build order

Status key: **SHIPPED** = the capability ran, the output is captured, and a
regression test exists. **PARTIAL** = the harness works, the gate does not
pass yet. **OPEN** = not started.

| # | Item | Version | Status | Gate | Evidence |
|---|---|---|---|---|---|
| 1 | MCP session-lifecycle fix | v13.0 | **SHIPPED** | 20 sessions, no leak, no `Already connected` | `tests/cases/test_mcp_session_lifecycle.py`; the fix is `transport.onclose` installed **before** `server.connect()` in `src/index.ts` |
| 2 | Regression suite skeleton + first tests | v13.0 | **SHIPPED** | `run.py` green, 0 external deps | `platform-improve/tests/run.py` — **61/61 passed**, 0 failed, 0 skipped (measured 2026-12-04) |
| 3 | **Frida proof on UnCrackable L1** | v13.1 | **PARTIAL** | captured plaintext == static answer | see `notes/full-featured-v13-g4-frida.md`; the harness runs end to end and the *capture point* is now **pinned from the provider's binary** (`g4.provider.capture.point`), but the AES plaintext has still not been captured |
| 4 | G4 harness reuse (L2, L3, DIVA) | v13.2 | **PARTIAL** | one harness, four targets | the harness is now a **capability**, not a per-sample script: `g4/g4_pipeline_diva.py` reuses the L1 pipeline's self-staging / run-lock / resume / gate design, and DIVA's native target is built and its behaviour **proven host-side on the exact i386 bytes** (`g4.diva.i386.behaviour.is.proven.on.the.host`); the guest capture is still to come |
| 5 | Linux-native G4 harness promotion | v13.2 | **PARTIAL** | target-agnostic agent library | the **agent-side** half is now target-agnostic and host-checked: the shared memory-read layer (`g4_memread.js`), the assembler (`build_agent.py`), and the **timer-budget analyser** (`work/tools/g4/g4_timer_budget.py`), which checks any capture agent's timers against the measured costs — in milliseconds, with no emulator. The guest-side harness is still per-target |
| 6 | Emulation + loopback-only net capture | v13.3 | **OPEN** | off-host connect provably fails | — |
| 7 | DEX + ELF unpacking, binary rebuild | v13.4 | **PARTIAL** | rebuilt artifact parses and runs | DEX unpacking **done** (2026-12-12, Window 3: `g5.dex_unpack`, the shell stub → the real DEXes) and binary rebuild **done** (2026-12-12, Window 3: `g5.dump_rebuild`, a process dump → a file that parses and runs). ELF unpacking / OEP recovery is Window 14's lane and is still open |
| 8 | Deobfuscation pipeline | v13.5 | **OPEN** | each stage has a measured output | — |
| 9 | Per-sample YARA generation | v13.6 | **OPEN** | fires on sample, silent on control | — |
| 10 | Sample library + auto-report | v13.7 | **SHIPPED** | report generated, gaps section present | `data/samples.json` + `tests/cases/test_sample_library.py` (4 cases) |
| 11 | Gap-tracking self-improvement loop | v13.8 | **SHIPPED** | a gap closes only via a test | `work/gap_tracker.py` + `tests/cases/test_gap_tracker.py`; 36 gaps, 20 open, 16 closed-and-verified |

### 8.1 What "SHIPPED" meant for each row, in measurements

* **Row 1** — the failure was `Already connected to a transport`, because the
  MCP SDK *wraps* `transport.onclose`; assigning it after `server.connect()`
  replaced the wrapper, so `_transport` was never cleared. Fix: install
  `onclose` **before** `connect()`.
* **Row 2** — the suite grew from the round-4 19/19 to **61/61**; it runs
  with no external service, no network and no emulator.
* **Row 10** — `data/samples.json` is generated from the round-4 notes and
  the generator's `--check` mode proves the file still matches them; every
  entry carries an authorization basis and a sha256 that matches the file
  on disk.
* **Row 11** — `gap_tracker.py close` **refuses** to close a gap unless the
  named test exists in the suite. That is the self-improvement loop
  standing on its own: no capability can be claimed without a test.

### 8.2 Why row 3 is PARTIAL and not SHIPPED

The G4 harness is proven to work — the guest runs the app's **unmodified**
`classes.dex` (sha256 `08bfe1ba…`, byte-identical to the APK's) inside
ART, and Frida loads a script into that process over the gadget socket. But
the *capture* has not yet produced the AES plaintext, so the gate is not
met. The roadmap's own rule applies: **a harness that runs is not a
capability that works.** The evidence and the failure analysis are in
`notes/full-featured-v13-g4-frida.md`.

**What changed since (2026-12-04).** The *capture point* is no longer a
guess — it is read out of the provider's binary, offline:

* the guest's JCE provider is `AndroidOpenSSL` (Conscrypt), native half
  `/system/lib/libjavacrypto.so`, **dlopen'd lazily**;
* `readelf -r` shows the provider calls the EVP layer through its PLT:
  `EVP_CipherInit_ex`, `EVP_CipherUpdate`, `EVP_CipherFinal_ex`;
* the provider's own log strings give the argument order:
  `EVP_CipherInit_ex(%p,%p,%p,%p,%d)` → the **key is argument 3**;
  `EVP_CipherUpdate(%p,%p,%d,%p,%d)` → the **plaintext is argument 1**,
  length argument 2; `EVP_CipherFinal_ex` carries the last block, where
  the PKCS7 padding is stripped.

So the remaining work in row 3 is no longer *"find the right function"* —
it is *"make the hook fire"*. The two regression items
`g4.provider.capture.point` and `g4.provider.agent.matches` guard the
answer, and the analyzer
(`work/samples/round4/uncrackable/analyze_provider.py`) needs no guest:
the provider library is vendored at
`work/samples/round4/uncrackable/artifacts/libjavacrypto.so`
(sha256 `065b3ee1099fa8462ab64e4764825c9564477341c7835021b05dd551ca93547d`).

**The blocking condition right now is the guest, not the analysis.** After
a long contended session the guest's `adb shell` stopped answering
(`adb shell true` timed out at 60 s) and the device went `offline`; the
emulator had to be rebooted. The guest is a triple-layered TCG guest
(x86_64 emulator under `qemu-x86_64` on an arm64 host, emulating an x86
guest, with no KVM), and every `adb shell` round-trip costs minutes.

### 8.3 The INFRA rows (v13.0, unplanned but necessary)

Two infrastructure gaps were closed in the same window, because a platform
whose own servers are not under regression is a platform that lies about
its own health.

| Item | Before | After |
|---|---|---|
| the decompile MCP server's own suite | **not run at all** by the platform | **143/143 pass**, wired in as `infra.decompile.server.suite` |
| the ghidra-mcp pytest suite | **could not run** — five separate blockers | **1564 cases, 0 failures, 0 errors**, wired in as `infra.ghidra.suite` |

The decompile server's suite was run with `node --test tests/*.test.mjs`
and the platform now asserts on the **reported count**, not just the exit
code — because `node --test` can exit 0 with every test deleted.

The ghidra suite had **five** blockers, and fixing only the one the gap
tracker named (`pytest-cov` missing) still left it unable to run:

1. the system python has **mcp 2.x**, and the bridge imports
   `mcp.server.fastmcp`, which 2.x removed — collection died;
2. `pytest-cov` missing while `--cov` is pinned in `addopts`;
3. **`uv` not on the PATH** — `uv` lives in `~/.local/bin`, which is on
   the interactive shell's PATH but not the one a subprocess inherits, and
   seven setup tests shell out to `uv --version`;
4. **python 3.14 is not supported by that suite** — five
   `test_protocol_safety.py` tests fail there and pass on 3.12;
5. the bridge package must be *installed* into the venv, because the
   `peer` fixture spawns a real bridge stdio subprocess.

All five are recorded in `work/run_ghidra_tests.py`, and a regression
item (`infra.ghidra.runner.receipt`) fails if a future session removes
that record. That is the self-improvement loop applied to the platform's
own infrastructure.

---

## 9. What is NOT in v13, and why

* **iOS FairPlay decryption** — needs a jailbroken device and a real App
  Store binary. The static half is cross-validated
  (`notes/round4-ios-macho.md`); the dynamic half is a **documented
  boundary**, not a capability. Claiming otherwise would be a lie the
  platform cannot keep.
* **Windows PE dynamic analysis on this host** — blocked on a native arm64
  Wine loader (round 3, measured: Ubuntu ships arm64 Wine *DLLs* but no
  arm64 loader binary, and `user32.dll` imports a `zlib1.dll` that does not
  exist upstream). Until that is built, PE G4 stays host-bounded.
* **Live-service analysis** — forbidden. The platform analyses client-side
  code only.

---

## 10. The rule that governs every item above

> **A capability is "done" when I have run it, captured the real output,
> and written a test that fails if it breaks.**
>
> Not when it is documented. Not when it is proposed. Not when it works
> once on my machine.

The round-4 lesson: 40+ proposals, 0 shipped capabilities. v13 is measured
in **capabilities with tests**, not in proposals.
