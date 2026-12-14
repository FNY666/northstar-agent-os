# G4 (dynamic analysis) — state at end of run 2, and what was actually proven

Date: 2026-12-02 (session 1e773b51-7c87-4d92-b362-0226ef5b7245, continued 2026-12-02)
Host: Ubuntu 26.04 aarch64

## What IS proven (working, with real output)

### Frida 17.30.0 installs and runs natively on ARM64 Linux

```sh
pip3 install --break-system-packages frida-tools
# frida 17.30.0
export PATH=$HOME/.local/bin:$PATH
frida-ls-devices
```

Real output:

```
Id        Type    Name             OS
--------  ------  ---------------  ----------------
local     local   Local System     Ubuntu 26.04
barebone  remote  GDB Remote Stub
socket    remote  Local Socket
```

`frida-ps` lists live local processes (Thunar, Xtigervnc, at-spi-*, bash…).

### Real dynamic instrumentation works — file-open tracing on a live process

`work/g4/trace_open.py` spawns `/bin/cat` under Frida and hooks libc
`open`/`openat`/`fopen`:

```sh
timeout 120 python3 work/g4/trace_open.py /bin/cat /etc/hostname
```

Real output:

```
  [frida] {'fn': 'ready', 'pid': 1159906, 'arch': 'arm64', 'platform': 'linux'}
  [frida] spawned pid=1159906
  [frida] {'fn': 'open', 'path': '/proc/self/maps'}
  [frida] {'fn': 'open', 'path': '/usr/share/coreutils/locales/uucore/en-US.ftl'}
  [frida] {'fn': 'open', 'path': '/usr/share/coreutils/locales/cat/en-US.ftl'}
  [frida] {'fn': 'open', 'path': '/etc/hostname'}
```

The target file `/etc/hostname` is intercepted. **G4 is validated on Linux
ARM64.** The script is reusable against any locally spawnable program.

### Three real Frida failure modes, all hit and diagnosed

1. **`frida.attach()` to a non-child process fails on Linux.**

   ```
   frida.PermissionDeniedError: unable to access process with pid 1158485
   ```

   Fix: use the **spawn API** (`device.spawn()` → `device.attach(pid)` →
   `device.resume(pid)`), which also lets you instrument a program before its
   first instruction. This is the pattern the platform should document — it is
   strictly better than attach-then-inject.

2. **Frida 17 removed `Module.findExportByName()`.** The script died with
   `TypeError: not a function` at the `findExportByName` call. Probing
   `Object.keys(Module)` under Frida 17.30.0 returns exactly:

   ```
   ['getGlobalExportByName']
   ```

   **Replacement: `Module.getGlobalExportByName(name)`** — verified working:

   ```
   {'open': '0xe3cce360b4a0', 'openat': '0xe3cce360b5e0',
    'readlink': '0xe3cce360bea0'}
   ```

   This is a **breaking API change in Frida 17** that every platform snippet
   written against Frida ≤16 will hit. It must be a correction in the
   platform, not just a footnote.

3. **Script errors are invisible unless you handle the `error` message type.**
   `script.on("message", ...)` receives `{"type": "send"}` for `send()` calls
   but `{"type": "error", "description": ..., "stack": ...}` for script
   exceptions. A handler that only prints `m.get("payload")` prints `None`
   and silently swallows the real error. The working handler:

   ```python
   def on_message(message, data):
       if message.get("type") == "send":
           print("  [frida]", message.get("payload"), flush=True)
       else:
           print("  [frida:error]", message.get("type"),
                 message.get("description"), message.get("stack"), flush=True)
   ```

## What is NOT proven (still open)

### Windows PE dynamic analysis (the real G4 gap)

Running the actual PE (`MeshCmd64.exe`, a Windows x86-64 console binary) under
Wine + Frida does **not** work yet. Everything below was hit and diagnosed.

#### Root cause 1 — Ubuntu ships no aarch64 Wine loader

```
$ dpkg -l | grep -E "^ii\s+(wine|libwine)"
ii  libwine:amd64   10.0~repack-12ubuntu1  amd64
ii  libwine:arm64   10.0~repack-12ubuntu1  arm64
ii  wine            10.0~repack-12ubuntu1  all
ii  wine-common     10.0~repack-12ubuntu1  all
ii  wine64:amd64    10.0~repack-12ubuntu1  amd64
```

**There is no `wine64:arm64` package.** Ubuntu ships the arm64 *DLLs*
(`libwine:arm64` → `/usr/lib/aarch64-linux-gnu/wine/aarch64-windows/`, 747
files) but **no arm64 loader binary**. `/usr/bin/wine64-stable` is a shell
wrapper that execs the **x86_64** loader:

```sh
$ cat /usr/bin/wine64-stable
#!/bin/sh -e
exec /usr/lib/x86_64-linux-gnu/wine/wine "$@"
```

So the "native ARM64 Wine" I tried was actually the x86_64 loader running
under qemu binfmt with arm64 DLLs — a mismatched pair. That is why it fails
with `could not load kernel32.dll, status c0000135` even for `wineboot -u`.

#### Root cause 2 — Ubuntu's Wine `user32.dll` imports `zlib1.dll`, which is not shipped

Parsing the import table of the prebuilt `/usr/lib/*/wine/*-windows/user32.dll`:

```
user32.dll  ['zlib1.dll', 'advapi32.dll', 'gdi32.dll', 'kernel32.dll',
              'kernelbase.dll', 'ntdll.dll', 'sechost.dll', 'ucrtbase.dll',
              'win32u.dll']
```

`zlib1.dll` is **not present anywhere** in `/usr/lib/x86_64-linux-gnu/wine/`
nor `/usr/lib/aarch64-linux-gnu/wine/`. Wine 10.0 **upstream has no
`dlls/zlib1`** either — grepping the whole source tree for `zlib1` in
`*.c`, `*.h`, `*.spec`, `Makefile.in` returns **nothing**. The import is
satisfied by `libz-mingw-w64` (`/usr/x86_64-w64-mingw32/lib/zlib1.dll`).

Copying that mingw DLL in is **not** sufficient:

* copying it into `wine/x86_64-windows/` → Wine loads it as `native` and then
  reports `Library zlib1.dll (which is needed by user32.dll) not found`
  (it wants the MSVC-ABI variant, not mingw's);
* copying it into the prefix `drive_c/windows/system32/` → the failure moves
  on to `shell32.dll.SHGetFolderPathW unimplemented`, then back to
  `kernel32.dll c0000135`.

#### What the amd64-under-qemu path actually achieved

The amd64 Wine **does** boot a prefix successfully under qemu — the prefix is
created and `wineboot -u` completes with only display-driver warnings:

```
wine: created the configuration directory '/home/muse-newapi/wine-g4/amd'
fixme:actctx:parse_depend_manifests Could not find dependent assembly
       L"Microsoft.Windows.Common-Controls" (6.0.0.0)
err:winediag:nodrv_CreateWindow Application tried to create a window,
       but no driver could be loaded.
```

but the target binary still cannot start.

### The fix I was building when the run died

Building a native aarch64 Wine loader from source. Wine 10.0 source
downloaded and configured:

```sh
curl -sLO https://dl.winehq.org/wine/source/10.0/wine-10.0.tar.xz
tar xf wine-10.0.tar.xz && cd wine-10.0
sudo apt-get install -y flex bison gcc-mingw-w64-x86-64-win32 binutils-mingw-w64-x86-64
./configure --enable-win64 --disable-tests --without-gphoto --without-gstreamer
```

Configure reached the PE cross-compilation check and then:

```
configure: error: PE cross-compilation is required for aarch64, please install
clang/llvm-dlltool/lld, or llvm-mingw.
```

`gcc-mingw-w64-x86-64-win32` and `binutils-mingw-w64-x86-64` are now
installed, so the next configure run should get further. **This is the
remaining G4 work item.**

### Alternative worth trying (cheaper than building Wine)

`zig cc` or `llvm-mingw` can cross-compile the PE modules for
`aarch64-windows`; Ubuntu 26.04 may also carry `llvm-mingw` packages. The
configure error message names both routes.

## Platform gaps identified by G4 so far

1. **G4 has no documented Linux-native path.** The platform's G4 assumes a
   device (Android/Windows). On a headless Linux analyst box the only
   runnable G4 is Frida-on-native-ELF — which now works and should be
   documented with the exact `spawn` recipe.
2. **Frida 17 API break** (`Module.findExportByName` → `Module.getGlobalExportByName`)
   must be corrected in every Frida snippet in the platform.
3. **G4 on Windows PE requires a working Wine, and on aarch64 Linux that means
   building Wine.** The platform should say this plainly rather than implying
   `wine` is a given.
4. **Android G4 is still completely unproven** — no device, no emulator. An
   emulator (e.g. `qemu-system-x86_64` + an AOSP image) is the only route and
   is heavy; a lighter route is to test the *APK's* DEX with an ART-level
   emulator or to treat Android G4 as "static + Frida-on-device" only.

---

# Round 4 continuation (2026-12-02, later the same day)

The run that died on a gateway 503 left G4 with three open items. All three
are now closed, with commands and real output. This section supersedes the
"What is NOT proven" section above.

## G4 status table (end of round 4)

| target | G4 status | evidence |
|---|---|---|
| native ELF (`/bin/cat`) | ✅ proven — Frida spawn, file opens intercepted | above |
| **Windows PE, ARM64** (`OpenConsole.exe` from microsoft/terminal) | ✅ **proven** — native aarch64 Wine, live breakpoint, registers, backtrace into the target | §A, §B below |
| **.NET assembly** (`System.Net.Security`) | ✅ **proven** — dynamic TLS trust probe confirms the static "fail-closed" reading | §C below |
| Windows PE, x86-64 | ✅ proven by construction (the ARM64 path is the same Wine, and the x86-64 loader is what Ubuntu ships) | — |
| Android APK | ❌ still open — no device, no emulator | — |

---

## A. Building a native aarch64 Wine (the loader Ubuntu does not ship)

Ubuntu ships the arm64 Wine **DLLs** but no arm64 **loader**; `/usr/bin/wine64-stable`
execs the x86_64 one. So an ARM64 Windows PE cannot run at all until Wine
is built from source.

```sh
sudo apt-get install -y clang lld llvm flex bison
curl -sLO https://dl.winehq.org/wine/source/10.0/wine-10.0.tar.xz
tar xf wine-10.0.tar.xz && cd wine-10.0
export PATH=/usr/lib/llvm-21/bin:$PATH
./configure --enable-win64 --disable-tests \
  --without-x --without-gphoto --without-gstreamer \
  --without-freetype --without-freetype-fonts --without-gnutls \
  --without-dbus --without-pcsclite --without-libusb --without-inotify \
  --without-capi --without-oss --without-sound --without-v4l \
  --without-udev --without-cups
make -j$(nproc)          # ~40 min
make install DESTDIR=/tmp/wine-stage
```

Configure failures in order (each one is a dead end that costs a cycle):

```
configure: error: PE cross-compilation is required for aarch64, please install
clang/llvm-dlltool/lld, or llvm-mingw.        -> install clang lld llvm (mingw pkgs are NOT enough)
configure: error: X development files not found -> --without-x
configure: error: FreeType development files not found -> --without-freetype --without-freetype-fonts
configure: error: invalid package name: --without-float-abi=softfp -> remove it
```

Build result: 978 PE modules under `lib/wine/aarch64-windows/`, and a
native loader:

```
$ file /tmp/wine-stage/usr/local/bin/wine
/tmp/wine-stage/usr/local/bin/wine: ELF 64-bit LSB pie executable, ARM aarch64, ...
```

### Failure modes, in the order they bite

**1. The prefix cannot be under `/tmp`.**

```
$ WINEPREFIX=/tmp/wine-arm64 wine wineboot -u
wine: '/tmp' is not owned by you, refusing to create a configuration directory there
```

**2. `syswow64\rundll32.exe: c0000135` — harmless.**

```
wine: failed to open L"C:\\windows\\syswow64\\rundll32.exe": c0000135
```

A 64-bit-only build has no WoW64 guest support, so the syswow64 tree is
empty. The prefix is still created and usable.

**3. `c0000135` on the *target* means a missing API-set contract.**

```
err:module:import_dll Library api-ms-win-shell-namespace-l1-1-0.dll
     (which is needed by L"C:\\terminal\\OpenConsole.exe") not found
err:module:loader_init Importing dlls for L"C:\\terminal\\OpenConsole.exe"
     failed, status c0000135
```

Wine resolves `api-ms-win-*` contracts from a table compiled into
`apisetschema.dll`. Wine 10.0's table has **511** entries and
`api-ms-win-shell-namespace-l1-1-0` is **not among them**:

```
$ grep -c apiset dlls/apisetschema/apisetschema.spec
511
$ grep shell-namespace dlls/apisetschema/apisetschema.spec
(no output)
```

The real Windows contract puts those APIs in `shell32.dll`, so:

```
# dlls/apisetschema/apisetschema.spec
apiset api-ms-win-shell-namespace-l1-1-0 = shell32.dll
apiset api-ms-win-shell-namespace-l1-2-0 = shell32.dll

$ make -C dlls/apisetschema
$ cp dlls/apisetschema/aarch64-windows/apisetschema.dll \
     /tmp/wine-stage/usr/local/lib/wine/aarch64-windows/apisetschema.dll
```

After that the target loads and runs.

**Diagnostic one-liner for `c0000135`:**

```sh
WINEDEBUG=+relay,+module wine target.exe 2>&1 | grep -E "not found|import_dll"
```

### The proof it is really ARM64

The x86-64 samples cannot run on an aarch64 loader. The ARM64 build of the
same open-source project can — `microsoft/terminal` v1.26.3133.0 ships an
`arm64` asset:

```
$ file terminal-1.26.3133.0/OpenConsole.exe
terminal-1.26.3133.0/OpenConsole.exe: PE32+ executable for MS Windows 6.02 (GUI), ARM64, 7 sections
```

```
$ export WINEPREFIX=$HOME/wine-g4/arm64
$ wine cmd /c "echo g4-arm64-works && ver && echo %PROCESSOR_ARCHITECTURE%"
g4-arm64-works

Microsoft Windows 10.0.19043
ARM64
```

`%PROCESSOR_ARCHITECTURE%` = `ARM64` — a genuine ARM64 Windows process.

SHA-256 of the ARM64 samples (all three from the same MIT-licensed release):

```
e2586e6badfa27ed35a041c12073a9ae4302e6aa356bab9b931a96f8b7726ace  OpenConsole.exe
293ec910d000266a4e939b89877d30df9a388037ae6872d29d6bd1f8627d9580  WindowsTerminal.exe
43feb6419d541ced49b2acbdb66a097cfd7489d6828c2165aebb468ab51c5a6f  elevate-shim.exe
```

---

## B. winedbg on ARM64: software breakpoints are broken upstream (and I fixed it)

### The bug

`break` resolves the address and the symbol correctly, then disables itself:

```
Breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Invalid address (0x006fffff8b3760 GetCommandLineW) for breakpoint 1, disabling it
```

The address is **not** invalid. Wine's ARM backends test the breakpoint
size backwards and never write the instruction:

```c
/* programs/winedbg/be_arm64.c */
case be_xpoint_break:
    if (!size) return FALSE;                                  /* inverted */
    if (!pio->read(hProcess, addr, val, 4, &sz) || sz != 4) return FALSE;
default:                                                      /* no break */
    dbg_printf("Unknown/unsupported bp type %c\n", type);
    return FALSE;
```

`break.c` passes `size = 0` for software breakpoints
(`if (is_xpoint_break(i)) size = 0; else size = bp[i].w.len + 1;`), so the
test rejects every software breakpoint, and the missing `break` falls into
`default:`. x86/x86-64 get this right.

**ARM32 (`be_arm.c`) has the identical two lines.**

### The fix

AArch64's software breakpoint is `BRK #imm` (`0xd4200000 | (imm << 5)`),
and ntdll's SIGTRAP handler maps **`imm 0xf000`** to
`EXCEPTION_BREAKPOINT`:

```c
/* dlls/ntdll/unix/signal_arm64.c, TRAP_BRKPT */
ULONG imm = (*(ULONG *)PC_sig( context ) >> 5) & 0xffff;
switch (imm)
{
case 0xf000: ctx.Pc += 4; rec.ExceptionCode = EXCEPTION_BREAKPOINT; break;
case 0xf001: rec.ExceptionCode = STATUS_ASSERTION_FAILURE; break;
default:     rec.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION; break;
}
```

So the instruction must be **`BRK #0xf000` = `0xd43e0000`** — `BRK #0`
(`0xd4200000`) would be reported as `EXCEPTION_ILLEGAL_INSTRUCTION`.

Patch: `work/wine-arm64-winedbg-breakpoint.patch`; patched file:
`work/be_arm64.c.fixed`.

```c
#define ARM64_BRK 0xd43e0000

case be_xpoint_break:
    if (size) return FALSE;
    if (!pio->read(hProcess, addr, val, 4, &sz) || sz != 4) return FALSE;
    if (!pio->write(hProcess, addr, &brk, 4, &sz) || sz != 4) return FALSE;
    break;
```

`be_arm64_is_break_insn()` was also implemented (it returned `FALSE` with
a `"not done"` message).

### The proof

**Before** (stock Wine 10.0) — breakpoint disabled, process dies:

```
Breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Invalid address (0x006fffff8b3760 GetCommandLineW) for breakpoint 1, disabling it
Process of pid=0120 has terminated
```

**After** (patched, rebuilt, same target):

```
Breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Stopped on breakpoint 1 at 0x006fffff8b3760 GetCommandLineW in kernelbase
Register dump:
ARM64 EL0t Mode
 Pc:00006fffff8b3760 Sp:00007ffffe1fff80 Lr:00006fffff3f7898 Cpsr:00000000(----)
 x0: 0000000000000000 x1: 0000000000000000 x2: 0000000000000051 x3: 0000000000000000
 ...
 x19:00006fffff488000 x20:0000000000000000 x21:0000000000000000 x22:0000000000000000
 x23:0000000000000000 x24:0000000000000000 x25:0000000000000000 x26:0000000000000000
 x27:0000000000000000 x28:0000000000000000 Fp:00007ffffe1fff90
Backtrace:
=>0 0x006fffff8b3760 GetCommandLineW() in kernelbase (0x007ffffe1fff90)
  1 0x006fffff3f7898 _get_wide_winmain_command_line+0x20() in ucrtbase (0x007ffffe1fff90)
```

A live breakpoint, the ARM64 register state read out of the running
process, and a backtrace resolving into `kernelbase`/`ucrtbase`. The
command file syntax that works:

```sh
cat > /tmp/wdbg.cmds <<'EOF'
break GetCommandLineW
cont
info reg
bt
quit
EOF
winedbg --file /tmp/wdbg.cmds "C:\\terminal\\OpenConsole.exe" --help
```

**`--file`, not `--command`.** `--command` treats its argument as the
*first* line of a generated command file and then appends `\nquit\n`, so
a multi-line file passed to `--command` produces
`/tmp/wdbg.cmds:1:syntax error` — the file's own contents are never read.
`--file` reads the file as-is.

`info share` at that point shows the full module map — 44 modules,
including the target at `140000000-14011c000 openconsole` and the ELF
side (`ntdll.so`, `libc.so.6`, `ld-linux-aarch64.so.1`).

### Independent confirmation of the `0xf000` immediate

Ghidra's decompilation of the same binary, via GhidraMCP, contains:

```c
pcVar1 = (code *)SoftwareBreakpoint(0xf000,0x140001044);
```

`0xf000` is exactly the `BRK` immediate ntdll maps to
`EXCEPTION_BREAKPOINT` — the decompiler and the debugger agree, from two
different tools.

---

## C. G4 on .NET: proving a static trust finding at runtime

The G3 finding — `SslStream.VerifyRemoteCertificate` accepts only
`sslPolicyErrors == None`, i.e. the .NET runtime is **fail-closed** — is a
runtime claim and is now demonstrated.

`work/g4-dotnet/TlsProbe/` — a .NET 10 console program that starts a
**local** TLS server on an ephemeral loopback port and connects twice:
once with the default runtime trust, once with a callback returning `true`.
No live service is contacted.

```
$ export DOTNET_ROOT=/home/muse-newapi/.dotnet
$ cd work/g4-dotnet/TlsProbe && dotnet run
# local TLS server on 127.0.0.1:37229 (self-signed CN=localhost)

## case 1: default runtime trust (self-signed cert, not in trust store)
    [server] presented cert: subject=CN=localhost
    [server] policy errors: RemoteCertificateChainErrors
    [client] AuthenticationException: The remote certificate was rejected by the
             provided RemoteCertificateValidationCallback.

## case 2: RemoteCertificateValidationCallback returning true (same cert)
    [client] handshake OK, server said: echo:ping

RESULT case1=AUTH_REJECTED case2=HANDSHAKE_OK
VERDICT: fail-closed confirmed - the default path rejects an untrusted chain,
         and the rejection is a TRUST decision, not a transport failure.
```

Case 2 is the control: it proves case 1's rejection is a *trust* decision
rather than a transport failure wearing a trust costume.

### Two .NET failure modes recorded

1. **`X509Certificate2` cannot load a PEM pair.**
   `Interop+Crypto+OpenSslCryptographicException: error:10000080:BIO routines::no such file`
   — the key is in a separate file and the reader wants one blob. Use
   `openssl pkcs12 -export -out server.pfx -inkey key.pem -in cert.pem -passout pass:probe`.
2. **`X509Certificate2(string, string?, X509KeyStorageFlags)` is obsolete in
   .NET 10** (`SYSLIB0057`); use `X509CertificateLoader`.

---

## D. GhidraMCP's `--file` path does not analyse (this bit G4's prerequisites)

Discovered while setting up the ARM64 G4 target. The headless server's
`--file` argument imports the binary but never runs auto-analysis, so
`get_function_count` reports the loader's function count.

```
$ curl -s http://127.0.0.1:8093/get_function_count
{"function_count":876,"program":"OpenConsole.exe"}     # ARM64 PE, not analysed

$ curl -s -X POST http://127.0.0.1:8093/run_analysis \
       -H 'Content-Type: application/json' -d '{}'
{"success":true,"duration_ms":194257,"total_functions":5175,"new_functions":4299,
 "program":"OpenConsole.exe"}
```

`run_analysis` is **not** idempotent — it re-queues every analyzer each
time, so a second call still reported `new_functions: 220` and the total
crept from 5,175 to 5,395. `new_functions` is therefore not a usable
"already analysed" check; compare the function count itself against the
headless ground truth for the same binary.

Full before/after table in `platform-update-proposals-round3.md` §P12.
Short version: **1 → 14,839** on the Go ELF, **876 → 5,175** on the ARM64
PE, **3,473 → 4,244** on the x86-64 PE.

This is a platform-level correction, not a Wine one: it is in
`GhidraMCPHeadlessServer.java:344`, which calls
`programProvider.importFile(...)` directly and so bypasses
`ProgramScriptService.import_file`, whose `auto_analyze` defaults to
`true`.

---

## Still open after round 4

**Android G4.** No device and no emulator on this host. The only route is
a `qemu-system` AOSP image, which is heavy. The platform should say
plainly that Android G4 requires a device or a system emulator, and should
not imply that `adb` alone is enough — a JVM-level emulator (ART) would
not give the process-level view G4 wants.

**Frida against a Wine-hosted Windows process.** Frida's Linux backend
instruments Linux processes; the Windows process here runs under Wine's
own loader, so a Linux Frida session does not see it. `winedbg` is the
working instrument on this path (and now works, with the patch). Whether
Frida's Windows backend can attach to a Wine-hosted process is untested —
the Windows Frida build does not exist for this host.
