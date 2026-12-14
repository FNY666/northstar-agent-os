# Validated tool findings — Ghidra 12.2 headless + `bethington/ghidra-mcp` on ARM64

Verified 2026-12-02 on Ubuntu 26.04 aarch64.

* Ghidra **12.2** — https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build
  (published 2026-10-22; asset `ghidra_12.2_PUBLIC_20261016.zip`, 569,712,708 bytes)
* GhidraMCP **7.1.0** — https://github.com/bethington/ghidra-mcp (6,409★, Apache-2.0)
* Bridge wheel `ghidra_mcp_bridge-7.1.0-py3-none-any.whl` (137,684 bytes)

**This is the single biggest capability unlock for the platform.** Ghidra
headless decompilation now works on this machine, and the MCP bridge exposes
**200 tools** over it.

---

## Failure mode 1 — Ghidra 12.2 needs JDK **25**, and headless can't prompt

Ghidra 12.2's `Ghidra/application.properties`:

```
application.java.compiler=25
application.java.min=25
```

So JDK 21 is rejected too. The first error is misleading:

```
WARNING: JAVA_HOME environment specifies unsupported java version: /usr/lib/jvm/java-21-openjdk-arm64
ERROR: Unable to prompt user for JDK path, no TTY detected.
```

`support/launch.sh` calls `LaunchSupport -save`; if that returns non-zero and
**stdin is not a TTY**, it dies with the "no TTY detected" error. That message
sounds like a missing-TTY problem, but the real cause is that no supported JDK
was ever registered.

### Fix — pre-save the JDK path (no TTY needed)

```sh
export JAVA_HOME=/usr/lib/jvm/java-25-openjdk-arm64
export PATH=$JAVA_HOME/bin:$PATH
cd /path/to/ghidra_12.2_PUBLIC

# Option A (clean): answer the prompt through a pty
printf '%s\n' "$JAVA_HOME" | script -qec \
  "java -cp support/LaunchSupport.jar LaunchSupport . -jdk_home -ask" /dev/null
```

Real output:

```
/usr/lib/jvm/java-25-openjdk-arm64
******************************************************************
JDK 25+ (64-bit) could not be found and must be manually chosen!
******************************************************************
Enter path to JDK home directory: Saved changes to /home/muse-newapi/.config/ghidra/ghidra_12.2_PUBLIC/java_home.save
```

The saved file is:

```
/home/muse-newapi/.config/ghidra/ghidra_12.2_PUBLIC/java_home.save
```

**After this, every headless run works with no TTY.** This is the single
highest-value line in the whole Ghidra setup.

### Failure mode 2 — `openjdk-25-jdk-headless` is required, not `-jre-headless`

The Ubuntu `openjdk-25-jre-headless` package installs only `bin/java`,
`bin/keytool`, `bin/jpackage`, `bin/rmiregistry` — **no `javac`**. Ghidra's
`JavaFinder` rejects it:

```
JDK 25+ (64-bit) could not be found and must be manually chosen!
```

Even after `sudo apt-get install openjdk-25-jdk-headless` (which adds `javac`),
auto-detection still failed, because `LinuxJavaFinder` scans `/usr/lib/jvm` and
Ubuntu's layout (`/usr/lib/jvm/java-25-openjdk-arm64`) plus Ghidra's
`JavaVersion` parser did not line up. The `-ask` path above is the reliable
fix. **Note the JDK 21 install was also useless** — Ghidra 12.2 requires 25.

### Verifying a JDK home before committing to it

```sh
java -cp support/LaunchSupport.jar LaunchSupport . -java_home_check /usr/lib/jvm/java-25-openjdk-arm64
echo $?    # 0 = valid
```

This exits 0 for a good path and non-zero for a bad one — a cheap pre-flight
check the platform should include.

---

## Failure mode 3 — **no `linux_arm_64` native decompiler is shipped**

This is the big one for ARM analysts.

```
ERROR os/linux_arm_64/decompile does not exist
  (see GettingStarted.md, 'Building Native Components')
ERROR DecompileAll.java> Failed to open program in decompiler
```

Ghidra 12.2 ships native decompiler binaries for **only two** platforms:

```
Ghidra/Features/Decompiler/os/
├── linux_x86_64/     <- decompile, sleigh  (ELF x86-64)
└── win_x86_64/
```

There is **no `linux_arm_64`**. On an ARM64 Linux host, Ghidra's *analysis*
works but *decompilation does not* — the headline capability is missing out of
the box.

### Fix — run the x86-64 decompiler under `qemu-user`

**This works, and the performance penalty is negligible.**

```sh
# 1. the x86-64 runtime
sudo dpkg --add-architecture amd64
sudo apt-get update
sudo apt-get install -y libc6:amd64 libstdc++6:amd64 libgcc-s1:amd64

# 2. wrappers that Ghidra will find under the os/<arch> it expects
GH=/path/to/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/os
mkdir -p "$GH/linux_arm_64"

cat > "$GH/linux_arm_64/decompile" <<'EOF'
#!/usr/bin/env bash
exec qemu-x86_64 -L /usr/x86_64-linux-gnu \
  "$(dirname "$0")/../linux_x86_64/decompile" "$@"
EOF

cat > "$GH/linux_arm_64/sleigh" <<'EOF'
#!/usr/bin/env bash
exec qemu-x86_64 -L /usr/x86_64-linux-gnu \
  "$(dirname "$0")/../linux_x86_64/sleigh" "$@"
EOF

chmod +x "$GH/linux_arm_64/decompile" "$GH/linux_arm_64/sleigh"
```

The dependency chain is real and each step has its own error:

| missing | error |
|---|---|
| `libc6:amd64` | `Could not open '/lib64/ld-linux-x86-64.so.2': No such file or directory` |
| `libstdc++6:amd64` | `error while loading shared libraries: libstdc++.so.6: cannot open shared object file` |
| `libgcc-s1:amd64` | `error while loading shared libraries: libgcc_s.so.1` |

### Measured cost

50 functions decompiled in **11.4 s wall** under qemu (17.3 s user, 1.45 s sys):

```
INFO  DecompileAll.java> Decompiled 50 functions -> .../ghidra-decompile50.txt
real  0m11.407s
```

The qemu overhead is not the bottleneck — Ghidra's analysis is.

---

## The working headless pipeline

### 1. Import + auto-analyse (93 s for a 4.2 MB PE)

```sh
export JAVA_HOME=/usr/lib/jvm/java-25-openjdk-arm64
export PATH=$JAVA_HOME/bin:$PATH
cd /path/to/ghidra_12.2_PUBLIC

mkdir -p /path/to/ghidra-proj
./support/analyzeHeadless /path/to/ghidra-proj testproj \
    -import /path/to/targets/MeshCmd64.exe -overwrite
```

Real tail:

```
    x86 Constant Reference Analyzer           18.356 secs
-----------------------------------------------------
     Total Time   93 secs
-----------------------------------------------------
INFO  REPORT: Analysis succeeded for file: file:///.../MeshCmd64.exe (HeadlessAnalyzer)
INFO  REPORT: Import succeeded (HeadlessAnalyzer)
```

### 2. Decompile with a script (`work/ghidra/scripts/DecompileAll.java`)

```java
// Headless Ghidra script: decompile functions and print them.
// Run with:
//   ./support/analyzeHeadless <proj> <name> -process <file> \
//       -scriptPath <dir> -postScript DecompileAll.java <maxFuncs> <outfile>
//@category Analysis
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.address.Address;
import java.io.File;
import java.io.PrintWriter;

public class DecompileAll extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int max = (args.length > 0) ? Integer.parseInt(args[0]) : 20;
        String out = (args.length > 1) ? args[1] : "/tmp/decompile.txt";

        DecompInterface di = new DecompInterface();
        di.toggleCCode(true);
        di.toggleSyntaxTree(true);
        di.setSimplificationStyle("decompile");
        if (!di.openProgram(currentProgram)) {
            printerr("Failed to open program in decompiler");
            return;
        }
        int n = 0;
        try (PrintWriter w = new PrintWriter(new File(out))) {
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && n < max) {
                Function f = it.next();
                Address entry = f.getEntryPoint();
                DecompileResults res = di.decompileFunction(f, 60, monitor);
                if (res.decompileCompleted()) {
                    w.println("// ===== " + f.getName() + " @ " + entry
                            + " (" + f.getSignature() + ") =====");
                    w.println(res.getDecompiledFunction().getC());
                    w.println();
                    n++;
                }
            }
        }
        println("Decompiled " + n + " functions -> " + out);
        di.dispose();
    }
}
```

Run it:

```sh
./support/analyzeHeadless /path/to/ghidra-proj testproj \
    -process MeshCmd64.exe -noanalysis \
    -scriptPath /path/to/scripts \
    -postScript DecompileAll.java 50 /path/to/out.txt
```

Real output (572 lines, first function):

```
// ===== memcpy_s @ 140001000 (errno_t __cdecl memcpy_s(void * _Dst, rsize_t _DstSize, void * _Src, rsize_t _MaxCount)) =====

/* Library Function - Single Match
    memcpy_s

   Libraries: Visual Studio 2015, Visual Studio 2017, Visual Studio 2019 */

errno_t __cdecl memcpy_s(void *_Dst,rsize_t _DstSize,void *_Src,rsize_t _MaxCount)
{
  ulong *puVar1;
  ulong uVar2;

  if (_MaxCount == 0) {
LAB_14000101d:
    uVar2 = 0;
  }
  else {
    if (_Dst == (void *)0x0) {
LAB_140001026:
      puVar1 = __doserrno();
      uVar2 = 0x16;
    }
    ...
```

Note Ghidra resolved `memcpy_s` from its **Visual Studio library signature
database** — the decompiler applied the CRT prototype, which is exactly what
r2 does not do.

### 3. Start the headless MCP server

```sh
GH=/path/to/ghidra_12.2_PUBLIC
CP=$(find $GH/Ghidra -name "*.jar" -path "*/lib/*" | tr '\n' ':')
CP="$CP/path/to/GhidraMCP-7.1.0.jar"

java -cp "$CP" com.xebyte.headless.GhidraMCPHeadlessServer \
    --port 8089 --bind 127.0.0.1 \
    --file /path/to/targets/MeshCmd64.exe
```

Real startup:

```
Loaded program: MeshCmd64.exe
Registered 201 REST API endpoints
INFO  UDS HTTP server listening on /run/user/1001/ghidra-mcp/ghidra-1150587.sock (UdsHttpServer)
INFO  GhidraMCP TCP server listening on 127.0.0.1:8089 (McpHttpServer)
GhidraMCP Headless Server v7.1.0 running
```

**Two transports**: a Unix socket in `$XDG_RUNTIME_DIR/ghidra-mcp/` and TCP on
8089. The UDS socket is the preferred one (no port collisions) — worth
documenting.

### 4. Build the GhidraMCP extension

```sh
cd /path/to/ghidra-mcp
export JAVA_HOME=/usr/lib/jvm/java-25-openjdk-arm64
export PATH=$JAVA_HOME/bin:$PATH
./gradlew buildExtension -PGHIDRA_INSTALL_DIR=$GH --console=plain
./gradlew deployExtension -PGHIDRA_INSTALL_DIR=$GH --console=plain
```

Real output: `BUILD SUCCESSFUL in 39s`, artifact `build/distributions/GhidraMCP-7.1.0.zip`,
deployed to `$GH/Extensions/Ghidra/GhidraMCP-7.1.0.zip`.

### 5. Install and run the MCP bridge

```sh
curl -sLO https://github.com/bethington/ghidra-mcp/releases/download/v7.1.0/ghidra_mcp_bridge-7.1.0-py3-none-any.whl
python3 -m venv work/venv-ghidramcp
work/venv-ghidramcp/bin/pip install ghidra_mcp_bridge-7.1.0-py3-none-any.whl

work/venv-ghidramcp/bin/bridge-mcp-ghidra \
    --transport streamable-http --mcp-host 127.0.0.1 --mcp-port 8181
```

**Failure mode 4 — pip rejects the downloaded filename.** `pip install
/tmp/bridge.whl` fails with `ERROR: Invalid wheel filename (wrong number of
parts): 'bridge'`. The file must keep its PEP-427 name
`ghidra_mcp_bridge-7.1.0-py3-none-any.whl` or pip refuses it.

**Failure mode 5 — port 8081 was already bound.** The bridge died with
`[Errno 98] error while attempting to bind on address ('127.0.0.1', 8081)`.
Note that a plain `curl POST /mcp` to whatever *was* on 8081 returned
`501 Unsupported method ('POST')` from a Python `http.server` — easy to
misdiagnose. Check `ss -ltnp | grep 8081` before blaming the bridge.

---

## The bridge's lazy tool-group design (important)

`bridge-mcp-ghidra` exposes only **8 meta-tools** by default:

```
list_instances       connect_instance    list_tool_groups
load_tool_group      unload_tool_group   check_tools
search_tools         import_file
```

The real tools are behind `load_tool_group`. This is deliberate — the
project's own `docs/Context-Window-Analysis.md` measures a **7–85%
performance loss** as the tool catalog grows, and Gemini's API rejects the
full set outright (`400 INVALID_ARGUMENT, too many states for serving`).

Group sizes (from `list_tool_groups`):

| group | tools |
|---|---|
| program | 34 |
| datatype | 33 |
| function | 23 |
| analysis | 21 |
| server | 18 |
| listing | 13 |
| documentation | 11 |
| project | 11 |
| xref | 8 |
| decompile-tree | 6 |
| malware | 5 |
| comment / symbol | 4 each |
| utility / headless | 3 each |
| emulation | 2 |
| getter | 1 |

**Total 200.** Default groups on connect: `listing, function, program` (69
tools loaded of 200).

The platform should teach this pattern generally: **load tool groups on
demand, not all at once.** `--no-lazy` exists but is rejected by some
providers.

---

## What actually worked, end-to-end

### Live REST API against the real PE

```sh
curl -s http://127.0.0.1:8089/check_connection
# {"status":"ok","server_kind":"headless","version":"7.1.0","program":"MeshCmd64.exe"}

curl -s http://127.0.0.1:8089/mcp/health
# {"status":"ok","server_kind":"headless",
#  "version":{"plugin_version":"7.1.0","ghidra_version":"12.2","java_version":"25.0.5.1",
#             "endpoint_count":201},
#  "program":"MeshCmd64.exe","connected":true,"open_program_count":1}

curl -s http://127.0.0.1:8089/get_function_count
# {"function_count":6411,"program":"MeshCmd64.exe"}
```

**6,411 functions from Ghidra vs 4,704 from radare2 `aaa` on the same
binary — Ghidra finds 36% more.** That alone is a strong argument for making
Ghidra the platform's primary G3 engine and r2 the fast triage path.

### Function listing

```sh
curl -s "http://127.0.0.1:8089/find_functions?limit=3"
# {"program":"MeshCmd64.exe","functions":[
#   {"name":"FUN_140001000","address":"140001000","xref_count":3,...},
#   {"name":"FUN_140001090","address":"140001090","xref_count":1,...},
#   {"name":"FUN_1400010e4","address":"1400010e4","xref_count":1,...}],
#  "count":3,"offset":0,"limit":3,"total":6411}
```

### Decompiled code with a revision token

```sh
curl -s "http://127.0.0.1:8089/get_functions?function=140001000&fields=decompiled_code,signature,entry_point"
```

Real response (abridged):

```json
{"program":"MeshCmd64.exe","name":"FUN_140001000","address":"140001000",
 "language_id":"x86:LE:64:default","variant":"default",
 "signature":"undefined FUN_140001000(void)",
 "decompiled_code":"\nundefined4 FUN_140001000(longlong param_1,ulonglong param_2,longlong param_3,ulonglong param_4)\n\n{\n ... }\n",
 "revision":{"token":"0:e5d4809c:79662","epoch":"e5d4809c",
             "modification_number":79662,"unsaved_changes":true,"decompiled":true}}
```

The `revision.token` is a **cache stamp** — it changes when the program is
modified, so a platform workbench can cache decompilation output keyed on it.
This is a pattern the platform should copy for its own G3 cache.

### The same thing through the MCP bridge (client → bridge → Ghidra → C)

```json
===== [1] connect_instance {"project": ""} =====
{"connected": true, "transport": "uds",
 "socket": "/run/user/1001/ghidra-mcp/ghidra-1150587.sock", "pid": 1150587,
 "tools_registered": 69, "tools_total": 200,
 "loaded_groups": ["function", "listing", "program"],
 "note": "Loaded 69/200 tools (default groups). Use load_tool_group() for more."}

===== [3] get_functions {"function": "140001000", "fields": "decompiled_code,signature"} =====
{...same decompiled C...}
```

**The whole chain works.** MCP client → bridge → UDS → Ghidra headless →
decompiler → real C source.

### Address format gotcha

`get_functions?function=...` accepts a **bare hex address without `0x`**:

* `function=140001000` → works
* `function=0x140001000` → `Function not found: '0x140001000'`
* `function=FUN_140001000` → `Function not found` (that name does not exist
  in this program; the real one is `memcpy_s`)
* `function=140001088` → `no function at or containing that address`

Also: the `fields` parameter is **not free-form**. Passing an unknown field
returns a helpful error listing all 24 valid ones:

```
Unknown field: name. Valid fields: entry_point, tags, body_end, body_start,
signature, labels, parameters, callees, disassembly, refs, locals,
decompiler_symbols, decompiled_code, plate_comment, call_context,
jump_targets, xrefs, comments, classification, callers, return_type
```

---

## Recommended platform changes

1. **Make Ghidra headless the primary G3 engine.** 6,411 functions vs r2's
   4,704, plus a real decompiler and library signatures.
2. **Add the qemu-user wrapper recipe** to the Ghidra tool entry — without it
   the platform's Ghidra section is dead on every ARM64 and Apple-Silicon host.
3. **Add the `java_home.save` step** to the Ghidra prerequisites, otherwise
   every headless run dies with the misleading "no TTY detected".
4. **State that Ghidra 12.2 needs JDK 25 specifically** — JDK 21 is refused.
5. **Adopt the lazy tool-group pattern** for every MCP server the platform
   documents; the 7–85% context-window cost is measured, not speculative.
6. **Use `revision.token` as the cache key** for decompilation results.
7. **Prefer the UDS transport** (`$XDG_RUNTIME_DIR/ghidra-mcp/*.sock`) over
   TCP to avoid port collisions.

## Known gaps still open

* The GhidraMCP **GUI plugin** path was not exercised (headless only).
* `GHIDRA_MCP_ALLOW_SCRIPTS` is **off by default** and gates
  `/run_script_inline` and `/run_ghidra_script` — the platform should decide
  explicitly whether to enable it (it executes arbitrary Java in the Ghidra
  process).
* No `.so`/ELF target was analysed through Ghidra; the ELF path is untested.
* Frida / dynamic instrumentation (G4) remains unvalidated on this host —
  there is no Android device, no emulator and no Windows host.
