# Validated tool findings — `1llu50ry/Decompile` MCP server

Repo: https://github.com/1llu50ry/Decompile
npm: `decompile` (v0.0.1) · License: MIT · Stars: 634 · last push 2026-11-30
(verified via GitHub API 2026-12-02)

**This is the single most useful new tool found for the platform.** It is one
MCP server that exposes **321 tools** covering the entire gate chain: r2 (20),
frida (13), gdb (13), lldb (15), x64dbg (9), ghidra (7), pe (11), ilspy (4),
dnspy (5), plus memory (8), pcap (4), emu (3), and a 6,088-entry skill library
with 193 plugins.

Everything below was found by **running it**, not by reading its README.

---

## Install / run — the exact working sequence

```sh
# 1. Node >= 24 is REQUIRED
curl -fsSL https://fnm.vercel.app/install | bash
export FNM_DIR="$HOME/.local/share/fnm"; export PATH="$FNM_DIR:$PATH"
eval "$(fnm env --shell bash)"; fnm install 24; fnm use 24
node --version    # v24.23.0

# 2. The npm tarball CANNOT run the server — clone and build instead
git clone --depth 1 https://github.com/1llu50ry/Decompile.git decompile-src
cd decompile-src && npm install && npm run build      # -> dist/index.js

# 3. Serve over HTTP
MCP_TRANSPORT=http MCP_HTTP_PORT=7777 node dist/index.js
curl -s http://127.0.0.1:7777/healthz
# {"status":"ok","pid":...,"uptime":...,"version":"0.0.1","auth":"off"}
```

### Failure mode 1 — `npm install decompile` gives you a broken server

The published tarball contains `bin/` and `db/` but **no `src/` and no
`tsconfig.json`**. Therefore:

* `npm run build` fails with `sh: 1: tsc: not found` (no devDependency
  typescript), and after `npm install` it fails again because `tsc` runs with
  **no tsconfig** and just prints its `--help`.
* `decompile serve` dies with
  `Error: Cannot find module '.../node_modules/decompile/dist/index.js'`.

**The CLI half works from npm, the server half does not.** Install the CLI from
npm if you only want `analyze`/`inspect`; clone the repo if you want the MCP
server. The platform must say this explicitly or every user hits it.

### Failure mode 2 — Node version gate is real

```
decompile requires Node.js >=24.0.0; this process runs Node.js 22.23.4.
```

Node 22 is still the distro default on Ubuntu 26.04. The error message names
fnm, so the fix is discoverable — but the platform should list the Node >= 24
requirement as a hard prerequisite.

### Failure mode 3 — `doctor` is the fastest readiness check

```sh
npx decompile doctor
```

Real output:

```
## runtime
  + node >= 24: node 24.23.0
  + skills.db present: .../decompile/db/skills.db
  - dist/index.js built: run `npm run build`
  + skills count: 6088
  + plugins count: 193
## agents
  ~ claude_code installed, not registered: /home/muse-newapi/.claude.json
4/5 runtime checks passed · 0 agent(s) registered, 2 detected but not registered.
```

Run this first. It names the missing piece directly.

---

## Finding 1 — the HTTP server accepts exactly ONE client, ever

**Severity: high. This blocks any concurrent or repeated use of the server.**

```sh
# client A connects and works
# client B (even after A disconnects) gets:
HTTP 500: transport error: Already connected to a transport.
Call close() before connecting to a new transport, or use a separate
Protocol instance per connection.
```

Root cause, in `src/index.ts`:

```ts
const sessionId = (req.headers["mcp-session-id"] as string | undefined) ?? randomUUID();
let transport = transports.get(sessionId);
if (!transport) {
  transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => sessionId });
  transports.set(sessionId, transport);
  await server.connect(transport);          // <-- one `server` object, many transports
  transport.onclose = () => transports.delete(sessionId);
}
```

A single MCP `Server` instance can hold only one transport. Every *new*
session id calls `server.connect()` again, which throws. `DELETE /mcp` (the
spec-mandated session-termination verb) does **not** help — verified:

```sh
curl -X DELETE -H "Mcp-Session-Id: <sid>" http://127.0.0.1:7777/mcp
# -> HTTP 500 transport error: Already connected to a transport.
```

`transport.onclose` only removes the entry from the `transports` map; it never
disconnects the `Server`.

**Practical consequence for the platform:** the server is a **one-shot**
resource. Every MCP client session requires a **process restart**. The
platform's workbench must therefore treat "start MCP server → run a batch of
tools → stop it" as the unit of work, not "connect and stay connected".

Workaround used here: `tools/restart_decompile.sh` kills `dist/index.js` and
restarts it, then polls `/healthz` until it reports `ok`.

> Note: the `pkill` pattern must match the **whole** process, not just
> `decompile-src/dist/index.js` — the process command line is only
> `node dist/index.js` because the cwd is the repo.

---

## Finding 2 — `r2_functions` always returns empty (two compounding bugs)

`r2_functions` returned **empty text** for a PE that has 4,704 functions.

### Bug 2a — the `~{...}` JSON filter breaks the array brackets

`src/native-r2.ts:149`

```ts
const [ , list ] = await r2Bulk(path, ["aaa", `aflj~{[0:${limit}]}`], { timeoutMs: 180_000 });
```

r2's `~{...}` filter is a *line* filter with a JSON-path-ish syntax; applied to
`aflj` it returns the **bare objects without the enclosing `[` `]`**:

```sh
$ r2 -q -c 'aaa; aflj~{[0:500]}' MeshCmd64.exe | head -c 60
{"addr":5370651228,"name":"entry0","size":394,"is-pure":"fal
```

That is **not valid JSON**. Without the filter it is valid:

```sh
$ r2 -q -c 'aaa; aflj' MeshCmd64.exe | python3 -c 'import sys,json;print(len(json.load(sys.stdin)))'
4704
```

### Bug 2b — the `###R2SEP###` sentinel is silently dropped after JSON commands

`r2Bulk` joins commands with `; ?e ###R2SEP###` and splits the output on that
marker. The marker never appears:

```sh
$ r2 -q -c 'aaa; aflj; ?e ###R2SEP###' MeshCmd64.exe | grep -c '###R2SEP###'
0
```

`?e` only loses its argument when the **preceding** command produced JSON.
Isolated:

```sh
$ r2 -q -c '?e ###R2SEP###' ...            # prints ###R2SEP###
$ r2 -q -c 'iI; ?e BBB' ...                # prints BBB      (plain-text command)
$ r2 -q -c 'iIj; ?e "###R2SEP###"' ...     # prints the marker (quoted!)
```

`echo ###R2SEP###` is also lost. **Quoting the argument is the fix.**

### Verified fix

```sh
r2 -q -e scr.color=0 -c 'aaa; aflj; ?e "###R2SEP###"' MeshCmd64.exe
```

→ 2 parts, part[0] is a **valid JSON array of 4,704 functions**
(`first=entry0`, `last=method.std::exception.virtual_8`).

Both fixes are needed: quote the sentinel **and** drop the `aflj~{...}`
filter (filter in the caller instead).

---

## Finding 3 — `r2_entropy_sections` returns a graph, not entropy numbers

The tool is named `r2_entropy_sections` and documented as "per-section Shannon
entropy (packed sections have entropy > 7.0)". It actually runs `r2 p=e`, which
is r2's **entropy *graph*** — a bar chart of the whole file at 256-byte steps:

```
0x140001000 000 00b4 │████████████████████████████████████
0x140001100 001 00ab │██████████████████████████████████
...
```

The response was **477,255 characters** for one 4 MB binary — unusable
through an MCP client and not the promised data. The numbers a G5 decision rule
needs (per-section entropy) are available another way:

* `pe_parse` already returns **per-section entropy** as numbers
  (`.text entropy=6.46`, `.rdata entropy=6.45`, …) — use that.
* `entropy_scan` (separate tool) gives sliding-window entropy, which is what
  actually located the packed blob (see below).

`p=e @ section..rdata` scopes the graph to one section but is still a graph.

---

## Finding 4 — `r2_crypto_signatures` prints r2's help instead of scanning

It runs `r2 /c`, which is the **help topic** for the crypto search family:

```
# r2_crypto_signatures ...
Usage: /c  Search for crypto materials
| /ca[?] [algo]           search for keys expanded in memory ...
```

The working command is **`/ck`** (well-known constant tables):

```sh
$ r2 -q -e scr.color=0 -c '/ck' MeshCmd64.exe
0x14024ac50 hit4_0 d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2
0x14024c430 hit3_0 67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b
0x1402700c0 hit2_0 00000000963007772c610eeeba51099919c46d078ff46a7035a563e9a395649...
```

The `hash_identify` tool (separate) gives the same class of result with
clearer labelling — it identified **SHA-256 (6 hits), SHA-512 (6 hits), MD5
(2 hits)** in the binary, with offsets. The platform should use
`hash_identify`, not `r2_crypto_signatures`, until the latter is fixed.

---

## Finding 5 — `pe_parse` mis-reports the overlay size on every signed PE

`pe_parse` on the signed PE reported:

```
- overlay=821624 bytes
- authenticode=8976 B @ 0x40f668
```

Those two lines contradict each other: `0x40f668 + 8976 = 0x411978` is
**exactly the file size**. There is no overlay at all.

The tool computes `overlay = file_size − last_section_raw_end`, which ignores
the Authenticode certificate table (a legitimate file tail). Verified on both
targets:

| file | size | last section raw end | cert table end | tool "overlay" | true overlay |
|---|---|---|---|---|---|
| MeshCmd64.exe | 0x411978 | 0x349000 | 0x411978 | 821,624 | **0** |
| Microsoft.NodejsTools.WebRole.dll | 0x8308 | 0x4400 | 0x8308 | 16,136 | **0** |

Correct computation (LIEF, verified):

```python
lastend = max(s.pointerto_raw_data + s.sizeof_raw_data for s in pe.sections)
cert_end = max(dd.rva + dd.size for dd in pe.data_directories
               if 'CERTIFICATE' in str(dd.type))
true_overlay = max(0, filesize - max(lastend, cert_end))
```

**Why it matters:** a non-zero overlay on a signed binary is a classic
"appended payload" signal. Reporting 821 KB of phantom overlay on every signed
binary will produce false positives in any G5 triage that keys on it.

---

## What the tools got RIGHT (verified useful)

### `pe_parse` — the best single G1 tool found

One call returns: machine/bits, timestamp (ISO), entry RVA, image base,
sizeOfImage, subsystem, `dllCharacteristics` flags
(`HIGH_ENTROPY_VA|DYNAMIC_BASE|NX_COMPAT|TERMINAL_SERVER_AWARE`),
Authenticode blob size + offset, per-section VA/VSz/RawSz/chars/**entropy**,
and **every import per DLL**.

Compare with the hand-rolled `tools/pe_info.py` in this repo — `pe_parse`
returns more, in one call, with correct `is_dll` semantics.

### `entropy_scan` — this is what found the packed blob

```sh
# entropy_scan /home/muse-newapi/platform-improve/work/targets/MeshCmd64.exe
size=4266360 window=4096 step=4096
max H=7.994 @ 0x229000
windows >= 7.2: 16
- 0x229000  H=7.994
- 0x24a000  H=7.242
...
- 0x411000  H=7.681
```

**Independently confirmed** with plain Python (Shannon entropy over the same
window):

```python
w = d[0x229000:0x229000+4096]
H = -sum((v/len(w))*math.log2(v/len(w)) for v in Counter(w).values())
# 7.994  -- matches exactly
```

Mapping the offset to a section (LIEF): `0x229000` is inside **`.rdata`**
(raw range 0x206a00–0x2fee00), i.e. *not* overlay and *not* code — it is
embedded data.

**The blob is encrypted or uses a custom codec.** I tested and ruled out every
standard container:

* `1f 8b` at 0x230441 — **not gzip**: byte 3 is `0x36`, and
  `gzip.GzipFile().read()` fails with `BadGzipFile('Unknown compression method')`.
* `zlib` at 0x2f86ac / 0x2f86bc — fails with `invalid block type`.
* `78 9c` at 0x2f86ac/0x2f86bc — same.
* No zlib/raw-deflate/gzip decompressor matched at 0x229000 or 0x230441.

This is exactly the G5 case the platform needs a decision rule for: **high
entropy inside `.rdata`, with no recognizable container, is the signature of
encrypted/compressed embedded data**, and the follow-up is "find the decryptor
in the code", not "run upx".

### `apk_scan` — good APK triage

```sh
# APK: /home/muse-newapi/platform-improve/work/targets/meshagent_android.apk
- AndroidManifest.xml: present
- DEX files: classes.dex, classes2.dex, classes3.dex
- native ABIs: (none)
- APK Sig Block v2+: yes
- META-INF: ... (full listing)
```

This matches what I established by hand with `unzip -l` (3 DEX, **zero** native
`.so`) and adds the **APK Signature Scheme v2+ block** check, which `unzip`
cannot see.

### `file_identify` — format sniffing with magic evidence

```
head=504B0304000000000800210821029829
matches: ZIP/APK/JAR
```

### `aob_scan` — works, and the result is meaningful

Pattern `48 83 EC 28` (the x64 function prologue `sub rsp, 0x28`) → **32
matches**, at 0x1134, 0x2118, 0x2250, … 0x1e44c. These match the prologue
visible in the r2 disassembly of `entry0`.

### `string_extract` — works

15,213 strings of length ≥ 8 from the PE, with file offsets.

### Wrong-format inputs give clean errors (good behaviour)

```
elf_parse error: Not an ELF
dex_parse error: Not a DEX
wasm_parse error: Not WASM
```

each with `isError=true`. A platform tool table should record these as the
expected non-zero-exit path, not as failures.

---

## Recommended platform changes

1. **Add `1llu50ry/Decompile` as the platform's default MCP workbench**, with
   the caveat that it needs **git clone + build**, not `npm install`.
2. **Document the one-client-per-process constraint** and make
   "restart the server between client sessions" a standard platform step.
3. **Prefer `pe_parse` / `hash_identify` / `entropy_scan` / `apk_scan` over
   `r2_entropy_sections` / `r2_crypto_signatures`** until those two are fixed.
4. **Adopt the quoted-sentinel trick** (`?e "###R2SEP###"`) in any platform
   script that chains r2 commands and needs to separate their output.
5. **Never trust a non-zero overlay on a signed PE** without checking the
   certificate table end.

## Bugs worth reporting upstream

| # | Component | Symptom | Suggested fix |
|---|---|---|---|
| 1 | HTTP transport | one client ever; `server.connect()` per session id | use one `Server` per session, or a stateless `sessionIdGenerator: undefined` transport |
| 2 | `r2_functions` | always empty | quote the `###R2SEP###` sentinel; drop the `aflj~{...}` filter |
| 3 | `r2_entropy_sections` | 477 KB graph instead of numbers | return per-section entropy numbers, or call `entropy_scan` |
| 4 | `r2_crypto_signatures` | prints `/c` help | use `/ck` (or `/cd` for certs) |
| 5 | `pe_parse` | phantom overlay on signed PEs | subtract `max(last_section_end, cert_table_end)` |
