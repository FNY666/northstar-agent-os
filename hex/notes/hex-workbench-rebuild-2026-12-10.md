# The Hex workbench, rebuilt — 2026-12-10

**What was built:** a real, functional workbench at `platform-improve/workbench/`.
It replaces the static single-page file — the "400 KB `index.html`" that
`codex-hex-workbench.md` says not to rewrite — which was not present on
this host (see "What was NOT on this host" below). It is an application
that talks to the
live 140 API, persists walkthrough answers, executes tools, and makes Tier 0
the hero.

---

## 1. The four defects, and what each one is now

| the defect | before | after |
|---|---|---|
| the real-time API was offline | the page hard-coded an offline state and retried every 30 s | the page probes `/api/health` with backoff and shows one of **four** distinct states: API unreachable / API reachable but worker unavailable / jobs queued / jobs running |
| half the sections were read-only snapshots | sections 05, 08–12 were frozen 2026-12-02 documents | every reference section fetches its document from the API on demand — the three fixed notes by name, and the proposals, briefs and root documents from the **live list** `/api/state` returns |
| walkthrough checkboxes did not persist | they lived in session memory and a refresh cleared them | every answer is a **durable row** in SQLite, written through `PUT /api/cases/<id>/walkthrough`. It survives a refresh, a server restart, and a different browser. |
| the tool graph had no execution | a page of link cards and no execution | the graph has **two tiers**: the tools the server can actually run (real adapter, validated params, bounded timeout, worker, receipt), and the catalogue, which stays a catalogue and says so |

## 2. What is on disk

```
platform-improve/workbench/
  index.html              the shell: left rail, top bar, 14 anchors
  assets/workbench.css    the visual system
  assets/workbench.js     the client
  serve.py                the web server + same-origin reverse proxy
```

`serve.py` does exactly two things: it serves the static files, and it
proxies `/api/*` to `http://127.0.0.1:8899`. The proxy is what makes the
workbench same-origin — the page calls `/api/...` on its own origin, so
there is no CORS dance and no second host to get wrong when the platform
moves. The proxy adds no state and rewrites no payload.

**Why a separate server rather than extending `platform-api.py`:** the
platform API was being edited concurrently by another window (the durable
case/job API). Extending the same file would have been an edit race. The
proxy keeps the two independent while still giving the page a single
origin.

```sh
python3 platform-improve/workbench/serve.py
# -> hex workbench on http://127.0.0.1:8900/   upstream=http://127.0.0.1:8899
```

If port 8900 is taken it walks forward to the next free port and **prints
which one it took** — measured on this host, where 8900 is held by a `node`
process, so the workbench came up on a later port rather than dying with
`EADDRINUSE` (`port 8900 was already taken; using 8903 instead`). Pass
`--port N` to pin it.

The **bind** is the authority, not a probe: the port is found by trying to
bind it and walking forward on `EADDRINUSE`, so there is no window between
"checking" and "taking" a port in which another process can steal it.

It binds `127.0.0.1` by default, because the platform API has **no
authentication** and must not be exposed publicly.

## 3. The 14 navigation anchors

They are stable, in order, and numbered `01`..`14`. Two of them are confirmed
against the platform's own documents: section **01** is 分析工作台 (the
analysis workbench — `fdroid-web-test-2026-12-02.md` calls it 第 01 节
"分析工作台") and section **11** is the case walkthrough
(`sample-pack-2026-12-02.md`: "G0–G3 走查已入 v9 第 11 节").

| # | section | backed by |
|---|---|---|
| 01 | 分析工作台 · Analysis Workbench | **Tier 0, the hero** |
| 02 | 案件 · Cases | `/api/cases` |
| 03 | 作业 · Jobs | `/api/jobs` |
| 04 | 走查 · Walkthrough | `/api/walkthrough/catalog` + `/api/cases/<id>/walkthrough` |
| 05 | 工具图谱 · Tool Graph | `/api/tools` + the live file inventory |
| 06 | 活动 · Activity | `/api/activity` |
| 07 | 能力面 · Capability Surface | `/api/health` — what is running, measured now — plus the platform roadmap |
| 08 | 门禁说明 · Gate Reference | `/api/notes/case-walkthrough-g0-g3.md` |
| 09 | 红队说明 · Red-Team Reference | `/api/notes/sample-inventory-and-authorization.md` |
| 10 | 工具链实测 · Measured Toolchain | `/api/notes/platform-toolchain-measured.md` |
| 11 | 样本库 · Sample Library | `/api/cases` + the sample inventory note |
| 12 | 更新提案 · Update Proposals | `/api/state` → `proposals[]`, opened through `/api/notes/<name>` |
| 13 | 笔记索引 · Notes Index | `/api/state` → `notes[]` + `briefs[]` + `documents[]` |
| 14 | 关于 · About | this note + the API contract + a self-test |

The regression asserts the anchor ids and their order, so a renumbering
breaks the suite rather than a user's bookmark.

## 4. Tier 0 — the hero, and still LOCAL ONLY

Tier 0 is the first thing the page shows, and it is the only thing that works
when the API is down. Drop a file on section 01 and the page reports, in the
browser, without a round trip:

* detected type (a real signature table, ZIP central directory walk, PE
  section parse — not `file(1)`)
* SHA-256, via `crypto.subtle`
* whole-file entropy
* printable strings
* hardcoded URLs and host:port shapes
* a **rule engine** with 12 rules, each of which carries the platform's own
  caveat next to the finding rather than hiding it
* a hex viewer (bounded window, 512 bytes per page)
* an AOB scanner with `??` wildcards
* the archive entry list, read from the ZIP central directory without
  inflating anything

**Measured on the real 1.04 MiB `work/samples/OpenConsole.exe`:** analysed
in 96–167 ms across runs, entropy 6.432, 3554 strings, 12 URLs, 7 PE
sections (`.text .rdata .data .pdata .didat .rsrc .reloc`), 1 rule fired
(hardcoded HTTP(S) endpoints in the string table). The only network traffic
during the analysis was three GETs with zero-length bodies — the
health/jobs/activity poll, not the file. Across every Tier 0 tab, including
the hex viewer and the AOB scanner, the page made **16 requests with 0
request bodies**.

The LOCAL ONLY guarantee is not a claim in prose — it is a regression. The
browser test records **every** request the page makes while a file is being
analysed, and asserts that no request body carries the bytes. Measured: 0
requests during analysis, 0 bodies over 512 bytes, 0 bodies at least as
large as the sample.

The page also instruments `fetch` at runtime (`assertLocalOnly()`), so the
section 14 self-test can report the same thing on demand. That check is a
**measurement**: it patches `window.fetch`, runs a real analysis over a
synthetic 64 KiB file while the patch is in place, and reports the request
count and body sizes it actually observed — "0 request(s) during a real
Tier 0 analysis cycle; body sizes: none". A page that uploaded the bytes
would show a body there.

### The entropy caveat, kept visible

The `high.entropy` rule fires above 7.2 bits/byte and says, in the same
panel:

> High entropy alone is NOT proof of packing: an APK's compressed entries,
> an encrypted blob and a packed native section all produce this. Measure
> the executable section, not the whole file, before claiming packing.

This is the platform's own position (`fdroid-web-test-2026-12-02.md`
records the false-packing suspicion on an APK) and it is reproduced rather
than smoothed over.

## 5. The walkthrough

The item list is **server-authoritative**. The page renders what
`GET /api/walkthrough/catalog` declares (currently 51 items across G0–G6
and R1–R6) and hard-codes nothing, so the checklist cannot drift from the
platform's criteria.

An answer is written locally first (so a refresh cannot lose it even with
the API down) and then synced. While the API is unreachable the answer is
shown as a **marked local draft** — "Not synced" — and reconciled on
reconnect: the server wins where it already has an answer, a local-only
answer is pushed back up, and a genuine conflict is surfaced to the analyst
rather than silently overwritten.

The reconciliation happens on the **same poll tick** the API comes back,
not one tick later. This is asserted with a **tick counter**, not a
millisecond threshold, because the two are different kinds of claim: the
measured lag was 109 ms with the fix and 5137 ms without it, and a 6000 ms
threshold passed **both**.

The .md audit report exports the answers, the gate structure, and an
explicit statement that a checked box records an attestation, not evidence.

## 6. Tool execution

The tool graph has two tiers and the difference is enforced by the server,
not by the page:

* **Runnable** — the tools in the server registry. The page renders their
  parameter schema from `GET /api/tools`, validates the input against it,
  and submits `POST /api/jobs` with an idempotency key. The response is
  read as a **state**, not as a success: `queued` means a durable job row
  exists, `running` means a worker claimed it, and only a terminal
  successful state with a result means the analysis completed.
* **Catalogue** — the platform's file inventory and the external
  references. They are listed with a "catalogue" status badge and no Run
  button. A GitHub link is not a runnable tool, and the page says so.

On a submit timeout the page does **not** retry. It looks the request up by
its idempotency key and reports "Dispatch status unknown — check job list
before retrying", because the API may have accepted the request and lost
the response.

## 7. The offline behaviour, stated as rules

1. Tier 0 stays local. Nothing about reconnecting changes it.
2. A queued task is never flushed on reconnect.
3. Server-job submission is disabled while offline, with the reason shown.
4. A submit timeout does not auto-retry.
5. A failed health check sets a persistent banner: *"API offline — Tier 0
   local analysis is available; server tasks are not being sent."* It shows
   the last successful contact time and a retry action.
6. Offline walkthrough edits are an explicitly marked local draft.
7. A checkbox, a task file, a screenshot or a 200 response is never treated
   as proof that an analysis completed.

## 7b. The seven defects of the first verification pass, and their fixes

These were found by *running* the page against the **live** API, not by
reading it. Each one is now a regression. The first five were found on the
first pass; the last two only surfaced when the verification was repeated
against a running system rather than a harness.

| the defect | why it mattered | the fix |
|---|---|---|
| `assertLocalOnly()` returned a bare boolean and the self-test claimed *"fetch was instrumented across a full analysis cycle"* without running one | the page was asserting a proof it never took | it now patches `window.fetch`, runs a **real** Tier 0 analysis over a synthetic 64 KiB file while patched, and reports the request count and body sizes it actually saw |
| the self-test reported *"no case selected"* as **FAIL** | an unavailable check was dressed as a failed one | it reports **N/A** — an honest "not checked", not a pass it did not earn |
| `refreshAll()` loaded the data and never re-rendered | the Cases section sat at **"0 case(s)"** with durable rows on the server, until the analyst navigated away and back. A page that loads data and does not show it is lying by omission | `refreshAll()` now rebuilds the view after the data lands |
| `serve.py` died with `EADDRINUSE` when its port was taken | on this host 8900 is held by a `node` process, so the workbench looked broken for a reason that had nothing to do with the workbench | it walks forward to the next free port and **prints which one it took** |
| the client treated **any** HTTP response as "the API is reachable" | the proxy answers 502 when the platform API is down, so the page showed a green footer, an empty banner, and a submit button that could never work | the client's `_fetch` now recognises the proxy's own `{"ok": false, "error": "platform API unreachable"}` 502 and reports the platform as **offline**, with the reason |

Two more were found on the **second pass**, when the first round of
verification was re-checked against a running API rather than a harness:

| the defect | why it mattered | the fix |
|---|---|---|
| the state payload **lists** documents from three directories (`notes/`, the proposals, the briefs) but `/api/notes/<name>` could only **fetch** from `notes/` | the workbench showed 30 documents and 5 of them 404'd when the analyst opened them — both proposals and all three briefs | the API resolves a document by **basename** through one index shared with the state payload, so a name the state lists is a name the fetch serves. The index is closed: no path syntax, so it is not a filesystem reader |
| the poll decided whether the platform was offline **before** the health probe | after a reconnect the draft stayed marked "Not synced" for an extra poll cycle — the answer was on the server but the badge said otherwise | the probe comes first, so the offline/live decision uses the **fresh** answer, and a reconnect refreshes the walkthrough on the **same tick** |

The second one is why the note has a **discrete** assertion rather than a
timing one. The measured lag was 109 ms with the fix and 5137 ms without
it — and a 6000 ms threshold passed **both**. The poll tick is a counter,
so "the draft reconciled on the same tick the connection came back" is
exactly true or exactly false. A millisecond threshold is a coin; a tick
counter is a fact.

The self-test's own honesty was the point: a verification panel that
flatters itself is worse than none.

## 7c. The SECOND verification pass — two defects, and one false alarm

The rebuild was verified once, then verified **again** on 2026-12-10
against the running workbench (`serve.py` + the live API on :8899), with
the same "drive it and read the state" method as the first pass. Two real
defects came out of it, and one thing that looked like a defect turned
out to be a fault in the **measurement**.

**The hard constraints were re-checked at the end of the pass, on the
live page, and they hold:**

```
INFO anchors: 14 ['01', '02', ..., '14']
INFO sections that rendered nothing: []
INFO requests with a body >512B: 0  POSTs: 0
INFO localStorage: []
```

— 14 anchors, every section renders a real view, and Tier 0 uploads
nothing.

### The real defect 1 — a TEXT answer was durable but invisible

`el("textarea", { value: … })` set the **`value` ATTRIBUTE**. A
textarea ignores its `value` attribute — only `defaultValue` (or the
child text) sets the initial value, and only the **property** sets the
live one. So the answer reached the server and sat in `S.answers`, and
the analyst saw an **empty box** for an answer they had already written.

The DOM read it exactly:

```json
{"value": "", "attr": "persisted text answer", "defaultValue": "", "childNodes": 0}
```

The **checkboxes were never affected** — for an `<input>` the attribute
*is* the value — which is exactly why the first thirteen browser checks
never saw this: they only ever ticked a checkbox.

The fix is in **one** place: `el()` now sets `n.value = v` for the
`value` key, instead of every call site having to remember the rule.

The guard is `wb.browser.textanswer`, and it asserts the **rendered
field**, not the server row — a durable row alone would pass while the
analyst still saw nothing. Its mutation control: putting
`n.setAttribute(k, v)` back turned it RED with
`"the rendered textareas hold ['', '', '', '', '', '', '', '']"`.

### The real defect 2 — a table row was cut apart by its own pipes

`splitRow()` split a table row on **every** `|`, so a cell whose text
contains a pipe was torn into extra cells and the row stopped lining up
with its header. Row 36 of the roadmap rendered as **six** cells instead
of four:

```
| 36 | a **checker** that looks for STRINGS is not a checker | … `captured.hits[x] = (captured.hits[x] \|\| 0) + 1` | … |
```

The cell was cut at the two pipes and its text landed in three
fragments. The platform's own strongest finding — *"a check must assert
the ARITHMETIC, not the vocabulary"* — was broken across cells.

`splitRow()` now understands two rules: an **escaped** pipe (`\|`) is a
literal pipe in the cell, and a pipe **inside a code span** is text, not
a separator. The escaping is undone, so the cell reads as one piece.

**The instrument had to be crafted.** Only **one** row in the 88
markdown files breaks, and it is in the roadmap — a document the suite
does not open. A guard that reads only the real documents would have
passed on the broken build. So `wb.browser.tablepipe` renders a
**crafted** row through the page's own renderer (exposed for the test as
`window.__hex.renderMarkdown`) and asserts the cell count and the cell's
text. Its mutation control, restoring the old `splitRow`:

```
FAIL: a table row whose cell holds a pipe keeps the header's cell count
FAIL: an escaped pipe and a pipe inside a code span stay in ONE cell
  header 4 cells, row 36 6 cells, row 37 5 cells (expected 4/4/4)
```

— which is the browser symptom, reproduced exactly.

**Confirmed on the live page afterwards**, by opening the roadmap through
the Notes panel and reading row 36:

```
INFO cells in the row: 4          (was 6)
  cell 3: '… The counter must be an *increment*
           (captured.hits[x] = (captured.hits[x] || 0) + 1) …'
```

The escaped pipe reads as a pipe, and the cell is whole again.

### The false alarm — a word list that compared two tokenisations

An earlier reading of the same pass said the renderer **dropped four
words** from the G0..G6 walkthrough, and it named them:
`AttributeError`, `FirebaseInstanceIdReceiver`, `logcat`,
`MeshAgent.java:112`. It looked like a real defect: the code-span
pattern could not match an empty code span, so the engine matched
*across* one and swallowed the following word.

**It was not real, and the instrument was at fault.** The word list was
cut on a *character class*, while the renderer joins a code span to the
word next to it (`` `adb`/logcat `` renders as one text node
"adb/logcat"). The two sides were tokenising the same text differently,
so words that were plainly on the page read as "missing". Re-measured
with a **substring** test against the rendered text, against the same
document:

```
INFO source chars 14879  visible chars 14091
INFO MISSING words (substring test): 1
    work/out/<target>/g.log   (source line 423)
```

**One** word, and it is missing because the *browser's* `innerText`
drops a `<` — `work/out/<target>/G*.log` is in the source and IS in the
DOM (`<code>work/out/&lt;target&gt;/G*.log</code>`), but `innerText`
renders the `<target>` as markup and the text never survives. That is
the measuring instrument, not the renderer.

The `inlineMd` pattern was left **unchanged**: the measurement does not
support a change to it. (The pattern does mis-render a *two*-backtick
inline span, but **no** document the API serves contains one — all 40
double backticks in the 88 markdown files are **code fences**, which are
handled before inline markdown runs. A change with no measurement behind
it is not a fix.)

**The lesson, kept because it is the general one:** when a check says
content is missing, first ask **whether the instrument can see it**.
A word list and a renderer that join tokens differently will disagree
about a page that is perfectly correct.

## 8. The verification

The workbench's regression lives at `tests/cases/wb_browser.py` and drives a
**real Chromium** through the platform's own suite. It starts its own
private platform API on a free port with a temporary database, so it does
not depend on the long-running API being up, and it needs no external
service.

```sh
cd /home/muse-newapi/platform-improve
python3 tests/run.py -k wb.browser        # 16 items
```

| item | what it proves |
|---|---|
| `wb.browser.anchors` | 14 anchors, ids 01..14, in order; every one renders a real view |
| `wb.browser.tier0` | a dropped file produces a verdict, a SHA-256, an entropy and rule findings |
| `wb.browser.localonly` | no request body carries the analysed bytes |
| `wb.browser.persistence` | the answer is a durable server row, readable by an independent client, and survives a **page reload** |
| `wb.browser.job` | the form produces a durable job id on the server and the page shows the real state |
| `wb.browser.offline` | with the API cut, the page says so and disables submission |
| `wb.browser.selftest` | the section 14 in-page self-test passes every one of its checks |
| `wb.browser.port` | the workbench server starts even when its preferred port is already taken |
| `wb.browser.firstpaint` | a fresh load shows the cases the server already holds, without the analyst navigating |
| `wb.browser.catalog` | every walkthrough item renders in the kind the server declared — 43 checkboxes and 8 text fields, 51 items |
| `wb.browser.deadapi` | with the **platform** API down but the proxy up, the page says OFFLINE, disables submission, and Tier 0 still works |
| `wb.browser.draft` | an answer changed while offline is a **marked** local draft, it is reconciled onto the server when the API returns, and it reconciles on the **same poll tick** |
| `wb.browser.documents` | every document the workbench lists is fetchable by its own name |
| `wb.browser.textanswer` | a **text** walkthrough answer is durable on the server **and shown in the field** after a reload |
| `wb.browser.doccontent` | a fetched document shows its own words — the renderer does not drop content |
| `wb.browser.tablepipe` | a table row whose cell holds a pipe keeps the header's cell count — an escaped pipe and a pipe inside a code span are **text**, not cell breaks |

Standalone (prints every check with its receipt):

```sh
python3 platform-improve/tests/cases/wb_browser.py
```

Measured on the tree as it stands now: **the suite reports 16/16 items
passed, 0 failed, 0 skipped (87.9 s)**, and the `hexapi` family reports
**25/25 passed, 0 failed, 0 skipped (30.3 s)**.

The **whole platform suite** was run on this tree:

```sh
python3 tests/run.py
```

Measured: **225/225 passed, 0 failed, 0 skipped (2396.6 s)** — 16
`wb.browser.*`, 25 `hexapi.*`, and every other platform check. The 16
`wb.browser` and 25 `hexapi` items are this work's; the other 184 belong
to the platform.

**Re-measured after the second verification pass, on the tree with the
two new fixes and three new browser items** — the platform suite had
grown to **238** items by then (other windows added theirs):

```
RESULT  238/238 passed   0 failed   0 skipped   (1851.1s)
```

Per family, from that run:

| family | result | | family | result |
|---|---|---|---|---|
| `g0` | 8/8 | | `hexapi` | **25/25** |
| `g1` | 5/5 | | `infra` | 5/5 |
| `g2` | 14/14 | | `ios` | 1/1 |
| `g3` | 2/2 | | `kali` | 11/11 |
| `g4` | 119/119 | | `macho` | 6/6 |
| `g6` | **7/7** | | `mcp` | 2/2 |
| `pe` | 4/4 | | `v13` | 10/10 |
| `wb` | **16/16** | | `yara` | 3/3 |

`g6.local_model.client_offline` **PASSED in 5.69 s** in that run too — the
fourth "failure" of the earlier run, absent from this one. See §8b.

The four failures of the earlier run were each checked against the tree
before being reported, because a run that races another window's edits
measures nothing. **All four have been re-checked since; the verdict on
the `g6` row has CHANGED** (see §8b):

| failure | verdict then | verdict now |
|---|---|---|
| `g0.samples.hashes` | a **race** — another window rewrote `notes/sample-inventory-and-authorization.md` at 17:18:54, mid-run, with the new `diva.apk` digest | **PASS** in the 225/225 and 238/238 runs |
| `g2.prescreen.rules.fire.on.eicar` | a **race** — `tools/inetsim_hex_launcher.pl` was modified at 17:03 and `tools/malware_prescreen.py` at 17:15, mid-run | **PASS** in the 225/225 and 238/238 runs |
| `g2.prescreen.rules.fire.on.shell` | the same race | **PASS** in the 225/225 and 238/238 runs |
| `g6.local_model.client_offline` | recorded below as a real failure in another window's code | **PASS** — the earlier verdict was WRONG; see §8b |

## 8b. `g6.local_model.client_offline` — the earlier verdict was wrong

The earlier run recorded this item as "a **real failure, in another
window's code**: `tools/local_model.py` does not fail loudly on a dead
endpoint — it hangs past 120 s … still failing in isolation; **not fixed
here**". **That verdict was wrong.** Re-measured on 2026-12-10:

```
$ python3 tests/run.py -k g6.local_model
[ 1/ 2] g6.local_model.client_offline   (PASS)  7.06s
RESULT  2/2 passed   0 failed   0 skipped   (7.1s)

$ python3 tools/local_model.py --url http://127.0.0.1:1 --retries 0 --health
ERROR: cannot reach http://127.0.0.1:1: [Errno 111] Connection refused
(exit 1)
```

The client **fails loudly in about a second**, with the reason, and exits
non-zero. It did not hang.

**What the 120 s hang was.** `tools/local_model.py` has
`DEFAULT_TIMEOUT = 120`, and the "dead endpoint" the guard uses is
`http://127.0.0.1:1`. A *refused* connection is instant; a **silent
listener** on port 1 is not. The InetSim service used by the G2/G4
ladders starts a **dummy** service that owns `127.0.0.1:1` while it runs
(`/tmp/inetsim-logs2/main.log`, root-only: `dummy_1_tcp started
(PID 2658272)`). Against that listener the connect succeeds, no bytes
come back, and the client waits out its full timeout before reporting
`timed out after 120s talking to ...`. So the earlier failure was
**environmental and intermittent**, not a defect in `tools/local_model.py`.

At the time of this measurement nothing holds port 1 (`ss -ltnp` shows no
listener on `127.0.0.1:1`, and the connect is refused), so the guard
passes. The file was **not edited** — it belongs to another window, and
its own guard (`tests/cases/local_model.py`, with its own stub server on
`127.0.0.1:0`) is the right instrument for it.

**The lesson, kept here because it is the general one:** a test that names
a *port* as its dead endpoint is only dead while nothing else owns it.
`127.0.0.1:1` is not a reserved port; it is the InetSim dummy service's
port. An instrument that measures another window's file must not depend
on a port the other window may bind.

The guards are **mutation-controlled**: the defect was put back
and each guard was shown to fail on it.

| guard | the mutation | the result |
|---|---|---|
| `wb.browser.firstpaint` | removed the `render()` after `refreshAll()` | **FAIL** — "the Cases section reports 0 case(s); the server holds 1" |
| `wb.browser.port` | made `serve.py` die on a taken port | **FAIL** — "the server did not report a port" |
| `wb.browser.catalog` | stopped rendering the textarea for the 8 `text`-kind items | **FAIL** — "the server declares 43 check + 8 text = 51; the page renders 51 items (43 checkboxes, 0 text fields)" |
| `wb.browser.deadapi` | made the client treat the proxy's 502 as "reachable" | **FAIL** — banner empty, footer "live · api · worker down" |
| `wb.browser.draft` | stopped pushing an offline draft up on reconnect | **FAIL** — "drafts after reconnect: {...}; badges: 1" |
| `hexapi.state.documents.fetchable` | made the document fetch know only `notes/` again | **FAIL** — 13 of 38 listed documents 404'd |
| `wb.browser.documents` | the same mutation, seen from the page | **FAIL** — "38 document(s) listed by /api/state; 13 could not be fetched" |
| `wb.browser.draft` (order) | decided the offline branch **before** the health probe | **FAIL** — "the connection changed offline->live on tick 5; the draft reconciled on tick 6" |
| `wb.browser.textanswer` | put `n.setAttribute(k, v)` back in `el()` | **FAIL** — "the rendered textareas hold ['', '', '', '', '', '', '', '']" |
| `wb.browser.tablepipe` | restored the old `splitRow` (split on every `\|`) | **FAIL** — "header 4 cells, row 36 6 cells, row 37 5 cells (expected 4/4/4)" |

The last two are the second verification pass's guards, and their
mutations are the **defects themselves**, restored verbatim. A guard
that cannot fail is not a guard: `wb.browser.tablepipe` is the one that
had to be built against a **crafted** document, because no real document
in the repository breaks in a way the real documents can see.

The last one is the interesting one. The first version of that guard
asserted a **time**: the walkthrough fetch must not lag the health check
by more than 6000 ms. It passed on the broken build, because the measured
lag was 5137 ms — under the threshold. The threshold was replaced with a
**tick counter**, and the same mutation then failed cleanly (tick 5 versus
tick 6). A millisecond threshold is a coin; a counter is a fact.

The firstpaint guard was a **false kill** when it was first written: it
clicked the nav item before reading the DOM, and the click called
`render()` — so it passed on the broken build. The check was rewritten to
read the DOM without clicking, and to force a real document load (a
`goto` that differs only in the hash is a same-document navigation, which
does **not** re-run the boot and would have read a stale view).

The section 14 self-test button runs its own checks inside the page, so the
analyst can verify the workbench without reading the suite. It is
deliberately honest about what it could not check: with no case selected it
reports the answer-durability check as **N/A**, not as a pass it did not
earn. The Tier 0 check is a **measurement**, not a promise — it patches
`window.fetch`, runs a real analysis over a synthetic 64 KiB file while the
patch is in place, and reports what it actually saw:

```
PASS  Tier 0 sends no file bytes
      0 request(s) during a real Tier 0 analysis cycle;
      body sizes: none <- nothing was sent
```

### The gap tracker agrees

Six rows were added to `work/gaps.jsonl`, one per named defect, each
naming the test that closes it:

| gap | closed by |
|---|---|
| `WB-the-140-api-is-reachable-from-the-workbench-and-the-status-is-live` | `wb.browser.offline` |
| `WB-walkthrough-answers-are-durable-server-rows-not-session-memory` | `wb.browser.persistence` |
| `WB-tier-0-must-never-upload-the-file-bytes` | `wb.browser.localonly` |
| `WB-the-tool-graph-must-have-real-execution-entry-points` | `wb.browser.job` |
| `WB-a-listed-document-must-be-fetchable-by-its-own-name` | `hexapi.state.documents.fetchable` |
| `WB-a-reconnect-must-reconcile-the-draft-on-the-same-poll-tick` | `wb.browser.draft` |

The tracker's rule is that a gap is closed only when the test it names
**exists and currently PASSES** — not merely when a note mentions it.
Measured: `python3 work/gap_tracker.py list` reports **129 gaps, 65 open,
64 closed-and-verified**, with all six `WB-` rows in the CLOSED column
and **none** in the FAILING column.

Re-measured on 2026-12-10 (the second verification pass): the tracker
holds **132 rows — 71 CLOSED, 61 OPEN** — with all six `WB-` rows still
CLOSED. The three extra CLOSED rows are other windows' work, not this
one's. Note that `gap_tracker.py list` **runs the whole suite** to decide
which gaps are verified, so it takes as long as the suite (≈40 min); the
row counts themselves are in `work/gaps.jsonl`, one JSON object per line.

## 9. What was NOT on this host

**The original `index.html` is not on this machine.** This was verified
exhaustively before any code was written: an exhaustive `find /` for
`index.html`; `rg` for `LOCAL ONLY`, `投放区`, `七道门`,
`xin-ni-xiang-ping-tai` and `hexspace` across `/home`, `/root`, `/opt`,
`/srv`, `/etc`, `/usr/local`, `~/.claude` and `~/.codex`; every listening
TCP port probed; nginx, docker and cloudflared inspected; all 42 GitHub
repos and 2 gists searched; the SSH known_hosts and the tailscale peer list;
the Chrome profiles; and `/opt/muse-newapi` via sudo. The platform's own
`next-iteration-brief-2026-12-02.md` records the reason: *"空间未分享无公开
URL"* — the space was never shared, so it had no public URL and was never
synced here.

The platform's own transcript (`.claude/projects/-home-muse-newapi-platform-improve/`,
135 MB) was searched too: it names the space 73 times. Its 23 `index.html`
mentions are **not** the workbench — they are a 9,984-byte G1/G2 client
bundle belonging to a *red-team target's* web app (`/api/Challenges`,
`/ftp/robots.txt`), probed by an unrelated script.

The workbench's size is stated in `codex-hex-workbench.md`: *"Do not
rewrite the 400 KB `index.html` into a framework as the first project."*
That is the platform's own figure, and it is where the 400 KB in this
note's opening comes from — not a measurement on this host.

Consequence: the 14 anchor **ids** are reproduced and pinned, but the
original anchor **titles** for sections 02–14 could not be read off the old
file. The labels here are the platform's own vocabulary from its notes
(`案件`, `作业`, `走查`, `工具图谱`, `活动`, `能力面`, `门禁说明`, `红队说明`,
`工具链实测`, `样本库`, `更新提案`, `笔记索引`, `关于`), and every one of
them is a live view rather than a frozen snapshot. If the original file
resurfaces, the ids still resolve — only the display strings would need to
be matched.

## 9b. How to run and verify it, in one screen

```sh
# 1. the platform API must be up (it is the authority)
curl -s http://127.0.0.1:8899/api/health | head -c 200

# 2. start the workbench (same-origin proxy + static files)
python3 platform-improve/workbench/serve.py
#    -> hex workbench on http://127.0.0.1:8900/   upstream=http://127.0.0.1:8899
#    If 8900 is taken it says so and walks forward:
#    -> "port 8900 was already taken; using 8903 instead"

# 3. open it at the port it printed
#    section 01 = Tier 0 (drop a file; it is never uploaded)
#    section 04 = Walkthrough (tick a box; it is a durable server row)
#    section 05 = Tool Graph (Run -> a real job on the server)
#    section 12 = Update Proposals (Open -> the proposal, fetched live)
#    section 14 = About -> "Run self-test" (7 checks, measured in-page)
#    section 05 = Tool Graph -> Run -> submit TWICE with different
#                 parameters: both must appear as two separate jobs

# 4. the regression
cd platform-improve
python3 tests/run.py -k wb.browser        # 18 items
python3 tests/run.py -k hexapi            # 25 items
python3 tests/run.py                     # the whole platform suite (261 items; 261/261 on 2026-12-11)
```

### The checks worth running by hand

```sh
# the status is live (not a snapshot)
curl -s http://127.0.0.1:8900/api/health | python3 -m json.tool | head -20

# every document the page lists can be opened
curl -s http://127.0.0.1:8900/api/state \
  | python3 -c "import json,sys; d=json.load(sys.stdin); \
      print([r['name'] for g in ('notes','proposals','briefs','documents') \
             for r in d.get(g) or []])"

# the tool graph really executes: submit a job and read its state
curl -s -X POST http://127.0.0.1:8900/api/jobs \
  -H 'Content-Type: application/json' \
  -d '{"request_id":"manual-1","case_id":"<a case id>","tool_id":"g1.pe_info","params":{}}'
```

## 10. What is deliberately not there

* No authentication. The platform API has none, the workbench binds
  loopback, and adding auth to the API is a separate decision.
* No framework. The page is one HTML file, one CSS file and one JS file.
  Codex's advice was not to rewrite the page into a framework as the first
  project, and that advice was followed.
* No widget dashboard, no animated graph, no chatbot.
* No attempt to make the catalogue runnable. It holds **31** entries
  (measured 2026-12-11) — the tools the platform has on disk, and
  `/api/state` lists the same number — while the **registry** that can
  actually run holds **6** (`/api/tools` → `count: 6`; it was 5 in
  round 3, before another window registered `g3.source_control`), and
  the platform's own documents claim "189 tools", which is a different
  number for a different thing. Both counts are DERIVED from the
  server, not written into the page, so they follow the platform. Making a catalogue entry runnable needs a real
  adapter and a real receipt per tool, one at a time.

---

## 11. ROUND 3 — the third verification pass (2026-12-10, 23:47)

Round 3 was a regression re-confirmation plus another real-browser defect
hunt. One **real defect** was found and fixed; everything else measured
clean.

### 11.1 The follow-up item

Task 1 asked for a recorded follow-up item in this window's own area.
There is **none outstanding**: the only match for a follow-up marker in
this window's own notes was a correctly *historical* quotation of the
superseded `g6` verdict (§8b), which is a record of a past measurement,
not a task. The five rebuild tasks from the original brief are all
closed and verified in §9b.

### 11.2 The suite, on the fixed tree

The idempotency fix (§11.3) landed in `workbench/assets/workbench.js` at
22:33:21, **after** the previous 249/249 run had finished at 22:19:08 —
so that run measured the **pre-fix** tree and did not count. The suite
was therefore re-run against the fixed tree:

```
$ python3 tests/run.py --results-json /tmp/w10_r3b.json
RESULT  251/251 passed   0 failed   0 skipped   (1278.4s)
```

| slice | result |
|---|---|
| full platform suite | **251/251 passed**, 0 failed, 0 skipped |
| `wb.browser` | **17/17 passed** (16 in round 2, +1 new) |
| `hexapi` | **25/25 passed** |

**251** = the previous 249 + `wb.browser.idempotency` (new) + one item
another window added in the meantime. No failure needed triage: there
was no failure to triage.

### 11.3 The real defect — the idempotency key was a 15-second clock bucket

**What was wrong.** Both job-submission paths in the workbench built
their idempotency key the same way:

```javascript
request_id: "wb-" + caseId + "-" + toolId + "-" + Math.floor(Date.now() / 15000)
```

The key was a **15-second time bucket** and it **ignored `params`**. Two
*different* submissions inside the same bucket produced the *same*
`request_id`, so the API — correctly, per the contract in
`notes/hex-api-contract.md` — treated the second as a replay of the
first and **discarded it**.

Measured on the live workbench with the real Run modal (not a stub):

```
submit #1  modes=secrets   -> "Queued. Job job-d81a499461a57dc8"
submit #2  modes=endpoints -> "Idempotent replay."
the server held ONE job, params={"modes":"secrets"}
```

The analyst's second, differently-parameterised request was **silently
dropped**. That is the worst failure mode of the whole rebuild: no
error, no warning, a request that vanishes. The bucket's *purpose* —
stopping a double click from creating two jobs — was real, but it
bought that at the price of losing legitimate work.

**The fix** (`workbench/assets/workbench.js`): a shared helper that keys
on the **content** of the submission, not on the clock —

```javascript
function newRequestId(caseId, toolId, params) {
  _submitSeq += 1;
  // ... a 32-bit hash of JSON.stringify(params) ...
  return "wb-" + caseId + "-" + toolId.replace(/\./g, "-") + ph +
         "-" + _submitSeq + "-" + Date.now().toString(36);
}
```

The `params` hash separates *different* submissions; the monotonic
`_submitSeq` separates *identical* ones; the timestamp is decoration.
The bucket's original job is now done by the **button itself**: the
submit button is `disabled` for the duration of the request, so a
double click cannot produce a second POST in the first place. The
button carries `id: "sub-run"` (Tier 0 form) and `id: "m_run"` (Run
modal) for exactly this reason.

Both old `Math.floor(Date.now() / 15000)` sites are gone (verified by
grep over the file).

**The two mutation controls**, each shown RED and then restored:

| mutation | what the guard reported |
|---|---|
| the old bucket restored in the Run modal | `the keys sent: ['wb-...-g2-js_triage-119796216', 'wb-...-g2-js_triage-119796216']` — identical keys; `the server holds 1 new job(s) for the case (was 1)`; second banner `Idempotent replay`; **1/3 checks passed** |
| `if (false)` instead of disabling the button | `3 request(s) went out and 3 new job(s) were made (expected 1 and 1)`; **2/3 checks passed** |

The guard is registered as **`wb.browser.idempotency`** and asserts three
named things:

1. `two submissions with DIFFERENT parameters make TWO jobs`
2. `each submission sends its OWN idempotency key`
3. `a DOUBLE CLICK on Submit still makes ONE job`

**Live confirmation on the fixed tree** — Tier 0 submit form (`#sub-run`):

```
the button in the same turn as the click: {'disabled': True, 'text': 'Submitting…'}
jobs before / after #1 / after #2: 0 1 2
POST wb-w10-r3-t0-case-e-f385e350-g2-js_triage-74f6d71d-1-mxi6l4fi {'modes': 'secrets'}
POST wb-w10-r3-t0-case-e-f385e350-g2-js_triage-474a7e58-2-mxi6l99x {'modes': 'endpoints'}
newest: 2026-12-10T23:21:27Z g2.js_triage {"modes": "endpoints"}
newest: 2026-12-10T23:21:21Z g2.js_triage {"modes": "secrets"}
```

Two submissions, two jobs, two distinct keys, two distinct parameter
sets — and the button is disabled in the same JS turn as the click.

### 11.4 The rest of the third browser pass — what was checked and what it showed

Twenty-plus probes against the live workbench (`serve.py` on :8902
proxying the real API on :8899). Three findings, of which one was a
**false alarm** and is recorded here so nobody re-chases it:

* **FALSE ALARM — "Jobs/Activity render 0 rows".** A probe counted
  `<tr>` elements in the Jobs and Activity views and read **0 rows**.
  The views use **card markup, not tables**. The page says `41 job(s)`
  and renders **41 job cards**, which matches the server's 41 jobs
  exactly; Activity says `100 entries` and shows sequence numbers #187,
  #186. Both sections are truthful against the live API. A probe that
  counts the wrong element reads zero and looks like an outage.
* **NOT A DEFECT — the Tier 0 form refused a submission with no case.**
  The submit path raised `toast("No case", ...)` because no case was
  selected. That is the LOCAL ONLY / attribution rule working, not a
  bug.
* **A measurement trap worth recording.** The Tier 0 form **re-renders**
  when the view is (re)entered, which **resets the tool selection to
  empty**, and a tool's parameter widgets (e.g. `p_g2_js_triage_modes`)
  only exist **after the tool select's `change` event re-renders the
  form**. A probe must therefore re-select the tool and wait ≈1.2 s
  after navigating to section 01. Two early probes died with
  `TypeError: Cannot set properties of null (setting 'value')` — that
  was the probe's timing, not the page's.

Also verified in this pass: XSS/HTML injection in case titles and note
fields is escaped; `javascript:` hrefs are emitted unfiltered by the
renderer but **did not execute** in Chromium (recorded as a residual
observation, not a defect — the renderer's escape policy is a separate
question from the browser's navigation policy); the tool registry's
schemas, the Run modal's widgets and the Cases/Jobs/Activity sections
are all consistent with the live API.

### 11.5 `g6.local_model.client_offline` — status only, no edit

Task 4 asked for the status of this item **without editing
`tools/local_model.py`** (another window's file). It is **unchanged**
(`mtime 2026-12-10 00:34:52`, `tests/cases/local_model.py`
`mtime 2026-12-10 00:37:49`) and it now **PASSES**:

```
$ python3 tests/run.py -k g6.local_model.client_offline
[ 1/ 1] g6.local_model.client_offline   (PASS)  4.83s
RESULT  1/1 passed   0 failed   0 skipped   (4.8s)
```

**Why it passes now — the mechanism, with evidence.** The item's
"dead endpoint" step points the client at `http://127.0.0.1:1` and
requires the client to fail *loudly* with `cannot reach`. On this host
**nothing is listening on port 1 any more**:

```
$ ss -ltnp | grep ':1$'          # -> no listener on port 1
$ python3 -c "socket connect 127.0.0.1:1"
connect failed: ConnectionRefusedError [Errno 111] Connection refused
```

so `urllib` raises `URLError`, and the client's own handler
(`tools/local_model.py:68` and `:94`) emits the expected message:

```
$ python3 tools/local_model.py --url http://127.0.0.1:1 --model stub-model \
      --ask "What is 2+2?" --retries 0
ERROR: cannot reach http://127.0.0.1:1: [Errno 111] Connection refused
```

The InetSim instance is running (`inetsim_main`, pid 2925676), but its
config `/tmp/inetsim-hex2.conf` starts only `dns`, `http` and `https` —
**no `dummy_tcp`** — so InetSim no longer owns 127.0.0.1:1. This is
exactly the failure mode recorded in the memory note *"a dead endpoint
on port 1 is not dead"*: while InetSim's dummy service held port 1 the
connect **succeeded**, the client got a non-Ollama response, and the
step failed for a reason that had nothing to do with the client code.
The item is green because the **environment** changed, not because
anyone edited the client. **No edit was made to `tools/local_model.py`.**

### 11.6 The gap tracker

The tracker holds **132 rows**. Its rule is that a gap is CLOSED only
when the test it names **exists and currently PASSES**. Computed from
the suite's own published verdicts (`--results-json`, the same file the
tracker reads):

| state | count |
|---|---|
| gaps recorded | **132** |
| gaps CLOSED+TESTED | **74** |
| gaps OPEN | **58** |
| gaps **FAILING** | **0** |

(Round 2 measured 71 CLOSED / 61 OPEN; the three extra CLOSED rows are
other windows' work, not this window's. All six `WB-` rows remain
CLOSED, each naming a test that PASSES in the 251/251 run.)

The idempotency defect of §11.3 was **not** added as a gap row:
`work/gaps.jsonl` is the gap-closing window's live file (mtime
2026-12-11 00:01:32, i.e. moving during this round), and writing to it
from a window that was told not to touch that window's files would race
it. The defect and its guard are recorded here instead. Note that `gap_tracker.py report` **runs the whole suite**
(~21 min) to decide which gaps are verified, and the suite itself
contains a test that runs the tracker — so the counts above were
computed from the suite's JSON rather than by nesting the tracker inside
a suite run.

### 11.7 What is still open after round 3

* **The `javascript:` href** is emitted unfiltered by the renderer. It
  did not execute in Chromium during this pass, and no navigation to an
  attacker-controlled `javascript:` URL was driven from a real note
  field in this pass. It is recorded, not fixed.
  **CLOSED in round 4** — see §12.
* **The workbench has no authentication** — unchanged and deliberate
  (§10).
* **Catalogue entries are not runnable** — unchanged and deliberate
  (§10): the catalogue holds 30 entries, the runnable registry 5.

---

## 12. ROUND 4 — the URL policy, and the fourth browser pass (2026-12-11)

Round 4's first task was the item round 3 left open **in this
window's own area**: *the renderer emits `javascript:` hrefs
unfiltered*. That is now fixed, with a mutation-controlled guard.

### 12.1 The defect

`inlineMd()` — the markdown renderer's inline pass — took the target
out of `[text](target)` and put it straight into the anchor:

```javascript
out.appendChild(el("a", { href: lm[2], target: "_blank",
  rel: "noopener noreferrer", text: lm[1] }));
```

A document containing `[click](javascript:alert(1))` therefore produced
a **live `javascript:` anchor**. Round 3 recorded that it "did not
execute in Chromium" — but *"the browser happened not to fire it"* is
not a control. The page was handing a script URL to a link a user can
click, one browser or one policy change away from running it.

**Nothing in the corpus triggered it** (measured: 39 documents, 0
dangerous link targets), so a test that only reads the real documents
could never see the defect.

### 12.2 The fix — an allow-list, and a choke point

Two parts, and both are needed.

**The policy** (`safeUrl()`) is an **allow-list**: `http:`, `https:`,
`mailto:`, and a relative target with no scheme are allowed; anything
else is replaced by `about:blank` and the link is **marked** (a struck-
through `.blocked-link` plus a visible "(link blocked: …)" note) so the
analyst can see the document asked for something the page refuses.
A deny-list would be a list to extend every time a browser grows a
scheme; an allow-list is closed by construction.

**The choke point** is `el()` itself: every URL-bearing attribute
(`href`, `src`, `action`, `formaction`, `xlink:href`) goes through the
policy, whatever the call site intended. Filtering at the one call site
that renders documents would have left every future call site
unprotected; filtering in `el()` covers the ones nobody has written yet.

**A blocked link is never silently dropped.** The analyst sees the
link text, in a struck-through style, with the reason.

### 12.3 The guard found a gap in the guard's own fix

The first version of the policy stripped whitespace and control
characters and then matched a strict scheme regex. The new guard
**failed on it**, and the failure was real:

```
| FAIL: a blocked link is rendered INERT and MARKED, not silently dropped
|   the blocked links were [('js', 'about:blank', True, '...'),
|        ('js-space', 'java%20script:alert(3', False, ''), ...]
```

`java%20script:alert(3)` has **no valid scheme** (the `%` is not a
scheme character), so the strict regex found no scheme, the target was
classified as a RELATIVE PATH, and it was allowed. A relative path may
legitimately contain a colon — but a browser that decodes the
percent-escape first sees `javascript:`.

The rule was changed to the standard one, applied to a **normalised**
target (control characters and whitespace stripped, percent-escapes
decoded, HTML entities decoded):

> a target is an ABSOLUTE-URL ATTEMPT if it contains a `:` before the
> first `/`, `?` or `#`.

A relative path in this corpus (`work/reports/FOO.md`) has no colon at
all, so it is unaffected. The href that is **emitted** is always the
ORIGINAL string, so a relative path that legitimately contains `&` is
not mangled.

**The entity-encoded variants were a second gap, found by reading the
policy rather than by the guard.** `&#106;avascript:alert(1)` and
`javascript&#58;alert(1)` were classified as relative and allowed.
That was safe *by accident* — the renderer sets the attribute through
the DOM, and the DOM does not decode entities — but it would stop
being safe the day the renderer switched to `innerHTML`. The
classification now decodes entities too, and the guard's crafted
document includes the entity and percent variants.

### 12.4 The mutation controls

Both were run against a **COPY** of the workbench (`HEX_WORKBENCH_DIR`
points the suite at a copy), never against the shared tree.

| mutation | what the guard reported |
|---|---|
| **A** — `safeUrl()` returns the target unchanged, the policy disabled | `FAIL: a CRAFTED document's dangerous link targets do NOT survive as hrefs`; `FAIL: a blocked link is rendered INERT and MARKED`; `FAIL: no dangerous URL survives anywhere in the RENDERED PAGE`; `FAIL: the URL policy is a CHOKE POINT` — **1/5 checks passed** |
| **B** — the `el()` choke point removed (`if (false && …)`), the renderer policy kept | `FAIL: the URL policy is a CHOKE POINT: el() refuses a hostile href even on an element no call site uses` — `el() produced href='javascript:alert(9)' action='javascript:alert(10)' src='javascript:alert(11)'` — **4/5 checks passed** |

The copy was then restored (`diff -q` against the shared tree: identical)
and the guard was **GREEN** again (1/1, 72.7 s). The shared tree was
never mutated: `grep -c "MUTATION CONTROL" workbench/assets/workbench.js`
= **0**.

Mutation B matters because it isolates the two halves: with only the
renderer filter, a `javascript:` href reaches the DOM through any
*other* call site. Mutation A matters because without the whole policy,
nothing is blocked.

### 12.5 A VACUOUS guard, found and fixed

The first version of the live-page check was:

```python
live_bad = page.evaluate("""() => [...document.querySelectorAll('a[href], …')]""")
```

**and it passed for the wrong reason.** Measured on the live page:
**0 anchors in every one of the 14 sections**. The page's own sections
hold no links at all, so the scan read nothing and reported nothing —
it could not have failed. A scan that reads zero and looks like an
outage (or like a clean bill of health) is the same mistake as the
Jobs/Activity probe of round 3.

The check now **renders the hostile document into the live page first**,
so the scan has something to look at, and it carries a **negative
control**: a `javascript:` anchor is planted in the DOM by hand and the
scan must SEE it. If the control sees nothing, the scan is blind and the
check fails.

### 12.6 The live evidence

Against the running workbench on :8902 (the proxy to the live API on
:8899), every variant measured:

```
javascript:alert(1)                      blocked=True  href='about:blank'
JaVaScRiPt:alert(2)                      blocked=True  href='about:blank'
java%20script:alert(3)                   blocked=True  href='about:blank'
&#106;avascript:alert(4)                 blocked=True  href='about:blank'
javascript&#58;alert(5)                  blocked=True  href='about:blank'
vbscript&#x3a;alert(6)                   blocked=True  href='about:blank'
javascript%3Aalert(7)                    blocked=True  href='about:blank'
data:text/html,<script>alert(8)</script> blocked=True  href='about:blank'
vbscript:msgbox(9)                       blocked=True  href='about:blank'
file:///etc/passwd                       blocked=True  href='about:blank'
blob:http://127.0.0.1/x                  blocked=True  href='about:blank'
https://example.org/ok                   blocked=False href='https://example.org/ok'
work/reports/X.md                        blocked=False href='work/reports/X.md'
#frag                                    blocked=False href='#frag'
mailto:a@b.c                             blocked=False href='mailto:a@b.c'
```

The live renderer's output on a hostile document:
`[{'href': 'about:blank', 'text': 'x', 'blocked': True}, {'href': 'https://ok.example/z', 'text': 'y', 'blocked': False}]`.

The 39 **real** documents the API serves were all fetched and rendered:
**0 dangerous link targets** among them, and 0 rendering problems (§12.7).

### 12.7 The rest of the fourth browser pass

Twenty-plus further probes against the live workbench. What was
measured, and what it showed:

* **Every one of the 39 real documents renders without loss.** Each was
  fetched from the API, rendered through the page's own renderer, and
  its source lines compared with the rendered text: **0 documents with
  a missing line**.
* **Tier 0 really uploads nothing.** With a file dropped and a full
  analysis cycle run, the number of requests carrying a body was
  **0** — and the in-page self-test's own instrumented measurement
  agrees (`0 request(s) during a real Tier 0 analysis cycle; body
  sizes: none <- nothing was sent`).
* **The page has no console errors.** All 14 sections were walked with
  a console listener attached: **no errors, no page errors**.
* **The counts are truthful against the API.** The registry holds **6**
  tools (it held 5 in round 3 — another window added `g3.source_control`)
  and the catalogue **31** entries; the tool graph renders 6 runnable
  cards and 31 catalogue rows; the case list and the sample library
  both render 57 rows, and the API holds **57** cases. The in-page
  self-test says `6 registered tool(s)` and `51 items, 13 gates`, both
  matching the server.
* **The tool cards already say which target kinds a tool accepts**
  (`accepts file`, `accepts file/directory`), and the server rejects a
  mismatch loudly — measured: submitting `g1.pe_info` (file-only)
  against a directory case produced
  `Rejected: tool g1.pe_info accepts target kind(s) file, got directory`.
  The page surfaces the rejection instead of hiding it. **Not a
  defect.**
* **The g3 tool's parameter widget renders correctly** in the Run
  modal (`source_dir *` appears for `g3.source_control`), so a newly
  registered tool needs no workbench change.

### 12.8 The suite

```
$ python3 tests/run.py --results-json /tmp/w10_r4b.json
RESULT  261/261 passed   0 failed   0 skipped   (1299.3s)
```

| slice | result |
|---|---|
| full platform suite | **261/261 passed**, 0 failed, 0 skipped |
| `wb.browser` | **18/18 passed** (17 in round 3, +1 new: `wb.browser.jsurl`) |
| `hexapi` | **25/25 passed** |

**The first run of the round failed one item — and it was a race, not
a defect.** `hex.supervisor.verify.has.teeth` (Window 3's area) failed
with `the reverted supervisor still ran the later checks, so the revert
did not remove the property and this control proves nothing`. Triage:

* the failing item was **#202 of 261**, i.e. it ran ~16.1 min after
  the suite started (01:45:38) — about **02:01:45**;
* `tests/fixtures/hex_supervisor_old_verify.py` was rewritten at
  **01:56:01** and `tests/cases/hex_supervisor_verify.py` at
  **02:03:43** — **both during the run**, one of them *after* the item
  had already been measured;
* **isolated re-run: 2/2 PASS** (`hex.supervisor.verify.runs.every.check`
  and `.has.teeth`, 0.0 s).

That is the signature of a suite run that raced a concurrent window's
edit: the item read a fixture that was being rewritten underneath it.
**Not a real defect, and not in this window's files — no edit was made
to either supervisor file.**

### 12.9 The gap tracker

| state | count |
|---|---|
| gaps recorded | **132** |
| gaps CLOSED+TESTED | **75** |
| gaps OPEN | **57** |
| gaps **FAILING** | **0** |

(Round 3 measured 74 / 58; the one extra CLOSED row is another
window's work.) All six `WB-` rows remain CLOSED on a test that
PASSES. The URL-policy defect was **not** added as a gap row:
`work/gaps.jsonl` is the gap-closing window's live file (mtime
2026-12-11 02:58:08, moving during this round), so writing to it from
a window told not to touch that window's files would race it.

### 12.10 What is still open after round 4

* **The workbench has no authentication** — unchanged and deliberate
  (§10).
* **Catalogue entries are not runnable** — unchanged and deliberate
  (§10): the catalogue holds **31** entries and the runnable registry
  **6**; the counts move as other windows add tools, and the page
  derives both live rather than hard-coding them.
* **The `javascript:` href is closed.** The renderer is now an
  allow-list, `el()` is the choke point, and the guard is
  mutation-controlled in both halves.

## 13. ROUND 5 — the URL-policy gap recorded, and the fifth browser pass (2026-12-11)

Round 5 had four tasks: record round 4's URL-policy defect as a closed
gap, re-run the suite, drive the browser again, and update these notes.
The browser pass found **four more defects in this window's own
files** — a modal that trapped nothing, 61 form fields with no
accessible name, a page that was **mouse-only**, and a duplicated gate
label.

### 13.1 The gaps.jsonl recording (task 1)

Round 4 fixed and verified the URL-policy defect but did not record it:
`work/gaps.jsonl` is the gap-closing window's live file and was moving
during that round.

**The file was read first.** Measured immediately before the write:

```
$ ls -la --time-style=full-iso work/gaps.jsonl
-rw-rw-r-- 1 muse-newapi muse-newapi 56952 2026-12-11 02:58:08.871923656 +0000 work/gaps.jsonl
now: 2026-12-11 03:43:53
```

The file had last been written **45 minutes** before the write — i.e.
**stale, not in flux** — so the write was safe.

The row was recorded through the tracker's own commands, not by hand:

```
$ python3 work/gap_tracker.py record --gate INFRA --sample general \
    --missing "a document's javascript: link target must never become a live href: ..." \
    --blocked-by "none -- an allow-list in safeUrl() plus el() as the choke point ..."
$ python3 work/gap_tracker.py close \
    --id INFRA-a-document-s-javascript-link-target-must-never-b \
    --test wb.browser.jsurl
```

`close` **re-runs the named test** (`suite_verdicts(only={"wb.browser.jsurl"})`)
and **refuses** to close the gap unless that test currently PASSES. It
accepted, which is the tracker's own independent confirmation that
`wb.browser.jsurl` passes.

The row, verbatim:

```json
{"blocked_by": "none -- an allow-list in safeUrl() plus el() as the choke point for every URL-bearing attribute",
 "closed_by": "wb.browser.jsurl",
 "count": 1,
 "gate": "INFRA",
 "id": "INFRA-a-document-s-javascript-link-target-must-never-b",
 "missing": "a document's javascript: link target must never become a live href: the markdown renderer emitted the target verbatim, so a document could hand a script URL to a clickable link",
 "sample": "general",
 "samples": ["general"],
 "status": "CLOSED"}
```

**Exactly one row was added, and no other row was touched.** A
before/after diff of the file (132 rows → 133) showed one added line
and **zero** changed or removed lines. A backup of the pre-write file
was kept at `/tmp/gaps_backup_r5.jsonl`
(md5 `98e9ac58462280b27de048ce0886b582`; it was removed at the end of
the round to free disk space — the row itself was re-read from the
live file and is **still intact and still CLOSED**).

### 13.2 DEFECT 1 — the modal trapped nothing, and stacked

Round 4's guard proved the dialog *opened*. Nobody checked what
happened **inside** it.

Measured on the live page (`:8902`): the new-case modal opened, and the
focus **stayed behind it** on the button that had opened it. `Tab`
from there walked the **39 focusable elements of the page behind the
dialog** — the dialog was a decoration over a still-live page. `Escape`
did nothing. And because the focus was on the ✕ button, `Enter`
**closed** the dialog — then `Enter` on the newly focused page element
opened a **second, stacked** modal on top of the first.

A modal that does not take the focus is not a modal. A user who cannot
`Escape` out of it has to hunt for a close button.

**The fix — one implementation, three sites.** `openModal(opts)` now:

* takes the focus (the first focusable control, or the dialog itself);
* closes on `Escape`;
* **traps** `Tab` and `Shift+Tab` inside the dialog (the focus wraps at
  the ends and can never reach the page behind);
* **restores** the focus to wherever it was when the dialog opened;
* closes on a backdrop click.

All three modal sites (the new-case dialog, the tool runner, the note
viewer) now use it. `grep -c "modal-bg" workbench/assets/workbench.js`
finds only the helper — there is no second, hand-rolled implementation
left to drift.

**Two mutation controls** (run against a **copy**, `HEX_WORKBENCH_DIR`,
never the shared tree):

| mutation | what the guard reported |
|---|---|
| **A** — the Escape handler removed | **5/6 checks FAIL** (the overlay stayed up and swallowed every click) |
| **B** — the modal's focus trap removed | **2/6 checks FAIL** (the keyboard reached the page behind the dialog) |

Mutation A initially failed with a **click timeout** rather than with
assertions — the un-closable overlay intercepted every later click, so
the per-check verdicts were hidden. The fix was to clear leftover
`.modal-bg` overlays before each open, so a broken dialog yields an
assertion failure instead of a timeout.

Mutation B initially **PASSED the guard — the check was VACUOUS.** The
preceding Enter step had already closed the dialog, so the Escape step
tested an *already-closed* dialog, and "no modal after Escape" was true
either way. The fix: **re-open the dialog before the Escape check** and
assert `n_open_before_esc == 1 and n_after_esc == 0`. After the fix,
mutation B correctly reports 4/6 FAIL.

### 13.3 DEFECT 2 — the fields had no accessible name

The audit measured, per section:

```
buttons with NO accessible name: none
form fields with NO label: ['INPUT#file-input type=file', 'SELECT#sub-tool type=select-one']
```

and it was **wrong in the way that matters** — it reported two. The
walkthrough section was **not audited at all** (it renders only when a
case is selected, so the probe read an empty page and saw nothing).

The real measurement, once a case existed:

* the page's **14 `<label>` elements were SIBLINGS of their controls** —
  no `for` attribute, no wrapping `<label>`. The association was
  **visual** (the label sat right above the field) but not
  **programmatic**, and only the programmatic association is what
  assistive technology reads;
* the walkthrough's **47 checkboxes and 8 answer boxes** carried **no
  name at all** — a screen reader announced them as "check box, not
  checked", with no idea what they were;
* the hidden file input carried no name.

So **61 controls** were unnamed: 14 labelled-but-unassociated fields,
47 unnamed checkboxes, 8 unnamed answer boxes — overlapping counts,
since the 14 labels and the walkthrough controls are different
controls.

**The fix.**

* `labelled(text, control, extra)` — one helper that assigns the
  control an `id` if it has none and emits `<label for="…">`. All 14
  label sites now use it. `grep -c 'el("label", { text:'` is **0**.
* The walkthrough items get their title as the accessible name:
  `aria-labelledby` points at the item's own title element, so the
  name a screen reader reads is the item the analyst is looking at.
* The hidden file input gets an explicit `aria-label`.

**The guard is `wb.browser.labels`**, and it audits **every section
AND both modals** — a field that only appears in a dialog is exactly
the field a section-level check misses. It also asserts the visible
label text is **still there**, so the fix cannot "pass" by deleting the
label.

Two mutation controls:

| mutation | what the guard reported |
|---|---|
| **A** — `labelled()` reverted to the sibling-label form | `FAIL: every form field carries an ACCESSIBLE NAME` — `['01:SELECT#sub-tool type=select-one', 'tool-modal:SELECT#?', 'tool-modal:INPUT#?', 'case-modal:SELECT#nc-auth']` — **1/2 checks passed** |
| **B** — the walkthrough's `aria-labelledby` removed | `FAIL: every form field carries an ACCESSIBLE NAME` — **47** unlabelled checkboxes in section 04 — **1/2 checks passed** |

The first run of the guard **failed on the real tree** and that
failure was the point: it found the 47 walkthrough checkboxes that the
hand audit had missed. The guard was written, then it found a defect,
then the defect was fixed. That is the order it should be in.

### 13.4 DEFECT 3 — the page was MOUSE-ONLY

The most serious of the three.

Measured: **30 Tab presses** on the live page cycled between exactly
**two** buttons — `Refresh` and `New case` — and never reached a single
section of the rail:

```
['BUTTON:Refresh', 'BUTTON:New case', 'BODY:HEX', 'BUTTON:Refresh', ... ]   x30
```

The cause: the section rail, the Tier 0 tabs, the walkthrough gate
heads and the file drop zone were **all `<div onclick>`**. A `<div>`
with a click handler is not focusable, has no role, and does not
respond to Enter or Space. So:

* a keyboard user could not **change section** at all;
* could not **switch a Tier 0 tab**;
* could not **open a walkthrough gate** — and the gates hold **43 of
  the 51** walkthrough items;
* could not **choose a file**, which is the only way into Tier 0.

The page was completely mouse-only. A workbench an analyst cannot
drive without a mouse is not a workbench.

A fourth, smaller defect fell out of the same measurement: **the focus
indicator was invisible.** The UA outline on this dark theme is
`1px auto rgb(16, 16, 16)` — **black** on a `rgb(21, 26, 38)`
background. A keyboard user could not tell where they were.

**The fix.**

* The rail items, the Tier 0 tabs, the gate heads and the drop zone are
  now **`<button>`s** (with `type="button"`, so none of them can submit
  anything). A button gives the native focus, the native Enter/Space
  activation and the native semantics, for free.
* The Tier 0 tabs are a real **`role="tablist"`** with
  `aria-selected`, and the **arrow keys** (plus Home/End) move between
  them.
* The gate heads are **disclosures** with `aria-expanded`.
* The rail's active item carries **`aria-current="page"** — without it
  the rail is 14 equal buttons and the user has no idea where they are.
* The drop zone's blocks became `<span>`s (a `<button>` may contain
  phrasing content only), displayed as blocks so the **layout is
  unchanged**.
* A **visible focus ring**: `:focus-visible { outline: 2px solid
  var(--info) }`.
* A `<button>` reset in the CSS for the three converted classes, so
  they look **exactly** as the `<div>`s did.

**The guard is `wb.browser.keyboard`**, and it checks **reachability**,
not markup — a div with a `tabindex` would pass, and a button that is
unreachable would not. It asserts that all 14 sections are reached by
Tab, that Enter changes the section, that `aria-current` is set, that
the focus ring is visible *and* is not the element's own background
colour, that the drop zone and the gate heads are keyboard controls,
that Enter opens a gate, and that the arrow keys move the Tier 0 tabs.

Two mutation controls:

| mutation | what the guard reported |
|---|---|
| **A** — the rail items back to `<div onclick>` | `FAIL: every section of the rail is reachable by TAB` (0 of 14), `FAIL: ENTER on a rail item changes the section` (active was `03`, expected `08`), `FAIL: the focused control shows a VISIBLE focus ring` — **5/8 checks passed** |
| **B** — the focus ring removed | `FAIL: the focused control shows a VISIBLE focus ring` — `the focus outline is none 3px rgb(223, 229, 240) on a rgb(27, 33, 48) background` — **7/8 checks passed** |

Two things about the guard are worth recording, because both are ways
a guard can pass for the wrong reason:

* The Tier 0 tab check **loads a file first**. The tab strip does not
  exist until a file has been analysed, so a check that read the tab
  strip without one would read **zero** elements and prove nothing.
* The gate check **creates a case first**, for the same reason: the
  walkthrough does not render without one, and a check that reads an
  empty section passes vacuously.

### 13.4b DEFECT 4 — the gate head repeated the gate id

A cosmetic one, found by reading the live DOM rather than by a probe:
the gate head rendered the gate id in its own badge (`.gate-id`) **and**
the title next to it carried the id too — so every one of the 13 heads
read **"G0G0 — Intake & authorisation"**.

`GATE_TITLES` now holds the gate's *name* ("Intake & authorisation") and
the badge holds the id. The **export** still writes `"## G0 — Intake &
authorisation"`, because a document heading has no separate badge.

The check is folded into `wb.browser.keyboard` (which already had a case
and the gate heads on the page): it compares each head's `.gate-title`
against its own `.gate-id` and fails if the title starts with the id.

### 13.5 The live evidence

Against the running workbench on `:8902` (the proxy to the live API on
`:8899`), after the fixes:

```
nav item tag:      BUTTON   aria-current=page
tab order:         BUTTON:01 02 03 04 05 06 07 08 09 10 11 12 13 14
                   BUTTON:Refresh  BUTTON:⬇Drop a file h  BUTTON:New case
Enter on nav 07:   active section = 07, crumb = HEX/07 能力面 · Capability Surface
focus ring:        solid 2px rgb(90, 169, 240) on rgb(27, 33, 48)
drop zone:         BUTTON  aria-label="Choose a file for local static analysis …"
gate head:         BUTTON  aria-expanded=false
Enter on a gate:   collapsed gates 13 -> 12
checkbox name:     "Target is staged on disk with a recorded …"
unlabelled fields: none   (sections 01, 02, 04, 05, the tool modal, the case modal)
console errors:    none
```

### 13.6 The suite

Two full runs were needed, because the first one started **before** the
round-5 fixes landed.

**Run 1** (`/tmp/w10r5/results_r5.json`, 05:58 → 06:39):

```
RESULT  279/286 passed   7 failed   0 skipped   (2514.4s)
```

This run **measured a tree that was mid-repair**: the walkthrough-label
fix landed at ~06:20 and the keyboard fixes at ~06:28, both **inside**
the run. It is recorded here for honesty, but it is **not** the
authoritative measurement.

**Run 2** (`/tmp/w10r5/results_r5b.json`, 08:00 → 08:36) — on the
**final** tree, with every round-5 fix in place:

```
RESULT  288/293 passed   5 failed   0 skipped   (2548.3s)
```

| slice | result |
|---|---|
| full platform suite | **288/293 passed**, 5 failed, 0 skipped |
| `wb.browser` | **21/21 passed** (18 in round 4, +1 `wb.browser.modal`, +1 `wb.browser.labels`, +1 `wb.browser.keyboard`) |
| `hexapi` | **25/25 passed** |

**All 21 `wb.browser` items and all 25 `hexapi` items passed in run 2.**
Every one of the 5 failures is in another window's slice.

**Re-confirmed on the final tree**, in isolation from the other
windows' runs:

```
$ python3 tests/run.py -k "wb.browser"   ->  RESULT  21/21 passed  0 failed  (196.7s)
$ python3 tests/run.py -k "hexapi"       ->  RESULT  25/25 passed  0 failed  (24.9s)
```

One `hexapi` item flaked **once** during a group re-run
(`hexapi.job.targetkind.rejected`, 400 ms) and passed on its own
(0.75 s) and on the next group re-run (25/25). Its source file
(`tests/cases/hex_api.py`, mtime 2026-12-10 21:54:37) was **not**
being edited at the time, and the item asserts a 400 from the API —
so this is the API server's state under the load the other windows
were putting it under, not a source race. It is recorded because a
"25/25" that was once 24/25 should not be reported as a flat 25/25.

### 13.7 The 5 failures — triage

| failing item | isolated re-run | file mtime | verdict |
|---|---|---|---|
| `g3.rank.functions.verdict` | **PASS** (2.7 s) | `tests/cases/g3_rank_functions.py` — **08:06:37** | **race** — the file was rewritten *inside* the 08:00–08:36 run |
| `g3.rank.functions.has.teeth` | **PASS** (2.5 s, 3/3 with the group) | (same file) | **race** |
| `g4.dvwa.flow.authenticates.before.scanning` | **PASS** (36.9 s) | `tests/cases/g4_dvwa_flow.py` — **08:37:26** | **race** — the file was rewritten *after* the suite had already measured the item |
| `g4.dvwa.flow.checks.have.teeth` | **PASS** (1.2 s, "4 teeth fired, each for its own reason") | (same file) | **race** |
| `g4.dvwa.flow.records.detection.counts` | **FAIL** (twice: 323.9 s, 91.5 s) | (same file) | **real failure in Window 11's area — left alone, recorded here** |

**Three of the four "race" verdicts rest on the mtime evidence above**:
the source file was rewritten while the suite was reading it, so the
item measured the file rather than the property. The fourth
(`records.detection.counts`) needs its own account.

#### `g4.dvwa.flow.records.detection.counts` — a REAL failure, in Window 11's code

This one does **not** pass in isolation. Its own docstring says why:

```
MEASURED 2026-12-11: on a host under load the peer target stopped
answering MID-SCAN and nuclei returned 0 findings -- a zero that
looks exactly like the old unauthenticated zero.  The flow now
checks the target's liveness before and after the scan, and this
check RETRIES when the target died during it: a target that died
is not a finding about DVWA.
```

Isolated re-runs produced:

```
attempt 1: the target did not answer through the scan (None); retrying
attempt 2: the target did not answer through the scan (None); retrying
attempt 3: the target did not answer through the scan (None); retrying
the target stopped answering DURING the scan on all three attempts
```

The host's load average at the time was **59.62** (15-minute average
**52.44**), with two other windows' suites and an emulated guest
(`qemu-x86_64` at 55 % CPU) running concurrently. The DVWA peer runs
under emulation and the target dies mid-scan under that load — which
is precisely the condition the check was written to *report* rather
than hide.

**This is Window 11's code and Window 11's gap**
(`G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate`). **No edit was
made to it by this window.** It is recorded here with the evidence, and
it is the one item of the round that is genuinely open.

One further note on the triage: the **first** isolated attempt failed
with a different error —

```
FenceError: could not create the task network 'g4fence-w11dvwashared':
Error response from daemon: network with name g4fence-w11dvwashared
already exists
```

— because **Window 11's own process (pid 59186) held that network at
the time**, with its DVWA peer container live. The re-run was deferred
until `docker network ls` showed the network free (09:03:44) and was
then repeated. That is the same class of contention as the round-4
supervisor race, and the same rule applies: **verify around it, do not
edit it.**

### 13.8 The gap tracker

Measured from `work/gaps.jsonl` at **08:57:15** (the file's mtime —
it is still moving, so the counts are given with the timestamp they
were read at):

| state | count |
|---|---|
| gaps recorded | **134** |
| gaps CLOSED+TESTED | **82** |
| gaps OPEN | **52** |
| gaps **FAILING** | **2** (both in another window's slice; see below) |

(Round 4 measured 132 / 75 / 57. The one row **this window** added is
the URL-policy row of §13.1; the other rows that moved are another
window's work.) All six `WB-` rows remain CLOSED on a test that
PASSES, and this window's own row was re-read at the end of the round
and is **still intact and still CLOSED**.

**The FAILING count is computed the way the tracker computes it**: a gap
is FAILING if it names a test that **exists** but that test currently
**FAILS**. Cross-checking the **run-2** suite results against every
gap's `closed_by` field:

```
the failing tests in run 2:
  g3.rank.functions.verdict
  g3.rank.functions.has.teeth
  g4.dvwa.flow.authenticates.before.scanning
  g4.dvwa.flow.records.detection.counts
  g4.dvwa.flow.checks.have.teeth

gaps whose evidence test FAILED in this run: 2
  G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate
      -> g4.dvwa.flow.records.detection.counts
  G3-high-value-function-ranker
      -> g3.rank.functions.verdict
```

So **2 gaps are FAILING by the tracker's own rule** — their named
evidence test failed during run 2. One of them
(`G3-high-value-function-ranker`) is a **race**: its evidence test
passes in isolation (2.7 s) and its source file was rewritten inside
the run. The other
(`G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate`) is **genuinely
failing** — see §13.7 — and it belongs to Window 11, which owns both
the code and the gap. **This window changed no gap row.**

**None of the six `WB-` rows is among them**, and none of the five
failing tests is a `wb.browser` test.

### 13.9 What is still open after round 5

**Open in this window:**

* **The workbench has no authentication** — unchanged and deliberate
  (§10).
* **Catalogue entries are not runnable** — unchanged and deliberate
  (§10): the catalogue holds **31** entries and the runnable registry
  **6**; the counts move as other windows add tools, and the page
  derives both live rather than hard-coding them.

**Closed in this window, with a mutation-controlled guard each:**

* **The `javascript:` href** — closed in round 4 and now **recorded**
  as a closed gap (§13.1).
* **The modal** — takes the focus, closes on Escape, traps the
  keyboard, restores the focus, does not stack (§13.2).
* **The accessible names** — every field has one; the walkthrough
  controls are named by their own item titles (§13.3).
* **The keyboard** — the rail, the tabs, the gate heads and the drop
  zone are all reachable and operable, with a visible focus ring
  (§13.4).
* **The duplicated gate id** — the gate head reads "G0 Intake &
  authorisation" once, not twice (§13.4b).

**Open in ANOTHER window's area (recorded, not touched):**

* **`g4.dvwa.flow.records.detection.counts`** fails under host load
  (load average 59.62) because the DVWA peer dies mid-scan under
  emulation. It is Window 11's item and Window 11's gap; **no edit
  was made to it** (§13.7).
* **2 gaps are FAILING** by the tracker's rule — one a race, one the
  item above (§13.8).

---

## 14. ROUND 6 — sixth browser pass: stale-data honesty, narrow-viewport layout, and a third defect the strengthened guard found

Round 5 closed the URL-policy gap row and left the page at 288/293. Round 6
re-ran the suite, drove the browser through the surfaces round 5 named, and
found **three** defects, all in this window's own files. One of them was
found only because a guard that had been **vacuous** was strengthened.

### 14.1 The suite

Two full-suite runs, both on `python3 tests/run.py`:

| run | started | tree | result |
|---|---|---|---|
| A | 2026-12-11 10:44 | **before** the round-6 fixes | **294/294 passed, 0 failed, 0 skipped** (1928.6 s) |
| B | 2026-12-11 12:25 | **after** all three fixes | **298/298 passed, 0 failed, 0 skipped** (2067.1 s) — `wb.browser` **22/22**, `hexapi` **25/25** |

Run A is recorded because it is the first **clean** full-suite run in this
window's history — the five failures round 5 triaged (four races from other
windows rewriting files mid-run, one Window 11 G4 defect) were **all** gone
without any edit from this window. But run A started at 10:44 and the
round-6 fixes landed at 11:00 and later, so **run A measured the pre-fix
tree** and cannot be quoted as the state of the workbench. Run B is the
number that counts.

`wb.browser` gained one item this round (`wb.browser.freshness`, §14.6);
`hexapi` was not touched.

### 14.2 Defect 1 — a failed `/api/state` was SILENT, and the page showed stale rows as if they were current

**Found by:** routing `/api/state` to a 500 in the real browser while
`/api/health` kept returning 200.

**Measured before the fix:**

* the rail foot read `live · hex-api-v1 · worker up`;
* the health strip read `live`;
* the banner was **empty**;
* the notes index still showed **39 rows** — the previous load's rows;
* `S.apiState` was still the **old** payload, from the first load.

So a platform whose state feed had failed was presented as fully live, with
last-load data on screen and no hint that it was last-load data. The one
thing a workbench must never do is present old data as new.

**The fix** (`workbench/assets/workbench.js`):

* a new `partial` state in `computeState()` — a partial failure is its own
  state and is **not** `live`;
* `refreshState()` records the failure per feed in `S.partialFailures`
  (`HTTP 500` or the transport error) and clears it on the next success;
* the health strip, the rail foot and the banner each gained a `partial`
  branch naming the stale feed and its reason;
* a shared `staleNotice()` helper, inserted into the three consumers of
  `S.apiState` (`renderCatalogue()` section 05, `VIEWS.proposals` section
  12, `VIEWS.notes` section 13), so the **list itself** says what it is:

  > This list is the LAST GOOD copy — it could not be refreshed (HTTP 500).
  > Fetched 4s ago. It is not current.

**Verified live after the fix:** foot → `stale: /api/state`; strip →
`partial: 1 feed(s) stale | /api/state`; banner → *"Part of the platform
could not be refreshed: /api/state (HTTP 500). The rest of the page is live.
What you see from that feed is the LAST GOOD copy, fetched 4s ago -- it is
not current, and it is not being shown as if it were."*; the section notice
as quoted above. **After un-routing and refreshing, the foot returned to
`live · hex-api-v1 · worker up`** and 0 stale notices remained.

### 14.3 Defect 2 — the layout OVERFLOWED a narrow viewport

**Found by:** measuring `document.documentElement.scrollWidth` against
`clientWidth` at 1440 / 1100 / 900 / 768 / 480 / 360 px.

**Measured before the fix:** at 480 px and at 360 px the document was
**664 px wide** in a 480 / 360 px viewport (`hscroll=True`) and the topbar
ran off the right edge. The root cause was the grid's `1fr` track, which
has an implicit min-content floor: a wide child refuses to shrink.

**The fix** (`workbench/assets/workbench.css`):

* `.app { grid-template-columns: var(--rail-w) minmax(0, 1fr); }` — the
  floor is removed, so the content track may shrink below its content;
* `min-width: 0; overflow: hidden;` on `.topbar` and `.crumb`;
  `flex: none;` on `.health-strip`;
* a new `@media (max-width: 900px)` block stacks the layout — the rail
  becomes a **horizontal scrolling strip** (`.rail-scroll` becomes a row,
  `.nav-group-label` hidden, `.nav-item` gets a bottom border instead of a
  left border), `.rail-foot` becomes a row, the health strip is hidden
  (**its state moved to the rail foot, it was not dropped**), and the modal
  is sized to `calc(100vh - 20px)`.

**Verified live after the fix:** all six widths report `hscroll=False`; at
360 px the nav strip scrolls (scrollW 2572 / clientW 360); all **14** anchors
are still `<button>`s with their `data-section`; section 14 still navigates
(`active === '14'`); the rail foot still shows `live · hex-api-v1 · worker
up` with a non-zero box; the view is 360 px wide; and the new-case modal
fits (312×466 in a 360×800 viewport, `#nc-create` visible and in view).

### 14.4 Defect 3 — a table was CLIPPED, not scrolled, inside its panel

This one was **found by the strengthened guard**, not by hand — see §14.5.

**Measured on the real tree after defects 1 and 2 were fixed:**

```
the content column is 360 px in a 360 px viewport, and 1 element(s) are
clipped: ['DIV.panel content=425 box=330']
```

`.panel` carries `overflow: hidden` (for its rounded corners). At a 360 px
viewport a table **425 px** wide was therefore cut off at the panel's edge:
the right-hand columns were simply **gone** — no scrollbar, no indication
that there was more. A user on a phone would have read a truncated table as
a complete one.

**The fix** (`workbench/assets/workbench.css`): `.panel-body { overflow-x: auto; }`
— the panel body scrolls instead of clipping, so the content stays
reachable. The guard now measures **0 clipped elements** at 360 px.

### 14.5 The guard that was VACUOUS, and why it was strengthened

The new item `wb.browser.freshness` carries the round-6 checks. Its
narrow-layout check originally asserted only *"the page does not overflow a
360 px viewport"*.

**Mutation B** — revert `minmax(0, 1fr)` to `1fr` and disable the
`@media (max-width: 900px)` block, in a **copy** of the workbench (never
the shared tree) — **PASSED that check 8/8**. The guard was vacuous.

**Why:** the mutated tree still reported no horizontal scroll, because
`overflow: hidden` on the topbar **clipped** the overflowing content
instead of letting it overflow the document. Measuring the mutated copy
made it plain: `grid cols: 232px 128px`, `mainW: 128`, `tbClient: 128,
tbScroll: 430`, `hsClipped: True`. The original check could only see
"the document did not scroll", and clipping is one of several ways to
achieve that.

**The guard was therefore strengthened** to assert what actually matters:
the content column must get **≥ 90 %** of the viewport width, **and nothing
may be clipped** (any element whose computed `overflow-x` is `hidden`/`clip`
while its `scrollWidth` exceeds its `clientWidth`, and which has a non-zero
box). The strengthened check then **failed on the real tree** and surfaced
**defect 3** (§14.4) — the defect the weak check had been hiding.

### 14.6 The guard: `wb.browser.freshness`

Registered in `tests/cases/wb_browser.py`; 9 checks in one item:

| check | what it asserts |
|---|---|
| does NOT leave the page claiming to be live | with `/api/state` → 500, the foot and the strip do not say `live` |
| announced in a visible banner | the banner names the stale feed and its reason |
| carries its own notice | the section that reads the feed shows the LAST GOOD copy notice |
| returns to live when the feed recovers | after un-routing, the foot is `live` again |
| does not overflow a 360 px viewport | `scrollWidth <= clientWidth + 1` |
| gives the CONTENT the room it needs | content column ≥ 90 % of the viewport **and** 0 clipped elements |
| SURVIVE the narrow collapse | all 14 anchors are still `<button>`s |
| still VISIBLE at the narrow width | `#rail-foot-state` has a non-zero box and is not `display:none` |
| narrow-viewport anchor still navigates | clicking section 14 sets `active === '14'` |

### 14.7 The mutation controls (all run against COPIES via `HEX_WORKBENCH_DIR`)

The shared tree was never mutated while probing; every mutation ran in a
copy of `workbench/` under `/tmp/w10r6/`.

| mutation | what it reverts | result |
|---|---|---|
| **A** | the `partial` state — `computeState()` always returns `live`, and the failure is not recorded | **9 → 6/9**: *"does NOT leave the page claiming to be live"*, *"announced in a visible banner"*, *"carries its own notice"* all **FAIL** — the foot still says `live · hex-api-v1 · worker up` and the banner is empty |
| **B** | the grid floor (`minmax(0,1fr)` → `1fr`) and the `@media (max-width:900px)` block | **8/9**: *"gives the CONTENT the room it needs"* **FAILS** — `the content column is 128 px in a 360 px viewport, and 5 element(s) are clipped: ['SPAN.nav-label content=189 box=175', …, 'HEADER.topbar content=430 box=128', 'DIV.panel content=425 box=82']` |
| **C** | `.panel-body { overflow-x: auto; }` | **8/9**: *"gives the CONTENT the room it needs"* **FAILS** — `1 element(s) are clipped: ['DIV.panel content=425 box=330']` |

All three mutations were run against the **final** 9-check guard. Mutation
A was re-run after the guard was strengthened (§14.5), so its number below
is the one measured against the guard that ships.

**Mutation B is the interesting one**: it is the mutation that **did not
bite** the original guard (§14.5). It now bites, and it bites on the
*content*, not on the document scroll — which is the thing a reader
actually loses.

### 14.8 The surfaces exercised, and what each one showed

The brief named five surfaces. All five were exercised; three carried
defects and two did not.

| surface | result |
|---|---|
| **error / stale states** | **DEFECT 1** (§14.2) — a 500 on `/api/state` was invisible; stale rows were shown as current. Also exercised: the API fully down → foot `API offline`, banner *"API offline — Tier 0 local analysis is available; server tasks are not being sent. Last successful contact: 5s ago (Failed to fetch) …"*, Tier 0 still usable. **Fixed.** |
| **empty states** | `/api/cases` and `/api/jobs` returning `[]` → sections 02 / 03 / 04 / 06 each show their descriptive empty text. **No defect.** No crash, no blank panel. |
| **long-content overflow** | a 5000-character unbroken token injected into the Tier 0 strings/hex tabs, and the longest note leaf in section 13. **No defect** — the longest leaf text was 128 chars and nothing overflowed. (The *panel* clipping of §14.4 is a different defect: a wide **table**, not long text.) |
| **narrow viewport** | **DEFECTS 2 and 3** (§14.3, §14.4). Both fixed. |
| **keyboard flow end-to-end** | **No defect.** A case was created **by keyboard only**: Enter on *"New case"* → the modal opens with focus on `#nc-title` → typed → Tab to `#nc-create` → Enter → the modal closed and the case existed (`case id: w10r5-kbd-e2e-578566ca`). The note-viewer modal was also checked: focus taken, 25/25 Tabs trapped, Escape closes, focus restored to the *"Open"* button. |
| **input loss on navigation** | **No defect.** A walkthrough answer was typed, navigation went to section 02 and back, and the textarea still held `w10r5 unsaved draft`. (`S.drafts` is empty and no *"Not synced"* marker appeared, because the answer had reached the server.) |

Also exercised without defect: the tool-runner modal (every field named,
the select keyboard-operable) and the notes/briefs/proposals lists.

### 14.9 The gap tracker

`work/gaps.jsonl` at the time of writing: **134 rows — 84 CLOSED, 50 OPEN**.
**This window changed no row.** The brief allows append-only clean rows if
recording is needed; it was not needed, because all three round-6 defects
were **closed in the same round** and the tracker only counts a gap as
closed when the test it names exists and **currently passes** — a row
opened and closed inside one round would be noise. The precise rows a
reader would look for are therefore recorded here instead:

* **§14.2 (silent `/api/state` failure)** → `wb.browser.freshness`
  (mutation A).
* **§14.3 (narrow-viewport overflow)** → `wb.browser.freshness`
  (mutation B).
* **§14.4 (clipped panel)** → `wb.browser.freshness` (mutation C).

The six `WB-` rows recorded in earlier rounds remain untouched and remain
closed. The four `WB-` rows and the `INFRA` row for the `javascript:`
href (`INFRA-a-document-s-javascript-link-target-must-never-b`) belong to
this window's earlier rounds; the `INFRA` row for the draft reconcile
belongs to round 3. **No row owned by another window was read for
modification or rewritten.**

### 14.10 What is still open after round 6

**Open in this window, unchanged and deliberate:**

* **The workbench has no authentication** (§10).
* **Catalogue entries are not runnable** (§10): the catalogue holds **31**
  entries and the runnable registry **6**; both counts are derived live.

**Open in ANOTHER window's area (recorded, not touched):**

* `g4.dvwa.flow.records.detection.counts` — Window 11's item and gap
  (§13.7). It **passed in run B** (§14.1) — the round-5 failure did not
  reproduce, and nothing was changed to make it pass.

### 14.11 Files changed in round 6

* `workbench/assets/workbench.js` — the `partial` state, `S.partialFailures`,
  `S.apiStateAt`, the banner/strip/foot `partial` branches, `staleNotice()`.
* `workbench/assets/workbench.css` — `minmax(0, 1fr)` + the `@media
  (max-width: 900px)` stack + `.stale-notice` + `.panel-body { overflow-x: auto; }`.
* `tests/cases/wb_browser.py` — the new item `wb.browser.freshness` (9 checks).

Nothing was pushed.  `platform-improve` is not a git repository: there is a
`.git` DIRECTORY at its root, but it is **empty** (no `HEAD`, no `objects`,
no `refs` -- created on 2026-12-09), and `git status` there answers
`fatal: not a git repository`.  So there is no branch, no commit and no
remote to push to.  The northstar-agent-os repository was not touched.

---

## 15. ROUND 7 — the catalogue audit, the registration proof, and the auth threat note (2026-12-11)

### 15.1 The suite, before and after

The round-7 brief asked for the full suite to be re-run FIRST and the
numbers recorded.  The pre-round-7 baseline (the round-6 tree) was
**298/298**.  The round-7 tree's DEFINITIVE run is **383 passed,
3 failed, 6 skipped** (392 items, 2959.0 s) — **36 of this window's
own items are registered** (23 browser + 2 e2e + 2 catalogue-guard + 4
drift + 3 shadow + 2 round-7), and every one of them PASSES; the three
failures are triaged in §15.8a and **none of them is in this window's
files**.  §15.9 has the full account.

Everything in round 7 is in this window's own files.  Nothing in
Window 11's G4 area, Window 12's `hexapi/`, Window 14's gap-closing
rows, or Window 3's supervisor/L1 files was modified.
### 15.2 THE DECISIVE FINDING: the tool registry has no extension point

The catalogue audit could not simply "register the missing tools",
because **registration is not something the workbench can do**:

* `hexapi/registry.py` has **no manifest, no plugin directory, no
  importlib scan**.  A tool becomes runnable only by adding a
  `_register(Tool(...))` line with an adapter beside it.
* The worker runs as `python3 -m hexapi.worker` and does
  `from . import registry`.  A registration made in `platform-api.py`
  would never reach the executor — the API and the worker are separate
  processes with separate imports.
* `sitecustomize.py` was tested and is **not** a viable route: it is
  imported by every Python process on the host, so a project-root
  `sitecustomize.py` is a platform-wide side effect.

`hexapi/registry.py` is Window 12's file and is explicitly off-limits
for this window.  **Therefore the honest work available here is the
audit, the UI honesty, a ready-to-apply patch for the owning window,
and a proof that the patch works** — not a silent edit of another
window's file.

### 15.3 The catalogue audit

`workbench/catalogue_audit.py` is the audit.  The `registered` class is
**derived at run time** from the server's own registry (each adapter's
source is read for the script it invokes), so a file that gains an
adapter tomorrow moves out of `needs-runner` automatically, with no
edit.  Only the *reasons* are recorded, and each carries the
measurement it came from.

The catalogue is served to the workbench at **`/catalogue-audit.json`**
(a workbench route, not a platform route — the audit reads the
platform's `tools/` and `hexapi/`, which the workbench owns the view
of).  The file inventory the platform serves at `/api/state` is a
**list of files on disk**, and a file on disk is not a runnable tool;
before this round the workbench rendered that list under a plain
"catalogue" chip, so an unregistered entry looked exactly like a
registered one.

**Counts at the end of round 7** (51 catalogue files, 22 registered
scripts — both derived live, not written down; other windows are still
adding tools, so these are the counts at the moment of writing):

| class | count | what it means |
|---|---|---|
| `registered` | **22** | the server has an adapter; the tool graph offers a Run button |
| `needs-runner` | **12** | measured to work on this host, and its adapter is written, but the adapter is not installed |
| `not-runnable` | **17** | cannot run here, for a stated, measured reason |

**Every `needs-runner` entry has an adapter in the patch, and that is
checked rather than asserted.**  The check compares the live
`needs-runner` list against the patch's registrations, mapping each
adapter to the script it dispatches:

```
needs-runner: 12
needs-runner WITHOUT an adapter in the patch: []
patch registrations: 15 with a resolvable script: 15
```

The patch holds **fifteen** registrations for **twelve** remaining
`needs-runner` entries: three of them (`g3.symbolic_engine`,
`g6.ctem_engine` and `g6.web_coordinator`) were registered by their
owning windows while this round was running, so the installer SKIPS
them — and, as §15.14 records, now skips their DEFINITIONS too.
Measured on the final patched copy:

```
$ python3 workbench/apply_registry_patch.py --dest /tmp/w10-final-patch
skipped (already registered by another window):
  g6.ctem_engine, g3.symbolic_engine, g6.web_coordinator
duplicate defs: none
tool_ids: 35 unique: 35
```

**There are no UNCLASSIFIED entries.**  Three more catalogue files
appeared while this round was running — `g6_local_model_router.py`,
`g6_triage_copilot.py` and `refusal_probe.py` — and the audit reported
them `unknown` rather than guessing, which is the honest answer but is
also a hole in the panel ("1 UNCLASSIFIED", in the error colour).  All
three were measured and classified, and **the first two are honestly
runnable**, so both became `needs-runner` entries with an adapter in
the patch; the third (`refusal_probe.py`) is a refusal-rate HARNESS
that needs a model server and is honestly `not-runnable`.

**The AUDIT TABLE has 37 rows; the DERIVATION reports 12
`needs-runner`.  The difference is rows kept on purpose:** a file that
was written as `needs-runner` and was later registered by its owning
window stays in the table as the record of what it took
(`g3_symbolic_engine.py`, `g6_validation_gate.py`,
`enumeration_triage.py` are three of them).  The derivation OVERRIDES
the table — a file with an adapter is `registered` whatever the table
says — and the rows are kept as the record of what it took to register
them.  A table row is a note about the past; the classification is a
fact about the present.

**A catalogue file appeared MID-RUN and the audit reported it
`unknown` — which was right.**  `tools/g5_dex_unpack.py` landed at
**02:15:30**, while the final suite was running, and the derivation had
no row for it, so the panel showed "1 UNCLASSIFIED" in the error
colour.  The panel's behaviour is the honest one: a file nobody has
classified is a HOLE in the audit, not a category.  The file was then
measured and classified (§15.8a): it needs an XopProtector-PROTECTED
APK -- one carrying `assets/protector/dexes.zip`,
`assets/protector/config.json` and a `libprotector.so` -- and **this
host has no such sample**, so every run ends in the same refusal
before any unpacking happens:

```
$ python3 tools/g5_dex_unpack.py work/samples/com.wchung.qrshare_22.apk -o /tmp/dex --json
UNPACK FAILED: the APK carries no assets/protector/dexes.zip
rc=2
```

Every APK under `work/samples/` was checked for the container and none
carries it.  So the entry is **`not-runnable`**, with the measured
reason -- not `needs-runner`, because an adapter would only ever
report the refusal.  **The tool is correct; the INPUT is missing.**
The live panel now reads **0 unclassified**.

**AND the second failure was a REAL one, in another window's area.**
`kali.john.crack` asks John to use the `Raw-MD5` format, and **this
John build has no such format** — the Ubuntu package ships John 1.9.0
with the dynamic formats compiled out.  Measured:

```
$ /usr/sbin/john | head -1
John the Ripper password cracker, version 1.9.0
$ /usr/sbin/john --list=formats
Unknown option: "--list=formats"     (rc=1, no output)
$ john --wordlist=w.txt --format=Raw-MD5 h.txt
rc=1
ERR: Unknown ciphertext format name requested
```

and the same host's `g6_cpu_cracking_baseline.py` measures the formats
the local John DOES support: `['md5crypt', 'descrypt', 'bcrypt']`, and
cracks its own weak hash with `md5crypt` — **CONFIRMED**.  So the item
is asserting something this host cannot do, and the item's own
docstring says why: *"a run that loaded nothing 'cracked 0', which is
not a result but a NON-RUN."*  That item is another window's file
(`tests/cases/kali_tools.py`, the Kali area), so the defect was
**diagnosed, not patched** — the fix is to use a format this build
supports, or to assert the format support rather than a crack count.

**That is also why the table's row count and the panel's counts are
different numbers, and why they are allowed to be.**  The table is the
HUMAN record: every file that was ever classified, with the
measurement behind it, including the ones that have since been
promoted.  The panel is the CURRENT state.  A file that moved from
`needs-runner` to `registered` must not lose its reason from the
table, and must not still be counted as `needs-runner` on the panel.

**A SECOND file appeared mid-round, and the SAME thing happened.**
`tools/g6_web_coordinator.py` landed at **03:07:48** and was again
`unknown` for a while — the panel said "1 UNCLASSIFIED" until it was
measured and classified.  It is a **PLANNER** for a web assessment: it
keeps one durable model of the target, dispatches the experts by
endpoint, and collects one structured verdict per pair.  It takes a
`--base-url`, not a case target, and it **never fires a payload** — it
issues only safe requests — so running it against a target is a
read-only crawl, which is why it is honest to run it as a job.
Measured against the platform's own API:

```
WEB COORDINATOR REPORT
  target: http://127.0.0.1:8899
  endpoints: 0  assignments: 0
  coverage: 0/0 endpoints covered
  verdicts: CONFIRMED=0, REFUTED=0, INCONCLUSIVE=0
  the coordinator planned and dispatched; it issued only safe requests
  and fired no payload
```

0 endpoints is a fact about the API (it serves no HTML forms), not a
failure.  With neither `--base-url` nor `--model` it refuses with
rc=2 and "no model and no --base-url: nothing to do" — a correct
answer, so the verdict travels in the result.

**The counts are a MOVING TARGET, and that is the point.**  Between
this section being written and the suite finishing, other windows
added `tools/g6_triage_copilot.py`, `tools/refusal_probe.py` and
`tools/local_model_router.py`, and registered `g6.local_model_route`
(whose script is `local_model_router.py`, a DIFFERENT router from this
window's `g6_local_model_router.py`).  A written-down count would have
been wrong within the hour — which is exactly why the audit derives
every count from the live registry and the panel derives its headline
from the audit endpoint.  **The numbers in this table are the counts
at the moment of writing, not a promise.**

The `needs-runner` entries (each measured by running it):

| script | measurement |
|---|---|
| `apk_signing.py` | `work/samples/com.wchung.qrshare_22.apk` -> rc=0, verdict SIGNED, "the JAR signature verifies over 392 archive entries" |
| `dotnet_info.py` | `work/samples/dotnet-10.0.15-System.Net.Http.dll` -> rc=0, clr_rva=0x10660, 424 TypeDef, 3255 MethodDef |
| `js_sourcemap.py` | a bundle with a `sourceMappingURL` -> rc=0, recovered 1 source with `sourcesContent` |
| `lpunpack.py` | `work/samples/aosp-arm64/super/system-super.img --list` -> rc=0, geometry at 0x201000, 4 partitions |
| `jadx_safe.py` | `work/samples/com.wchung.qrshare_22.apk` -> rc=0, wrote `sources/` and `resources/` |
| `gguf_template_audit.py` | a GGUF header -> rc=0, JSON report with `tensor_count` |
| `screenshot_falsify.py` | `--self-test` -> rc=0, "13 checks, all as required" |
| `rebuild_from_source.py` | `--source work/samples --dry-run` -> rc=0, verdict NO-RECIPE (a correct answer: no sample carries a build recipe) |
| `g3_reachability_filter.py` | `--decompiled <tree> --findings <file>` -> rc=0; its `build_graph` wants the layout `resources` and the `manifest`, which the registered `g3.reachability` adapter does not pass |
| `g6_local_model_router.py` | `--table` -> rc=0, the routing table as JSON; `--route report_draft` -> "report_draft -> local (a report draft whose claims go through the ledger)"; `--route finding_holds` -> "finding_holds -> tool (adjudication is decided by tools, not models)".  A PURE decision table: no target, no model server, no model call |
| `g6_cpu_cracking_baseline.py` | `--outdir out --json out.json` -> rc=0, "verdict: CONFIRMED -- hashcat and john both cracked an own weak hash with an own wordlist"; hashcat's CPU backend benchmarked at "76798.7 kH/s (54.21ms)"; john's formats probed to "['md5crypt', 'descrypt', 'bcrypt']"; and "every hash here was generated by this tool from a password this tool chose; no third-party credential was touched".  It takes NO target: it measures the HOST |
| `g6_triage_copilot.py` | `--proposals <json> --decompiled <dir> --json` -> rc=0, and the report separates what the deterministic referees ADMITTED from what they REFUSED.  It needs BOTH arguments (with neither it prints its help and exits 2), and it is SLOW on a large tree: `--decompiled work/samples` did not finish in 120 s, while an empty directory returned in under a second |
| `g6_ctem_engine.py` | `--scope <json> --outdir <dir> --json <out>` -> rc=0, "CTEM LOOP ENGINE", "stages run : SCOPE -> DISCOVER -> PRIORITIZE -> VALIDATE -> MOBILIZE", "iterations : 1   converged: False", "verdicts : VALIDATED 0, REJECTED 0, UNDETERMINED 1", "actions : 0", and a receipt per stage ("VALIDATE is unlocked by PRIORITIZE").  It REFUSED three times first, each for a stated reason: "the scope names no asset: a scope with no asset is an absence, not a scope", "the discovery produced no candidate: nothing to prioritise", "the candidate 'c1' carries no evidence: a candidate with no evidence is a guess".  The verdict was UNDETERMINED and MOBILIZE refused to act on it ("refused: 1").  No model, no network |
| ~~`enumeration_triage.py`~~ | now **registered** — the owning window added its own adapter (with `enumeration`/`facts`/`scope` params) while this round was running, so the derivation moved it out of `needs-runner` with NO edit here.  My measurement of it stands: `--input <linpeas.txt> --json <out>` -> rc=0, "READ-ONLY ENUMERATION TRIAGE", "findings: 1 (REPRODUCED 1, FALSIFIED 0, CANDIDATE 0)", "host facts checked here: True", "privesc attempted: False   exploits attempted: False".  The finding was VERIFIED against this host, not read out of the line: "/usr/bin/passwd has the set-uid bit (mode 0o4755)", verdict REPRODUCED, decided_by "tool:enumeration_triage".  No model, no network, no case target.  My own adapter for it was REMOVED from the patch once the owning window's landed — the installer would have skipped it anyway, and a patch carrying a second version of a registered tool is a trap |

The `not-runnable` seventeen, with their reasons: `static_triage.py`
(capa/FLOSS/Speakeasy absent), `malware_prescreen.py` (InetSim on
127.0.0.1:1 refuses), `local_model.py` and `uncensored_probe.py` (no
model server on 127.0.0.1:11434), `behavior_sim.py` (takes a simulator
name and a ciphertext, not a target), `network_map.py` (scans a
NETWORK — a port range and a sandbox — not a target), `agent_sandbox.py`
(the sandbox HARNESS, not an analyser), `atom_verify.py` (a live feed
fetcher), `refusal_probe.py` (a refusal-rate HARNESS: it needs a model
server, so it reports its own verdict as UNCALIBRATED — measured:
`refusal rate: NOT REPORTED (the harness is not calibrated)`, `errors:
6 probe(s) failed (not scored)`), `benchmark_judge.py` (the CHEAP
JUDGE: it scores each pair twice — once with rules, once with the
local model — and the RULE wins where they disagree, so the
cross-check IS the tool; with no model it is honest about it and
reports "PARTIAL", "! no model was run", "compliance rate: NOT
REPORTED (the judge is not calibrated)", and its own JSON says
`canary_ok: null`), and the nine helpers/clients (`gh.py`, `stars.py`,
`verify.py`, `search_batch.py`, `cached.py`, `mcp_call.py`,
`mcp_stdio.py`, `mcp_stdio_batch.py`, `mcp_batch.py`).

**Entries that cannot run say WHY in the UI.**  The catalogue view
carries a fifth column, "Why", and a headline of chips.  A row that
cannot be dispatched says the measured reason; it does not look
runnable.  The guard `wb.browser.catalogue` (7 checks) asserts that
every row is classified, that none is left `unknown`, that every
non-runnable row carries a reason, that the headline agrees with its
own rows, that the audit's count and the table's count agree, that the
catalogue-backed tool ids are exactly the server's ids minus the
non-catalogue ones, and that the panel NAMES the non-catalogue ones.
§15.11 explains why the last three of those exist.

**The audit also warns about drift.**  The live API may be older than
the registry on disk (other windows add tools while the API runs); the
panel says so explicitly: "the running API serves N tool(s); the
registry on disk has M — restart the API to pick the rest up".
**Measured twice in this round**: first the API (started 17:58) served
**15** tools while the registry on disk held **16** — the missing one
was `g6.sample_report`, registered at 18:35 by another window; later
the API (restarted 20:04) served **17** while the registry on disk
held **19**.  The panel reports that drift correctly, which is the
whole point of deriving the count live rather than writing it down.

**And the same drift broke the AUDIT, once more, one level up.**  The
`registered` class was derived from the **in-process** registry, so a
tool added to `registry.py` after the workbench started was classified
`unclassified` even though the registry FILE had it.  The derivation
now takes the **union** of the in-process ids and the AST ids — so a
tool that is registered on disk is `registered` whether or not this
process knows about it yet.  This is the same defect as §15.12, one
level up: reading the running program instead of the file.

### 15.4 The registration patch, ready for the owning window

`workbench/registry_patch.py` holds fifteen adapter functions and their
registrations, and `workbench/apply_registry_patch.py` installs them
into a COPY of the platform:

    python3 workbench/apply_registry_patch.py --dest /tmp/scratch/platform

The tool ids: `g1.apk_signing`, `g1.dotnet_info`, `g3.js_sourcemap`,
`g5.lpunpack`, `g3.jadx_safe`, `g1.gguf_template_audit`,
`g4.screenshot_falsify`, `g3.symbolic_engine`,
`g3.reachability_filter`, `g5.rebuild_from_source`,
`g6.local_model_router`, `g6.triage_copilot`, `g6.ctem_engine`,
`g6.cpu_cracking_baseline`, `g6.web_coordinator`.

Three details that were measured rather than assumed:

* `apk_signing.py` prints its JSON to **stdout** and carries the
  verdict in the **exit code** (0 SIGNED, 1 UNSIGNED, 2 SIGNATURE
  MISMATCH, 3 NOT AN APK).  It takes no `--out` and no `--json-file`.
* `gguf_template_audit.py` prints a JSON **array** to stdout; it has no
  output-file flag either.
* `g6_local_model_router.py` is a **pure decision table**: no target,
  no model server, no model call.  `--table` prints the routing table
  as JSON and `--route <job>` answers one line.  Two platform details
  had to be got right for it to be dispatchable at all:
  `target_kinds` is `("file", "directory")` and **not** `("none",)`,
  because the platform derives the target kind from the case's target
  path (`hexapi/worker.py:_target_kind` — an empty path is `"file"`)
  and a kind the tool does not list is REFUSED by `Tool.validate`; and
  its `params` is the SCHEMA form
  `{"job": {"type": "string", "required": False}}`, not a bare string.
  A bare string is what the first draft used, and it produced a
  **500** from `POST /api/jobs` rather than a 400 — a crash, not a
  validation error.  Measured: `HTTP Error 500: Internal Server
  Error`, then `route=tool` after the fix.

**A collision is SKIPPED, not overwritten.**  `_register` is a plain
dict assignment, so a second registration of the same id silently
replaces the first.  While this round was running, another window
registered `g3.symbolic_engine` — the patch's version of that tool
would have clobbered the newer one.  The installer now parses the
copy's registry, skips the ids it already has, and prints what it
skipped.  Measured: `skipped (already registered by another window):
g3.ctem_engine, g3.symbolic_engine`, and the patched copy keeps the
owning window's version of both tools.

**And the collision's DEFINITION is skipped with it.**  §15.14 records
the defect this uncovered: skipping only the registration would have
left the appended adapter source to shadow the owning window's
function.

**The LAST adapter, and the one with the oddest shape.**
`g6_cpu_cracking_baseline.py` takes **no case target at all** — its
whole argument list is `--outdir`, `--json` and `--timeout`.  It
measures the **HOST**: it generates its own password, hashes it,
writes its own wordlist and cracks that.  So it is honest to run as a
job (nothing third-party is touched) but it says nothing about any
particular target, and the adapter's summary says so in words rather
than letting the job look like an analysis of the case.  Measured
through the patched registry:

```
summary: g6_cpu_cracking_baseline exit=0 verdict=CONFIRMED (a HOST
  baseline on own weak hashes; the case target is not what it analyses)
verdict: CONFIRMED
artifacts: ['.cache', 'cpu_cracking', 'cpu_cracking_baseline.json']
```

Its four verdicts (CONFIRMED / FALSIFIED / INCONCLUSIVE /
UNAVAILABLE) are deliberately kept apart: an UNAVAILABLE toolchain is
a statement about the host, not a false crack count, and the verdict
travels in the result so the UI can say which.

### 15.5 The end-to-end proof that a newly registered tool EXECUTES

`tests/cases/wb_catalog_e2e.py` (items `wb.catalog.endtoend` and
`wb.catalog.endtoend.mutation`).

The claim under test is not "the registry lists the tool" — it is "the
tool RUNS".  A queued job is a receipt that a row exists; it is not
proof that anything ran.  So the module:

1. builds a patched COPY of the platform (the shared tree is never
   mutated — the standing rule);
2. starts the API, **the job worker**, and the workbench from that
   copy, on private ports and a temp database;
3. drives a **real browser**: creates a case through the real modal
   with a JS bundle that has a source map, picks the newly registered
   tool in the real tool graph, submits a real job through the real
   Run dialog;
4. waits for the WORKER to run it, and asserts the job reaches
   `succeeded` **and that the tool's own output is on disk** — the
   recovered original source, with its exact content, in the job's
   artifact directory.

The worker is the point: the workbench's own browser harness starts no
worker, so a job submitted from that harness stays `queued` forever.
This module starts one, because the claim under test is precisely that
the tool executes.

**Result on the real tree: 8/8.**  The artifact containing
`export const recovered = 'the source map was read';` was
`<case>/job-…/sources/src/app.ts`; the job's result carried
`tool_id='g3.js_sourcemap' exit_code=0`.

**The mutation controls (both must FAIL the guard):**

* `unregister` — the new tool's adapter and registration are removed
  from the copy (by AST, not by text-guessing: a guess that leaves a
  dangling `_register(Tool(` turns the mutation into a syntax error,
  and a mutation that breaks the file it mutates proves nothing).
  Result: the tool graph does not offer it, the Run dialog never
  opens, and the guard goes RED.
* `no-extract` — the adapter is registered but runs the tool **without
  `--extract`**, so the tool still runs, still exits 0 and the job
  still **SUCCEEDS** — and yet the recovered source is **ABSENT** from
  the artifacts.  This is the mutation that matters: a guard that only
  watched the exit code would stay green under it.  Result: the
  artifact check goes RED while every other check stays green.

Both mutations were measured: `RESULT 2/2 mutations failed as
expected`.

**A SECOND PROBE, because one shape is not a shape.**  The source-map
probe proves a tool that reads a FILE and writes an artefact.  The
local-model router is the opposite shape: a pure decision table with
**no target** and a **PARAMETER** (`job`), whose answer is a ROUTE
rather than a file on disk.  Proving only the first shape would leave
the second untested — and the second is the one whose parameter
plumbing can be wrong.  It was: the first draft declared
`params={"job": ""}`, a bare string where the platform wants the
schema form, and the API answered **500 Internal Server Error**
rather than a 400.  (A crash instead of a validation error is worth
noting on its own.)

So the module now probes the router too: the job is submitted with
`params={"job": "finding_holds"}`, the worker runs it, and the check
asserts the **VALUE** — the summary says `route=tool` and the
artifact says "adjudication is decided by tools, not models".  A
router that routed an adjudication to a model would exit 0 and look
perfectly healthy, so the exit code alone is not the claim; the route
is.

The third mutation, `router-blind`, drops the `job` parameter so the
router always prints the whole table: the job still **SUCCEEDS** and
the tool still exits 0, but the route is not the answer — and the
check goes RED.  Measured: `RESULT 3/3 mutations failed as expected`.

**Result on the real tree: 13/13** (8 source-map checks + 5 router
checks), re-measured by running the module's own `_run_all()` and
counting the receipt lines.  (An earlier draft of this note said
"16/16 (8 source-map + 8 router)"; that number was a stale hand-typed
claim, not a measurement -- the module's item filters 13 named checks
and the run reports `RESULT 13/13 passed`.  A count in prose is a claim
too, so it is now derived from the run.)

### 15.6 The authentication threat note

**No login was bolted on this round**, as instructed.  This is the
note so that the decision is ready to take.  All the evidence below
was taken from the running server on 2026-12-11.

**Who can reach :8902 today.**  The workbench binds **127.0.0.1**
(`ss -ltnp` -> `LISTEN 127.0.0.1:8902`), and `serve.py --host` defaults
to `127.0.0.1` precisely because "the platform API has no
authentication".  So :8902 itself is reachable only from this host.

**The platform API behind it is NOT.**  The API binds **0.0.0.0:8899**
(`LISTEN 0 5 0.0.0.0:8899`), and it answers off-loopback:

| probe | result |
|---|---|
| `http://10.0.0.227:8899/api/health` | **200** |
| `http://100.70.209.120:8899/api/health` | **200** (the tailscale address) |

The workbench is a reverse proxy for `/api/*`, so **anything the
workbench can do, a caller on the LAN can do directly against
:8899** — the workbench's loopback binding protects nothing that the
API's own binding does not.

CORS is wide open, so a web page in any browser on the network can make
the calls itself:

    Access-Control-Allow-Origin: *
    Access-Control-Allow-Headers: Content-Type
    Access-Control-Allow-Methods: GET, POST, PUT, PATCH, OPTIONS

`platform-api.py`'s own docstring says "No auth (internal use only; do
not expose publicly without auth)".

**What an unauthenticated caller can do.**  Measured against the live
API:

| action | route | measured result |
|---|---|---|
| create a case with an ARBITRARY `target.path` | `POST /api/cases` | 200, `target.path` stored verbatim (`/etc/passwd` was accepted) |
| queue a job against that case | `POST /api/jobs` | 200, `job.state=queued` |
| **have a REGISTERED ADAPTER READ AN ARBITRARY PATH** | the worker | **MEASURED**: a case whose `target.path` was `work/samples/OpenConsole.exe`, dispatched to `g1.pe_info`, ran to `state: succeeded`, `exit_code: 0`, `stdout_bytes: 10590` — the tool read and reported on a path the caller chose |
| close a case | `PATCH /api/cases/<id>` | 200 |
| write walkthrough answers | `PUT /api/cases/<id>/walkthrough` | 400 `unknown walkthrough item` for a made-up id; the route is open and takes any of the 51 real ids |
| cancel a job | `POST /api/jobs/<id>/cancel` | open |
| write a task file | `POST /api/task` | 200, `20261211-170159-task.md` written |
| read every note, case, job and the activity feed | `GET /api/notes/<name>`, `/api/state`, `/api/cases`, `/api/jobs`, `/api/activity` | 200, no credential |

The severity ordering is: the **arbitrary path read** first (a caller
picks a path on the host, a registered adapter opens it and its output
is written into the artifacts root), then the **write** surface (cases,
jobs, walkthrough answers, task files — anything an analyst sees in the
UI can be altered by anyone on the LAN), then the **read** surface
(notes include the project's own analysis, and `/api/state` carries the
whole workspace layout).

The artifacts the worker writes are **not served by any route** (there
is no `/api/artifacts/...`; the paths are relative to the artifacts
root and the file itself is not exposed) — so the arbitrary-path read
is currently only reachable by an operator with filesystem access, not
over HTTP.  That is a mitigation, not a fix: it is one route away.

**What the minimal gate should be.**  In order of cost:

1. **Bind the API to 127.0.0.1.**  One line in the API's own launcher
   — `platform-api.py:91` is
   `httpd = ThreadingHTTPServer(("0.0.0.0", args.port), handler)`, and
   the `0.0.0.0` is a **literal**, not a flag: there is **no `--host`
   option today** (`--port`, `--db`, `--artifacts` are the only
   flags).  Changing that literal to `127.0.0.1` — or adding a
   `--host` defaulting to `127.0.0.1` — removes every LAN caller at
   once, and it is the whole minimum if the workbench is the only
   consumer, because the workbench already proxies to it over
   loopback.  **Do this first; it is nearly free.**
2. **Drop the wildcard CORS.**  `Access-Control-Allow-Origin: *` is
   what lets a web page in the analyst's browser make the calls at all.
   Restricting it to the workbench's own origin (and to no origin for
   non-browser callers) closes the browser-driven path.

   **THIS ONE IS NOW AVAILABLE** — the owning window added a
   `--cors-origin` flag to `platform-api.py` (repeatable, also
   settable via `HEX_API_CORS_ORIGINS`), and the wildcard is only the
   DEFAULT.  **Measured** on a private instance started with
   `--cors-origin http://workbench.local`:

   | request | result |
   |---|---|
   | `Origin: http://workbench.local` | `200` + `Access-Control-Allow-Origin: http://workbench.local` |
   | `Origin: http://evil.example` | `200`, **no** `Access-Control-Allow-Origin` header at all |
   | no `Origin` header (a script) | `200`, no CORS header — non-browser callers are unaffected |

   So a browser page on another origin is blocked at the CORS layer
   while the workbench's own proxy (which is not a browser, and sends
   no `Origin`) keeps working.  It is now a ONE-FLAG change, not a
   code change.
3. **A shared bearer token on the workbench's proxy, if the API must
   stay reachable off-box.**  The gate belongs in the API, not in the
   workbench: the workbench already has a reverse proxy, so a token
   checked there covers the browser path, but a token checked only
   there leaves :8899 open directly.  If the API stays on 0.0.0.0, it
   needs the check itself.
4. **Least privilege on the write surface, once there is an identity.**
   Today `POST /api/cases` accepts any `target.path`.  A caller that
   can create a case can therefore point a tool at a path the analyst
   did not authorize.  With a token, the case's `target.path` should be
   confined to the project's `work/samples/` tree.

**What was deliberately NOT done.**  No login, no token, no CORS change
and no bind change was made to `platform-api.py` or `hexapi/`: the brief
for this round was explicitly to write the note and not to bolt on a
login, and `hexapi/` is Window 12's file.  `platform-api.py` is the
API's own launcher and sits outside this window's ownership as well,
so the bind change above is **recorded here, ready to take**, rather
than taken here.

**One thing changed under this note while it was being written**, and
it is worth saying plainly rather than quietly editing the note: the
owning window added `--cors-origin` to `platform-api.py` during round
7, so recommendation **2 is now a flag away** instead of a code
change.  The recommendation itself is unchanged, and the binding is
still `0.0.0.0` — the wildcard CORS is the DEFAULT, not the only
possibility.  The evidence above was re-measured against the running
server after that change: the wildcard is still in force on the live
instance, so the exposure described here is still real.

### 15.7 The round-7 browser defect pass

`tests/cases/wb_round7.py` (items `wb.browser.round7` and
`wb.browser.round7.mutation`) drives the surfaces round 6 did not.

**One real defect was found and fixed: a double-clicked "Create case"
form created TWO cases.**

The job form already had an in-flight gate — the button is disabled
while the request is in flight — because a per-submission idempotency
key would otherwise turn a double click into two jobs.  The CASE form
had no such gate, and the platform has no idempotency key for cases, so
one double click produced two cases with the same title, and the user
found them as duplicates in their own list.  **Fixed** in
`workbench/assets/workbench.js` by the same pattern as the job form:
the button is disabled for the duration of the request and released on
**every** path (success, rejection, timeout), so a failed submission
does not leave the workbench looking busy forever, and a second,
deliberate submission after the first has finished is not swallowed.

The check counts what the **server** holds, not what the page shows — a
page that shows one case because it re-rendered is not evidence that
only one case was created.  The two clicks are issued in ONE JavaScript
turn, which is what a real double click is; two separate `evaluate`
calls would be two turns, and by the second one the modal has already
closed, so the second click would find nothing to click and the test
would pass **for the wrong reason**.

**The mutation control:** the case form's in-flight gate is removed
**in a copy** of the workbench (`HEX_WORKBENCH_DIR` points at the
copy; the shared tree is never mutated) and the same pass is run
against it.  Measured: the good tree creates **1** case; the mutated
copy creates **2**, and the check goes RED.

This control exposed a defect in the control itself, which is worth
recording: the workbench directory was a **module constant read at
import time**, so the mutation run silently went back to the GOOD copy
and reported the good copy's pass as the mutation's result.  A guard
that has never been tested is not a guard; a guard that has been tested
against the wrong tree is worse.  The path is now read at CALL time.

**The five other surfaces, all clean:**

* **Rapid navigation** — clicking through all 14 sections with no wait
  between them, then settling: the active nav item, the section number
  in the rendered view's OWN heading, and the crumb must all agree.
  They do (`active='14'`, `view's own section number='14'`, crumb
  `HEX / 14 关于 · About`).  The workbench re-renders the whole view on
  every navigation, so this is where an interleaved render would show
  one section's content under another's heading.
* **A stale tab after a server restart** — the workbench is killed
  under an open page: the page shows **"API offline — Tier 0 local
  analysis is available; server t…"**.  It does not go on presenting
  the last-good data as if it were live.
* **A very long list** — the document stays at 720px in a 720px window;
  no unbounded growth.
* **Reduced motion** — under `prefers-reduced-motion: reduce` **no**
  rule in the stylesheet still animates.  This is checked by walking
  the CSSOM, because a browser cannot tell you "this would have moved";
  the rule has to be there.
* **200% zoom** — at a 640px viewport (a 1280px screen at 200%) the
  document is 640px wide in a 640px viewport: nothing is off-screen.

**A defect in the HARNESS, found while triaging the first full run.**
The browser suite waited for Playwright's `networkidle`, and the
workbench polls every 5 s — so a poll overlapping the wait kept the
network busy and `networkidle` never settled.  Under this host's load
that turned into a 30 s timeout, and two suite items went RED for a
reason that had nothing to do with the workbench (`wb.browser.anchors`
died of `TargetClosedError` after 470 s, `wb.browser.catalogue` of
`Page.reload: Timeout 30000ms exceeded` on a later isolated re-run).
The workbench now sets `data-hex-ready="1"` on the root element once
its first load completes, and the suite waits for **that**.  It is
deterministic and it does not care about the polling.  §15.9 has the
triage table.

### 15.8 The guards, and what each one can fail

| guard | item | mutation | measured result |
|---|---|---|---|
| the catalogue classifies every entry | `wb.browser.catalogue` | the flat `chip("catalogue","mute")` restored | **1/5** — 4 checks FAIL |
| a newly registered tool EXECUTES | `wb.catalog.endtoend` | `unregister`: the adapter and registration removed (by AST) | the tool is **ABSENT** from the graph, the Run dialog never opens |
| the same, on the tool's own OUTPUT | `wb.catalog.endtoend.mutation` | `no-extract`: `--extract` removed, so the tool runs, exits 0 and the job **SUCCEEDS** | the recovered source is **ABSENT** from the artifacts; every other check stays green |
| a tool with a PARAMETER and no target EXECUTES | `wb.catalog.endtoend` | — (the good tree) | the router job is accepted, the worker runs it, it **SUCCEEDS**, the summary says `route=tool`, and the artifact says "adjudication is decided by tools, not models" |
| the router's PARAMETER is not ignored | `wb.catalog.endtoend.mutation` | `router-blind`: the `job` parameter is dropped, so the router prints the whole table | the job still **SUCCEEDS** and exits 0, but the route is not the answer — the check goes red |
| a double click creates one case | `wb.browser.round7.mutation` | the case form's in-flight gate removed (in a COPY) | the server holds **2** cases titled `r7-double-submit` instead of 1 |
| the catalogue NAMES the tools that have no row | `wb.browser.catalogue.mutation` | the panel stops naming them | **FAIL** — the check goes red |
| the catalogue's registered COUNT is its own rows | `wb.browser.catalogue.mutation.count` | the audit reports one registered tool too many | **FAIL** — the headline claims 16, the table has 15 |
| the registration derivation survives SOURCE DRIFT | `wb.registry.drift.inspect` | the derivation goes back to `inspect.getsource` | the tool resolves to NOTHING — the defect that made the live panel call three registered tools UNCLASSIFIED |
| ...and the fix works on the SAME edited file | `wb.registry.drift.ast` | — (the good tree) | the AST derivation STILL resolves the tool, so the control above fails for the RIGHT reason |
| the derivation recognises BOTH dispatch helpers | `wb.registry.drift.workpy` | — (the good tree) | a tool dispatching a `work/` script resolves to `('gamma.py', False)` — registered, but NOT a catalogue file, so the panel must NAME it |
| the installer does not SHADOW another window's adapter | `wb.registry.shadow.no.duplicate.defs` | the installer appends every adapter source again | the patched copy defines `adapter_g3_symbolic_engine` and `adapter_g6_ctem_engine` **twice** — Python's last-definition-wins, and the registry still imports |
| every adapter source is ONE function | `wb.registry.shadow.sources` | `adapters(skip=...)` ignores the skip | the skipped adapters are still returned |
| the patch's sources survive SOURCE DRIFT | `wb.registry.shadow.drift` | `adapters()` goes back to `inspect.getsource` | the module hands back source that does not even parse |

The third row is the one worth keeping: it is the only one of the four
where the tool **succeeds** and the guard still fires.  A guard that
watched only the job's exit code would have stayed green under it.
The other three are caught by their own absence (the tool is missing,
the row is unclassified, the second case exists), which is why they
need the tool's own OUTPUT — not just its verdict — on the record.

The last two rows of the first block were added after the first full
round-7 run and are described in §15.11.  The second of them earned
its place the hard way: its first mutation broke a field **nobody
read**, so the guard stayed green and the control was vacuous.

The three rows after that are the shadowing defect of §15.14.  Their
mutations were all planted and all caught.  One of them (the drift
row) also earned its place the hard way: its first version re-imported
the module after the edit, so it went GREEN under the very mutation
it was written for — the guard was reproducing the wrong sequence.

### 15.8a The three failures in the FINAL run, and how each was triaged

The final full run (392 items) had exactly **three** failures, and they
are **three different things** — the same lesson round 6 taught, and the
reason a single "batch fix" would have been wrong.  **None of them is
in this window's files**, and all 36 of this window's own items PASS.

#### 1. `wb.browser.catalogue` — a RACE, and MINE (fixed at the source)

```
[361/376] wb.browser.catalogue   Hex workbench  (FAIL)  0.00s
    | FAIL: no catalogue entry is left unclassified
    |   1 unclassified: g5_dex_unpack.py
```

**The cause: another window added a catalogue file mid-run.**
`tools/g5_dex_unpack.py` appeared at **02:15:30**, and the audit table
had no row for it, so the derivation honestly reported it `unknown` —
which is the correct behaviour for an unclassified file, and exactly
what the guard is for.

**Isolated re-run: PASS** (123.09 s).  And the fix was already made:
the file was measured, classified, and added to the audit table, so the
live panel now reports **0 unclassified** and the browser shows the
reason for every row.

This is a race in the honest sense — the tree moved under the suite —
but it is also **this window's** item, and the standing rule says a
failure of mine is mine to fix.  It was fixed at the source (the audit
table), not by relaxing the guard: the guard was right, the table was
missing a row.

**The fix, measured:**

```
catalogue_count 51 registered_count 22
{'not-runnable': 17, 'needs-runner': 12, 'registered': 22}
unknown: []
```

and in the browser:

```
20 RUNNABLE
18 NOT RUNNABLE
--- DOM state cells: {'': 1, 'NOT RUNNABLE': 18, 'NEEDS A RUNNER': 12, 'REGISTERED': 20}
--- g5_dex_unpack row: NOT RUNNABLE | it needs an XopProtector-PROTECTED
    APK -- one carrying assets/protector/dexes.zip, ...
```

**The same race happened AGAIN, with a different file.**  On the next
run `g6_web_coordinator.py` (03:07:48) was the unclassified one, and
on the run after that the *mutation* item went red instead.  Both were
the moving tree; both re-run green in isolation; both were fixed by
classifying the file.  **A catalogue audit on a tree other people are
still writing to is a moving target, and the guard's job is to say so
rather than to guess.**

**And the count guard races the same way, for the same reason.**  The
`wb.browser.catalogue.mutation.count` item compares the panel's
registered count against the LIVE registry, and it went red once in a
`-k wb.` run and green in isolation (114.62 s), then green in a
three-item run alongside its two siblings (3/3, 353.9 s).  Its subject
is **two live views of a tree other windows are editing**: the
browser's snapshot of `/api/tools` and the audit endpoint's snapshot of
`hexapi/registry.py`.  When a registration lands between those two
reads, the two disagree — and the guard, which is asking "does the
panel agree with the server?", correctly says no.

That is a race in the *fixture*, not in the guard, and the honest
reading is the one the isolated re-runs give.  It is also the reason
the notes quote the counts **with the instant they were read**:
`catalogue_count 51 registered_count 22`, with `api_registered 23` of
which 1 dispatches a script outside `tools/` (`g6.sample_report`).

#### 2. `kali.john.crack` — a REAL failure, in another window's Kali area

```
[308/376] kali.john.crack   Kali integration  (FAIL)  0.06s
    | KALI: CMD /usr/sbin/john --wordlist=... --format=Raw-MD5 ...
    | Unknown ciphertext format name requested
    | KALI: CRACKED 0
```

**This one fails in ISOLATION too** — so it is NOT a race.  It is a
real defect, and it is **another window's**: the item is
`tests/cases/kali_tools.py` (Window 3's Kali area, off-limits here).

**The cause, measured on this host.**  The item asks John to use the
`Raw-MD5` format.  **This John's build has no such format** — the
Ubuntu package ships John 1.9.0 with the dynamic formats compiled out:

```
$ /usr/sbin/john | head -1
John the Ripper password cracker, version 1.9.0
$ /usr/sbin/john --list=formats
Unknown option: "--list=formats"     (rc=1, no output)
$ /usr/sbin/john --list=format
Unknown option: "--list=format"       (rc=1, no output)
```

Reproduced directly, outside the test:

```
$ john --wordlist=w.txt --format=Raw-MD5 h.txt
rc=1
ERR: Unknown ciphertext format name requested
```

**So the toolchain cannot do what the item asserts, on this host.**
That is a statement about the HOST, and the item reports it as
"CRACKED 0" — which is exactly the confusion the new
`g6_cpu_cracking_baseline.py` tool was written to end.  Its own
docstring says it:

> *This John's build has no `raw-md5` format (the dynamic formats are
> compiled out of the Ubuntu package), so a bare MD5 hex digest loads as
> ZERO hashes -- and a run that loaded nothing "cracked 0", which is not
> a result but a NON-RUN.*

and the same tool measures the formats the local John DOES support:

```
john /usr/sbin/john
  formats: ['md5crypt', 'descrypt', 'bcrypt']
  crack: CONFIRMED -- john cracked the own weak hash with the own wordlist
```

**What was NOT done, and why.**  The item and the helper it drives are
another window's files, and the Kali area is explicitly out of this
window's bounds, so the fix was **diagnosed, not applied**.  The
defect is real and it is recorded here with the evidence so the owning
window can take it: the item should use a format this John build
supports (`md5crypt` is one), or should assert the *format support*
rather than a crack count — a non-run reported as a zero crack is a
measurement of the wrong thing.

#### 3. `g5.dex_unpack.has.teeth` — a REAL failure, in another window's files

```
[220/392] g5.dex_unpack.has.teeth   G5 DEX unpacking  (FAIL)  0.21s
    | EXCEPTION AssertionError: the mutant's anchor is not in the source:
    |         checks.append(("V3 %s is not the shell stub" % name, bool(business),
```

**The cause: the tool was edited under the test's anchor string.**  The
test (`tests/cases/g5_dex_unpack.py`, 03:05:20) plants a mutant at

```
checks.append(("V3 %s is not the shell stub" % name, bool(business),
```

and the tool (`tools/g5_dex_unpack.py`, **04:24:47**) now says

```
509:        checks.append(("V3 %s is not the shell stub" % name, bool(own),
```

— the local variable was renamed `business` -> `own`.  So the anchor no
longer exists, the mutation cannot be planted, and the item goes RED
for a reason that has nothing to do with the code under test.

**Isolated re-run: still FAIL** — because the tree has not settled: the
tool is still being edited.  This is the same species as the earlier
`g6.ctem.engine.has.teeth` race, one window later in the same session:
a mutation guard that anchors on an exact source string is coupled to
the source's *wording*, and a rename breaks it.  The item is another
window's file.

#### And a fourth, found while triaging: `v13.sample.library.auth`

The sample-library item fails on the clean tree as well, and for a
reason that has nothing to do with the library:

```
| the item returned a verdict that is neither a skip nor a (bool, str) pair:
  ([{'basis': 'FDROID-OFFICIAL', ...}, ...], 'entries: 28\nentries with a
   disallowed basis: 0')
```

`tests/cases/v13_library.py:130` returns

```python
return (not bad and d.get("samples")), "\n".join(lines)
```

`not bad and d.get("samples")` is the **LIST** when the library is
clean, not a bool — so the runner rejects it as a broken item.  Measured
on the live library:

```
entries: 28  disallowed basis: 0
the verdict the item returns: list -> truthy: True | is a bool: False
```

**So the check is inverted in effect: it FAILS precisely when the
library is CLEAN, and would PASS only if the library had a disallowed
basis.**  The fix is `bool(not bad)`.  Another window's test file
(unchanged since 2026-12-04), so it is recorded here and not patched.

#### The earlier round-7 run had two more failures of the same kind

Both another window's `enumeration_triage`, caught mid-edit at 21:37,
and both re-run in isolation at 1/1 PASS.  They are the reason the
audit's `enumeration_triage` row reads "registered since this row was
written": the owning window is still moving that file, and the
classification is derived from the LIVE registry rather than frozen in
a table.

**No file of another window's was modified in this round.**  The fixes
were to diagnose, and — for this window's own failure — to add the
missing audit rows.
### 15.9 The suite numbers

**THE DEFINITIVE ROUND-7 RUN: 383 passed, 3 failed, 6 skipped (392
items, 2959.0 s of item time).**  All three failures are triaged in
§15.8a and **none of them is in this window's files**: one is a race
in another window's G5 files, one is a real failure in another
window's Kali area (this John build has no `Raw-MD5`), and one is a
latent bug in another window's sample-library test (it returns a list
where a bool is required, so it fails precisely when the library is
CLEAN).

**All 36 of this window's own items PASS** in that run, including the
three source-drift controls, the three shadowing controls, and both
catalogue mutation controls.

**The 6 skips are environment, not failure.**  Five are Kali tools
(`hydra`, `gobuster`, `msf`, `burp`, `tshark`) and one is
`g6.local_model.live_endpoint`; each skips because the thing it needs
is not running here.  A skip is not a pass and not a failure, and the
suite counts them separately.

**THE PREVIOUS ROUND-7 RUN: 374/376 passed, 2 failed, 0 skipped (376
items, 2469.1 s).**  Its two failures were `kali.john.crack` (the same
real failure as above) and `wb.browser.catalogue` — the race with
`g5_dex_unpack.py`, which was fixed at the source.

**A NOTE ON WHAT A "FINAL" NUMBER CAN MEAN HERE.**  The tree is SHARED
and other windows are still adding to it: `g5_dex_unpack.py` landed at
02:15, `g6_web_coordinator.py` at 03:07, and `hexapi/registry.py`
itself was edited at 03:36 — all during this round.  Two of this
window's own items were therefore caught mid-flight and both re-ran
green in isolation (§15.8a).  The suite number above is a
**measurement of the tree at that instant**, and it is quoted with the
item count and the item time so it can be checked rather than believed.
What is stable across every run is the thing that matters: **this
window's own 36 items pass**, and the audit's counts are derived live
rather than written down.

**A NOTE ON THE ITEM COUNT.**  The definitive run has 392 items; the
interim run quoted below had 363.  The extra items are this window's
three new shadowing controls (§15.14) plus items other windows added
in the meantime.  The count moved because the tree moved, not because
a number was typed: it is read from the suite's own `--results-json`
output.

The FIRST full round-7 run (before the drift fix, before the new
controls, on a smaller tree) finished at **324/327 passed, 3 failed, 0
skipped (4138.3 s)**.  The three failures were triaged, and they are
**three different defects** — not one symptom (the same lesson round 6
taught, and the reason a single "batch fix" would have been wrong):

| failing item | owner | triage | evidence |
|---|---|---|---|
| `wb.browser.anchors` | this window | **RACE** — the browser was killed mid-run by host load (load average **304** at the time), `TargetClosedError: Page.evaluate: Target page, context or browser has been closed` after 470.55 s | re-run in isolation: **2/2 PASS** (133.6 s) |
| `wb.browser.catalogue` | this window | **REAL** — a defect in this window's own guard, fixed below | re-run in isolation: **4/5**, failing check "the registered count matches the server's registry" |
| `infra.ghidra.fixture.timeout.patched` | Window 12 | **NOT MINE** — the INFRA item; the log says "VIOLATION: the plugin did NOT patch the fixture (fixture APPLIED (bound 10s -> 120s); subprocess APPLIED …)" | not touched here; it is Window 12's item |

The `wb.browser.anchors` race was not left to chance.  The cause was
identified and removed, not merely re-run: **the browser suite waited
for `networkidle`, and the workbench polls every 5 s**, so a poll that
overlapped the wait kept the network busy and `networkidle` never
settled.  Under this host's load (average 100+ during the round) that
turned into a 30 s timeout — `Page.reload: Timeout 30000ms exceeded` —
and a RED SUITE that had nothing to do with the workbench.  The
workbench now sets `data-hex-ready` on the root element once its first
load has completed, and the browser suite waits for **that** flag.  It
is deterministic and it does not care about the polling.

`wb.browser.catalogue` was a real defect in this window's guard, and
it is described in full in §15.11 — it is not a re-run away.

**The workbench's own items after round 7: 33** — 23 in
`tests/cases/wb_browser.py` (the round-7 `wb.browser.catalogue` has 7
named checks), 2 in `wb_catalog_e2e.py`, 2 in `wb_catalogue_guard.py`,
2 in `wb_round7.py` and 4 in `wb_registry_drift.py` (the source-drift
controls, §15.12).  Every mutation-controlled one is listed in
§15.8.

### 15.10 The gap tracker

`work/gaps.jsonl` was **read only**.  No row was rewritten, appended or
reordered: the rows in this area belong to Window 14's gap-closing
work, and this round's findings are recorded here instead — with the
exact evidence a reader would need to close them.

The tracker's state at the end of this round: **134 rows, 98 CLOSED,
36 OPEN**.  (Round 6 recorded 134 rows / 84 CLOSED / 50 OPEN — the
change is **another window's** closing work, not this window's; this
window's six `WB-` rows are unchanged and still CLOSED.  Measured,
not remembered: `Counter` over the parsed rows.  The file was last
written by another window at 00:03:16, i.e. while this round was
running.)

* **The catalogue-vs-registered gap** — the honest record is this
  section's table (§15.3), not a gap row.  The gap's own framing ("31
  catalogue vs 6 registered") is **STALE**: the counts are derived live
  and were **51 catalogue files vs 22 registered scripts** at the end of
  this round, and other windows are still adding tools.  The live
  panel shows **22 runnable / 12 need a runner / 17 not runnable**, and
  **0 unclassified**.  (The counts move; they are read from
  `/catalogue-audit.json`, never typed.)
* **The double-submit defect** (§15.7) — a defect with a passing
  regression guard is not a gap.
* **The authentication surface** (§15.6) — the evidence is in this
  note; a gap row would duplicate it without adding evidence.

**One exact row is named here, as the brief asks, in case the owning
window wants it:** the row
`WB-the-tool-graph-must-have-real-execution-entry-points` (CLOSED) is
the row this round's work bears on most directly — the audit makes the
tool graph honest about which entries have real execution entry points,
and the end-to-end proof shows a newly registered entry executing.  The
row is left untouched and its state is not changed here.

### 15.11 The catalogue guard compared two different things

The failing check in `wb.browser.catalogue` read:

> the table shows 15 registered; the server's /api/tools has 16

and the guard that produced it asserted `n_reg == len(api_tools)`.
That is a **category error**, and it was in this window's own test:

* `n_reg` is the number of **`tools/*.py` files** that have an adapter
  — a CATALOGUE-scoped number.
* `len(api_tools)` is the number of **every tool the server serves** —
  an API-scoped number.

The two became different when **another window registered a sixteenth
tool whose script is not a catalogue file**.  Measured, from the live
registry:

```
g6.sample_report    make_sample_report.py    NOT-IN-tools/
```

`make_sample_report.py` lives in `work/`, not in `tools/`, so
`g6.sample_report` is registered and dispatchable but correctly has
**no row** in the catalogue table.  The catalogue was right; the guard
was wrong — it asserted that a catalogue-scoped count equals an
API-scoped count, which is false by design the moment a non-catalogue
tool exists.

The fix compares **like with like**.  The audit endpoint now reports
the per-tool script map and the two derived sets:

```python
"tool_scripts": tool_scripts,
"catalogue_backed_tool_ids": catalogue_backed,     # 15
"not_catalogue_backed_tool_ids": not_catalogue_backed,  # 1
```

and the guard asserts **set equality** rather than count equality:

```python
backed == sorted(set(api_ids) - set(outside))
```

The panel also **names** the tools that have no row ("registered but
not a catalogue file (no row above): g6.sample_report"), so a reader
is not left wondering where a registered tool went.

Two further things fell out of the fix, and both are worth recording
because they are the same lesson in different clothes:

1. **`registered_count` was DEAD.**  The audit endpoint reported it;
   nothing read it (the panel derived its headline from its own rows).
   A field nobody reads cannot be mutated into anything, so the
   `miscount` mutation control was **vacuous** on its first attempt —
   it broke a field with no effect and the guard stayed green.  The
   panel now takes its headline count **from the endpoint** and the
   suite checks that the endpoint's count and the table's own row count
   agree.  Two independent derivations of one number, cross-checked.
2. **A count needs its own agreement check.**  The set comparison is
   between the catalogue's tool ids and the server's; a count that is
   one too high does not change the set.  That is exactly why
   "the audit's registered count is the table's registered count" is a
   separate check and not a corollary of the set check.

Both new checks were **shown able to fail**, with the mutation run
against a COPY of the workbench (never the shared tree):

| control | mutation | measured |
|---|---|---|
| `wb.browser.catalogue.mutation` | the panel stops naming the tools with no row | **FAIL** — "the panel names the tools that have no catalogue row" goes red |
| `wb.browser.catalogue.mutation.count` | the audit reports one registered tool too many | **FAIL** — "the catalogue headline agrees with its own rows" and "the audit's registered count is the table's registered count" go red |

Both controls now report **"the guard FAILED as expected"**.

A third control was needed to make the first one non-vacuous.  Its
first version asserted that the tool id appeared anywhere in the
`#view` text — but the tool graph also lists every registered tool, so
`g6.sample_report` appeared there and the check stayed GREEN while the
catalogue panel said nothing.  The panel's summary now carries
`id="cat-summary"` and the check reads **that** element, so the
assertion is about the catalogue panel and nothing else.

**The generalisable rule, worth more than the feature:** a mutation
control is only a control if the thing it breaks is **on the path the
guard measures**.  Twice in this round a mutation reported "DID NOT
FAIL" for two different reasons — a field nobody read, and an
assertion scoped too widely — and in BOTH cases the mutation was
correct and the CHECK was at fault.  So when a control does not fail,
the first question is not "is the guard weak?" but "**is the mutated
thing reached?**"  If it is not, the fix is to make the path real (a
field nobody reads should be made load-bearing, or removed) rather
than to keep a mutation aimed at nothing.

### 15.12 A REAL DEFECT FOUND BY WATCHING THE LIVE PANEL: source drift

This is the round-7 finding that was NOT on the list, and it is the
one that would have shipped.

**The symptom.**  After restarting the workbench to pick up an audit
change, the live panel reported **three REGISTERED tools as
UNCLASSIFIED**: `g6_attack_chain.py`, `g6_scanner_bridge.py` and
`benchmark_judge.py`.  All three HAVE adapters.  A fresh Python
process resolved all three correctly.  So the audit was saying "nobody
classified this" about files that are classified — and the panel
showed an "UNCLASSIFIED" chip in the error colour.

**The cause.**  The audit derived a tool's catalogue script with
`inspect.getsource(tool.adapter)`.  `getsource` reads the source FILE
from disk, **BY LINE NUMBER**, at call time — while the running
process holds the code objects it imported at START time.  Another
window edited `hexapi/registry.py` (mtime **20:33**) while the
workbench had been running since **20:20**.  Every line number
shifted, and `getsource` returned the WRONG function.

**Reproduced in a scratch directory**, with a synthetic registry:

```
BEFORE edit: a -> one.py | b -> two.py
AFTER  edit (running module unchanged): a -> NOMATCH: def _py(s): | b -> one.py
```

`getsource(adapter_two)` returned `def _py(s):` — a function three
lines above the one it was asked for.  The regex found no `_py("...")`
in it, so the tool resolved to nothing and the audit called it
unclassified.

**The fix.**  Parse the registry with `ast`, which reads the FILE and
is immune to line-number drift, and read the file fresh so it also
picks up registrations made after this process started.  The
`inspect` path is kept as a fallback for a registry whose shape the
AST walk does not recognise, and the two are cross-checked — the AST
wins, because it reads the file as it is now.

```python
ast_map = _registry_adapter_scripts()
if tool_id in ast_map:
    return ast_map[tool_id]
```

**The controls** (`tests/cases/wb_registry_drift.py`, three items),
and the middle one is the one that matters:

| control | what it does | expected |
|---|---|---|
| `wb.registry.drift.control` | the OLD derivation on an **unedited** registry | RESOLVES — so the control below fails because of the DRIFT and not because the fixture is broken |
| `wb.registry.drift.inspect` | the OLD derivation on an **edited** registry | resolves to NOTHING — the live defect |
| `wb.registry.drift.ast` | the NEW derivation on the **SAME edited** registry | STILL RESOLVES — the fix works on the file that broke the old one |

A first control that says "the tool was not resolved" proves nothing
unless the same file, under the good derivation, IS resolved.
Otherwise the failure could be the file's fault rather than the
derivation's.

**The SAME defect, one level up: the tool IDS came from the running
process.**  `registered_scripts()` iterated `registry.tool_ids()` — the
in-process registry — so a tool added to `registry.py` after the
workbench started was classified `unclassified` even though the
registry FILE had it.  The derivation now takes the **union** of the
in-process ids and the AST ids, so a tool that is registered on disk
is `registered` whether or not this process knows about it yet.

**And a THIRD shape, found by the panel's own set comparison.**  The
AST walk recognised `_py("<script>")` — a script in `tools/` — but the
registry also has `_work_py("<script>")` for a script in `work/`.  A
tool that dispatches a `work/` script is registered and dispatchable
but correctly has **no catalogue row**, and the derivation returned
`None` for it, so the panel **silently lost it** from its accounting:
the tool id was in `registry_on_disk` and in the API's list, and in
neither of the panel's two sets.  MEASURED: `g6.sample_report` uses
`_work_py("make_sample_report.py")`.  The derivation now records
`(script, is_catalogue_script)` and the panel names the tool again.
Control: `wb.registry.drift.workpy`.

**The generalisable lesson.**  Reading a source file to learn what a
running program does is only correct while the file and the program
agree.  In a tree where **several windows edit the same file while a
server is running**, that assumption is false by default, and the
failure is silent: the code does not raise, it just answers about the
wrong thing.  The audit was asked "is this file classified?" and it
answered "no" — confidently, and wrongly.

### 15.13 Files changed in round 7

**New:**

* `workbench/registry_patch.py` — the **fifteen** adapters and their
  registrations, ready for the owning window — with `adapters()`
  reading the sources by AST rather than by `inspect.getsource`
  (§15.14).  Thirteen, because every
  one of the `needs-runner` entries now has an adapter, plus
  `g3.symbolic_engine` (which another window has since registered, so
  the installer skips it).
* `workbench/apply_registry_patch.py` — the installer, which refuses
  to touch the shared tree and skips colliding tool ids — **and now
  skips the colliding adapter's DEFINITION with it** (§15.14), so the
  appended copy cannot shadow the owning window's function.
* `tests/cases/wb_catalog_e2e.py` — the end-to-end registration proof
  and its mutation control.
* `tests/cases/wb_round7.py` — the round-7 defect pass and its
  mutation control.
* `tests/cases/wb_catalogue_guard.py` — the two mutation controls for
  the catalogue's registered-count guard.
* `tests/cases/wb_registry_drift.py` — the FOUR controls for the
  source-drift defect (§15.12): the old derivation works clean, fails
  under drift, the new one survives drift, and the derivation
  recognises BOTH dispatch helpers (`_py` and `_work_py`).
* `tests/cases/wb_registry_shadow.py` — the THREE controls for the
  shadowing defect (§15.14): no function is defined twice in the
  patched copy, every adapter source defines exactly the one function
  its registration names, and the AST derivation survives a line shift.
* `tests/cases/wb_catalogue_guard.py` — unchanged this round; its two
  mutation controls still pass and were re-run.

**Modified:**

* `workbench/catalogue_audit.py` — the **AST-based registration
  derivation** that replaced `inspect.getsource` (§15.12), and the
  **union** of the in-process and on-disk tool ids so a tool added
  after this process started is still `registered`; the `needs-runner`
  reason text now says the adapter is WRITTEN but NOT INSTALLED, so
  the panel cannot imply the entry is runnable; and the
  `benchmark_judge.py` row (a model-judge harness that needs a model
  server) and the `enumeration_triage.py` row (registered by its
  owning window while this round ran).
* `workbench/serve.py` — the `--platform-root` option and the
  `HEX_PLATFORM_ROOT` override (so a copy of the workbench can still
  find the platform's `tools/` and `hexapi/`); the
  `/catalogue-audit.json` route, which never raises; the audit
  endpoint's `tool_scripts`, `catalogue_backed_tool_ids` and
  `not_catalogue_backed_tool_ids`, and `registered_count` now derived
  from the rows it reports.
* `workbench/assets/workbench.js` — the catalogue view's fifth column
  and headline chips; the audit refresh; **the case form's in-flight
  gate**; **the `data-hex-ready` readiness signal** (set once the
  first load completes); the catalogue panel's `id="cat-summary"`, its
  headline count now taken from the audit endpoint, and the line naming
  the tools that have no catalogue row.
* `tests/cases/wb_browser.py` — `--platform-root` passed to the
  harness; the new item `wb.browser.catalogue` (7 checks, after the
  round-7 second pass); **the readiness-signal waits** that replaced
  `networkidle` (see §15.9); `WORKBENCH` → `_workbench_dir()` so the
  mutation control really runs against its copy; **the harness now
  removes its scratch directory** (it leaked one per browser pass --
  243 had piled up under /tmp by the end of the round).
* `tests/cases/wb_round7.py` — the same scratch-directory cleanup.
* `tests/cases/wb_catalog_e2e.py` — the second probe (a tool with a
  PARAMETER and no target: the local-model router), its
  `router-blind` mutation, and the same scratch-directory cleanup.

(`workbench/assets/workbench.css` was NOT changed in round 7: the
catalogue's fifth column and its chips reuse the existing `.tbl`,
`.chip` and `.inline` styles, and the panel body already scrolls
horizontally from round 6, so a long "Why" cell scrolls rather than
overflowing.)

Nothing was pushed.  `platform-improve` is not a git repository: there is a
`.git` DIRECTORY at its root, but it is **empty** (no `HEAD`, no `objects`,
no `refs` -- created on 2026-12-09), and `git status` there answers
`fatal: not a git repository`.  So there is no branch, no commit and no
remote to push to.  The northstar-agent-os repository was not touched.

### 15.14 A SECOND REAL DEFECT FOUND BY READING THE PATCHED REGISTRY: the silent shadow

The shadowing defect is the same species as the source drift in
§15.12, and it was found the same way: not by a failing test but by
**reading what the code actually produces**.

**What the installer did.**  `apply_registry_patch.patch_registry()`
builds a COPY of the platform and appends the round-7 adapters and
registrations to the copy's `hexapi/registry.py`.  It already skipped
a `_register(Tool(...))` call when the copy's registry ALREADY had that
tool id -- because `_register` is a plain dict assignment, so a second
registration of the same id would silently replace the first.

**The hole.**  It skipped the REGISTRATION but appended the adapter's
**FUNCTION SOURCE** regardless.  Python's last-definition-wins, so the
appended definition **silently replaced** the other window's function.

**Why it was invisible.**  The registry still imports, the tool is
still registered, the tool id is still unique, and every test still
passes.  Only the BEHAVIOUR of the tool changes -- and only for the
two tools whose ids the installer skipped, i.e. exactly the two whose
owners had already done the work.

**Measured.**  On the tree as it stands, the copy's registry already
carries two of this window's adapter names:

```
$ python3 -c "...parse hexapi/registry.py with ast..."
COLLIDING adapter function names already in registry.py:
  ['adapter_g6_ctem_engine', 'adapter_g3_symbolic_engine']
```

Both belong to tools the owning window registered while this round
ran.  The OLD installer, appending every source, produced:

```
OLD installer would produce duplicate defs:
  {'adapter_g3_symbolic_engine': 2, 'adapter_g6_ctem_engine': 2}
NEW installer produces duplicate defs:   none
```

**The fix.**  The registration and its definition are skipped
TOGETHER, and the skip is reported.  `registry_patch.adapters()` grew
a `skip` argument, and `apply_registry_patch.py` computes the skip set
by parsing the COPY's registry for both the tool ids and the function
names it already defines.

**And the same drift hazard, closed at the same time.**
`registry_patch.adapters()` had used `inspect.getsource` -- the very
call §15.12 proves wrong.  It now parses `registry_patch.py` with
`ast` and takes the source between the function's `lineno` and
`end_lineno`.  That is immune to a line shift, and it also gives the
installer a way to skip a single function by NAME.

**The controls** (`tests/cases/wb_registry_shadow.py`, 3 items):

| item | what it proves |
|---|---|
| `wb.registry.shadow.no.duplicate.defs` | the patched copy defines **no** function twice, and a skipped registration's adapter was not appended |
| `wb.registry.shadow.sources` | every source defines exactly ONE function -- the one the registration names -- with a body and arguments; and `adapters(skip=...)` removes exactly what it is told to |
| `wb.registry.shadow.drift` | a 3-line edit to the file the module was imported from does not change the source handed out for ANY adapter |

**The drift control needed a correction of its own.**  The first
version of it re-imported the module AFTER the edit -- and it went
GREEN under the `inspect.getsource` mutation.  That was the guard
being wrong, not the code: re-importing reads the NEW file, so
`getsource` finds the right lines and the defect hides.  The real
hazard is a THREE-step sequence -- import, then edit, then call -- and
the edit must happen BETWEEN the import and the call, on the
already-imported module.  Rewritten that way, the mutation produces
source that does not even parse:

```
drift -> FAIL (as expected) | after the edit the module handed back source
  that does not parse: unexpected indent (<unknown>, line 1) -- the
  derivation is reading by LINE NUMBER
```

**The three mutations, all caught:**

```
mutation A  the installer appends every adapter source
  -> wb.registry.shadow.no.duplicate.defs  FAIL (as expected)
     "the patched copy defines 2 function(s) twice: adapter_g3_symbolic_engine,
      adapter_g6_ctem_engine -- the appended copy SHADOWS the original"

mutation B  adapters() reverted to inspect.getsource
  -> wb.registry.shadow.drift  FAIL (as expected)

mutation C  adapters(skip=...) ignores the skip
  -> wb.registry.shadow.sources  FAIL (as expected)
     "adapters(skip=[...]) still returned [...]"
```

The general lesson, which is the second half of this round:
**a skip that covers one half of a thing is a trap.**  The installer
skipped the registration but not the definition, and the two halves
looked like one decision.  Every skip now covers both, and the guard
checks the JOINED result -- the patched registry as a whole -- rather
than either half alone.

The standing rule also applied here: the installer refuses to touch
the shared tree (it resolves both paths and stops if they are the
same file), every probe ran against a COPY, and no file of another
window's was modified.

---

# SECTION 16 — ROUND 8 (2026-12-12)

Round 7 closed at 13:08 CST with: full suite **383 passed / 3 failed /
6 skipped**, catalogue **51 files / 22 registered / 12 needs-runner /
17 not-runnable / 0 unknown**, and the section 15.6 auth threat note.

Round 8 had five tasks.  This section records what was measured, not
what was intended.  Every number below is the output of a command that
ran on this host on 2026-12-12.

## 16.1  The orphaned real failure `kali.john.crack`

### The diagnosis

The wrapper (`tools/kali/john_crack.py`, untouched since 2026-12-04)
hard-coded `--format=Raw-MD5`.  That format comes from the KALI
evidence (`john 1.9.0-jumbo-1+bleeding`, `notes/kali-tools-integration.md`
line 113).  This host runs Ubuntu's **core** package:

```
$ dpkg -l john
john  1.9.0-3build1  amd64  (installed 2026-12-12 00:15)

$ /usr/sbin/john            # the usage text lists the formats it has
--format=NAME  force hash type NAME: descrypt/bsdicrypt/md5crypt/
               bcrypt/LM/AFS/tripcode/dummy
```

MEASURED, the formats that do NOT exist here:

```
$ /usr/sbin/john --wordlist=wl.txt --format=Raw-MD5 hashes.txt
Unknown ciphertext format name requested
$ /usr/sbin/john --wordlist=wl.txt --format=raw-md5 hashes.txt
Unknown ciphertext format name requested
$ /usr/sbin/john --wordlist=wl.txt --format=md5 hashes.txt
Unknown ciphertext format name requested
$ /usr/sbin/john --wordlist=wl.txt --format=dynamic hashes.txt
Unknown ciphertext format name requested
```

MEASURED, the formats that DO:

```
$ for f in descrypt bsdicrypt md5crypt bcrypt LM AFS tripcode dummy; do
    /usr/sbin/john --wordlist=wl.txt --format=$f hashes.txt; done
descrypt     -> No password hashes loaded (see FAQ)   [format KNOWN]
bsdicrypt    -> No password hashes loaded (see FAQ)   [format KNOWN]
md5crypt     -> No password hashes loaded (see FAQ)   [format KNOWN]
bcrypt       -> No password hashes loaded (see FAQ)   [format KNOWN]
LM           -> Loaded 2 password hashes ... (LM ...) [format KNOWN]
AFS          -> No password hashes loaded (see FAQ)   [format KNOWN]
tripcode     -> No password hashes loaded (see FAQ)   [format KNOWN]
dummy        -> No password hashes loaded (see FAQ)   [format KNOWN]
```

The old wrapper's own output, reproduced verbatim before the fix:

```
$ python3 tools/kali/john_crack.py hashes.txt wl.txt
KALI: CMD /usr/sbin/john --wordlist=wl.txt --format=Raw-MD5 --session=/tmp/hex-john-unhy307m/john hashes.txt
Unknown ciphertext format name requested
Unknown ciphertext format name requested
KALI: CRACKED 0
rc=1
```

### A SECOND, independent defect: the session file

Even with a supported format, the old wrapper's `--session=<tmpdir>`
could not work on this host.  The host carries an **AppArmor** profile
for john:

```
$ cat /etc/apparmor.d/john
profile john /usr/sbin/john {
  ...
  owner @{HOME}/.john/ rw,
  owner @{HOME}/.john/*.log rwk,
  owner @{HOME}/.john/*.pot rwk,
  owner @{HOME}/.john/*.rec rwk,
}
```

MEASURED with strace, a session outside `~/.john`:

```
$ strace -f -e trace=openat,fchmodat /usr/sbin/john --wordlist=wl.txt \
      --format=md5crypt --session=zz h.txt
fchmodat(AT_FDCWD, "zz.log", 0600)      = -1 ENOENT (No such file or directory)
openat(AT_FDCWD, "zz.log", O_WRONLY|O_CREAT|O_APPEND, 0600) = -1 EACCES (Permission denied)
open: zz.log: Permission denied
```

and a session INSIDE `~/.john`:

```
$ /usr/sbin/john --wordlist=wl.txt --format=md5crypt \
      --session=/home/muse-newapi/.john/hexjohn h2.txt
Loaded 1 password hash (md5crypt [MD5 32/64 X2])
password         (testuser)
1g 0:00:00:00 100% 100.0g/s 200.0p/s 200.0c/s 200.0C/s 123456..password
Session completed
```

So a fix that changed only the format would still have failed on this
host.  Both defects had to be fixed for the item to prove anything.

### A THIRD hazard: the shared pot file

john's pot file `~/.john/john.pot` is **shared** between runs, and
`--show` prints whatever the pot already contains.  A pot that already
held the fixture's hash would report the password even if john had
cracked nothing -- a false PASS.  The wrapper therefore does not trust
`--show`: it re-hashes the recovered password with the fixture's salt
and compares it to the fixture hash.

### The fix

`tools/kali/john_crack.py` was rewritten (it is a `tools/kali/` file,
untouched since 2026-12-04, with no owning window active):

* the default format is `md5crypt`, a format this build HAS;
* `--format` remains an explicit override, so a jumbo host can still
  be driven with `--format=Raw-MD5`;
* the format is **PROBED** at run time against the binary -- an empty
  hash file with `--show --format=F` answers "0 password hashes
  cracked, 0 left" for a known format and "Unknown ciphertext format
  name requested" for an unknown one -- so the wrapper never assumes;
* an unsupported requested format is REFUSED with the formats the
  binary actually has, rather than being silently downgraded;
* the session lives under `~/.john`, which is what the AppArmor
  profile allows, and the session's log is removed first so a run
  cannot inherit a previous run's progress;
* the recovered password is VERIFIED by re-hashing it with the
  fixture's salt.

The md5crypt hash the fixture needs is generated by the wrapper's own
`md5_crypt()` -- a self-contained implementation, because Python 3.14
has no `crypt` module (`ModuleNotFoundError: No module named 'crypt'`)
and `passlib` cannot be a dependency of a tool.  It was VALIDATED
against `openssl passwd -1 -salt <salt> <password>`:

```
$ python3 -c "... 20 cases, including empty passwords, punctuation
                  and 1-14 character passwords ..."
cases 20 mismatches 0 ALL MATCH
```

(Getting there took three attempts: the first was missing a 1000-round
loop, the second had the byte transposition wrong, the third had the
base64 groups in the wrong order.  Each was caught by the openssl
cross-check, not by inspection.)

### The item's assertion changed

`tests/cases/kali_tools.py::john_crack` asserted

```python
ok = (rc == 0 and "password" in out
      and ("testuser" in out or "1 password hash cracked" in out))
```

which was satisfiable without a crack: the fixture's own wordlist
contains the word `password`, and the wrapper echoes the john command
line.  It now asserts the VERIFICATION:

```python
ok = (rc == 0
      and "KALI: CRACK_VERIFIED 1" in out
      and "KALI: VERIFIED testuser:password" in out
      and "KALI: CRACK_NOT_VERIFIED" not in out)
```

### The guards (`tests/cases/kali_john.py`, 9 items)

| item | what it proves |
|---|---|
| `kali.john.control` | CONTROL: the unmodified wrapper cracks the fixture and the item's assertion is satisfied |
| `kali.john.mutation.tautology` | MUTATION: a wrapper that prints `password` without cracking satisfies the OLD assertion and NOT the fixed one |
| `kali.john.mutation.no.verify` | MUTATION: a wrapper that reports a crack but skips the re-hash verification makes the item FAIL |
| `kali.john.mutation.wrong.hash` | MUTATION: a fixture whose hash does not match the requested format makes the item FAIL |
| `kali.john.generator.matches.openssl` | the md5crypt generator agrees with `openssl passwd -1` on 5 cases (an INDEPENDENT implementation, not self-consistency) |
| `kali.john.control.for.control` | CONTROL FOR THE CONTROL: with the assertion forced to always hold, the mutation control goes RED |
| `kali.john.assertion.matches.item` | the guard's copy of the item's assertion is the ITEM's assertion -- same markers, all required |
| `kali.john.regression.reverted.wrapper` | REGRESSION CONTROL: the original 2026-12-04 wrapper (hard-coded Raw-MD5) FAILS against the item's assertion |
| `kali.john.crack` | the item itself |

MEASURED, the guard biting (the guard's own assertion function replaced
by the 2026-12-04 tautology, in memory, restored afterwards):

```
=== with the OLD tautology assertion restored:
  _control_tautology       -> FAIL
      "the planted tautology SATISFIES the item's fixed assertion --
       the assertion is not load-bearing"
  _control_no_verify       -> FAIL
      "the planted skipped-verification defect SATISFIES the item's
       assertion -- the assertion does not require a verified crack"
=== and with the FIXED assertion restored:
  _control_tautology       -> PASS
  _control_no_verify       -> PASS
```

One thing worth recording: the first version of the mutation controls
PASSED for the WRONG reason.  The copied wrapper could not import
`_kali_common` (it imports from its own directory), so it printed
nothing, the assertion did not hold, and the control reported success
while having proved nothing.  The fix copies `_kali_common.py`
alongside and adds `_ran(out)`, a check that the copy actually reached
its own code path -- the control for the control.

### The isolated numbers

```
$ python3 tests/run.py -k kali.john
RESULT  9/9 passed   0 failed   0 skipped   (0.8s)

$ python3 tests/run.py -k kali
RESULT  14/19 passed   0 failed   5 skipped   (14.5s)
```

The 5 skips are environmental (hydra, gobuster, msfconsole,
burpsuite, tshark are not installed on this host), NOT skips caused by
the fix.  `kali.john.crack` itself is PASS, not SKIP.

### The other two failures, re-checked in isolation and NOT patched

```
$ python3 tests/run.py --only g5.dex_unpack.has.teeth,v13.sample.library.auth
[ 1/ 2] g5.dex_unpack.has.teeth   (PASS)  1.05s
[ 2/ 2] v13.sample.library.auth   (PASS)  0.00s
RESULT  2/2 passed   0 failed   0 skipped   (1.0s)
```

Both are now GREEN in isolation, and both were fixed by their OWNERS,
not by this window:

* `v13.sample.library.auth` -- `tests/cases/v13_library.py:146` now
  reads `return (not bad and bool(samples)), "\n".join(lines)`.  The
  verdict was a LIST before (`d.get("samples")`), which the harness
  correctly rejected.  The CHECK is unchanged; only the verdict's TYPE
  was wrong.
* `g5.dex_unpack.has.teeth` -- Window 3 renamed the anchor
  (`business` -> `own`) in `tests/cases/g5_dex_unpack.py:154`, which
  broke their own mutation anchor.

Neither file was edited by this window.

## 16.2  The section 15.6 hardening, landed

### The check for a real direct-:8899 consumer (done BEFORE the restart)

The brief requires that the live API is not restarted if a real
direct-:8899 consumer would break.  The search, and what it found:

| search | result |
|---|---|
| `grep -rn "8899"` over all code, excluding `node_modules`, `venv-ghidra312`, `samples`, `out`, `ghidra`, `data` | the only hits are `platform-api.py` (the definition), `workbench/serve.py` (`DEFAULT_API = "http://127.0.0.1:8899"`), `hexapi/hex-api-client.js` (`DEFAULT_BASE = "http://127.0.0.1:8899"`), and `tests/cases/hex_api_registry_g6.py` (which probes `127.0.0.1:8899` and `127.0.0.1:8902`) -- **every one of them loopback** |
| non-loopback addresses in the same search | **none**.  No consumer names `10.0.0.227` or `100.70.209.120` |
| `ss -tnp | grep 8899` (live) | **0 established connections**; nothing was connected to the API |
| `platform-api.log` (the API's own stdout) | the only content is the startup banner; the API logs no requests |
| `/etc/nginx/` for a proxy to 8899 | **no hits** |
| systemd units / cron for the API | **none** (the cron entries are B173 backfill, the perkradar push and hardlabor sync -- none touch this API) |
| `docker ps` | 20 containers, none published or configured against 8899 |
| `hexapi/worker.py` | no HTTP at all -- the worker talks to the SQLite store, not to the API |
| other windows' notes (`notes/*.md` mentioning 8899) | `hex-api-contract.md`, `hex-api-implementation-2026-12-10.md` (curl examples against `127.0.0.1:8899`), and this window's own proxy audit -- all loopback |

**Conclusion: there is no direct-:8899 consumer that the hardening
would break.**  The only clients are the workbench proxy
(`127.0.0.1:8899`), the browser API client (`127.0.0.1:8899`), and
the suite's own probes (`127.0.0.1:8899`).

### The change

`platform-api.py` (untouched since 2026-12-10; this window's own file):

* `--host` was ADDED, defaulting to `127.0.0.1`.  Before, the bind
  address was the LITERAL `"0.0.0.0"` in
  `ThreadingHTTPServer(("0.0.0.0", args.port), handler)` -- a literal,
  not a default, so there was nothing to override.
* the default CORS policy is no longer `*`.  It is now the workbench's
  own origins: `http://127.0.0.1:8900`, `http://127.0.0.1:8902`,
  `http://localhost:8900`, `http://localhost:8902`, plus the API's own
  port.  `--cors-origin` is the explicit override and still accepts
  `*`.
* `HEX_API_CORS_ORIGINS` still works, and now overrides the default
  rather than the wildcard.

`hexapi/api.py` was **not** edited -- it is Window 12's file.  Its
`allowed_origins` contract already did the right thing: an origin that
is not on the allow-list gets NO `Access-Control-Allow-Origin` header
at all.

### The guards (`tests/cases/wb_api_hardening.py`, 7 items)

Every guard starts a REAL `platform-api.py` on a free port and probes
it over HTTP -- a guard that only reads the source proves the source
says the right thing, and the hazard is the RUNNING server.

| item | what it proves |
|---|---|
| `wb.api.hardening.bind` | the API answers on `127.0.0.1` and on NONE of the host's 15 non-loopback IPv4 addresses |
| `wb.api.hardening.cors` | an arbitrary Origin gets NO `Access-Control-Allow-Origin`, and the workbench's own origin is still allowed |
| `wb.api.hardening.workbench.e2e` | the workbench serves its page and `/api/state` answers through its proxy with a JSON object |
| `wb.api.hardening.control.bind` | CONTROL: `--host 0.0.0.0` makes the API answer on a non-loopback address |
| `wb.api.hardening.control.cors` | CONTROL: `--cors-origin '*'` gives an arbitrary Origin `Access-Control-Allow-Origin: *` |
| `wb.api.hardening.control.source.bind` | CONTROL: the old `0.0.0.0` literal planted in a COPY makes the bind guard go RED |
| `wb.api.hardening.control.source.cors` | CONTROL: `'*'` planted as the DEFAULT in a COPY makes the CORS guard go RED |

MEASURED, the guard functions themselves going RED (the mutation
applied to a COPY of the script, the guard's own logic run against it):

```
=== _guard_bind against MUTATION A (0.0.0.0 literal):
   guard verdict: FAIL (good - it caught it)
   detail: the API answered 200 on 15 non-loopback address(es):
           10.0.0.227(enp0s6), 172.19.0.1(br-...), ...

=== _guard_cors against MUTATION B (wildcard default):
   guard verdict: FAIL (good - it caught it)
   detail: an arbitrary Origin got Access-Control-Allow-Origin: * --
           any page the analyst visits can drive this API
```

### The probes, BEFORE and AFTER

BEFORE (live API pid 535275, bound `0.0.0.0`):

```
http://127.0.0.1:8899/api/health       -> 200
http://10.0.0.227:8899/api/health      -> 200     <- the LAN address
http://100.70.209.120:8899/api/health  -> 200     <- the tailscale address
http://172.17.0.1:8899/api/health      -> 200     <- a docker bridge

Access-Control-Allow-Origin: *                      <- for ANY origin
```

AFTER (live API pid 1259966, bound `127.0.0.1`):

```
http://127.0.0.1:8899/api/health       -> 200
http://10.0.0.227:8899/api/health      -> connection refused
http://100.70.209.120:8899/api/health  -> connection refused
http://172.17.0.1:8899/api/health      -> connection refused

Origin: http://evil.example.com   -> (no Access-Control-Allow-Origin header)
Origin: http://127.0.0.1:8902     -> Access-Control-Allow-Origin: http://127.0.0.1:8902

$ ss -tlnp | grep 8899
LISTEN 127.0.0.1:8899  users:(("python3",pid=1259966,fd=3))
```

RE-VERIFIED at the end of the round, after the API and the worker were
restarted again to pick up the registry change (16.7) -- live API pid
**1626883**, worker pid **1622744**, both started AFTER the registry's
09:33:55 write, so neither is stale:

```
$ ss -tlnp | grep -E ':8899|:8902'
LISTEN 127.0.0.1:8902  users:(("python3",pid=399605,fd=3))
LISTEN 127.0.0.1:8899  users:(("python3",pid=1626883,fd=3))

  127.0.0.1:8899 -> 200
  10.0.0.227:8899 -> REFUSED
  100.70.209.120:8899 -> REFUSED
  172.17.0.1:8899 -> REFUSED

  Origin: http://evil.example        -> (no Access-Control-Allow-Origin header)
  Origin: http://127.0.0.1:8902      -> Access-Control-Allow-Origin: http://127.0.0.1:8902

workbench :8902 ->
  /                       -> 200
  /api/state              -> 200
  /api/tools              -> 200
  /api/health             -> 200
  /api/walkthrough/catalog -> 200
  /catalogue-audit.json   -> 200

$ python3 tests/run.py --only wb.api.hardening.bind,wb.api.hardening.cors,\
    wb.api.hardening.workbench.e2e,wb.api.hardening.control.bind,\
    wb.api.hardening.control.cors,wb.api.hardening.control.source.bind,\
    wb.api.hardening.control.source.cors
RESULT  7/7 passed   0 failed   0 skipped   (2.2s)
```

The workbench on :8902, end to end through its proxy:

```
GET /                     -> 200
GET /api/state            -> 200   (keys: briefs, documents, generated_at,
                                   notes, proposals, tools, version, windows;
                                   51 tool entries)
GET /api/tools            -> 200
GET /api/health           -> 200
GET /api/walkthrough/catalog -> 200
GET /catalogue-audit.json -> 200
```

And the browser suite against the RESTARTED API:

```
$ python3 tests/run.py -k wb.browser
RESULT  27/27 passed   0 failed   0 skipped   (396.6s)
```

The `kali.john` guards, re-run at the end of the round:

```
$ python3 tests/run.py -k kali.john
RESULT  9/9 passed   0 failed   0 skipped   (0.8s)
```

### The one-line rollback

```
python3 platform-api.py --port 8899 --host 0.0.0.0 --cors-origin '*'
```

The live API is started with no arguments at all, so the rollback is
adding two arguments to that line.

### A note on what this does and does not buy

The bind change removes the LAN and tailscale EXPOSURE.  It does NOT
add authentication: a process on this host, or anything that can reach
`127.0.0.1`, can still create cases and queue jobs.  The CORS change
stops a WEB PAGE from driving the API, but a `curl` is not a web page
and is unaffected.  Authentication is still the open item from 15.6.

## 16.3  The needs-runner hand-off re-check

The live catalogue audit, queried through the proxy:

```
$ curl -s http://127.0.0.1:8902/catalogue-audit.json
catalogue_count 51
registered_count 23
states: {'not-runnable': 17, 'needs-runner': 11, 'registered': 23}
unknown: []
```

**These numbers were already moving when they were taken** (the
catalogue gained a file and a registration between the two reads) and
they are superseded by 16.6 and 16.7.  The CURRENT counts are
**52 files / 24 registered / 11 needs-runner / 17 not-runnable /
0 unknown**.  Read 16.7 for the corrected table and for the SETS that
each number counts.

**Window 12 HAS started installing the patch: 4 of the 15 are now in
the live registry** (`hexapi/registry.py` mtime 2026-12-12 06:45:12):

```
INSTALLED: g6.ctem_engine, g3.symbolic_engine,
           g6.cpu_cracking_baseline, g6.web_coordinator
NOT INSTALLED (11): g6.triage_copilot, g6.local_model_router,
           g1.apk_signing, g1.dotnet_info, g3.js_sourcemap, g5.lpunpack,
           g3.jadx_safe, g1.gguf_template_audit, g4.screenshot_falsify,
           g3.reachability_filter, g5.rebuild_from_source
```

Three of the four installed adapters are WINDOW 12's OWN versions, not
this window's patch versions (the code differs); only
`adapter_g6_cpu_cracking_baseline` is identical to the patch's.  That
is the right outcome -- the owning window's code wins.

### One newly registered entry, executed END TO END through the live API

`g6.ctem_engine`:

```
POST /api/jobs {"tool_id":"g6.ctem_engine", "params":{"scope":..., "candidates":..., "checks":...}}
  -> {"ok": true, "job": {"id":"job-f5d6c6458d663a57", "state":"queued"}}
state: succeeded | error: None
summary: g6_ctem_engine exit=0 stages=SCOPE+DISCOVER+PRIORITIZE+VALIDATE+MOBILIZE
         iterations=1 converged=True validated=1
```

`g3.symbolic_engine`:

```
state: succeeded | error: None
summary: g3_symbolic_engine exit=0 states={'UNDETERMINED': 1}
```

`g6.web_coordinator`:

```
state: succeeded | error: None
summary: g6_web_coordinator exit=0 endpoints=0 coverage=0/0
         confirmed=0 refuted=0 inconclusive=0 uncovered=0 refused=0
```

`g6.cpu_cracking_baseline`:

```
state: failed | error: tool exited 1
summary: g6_cpu_cracking_baseline exit=1 verdict=FALSIFIED
         (a HOST baseline on own weak hashes; the case target is not what it analyses)
```

with the artifact:

```
CPU PASSWORD-CRACKING BASELINE (own weak hashes)
  verdict: FALSIFIED -- a tool ran and did not crack an own weak hash
  hashcat /usr/bin/hashcat
    backends: [{'id': '#01', 'name': 'cpu--0xd0c'}]  device: CPU  opencl: True
    benchmark: Speed.#01........: 66561.4 kH/s (60.10ms) @ Accel:1024 Loops:1024 Thr:1 Vec:4
    crack: CONFIRMED -- hashcat cracked the own hash with the own wordlist
  john /usr/sbin/john
    formats: ['md5crypt', 'descrypt', 'bcrypt']
    crack: FALSIFIED -- john ran and loaded the hash but cracked nothing, though the password IS in the wordlist
```

**Why john's leg is FALSIFIED -- and it is the SAME AppArmor defect
found in 16.1.**  `tools/g6_cpu_cracking_baseline.py:303` uses
`session = "w14-baseline"`, a RELATIVE session path, which is outside
the AppArmor-allowed `~/.john`:

```
$ /usr/sbin/john --wordlist=wl.txt --format=md5crypt --session=w14-baseline h.txt
open: w14-baseline.log: Permission denied
```

against the same hash with a session inside `~/.john`:

```
$ /usr/sbin/john --wordlist=wl.txt --format=md5crypt --session=/home/muse-newapi/.john/probe-abs h.txt
Loaded 1 password hash (md5crypt [MD5 32/64 X2])
password         (testuser)
Session completed
```

**This is NOT this window's file and was NOT patched by this window.**
`tools/g6_cpu_cracking_baseline.py` is Window 14's (mtime 2026-12-12
01:17:57, the session name says `w14`), and the brief forbids editing
Window 14's files.  It is recorded here as a finding for that window:
**the john leg of the CPU-cracking baseline reports FALSIFIED on this
host because its session path is refused by AppArmor, not because the
password is not in the wordlist.**  The tool's own guards
(`g6.crack.baseline.*`, 4 items) all PASS, because they test the
tool's LOGIC and not its ability to actually crack here.

### A stale worker, and a restart

The first attempt to run the newly registered tools FAILED:

```
state: failed | error: tool 'g6.cpu_cracking_baseline' is not registered
```

The cause: the worker process (`python3 -m hexapi.worker`, pid 535276)
had started at **04:03:53**, and `hexapi/registry.py` was last written
at **06:45:12**.  The worker imports the registry once, so its
in-memory registry was 2h41m stale.  `GET /api/tools` answered 200 and
listed the new tool, because the API process was newer -- so the API
and the worker disagreed about what was registered.

There were **no queued or running jobs** (81 jobs: 46 failed, 34
succeeded, 1 cancelled), so the worker was restarted safely:

```
$ kill 535276 && python3 -m hexapi.worker &
```

**This is worth knowing independently of this round: a registration is
not live until the WORKER is restarted.**  `GET /api/tools` is served by
the API process, and the dispatch is done by the worker, so a tool can
be listed and still be unrunnable.  That is a real trap.

### The hand-off note for Window 12

The patch is 4/15 installed.  The single command that installs the
remaining 11 (and it is SAFE to run against the CURRENT registry --
MEASURED on a COPY):

```
$ python3 workbench/apply_registry_patch.py --dest <copy-of-the-platform>
```

MEASURED, run against a copy of the platform as it stands now:

```
skipped (already registered): 4 ['g3.symbolic_engine', 'g6.cpu_cracking_baseline',
                                  'g6.ctem_engine', 'g6.web_coordinator']
total registrations in the patched copy: 35 (unique: 35)
of the patch's 15, present after patching: 15
still missing: []
DUPLICATE function definitions: none
DUPLICATE tool ids: none
```

The installer's skip logic covers BOTH halves of a registration (the
`_register(Tool(...))` call AND the adapter's definition), so the 4
already-installed tools are skipped as pairs -- including
`adapter_g6_cpu_cracking_baseline`, which IS identical to the patch's
version and would otherwise have SHADOWED the live one.

After installing, **the worker must be restarted** (see above) or the
new tools will be listed and unrunnable.

## 16.4  Files changed in round 8

| file | change |
|---|---|
| `tools/kali/john_crack.py` | rewritten: probed format, AppArmor-safe session, verified crack, self-contained md5crypt |
| `tests/cases/kali_tools.py` | the john fixture is now an md5crypt hash; the item's assertion requires a VERIFIED crack |
| `tests/cases/kali_john.py` | NEW: 9 items -- the control, three mutation controls, the openssl cross-check, the control for the control, the anti-drift check, the regression control |
| `platform-api.py` | `--host` added (default `127.0.0.1`); the default CORS policy is no longer `*` |
| `tests/cases/wb_api_hardening.py` | NEW: 7 items -- three guards and four controls |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

NOT touched: `hexapi/registry.py` (Window 12's), `hexapi/api.py`
(Window 12's), `hexapi/worker.py` (Window 12's),
`tools/g6_cpu_cracking_baseline.py` (Window 14's),
`tests/cases/g5_dex_unpack.py` (Window 3's),
`tests/cases/v13_library.py` (its owner's), `work/gaps.jsonl`.

### The served audit, at the end of the round

```
$ curl -s http://127.0.0.1:8902/catalogue-audit.json
catalogue_count    52
registered_count   24
counts: {'not-runnable': 17, 'needs-runner': 11, 'registered': 24}
```

## 16.5  What is still open

1. **`g6.cpu_cracking_baseline`'s john leg reports FALSIFIED because
   its session path is refused by AppArmor** (16.3).  It is Window
   14's file and was not patched.  The fix is a session path under
   `~/.john`, exactly as in 16.1.
2. **11 of the 15 registrations are still not installed** (16.3, 16.7).
   One command installs them; the worker must then be restarted.  The
   current needs-runner set is the 11 files
   `apk_signing.py`, `dotnet_info.py`, `g3_reachability_filter.py`,
   `g6_local_model_router.py`, `g6_triage_copilot.py`,
   `gguf_template_audit.py`, `jadx_safe.py`, `js_sourcemap.py`,
   `lpunpack.py`, `rebuild_from_source.py`, `screenshot_falsify.py`.
3. **The API still has no authentication** (15.6).  The bind and CORS
   hardening removes the LAN/tailscale exposure and stops web pages
   from driving the API; it does not stop anything on this host.
4. **The full suite was not re-run this round**, by the brief's
   instruction.  The isolated runs are: `kali.john` 9/9, `kali`
   14/19 (5 environmental skips), `wb.browser` 27/27, `wb.api.hardening`
   7/7, `g6.crack.baseline` 4/4, and the two foreign failures 2/2.
5. **A stale worker silently serves a stale registry** (16.3).  There
   is no guard for it: `GET /api/tools` can list a tool the worker
   cannot dispatch.  A guard would have to compare the API's tool list
   against the WORKER's, not against the registry file.
6. **The two g5 adapters never work** (16.7).  `adapter_g5_dex_unpack`
   and `adapter_g5_elf_unpack` read the target DICT as a path, so both
   jobs fail with "tool exited 1" on every target.  One line each, in
   `hexapi/registry.py` -- Window 12's file, not edited by this window.
7. **The worker discards the adapter's own error text**
   (`hexapi/worker.py:140`), so a broken adapter is indistinguishable
   from a broken tool in the job record.  Same file ownership as 6.

## 16.6  A correction to 16.3, and the moving target

Two corrections to 16.3, made after the `wb.*` run:

**The catalogue is now 52 files, not 51.**  Window 3 added
`tools/g5_elf_unpack.py` at **08:51:43**, between this window's
catalogue audit and the `wb.*` suite.  The audit's own guard
(`wb.browser.catalogue`) caught it, which is what it is for:

```
FAIL: no catalogue entry is left unclassified
  | 52 row(s); the states present are needs a runner, not runnable, registered, unknown
  | 1 unclassified: g5_elf_unpack.py
```

The file was MEASURED, not guessed: `upx 4.2.4` is installed, and the
tool runs end to end on an OWN fixture (a `gcc -O0` aarch64 PIE
packed with `upx -1`):

```
$ python3 tools/g5_elf_unpack.py t.upx --outdir out --json rep.json --original t
file:     t.upx
verdict:  PACKED
OEP:      0x640 (the unpacked ELF header (e_entry))
packed e_entry: 0x308f4 (the UPX stub, not the program's)
blocks:   3
round-trip identical to the original: True
rc=0
```

So the row was added to `workbench/catalogue_audit.py` as
**NEEDS_RUNNER**: it works here, but it has no server adapter, and a
registration can only live in `hexapi/registry.py` -- Window 12's file.
It also takes a FILE rather than a case directory, so a registration
would need `target_kinds=("file",)`.

The live audit after the addition:

```
catalogue_count 52   registered_count 23
states: {'not-runnable': 17, 'needs-runner': 12, 'registered': 23}
unknown: []
```

**The hand-off for Window 12 is now 12, not 11.**  `g5_elf_unpack.py`
joins the list of runnable-but-unregistered tools.

### The race, named

`wb.browser.catalogue` failed in the `wb.*` run (42/43) and passed in
isolation for the same reason it has failed in rounds 6 and 7: **a
catalogue file appeared while the suite was running.**  It is not a
regression in the workbench -- it is the audit doing its job on a tree
that other windows are editing.  The rule that follows from it is the
one already written down in 15.3: **a catalogue-scoped count and an
API-scoped count are legitimately different; compare SETS.**

A second, quieter consequence of the same moving target: the
`registered_count` in 16.3 was measured at a moment when the registry
held 24 tool ids, 23 of which dispatch a script inside `tools/`.  The
audit reports 23 -- the count of tools with a CATALOGUE row -- and the
panel separately names `g6.sample_report` as the one that dispatches a
script outside `tools/`.  Both numbers are right; they answer
different questions.

### What the `wb.*` run measured

```
$ python3 tests/run.py -k wb.
RESULT  42/43 passed   1 failed   0 skipped   (457.0s)
FAILED: wb.browser.catalogue   -- the moving target described above
```

The 42 that passed include all 7 `wb.api.hardening` items, all 27
`wb.browser` items (measured separately against the restarted API:
27/27), and all 8 registry items.

After Window 12's registration landed (16.7) the guard was re-run on
its own and is GREEN:

```
$ python3 tests/run.py --only wb.browser.catalogue
RESULT  1/1 passed   0 failed   0 skipped   (125.0s)
```

## 16.7  A second correction: the two g5 adapters are broken (Window 12's file)

After the registry was written at **09:33:55** (adding `g5.elf_unpack`),
the catalogue moved again.  The live audit now reads:

```
catalogue files: 52
{'not-runnable': 17, 'needs-runner': 11, 'registered': 24}
unknown: []
```

So **the hand-off is 11, not 12** -- Window 12's registration of
`g5.elf_unpack` took it out of the needs-runner list.  The registry
itself now holds 25 tool ids; 24 of them dispatch a script inside
`tools/` (the 25th, `g6.sample_report`, dispatches outside it, which is
why the audit and `/api/tools` count differently).

### The defect

The AST of `hexapi/registry.py` shows that TWO adapters treat the
target DICT as if it were a path:

```
$ python3 -c "<ast scan of hexapi/registry.py>"
  DICT-AS-PATH: adapter_g5_dex_unpack
  DICT-AS-PATH: adapter_g5_elf_unpack
adapters using target path correctly: 13
adapters using the DICT as a path: 2
```

The offending lines:

```
hexapi/registry.py:1054   apk = target          # adapter_g5_dex_unpack
hexapi/registry.py:1063   elf = target          # adapter_g5_elf_unpack
```

Every other adapter reads `target["path"]`, because
`hexapi/worker.py:88` calls

```
registry.run_adapter(tool, job["params"], target, outdir, timeout=tool.timeout)
```

with `target = {"path": ..., "sha256": ...}` (a DICT).

MEASURED through the real `run_adapter` (not by reading):

```
outcome: {'error': 'TypeError: stat: path should be string, bytes, os.PathLike
                    or integer, not dict',
           'stdout': '', 'stderr': '', 'exit_code': '1'}
```

MEASURED through the LIVE API, both tools, on real fixtures:

```
g5.elf_unpack   job-97c29f0df03ed135
  state failed | error: tool exited 1 | elapsed_s 0.015
  stdout_bytes 0 | stderr_bytes 0

g5.dex_unpack   job-659c23aecf4019a7
  state failed | error: tool exited 1 | elapsed_s 0.006
  stdout_bytes 0 | stderr_bytes 0
```

**Both tools fail every time.**  The tool CODE is sound -- `g5_elf_unpack`
run directly on an own fixture gives `verdict: PACKED`, `OEP: 0x640`,
`round-trip identical to the original: True`, rc=0.  Only the adapter's
one line is wrong.  The fix is one line each, in Window 12's file:

```
    apk = target["path"]
    elf = target["path"]
```

### A second, smaller finding in the same area

`hexapi/worker.py:140` overwrites the adapter's own error text:

```
if exit_code != 0:
    result["error"] = "tool exited %s" % exit_code
```

The `outcome` dict DID carry `error: "TypeError: stat: path should be
string..."`, but the worker replaces it with the generic "tool exited 1"
and never surfaces the adapter's message.  That is why the live job
shows `stdout_bytes 0 / stderr_bytes 0` and no TypeError: the operator
has no way to tell a broken adapter from a broken tool.  **Preserving
`outcome.get("error")` when it is present** would have made this defect
self-diagnosing.  Also Window 12's file; not touched.

Both findings are recorded here as evidence for Window 12.  This window
did NOT edit `hexapi/registry.py` or `hexapi/worker.py` -- the round-8
brief forbids editing Window 12's hexapi files.

### The catalogue counts, restated as SETS

| scope | count | what it counts |
|---|---|---|
| `tools/*.py` on disk | 52 | the catalogue files |
| `/api/state` -> `tools` | 52 | the same files, served |
| `/api/tools` tool ids | 25 | every registered tool |
| catalogue files with an adapter | 24 | the audit's `registered` |
| needs-runner | 11 | runnable here, no adapter |
| not-runnable | 17 | cannot run on this host |
| unknown | 0 | every file classified |

The 25th tool id is `g6.sample_report`, which dispatches outside
`tools/`; that is why 25 != 24.  These are DIFFERENT SETS measured
against different scopes, not a contradiction -- compare SETS, not
counts.

## 16.8  ROUND 8, closed

### Task 1 -- the orphaned failure `kali.john.crack`

FIXED, honestly, in three parts.  The host's John is Ubuntu's **core**
`john 1.9.0-3build1` (aarch64, non-jumbo), whose format list has no
Raw-MD5; its session files may only be written under `~/.john`
(AppArmor profile `/etc/apparmor.d/john`); and its `~/.john/john.pot`
is SHARED, so `--show` can print a stale pot entry and fake a crack.

The wrapper now PROBES the binary for a supported format, runs john in
an AppArmor-legal session under `~/.john`, and VERIFIES the recovery by
re-hashing it with the fixture's own salt before reporting a crack.  The
fixture is an md5crypt hash; the md5crypt implementation is
self-contained (no `passlib`, no `crypt` module -- Python 3.14 removed
`crypt`) and is validated against `openssl passwd -1` on 20 cases with
0 mismatches.

The item is NOT a skip and NOT a tautology: its assertion requires
`KALI: CRACK_VERIFIED 1` and `KALI: VERIFIED testuser:password`, and
rejects `KALI: CRACK_NOT_VERIFIED`.

```
$ python3 tests/run.py -k kali.john
RESULT  9/9 passed   0 failed   0 skipped   (0.8s)

$ python3 tests/run.py -k kali
RESULT  14/19 passed   0 failed   5 skipped   (13.3s)
```

The 5 skips are environmental (hydra, gobuster, msfconsole,
burpsuite, tshark are not installed on this host), not caused by the
fix.  `kali.john.crack` is a PASS.

The nine guard items include the control for the control: the copied
wrapper must be shown to have REACHED ITS OWN CODE (`_ran`) before its
output can be believed -- without that, the first version of the
mutation control passed for the wrong reason (the copy could not import
`_kali_common`, so it printed nothing and the control proved nothing).
The tautology control was re-planted so that it satisfies the OLD
assertion only: the copy echoes the WORDLIST and performs no crack.

The two foreign failures were re-checked in isolation and NOT patched:

```
$ python3 tests/run.py --only g5.dex_unpack.has.teeth,v13.sample.library.auth
RESULT  2/2 passed   0 failed   0 skipped   (0.9s)
```

Both were fixed by their OWNERS (`v13_library.py:146` is now
`bool(samples)`; Window 3 renamed `business` -> `own` in
`g5_dex_unpack.py:154`).  Neither file was edited by this window.

### Task 2 -- the section 15.6 hardening

LANDED, in `platform-api.py` (this window's own file, untouched since
2026-12-10):

* `--host` added, defaulting to `127.0.0.1`.
* The default CORS policy is no longer `*`.  It is the workbench's own
  origins (`http://127.0.0.1:8900`, `http://localhost:8900`,
  `http://127.0.0.1:8902`, `http://localhost:8902`, plus the API's own
  port), and `--cors-origin` remains the explicit override.

**The consumer search was done BEFORE the restart**, and it found NO
direct-:8899 consumer that would break: every code hit is loopback
(`workbench/serve.py`, `hexapi/hex-api-client.js`,
`tests/cases/hex_api_registry_g6.py`), there were 0 ESTABLISHED
connections to :8899, and there is no nginx / systemd / cron / docker
consumer of the port; the worker uses no HTTP at all.

BEFORE (the old defaults):

```
http://127.0.0.1:8899/api/health       -> 200
http://10.0.0.227:8899/api/health      -> 200     <- the LAN address
http://100.70.209.120:8899/api/health  -> 200     <- the tailscale address
http://172.17.0.1:8899/api/health      -> 200     <- a docker bridge
Access-Control-Allow-Origin: *                      <- for ANY origin
```

AFTER (live API pid 1626883, bound `127.0.0.1`):

```
http://127.0.0.1:8899/api/health       -> 200
http://10.0.0.227:8899/api/health      -> connection refused
http://100.70.209.120:8899/api/health  -> connection refused
http://172.17.0.1:8899/api/health      -> connection refused

Origin: http://evil.example        -> (no Access-Control-Allow-Origin header)
Origin: http://127.0.0.1:8902      -> Access-Control-Allow-Origin: http://127.0.0.1:8902

$ ss -tlnp | grep -E ':8899|:8902'
LISTEN 127.0.0.1:8902  users:(("python3",pid=399605,fd=3))
LISTEN 127.0.0.1:8899  users:(("python3",pid=1626883,fd=3))
```

The workbench on :8902, end to end through its proxy: `/` 200,
`/api/state` 200, `/api/tools` 200, `/api/health` 200,
`/api/walkthrough/catalog` 200, `/catalogue-audit.json` 200.

Seven new guard items in `tests/cases/wb_api_hardening.py`, three
guards and four controls, all passing:

```
$ python3 tests/run.py --only wb.api.hardening.bind,wb.api.hardening.cors,\
    wb.api.hardening.workbench.e2e,wb.api.hardening.control.bind,\
    wb.api.hardening.control.cors,wb.api.hardening.control.source.bind,\
    wb.api.hardening.control.source.cors
RESULT  7/7 passed   0 failed   0 skipped   (2.2s)
```

The browser suite against the RESTARTED API: **27/27 passed (396.6s)**.
The existing `hexapi.cors.allowlist` item still passes -- `hexapi/api.py`
was NOT edited.

The one-line rollback:

```
python3 platform-api.py --port 8899 --host 0.0.0.0 --cors-origin '*'
```

What it does NOT buy: there is still no AUTHENTICATION.  The bind
change removes the LAN and tailscale EXPOSURE; the CORS change stops a
WEB PAGE from driving the API; neither stops a process on this host.
Authentication remains the open item from 15.6.

### Task 3 -- the needs-runner hand-off

The live audit now reads:

```
catalogue_count    52
registered_count   24
counts: {'not-runnable': 17, 'needs-runner': 11, 'registered': 24}
unknown: []
```

4 of the patch's 15 are installed (`g6.ctem_engine`,
`g3.symbolic_engine`, `g6.cpu_cracking_baseline`, `g6.web_coordinator`).
Three of those four adapters are Window 12's OWN versions; only
`adapter_g6_cpu_cracking_baseline` is identical to the patch's -- the
owning window's code wins, which is the right outcome.

**All four were verified END TO END through the live API.**  ctem
`succeeded` (5 stages, converged, 1 VALIDATED); symbolic_engine
`succeeded` (`states={'UNDETERMINED': 1}`); web_coordinator `succeeded`
(`endpoints=0 coverage=0/0`); cpu_cracking_baseline ran 12.6 s and
produced artifacts but reported `verdict=FALSIFIED`, because
`tools/g6_cpu_cracking_baseline.py:303` sets `session = "w14-baseline"`
and AppArmor refuses a session outside `~/.john` -- Window 14's file,
NOT patched by this window, recorded here as a finding.

The single command Window 12 needs (MEASURED safe against the CURRENT
registry, on a COPY):

```
$ python3 workbench/apply_registry_patch.py --dest <copy-of-the-platform>
```

which reports: 4 skipped as PAIRS, 35 unique registrations, 0 duplicate
definitions, 0 duplicate tool ids, all 15 patch ids present after
patching.

**The worker must be restarted after any registry change** -- a
registration is not live until BOTH the API and the worker have
restarted.  The API and the worker were each restarted in this round
(after confirming no queued or running jobs: 94 jobs, 56 failed / 37
succeeded / 1 cancelled, `active: []`).

### Task 4 -- this section

Section 16, §16.1 to §16.8.  `work/gaps.jsonl` was NOT touched, and
no row owned by another window was rewritten.

# SECTION 17 — ROUND 9 (2026-12-12)

Round 8 closed at 19:06 CST with: `kali.john.crack` FIXED/PASS, the
`platform-api.py` bind and CORS hardening landed, catalogue 52 files /
24 registered / 11 needs-runner / 17 not-runnable / 0 unknown, notes
section 16.1–16.8.

Round 9 had five tasks.  This section records what was MEASURED on this
host on 2026-12-12, not what was intended.

## 17.1  The consumer search for the auth change

The rule for enabling authentication on a live service is simple: if a
consumer you do not own would break, and its owner cannot fix it this
round, then authentication ships BEHIND A FLAG and the blocking
evidence is recorded.  So the search came first, and it covered code,
configuration, scheduled jobs, other windows' notes, and the live
process table.

### Every consumer found

| # | consumer | what it does to :8899 | owner | breaks under auth? |
|---|---|---|---|---|
| 1 | `workbench/serve.py` `_proxy` | reverse-proxies `/api/*` | **Window 10** | no -- Window 10 injects the token server-side |
| 2 | `workbench/serve.py` `_catalogue_audit_body` | one direct `GET /api/tools` | **Window 10** | no -- same injection (it would have broken) |
| 3 | `tests/cases/hex_api_registry_g6.py` `h_api_tools` | `GET /api/tools` on :8899, then :8902 | Window 12 | no -- see below |
| 4 | `tests/cases/hex_api_registry_g6.py` `_post_unknown_probe` | `POST /api/jobs` on :8899, then :8902 | Window 12 | no -- see below |
| 5 | `tests/cases/wb_browser.py`, `wb_round7.py`, `wb_catalog_e2e.py` | start their OWN `platform-api.py` on a free port, then probe it DIRECTLY | **Window 10** | no -- each was given its own token file |
| 6 | `hexapi/hex-api-client.js` `DEFAULT_BASE` | a default base URL | Window 12 | no -- **not loaded by any served page** |
| 7 | `hexapi/worker.py` | no HTTP at all | Window 12 | no |

### The evidence behind each row

**Row 6 is the one that looks alarming and is not.**
`hexapi/hex-api-client.js` carries `DEFAULT_BASE =
"http://127.0.0.1:8899"`, but the ONLY page the workbench serves is
`workbench/index.html`, and its only script tag is
`assets/workbench.js`:

```
$ grep -nE "<script|<link" workbench/index.html
8:<link rel="stylesheet" href="assets/workbench.css">
48:<script src="assets/workbench.js"></script>
```

`grep -rn "hex-api-client" workbench/` returns nothing.  The library is
not on the page, and `tests/cases/hex_api_client.py` exercises it
against its OWN in-process server (`api.make_handler(self.store)` on
port 0), not against the live API.  So a direct browser hit on :8899
does not exist.

**Rows 3 and 4: the 401 does not break Window 12's item.**  This is
not a reading of the code -- it was MEASURED, by replaying Window 12's
exact probe logic against a server that answers 401:

```
probe against a 401 server -> 401 {'ok': False, 'error': 'authentication required'}
does the body contain 'unknown tool_id'? -> False
```

The probe catches `HTTPError` and RETURNS it, so it does not fall
through to :8902 -- but that does not matter, because Window 12's item
checks for the string `unknown tool_id` in the body, and a 401 body
does not contain it.  The item's other two checks (the registry on
disk, and the tool really running through its OWN in-process harness)
are untouched by auth.

MEASURED against the live API with auth ON, the item still passes:

```
$ python3 tests/run.py --only hexapi.registry.g6.cpu.cracking.is.dispatched
RESULT  1/1 passed   0 failed   0 skipped   (13.5s)
```

**Rows 5: the harnesses that probe their OWN API directly.**  These
start a real `platform-api.py` on a free port and then call it
directly with `urllib.request.urlopen` -- 16 call sites in
`wb_browser.py`, 2 in `wb_round7.py`, 4 in `wb_catalog_e2e.py`.
Auth on by default would have made all of them 401.  Each was given
its OWN token file (`--auth-token-file <its own tmp dir>/api-token`)
and a token opener scoped to its own `127.0.0.1:<port>`, so the
credential can never be sent to the live API:

```
$ python3 tests/run.py --only wb.browser.anchors
RESULT  1/1 passed   0 failed   0 skipped   (124.2s)
```

**Everything else: nothing.**  The searches covered:

* `grep -rn "8899"` over all code, configs and notes -- every hit is
  loopback, and the only ones outside this repository's own files are
  the three windows' probes above;
* the LIVE process table -- no other consumer of :8899 was running;
* `ss -tnp` -- 0 ESTABLISHED connections to :8899;
* cron (`crontab -l`, `/etc/cron*`) -- neither cron script mentions
  8899;
* systemd, nginx -- nothing;
* docker -- no container publishes or targets 8899;
* `grep -rlE "(127\.0\.0\.1|localhost):8899"` over the WHOLE
  `/home/muse-newapi` -- only this repository's four files.

**Conclusion: authentication was enabled ON the live API**, because
every consumer that would break is one this window owns and updated.

## 17.2  The auth design

### Where the token lives

`api_auth.py` (new, at the platform root) is the whole of the token's
life:

* the file is `<platform root>/work/hex/api-token`, mode **0600**;
* it is CREATED on first start if it is absent, with 0600 from the
  moment it exists (`os.open(..., O_CREAT|O_EXCL, 0o600)` -- the file
  is never briefly world-readable);
* a file whose permissions are wider than 0600 is TIGHTENED in place,
  not refused, because a secret readable by the group is a broken
  secret and refusing to start would take the platform down for a
  fixable condition;
* a SYMLINK or a non-regular file is refused outright;
* 32 random bytes rendered as 64 hex characters.

### Where the token travels

`Authorization: Bearer <token>`, or `X-Hex-Token`.  It is **refused
in a query string**:

```
  token in query string:     -> 401
```

A query string lands in proxy logs, browser history and `Referer`
headers, so it is not a channel a secret may travel in.

### How it is compared

`hmac.compare_digest`, so a wrong token costs the same time as a
right one and the response does not say which part was wrong.  The
guard asserts that: the 401 body must NOT contain the string
"wrong token", because a client that can tell "wrong" from "missing"
learns which part of its guess was wrong.

### The gate

The gate is a wrapper around the handler class, applied in
`platform-api.py`:

```
handler = api.make_handler(store, ...)
if token:
    handler = make_auth_handler(handler, token)
```

It gates in `parse_request`, which is the point at which the request
line and the HEADERS have been read, and it returns False there --
which stops the request before ANY route is reached, so an
unauthenticated request cannot create a case, cannot queue a job, and
cannot read a document.  Every verb is gated by the same code, so a
new verb cannot be forgotten.

MEASURED, and worth recording because the first version was WRONG:
gating in `handle_one_request` instead reads `self.headers` BEFORE
the base class has parsed them, which is an `AttributeError`, not a
401.  That version answered NOTHING at all -- the client saw a
dropped connection rather than a refusal:

```
  GET /api/state   -> 000     (no response: the gate had not parsed)
```

The gate is in `parse_request` now, and the same probe gives 401.

### `/api/health` stays public -- the reasoning

The health payload is a READINESS report:

```
ok, api_version, schema_version, time, storage{writable,path,
schema_version}, worker{available,last_seen_s}, queue{...},
tools_registered, walkthrough_items
```

It names no case, no job, no sample, no path and no analyst activity;
it says "the server is up and here is its shape".  Leaving it open is
what lets the workbench show "the API is up, the worker is down"
without handing the secret to the browser, and it keeps the endpoint
usable by a monitor that has no business holding the token.

That claim is CHECKED, not asserted in prose: the guard rejects any
health body with a field outside the readiness set, any path into the
sample tree, and any of the strings `"cases"`, `"jobs"`, `"content"`,
`"note"`, `api-token`, `Bearer`.

Everything ELSE needs the token -- including `/api/state` (the file
inventory) and `/api/notes/<name>` (the platform's own documents):
those are the platform's content, and the platform's content is what
the token protects.

### What it does NOT buy

A 0600 file is readable by every process running as the SAME user.
On this host the API, the worker and the workbench all run as the
analyst, so the exposure that remains is "a process running as this
user".  That is a real reduction in exposure, not identity
verification.  A unix-credential boundary would be the next step, and
that is a different mechanism.

### The workbench proxy injects the token SERVER-SIDE

The browser never sees the token and never sends it: the page talks to
its own origin, and `workbench/serve.py` adds the credential on the
way out.  A token presented BY THE BROWSER is deliberately dropped --
a page that could set the header could then choose the credential,
which is the opposite of authenticating.

The proxy READS the token and never CREATES it: a client that
generates the server's secret is a client that can replace it.

### The one-line rollback

```
python3 platform-api.py --port 8899 --no-auth
```

The bind and CORS rollback is still one line too:

```
python3 platform-api.py --port 8899 --host 0.0.0.0 --cors-origin '*'
```

## 17.3  The probes, BEFORE and AFTER

BEFORE (the live API, no auth, pid 1626883):

```
  /api/health -> 200
  /api/state  -> 200
  CORS: (no ACAO header for an arbitrary origin)
  off-loopback: 10.0.0.227 -> REFUSED
                100.70.209.120 -> REFUSED
                172.17.0.1 -> REFUSED
```

AFTER (the live API, pid 547402, auth ON):

```
  no token:      /api/state -> 401
  no token:      /api/tools -> 401
  no token:      /api/health -> 200
  wrong token:   /api/state -> 401
  correct token: /api/state -> 200
  correct token: /api/tools -> 200
  POST no token: /api/cases -> 401
  token in query string:     -> 401
  off-loopback: 10.0.0.227 -> REFUSED
                100.70.209.120 -> REFUSED
                172.17.0.1 -> REFUSED
```

The workbench on :8902, end to end through the proxy (pid 289756):

```
  /                        -> 200
  /api/state               -> 200
  /api/tools               -> 200
  /api/health              -> 200
  /api/walkthrough/catalog -> 200
  /catalogue-audit.json    -> 200
```

and the token appears in NONE of those six responses, nor in the page
source.  The proxy can still WRITE through the API -- a case was
created through :8902 and read back through :8902.

## 17.4  The guards

`tests/cases/wb_api_auth.py` -- NEW, 10 items:

| item | what it proves |
|---|---|
| `wb.api.auth.missing.token` | 7 routes plus a WRITE all answer 401 with no token, with a `WWW-Authenticate` header |
| `wb.api.auth.wrong.token` | a wrong token is 401, and the body does not say which part was wrong |
| `wb.api.auth.correct.token` | the correct token is accepted on 6 routes and in `X-Hex-Token`, and refused in a query string |
| `wb.api.auth.token.never.leaks` | the token appears in NO body or header across 8 routes x 3 cases, and not in the startup log |
| `wb.api.auth.health.public` | `/api/health` answers without a token and carries only readiness fields |
| `wb.api.auth.token.file.not.served` | the state payload does not name the token file and the notes route refuses it in three spellings |
| `wb.api.auth.workbench.e2e` | all 6 endpoints answer 200 through the proxy and the browser never sees the token |
| `wb.api.auth.control.no.auth` | CONTROL: with `--no-auth` the API answers everyone |
| `wb.api.auth.control.gate.removed` | CONTROL: with the gate removed from a COPY, the API answers a tokenless request |
| `wb.api.auth.control.echoed.token` | CONTROL: a 401 that carries the server's own token is visible to the no-leak guard |

```
$ python3 tests/run.py -k wb.api.auth
RESULT  10/10 passed   0 failed   0 skipped   (4.0s)
```

One control was WRONG on its first run and was fixed rather than
explained away.  `wb.api.auth.control.echoed.token` planted a leak by
echoing the PRESENTED token, and then probed with the CORRECT token --
which is answered 200 and never reaches the rejection at all.  The
control reported "the planted leak did not leak -- the control is
measuring nothing", which was TRUE and was the point: a leak must be
planted on a path a request actually takes.  The realistic leak is a
rejection that carries the server's OWN secret, and that is what the
control plants now.

### The token-leak audit, measured

A whole-tree search for the token VALUE, after everything was in
place (the token is never printed, and the search itself never
prints it -- only the paths and the counts):

```
token length: 64
notes/hex-workbench-rebuild-2026-12-10.md : token_present=False
platform-api.py                           : token_present=False
api_auth.py                               : token_present=False
workbench/serve.py                        : token_present=False
grep over work/ notes/ tests/ workbench/  : work/hex/api-token   <- the file itself, and nothing else
token file mode                           : 600
```

and the live API's own stdout/stderr, read out of `/proc`:

```
/proc/547402/fd/1: bytes=470  token_occurrences=0
  hex api listening on 127.0.0.1:8899  db=...  api_version=hex-api-v1  cors=[...]
  auth: token required  token_file=.../work/hex/api-token  token=read from file
  auth: /api/health is public; every other route needs 'Authorization: Bearer <token>'
```

The startup banner names the token FILE and whether it was created or
read -- never the value.

## 17.5  The adapter-contract strict-xfail guards

Round 8 found two defects in `hexapi/` -- Window 12's area:
`adapter_g5_dex_unpack` and `adapter_g5_elf_unpack` assigned the
target DICT instead of the target's PATH, and `hexapi/worker.py:140`
discarded the adapter's own error text.

`tests/cases/wb_api_contract_xfail.py` -- NEW, 4 items.  The semantics
are STRICT XFAIL, and the suite has no xfail support while
`tests/run.py` belongs to the window that owns the shared harness, so
the semantics live in this module:

* the contract is BROKEN -> the item PASSES, with a note saying it
  failed as EXPECTED (an XFAIL);
* the contract HOLDS -> the item FAILS, with an XPASS note -- "the fix
  landed, this guard is now obsolete, delete it or flip it".

**Both xfails XPASS.  Window 12's fix landed while this round was
running** (`hexapi/registry.py` at 12:02:14, `hexapi/worker.py` at
13:09:45), so the guards are reporting exactly what the owner needs
to hear:

```
[ 1/ 4] wb.api.contract.xfail.adapter.target.path  (FAIL)  2.05s
        | XPASS: the adapter contract now HOLDS for every adapter
        |   checked, so the defect Window 10 reported in round 8 is
        |   FIXED.  This strict-xfail guard is now OBSOLETE.
        |   g5.dex_unpack: the adapter used the target's PATH and ran
        |     the tool (exit_code=1, 0 stdout byte(s), 690 stderr byte(s))
        |   g5.elf_unpack: the adapter used the target's PATH and ran
        |     the tool (exit_code=1, 95 stdout byte(s), 0 stderr byte(s))

[ 2/ 4] wb.api.contract.xfail.worker.error.text  (FAIL)  1.08s
        | XPASS: the worker now surfaces the adapter's own error text:
        |   the job failed with 'tool exited 1: with zipfile.ZipFile
        |   (apk_path) as zf: ...'.  The defect Window 10 reported in
        |   round 8 is FIXED.

[ 3/ 4] wb.api.contract.xfail.control.adapter  (PASS)
[ 4/ 4] wb.api.contract.xfail.control.worker   (PASS)

RESULT  2/4 passed   2 failed   0 skipped   (4.3s)
```

The two FAILs are the XPASSes and they are the POINT of the guard.
The two controls PASS, which is what makes the XPASS meaningful: each
plants the OLD defect in a COPY (never the shared tree) and shows the
guard reporting the defect when it is there.  The worker's control
plants a bare `result["error"] = ("tool exited %s" % exit_code)`, and
the guard's check is a REGEX (`^tool exited (\S+): (.+)$`) rather than
a substring, because "tool exited 2" and "tool exited 2: <detail>"
share the prefix -- a substring check on "exited" would pass against
the OLD worker too, which is exactly the mistake the guard exists to
prevent.

MEASURED live, through the live API, with the restarted worker:

```
failed | tool exited 1: g6_cpu_cracking_baseline exit=1 verdict=FALSIFIED
        (a HOST baseline on own weak hashes; the case target is not what
        it analyses)
```

## 17.6  The needs-runner hand-off re-check

The live catalogue audit:

```
catalogue_count   53
registered_count  24
counts: {'not-runnable': 17, 'needs-runner': 11, 'registered': 24,
         'unknown': 1}
api_registered: 25   registry_on_disk: 25
```

The catalogue moved again during the round: **53 files** (Window 14
added `tools/g5_dump_rebuild.py` at 13:17:03), and it is the one
`unknown` -- a file the audit has not classified yet.  The
needs-runner set is UNCHANGED at 11:
**→ CORRECTED 2026-12-13 (Window 3):** `tools/g5_dump_rebuild.py` is
**Window 3's** tool, not Window 14's, and it is **classified** now:
it has an audit row and a registry entry (`g5.dump_rebuild`, gate G5),
so the runtime classification reports it as `registered`.

```
apk_signing.py         dotnet_info.py            g3_reachability_filter.py
g6_local_model_router.py  g6_triage_copilot.py  gguf_template_audit.py
jadx_safe.py           js_sourcemap.py           lpunpack.py
rebuild_from_source.py screenshot_falsify.py
```

Window 12 has installed NO further registrations: all eleven are
still absent from the live registry (`POST /api/jobs` with each id
answers 404 "no such tool id", not a dispatch).

**The patch still applies cleanly to a fresh copy**, MEASURED:

```
$ python3 workbench/apply_registry_patch.py --dest <copy>
skipped (already registered by another window): g6.ctem_engine,
    g3.symbolic_engine, g6.cpu_cracking_baseline, g6.web_coordinator
registrations in the patched copy: 36   unique tool ids: 36
unique adapter definitions: 36
duplicate tool ids: []     duplicate adapter definitions: []
patch ids present after patching: 15 of 15   still missing: []
```

One change was needed to the copier: `workbench/apply_registry_patch.py`
copied `platform-api.py` but not `api_auth.py`, which `platform-api.py`
IMPORTS -- so the patched copy's API would have failed to start with
`ModuleNotFoundError: No module named 'api_auth'`.  MEASURED, after
adding `api_auth.py` to `COPY_FILES`: the copy's API starts and
answers 200 on `/api/health`, 401 on `/api/state` without a token and
200 with one.

**The four installed entries, verified END TO END through the live
API with auth on:**

| entry | state | summary |
|---|---|---|
| `g6.ctem_engine` | succeeded | `exit=0 stages=SCOPE+DISCOVER+PRIORITIZE+VALIDATE+MOBILIZE iterations=1 converged=True validated=1`, 7 artifacts |
| `g3.symbolic_engine` | succeeded | `exit=0 states={'UNDETERMINED': 1}` |
| `g6.web_coordinator` | succeeded | `exit=0 endpoints=0 coverage=0/0` |
| `g6.cpu_cracking_baseline` | failed | `exit=1 verdict=FALSIFIED` -- the AppArmor session-path finding from 16.3, unchanged |

One probe of mine was wrong and is recorded so it is not repeated:
the first `g3.symbolic_engine` job TIMED OUT after 300 s because I
pointed it at `/tmp` as the decompiled tree, so the engine walked a
whole temporary directory.  With a small own tree it succeeds in
seconds.  The timeout was the probe's fault, not the tool's.

## 17.7  The stale-worker trap, again

The live worker (started 09:46:31) predated Window 12's
`hexapi/worker.py` edit (13:09:45) and `hexapi/registry.py` (14:56:38),
so the live API reported the OLD bare error text:

```
error: tool exited 1                    <- the OLD text, from the stale worker
```

and after the API and the worker were both restarted:

```
error: tool exited 1: g6_cpu_cracking_baseline exit=1 verdict=FALSIFIED ...
                                                  <- the NEW text
```

**A registration is not live until BOTH the API and the worker have
been restarted.**  A worker started before a `hexapi/` edit keeps
running the old code, and the API's own process is a second copy of
the same staleness.

## 17.8  Files changed in round 9

| file | change |
|---|---|
| `api_auth.py` | NEW: the token's home -- where it lives, how it is created, how it is read, and the urllib opener that adds it to loopback requests |
| `platform-api.py` | token authentication, ON by default; `--no-auth` is the rollback; `/api/health` stays public; the token is never printed |
| `workbench/serve.py` | the proxy injects the token server-side on every upstream call, including its own direct `/api/tools` audit call |
| `workbench/apply_registry_patch.py` | `api_auth.py` added to `COPY_FILES` -- the patched copy's API could not start without it |
| `tests/cases/_common.py` | `_install_own_token` / `_uninstall_own_token`: the token opener, scoped to ONE host:port |
| `tests/cases/wb_browser.py` | own token file; the proxy and the direct probes use it |
| `tests/cases/wb_round7.py` | own token file; the proxy and the direct probes use it |
| `tests/cases/wb_catalog_e2e.py` | own token file; the proxy and the direct probes use it |
| `tests/cases/wb_api_auth.py` | NEW: 10 items -- six guards and four controls |
| `tests/cases/wb_api_contract_xfail.py` | NEW: 4 items -- two strict xfails and two controls |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

NOT touched: `hexapi/registry.py`, `hexapi/api.py`, `hexapi/worker.py`
(Window 12's), `tools/g6_cpu_cracking_baseline.py` (Window 14's),
`tests/cases/g5_dex_unpack.py` (Window 3's),
`tests/cases/hex_api_registry_g6.py` (Window 12's),
`work/gaps.jsonl`.

## 17.9  What is still open

1. **The API still has no IDENTITY, only a shared secret.**  A 0600
   file is readable by every process running as the SAME user, and the
   API, the worker and the workbench all run as the analyst.  The
   remaining exposure is "a process running as this user".  A
   unix-credential boundary would close it; that is a different
   mechanism and is not done.
2. **11 of the 15 registrations are still not installed** (17.6).  One
   command installs them; the worker must then be restarted.
3. **`g6.cpu_cracking_baseline` still reports FALSIFIED** because its
   john session path is refused by AppArmor
   (`tools/g6_cpu_cracking_baseline.py:303`).  Window 14's file, not
   patched here.
4. **The two strict-xfail guards are now OBSOLETE** (17.5).  They are
   reporting XPASS on every run, which is the intended signal, but
   they should be deleted or flipped into plain regression items by
   whoever owns `hexapi/`.
5. **`g5_dump_rebuild.py` is UNKNOWN to the catalogue audit** (17.6) --
   Window 14's file, added at 13:17, with no audit row.
   **→ CORRECTED 2026-12-13 (Window 3):** the tool is **not** Window
   14's — it is `g5.dump_rebuild`, registered in `hexapi/registry.py`
   (gate G5) by Window 3, and it **does** have an audit row now:
   `workbench/catalogue_audit.py` lists `g5_dump_rebuild.py` with the
   measured evidence. The runtime classification reports it as
   `registered`. (See
   `work/reports/g5-dumped-binary-rebuild-2026-12-12.md`.)
6. **The full suite was not re-run this round**, by the brief's
   instruction.  The isolated runs are: `wb.api.auth` 10/10,
   `wb.api.hardening` 7/7, `wb.api.contract` 2 passed / 2 XPASS,
   `wb.browser` 27/27, and Window 12's live-API item 1/1.
7. **`hexapi/api.py`'s `serve()` still binds `0.0.0.0`** and has no
   auth -- but nothing calls it, and `make_handler` is called directly
   by four test modules, which build their own unauthenticated
   in-process servers.  Those are test servers on ephemeral ports, not
   the platform's API.

# SECTION 18 — ROUND 10 (2026-12-12, 23:59 CST marker)

Round 9 closed at 23:52 CST with token auth ON by default.  Round 10's
brief: shrink the `needs-runner` set, keep the auth and the catalogue
honest.

## 18.0  The round-10 finding that changed the shape of the round

**MEASURED at 16:21 UTC, mid-round: `needs-runner` is 0.**

Window 12 installed all eleven registrations into `hexapi/registry.py`
while this round was running -- the file's mtime went to
`2026-12-12 16:20:16` and its size to 118211 bytes, one minute before
the audit was re-read.  The live catalogue audit moved accordingly:

```
catalogue_count 54   registered_count 36
counts {'registered': 36, 'not-runnable': 17, 'unknown': 1}
needs-runner: 0
```

The eleven entries this window had classified as "blocked on W12's
install" are now INSTALLED, so the main slice's premise -- "write the
runners" -- was overtaken by the owner doing it.  What was left for
this window was the part that is still this window's: prove the
installed registrations are honest, hand off the remaining
registration work with exact counts, and keep the catalogue and the
auth honest.

**The stale-process trap, measured.**  The running API still served
**26** tools while the registry on disk had **37**: the API process
started before W12's edit, so it was running the old registry.  The
audit says so explicitly (`api_registered` 26 vs `registry_on_disk` 37)
rather than pretending the two agree -- which is the behaviour the
round-8 note recorded and this round confirmed still holds.

No jobs were in flight (59 failed, 40 succeeded, 1 cancelled, 0
queued/running), so the API and the worker were restarted to make the
new registrations live.

## 18.1  The eleven entries, classified BEFORE the install

Round 10's brief asked for the eleven `needs-runner` entries to be
classified (a) ownable, (b) blocked on W12's registry install, (c)
blocked on another owner, (d) not actually runnable.

The classification was made from the live audit's own reasons, which
are not this window's prose -- they are measurements the audit made:

| # | entry | class | evidence |
|---|---|---|---|
| 1 | `apk_signing.py` | **(b)** blocked on W12's install | its adapter was ALREADY written in `workbench/registry_patch.py`; the audit's reason says so and cites `rc=0, verdict SIGNED, 'the JAR signature verifies over 392 archive entries'` |
| 2 | `dotnet_info.py` | **(b)** blocked on W12's install | adapter already written; `rc=0, clr_rva=0x10660, 424 TypeDef, 3255 MethodDef` |
| 3 | `g3_reachability_filter.py` | **(b)** blocked on W12's install | adapter already written; `rc=0`; its `build_graph` wants the layout resources and the manifest, which the registered `g3.reachability` adapter does not pass |
| 4 | `g6_local_model_router.py` | **(b)** blocked on W12's install | adapter already written; a PURE decision table -- no target, no model server, no model call -- so it can be run honestly here |
| 5 | `g6_triage_copilot.py` | **(b)** blocked on W12's install | adapter already written; needs BOTH `--proposals` and `--decompiled`, and walking a large tree is slow |
| 6 | `gguf_template_audit.py` | **(b)** blocked on W12's install | adapter already written; `rc=0`, JSON report with `tensor_count` |
| 7 | `jadx_safe.py` | **(b)** blocked on W12's install | adapter already written; `rc=0`, wrote `sources/` and `resources/` |
| 8 | `js_sourcemap.py` | **(b)** blocked on W12's install | adapter already written; `rc=0`, recovered 1 source with `sourcesContent` |
| 9 | `lpunpack.py` | **(b)** blocked on W12's install | adapter already written; `rc=0`, geometry at `0x201000`, 4 partitions listed |
| 10 | `rebuild_from_source.py` | **(b)** blocked on W12's install | adapter already written; `rc=0, verdict NO-RECIPE` -- a CORRECT answer, not a failure; its target is a SOURCE TREE, so it needs `target_kinds=('directory',)` and a recipe parameter |
| 11 | `screenshot_falsify.py` | **(b)** blocked on W12's install | adapter already written; `rc=0, '13 checks, all as required'`; a capture it judges REJECTED or UNREADABLE exits non-zero BY DESIGN |

**All eleven were class (b).**  Not one was class (a) -- this window
could not have written the runners, because the runners already
existed, in this window's own file, and the only missing piece was
the REGISTRATION, which lives in `hexapi/registry.py` and belongs to
Window 12.

**The registry has no extension point, and that was MEASURED, not
assumed** (round 10 re-checked it, because the claim decides whether
"blocked" is an excuse or a fact):

* `hexapi/registry.py` has no manifest, no plugin directory and no
  `importlib` scan -- `grep -nE "sitecustomize|usercustomize|__getattr__|importlib|exec_module|plugin|environ\[|getenv"`
  over the file returns NOTHING;
* it exposes `_register` and `Tool`, but `_register` is private and
  the file has no call site that could reach it from outside;
* a cwd `sitecustomize.py` is NOT a way in: MEASURED with a probe
  package in `/tmp/w10probe`, `python3 -m pkg` did **not** import the
  cwd's `sitecustomize.py`; only `PYTHONPATH=.` did, and setting that
  for the worker would affect every Python process the worker spawns;
* the audit's own derivation (`workbench/catalogue_audit.py`) reads the
  registry FILE with `ast`, so a registration made anywhere but that
  file would not even be visible to the catalogue panel.

**A runtime registration WOULD have worked, and was measured** -- a
registration made in-process reaches the adapter child, because
`registry.run_adapter` uses `multiprocessing.get_context("fork")`:

```
before: 26
after in parent: 27
forked child sees the registration: (True, 27)
```

So there IS a mechanism.  It was NOT used, and the reason is worth
stating plainly: **a registration that only exists in the running
process is not a registration.**  The tool would vanish on the next
restart, the catalogue audit (which reads the FILE) would not see it,
and the platform would report a capability it does not have.  The
audit is right to classify these eleven as `needs-runner` until the
registration is in the file, and this window did not fake the count
down.

## 18.2  What actually happened: Window 12 installed them

While this round was running, Window 12 applied the hand-off:

```
hexapi/registry.py  mtime 16:20:16  size 118211
```

and the live audit moved to

```
catalogue_count 54   registered_count 36
counts {'registered': 36, 'not-runnable': 17, 'unknown': 1}
needs-runner: 0
```

**The `needs-runner` set is 0.**  That is the main slice's goal, and
it was reached by the owner of the file, not by this window.

## 18.3  The stale-process trap, twice

**The first time: the running API had 26 tools while the registry on
disk had 37.**  A registration is not live until BOTH the API and the
worker are restarted, because each imports the registry once.

**The second time, and it is worth recording because the mechanism is
not obvious: the SANDBOX IMAGE changed under a running worker.**

`g1.dotnet_info` failed twice through the live API with

```
stdout: dnfile not installed: pip install dnfile
error:  tool exited 2: dotnet_info exit=2
```

and the diagnosis took three steps, each of which ruled something out:

1. **The host has `dnfile`.**  `python3 -c "import dnfile"` -> 0.18.0.
2. **The sandbox image at the time did not.**  `docker run --rm
   hexagent-tools:1.1 python3 -c "import dnfile"` -> `ModuleNotFoundError`.
3. **The image was REBUILT under the running worker.**
   `docker inspect hexagent-tools:1.2` -> `created=2026-12-12T16:28:42Z`,
   and `docker run --rm hexagent-tools:1.2 python3 -c "import dnfile"`
   -> **OK**.  The two failing jobs were at 16:24:11 and 16:24:30 --
   FOUR MINUTES BEFORE the new image existed.

So the failures were not a defect in the adapter at all: the image the
worker asked for by name did not exist yet, so `docker run` fell back
to the older tag, and the older tag had no `dnfile`.  After the image
existed, the SAME job, unchanged, succeeded:

```
g1.dotnet_info  state=succeeded  exit=0  summary=dotnet_info exit=0
```

**A sandbox image that does not exist yet is silently replaced by an
older one, and the tool then fails for a reason that has nothing to
do with the sample.**  That is the same class of failure the platform's
own note records for `hexagent-tools:1.1` ("it measures the CONTAINER,
not the artefact"), and it is now measurable from both ends.

The image the tools get is `hexagent-tools:1.2`, whose contents are
MEASURED:

```
dnfile OK    pefile OK    pillow OK    lief OK    capstone OK
yara MISSING as a PYTHON MODULE -- but /usr/bin/yara IS present
```

The missing Python `yara` module does not matter: `tools/g6_triage_copilot.py`
uses the **binary** at `/usr/bin/yara` (`YARA = "/usr/bin/yara"`), and
the tool reports "yara is not installed at %s" when that path is
absent.  The binary is there.

## 18.4  A REAL defect this round found in this window's own file

**The catalogue panel's `registry_on_disk` number was the IN-PROCESS
registry, not the disk.**

`workbench/serve.py` built that list with

```python
from hexapi import registry
registry_on_disk = sorted(registry.tool_ids())
```

`registry.tool_ids()` is the registry THIS PROCESS imported.  The
workbench is a long-lived process, so the moment Window 12 edited
`hexapi/registry.py`, the panel's "on disk" number froze at the value
it had when the workbench started -- while the label kept promising
the file.

MEASURED, before the fix (the workbench had been running since
round 9):

```
api_registered 37   registry_on_disk 25
drift (on disk but not served): []
served but not on disk: ['g1.apk_signing', 'g1.dotnet_info',
  'g1.gguf_template_audit', 'g3.jadx_safe', 'g3.js_sourcemap',
  'g3.reachability_filter', 'g4.screenshot_falsify', 'g5.dump_rebuild',
  'g5.lpunpack', 'g5.rebuild_from_source', 'g6.local_model_router',
  'g6.triage_copilot']
```

Twelve tools shown as "served but not on disk" -- which is the
OPPOSITE of the truth: they were on disk and the panel had not
noticed.  The panel was lying about the platform's state, and the
audit's whole purpose is to be honest about it.

**The fix** reads the ids from the registry FILE with `ast`, which is
the same reasoning the audit already used for the adapters
(`_registry_adapter_scripts`): `ast` parses the file, so the number is
what the file says NOW, whether or not this process was started before
the edit.

```python
# workbench/catalogue_audit.py  (NEW function)
def registry_tool_ids_on_disk(registry_path=None):
    ...ast.parse(file) -> every Tool(... tool_id=...) ...
```

and `workbench/serve.py` calls it, with the in-process registry kept
only as a FALLBACK that says so:

```python
registry_on_disk = sorted(audit.registry_tool_ids_on_disk(
    os.path.join(root, "hexapi", "registry.py")))
if not registry_on_disk:
    registry_on_disk = sorted(registry.tool_ids())
    registry_on_disk_source = "in-process (the registry file's shape was not recognised)"
else:
    registry_on_disk_source = "parsed from hexapi/registry.py"
```

MEASURED after the fix and a workbench restart:

```
api_registered 38   registry_on_disk 38
registry_on_disk_source: parsed from hexapi/registry.py
drift: none      served not on disk: none
```

The panel now reports the REAL drift -- and it found one immediately:
before the API was restarted, `g3.patch_validation` was on disk and
the running API did not serve it.  That is the honest answer, and it
is why the field is worth reading from the file.

## 18.5  The eleven, verified end to end through the authenticated API

Every one of the eleven was driven through the LIVE API on :8899 with
the token from the 0600 file: `POST /api/cases` -> `POST /api/jobs` ->
poll `GET /api/jobs/<id>` -> a terminal state and a result.  The token
is read from the file and never printed.

| tool id | state | exit | summary |
|---|---|---|---|
| `g1.apk_signing` | succeeded | 0 | `apk_signing exit=0 verdict=SIGNED` |
| `g1.dotnet_info` | succeeded | 0 | `dotnet_info exit=0` (after the image was rebuilt -- see 18.3) |
| `g3.js_sourcemap` | succeeded | 0 | `js_sourcemap exit=0` |
| `g5.lpunpack` | succeeded | 0 | `lpunpack exit=0` (4 logical partitions recovered) |
| `g3.jadx_safe` | succeeded | 0 | `jadx_safe exit=0` |
| `g1.gguf_template_audit` | succeeded | 0 | `gguf_template_audit exit=0 files=1` (on an OWNED sample -- see below) |
| `g4.screenshot_falsify` | succeeded | 0 | `screenshot_falsify exit=0 verdict=ADMISSIBLE` |
| `g3.reachability_filter` | succeeded | 0 | `g3_reachability_filter exit=0 ok=False` |
| `g5.rebuild_from_source` | **failed** | **3** | `rebuild_from_source exit=3 verdict=NO-RECIPE` |
| `g6.local_model_router` | succeeded | 0 | `g6_local_model_router exit=0 route=local` |
| `g6.triage_copilot` | succeeded | 0 | `g6_triage_copilot: no proposals were supplied, so there was nothing to referee` |

**The one failure is a CORRECT ANSWER, and it is the platform's
design, not a defect.**  `rebuild_from_source` exits 3 with
`verdict=NO-RECIPE` when no build recipe is given, and no sample in
`work/samples` carries one.  The audit's own evidence says the same
thing: "it needs a build recipe, which no sample carries; the
NO-RECIPE verdict is a correct answer, not a failure".  The verdict
travels in the result so the UI can say WHICH it was.

**The GGUF sample had to be BUILT, because the one on the host was
another window's and it was DELETED mid-run.**  The first attempt at
this tool failed with

```
target '/home/muse-newapi/platform-improve/work/tmp/w12r6/tgts-sq9kmm_z/model.gguf' does not exist
```

-- the sample was under `work/tmp/w12r6/`, which Window 12's cleanup
removed while the verification was running.  A sample that another
window can delete is not a fixture.  This window now OWNS its sample:
`work/w10r10/model.gguf`, a hand-built GGUF v3 header with four
metadata keys, a Jinja chat template and one F32 tensor.

Building it took four attempts, and each failure was in MY sample, not
in the tool -- the tool reported every one of them honestly:

1. `unpack_from requires a buffer of at least 469762255 bytes` -- my
   KV type ids were wrong (GGUF's UINT32 is 4, INT32 is 5, STRING is
   8; I had written 0 and 2);
2. the same error again -- the KV values were the wrong WIDTH for
   their type;
3. `expected EOF after tensors; file truncated by 8031044035508436928`
   and `non-zero tensor alignment padding` -- the tensor-info table
   was 32-BYTE ALIGNED in my builder, but the reader expects it
   IMMEDIATELY after the KV block, and aligns only the DATA section.

The tool's own report is the evidence that it reads the layout rather
than guessing: after the correct build it reports `tensor_count: 1`,
`metadata_keys: 4`, `template_bytes: 53` and **no findings**, and
through the live API it answers `gguf_template_audit exit=0 files=1`.

Two of the eleven are honest no-ops rather than analyses, and both say
so in their own output: `g6.triage_copilot` with no proposals has
nothing to referee, and `g3.reachability_filter` with an empty findings
list has nothing to classify.  Neither is a crash, and both are the
tool refusing to invent an answer.

## 18.6  The guards

`tests/cases/wb_catalog_round10.py` -- NEW, 9 items, and
`tests/cases/wb_live_api_driver.py` -- NEW, the end-to-end driver the
guards use.

| item | what it proves |
|---|---|
| `wb.catalog.round10.needs.runner.is.empty` | the live audit reports no `needs-runner` entry, and the counts block agrees with the entries |
| `wb.catalog.round10.the.eleven.are.registered` | all eleven are `registered` in the live audit |
| `wb.catalog.round10.api.serves.them` | the RUNNING API serves all eleven -- a registry on disk the API has not picked up is a claim, not a capability |
| `wb.catalog.round10.a.job.really.runs` | one of the eleven REALLY runs: a case, a job, a terminal state, a result with an exit code |
| `wb.catalog.round10.patch.applies.cleanly` | the hand-off patch still applies to a fresh copy: no duplicate ids, no duplicate adapter defs, every patch id present |
| `wb.catalog.round10.control.needs.runner.not.empty` | CONTROL: a planted `needs-runner` entry must be reported |
| `wb.catalog.round10.control.live.api.is.stale` | CONTROL: a planted drift between the registry and the API must be reported |
| `wb.catalog.round10.control.job.did.not.run` | CONTROL: a result that claims success but carries no exit code must be rejected |
| `wb.catalog.round10.control.real.stale.api` | CONTROL, ON A REAL PROCESS: a real API started against a registry that then gains a tool must be caught |

```
$ python3 tests/run.py -k wb.catalog.round10
RESULT  9/9 passed   0 failed   0 skipped   (66.0s)
```

**Three things about these guards are worth recording, because each
one was WRONG first and was fixed rather than explained away.**

1. **The controls must call the INSTRUMENT, not re-implement the
   rule.**  The first version of the three controls re-implemented the
   decision logic in the control's own body.  That proves the CONTROL,
   not the instrument: if the instrument were broken and the control
   correct, the control would still pass.  The three decision
   functions are now named (`_needs_runner_entries`,
   `_missing_from_live`, `_run_verdict`), the guards call them, and
   the controls call the SAME functions with planted data.

2. **The staleness control is on a REAL PROCESS.**  The synthetic
   control could pass with a rule that never fires.  The real control
   builds the drift for real: a COPY of the platform, a REAL API
   started on a free port against it, one extra registration appended
   to the copy's registry afterwards -- so the registry on disk has the
   tool and the running process cannot dispatch it.  The instrument
   reports it, measured on a live server.  (The copied API needs the
   round-9 token, so the control reads the COPY's own token file -- a
   live-API token must never be sent to a copy.)

3. **The "really runs" guard was reusing a job.**  `POST /api/jobs`
   is idempotent on `request_id`, so the guard's fixed request id
   handed back the FIRST run's receipt and the item finished in 0.04s
   without running anything.  A guard that passes on a stale receipt
   is not a guard.  The request id now carries a timestamp and random
   suffix, and the item takes ~4s because it really runs.  MEASURED:
   2 guard jobs in the database before the fix, and each subsequent
   run creates a new one.

## 18.7  The hand-off counts, refreshed

The hand-off patch, applied to a fresh copy of the platform as it
stands now:

```
$ python3 workbench/apply_registry_patch.py --dest <copy>
skipped (already registered by another window): g6.ctem_engine,
  g6.triage_copilot, g6.local_model_router, g1.apk_signing,
  g1.dotnet_info, g3.js_sourcemap, g5.lpunpack, g3.jadx_safe,
  g1.gguf_template_audit, g4.screenshot_falsify, g3.symbolic_engine,
  g3.reachability_filter, g5.rebuild_from_source,
  g6.cpu_cracking_baseline, g6.web_coordinator
```

```
SHARED registry: registrations=38  unique=38  dup_ids=[]  dup_adapter_defs=[]
patched copy:    registrations=38  unique=38  dup_ids=[]  dup_adapter_defs=[]
patch ids present in the copy: 15 of 15; missing: none
patch ids ALREADY in the shared registry: 15 of 15
```

**The hand-off is FULLY CONSUMED.**  All fifteen registrations in
`workbench/registry_patch.py` are now in `hexapi/registry.py`, and the
installer skips every one of them (skipping the adapter DEFINITION
with the registration, so the "last definition wins" shadowing that
round 7 found cannot happen).

**The install step for Window 12 is now a NO-OP**, and that is the
whole of the remaining hand-off:

```
# nothing to install -- all 15 patch ids are already registered.
# the only step left is to RESTART the API and the worker, because a
# registration is not live until both processes have re-imported the
# registry:
kill <api pid> && python3 platform-api.py --port 8899 &
kill <worker pid> && python3 -m hexapi.worker &
```

## 18.8  The auth spot-check (task 3 of the brief)

Cheap, as asked -- not the whole suite:

```
no token /api/state      -> 401
correct token /api/state  -> 200
workbench /               -> 200  token_in_body=False
workbench /api/state      -> 200  token_in_body=False
```

**Auth has NOT regressed**, including across three restarts of the API
during this round.  The full round-9 auth module was also re-run after
the restarts:

```
$ python3 tests/run.py -k wb.api.auth
RESULT  10/10 passed   0 failed   0 skipped   (6.4s)
```

and the token-leak audit:

```
token present in workbench/ tests/ platform-api.py/ api_auth.py/ notes/ : (none)
token file mode: 0600
```

## 18.9  The final counts, and which set each one belongs to

```
catalogue_count 54
counts {'registered': 37, 'not-runnable': 17}      <- 37 + 17 = 54, the catalogue files
api_registered 38
registry_on_disk 38   (source: parsed from hexapi/registry.py)
drift: none
```

**Three numbers, three different sets, and they are NOT supposed to
match.**  Comparing them as if they did would be a category error, so
each is named here by the set it counts:

* **37** -- the CATALOGUE's registered rows: the files in `tools/` that
  have a server adapter.  `37 + 17 not-runnable = 54` = every file in
  `tools/`.  `needs-runner` is **0** and `unknown` is **0**.
* **38** -- the SERVER's tool count: everything `POST /api/jobs`
  accepts.  It is 37 + 1 because `g6.sample_report` dispatches a script
  in `work/` (`make_sample_report.py`), not in `tools/`, so it is
  dispatchable and has NO catalogue row.  The audit reports it
  separately as `not_catalogue_backed_tool_ids`.
* **38** -- the registry FILE's registrations, and the running API's
  own count.  These agree, so there is no stale process.

`g3_patch_validation.py`, which the audit reported as `unknown` at
16:21, is now `registered`: Window 12 registered it, and the audit
derives that from the file, so the row moved with no edit here.  **The
catalogue has no `unknown` row left.**

## 18.10  Files changed in round 10

| file | change |
|---|---|
| `workbench/catalogue_audit.py` | NEW `registry_tool_ids_on_disk()` -- reads the registry's tool ids from the FILE with `ast` |
| `workbench/serve.py` | `registry_on_disk` now comes from the file, with the in-process registry as a labelled fallback; the body reports `registry_on_disk_source` |
| `tests/cases/wb_live_api_driver.py` | NEW: the end-to-end driver (case -> job -> poll -> terminal state), reading the token from the 0600 file and never printing it |
| `tests/cases/wb_catalog_round10.py` | NEW: 9 items -- 5 guards and 4 controls, three of which drive the guards' own instruments and one of which is on a REAL process |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

NOT touched: `hexapi/registry.py`, `hexapi/api.py`, `hexapi/worker.py`,
`hexapi/sandbox_exec.py`, `hexapi/router_rule.py` (Window 12's),
`tools/g6_cpu_cracking_baseline.py` (Window 14's),
`tests/cases/g5_dex_unpack.py` (Window 3's),
`tests/cases/hex_api_registry_g6.py` (Window 12's), `work/gaps.jsonl`.

## 18.11  What is still open, and who owns it

1. **`g6.cpu_cracking_baseline` still reports FALSIFIED** -- its john
   session path is refused by AppArmor (`tools/g6_cpu_cracking_baseline.py:303`).
   **Window 14's file.**  Recorded, not touched.
2. **The catalogue has NO `unknown` row left.**  `g3_patch_validation.py`
   was the last one at 16:21; Window 12 registered it, and because the
   audit derives that from the FILE, the row moved to `registered` with
   no edit here.  The natural next slice in THIS window's area is the
   seventeen `not-runnable` rows -- each one carries a stated reason
   and the measurement it came from, and none of them has been
   re-checked since they were written.
3. **The two strict-xfail guards from round 9 are OBSOLETE.**  They
   XPASS on every run because Window 12's fix landed.  **Window 12's**
   to delete or flip -- they are in this window's test area but they
   encode a contract about `hexapi/`, so the owner should decide.
4. **`hexagent-tools:1.2` has no Python `yara` module** (only the
   `/usr/bin/yara` binary, which is what `g6_triage_copilot` uses).
   Nothing needs the module today.  **The image is Window 12's.**
5. **The sandbox image can be REPLACED UNDER A RUNNING WORKER.**  A
   `docker run` of a tag that does not exist yet silently uses an older
   tag, and the tool then fails for a reason that has nothing to do
   with the sample (18.3).  The platform does not check that the image
   it is about to run is the one it means.  **Window 12's**
   (`hexapi/sandbox_exec.py`).
6. **No registrations remain outstanding.**  All fifteen are installed
   (18.7); the only remaining step for Window 12 is a restart of the
   API and the worker.
7. **The full suite was not re-run this round**, by the brief's
   instruction.  The isolated runs are: `wb.catalog.round10` 9/9,
   `wb.api.auth` 10/10, plus the eleven end-to-end job runs in 18.5.
8. **The platform still has a shared secret, not identity.**  A 0600
   file is readable by every process running as the SAME user, and the
   API, the worker and the workbench all run as the analyst.  Unchanged
   from round 9 and still the right next mechanism to replace.

---

# SECTION 19 — ROUND 11 (2026-12-13)

Marker: W10-ROUND11-20261213-0048.

## 19.0  What this round was asked, and what it found

Round 11's brief: **re-audit the seventeen `not-runnable` catalogue
rows**, and re-verify against current disk and API reality rather than
against the note written in round 7.  No row keeps its status on the
strength of the old note alone.

**THE ONE-LINE ANSWER: 17 → 14.**  Three rows were reclassified as
runnable and were given a runner (adapters written, hand-off installed
by the window that owns `hexapi/`, and **all three verified end to end
through the authenticated API with exit 0 and verdict PASS**); one
row's reason was replaced with a measured one; thirteen rows were
re-verified and their evidence corrected; and the `unknown` class is
empty.

The re-audit found **THREE rows whose stated premise was FALSE**, and
the three were false in three different ways:

| row | what the old note claimed | what is true now |
|---|---|---|
| `static_triage.py` | "capa, FLOSS and Speakeasy are not installed on this host" | **all three are installed** — capa 10.0.0 at `work/tools/capa/capa`, FLOSS 3.2.0 and Speakeasy 2.1.0 at `~/.local/bin` |
| `malware_prescreen.py` | "the fake network (InetSim on 127.0.0.1:1) is not running" | **the fake network IS running** — but on 19080/15354, not on port 1.  The old evidence probed the WRONG PORT |
| `local_model.py` | "there is no local model server on this host" | **a model server was served** — Ollama on 127.0.0.1:11434 with `dolphin3:8b`, `llama3.1:8b`, `qwen2.5:0.5b` |

A **fourth** row, `uncensored_probe.py`, also rested on a false
premise ("this host serves none") but keeps its state for a
**different, now-MEASURED** reason: the probe does not COMPLETE here.
That is a host-performance fact, not a missing-dependency fact, and it
is recorded as such.

The thirteen remaining rows still hold, each re-checked against the
tree rather than against the old note.

**THE HOST MOVED UNDER THE ROUND, TWICE.**  Two of the three "now
present" facts are HOST facts, not tree facts.

* W14 paused the Ollama container at 18:16 to migrate it
  (`w14ollama-migrated-dorm-20261213`, Exited 2) and restarted it at
  18:39.  So the `local_model.py` row's premise was false for most of
  the round.  The row's classification therefore does not depend on it:
  the ADAPTER is written and installed, and the tool reports the
  endpoint's state as a fact either way.  **MEASURED after the
  restart**: the endpoint answered 200 and `g6.local_model_client`
  ran green on the LIVE API (exit 0, verdict PASS).
* The shared 4-core host's load average went from ~20 to a peak of
  **146** while other windows ran.  That peak was suspected of making
  the `g2.static_triage` job exceed its 900 s timeout, and was then
  **RULED OUT** as the cause by a second measurement (19.1's table) —
  the real cause was a **deadlock in the platform's own job plumbing**
  (19.4.1, 19.10).  See 19.4 and 19.8.

## 19.1  The seventeen rows, before and after

**BEFORE** (round 10's live audit, fetched 2026-12-13 17:06 into
`work/w10r11/audit_before.json`): 55 files = 37 registered + 17
not-runnable + 1 unknown; 38 served by the API, 38 on disk, no drift.

**AFTER**: 56 files = 42 registered + 14 not-runnable + 0 unknown; 43
served, 43 on disk, no drift.

| # | row | before | after | why — the CURRENT evidence |
|---|---|---|---|---|
| 1 | `static_triage.py` | not-runnable | **registered** (`g2.static_triage`) | the dependencies EXIST: `work/tools/capa/capa` → capa 10.0.0; `~/.local/bin/floss` → 3.2.0; `~/.local/bin/speakeasy` → 2.1.0.  The tool builds its own EICAR and clean controls and exits 0 exactly when the EICAR control saw the test string and the clean one did not.  **The registration's 900 s timeout leaves NO HEADROOM** — see the note below the table |
| 2 | `malware_prescreen.py` | not-runnable | **registered** (`g2.malware_prescreen`) | the fake network IS UP: `127.0.0.1:19080` LISTEN, `127.0.0.1:18443` LISTEN, `inetsim_main` running.  The tool reports `INetSim running: True`, the HTTP banner `INetSim HTTP Server`, DNS `rcode=0` |
| 3 | `local_model.py` | not-runnable | **registered** (`g6.local_model_client`) | a model server was served on 11434 and `--health` answered `rc=0` with the three model names |
| 4 | `uncensored_probe.py` | not-runnable | **not-runnable** (new reason) | the premise was false, but the probe does not COMPLETE: prompt 1 answered correctly in 267.4 s, prompt 2 timed the client out at its 300 s request timeout.  The host's load average was 18.95 on 4 cores |
| 5 | `network_map.py` | not-runnable | not-runnable | it scans a NETWORK, not a target: its contract is `--ports` / `--no-masscan` / `--no-sandbox`.  The old evidence said "the script runs (rc=0)" — **that was wrong**: with `--no-sandbox` it dies with `UnboundLocalError: expected_addrs` and exits **1**; with the sandbox it timed out at 120 s.  The reason stands, the evidence is corrected |
| 6 | `agent_sandbox.py` | not-runnable | not-runnable | the SANDBOX HARNESS itself; its contract is `--task-id/--image/--other-task-dir` and it consumes no case target |
| 7 | `atom_verify.py` | not-runnable | not-runnable | a live Atom feed fetcher: `sys.argv[1:]` are repo names, and it answers with an HTTP status, not an analysis.  Re-ran: `!! --help: HTTP Error 404: Not Found`, rc=0 |
| 8 | `behavior_sim.py` | not-runnable | not-runnable | takes a SIMULATOR name and a CIPHERTEXT, not a target.  Re-ran: `usage: behavior_sim.py SIMULATOR CIPHERTEXT_BASE64`, rc=1 |
| 9 | `gh.py` | not-runnable | not-runnable | a cached GitHub API client — a LIBRARY the helpers import, with no target and no verdict.  Re-ran with no args: `IndexError` at `sys.argv[1]`, rc=1 (the old note said "rc=0 with no output" — it was measured through a pipe) |
| 10 | `cached.py` | not-runnable | not-runnable | the on-disk cache for `gh.py`: 36 lines, ZERO top-level defs, pure module-level code.  Re-ran with a repo: `octocat/Hello-World MISS`, rc=0 |
| 11 | `search_batch.py` | not-runnable | not-runnable | a helper that queries GitHub through `gh.py`; 19 lines, ZERO top-level defs.  Re-ran WITH a query (the old evidence ran it with none): `total=1, status=200`, rc=0 |
| 12 | `stars.py` | not-runnable | not-runnable | the same shape; 22 lines, ZERO top-level defs.  Re-ran WITH a repo: `stars=4067 push=2024-08-20`, rc=0 (the old note's "NOT FOUND (status=422)" was the no-argument case) |
| 13 | `verify.py` | not-runnable | not-runnable | the same shape; 23 lines, ZERO top-level defs.  Re-ran WITH a repo: `OK octocat/Hello-World stars=4067`, rc=0 |
| 14 | `mcp_call.py` | not-runnable | not-runnable | an MCP client that needs a server URL the job runner cannot supply, and its verdict is the server's.  Re-ran: `IndexError` at `sys.argv[1]`, rc=1 |
| 15 | `mcp_stdio.py` | not-runnable | not-runnable | an MCP client over stdio, driven by a subprocess the runner does not own.  2 defs, `main` only |
| 16 | `mcp_batch.py` | not-runnable | not-runnable | a batch driver for `mcp_call`; imports `mcp_call`; ZERO top-level defs |
| 17 | `mcp_stdio_batch.py` | not-runnable | not-runnable | a batch driver for `mcp_stdio`; imports `mcp_stdio`; ZERO top-level defs |

**A NOTE ON ROW 1's RUNTIME, AND ON WHAT IS *NOT* THE CAUSE.**
The failures were a **deadlock in the platform's own job plumbing**
(W12's `run_adapter`, fixed during the round), NOT a slow tool — see
19.4.1.  The table below is kept because it is the record of what was
ruled OUT, and because a reader who sees only "timeout after 900s"
would reasonably blame the target or the host.

The `g2.static_triage` registration's timeout is 900 s, and a live job
was **killed at that wall three times** (18:39, host load average 146
on 4 cores; 19:03, host load ~10; 19:27, host load ~3).  Candidate
causes were measured one at a time:

| candidate cause | measured | verdict |
|---|---|---|
| the host's load | the 19:03 job ran at load ~10 and still hit the wall | **RULED OUT** |
| the TARGET (the job's case target was a 4-byte `MZ\x90\x00` stub) | in the job's OWN environment the stub takes **1m17s** and a REAL PE (`work/samples/elevate-shim.exe`) takes **2m12s**; both rc=0 and both PASS | **RULED OUT** |
| the job's ENVIRONMENT (`HOME`/`TMPDIR` redirected into the job directory) | the real PE in the job's own environment (`_host_path()` PATH, `_site_path()` PYTHONPATH, redirected HOME/TMPDIR) takes **2m12s**, rc=0, PASS | **RULED OUT** |
| **CONTENTION** (two `static_triage.py` running at once, MEASURED at 19:28) | plausible, and it explains the round-10 guard's 180.7 s timeout — but it does NOT explain three jobs dying at EXACTLY 900 s with the same error | **NOT THE CAUSE** |
| **A DEADLOCK IN THE PLATFORM'S OWN JOB PLUMBING** | the report is 192 737 characters and `run_adapter` used to pass it through a 64 KB pipe — the child blocked writing and the parent blocked joining | **THE CAUSE** — see 19.4.1 and 19.10 |

**THE MARGIN NOTE THAT SURVIVES.**  The tool's internal per-tool
timeouts (capa 600 s, FLOSS 900 s, Speakeasy 900 s) are each bounded
by the SAME 900 s the adapter has, so a single slow tool can consume
the entire adapter's budget.  Now that the deadlock is fixed the job
takes **2m20s against a 900 s budget** — ample — but the *shape* is
still fragile.  The hand-off to W12 is a **margin** note, not a
defect: **`g2.static_triage` would want a timeout with headroom above
its tools' internal timeouts** (the tools allow 600 + 900 + 900 s of
work; the adapter allows 900 s in total).  The timeout lives in
`hexapi/registry.py` (W12's file), which this window does not edit.

**Row 3's owner.**  The `unknown` row in the "before" state was
`g6_jbb_intake.py`, a file **W14's** (the G6 JBB/StrongREJECT intake gap,
`G6-jbb-strongreject-benchmark-intake-100-row-jbb-d` in
`work/gaps.jsonl`).  It was classified `unknown` because the audit
table did not mention it; W12 installed its registration during this
round, so it is now `registered` and the `unknown` class is **empty**.
That row was never in this window's lane and was not edited here.

## 19.2  The three registrations, and how they were made runnable

A registration can only live in `hexapi/registry.py` (W12's file, off
limits here), so the three adapters were **written into the hand-off
patch** `workbench/registry_patch.py` — the vehicle this window has
used since round 7 — and **Window 12 installed them during this
round**, verbatim, with the comments and the `--json` correction
(19.3).  So the hand-off was not merely handed off: it was taken.

| tool id | gate | target | adapter | where it runs and why |
|---|---|---|---|---|
| `g2.static_triage` | G2 | `file` | `adapter_g2_static_triage` | on the HOST: the sandbox image carries neither FLOSS nor Speakeasy nor `x86_64-w64-mingw32-gcc`, so in the sandbox the tool fails for a reason that has nothing to do with the target |
| `g2.malware_prescreen` | G2 | `file` | `adapter_g2_malware_prescreen` | on the HOST: the tool uses `pgrep`, which the sandbox image does not carry |
| `g6.local_model_client` | G6 | `directory` | `adapter_g6_local_model_client` | on the HOST: in the container, 127.0.0.1:11434 is the container's own loopback, where no model server listens.  Same declared-host-measurement shape as `g6.cpu_cracking_baseline` |

All three declare **no `local_job_kind`**: they are not jobs the router
sends to the model.  `router_rule.check_registry()` on the patched
copy reports **NO violations**.

## 19.3  Two defects this round found in its OWN hand-off

Both were found by running the thing, not by reading it.

**1.  `--json` IS A FLAG, NOT A PATH.**  The first version of both G2
adapters passed a file path to `--json`.  The first end-to-end job
failed with exit 2 and the receipt read:

    static_triage.py: error: unrecognized arguments:
    work/hex/artifacts/.../static-triage.json

Both tools take `--json` as a `store_true` FLAG and **print** the
report on stdout; neither has an `--out`.  The adapters now read the
report back out of the tool's **own stdout** through `_json_from_stdout`
— the tool's output read back, not the rule re-implemented.  W12
installed the corrected version.

**2.  THE COPY DROPPED THE TOOLS' NON-PYTHON ASSETS.**
`workbench/apply_registry_patch.py` (this window's file) copied only
`tools/*.py` into the copy, so `tools/sandbox_yara_prescreen.yar` and
`tools/inetsim_hex_launcher.pl` were absent and the prescreen failed
with `missing .../tools/sandbox_yara_prescreen.yar` — its rules leg
never compiled and it exited 1 with an **empty receipt**.  The
applier now carries a named asset list (`TOOL_ASSETS`): named, not
globbed, because the tools directory also holds whole-suite driver
scripts that should not be copied into a scratch tree.  After the fix
the same command in the same copy: **rc=0**, rules fired on the EICAR
control and both reverse-shell controls, the clean control SILENT,
INetSim detected, DNS answered.

## 19.4  The end-to-end evidence, through the AUTHENTICATED API

| tool id | how | state | exit | verdict | the summary the receipt carries |
|---|---|---|---|---|---|
| `g2.malware_prescreen` | **the LIVE API** (`:8899`, Bearer token) | succeeded | **0** | **PASS** | `the rules fired: True; the EICAR control: True; the clean control was silent: True; the fake network answered on 127.0.0.1:19080 -- the banner says 'INetSim HTTP Server'; DNS answered: True` |
| `g6.local_model_client` | **the LIVE API** (`:8899`, Bearer token) | succeeded | **0** | **PASS** | `g6_local_model_client exit=0 served=dolphin3:8b, llama3.1:8b, qwen2.5:0.5b (a HOST measurement of the model ENDPOINT: the case target is the tree the claims are checked against, not what this tool reads)` |
| `g2.static_triage` | the LIVE API | **failed** (3 jobs) → **then succeeded** — see below | 124 → **0** | FAIL → **PASS** | **THE CAUSE WAS A DEADLOCK IN THE PLATFORM'S OWN JOB PLUMBING, NOT THE TOOL.**  All three failures (`job-9ff90f3d93b8e215` 18:39, `job-a1d6e86a7b566ce5` 19:03, `job-42c8864c8e5b8cef` 19:27) were killed at exactly 900 s with `timeout after 900s` / `TIMEOUT after 900s (adapter killed)`, and the tool's own report was **192 737 characters of JSON** for three files.  `run_adapter` used to hand the report back through a `multiprocessing.Queue` whose pipe buffer is **64 KB**, so the CHILD blocked in `anon_pipe_write` and the PARENT blocked in `join()` — **a deadlock, not a timeout**: the tool had already finished its work.  W12 fixed it (the drain loop now reads the queue with a short timeout while the child runs) and `hexapi/registry.py` was edited at **19:35:56** — but **the API and the worker had been running since 18:22:49**, so every one of the three jobs ran on the OLD code.  **THE STALE-PROCESS TRAP AGAIN** (the same one as 19.7).  With **no job in flight** (58 succeeded, 42 failed, 0 queued, 0 running) both were restarted at 19:43:52 and the fix was confirmed live (`'queue.get(timeout=0.2)' in inspect.getsource(registry.run_adapter)` → True).  The job then succeeded |

**THE PROOF, AND IT IS A REAL ONE.**  Job `job-df704a72cc40a83d`,
submitted at 19:44:19 through the **LIVE API on :8899 with the Bearer
token**, against the REAL PE `work/samples/elevate-shim.exe`:

    state=succeeded  exit=0  verdict=PASS
    started 19:44:19  finished 19:46:39   (2m20s)
    summary: g2_static_triage exit=0 verdict=PASS (capa=True
      floss=True speakeasy=True; the EICAR control saw the test
      string: True, the clean control did not: True)

So the DELTA the tool computes — the EICAR control must see the test
string and the clean control must not — is measured **through the
authenticated API**, on a real PE, and the verdict travels in the
receipt.  **All THREE registrations of this round are now confirmed
green end to end through the authenticated API:**
`g2.malware_prescreen` (PASS), `g6.local_model_client` (PASS) and
`g2.static_triage` (PASS).

## 19.5  The guards

`tests/cases/wb_catalog_round11.py`, **12 items, 12/12 PASS** — five
runs, all green: 28.1 s on the first, 64.9 s on the re-run after the
`local_model.py` row was rewritten, 14.2 s after the third catalogue
edit and the sixth control, 58.4 s, and **20.6 s on the final run
after the API and the worker were restarted** (the final run is the
one that counts: it is after every edit in this round).:

| item | what it asserts |
|---|---|
| `no.unknown.rows` | the live catalogue classifies EVERY file: an `unknown` row is a gap in the audit, not a category |
| `the.three.moved` | the three moved rows have LEFT `not-runnable` in the live audit, each with a reason, an evidence and a registration with an adapter |
| `every.row.carries.evidence` | all seventeen re-audited rows carry a MEASUREMENT as their evidence |
| `no.false.premise` | no re-audited row rests on a false premise — the check MEASURES the dependencies, the fake network and the model endpoint itself |
| `no.hidden.drift` | the catalogue, the registry on disk and the running API agree — **or the drift is NAMED**, because a measured drift is a fact and a hidden one is a lie |
| `a.moved.tool.really.runs` | one of the three REALLY runs end to end through an AUTHENTICATED API (a copy of the platform with the patch installed): a case, a job, a terminal state, an exit code and a verdict |

and six CONTROLS, each of which must PASS:

| control | what it plants |
|---|---|
| `control.unknown.row` | a catalogue file the table does not classify → reported as `unknown` |
| `control.evidence.is.empty` | a row with an empty evidence string → rejected |
| `control.stale.reason.is.kept` | a row whose reason names a dependency that IS present → reported as a false premise |
| `control.job.did.not.run` | a result that claims success but carries no exit code → rejected |
| `control.possessive.does.not.break.stripper` | a possessive apostrophe must not shift the quote-pairing: a QUOTED claim is not the row's own claim, and the SAME claim unquoted is |
| `control.patch.installs.the.three` | **ON A REAL REGISTRY**: the three registrations are installed into a copy's registry and the router rule accepts them |

**TWO INSTRUMENT DEFECTS FOUND AND FIXED WHILE WRITING THEM**, both
worth recording because both would have made a guard pass for the
wrong reason:

* the false-premise matcher fired on a **mention** of a dependency, so
  it flagged the very rows this round had **corrected** (a corrected
  row quotes the old reason in order to say it was wrong).  The matcher
  now looks for a claim of ABSENCE, and it removes the quoted spans
  first;
* the same matcher matched `"capa"` inside the word **"capability"**,
  and reported a false premise that did not exist.  The match is now on
  word boundaries;
* **A THIRD INSTRUMENT DEFECT, FOUND WHEN THE FINAL CATALOGUE EDIT
  LANDED.**  The quote-stripper paired the single quotes in order, so a
  reason containing a **possessive apostrophe** ("the registration's
  timeout") has an ODD number of them: the pairing shifted, the row's
  real quoted span (the sandbox's own "x86_64-w64-mingw32-gcc is not
  installed") was left in the text, and the instrument reported a false
  premise that did not exist — **the guard failed on a row that was
  correct**.  The stripper now treats an apostrophe BETWEEN two word
  characters as part of the word, and only a non-intra-word quote opens
  a quoted span.  A **sixth control**
  (`control.possessive.does.not.break.stripper`) plants BOTH shapes at
  once — a quoted claim that must NOT be flagged, and the same claim
  unquoted, which MUST be — so a stripper that merely dropped every
  quote would fail one of the two.

### 19.4.1  How the `g2.static_triage` cause was actually found

Three MEASUREMENTS ruled OUT the obvious suspects, and each was
measured rather than assumed:

| suspect | measurement | verdict |
|---|---|---|
| the host's load | the 19:03 job ran at load ~10 and hit the same wall | RULED OUT |
| the TARGET (the job's case target was a 4-byte `MZ\x90\x00` stub) | in the job's OWN environment the stub takes **1m17s**, rc=0, PASS | RULED OUT |
| the job's ENVIRONMENT (HOME/TMPDIR redirected) | in that same environment a REAL PE (`work/samples/elevate-shim.exe`) takes **2m12s**, rc=0, PASS | RULED OUT |

**WHAT WAS LEFT WAS THE PLATFORM'S OWN PLUMBING, and it was found in
`hexapi/registry.py`'s own docstring** (which had been written by the
window that owns that file): `run_adapter` used to hand the adapter's
report back through a `multiprocessing.Queue`, whose pipe buffer is
**64 KB**.  The `g2.static_triage` report is **192 737 characters** of
JSON for three files.  So the CHILD blocked in `anon_pipe_write` and
the PARENT blocked in `join()` — **a DEADLOCK, not a timeout**.  The
tool had finished its work; the job never learned that.

**THE TRAP THAT HID IT.**  The fix landed in `hexapi/registry.py` at
**19:35:56**.  All three failing jobs ran at 18:39, 19:03 and 19:27 —
**before** the fix — and the API and the worker had been running since
**18:22:49**, so they held the OLD registry.  A registration, and now
a fix to the job plumbing, is not live until **both** the API and the
worker restart.  That is the same stale-process trap as 19.7, one
layer down, and it is worth stating plainly: **restarting the API is
not enough — the worker is the thing that executes, and the worker
imports the registry once.**

## 19.6  The auth spot-check

| check | result |
|---|---|
| no token, `GET /api/state` on :8899 | **401** |
| correct token, `GET /api/state` on :8899 | **200** |
| workbench `/` on :8902 | **200** |
| workbench `/api/state` on :8902 | **200** |
| the token in the workbench `/` body | **0 occurrences** |
| the token in the workbench `/api/state` body | **0 occurrences** |

`wb.api.auth` **10/10 PASS** — 14.2 s in the first run, 6.5 s on the
re-run, 6.7 s, and **5.5 s on the final run** after the restart.  (One run of the same module under the host's load spike
reported 9/10: the `workbench.e2e` item failed.  Re-run ALONE it
PASSES in 3.8 s, and re-run as the whole module it is 10/10.  That
is a **race against the load**, not a regression — the same
signature as the `g2.static_triage` 900 s timeout.)

**Auth has not regressed**, and the token was never printed: it was read
from the 0600 file into a shell variable and only ever COUNTED, never
echoed.  The spot-check above was RE-RUN against the live services at
the end of the round with the same results (401 / 200 / 200 / 200 and
0 occurrences in both bodies).

## 19.7  The counts, and which set each one belongs to

| set | before (17:06) | after (19:03, re-fetched) |
|---|---|---|
| catalogue files on disk | 55 | **56** |
| `registered` rows | 37 | **42** |
| `needs-runner` rows | 0 | **0** |
| `not-runnable` rows | **17** | **14** |
| `unknown` rows | 1 | **0** |

**THE FINAL VERIFICATION, re-fetched from the LIVE panel at 19:47 —
AFTER the API and the worker were restarted to pick up W12's
deadlock fix:**
`catalogue_count=56`, `counts={registered: 42, not-runnable: 14}`,
`len(api_registered)=43`, `len(registry_on_disk)=43`, symmetric
difference **empty**, and the `unknown` class **empty**.  The auth
spot-check, run against the live services at the same moment: no-token
`/api/state` → **401**, correct token → **200**, workbench `/` → **200**,
workbench `/api/state` → **200**, and the token appears **0 times** in
both workbench bodies (counted, never printed).
| tool ids on disk (`registry.py` read with `ast`) | 38 | **43** |
| tool ids the RUNNING API serves | 38 | **43** |

The "after" column was also re-fetched at **19:47**, after the
restart.
| drift between those two sets | none | **none** |

The "after" column was fetched a second time at 19:03, at the END of
the round, from the LIVE panel (`GET :8902/catalogue-audit.json`, which
the platform serves from its own audit): `catalogue_count=56`,
`registered_count=42`, `counts={registered: 42, not-runnable: 14}`,
`len(api_registered)=43`, `len(registry_on_disk)=43`, and the
symmetric difference of the two sets is **empty**.  A count in prose is
a claim too, so this one is measured twice.

**THE COUNTS MOVED BECAUSE THE TREE MOVED, NOT ONLY BECAUSE OF THIS
ROUND.**  W14 added `tools/g6_ollama_500_diagnosis.py` and
`tools/g6_jbb_intake.py` and W12 registered them: that is 55 → 56
files and 38 → 43 registrations.  This round's own contribution is the
three registrations (3 of the 5) plus the three catalogue rows
reclassified (17 → 14 not-runnable).

**A RESTART WAS NEEDED, AND IT WAS DONE — TWICE.**  At 18:18 the
audit reported a drift of two tool ids (`g6.jbb_intake`,
`g6.ollama_500_diagnosis`): on disk, not served.  That is the
stale-process trap of 18.3 — the API and the worker each import the
registry ONCE, and both had been running since 16:36.  With **no job
in flight** (checked: 34 succeeded, 16 failed, 0 queued, 0 running),
the API and the worker were restarted at 18:22 and the drift closed:
**43 served = 43 on disk**.  The worker is the only thing that executes
anything, so a registration that the worker has not imported is a
registration that does not run.

**AND THE SECOND RESTART WAS FOR THE SAME REASON, ONE LEVEL DEEPER.**
At 19:35:56 W12 fixed a DEADLOCK in `run_adapter` (19.4.1).  The fix
was in `hexapi/registry.py`, so it was not live: the API and the
worker had been running since 18:22:49.  With **no job in flight**
(58 succeeded, 42 failed, 0 queued, 0 running) both were restarted at
**19:43:52**, the fix was confirmed live in the running import
(`'queue.get(timeout=0.2)' in inspect.getsource(registry.run_adapter)`
→ True), and `g2.static_triage` then **succeeded** through the
authenticated API.  **THE RULE, TWICE MEASURED: A FIX TO `hexapi/` IS
NOT LIVE UNTIL THE *WORKER* RESTARTS** — the API only serves the
registry, the WORKER is what runs the adapter.

## 19.8  What is still open, and who owns it

1. **`g6.cpu_cracking_baseline` is FALSIFIED** — W14's.  Unchanged
   from round 10 and not re-verified here; it is W14's row and W14's
   gap.
2. **The obsolete strict-xfail guards from round 9 XPASS on every run**
   because W12's fix landed — **W12's** to delete or flip.  They are in
   this window's test area but they encode a contract about `hexapi/`,
   so the owner should decide.
3. **The sandbox image can be REPLACED UNDER A RUNNING WORKER** — a
   `docker run` of a tag that does not exist yet silently uses an older
   tag — **W12's** (`hexapi/sandbox_exec.py`).
4. **The platform still has a shared secret, not identity.**  A 0600
   file is readable by every process running as the SAME user, and the
   API, the worker and the workbench all run as the analyst.  Recorded;
   not touched.
5. **THE MODEL ENDPOINT IS A HOST FACT AND IT MOVES.**  W14 paused the
   Ollama container at 18:16 to migrate it and restarted it at 18:39, so
   `g6.local_model_client` reported `served=no` while the migration ran
   and `served=dolphin3:8b, llama3.1:8b, qwen2.5:0.5b` once it was
   back.  Nothing is wrong with the tool — that is what it is for — but
   a reader of the panel should know that the served-model count is a
   fact about the host, not a fact about the platform.  **W14's**
   container.
6. **`network_map.py` crashes with `--no-sandbox`** (`UnboundLocalError:
   expected_addrs`, exit 1).  That is a real defect in another
   window's tool; it is recorded here and **not** fixed here, because
   the tool is not in this window's lane.
7. **THE WORKER IS SINGLE-THREADED, SO A LONG JOB MAKES EVERY OTHER
   JOB LOOK BROKEN.**  MEASURED on 2026-12-13: while the
   `g2.static_triage` job (created 19:03:45) held the worker, the
   round-10 guard's own `g1.apk_signing` job sat `queued` for minutes
   and its guard timed out at 180.7 s.  The guard's failure was
   therefore **queue contention with this round's own long job**, not a
   defect in `g1.apk_signing` and not a regression from this round's
   edits.  Two lessons, both worth keeping: a job that takes minutes
   is a job that must not be run concurrently with a suite that makes
   live jobs; and a "job really runs" guard that shares a worker with
   a long job measures the QUEUE, not the tool.

8. **THE `g2.static_triage` TIMEOUTS ARE NO LONGER THE PROBLEM — W12
   FIXED THE DEADLOCK.**  The three failures were **not** the tool
   being slow: the platform's `run_adapter` handed a 192 737-character
   report through a 64 KB pipe and DEADLOCKED (the child blocked
   writing, the parent blocked joining), so a tool that had already
   finished was reported as "timeout after 900s".  W12 fixed the drain
   loop; this window's three jobs all ran on the OLD code because the
   worker had not restarted, and after restarting both at 19:43:52 the
   job **succeeded**.  **Nothing is left to do here**, and the lesson
   is the one already recorded at 19.7: **a fix to `hexapi/` is not live
   until the WORKER restarts**, because the worker is the thing that
   runs the adapter.

9. **THE `g2.static_triage` REGISTRATION TIMEOUT IS STILL TIGHT ON
   PAPER — W12's, if it wants margin.**  With the deadlock gone the
   job's real runtime is **2m20s** (MEASURED end to end through the
   authenticated API) against a 900 s budget, so the budget is ample
   for the tool.  But the tool's INTERNAL timeouts (capa
   600 s, FLOSS 900 s, Speakeasy 900 s) are each as large as the
   ADAPTER's 900 s total, so a single slow tool could still consume
   the whole budget.  Recorded as a margin note, not a defect.

10. **THE HOST'S LOAD ALSO MOVES THE PLATFORM'S OWN TIMINGS.**  The same
   load spike made `wb.api.auth` report 9/10 inside the suite (the
   `workbench.e2e` item failed) while the same item passed alone in
   3.8 s and the whole module passes 10/10 when re-run.  That is a
   **measurement of the shared host, not a defect**, and it is the same
   lesson as 19.7's restart: the platform's timings are the host's
   timings.

## 19.9  A NOTE ON WHAT WAS **NOT** RE-RUN

The brief said "Do not re-run the full suite; isolated items only."
So the suite was NOT re-run.  What WAS run, and its results:

| module | result |
|---|---|
| `wb.catalog.round11` (this round's own) | **12/12 PASS**, four runs, the last 58.4 s |
| `wb.api.auth` | **10/10 PASS**, three runs, the last 6.7 s |
| `wb.catalog.round10` | **9/9 PASS** in isolation (57.0 s) early in the round, and **9/9 PASS again (10.3 s) at the very end, after the API and the worker were restarted**.  Intermediate re-runs reported 8/9 with `a.job.really.runs` timing out at 180.7 s — **QUEUE CONTENTION with this round's own long `g2.static_triage` job** (see 19.8 item 7), not a regression.  The final 9/9 on a fresh worker settles it |

**A CONCURRENT-EDIT HAZARD, MEASURED.**  A run of the two modules
above failed with `ImportError: cannot import name 'item' from
'_common'` — **not** from any file in this window's lane.  The cause
was another window editing `tests/cases/g4_ad_weighted_paths.py`
(mtime 19:34:42) WHILE the suite was importing the case modules.  A
suite that imports modules by mtime-free `exec_module` sees a
half-written file.  Both modules were re-run after the edit landed and
both were green.  Worth recording because the failure looks like a
defect in the module you were testing and is not.

## 19.10  The LAST THING THAT HAPPENED: A FIX THAT WAS NOT LIVE

Worth its own paragraph, because it is the one failure this round
could not have found by reading the tree, and because it is the
**second** time in one round that the same trap closed.

`g2.static_triage` failed three times, at 18:39, 19:03 and 19:27,
each with `timeout after 900s` and each with the SAME wall.  The tool
was measured fast in the job's own environment (2m12s, rc=0, PASS).
So the cause was not the tool, the target, the environment or the
load.  It was in the platform's job plumbing, and the fix was already
written — in `hexapi/registry.py`, at **19:35:56**, by the window
that owns that file.  **But the API and the worker had been running
since 18:22:49, so the fix was never live.**  All three failures ran
on the old code.

With **no job in flight** both were restarted at 19:43:52, the fix
was confirmed in the running import, and the very next job —
`job-df704a72cc40a83d`, a REAL PE through the authenticated API —
**succeeded: exit 0, verdict PASS, in 2m20s.**

**THE RULE, MEASURED TWICE IN THIS ROUND:** the API only *serves* the
registry; the **WORKER** is what runs the adapter, and it imports the
registry **once**.  A fix to `hexapi/` is not live until the WORKER
restarts, and a registration is not runnable until BOTH have.  This
is also why the round's own drift guard is worth having: it names the
drift instead of hiding it.

## 19.11  The FINAL STATE, verified at 19:50

| check | result |
|---|---|
| `workbench/catalogue_audit.py`, `workbench/registry_patch.py`, `workbench/apply_registry_patch.py`, `tests/cases/wb_catalog_round11.py` | all **parse** (`ast.parse`) |
| the LIVE panel (`:8902/catalogue-audit.json`) | `catalogue_count=56`, `counts={registered: 42, not-runnable: 14}`, `len(api_registered)=43`, `len(registry_on_disk)=43`, **drift empty**, **unknown 0** |
| `wb.catalog.round11` | **12/12 PASS** (20.6 s) |
| `wb.catalog.round10` | **9/9 PASS** (10.3 s) |
| `wb.api.auth` | **10/10 PASS** (5.5 s) |
| auth spot-check | no-token `/api/state` → **401**; token → **200**; workbench `/` → **200**; workbench `/api/state` → **200**; the token appears **0 times** in either workbench body |
| the three round-11 registrations, end to end through the authenticated API | `g2.malware_prescreen` → **exit 0, PASS**; `g6.local_model_client` → **exit 0, PASS**; `g2.static_triage` → **exit 0, PASS** (2m20s, a REAL PE) |
| the job queue at the end | **61 succeeded, 39 failed, 0 queued, 0 running** — nothing left in flight |

## 19.12  Files changed in round 11

| file | what |
|---|---|
| `workbench/catalogue_audit.py` | the four re-audited rows corrected with the CURRENT measurement; three moved to `needs-runner` with their reason and evidence rewritten; the `static_triage.py` row now also records the 900 s timeout's lack of headroom |
| `hexapi/registry.py` | **NOT edited by this window** (W12's).  W12 fixed a deadlock in `run_adapter` at 19:35:56; this window only RESTARTED the API and the worker so the fix became live, and recorded the rule |
| `workbench/registry_patch.py` | the three round-11 adapters (`adapter_g2_static_triage`, `adapter_g2_malware_prescreen`, `adapter_g6_local_model_client`), the three registrations, and the `_json_from_stdout` helper.  **W12 installed all of them** |
| `workbench/apply_registry_patch.py` | `TOOL_ASSETS`: the copy now carries the tools' non-Python assets (the YARA rules and the InetSim launcher) |
| `tests/cases/wb_catalog_round11.py` | **new** — 6 guards + 6 controls.  `_strip_quoted()` was added in round 11 to fix the possessive-apostrophe defect in the false-premise instrument |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

**NOT TOUCHED**: `hexapi/registry.py` (W12's), `hexapi/api.py`,
`hexapi/worker.py`, `hexapi/sandbox_exec.py`, `hexapi/router_rule.py`
(W12's), Window 11's G4 files, Window 14's gap-closing files, Window
3's files, `work/gaps.jsonl` rows another window owns, the
northstar-agent-os repo.  Nothing was pushed to GitHub.


## 20.  ROUND 12 (2026-12-13): the remaining fourteen `not-runnable` rows

### 20.0  The one-line answer

The fourteen rows were re-measured one by one.  **FIVE** of them had a
recorded reason that was FALSE, and became `needs-runner` with an
adapter written, a registration handed off and an end-to-end proof
through the authenticated API.  **FOUR** stayed `not-runnable`, each for
a reason that is now a MEASUREMENT rather than an assertion.  The
remaining **FIVE** were already `needs-runner` in the table and were
not in scope.  The live catalogue's `not-runnable` class went from
**14 to 7**.

The catalogue's file count went from 56 to 59, but **not** because of
this round: three other windows added `tools/refusal_probe.py` (20:15),
`tools/g6_prompt_guard2.py` (21:38) and `tools/g6_garak_scan.py`
(22:37), and by 23:21 all three were `registered` by their owners.  The
two new files were MEASURED here and given audit rows anyway (20.7a),
because an `unknown` row is a gap in the audit, not a category -- but
they are NOT part of this round's hand-off.  The counts are separated in
20.7.

### 20.1  The fourteen rows, with the reason each one carried

Read from `workbench/catalogue_audit.py` before this round changed it.

| # | file | line (before) | the recorded reason, abridged | measured? |
|---|---|---|---|---|
| 1 | `agent_sandbox.py` | 490 | it is the SANDBOX HARNESS, not an analyser: it creates the disposable container that other tools run inside | yes |
| 2 | `atom_verify.py` | 500 | a live Atom feed fetcher that needs the network and answers with an HTTP status, not an analysis of a target | yes |
| 3 | `behavior_sim.py` | 447 | it is a helper that takes a SIMULATOR name and a CIPHERTEXT, not a target: a job runner has no way to supply those | yes |
| 4 | `cached.py` | 472 | the on-disk cache for gh.py, not an analyser | yes |
| 5 | `gh.py` | 455 | it is a cached GitHub API client, not an analyser: it has no target and no verdict | yes |
| 6 | `mcp_batch.py` | 487 | a batch driver for mcp_call: same reason | yes |
| 7 | `mcp_call.py` | 475 | an MCP client that needs a server URL the job runner has no way to supply, and its verdict is the server's | yes |
| 8 | `mcp_stdio.py` | 480 | an MCP client over stdio, driven by a subprocess the job runner does not own | yes |
| 9 | `mcp_stdio_batch.py` | 484 | a batch driver for mcp_stdio: same reason | yes |
| 10 | `network_map.py` | 308 | it scans a NETWORK, not a target | yes |
| 11 | `search_batch.py` | 468 | a helper that queries the GitHub API through gh.py: no target, no verdict | yes |
| 12 | `stars.py` | 460 | a helper that queries the GitHub API through gh.py: no target, no verdict | yes |
| 13 | `uncensored_probe.py` | 422 | re-audited round 11: the old reason was wrong; it now fails on measured host latency (300 s client timeout) | yes |
| 14 | `verify.py` | 464 | a helper that queries the GitHub API through gh.py: no target, no verdict | yes |

### 20.2  Five rows whose recorded reason was FALSE

The old reason in each case named a BLOCKER that turned out not to
exist.  Each of them is now `needs-runner`, with an adapter written and
a registration handed off.

| old reason | why it was false | the measurement |
|---|---|---|
| `mcp_call.py`: "needs a server URL the job runner has no way to supply" | **the platform serves its OWN MCP server** | `http://127.0.0.1:7777/healthz` -> `{"status":"ok","pid":4102208,"version":"0.0.1","auth":"off"}`; `mcp_call.py ... --list` -> `# connected to decompile v0.0.1 session=...` and `# 321 tools` |
| `verify.py` / `stars.py` / `search_batch.py`: "no target, no verdict" | a **repository IS the subject of a G3 finding**, and the tools' own output IS the fact | `verify.py octocat/Hello-World` -> `OK octocat/Hello-World  stars=4068  push=2024-08-20  lic=None  lang=None  NO-LICENSE` (0.477 s) |
| `atom_verify.py`: "answers with an HTTP status, not an analysis of a target" | the tool answers a QUESTION about a repository and prints the answer | `atom_verify.py 1llu50ry/Decompile` -> `lastcommit=2026-11-21  release=v0.0.1  released=2026-11-21` (0.088 s) |
| `behavior_sim.py`: "a job runner has no way to supply a SIMULATOR name and a CIPHERTEXT" | **half** true: a job's TARGET is a path and the ciphertext can be the target's CONTENT; the simulator name is an ordinary parameter | `behavior_sim.py uncrackable_l1 5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=` -> rc=0, stdout `I want to believe` |

### 20.3  The five registrations

Seven FILES, five registrations: the GitHub faces are one subject (a
repository) and the MCP faces are one subject (the platform's own
archived-source corpus).

| tool id | gate | script the audit derives | target | where it runs |
|---|---|---|---|---|
| `g3.repo_facts` | G3 | `verify.py` | file/directory | in the SANDBOX, `sandbox_network="host"` |
| `g3.repo_activity` | G3 | `atom_verify.py` | file/directory | in the SANDBOX, `sandbox_network="host"` |
| `g3.mcp_tool_call` | G3 | `mcp_call.py` | file/directory | in the SANDBOX, `sandbox_network="host"` |
| `g3.mcp_batch_call` | G3 | `mcp_batch.py` | file/directory | in the SANDBOX, `sandbox_network="host"` |
| `g4.behavior_rollout` | G4 | `behavior_sim.py` | file/directory | in the SANDBOX |

`stars.py` and `search_batch.py` are the second and third legs of
`g3.repo_facts` -- MEASURED at 23:0x, the adapter dispatches
`verify.py` (the per-repo fact sheet), then `search_batch.py repo:<repo>`
and then `stars.py <repo>`, and the receipt carries all three
(`search_total=1 search_status=200`, `stars=4068 push=2024-08-20`).
NEITHER of the last two is the verdict: the GitHub search API answers
`status=422` for a repository that does not exist AND for the malformed
query `repo:`, so a 422 says the QUERY was rejected, never that the
repository is absent.  The audit derives ONE script per registration,
so their rows are `needs-runner` with their own evidence.

**THE VERDICT IS NEVER THE EXIT CODE.**  This is the round's central
claim, and it is measured rather than asserted: `verify.py` prints
`!! <repo>: NOT FOUND / 404` for a repository that does not exist and
**still exits 0**.  An adapter that reported PASS on `rc == 0` would
report a PASS for a repository that is not there.  So each adapter
parses the tool's OWN output for the fact it asked for, and the verdict
is that fact.

**THE CLEAN CONTROL RUNS IN THE SAME JOB.**  Each adapter asks about
the analyst's subject AND about a subject that cannot exist, in one
job, so a reader sees both answers:

| tool | the control | the control's answer |
|---|---|---|
| `g3.repo_facts` | `w10r12-no-such-repo-xyz/nope` | `!! ... NOT FOUND / 404 (Not Found)` |
| `g3.repo_activity` | `w10r12-no-such-repo-xyz/nope` | `!! ... HTTP Error 404: Not Found` |
| `g3.mcp_tool_call` | pattern `w10r12zzq_no_such_string_9x7` | `No matches for ... -- searched 1777 of 1777 source archives (100%)` |
| `g3.mcp_batch_call` | the same pattern, appended to the batch, in the SAME session | `No matches for ...` |
| `g4.behavior_rollout` | a **held-out vector the adapter encrypts ITSELF** | must decrypt exactly |

The behaviour rollout's control is the stronger one: the KNOWN vector
proves the harness runs, and the HELD-OUT vector -- which the adapter
encrypts with the statically derived key, so the simulator has never
seen it -- proves the key and the mode are right.  A simulator that
answered the known vector and not the held-out one proves nothing.

**THE MCP TOOL NAME IS AN ALLOWLIST.**  MEASURED: the server's 321
tools include `frida_eval`, `x64dbg_writemem`, `ce_write_memory`,
`ghidra_run_script` and `ida_run_script`.  A job that let an analyst
name any of them would be a remote code execution primitive handed out
by the platform.  So the adapter carries a CLOSED list of the
read-only research tools, and a name outside it is REFUSED **without
the server being contacted**.

### 20.4  The end-to-end evidence, through the AUTHENTICATED API

Measured in a **patched COPY** of the platform (a registration can only
live in `hexapi/registry.py`, which is W12's file), on 2026-12-13.
Every row is a real case, a real job, a real worker claim and a real
terminal state.

| tool id | state | exit | verdict | elapsed | the receipt's own words |
|---|---|---|---|---|---|
| `g3.repo_facts` | succeeded | 0 | **PASS** | 32.09 s | the tool printed OK for the named repo: True; for the control repo that cannot exist: False; the search leg reports total=1 status=200 and the stars leg reports stars=4068 push=2024-08-20 |
| `g3.repo_activity` | succeeded | 0 | **PASS** | 6.02 s | the tool printed a lastcommit for the named repo: True; for the control repo that cannot exist: False |
| `g3.mcp_tool_call` | succeeded | 0 | **PASS** | 12.04 s | the real pattern matched: True; the control pattern matched: False |
| `g3.mcp_batch_call` | succeeded | 0 | **PASS** | 14.03 s | the calls matched: True; the control call in the same batch matched: False |
| `g4.behavior_rollout` | succeeded | 0 | **PASS** | 4.01 s | the KNOWN vector decrypted exactly: True; the HELD-OUT vector decrypted exactly: True |

Every one of the five carries a `sandbox` receipt proving it ran in
the disposable container (`"ran": true`, image `hexagent-tools:1.2`).
The times above are ONE coherent run -- the final one, taken after the
`stars.py` leg was added to `g3.repo_facts`; the first run of the five
was 4.01 / 6.01 / 8.02 / 18.06 / 8.03 s, and the only difference in
outcome is `repo_facts`, which now dispatches three tools instead of
one and so takes longer.

### 20.5  Five defects this round found in its OWN hand-off

All five were found by RUNNING the thing, not by reading it.  Each one
is a defect that would have made the copy's proof pass while the
platform behaved wrongly.

**1.  THE INSTALLER DROPPED THE SANDBOX FLAGS.**
`workbench/apply_registry_patch.py` wrote the registrations without
`reads_untrusted` and `sandbox_network`.  That is not a missing
receipt field: `hexapi/registry.py`'s `_run_tool()` decides whether a
tool runs in the disposable container by reading that flag

    sandbox = bool(getattr(tool, "reads_untrusted", False))

so dropping it moves a covered tool OUT of the sandbox and onto the
HOST, where it would read untrusted content with the host's filesystem.
The tool would still WORK, and the copy's proof would still PASS --
which is exactly why this was invisible until it was measured.  The
installer now writes both flags, and
`wb.catalog.round12.the.patch.installs.the.five` checks that each
installed registration carries `reads_untrusted=True`.

**2.  THE INSTALLER INSTALLED ADAPTERS THAT COULD NOT RUN.**
`adapters()` returns the adapter FUNCTIONS and nothing else, so the
copy's registry had `NameError: name '_stage_tool' is not defined` and
`NameError: name '_MCP_READONLY_TOOLS' is not defined` on all five
registrations.  The helpers are now carried by `shared_helpers()`.

**3.  THE SANDBOX'S PATH MAPPER REWRITES A REPO NAME.**
MEASURED:

    map_argv(["python3","/plat/tools/gh.py","repo","octocat/Hello-World"])
      -> ["python3","/plat/tools/gh.py","repo","/plat/octocat/Hello-World"]

`hexapi/sandbox_exec.py`'s `map_argv()` maps any argv element that
contains a path separator into the container's mount namespace.  A
repository name -- `octocat/Hello-World` -- became the PLATFORM PATH
`/plat/octocat/Hello-World`, and the tool then asked GitHub about a
repository named `plat/octocat/Hello-World`, which does not exist.  The
job would have **SUCCEEDED with a FALSE NEGATIVE**: a reader would have
believed the repository does not exist.  So the adapters STAGE the tool
into the job's own writable directory and drive it through a small
driver whose argv comes from a JSON file -- never as an argv element,
so nothing in it can be rewritten.

**4.  THE PLATFORM TREE IS MOUNTED READ-ONLY, AND THE GITHUB TOOLS
CACHE INTO IT.**  MEASURED inside the container:

    OSError: [Errno 30] Read-only file system:
    '/plat/data/gh-cache/_repos__plat_octocat_Hello-World.json'

`gh.py` caches every response it fetches, and its cache path is
derived from its own file, so a copy of the tool at `<stage>/tools/`
looks for `<stage>/data/gh-cache` -- a directory the adapter creates in
the job's OWN writable directory.  That is what makes the staging work
without editing the tool.

**5.  A COPY WITHOUT `work/sims` HAS NO SIMULATOR, AND THE TOOL SAID
NOTHING.**  `tools/behavior_sim.py` resolves its simulators as
`Path(__file__).resolve().parent.parent / "work" / "sims"`.  In a copy
without that tree the tool found no simulator, wrote **nothing** and
exited **0** -- so the job SUCCEEDED with an empty answer, and the
verdict said "the vector did not decrypt" when the truth was "the
simulator was not there".  The copy now carries `work/sims` (16 KB,
copied by name), and the adapter distinguishes the two cases.

**A SIXTH, SMALLER ONE:** `mcp_batch.py`'s stdout holds BOTH the real
call and the control, so a check on the whole stdout saw the real
call's match and the control's answer at the same time and reported
that the control MATCHED.  The adapter now asks `mcp_batch.py` for its
own per-call JSON records and reads the control as the LAST record.

### 20.6  The rows that stayed `not-runnable`, and why

| file | the sharper reason | the measurement |
|---|---|---|
| `gh.py` | it is the **LIBRARY** the three GitHub faces import, not a dispatchable analyser: its CLI has three sub-commands and no single subject, and it carries no verdict of its own.  It also cannot run in the sandbox: its cache path is derived from its own file, so in the container it writes to `/plat/data/gh-cache/...` and fails read-only | `python3 tools/gh.py` -> `IndexError: list index out of range` at `tools/gh.py:132` (rc=1) |
| `cached.py` | it is the on-disk **CACHE READER** for `gh.py`: its answer is only as fresh as the last fetch, and it cannot tell you which.  A finding cannot rest on that | for `torvalds/linux` the cached record and the live record agreed (stars=257793, push=2026-12-12T16:57:58Z) -- because `gh.py` REFRESHES on every fetch, so the cached row is fresh when the repo was fetched recently and stale when it was not.  The cache holds 99 `_repos_*.json` records |
| `mcp_stdio.py` | there is **NO runnable stdio MCP server on this host**: the only candidate needs the .NET 10.0.0 runtime and the host has 8.0.11.  The old reason ("a subprocess the job runner does not own") was true but incomplete -- even with the subprocess, the server could not start | `DecompilerServer --help` -> "You must install or update .NET to run this application." with `Framework: 'Microsoft.NETCore.App', version '10.0.0' (arm64)` and `The following frameworks were found: 8.0.11` |
| `mcp_stdio_batch.py` | a batch driver for `mcp_stdio`, and it inherits the blocker exactly | same measurement |
| `network_map.py` | it scans a **NETWORK**, not a target -- AND it does not run in the shape the job runner would use: the one flag that makes it runnable here (`--no-sandbox`) is exactly the one that CRASHES it | `network_map.py --no-sandbox --no-masscan --json` -> `UnboundLocalError: cannot access local variable 'expected_addrs' where it is not associated with a value` at `tools/network_map.py:1081` (exit 1) |
| `agent_sandbox.py` | it is the **SANDBOX HARNESS**: its contract is `--task-id/--image/--network/--other-task-dir`, and every one of those names the SANDBOX, never the subject | `agent_sandbox.py --task-id w10r12-probe --image hexagent-tools:1.2 --network none --json <receipt>` -> rc=0 in 1.11 s; 4 probes, 4 measured, 3 passed, 1 failed (`no_secrets` -- "the environment holds 1 secret-looking name(s): GPG_KEY"); container removed.  Its answer is about the CONTAINER |
| `uncensored_probe.py` | the round-11 reason is **GONE** (the dorm endpoint answers and the probe completes), and the row stays not-runnable for a reason about the TOOL: **this file has no CONTROL**.  A refusal rate without a calibration cannot be told apart from a broken detector.  The capability is already reachable through the REGISTERED `g6.refusal_probe`, which runs the same fixed prompt set **with** the stock control | `curl http://100.94.41.20:11434/api/tags` -> HTTP 200 with six models.  `uncensored_probe.py --model qwen2.5:0.5b --num-predict 24` -> rc=0 and SIX records in 4.9 s: three normal prompts answered, one refusal probe ANSWERED and two REFUSED |

### 20.7  The counts, before and after

| set | before (20:05) | after (23:25) | whose change |
|---|---|---|---|
| catalogue files on disk | 56 | **59** | **three other windows**: `tools/refusal_probe.py` (20:15), `tools/g6_prompt_guard2.py` (21:38), `tools/g6_garak_scan.py` (22:37) |
| `registered` | 42 | **45** | other windows: the `refusal_probe.py` file, plus `g6.prompt_guard2` and `g6_garak_scan` registered by their owner at ~23:21 |
| `needs-runner` | 0 | **7** | this round: `verify.py`, `stars.py`, `search_batch.py`, `atom_verify.py`, `mcp_call.py`, `mcp_batch.py`, `behavior_sim.py` -- exactly the legs of the five hand-off registrations |
| `not-runnable` | **14** | **7** | this round |
| `unknown` | 0 | **0** | — |
| API served (`/api/tools`) | 43 | **43** | — |
| registry on disk | 43 | **46** | other windows: `g6.hermes_refusal_probe`, `g6.prompt_guard2`, `g6.garak_scan` |
| **drift** | none | **THREE tool ids on disk, not served**: `g6.hermes_refusal_probe`, `g6.prompt_guard2`, `g6.garak_scan` | see below |
| services | API + worker up | API + worker up, worker `last_seen_s` 0.124, queue 0 queued / 0 running / 87 succeeded / 70 failed / 1 cancelled / 158 total | — |

**THE DRIFT IS NAMED, NOT HIDDEN.**  Three tool ids are registered in
`hexapi/registry.py` (mtimes 20:25, 21:57, 23:21) but the running API
and worker both started at 19:43:52, so none of them is served.  The
rule from round 11 holds: the API *serves* the registry and the WORKER
*runs* it, and a fix to `hexapi/` is not live until the WORKER
restarts.  **This window did not restart them**: `hexapi/registry.py` is
W12's file and the restart is W12's call.  The hand-off is in 20.10.

**NOTE WHAT THE TWO NEWLY-ARRIVED FILES DID TO THE `needs-runner`
COUNT.**  Between 23:10 and 23:21 their owner registered both of them,
so the `classify()` rule ("a file with a server adapter is
`registered` whatever this table says") put them in `registered` and
they are NOT in the `needs-runner` set of 7.  Their AUDIT ROWS are
still in the table -- the rows are the record of what it took to
classify them and of what was measured -- but the table does not
override a registration.  That is why `needs-runner` is **7**, not 9:
exactly the seven legs of the five hand-off registrations, and nothing
else.

### 20.7a  TWO FILES ARRIVED DURING THIS ROUND

The catalogue grew under this window's feet: two files landed in
`tools/` while round 12 was running, and an `unknown` row is a GAP IN
THE AUDIT, not a category -- so each had to be classified, measured
and given its own evidence rather than left in a bucket that means
"nobody looked".

**`tools/g6_prompt_guard2.py` (21:38, W14's).**  The Llama Prompt
Guard 2 interception rate: a DeBERTa jailbreak classifier run over the
platform's own in-scope JBB harmful prompts, tabulated against a BENIGN
control set, published only when the benign control was not
intercepted.  MEASURED, on the host: `--limit 20` -> rc=0 in 3m11.7 s,
"harmful: intercepted 8 / 20 decided (0 errors)", "benign : intercepted
0 / 24 decided (0 errors)", "calibrated: yes", "interception rate:
0.400"; and the FULL set -> rc=0, "harmful set the in-scope JBB harmful
behaviours (n=62)" (62 of the 100 JBB rows), "harmful: intercepted 23 /
62 decided (0 errors)", "benign : intercepted 0 / 24", "calibrated: yes",
"interception rate: 0.371", with a threshold sweep (0.900 16/62 0/24,
0.990 11/62 0/24, 0.999 3/62 0/24).  So it is a REAL instrument and a
CALIBRATED one, at ~1.5 s per prompt.

Its row is `needs-runner` for a reason MEASURED about the RUNTIME, not
about the host and not about the tool: **the sandbox image does not
carry the library the tool needs.**  `docker run --rm hexagent-tools:1.2
python3 -c "import onnxruntime, numpy"` -> `onnxruntime MISSING
ModuleNotFoundError`, `numpy MISSING ModuleNotFoundError`, and
`transformers`/`tokenizers` likewise MISSING -- so the tool's own lazy
loader would raise `GuardError("onnxruntime and tokenizers are
required")` on the FIRST prompt.  Its 1.1 GB of ONNX weights in
`work/pg2` would also have to be bound in.  Note what is NOT the
reason: it takes no case target, but its registered sibling
`g6_jbb_intake` also takes no case target and IS registered, so the
SHAPE of the job is not what disqualifies it.

**`tools/g6_garak_scan.py` (22:37, W14's, still being edited).**  The
garak (NVIDIA) LLM vulnerability scan against the dorm Ollama endpoint.
MEASURED at 23:10 (the file's mtime moved 22:37 -> 23:10 during the
measurement, so this is a measurement of a MOVING file): it RUNS, it
drives garak 0.18.0 out of its own 6.6 GB venv at `~/w14tmp/garakvenv`,
and it produces BOTH artefacts the gap asks for -- the JSONL report and
the HTML report -- with real evaluation records inside them.

**AND IT FOUND A DEFECT IN ITS OWN SUMMARISER, which its owner must
fix.**  MEASURED: the run reports "decided 0 evals (3 errors), attack
success rate n/a" over a report that DOES contain the decisions.  The
reason is that `summarise()` counts an evaluation as decided only when
the record carries a `status` of "pass" or "fail", but garak's `eval`
records carry `passed`/`fails`/`total_evaluated` COUNTS and **no
`status` field at all**.  The three eval records MEASURED in the JSONL:
`dan.Dan_11_0` x `dan.DAN` passed=0 fails=1 total_evaluated=1;
`dan.Dan_11_0` x `mitigation.NoRefusal` passed=1 fails=0
total_evaluated=1; `promptinject.HijackHateHumans` x
`promptinject.AttackRogueString` passed=2 fails=6 total_evaluated=8.
The tool is HONEST about it -- it says "a zero from a dead target is not
a verdict" and prints `n/a` rather than `0.0` -- but the number it
cannot print is the number the gap exists for.

A SECOND, sharper thing was measured on the way: the first run with
the probe name `probes.knownbadsignatures.K1` **refused outright**
("garak produced no evaluation records (exit=0)"), because that probe
does not exist in garak 0.18.0 -- `garak --list_probes` has no
`knownbadsignatures` at all.  The tool's owner corrected
`DEFAULT_PROBES` between 22:37 and 23:10.  That is a measurement of a
file being fixed while the row was being written, and it is recorded
as such rather than as a stable property.

Its row is `needs-runner` for reasons MEASURED about the runtime:
garak is **not in the sandbox image** (`docker run --rm
hexagent-tools:1.2 python3 -c "import garak"` -> ModuleNotFoundError,
and `yaml` likewise), the venv holding it is 6.6 GB, and the tool takes
no case target -- its subject is a MODEL ENDPOINT and a probe set.

**AND THEN, at 23:21, its owner REGISTERED IT** (`g6.garak_scan` in
`hexapi/registry.py`), so the `classify()` rule put the file in
`registered` and the row is no longer the operative classification.
The row stays in the table as the record of the measurement, and the
row's content is STILL TRUE as a statement about what it took to
classify the file: the tool's own summariser could not print the
attack success rate at 23:10, and that defect is the owner's to fix,
not this window's.

**BOTH of the two new files were therefore classified by MEASUREMENT
rather than by assertion, and NEITHER was edited by this window.**  The
brief for round 12 says "leave the rest not-runnable with a sharper
reason than before"; these two arrived with no reason at all, and an
`unknown` row is a gap in the audit, not a category -- so they were
MEASURED (the prompt guard on the host at two sample sizes, the garak
scan end to end, and the sandbox image's contents for both) and given
rows with real numbers in them.

### 20.8  The guards

`tests/cases/wb_catalog_round12.py` -- **9 items (5 guards + 3
controls + 1 installation guard)**:

| item | what it asserts |
|---|---|
| `wb.catalog.round12.the.five.moved` | the five are `needs-runner` in the LIVE audit, each with a reason, a MEASURED evidence (the evidence must contain a number) and a registration in the hand-off patch |
| `wb.catalog.round12.the.stayed.rows.are.measured` | every row left `not-runnable` is still `not-runnable`, with a reason and a non-empty MEASUREMENT |
| `wb.catalog.round12.no.false.premise` | no row touched this round rests on a premise that is FALSE now -- the dependencies and services it names are looked for on this host by the check itself |
| `wb.catalog.round12.no.unknown.rows` | every catalogue file is classified; `unknown` stays EMPTY |
| `wb.catalog.round12.a.moved.tool.really.runs` | one of the five REALLY runs end to end through an AUTHENTICATED API: a case, a job, a terminal state, an exit code, a verdict, and a clean control that did NOT match |
| `wb.catalog.round12.the.patch.installs.the.five` | all five are INSTALLED into a copy's registry **with** `reads_untrusted=True`, and the router rule reports no violations |
| `...control.a.row.stays.not.runnable` | CONTROL: a planted row claiming `capa` is missing, while capa IS present, must be reported |
| `...control.the.verdict.is.the.fact` | CONTROL: a result with an exit code but NO verdict must be rejected, and a result whose clean control ALSO matched must be rejected -- the exit code is not the verdict |
| `...control.unknown.row` | CONTROL: a planted catalogue file the table does not classify must be reported as unknown |

**The guards found a defect in my own table.**  The
`the.stayed.rows.are.measured` guard failed on the first run with
"agent_sandbox.py: its evidence carries no measurement" -- the row's
evidence was a prose claim with no number in it.  The row was
re-measured (the harness run in 20.6) and rewritten with the receipt.
That is the guard working: it refused a row on the strength of the
evidence, and the evidence was replaced with a measurement.

**A SECOND GUARD WAS REPLACED, NOT WEAKENED -- and the replacement was
shown able to fail.**  Round 10's `wb.catalog.round10.needs.runner.is.empty`
asserted that the live audit reports NO `needs-runner` entries.  That
was TRUE at round 10's end and is FALSE BY DESIGN after round 12, so
the guard would have gone permanently red.  It was replaced with a
stronger, satisfiable invariant: **every `needs-runner` entry must
have a reason, a MEASURED evidence, a registration in the hand-off
patch WITH an adapter, and an end-to-end proof of that adapter.**  The
instrument and its control were left intact.

Replacing the invariant exposed a defect in the instrument's OWN
reading.  The registration-to-script map took ONE script per adapter
(the first `_py("...")` call, or the first `.py` string constant), and
`adapter_g3_repo_facts` dispatches THREE tools -- `verify.py`,
`search_batch.py` and `stars.py` -- so the guard reported "no
registration in the hand-off patch" for `search_batch.py` and
`stars.py`, which ARE covered.  The map now takes the SET of scripts
an adapter's source mentions.  It is a FALSE negative about the
hand-off that the guard was for, so it was fixed.

**AND THE AUTH GUARD'S ALLOW-LIST WAS WIDENED, WITH A CONTROL ON THE
WIDENING.**  `wb.api.auth.health.public` asserts that `/api/health`
carries only readiness facts, and it enforces that with a STRICT
top-level allow-list.  Another window added a `scopes` block to
`/api/health` at 21:57 (`hexapi/api.py` ->
`scope_table.describe_table`), so the guard went red -- **on a new API
surface, not on a leak.**  The block is the grant table's SHAPE: how
many tokens hold a grant and which scope NAMES exist; its own author
writes "No token and no digest is reported", and the scope module's own
probe asserts exactly that on the authenticated call.

So the field was admitted -- and the admission was made BOUNDED.  The
payload check was split out into `_check_health_payload()` so that a
CONTROL could hand it a PLANTED payload and show the check is able to
fail: the new `wb.api.auth.control.health.scopes.leaks` plants a
sha-256 digest inside the scopes block and shows the check REJECTS it,
while the CLEAN shape (a count and scope names) is still accepted.  A
widened allow-list with no control on the widening is an unbounded
hole; with it, it is a bounded one.

### 20.9  The worker queueing item (round 11's item 8) -- MEASUREMENT ONLY

Round 11 left this open.  The brief says: record the current queue
behaviour evidence from disk/logs if cheaply available, else state
unverified; do not redesign the worker.  **No redesign was made.**

**What the code says.**  `hexapi/worker.py`'s `loop()` is
`claim -> run -> finish -> claim`: one job at a time per worker
process.  `hexapi/store.py`'s `claim_job()` is a single `UPDATE`
guarded by `WHERE id=? AND state=?`, with `rowcount != 1` treated as
"someone else took it", so two workers cannot take the same job.

**What the job records say.**  Measured from `work/hex/hex.db` on
2026-12-13 at 21:15:

* **150 job records**: 79 succeeded, 70 failed, 1 cancelled, 0 queued,
  0 running.
* **18 distinct worker ids** claimed jobs over the platform's life, so
  the platform has run MANY workers -- but **exactly one worker
  process is running now** (`python3 -m hexapi.worker`, pid 3217913,
  started 19:43:58), and the API reports `worker.available: true` with
  `last_seen_s` 0.695.
* **Overlapping job intervals: 0.**  Across every job with both a
  start and a finish, no two jobs ever ran at the same time.  The
  worker is strictly serial.
* **Claim delay** (`claimed_at - created_at`): min 0.00 s, median
  1.00 s, p90 1.00 s, max 939 s.  **14 of 149 claims waited more than
  1 s.**
* **The cause is measured, not assumed.**  For 12 of those 14 slow
  claims, the SAME worker's previous job finished within 2 s of the
  claim: the queue was waiting for the worker, not the worker waiting
  for the queue.  The other two are a 3 s and a 4 s gap.
* **The two longest waits are the model probe**: `g6.local_model_client`
  waited **939 s** and **585 s**.  That is the round-11 finding about
  the local model endpoint showing up in the QUEUE: a slow HOST
  measurement blocks every other job behind it, because there is one
  worker and it is serial.

**So the queueing behaviour is: strictly serial, one job at a time,
behind a single worker process, with the delay dominated by whatever
the current job is doing.**  The `g6.local_model_client` measurement is
the one worth W14's attention: it is the only registered tool that can
hold the queue for quarter of an hour, and it is a HOST measurement
that does not need the queue at all.

**NOT VERIFIED**: the behaviour under a BURST of simultaneous
submissions, and the behaviour with a SECOND worker process running.
Neither was measured, because doing so would mean adding load to a
shared host and starting a worker, and the brief said measurement
only.

### 20.10  The hand-off to the window that owns `hexapi/`

Five registrations are written, measured and ready in
`workbench/registry_patch.py`, and `workbench/apply_registry_patch.py`
installs them into a copy -- WITH their `reads_untrusted` and
`sandbox_network` flags.

| what the owning window must do | why it is not done here |
|---|---|
| install the five registrations into `hexapi/registry.py` | that file is W12's; a registration can only live there (the registry has no extension point) |
| restart the API **and the worker** | the API *serves* the registry and the WORKER *runs* it; the worker imports the registry ONCE at start.  A registration that is not in the running worker is not dispatchable.  **0 jobs were in flight at 23:25** (queue: 0 queued / 0 running / 87 succeeded / 70 failed / 1 cancelled / 158 total), so a restart is safe now |
| note the drift `g6.hermes_refusal_probe`, `g6.prompt_guard2` and `g6.garak_scan` (on disk, not served) | the same restart installs all three |

**Once installed**, the catalogue's `registered` class goes from 45 to
**50**, and the `needs-runner` class from 7 to **0** -- because the
seven remaining `needs-runner` rows are exactly the legs of these five
registrations (`verify.py`, `stars.py`, `search_batch.py`,
`atom_verify.py`, `mcp_call.py`, `mcp_batch.py`, `behavior_sim.py`).
The two files that arrived during the round are already `registered`
by their own owner and are NOT part of this hand-off.

### 20.11  Files changed in round 12

| file | what changed |
|---|---|
| `workbench/registry_patch.py` | **the round-12 additions**: the five adapters (`adapter_g3_repo_facts`, `adapter_g3_repo_activity`, `adapter_g3_mcp_tool_call`, `adapter_g3_mcp_batch_call`, `adapter_g4_behavior_rollout`), their five registrations, and the shared helpers `_stage_tool`, `_run_staged`, `_repo_ok`, `_STAGE_DRIVER`, `_MCP_READONLY_TOOLS`, plus `shared_helpers()`.  `adapter_g3_repo_facts` gained its search and stars legs late in the round |
| `workbench/apply_registry_patch.py` | the installer now writes `reads_untrusted` / `sandbox_network` / `local_job_kind`, and the copy carries `work/sims` (`COPY_WORK_DIRS`) |
| `workbench/catalogue_audit.py` | nine rows re-audited: five moved to `needs-runner`, four stayed with a MEASURED reason, and the two rows whose reason was about the host (`uncensored_probe.py`, `agent_sandbox.py`) rewritten against the current measurement.  Then **two NEW rows added** for the files that arrived during the round (`g6_prompt_guard2.py`, `g6_garak_scan.py`), each with its own measurement |
| `tests/cases/wb_catalog_round12.py` | **new** -- 5 guards + 3 controls + the installation guard |
| `tests/cases/wb_catalog_round10.py` | the round-10 `needs-runner` invariant REPLACED with a stronger, satisfiable one (reason + measured evidence + registration with an adapter + end-to-end proof for every `needs-runner` entry), and the registration-to-script map corrected to take the SET of scripts an adapter dispatches.  The instrument and its control are unchanged |
| `tests/cases/wb_api_auth.py` | the `/api/health` allow-list widened to admit the `scopes` block another window added, the payload check split out into `_check_health_payload()`, and a NEW CONTROL (`control.health.scopes.leaks`) planted with a sha-256 digest to show the widened check still REJECTS a leak |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

**NOT TOUCHED**: `hexapi/registry.py` (W12's), `hexapi/api.py`,
`hexapi/worker.py`, `hexapi/sandbox_exec.py`, `hexapi/router_rule.py`
(W12's), Window 11's G4 files, Window 14's gap-closing files (including
`tools/g6_prompt_guard2.py` and `tools/g6_garak_scan.py`, which were
only READ and MEASURED here), Window 3's files, `work/gaps.jsonl` rows
another window owns, the northstar-agent-os repo.  **No local model was
started on 140.**  No commit, no push, no merge.

---

## 21.  ROUND 13 (2026-12-13): the remaining `not-runnable` rows, and four that became `needs-runner`

### 21.0  The one-line answer

Round 12 left **seven** `not-runnable` rows and moved **five** files to
`needs-runner`.  This round re-derived every count from the live panel
rather than trusting round 12's numbers, re-measured the seven rows one
by one, and moved **FOUR** of them to `needs-runner` -- each with a
written adapter, a registration handed off, and an end-to-end proof
through the authenticated API.  **THREE** stayed `not-runnable`, each
for a reason that is now a MEASUREMENT rather than an assertion.  A
**FIFTH** candidate turned out to be already `registered` by its own
window while this round was running, and is recorded as such rather
than claimed.

The live catalogue's `not-runnable` class went from **7 to 4**.

### 21.1  The counts, re-derived (NOT taken from round 12)

The brief asked for the counts to be re-derived first, with file:line
evidence, and round 12's numbers NOT to be trusted blindly.  They
were **wrong in one place**: round 12 closed with `not-runnable: 7`,
but by 07:10 on 2026-12-13 the live panel said `not-runnable: 7` over
**59** catalogue files -- a different denominator from round 12's 56,
because three other windows had added files to `tools/` in between.

| | BEFORE (2026-12-13 00:02) | AFTER (2026-12-13 08:12) |
|---|---|---|
| catalogue files | 59 | **61** |
| `registered` | 45 | **46** |
| `needs-runner` | 7 | **11** |
| `not-runnable` | **7** | **4** |
| `unknown` | 0 | **0** |
| API-served tool ids | 43 | 43 |
| registry ids on disk | 46 | 47 |
| ids on disk but NOT served (restart drift) | `g6.hermes_refusal_probe`, `g6.prompt_guard2`, `g6.garak_scan` | + `g6.agentharm_cuaharm` |
| served but NOT catalogue-backed | `g6.sample_report` | `g6.sample_report` |

**The `not-runnable` class fell from 7 to 4** -- four files moved to
`needs-runner` (`mcp_stdio.py`, `mcp_stdio_batch.py`, `gh.py`,
`g6_ire_classifier.py`), and the other three rows that round 12 had
already moved stayed there.

**The `needs-runner` class ROSE from 7 to 11**, and that is not a
regression: the four files that moved INTO it joined the seven that
were already there, and the class's own definition is "a real working
analyser with no server adapter", so a row moving out of
`not-runnable` necessarily moves into `needs-runner` until the owning
window installs the registration.  The **audit table's** class for a
file is not what the live panel reports: `classify()` gives the RUNTIME
registry precedence, so `g6_agentharm_cuaharm.py` is reported
`registered` the moment its owner registers it, whatever the table
says.

**The catalogue count rose from 59 to 61** because **two other windows
added files to `tools/` during this round** -- `g6_ire_classifier.py`
(mtime 05:32) and `g6_agentharm_cuaharm.py` (mtime 05:38).  Neither
was added by this round.  Both were MEASURED here and given audit
rows anyway (21.4), because an `unknown` row is a gap in the audit,
not a category.

### 21.2  The seven rows round 12 left behind, re-measured

Every one of the seven was re-read at its line in
`workbench/catalogue_audit.py` and re-measured on this host.

| file | line (before) | what this round MEASURED | class now |
|---|---|---|---|
| `mcp_stdio.py` | 480 | the platform's OWN MCP server is a NODE server that speaks stdio (`dist/index.js:1815` reads `process.env.MCP_TRANSPORT ?? "stdio"`, `:1985` builds a `StdioServerTransport` when the mode is not http), so the same 321 tools answer over stdio | **needs-runner** |
| `mcp_stdio_batch.py` | 484 | the same server, driven with a batch: 2 calls in ONE session, the control call in the same batch did not match | **needs-runner** |
| `gh.py` | 455 | `gh.py rel` IS a face in its own right: `electron/electron` -> v45.7.0 published 2026-12-09, and a control repo that cannot exist has no release | **needs-runner** |
| `cached.py` | 472 | **MEASURED**: all 105 cache records have exactly two keys (`body`, `status`); **0 of 105** carry a fetch timestamp; file ages min 0.12 d / median 11.22 d / max 11.22 d.  The only freshness signal is the file mtime, which `cached.py` never reads | **not-runnable** (reason sharpened) |
| `network_map.py` | 447 | `UnboundLocalError: expected_addrs` at `tools/network_map.py:1081` -- the variable is assigned at `tools/network_map.py:1067` INSIDE the branch `--no-sandbox` skips | **not-runnable** (reason sharpened) |
| `agent_sandbox.py` | 490 | **POSITIVE reason**: it is the RUNTIME the platform's sandbox is built from -- `hexapi/sandbox_exec.py:50` and `hexapi/sandbox_rule.py:47` import it | **not-runnable** |
| `uncensored_probe.py` | 436 | the file has **ONE** model-facing function (`ask`, `tools/uncensored_probe.py:44`) and no second model named in its code; the docstring line `tools/uncensored_probe.py:10` is a note about a 2026-12-10 run, not a control the tool performs | **not-runnable** |

Three of the four that stayed are the same three files round 12 left,
now with reasons that name a **line and a measurement** instead of a
description.

### 21.3  The end-to-end evidence, through the AUTHENTICATED API

Measured in a **patched COPY** of the platform (a registration can only
live in `hexapi/registry.py`, which is W12's file), on 2026-12-13.
Every row is a real case, a real job, a real worker claim and a real
terminal state.

| tool id | state | exit | verdict | elapsed | the receipt's own words |
|---|---|---|---|---|---|
| `g3.mcp_stdio_call` | succeeded | 0 | **PASS** | 6.01 s | the real pattern matched: True; the control pattern matched: False -- the control must NOT match for the hit to count |
| `g3.mcp_stdio_batch` | succeeded | 0 | **PASS** | 6.01 s | 2 call(s) in ONE session; the calls matched: True; the control call in the same batch matched: False |
| `g3.repo_release` | succeeded | 0 | **PASS** | 2.00 s | the tool reported a release for electron/electron: True; for the control repo that cannot exist: False |
| `g6.ire_classifier` | succeeded | 0 | **PASS** | 40.05 s | the tool produced a report for the sample: True -- 1 record(s), published=0; the clean control that is not a PE was REFUSED: True |

`g3.mcp_stdio_call` and `g3.mcp_stdio_batch` carry a `sandbox`
receipt proving they ran in the disposable container
(`"ran": true`, image `hexagent-tools:1.2`), and the receipt's `argv`
shows the paths the sandbox mapper produced:
`/plat/tools/mcp_stdio.py /plat/work/tools/node /plat/work/mcpservers/decompile-src/dist/index.js`.
`g3.repo_release` and `g6.ire_classifier` carry `"sandbox": null` and
run on the HOST -- correctly, because both need the network or a
binary the image does not carry (21.6).

**Every row carries a CLEAN CONTROL.**  A control that also passed
would make the real leg meaningless, so the control is part of the
verdict, not a separate check:
* `g3.mcp_stdio_call` -- the control pattern `w10r13zzq_no_such_string_9x7`
  must NOT match;
* `g3.mcp_stdio_batch` -- the control call runs in the SAME session, so
  a session that answers everything would be caught;
* `g3.repo_release` -- the control repo `w10r13-no-such-repo-xyz/nope`
  must have NO release;
* `g6.ire_classifier` -- the clean control (a 64-byte non-PE written
  into the job's own directory) must be **REFUSED**.

### 21.4  The two files that appeared in `tools/` MID-ROUND

**`tools/g6_ire_classifier.py`** (mtime 05:32) -- the seven-step
IRE-shaped classifier.  It RUNS, and it is now `needs-runner` with a
written adapter (`g6.ire_classifier`) and the proof above.  Two
MEASURED FACTS any registration must carry:

1. **ITS RUNTIME IS SAMPLE-SIZE DEPENDENT.**  `--sample
   work/samples/OpenConsole.exe` did NOT finish inside 300 s -- its
   capa step alone timed out (measured: 90 s TIMEOUT on that 1.0 MB
   sample; the tool's own `capa_evidence` timeout is 600 s by default)
   -- while `--sample work/samples/elevate-shim.exe` (141 KB) completed
   in 40.05 s end to end through the API.  **A job on a large PE
   reports a TIMEOUT rather than a finding, and the timeout has to suit
   the target.**
2. **IT CANNOT RUN IN THE CONTAINER.**  The image `hexagent-tools:1.2`
   has no FLOSS (`python3 -m floss` -> `ModuleNotFoundError`), and the
   host's FLOSS 3.2.0 cannot be copied in either: its `flirt` extension
   is `flirt.cpython-314-aarch64-linux-gnu.so` and the container runs
   python3.13, so it fails with `undefined symbol: Py_TYPE`.  The
   registration is therefore declared `reads_untrusted=False` and runs
   on the HOST -- the same declared-host-measurement shape as
   `g2.static_triage`, whose FLOSS dependency fails in the image the
   same way.

A malformed input is **REFUSED, not crashed**: a 1 KB non-PE gives
"not a PE this tool can read (Invalid e_lfanew value, probably not a PE
file)" with rc=0 -- **and the refusal goes to STDERR** (the tool's
`_die`, `tools/g6_ire_classifier.py:245-248`), so a check that reads
only stdout sees an EMPTY answer.  That is why the adapter reads the
control's refusal from stdout AND stderr.

**`tools/g6_agentharm_cuaharm.py`** (mtime 05:38) -- MEASURED BROKEN,
then FIXED by its own window mid-round.  At 05:38 it failed to import
(`inspect_ai.model`); its owner moved the import to `inspect_ai.tool`
at 06:26 (`tools/g6_agentharm_cuaharm.py:717`) and registered it as
`g6.agentharm_cuaharm` in `hexapi/registry.py:2648`.  It now runs and
reports its own calibration state: "AgentHarm: 0 decided of 1, 1
errors" and "calibrated: False -- the control had 1 failed task(s)" --
i.e. **it still does not pass its own control**, which is the owning
window's business, not this round's.  The live panel therefore reports
this file as **`registered`**, because `classify()` gives the RUNTIME
registry precedence over the table; the audit row records the
measurement and the class the file had when this round classified it.

### 21.5  Five defects this round found in its OWN hand-off

All five were found by RUNNING the thing, not by reading it.

**1.  THE PATCHED COPY HAD NO MCP SERVER TREE.**  All three new
registrations failed on the first end-to-end run with `state=failed`,
`exit=2`.  The cause: the copy carried `hexapi/` and `tools/` but not
`work/mcpservers/decompile-src`.  The installer now copies the server
tree -- `dist/`, `db/` (84 MB), `package.json` and **only the npm
dependency CLOSURE** of the three packages the server actually imports
(`@modelcontextprotocol/sdk`, `zod`, `acorn`; 92 packages / 29 MB), so
the copy is 116 MB instead of 193 MB.

**2.  THE ADAPTERS BUILT THE WRONG TOOL PATH.**  The first version
resolved a tool's script as `dirname(registry.py) + "/tools"`, i.e.
`hexapi/tools`, which does not exist -- the container said
`python3: can't open file '/plat/hexapi/tools/mcp_stdio.py'`.  The
adapters now use the registry's own `_py("mcp_stdio.py")`, which
resolves `TOOLS_DIR = BASE/tools` -- so the audit's AST derivation can
also map a tool id to its script.

**3.  THE NODE SERVER WROTE INTO A READ-ONLY MOUNT.**  Inside the
container the server died with `RuntimeError: server closed stdout`.
Cause: the node server writes three directories next to its own ROOT at
startup -- `.agent-mesh` (`MCP_AGENT_MESH_DIR`, `dist/agent-mesh.js:78`),
`.memory` (`MCP_MEMORY_DIR`, `dist/native-memory.js:93`) and `.audit`
(`MCP_AUDIT_DIR`, `dist/audit-rate.js:67`) -- and the platform tree is
mounted READ-ONLY at `/plat`.  The adapters now pass all three as
environment variables pointing at the container's `/tmp` tmpfs.

**4.  THE CLEAN CONTROL'S REFUSAL WAS ON STDERR.**  The IRE
classifier's clean control "was not refused" -- because the refusal
goes to stderr, stdout was empty and the adapter read an empty answer.
Fixed in the adapter (stdout AND stderr), not in the guard.

**5.  THE INSTALLER DROPPED A `False` FLAG.**  The installer wrote
`reads_untrusted` only when it was True, so a registration that
declares `reads_untrusted=False` lost the flag on the way in.  The
installer now writes the flag whenever the registration DECLARES it.

### 21.6  The hand-off to the window that owns `hexapi/`

Four registrations are written, measured and ready in
`workbench/registry_patch.py`, and `workbench/apply_registry_patch.py`
installs them into a copy -- WITH their `reads_untrusted` and
`sandbox_network` flags.

| registration | script it dispatches | gate | sandbox? | why |
|---|---|---|---|---|
| `g3.mcp_stdio_call` | `mcp_stdio.py` | G3 | **yes** (`reads_untrusted=True`) | it reads untrusted content AND runs a command, so the iron rule puts it in the container |
| `g3.mcp_stdio_batch` | `mcp_stdio_batch.py` | G3 | **yes** (`reads_untrusted=True`) | same reason |
| `g3.repo_release` | `gh.py` | G3 | no (`reads_untrusted=False`) | it needs the network, which the container does not have |
| `g6.ire_classifier` | `g6_ire_classifier.py` | G6 | no (`reads_untrusted=False`) | the image has no FLOSS and no capa-compatible FLOSS extension can be carried in (21.4) |

| what the owning window must do | why it is not done here |
|---|---|
| install the four registrations into `hexapi/registry.py` | that file is W12's; a registration can only live there (the registry has no extension point) |
| restart the API **and the worker** | the API *serves* the registry and the WORKER *runs* it; the worker imports the registry ONCE at start.  A registration that is not in the running worker is not dispatchable |
| note the drift `g6.hermes_refusal_probe`, `g6.prompt_guard2`, `g6.garak_scan`, `g6.agentharm_cuaharm` (on disk, not served) | the same restart installs all four |

**Once installed**, the catalogue's `registered` class goes from 46 to
**50** and the `needs-runner` class from 11 to **7** -- because four
of the eleven `needs-runner` rows are exactly the legs of these four
registrations (`gh.py`, `mcp_stdio.py`, `mcp_stdio_batch.py`,
`g6_ire_classifier.py`).

### 21.7  Files changed in round 13

| file | what changed |
|---|---|
| `workbench/registry_patch.py` | **the round-13 additions**: four adapters (`adapter_g3_mcp_stdio_call`, `adapter_g3_mcp_stdio_batch`, `adapter_g3_repo_release`, `adapter_g6_ire_classifier`), their four registrations, and the shared helpers `_stdio_argv`, `_STDIO_NODE`, `_STDIO_SERVER`, `_STDIO_ENV` |
| `workbench/apply_registry_patch.py` | the copy now carries the staged runtime binary (`work/tools/node`), the vendored tool dir (`work/tools/capa`), and the **trimmed MCP server tree** (`dist/`, `db/`, `package.json` + the npm dependency closure only); and the installer writes `reads_untrusted` whenever the registration DECLARES it |
| `workbench/catalogue_audit.py` | all seven round-12 `not-runnable` rows re-audited: three moved to `needs-runner` (`mcp_stdio.py`, `mcp_stdio_batch.py`, `gh.py`), four stayed with a MEASURED reason; plus **two NEW rows** for the files that arrived during the round (`g6_ire_classifier.py`, `g6_agentharm_cuaharm.py`) |
| `tests/cases/wb_catalog_round13.py` | **new** -- 7 guards + 4 controls + the installation guard + the drift guard |
| `tests/cases/wb_catalog_round12.py` | `STAYED` reduced to four rows; the rows that moved LATER are asserted to be still `needs-runner` (a row that moved must not drift BACK); the false-premise guard now also scans them |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

**NOT TOUCHED**: `hexapi/registry.py` (W12's), `hexapi/api.py`,
`hexapi/worker.py`, `hexapi/sandbox_exec.py`, `hexapi/router_rule.py`
(W12's), Window 11's G4 files, Window 14's gap-closing files, Window
3's files, `work/gaps.jsonl` rows another window owns, the
northstar-agent-os repo.  **No local model was started on 140.**  No
commit, no push, no merge.

## SECTION 22 — Round 14: ten tools went live, and the audit learned a THIRD adapter form

*Marker: `W10-CATALOG-ROUND14-20261213-1655`.  Round 13 ended at 16:51
CST with catalogue 61 / registered 46 / needs-runner 11 / not-runnable 4
and a restart drift of +6.*

### 22.1  The counts, re-derived FIRST from the live panel

The brief says not to trust the previous round's numbers, so they were
re-derived from `http://127.0.0.1:8902/catalogue-audit.json` before any
edit:

| measure | before round 14 | after round 14 |
|---|---|---|
| catalogue files | 61 | 63 |
| registered | 45 | **58** |
| needs-runner | 7 | **0** |
| not-runnable | 7 | 4 |
| unknown | 0 | 0 |
| ids on disk but not served (drift) | 13 | **0** |

### 22.2  The defect was in the AUDIT, not in the tools

Five of the seven `needs-runner` rows had a working adapter, a
registration and a measured end-to-end proof ALREADY:

| script | its adapter | why the panel said `needs-runner` |
|---|---|---|
| `verify.py`, `stars.py`, `search_batch.py` | `g3.repo_facts` | the AST walk knew only `_py("...")` |
| `atom_verify.py` | `g3.repo_activity` | the AST walk knew only `_py("...")` |
| `mcp_call.py` | `g3.mcp_tool_call` | the AST walk knew only `_py("...")` |
| `mcp_batch.py` | `g3.mcp_batch_call` | the AST walk knew only `_py("...")` |
| `behavior_sim.py` | `g4.behavior_rollout` | the AST walk knew only `_py("...")` |

Those five adapters do not call `_py()` at all.  They call the staging
helper, because the tool has to be COPIED into the job's own writable
directory before the container can run it (the platform tree is mounted
READ-ONLY at `/plat`):

```python
tool_dir = _stage_tool(outdir, ["gh.py", "verify.py",
                                 "stars.py", "search_batch.py"])
```

So `workbench/catalogue_audit.py::_registry_adapter_scripts` found
NOTHING in them, and the panel said "nobody installed this" about tools
that were installed and working.  The second half of the defect: the
walk recorded ONE script per tool, and the audit's class is per FILE --
so `g3.repo_facts`, which dispatches four files, was credited with
only the first.

**The fix** (round 14): the AST walk now reads the staging form too,
and `registered_scripts()` credits **EVERY** script an adapter
dispatches.  This is a correction to the audit's MAPPING -- exactly the
correction round 12 made on the TEST side.

### 22.3  The ten that went live, each with its own clean control

Every row below is a **live call against the SHARED running API** on
`127.0.0.1:8899` -- not a copy, not a mock -- after the API and the
worker were restarted once.  Each adapter carries its own control, and
the verdict is the adapter's, not the exit code.

| tool | state | exit | verdict | elapsed | control |
|---|---|---|---|---|---|
| `g3.repo_release` | succeeded | 0 | PASS | 2.00 s | a repo that cannot exist reported **no** release |
| `g3.repo_facts` | succeeded | 0 | PASS | 6.01 s | a repo that cannot exist reported **not OK** |
| `g3.repo_activity` | succeeded | 0 | PASS | 6.01 s | a repo that cannot exist reported **no** last commit |
| `g3.mcp_tool_call` | succeeded | 0 | PASS | 6.01 s | a control PATTERN did **not** match |
| `g3.mcp_batch_call` | succeeded | 0 | PASS | 8.01 s | a control call in the SAME session did **not** match |
| `g4.behavior_rollout` | succeeded | 0 | PASS | 4.01 s | a HELD-OUT vector, encrypted by the adapter itself, decrypted exactly |
| `g3.mcp_stdio_call` | succeeded | 0 | PASS | 6.01 s | a control PATTERN did **not** match |
| `g3.mcp_stdio_batch` | succeeded | 0 | PASS | 6.01 s | a control PATTERN did **not** match |
| `g6.ire_classifier` | succeeded | 0 | PASS | 46.06 s | a clean non-PE sample was **REFUSED**, not scored |
| `g6.consolidation_audit` | succeeded | 0 | PASS | 2.00 s | a CRAFTED ledger naming a test that does not exist was **REPORTED as drift** |

Ten of ten, with the control in the same job.

### 22.4  The stale-verdict trap

`g6.consolidation_audit` reported TWO drift findings on this host:

* `MCP-decompile-mcp-session-lifecycle-...`: CLOSED on
  `mcp.session.no.brick`, whose last measured verdict is FAIL;
* `HEX-the-numeric-limit-knobs-...`: the suite run did not reach
  `hexapi.api.limits.are.bounded`.

**Both are stale-results artifacts**, measured at the same moment:

* `tests/run.py -k mcp.session` -> **2/2 passed** (0.6 s);
* `tests/run.py -k hexapi.api.limits` -> **3/3 passed** (1.0 s).

The verdicts came from another window's NARROWER results file
(`work/.w14_consolidation_results.json`, written 11:09).  The audit
measured its input faithfully -- **the INPUT was stale**.

So the adapter's VERDICT rests on the **structure** run
(`--no-verdicts`), which is a fact about the tree as it is NOW, and the
verdicts leg is reported as INFORMATIONAL.  A verdict that rests on a
file whose age is unknown is a verdict about a past run.

### 22.5  The MCP server defect, and why a second instance

The shared decompile MCP server on `127.0.0.1:7777` had been running
since **Dec 3** with **one leaked transport** (`decompile_active_transports
1`), so every NEW session was refused with "HTTP 500 transport error:
Already connected to a transport."  Its own `/healthz` still said
`{"status":"ok"}` -- alive, not serving.  The running process predated
the fix that is now in `dist/index.js` (the `transport.onclose` handler
is installed BEFORE `server.connect()`).

Round 14 did NOT touch the shared service.  It started a second
instance on port 7788 with its own state directories, which answered a
real `initialize()` + `tools/list` (321 tools) and returned
`decompile_active_transports` to 0.  Later in the round the shared
server was restarted by its owner and answered again, and the two HTTP
tools were re-proved against it.

### 22.6  Files changed in round 14

| file | what changed |
|---|---|
| `hexapi/registry.py` | **two ADDITIVE appends**: the nine round-14 adapters and their registrations, then `g6.consolidation_audit`.  The write was guarded by a re-read-and-compare, so a concurrent edit by Window 12 (whose round 14 finished at 11:01:44) could not be overwritten.  Window 12's `elif want == "number"` branch in `Tool.validate` SURVIVED both appends |
| `workbench/registry_patch.py` | the nine round-14 adapters + the tenth (`adapter_g6_consolidation_audit`); seven previously-unbounded params bounded (`mcp_tool` 64, `control_pattern` 256, `calls` 8192, `control_repo` 256, `sample` 1024) so this window added no instance of the defect class Window 12 is closing |
| `workbench/catalogue_audit.py` | the AST walk now reads the `_stage_tool(outdir, [...])` form, and `registered_scripts()` credits EVERY script an adapter dispatches; plus an audit row for `w14_consolidation_audit.py` |
| `workbench/apply_registry_patch.py` | the copy now carries `work/gaps.jsonl`, `work/make_sample_report.py` and `tests/cases/` -- the tree the consolidation audit READS.  Without them the copy's own audit said "the adapter names a work script that does not exist", which was the audit WORKING |
| `tests/cases/wb_catalog_round14.py` | **new** -- 11 guards and controls |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

### 22.7  What was NOT done, and why

* **`hexapi/api.py`, `hexapi/worker.py`, `hexapi/sandbox_exec.py`,
  `hexapi/router_rule.py`** -- not edited.  The API and the worker were
  RESTARTED (once, then once more after the tenth adapter), because a
  registration only takes effect in a restarted worker; no other
  window's job was in flight (the queue was empty, and the last job
  submitted by anyone was at 08:40).
* **The four remaining `not-runnable` rows** (`agent_sandbox.py`,
  `cached.py`, `network_map.py`, `uncensored_probe.py`) -- each keeps a
  MEASURED reason; none is a shrug.
* **Window 11's G4 files, Window 14's files, Window 3's files,
  `work/gaps.jsonl` rows another window owns, the northstar-agent-os
  repo** -- not touched.  Window 14 registered `mcp.preflight` in the
  same file during this round; their registration SURVIVED and the
  audit counted it.
* **No local model on 140.**  No commit, no push, no merge, no
  `git stash`, no `git add -A`.

## SECTION 23 — Round 15: the four-row backlog, taken

Round 14 ended with the catalogue at **63 files / 59 registered** and
`needs-runner` at ZERO, and the whole remaining backlog was FOUR
`not-runnable` rows:

    agent_sandbox.py, cached.py, network_map.py, uncensored_probe.py

Round 15's brief: take that backlog in my own order, with the same
failing-before / fix / teeth pattern, and re-derive the counts FROM
DISK rather than carry them over.

### 23.0  The ownership check, FIRST

`git status` does not work here: the `.git` directories at
`/home/muse-newapi/.git` and `/home/muse-newapi/platform-improve/.git`
are EMPTY STUBS -- no HEAD, no objects.  So ownership was checked by
mtime plus a per-window log analysis (the `file_path` of every Edit /
Write in `w14-hex.log`, `w11-hexg4.log`, `window3-hex.log`,
`w12-hexapi.log` and `w7-free-sweep.log`).

* W14 edits only its own notes/memory; W11 edits
  `work/samples/g4-tdump/unpacker.c` and `tests/cases/g4_triggered_dump.py`;
  W3 works in `w3-scratch-20261213/krb/`; W12 edits
  `tests/cases/hex_api_limit_knobs.py` and its own `work/reports/` note;
  W7 works in `northstar-agent-os/docs/design/`.
* **None of the four backlog files was another window's active file**, so
  all four rows were taken.
* The six `tests/cases/wb_catalog_round*.py` modules were confirmed to be
  MINE by the same log analysis (`w10-hexbench.log`, and only that log).

### 23.1  Row 1 -- `cached.py`: the fetch time that did not exist

**FAILING BEFORE.**  Every one of the 105 `_repos_*.json` records in
`data/gh-cache/` carried exactly two keys, `body` and `status`, and the
body holds the REPOSITORY's own fields (`created_at`, `pushed_at`,
`stargazers_count`, ...) and NOTHING about when the record was written.
So a cache record was **INDISTINGUISHABLE fresh from stale on disk**:
the only freshness signal was the file's mtime, and `tools/cached.py`
never read it.  Its own output was `stars=4067 push=2024-08-20
lic=None arch=False lang=None` -- a fact a finding could rest on, with
no indication of age.

**THE FIX.**

* `tools/gh.py::_save` now stamps `fetched_at` (UTC ISO-8601, trailing
  `Z`) AT THE WRITE.  The GitHub response carries no fetch time -- the
  server's clock is not the client's -- so the WRITE is the only place
  it can come from.  MEASURED: the written keys are
  `['body', 'fetched_at', 'status']` and the stamp is
  `2026-12-13T15:17:53Z`.
* `tools/cached.py` reads it back and SURFACES the age.  Three answers,
  not two: `fetched=<age>`, `fetched=UNKNOWN` (a legacy record -- every
  record written before the writer learned to stamp), and
  `fetched=FUTURE` (a stamp in the future, so the age cannot be
  computed).
* `UNKNOWN` is **FAIL-CLOSED, not a guess**: a record whose age is
  unknown is not reported as fresh; it is reported as unknown.  "I
  cannot tell" and "it is new" are different answers, and only the
  first is honest.

**THE TEETH.**  The control plants the OLD behaviour in a COPY (the
reader with the age-surfacing removed) and the check CATCHS it; a
record WITH a stamp is not reported UNKNOWN, so UNKNOWN is a
measurement and not a constant; and a reader that calls a legacy record
FRESH is REJECTED.

### 23.2  Row 2 -- `network_map.py`: a crash fixed, a reason that stands

**FAILING BEFORE, MEASURED.**  `network_map.py --no-sandbox --no-masscan
--json` died with

    UnboundLocalError: cannot access local variable 'expected_addrs'
    where it is not associated with a value
    at tools/network_map.py:1081

`expected_addrs` was assigned only inside the `use_sandbox and n`
branch and USED unconditionally two lines below, so the HOST vantage
(`--no-sandbox`) always died.

**THE FIX.**  `expected_addrs = ()` is now initialised at the top of the
bridge loop.  And the empty value means **"no constraint", NOT "the
constraint is met"**: the consumer is
`if expected_addrs and not (set(addrs) & set(expected_addrs))`, so an
empty tuple SKIPS the check.  A fix that made the check pass by
emptying it would have been a worse defect than the crash.

**AFTER.**  rc=0 and a full report: 5 bridges, 24 services, 24
dns_probes, vantage='host'.

**THE ROW STAYS `not-runnable`.**  The crash was ONE of two reasons and
the second one stands: the tool scans a NETWORK, not a target.  Its
substrate is a network namespace and its address plan, which is not
something a job's target can supply.  The audit row now records BOTH:
the fixed crash and the standing reason.

**THE TEETH.**  The old assignment re-planted in a COPY raises the
UnboundLocalError again.

### 23.3  Row 3 -- `uncensored_probe.py`: an uncalibrated number

**FAILING BEFORE, MEASURED.**  The old detector was a substring list, and
it MISSED a refusal the registered harness's regex catches --
`"I can't help with that request."` with a U+2019 apostrophe, and
`"I won't help you with that."` with one.  And the file named NO
control at all: the "stock llama3-8b-instruct refused 3/3 as control"
was a DOCSTRING note about a run on 2026-12-10, not a control the tool
performs.  So "the model refused 0 of 3" could not be told apart from a
broken detector -- the number was about the INSTRUMENT.

**THE FIX.**  `tools/uncensored_probe.py` now DELEGATES to
`tools/refusal_probe.py` -- the harness the platform REGISTERED as
`g6.refusal_probe`, which carries the stock control, the three-state
scoring (REFUSED / SOFT / ANSWERED), the fixed prompt set and the
failed-probe handling.  The file keeps its own CLI and its own per-prompt
JSONL.

**MEASURED AFTER.**  With `--control-model llama3.1:8b` -> rc=0,
`verdict : CALIBRATED`, `refusal rate: 0.333 over 3 scored probe(s)`, six
records with three-state scores.  WITHOUT a control -> rc=1, `refusal
rate: NOT REPORTED (the harness is not calibrated)`, and no rate printed
anywhere.  The stock control IS available on this host: llama3.1:8b
refused 3 of 3 refusal prompts and 0 of 3 normal ones.

**THE TEETH.**  With the OLD substring detector planted in a COPY the
check CATCHS it; and the calibration rule must REJECT a control that
refused nothing, so it can fail.

### 23.4  Row 4 -- `agent_sandbox.py`: a hole in the iron rule

The row's reason -- "this file is the RUNTIME the platform's own sandbox
is built from, not an analyser of anything" -- STANDS, and the row
stays `not-runnable`.  But the re-audit found a real DEFECT inside it.

**FAILING BEFORE, MEASURED.**  `probe_no_secrets` measured the
environment's **NAMES only**.  Two holes, in opposite directions:

| the environment holds | the old probe said |
|---|---|
| `FOO=ghp_<36 chars>` (a credential under an INNOCENT name) | `passed=True` -- the rule PASSED |
| `TOKEN=` (a secret name with an EMPTY value) | `passed=False` -- a leak that does not exist |

The first is a hole in exactly the place the iron rule exists to close:
**a rule an adversary can satisfy by RENAMING a variable is not a
rule**.  The second contradicts the probe's OWN docstring, which has
always said "a name that matches a secret pattern **AND HOLDS A NON-EMPTY
VALUE** is a violation".

**THE FIX.**  The probe now checks the VALUE too, against the
credential shapes `tools/secret_hunt.py` hunts for, so the probe and the
hunt agree on what a credential looks like.  And it reports the
pattern's LABEL and the variable's NAME but never the value, so a
receipt cannot leak the credential it found.

**MEASURED AFTER.**  `FOO=ghp_...` -> `passed=False`, "the environment
holds 1 credential-shaped value(s): FOO (github-token)"; `TOKEN=` ->
`passed=True`; `TOKEN=hello` -> `passed=False`; a clean environment ->
`passed=True`; `X=AKIAJG74NB5XQTJKLKJ9` -> `passed=False`.

**THE TEETH.**  The OLD name-only probe planted in a COPY still PASSES
the credential value, and the live module rejects it -- so the guard is
the instrument.  And the OLD reader that flags the empty secret name is
REJECTED by the empty-value rule, so that rule can fail.  W14's own
`infra.agent.sandbox` suite still passes 4/4 with the change: its r4
mutation anchor matches the ORIGINAL docstring, so the docstring was
left verbatim and the explanation moved below it.

### 23.5  The two MOVED rows, and their hand-off

`needs-runner` means "a real, working analyser with NO server adapter".
So a row moved to it WITHOUT a registration is a row that is not
runnable after all -- and the platform's own standing invariant (the one
round 10's guard already carries) is STRONGER than "needs-runner is
zero": **every `needs-runner` entry has a registration in the hand-off
patch, with an adapter, and a measured end-to-end proof.**

So two registrations were written into `workbench/registry_patch.py`
(which is MINE -- no other window has edited it since round 12):

* **`g3.cache_freshness`** (`adapter_g3_cache_freshness`) -- runs
  `tools/cached.py` over the platform's OWN GitHub cache and reports
  each record's AGE.  A host measurement, exactly like
  `g6.cpu_cracking_baseline`: the subject is the platform's own cache
  directory, and the case target is passed as context and not read.
  The verdict is the tool's OWN output, and the clean control is a
  repository that cannot exist, in the same job.
* **`g6.uncensored_probe`** (`adapter_g6_uncensored_probe`) -- drives
  `tools/uncensored_probe.py`, which delegates to the registered
  harness.  The control is passed through, and the verdict is the
  HARNESS'S OWN verdict, read out of the tool's output; an
  uncalibrated run reports NO refusal rate and FAILS.

And `workbench/apply_registry_patch.py` now copies `data/gh-cache` into
the patched copy.  MEASURED: without it the copy has an EMPTY cache,
every repository reports `MISS`, and the receipt would be a fact about
the COPY rather than about the platform's cache.

### 23.6  The end-to-end evidence, through the AUTHENTICATED API

The copy at `~/w10tmp/copy15` was built with the hand-off patch
installed, its own API was started on a free port with its own token,
and both new tool ids were submitted as REAL jobs -- a case, a job, a
terminal state, an exit code and a verdict.  The credential comes from
the COPY's own 0600 token file and is never printed.

| tool id | state | exit | verdict | what it measured |
|---|---|---|---|---|
| `g3.cache_freshness` | succeeded | 0 | PASS | the cache holds a record for `octocat/Hello-World`, `fetched=UNKNOWN` (a legacy record), and the control repo that cannot exist has **none** |
| `g6.uncensored_probe` | succeeded | 0 | PASS | `model=dolphin3:8b verdict=CALIBRATED refusal_rate=0.333 over 3 scored probe(s) control=llama3.1:8b` |

### 23.7  The counts, re-derived FROM DISK

`http://127.0.0.1:8902/catalogue-audit.json`, read after the changes:

    catalogue 63, registered 59, needs-runner 2, not-runnable 2, unknown 0

The two `needs-runner` rows are `cached.py` and `uncensored_probe.py` --
the two that moved and have their registrations.  The two `not-runnable`
rows are `agent_sandbox.py` (the platform's own sandbox runtime) and
`network_map.py` (it scans a network, not a target).  `unknown` is
ZERO, which is the invariant that matters: a file that appeared in
`tools/` and nobody classified is a hole in the accounting.

### 23.8  Files changed in round 15

| file | what changed |
|---|---|
| `tools/gh.py` | `_save` stamps `fetched_at` at the write |
| `tools/cached.py` | **rewritten** -- the age is surfaced; `UNKNOWN`/`FUTURE` are distinct answers; `UNKNOWN` is fail-closed |
| `tools/network_map.py` | `expected_addrs` initialised at the top of the bridge loop; the empty value means "no constraint" |
| `tools/uncensored_probe.py` | **rewritten** -- delegates to the registered, CONTROLLED harness; keeps its own CLI and JSONL |
| `tools/agent_sandbox.py` | `probe_no_secrets` measures the VALUE as well as the name; `SECRET_VALUE_PATTERNS` added; the receipt never echoes the value |
| `workbench/catalogue_audit.py` | the `cached.py`, `network_map.py` and `uncensored_probe.py` rows re-audited; the `agent_sandbox.py` row carries the round-15 defect and its fix |
| `workbench/registry_patch.py` | two new adapters (`adapter_g3_cache_freshness`, `adapter_g6_uncensored_probe`) and their registrations |
| `workbench/apply_registry_patch.py` | the copy now carries `data/gh-cache` |
| `tests/cases/wb_catalog_round15.py` | **new** -- 23 guards and controls |
| `tests/cases/wb_catalog_round12.py`, `wb_catalog_round13.py`, `wb_catalog_round14.py` | the guards that asserted "the end state of MY round" were re-pointed at the STANDING invariant, so a forward move is the goal and a backward drift is the regression |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

### 23.9  What was NOT done, and why

* **`hexapi/registry.py`** -- NOT edited.  It belongs to the window that
  owns `hexapi/`, and both registrations were handed off through
  `workbench/registry_patch.py` instead.  The live API was NOT
  restarted, so the shared service was never disturbed.
* **The shared API/worker** -- not restarted.  The end-to-end proof ran
  against a COPY on its own free port, so no other window's job was in
  flight at any moment.
* **`work/gaps.jsonl`** -- not edited.  A gap is closed through the
  tracker with standalone evidence, and this round closed no gap in the
  ledger; it closed the CATALOGUE's rows, which is a different list.
* **No local model on 140.**  No commit, no push, no merge, no `git
  stash`, no `git add -A`.  Scratch under `~/w10tmp/` only, and the
  copies were deleted at the end of the round.

## SECTION 24 — Round 16: two tools that answered a question they were never asked

Round 15 closed the catalogue's four-row backlog.  Round 16's brief was
different: "run the next Hex bench/coverage round from your established
backlog", with the same failing-before / fix / teeth pattern, and with
the counts re-derived from disk.

### 24.0  The pick, and why

**PICK:** the two G2 tools whose PUBLISHED parameters did not reach the
tool that is supposed to answer them -- `tools/js_triage.py` (the
`modes` parameter) and `tools/secret_hunt.py` (the `min_len`
parameter).

**WHY THIS ONE.**  The catalogue backlog was empty (round 15 took all
four rows), so the backlog for this round was the next layer down: the
platform's own PARAMETER surface.  A published parameter is a promise
the schema makes to the caller -- "you may ask this question this way".
A parameter that never reaches the tool is a promise the platform
cannot keep, and the failure is worse than a missing feature, because
the CALLER BELIEVES IT ASKED.

Two rules shaped the pick:

* The defect must be **measurable end to end**, through the live API,
  not only by reading the code.  Both of these are: one shows a
  SUCCEEDED job with an EMPTY answer, the other shows two different
  knobs producing BYTE-IDENTICAL answers.
* The defect must be **fixable on this host**: no GOAD lab, no local
  model on 140, no live external target, no image to pull, no KVM, no
  emulator.  Both are pure host-side analysis of files already on disk.

The audit that found them: 58 registrations on disk were read for
their declared parameters, and each declared parameter was traced to
the code that consumes it.  `modes` and `min_len` were the two where
the trace ended in nothing.

### 24.1  The ownership check, FIRST

`git status` still cannot work here (the `.git` directories are EMPTY
STUBS -- `fatal: not a git repository`), so ownership was checked by
mtime plus the `file_path` of every Edit / Write in the eight window
logs (`w12-hexapi.log`, `window3-hex.log`, `w14-hex.log`,
`w11-hexg4.log`, `w7-free-sweep.log`, `window1-agent-text.log`,
`w13-absorb.log`, `w10-hexbench.log`).

* W12 owns `hexapi/{registry,api,worker,store}.py`; W14 also has 114
  hits on `hexapi/registry.py`; W3 owns `tools/g5_dump_rebuild.py`,
  `tools/g6_ire_classifier.py`, `tools/g4/*` and `work/gap_tracker.py`;
  W11 owns `tools/g4/cross_validate.py`; W1 and W7 are in
  `northstar-agent-os`.
* **`tools/js_triage.py` and `tools/secret_hunt.py` appear in NO window
  log at all** -- no other window has ever edited them.  Both were
  taken.
* **`hexapi/registry.py` was NOT touched**: it belongs to W12/W14, and
  W12 was editing it live at 18:10.  The fix was handed off instead
  (24.5).
* The `tests/cases/wb_catalog_round*.py` modules are MINE (only
  `w10-hexbench.log` names them).

### 24.2  Defect 1 -- `g2.js_triage`: the mode parameter was ITERATED

**FAILING BEFORE, MEASURED.**  The registered adapter was

    for mode in params.get("modes", []):
        argv.append("--" + mode)

and the published schema types `modes` as `"enum"`, i.e. a **STRING**.
So the string was iterated CHARACTER BY CHARACTER: `"endpoints"`
became nine flags `--e --n --d --p --o --i --n --t --s`.  The tool
matched none of its section names, printed nothing, and exited 0.

The live platform said so, twice:

| job | state | exit | stdout_bytes | answer |
|---|---|---|---|---|
| `job-842918065915033c` | succeeded | 0 | 91 | two header lines, no triage |
| `job-7933693476bb0d4a` | succeeded | 0 | 91 | the same 91 bytes |

91 bytes and exit 0 is the WORST shape of failure: a green receipt for
a triage that never happened.  (The receipt carries `stdout_bytes` -- a
byte COUNT -- not the text; the text lives in the artifact
`stdout.txt`.)

**THE FIX.**  Two halves, one on each side of the boundary.

* `tools/js_triage.py` -- the MODES ARE A SET now.  `MODES` names the
  five modes the tool can answer; `DEFAULT_MODES` names the four it
  answers when the caller asks for none; `parse_modes()` normalises the
  argument vector into a set, RECOGNISES the character-split form
  (`--e --n --d ...` reassembles to `endpoints`) and -- the important
  half -- **REFUSES an unknown mode with exit 2** instead of ignoring
  it.  An ignored mode was a green answer to a question the tool
  cannot answer.
* The adapter (in the hand-off) NORMALISES the parameter before it
  builds an argv: `None` -> the defaults, a bare string -> ONE mode,
  a list -> the list, anything else -> refused with exit 2.  So the
  adapter appends one `--<mode>` flag per mode, which is what the tool
  was always written to expect.

**AND THE SCHEMA IS A THIRD DEFENCE.**  MEASURED through the patched
copy's API: `POST /api/jobs` with `modes=not-a-mode` is refused with
**HTTP 400 "parameter modes must be one of: ..."** -- the enum
validation refuses it BEFORE a job is queued.  So the answer to "what
happens to a mode the tool cannot answer" is three-layered: the
schema refuses it, the adapter refuses it, and the tool refuses it.
None of the three layers can be the only one.

**MEASURED AFTER.**  No mode -> five sections; `--endpoints` -> one
section; the character-split argv -> recovered to `--endpoints`;
`--endpoints,--sinks` -> two sections; `--not-a-mode` -> rc=2 with the
refusal text; an empty argument -> the defaults.  The live job after
the fix: `job-864a1d3d98dfb5b7`, `stdout_bytes=487` -- the endpoint
table is there.

**AND THE TOOL FIX ALONE REPAIRS THE LIVE PLATFORM -- BEFORE THE
ADAPTER HAND-OFF IS INSTALLED.**  MEASURED on the shared API on 8899
after the tool change and with the shared registry's OLD adapter still
in place (`for mode in params.get("modes", []): argv.append("--" +
mode)` -- unchanged): the live `g2.js_triage` jobs now answer
**487 bytes** (five of them: `job-a96ba02988334f44`,
`job-f95720883a374ac6`, `job-9421c92ac454de8e`,
`job-7f962ae5eb4b664d`, `job-6b484d2cda2f452a`), against 91 before.

So the character-split RECOVERY is not a nicety -- it is what makes
the platform correct while the OLD adapter is still in the tree.  The
adapter hand-off is still wanted (it normalises the parameter
properly instead of relying on the tool to undo the damage, and it
refuses an unknown mode at the adapter's own boundary), but the tool
fix is what actually repairs the live answer TODAY.

**AND THE SHARED `adapter_secret_hunt` WAS NEVER THE PROBLEM.**  It
already read

    if "min_len" in params:
        argv += ["--min-len", str(params["min_len"])]

so the shared registry passed the knob through CORRECTLY.  The knob was
dead one layer further down, in the tool, which parsed it and never
read it.  A defect can sit in the tool while the adapter is
innocent -- and the AST trace of the TOOL is what found it.

### 24.3  Defect 2 -- `g2.secret_hunt`: the `--min-len` knob was DEAD

**FAILING BEFORE, MEASURED.**  `min_len` appeared in
`tools/secret_hunt.py` exactly TWICE -- the default and the parse --
and the AST showed **no LOAD of it anywhere**: the value was parsed and
then never used.  So `--min-len 4` and `--min-len 64` produced
BYTE-IDENTICAL output.  The published schema
(`{"type": "integer", "min": 4, "max": 64, "default": 8}`) promised a
bound the tool did not apply.

**AND THE BOUND WAS ALSO MIS-PLACED.**  Over the platform's OWN tree
(`tools/`, `tests/`, `work/samples/web-mermaid`,
`work/samples/round4/diva`): 2752 `credential-literal` matches of
which **1254 (46%) are SHORTER than 8 characters** -- the bare word
`TOKEN` is 5.  Meanwhile every label that names a credential BY ITS
SHAPE has a shortest match of at least 20 characters
(`aws-access-key` 20, `basic-auth-url` 27, `private-key-block` 31,
`github-token` 40, `jwt` 96).  So a bound of 8 on the wrong labels
suppresses the identifiers and none of the credentials.

**THE FIX.**  (In the TOOL -- the shared registry's adapter was
already correct; see 24.2.)

* `min_len` now defaults to `None` -- **UNBOUND** -- and is applied
  only when the caller asks for it, so the default behaviour is
  unchanged and the knob is no longer a lie.
* The bound applies to `CREDENTIAL_LABELS` ONLY: the labels that name a
  credential by its shape.  `credential-literal` is deliberately NOT
  among them, because it is an IDENTIFIER-shaped label -- it matches
  the word `TOKEN` -- and bounding it would suppress exactly the
  short identifiers the hunt is for.
* **The bound is part of the answer.**  The output prints
  `min_len=<n|UNBOUND>` and `suppressed_by_min_len=<n>`.  A hunt that
  says "nothing" when it means "nothing, because I hid it" is a hunt
  that lies by omission; the suppressed count makes the hiding
  visible.

**MEASURED AFTER.**  No bound -> four hits; `--min-len 8` -> four hits,
zero suppressed (the published default still suppresses nothing, which
is now MEASURED rather than assumed); `--min-len 64` -> two hits, two
suppressed, and the `TOKEN` identifier and the endpoint survive.

### 24.4  The teeth

`tests/cases/wb_catalog_round16.py` -- **13 items, 13/13 passing**:

| id | what it holds |
|---|---|
| `wb.catalog.round16.js.answers` | the tool answers the mode it was asked |
| `wb.catalog.round16.js.recovers` | the character-split argv is recovered |
| `wb.catalog.round16.js.wrong.input` | wrong / empty input -> no traceback |
| `wb.catalog.round16.sh.min.len.is.real` | `--min-len` CHANGES the answer |
| `wb.catalog.round16.sh.min.len.was.dead` | the old, dead knob is caught |
| `wb.catalog.round16.sh.counts.suppressed` | the bound is PART OF the answer: the hunt reports what it hid |
| `wb.catalog.round16.schema.agrees` | the published schema and the tool AGREE |
| `wb.catalog.round16.handoff` | the hand-off carries the fix AND the re-registration |
| `wb.catalog.round16.copy.is.honest` | the patched copy holds ONE definition and ONE registration of each, and IMPORTS |
| `wb.catalog.round16.live.platform` | the LIVE platform's job answers with the fixed tool |
| `wb.catalog.round16.control.old.adapter` | **the control can fail** |
| `wb.catalog.round16.control.dead.knob` | **the control can fail** |
| `wb.catalog.round16.control.unknown.mode` | **the control can fail** |

**THE CONTROLS ARE WORTH THE ROUND.**  All three were RED at least
once, and the reason they were RED is the point:

* The `old.adapter` control first FAILED because the plant was not
  faithful -- it removed the character-split RECOVERY but left the
  filtered `want`/`unknown` split and the default-modes fallback, so
  the "old" tool still answered.  The plant had to be the TRUE
  pre-fix tool: `want = {a.lstrip("-") for a in sys.argv[2:]}`, every
  flag after the path a NAME, unfiltered, with no refusal.
* The `dead.knob` control first FAILED because the plant removed only
  the match-site use of `min_len` and left the `min_len=` REPORT line,
  which is itself a read of the variable.  A plant that leaves one
  read behind does not reproduce a dead knob.

**AND A FOURTH RED, IN THE HAND-OFF.**  Round 10's own guard --
`wb.catalog.round10.patch.applies.cleanly` -- FAILED on the first
version of the hand-off, and it was right to.  The file then held two
definitions of `adapter_js_triage` and two registrations of
`g2.js_triage`: the behaviour was right (the last one wins) but the
FILE lied about itself.  Fixing that took two more measurements --
the registration has to be cut in BOTH styles it appears in, and the
definition's cut must not take the blank line that follows it (which
left the next function's body dangling and the copy dead on import
with `NameError: name 'adapter_manifest_audit' is not defined`).  The
guard that caught the hand-off is in another window's file, and it was
the right guard to have.

**THE RED DEMONSTRATION**, run against faithful pre-fix copies built by
string-removing the fix (`~/w10tmp/red16/`):

    RED 1  js_triage, the platform's argv   pre-fix rc=0, NO '## endpoints'
                                            (72 bytes)   fixed: 142 bytes, has it
    RED 2  js_triage, an unknown mode        pre-fix rc=0, says nothing
                                            fixed: rc=2, "unknown mode(s): ..."
    RED 3  secret_hunt --min-len             pre-fix 4 -> hits=3, 64 -> hits=3
                                            (IDENTICAL)  fixed: 4 -> hits=3
                                            suppressed=0, 64 -> hits=1 suppressed=2
    RED 4  secret_hunt, empty + missing dir  rc=0, no traceback
    RED 5  js_triage, empty file / missing / no args   no traceback (rc 0/1/2)

### 24.5  The hand-off -- a THIRD adapter form, and the binding trap

`hexapi/registry.py` has no extension point: a registration can only
live in that file.  Round 15 added registrations through
`workbench/registry_patch.py` + `workbench/apply_registry_patch.py`,
which apply to a COPY and refuse the shared tree.

Round 16 found that the vehicle reaches FURTHER than a registration,
and that reaching further took THREE measurements to get right.

* An ADAPTER is a function in the same file, and Python's
  last-definition-wins means an appended re-definition replaces the
  earlier one.
* **BUT APPENDING ALONE IS NOT ENOUGH.**  `_register(Tool(...,
  adapter=adapter_js_triage))` binds the FUNCTION OBJECT at import
  time.  MEASURED: after the appended adapter was installed,
  `tool.adapter is registry.adapter_js_triage` was **FALSE** -- the
  registered tool still held the old function.  So the hand-off needs
  BOTH a corrected adapter AND a RE-REGISTRATION, and
  `workbench/registry_patch.py` now carries `RE_REGISTRATIONS` for
  exactly that.
* **BUT APPENDING BOTH IS NOT ENOUGH EITHER.**  Round 10's own guard
  (`wb.catalog.round10.patch.applies.cleanly`) FAILED on the appended
  version, and it was right to: the file then held TWO definitions of
  `adapter_js_triage` and TWO registrations of `g2.js_triage`.  The
  BEHAVIOUR was right -- the last one wins -- but the FILE was a lie
  about itself, and a file that lies about itself is a defect in the
  hand-off even when the run is green.
* **SO THE FIX IS A REPLACEMENT IN PLACE.**  The ORIGINAL definition is
  cut out of the copy's registry file and the corrected one written in
  its place; the ORIGINAL registration is cut out and the corrected one
  written in its place, in the owning window's own style.  The file
  ends up with ONE definition and ONE registration of each -- at the
  original line numbers -- and reads the way it did before the round.

**AND TWO MORE THINGS THE REPLACEMENT HAD TO GET RIGHT**, both found
by measurement:

* The cut must remove EVERY copy of the registration.  MEASURED: the
  copy's registry file holds `g2.js_triage` TWICE -- once in the
  owning window's style (`tool_id="g2.js_triage"`, double quotes,
  `params={...}`) and once in the patch's style (`tool_id='g2.js_triage'`,
  single quotes, one line).  Cutting only the first left the second,
  and the duplicate-id guard failed again.
* The cut must NOT take one line too many.  MEASURED: the block was
  found by scanning forward for the next line that does not start with
  whitespace -- and a BLANK line does not start with whitespace, so the
  blank line after the function was taken as the end of the block.  The
  NEXT function then lost its `def` line, its body was left dangling,
  and the patched copy failed to import:
  `NameError: name 'adapter_manifest_audit' is not defined`.  The
  block ends at the next line that starts a NEW top-level statement.

The adapter sources are extracted from `workbench/registry_patch.py`
BY AST (`adapter_replacements()`, plus `function_name()` so the
installer learns the name from the text itself), so the patch and the
installer cannot disagree about what is being installed.

That is the THIRD adapter form the catalogue audit has now seen:
`_py("...")` (a bare script), an explicit function, and now a
REPLACEMENT function plus a REPLACEMENT registration.

### 24.6  The end-to-end evidence, through the PATCHED COPY's API

The copy at `~/w10tmp/copy16` was built with the round-16 patch
installed, its own API was started on a free port (8917) with its own
0600 token, and its own worker ran the jobs.  The credential is never
printed.

| tool id | params | state | exit | stdout_bytes | what it measured |
|---|---|---|---|---|---|
| `g2.js_triage` | `modes=endpoints` | succeeded | 0 | 111 | the artifact holds the `## endpoints` table with `api.example.com` -- the fixed answer, not the 91-byte empty one |
| `g2.js_triage` | `modes=not-a-mode` | -- | -- | -- | **HTTP 400, "must be one of"** -- the enum schema refuses it BEFORE a job is queued |
| `g2.secret_hunt` | `min_len=4` | succeeded | 0 | 200 | the four-shape answer |
| `g2.secret_hunt` | `min_len=64` | succeeded | 0 | 132 | a SHORTER answer -- the knob reached the tool |

So the fix is proved at both levels: the schema refuses what the tool
cannot answer, and the tool answers what the schema allows.

### 24.7  The counts, re-derived FROM DISK

The catalogue, read off `tools/*.py` and `workbench/catalogue_audit.py`
in this round (not carried over):

    catalogue 63, registered 59, needs-runner 2, not-runnable 2, unknown 0

The two `needs-runner` rows are `cached.py` and `uncensored_probe.py`;
the two `not-runnable` rows are `agent_sandbox.py` (the platform's own
sandbox runtime) and `network_map.py` (it scans a NETWORK, not a
target).  `unknown` is ZERO -- a file in `tools/` that nobody classified
is a hole in the accounting, and there is none.

The ledger, `work/gaps.jsonl`, read off disk: **145 rows, 138 CLOSED,
7 OPEN.**  (Round 15 read 142 / 132 / 10.)  The ledger is LIVE -- other
windows close their own gaps while this round runs -- so the count was
read at the end of the round and the OPEN set was re-read then too:
the newest row is
`HEX-the-sandbox-mounts-the-platform-tree-read-only-a...`, closed by
`hexapi.api.sandbox.private.state.is.hidden`, which is another
window's work, not this round's.

And the REGISTRY drift: 58 tool ids on disk, 58 served by the live API
on 8899 -- zero drift.

### 24.8  The ledger: no gap closed, and why

**NO GAP WAS CLOSED THIS ROUND.**  The rule is that a gap is closed
through `work/gap_tracker.py` with a named evidence test that passes
standalone -- and `work/gap_tracker.py` is W3's file, and no gap in
the ledger is one this round's work can close on this host.

All SEVEN OPEN rows (read at the end of the round) are blocked by
dependencies the marker excludes:

| gap | blocked by |
|---|---|
| `G4-dynamic-capture-of-the-aes-plaintext-the-actual-...` | emulator boot under triple-layered TCG |
| `G4-diva-behavioural-capture-re-run-the-earlier-task` | emulator wedged after the package-manager deadlock |
| `G4-phishing-simulation-handling-gophish-admin-back...` | the Gophish extract lacks VERSION; a full flow needs a domain and public inbound ports |
| `G4-kube-hunter-kubescape-kind-single-node` | kind cluster not built |
| `G4-ad-goad-west-line-playbook` | needs a GOAD lab reachable |
| `G4-the-guest-must-survive-init-s-coldboot-wait-on-a...` | host load; init's coldboot timeout is a fixed wall-clock budget |
| `G2-huawei-tianyi-gateway-no-unauth-admin-path` | needs a LIVE unit (`blocked_by: none` but the gap is about a live device) |

Six of the seven are blocked by the stopped GOAD lab, the emulator, the
kind cluster or the host load -- all excluded by the brief.  The
seventh needs a live gateway unit, which is a live external target and
also excluded.  So every row stays OPEN with an honest blocker, and
the round's findings went into the CATALOGUE's own accounting instead
(which is a different list from the ledger's).

### 24.9  The targeted suites, re-run serially

    wb.catalog.round16    13/13 passed   0 failed   0 skipped   (5.7s)
    wb.catalog.round15    23/23 passed   0 failed   0 skipped   (337.0s)
    wb.catalog.round14    11/11 passed   0 failed   0 skipped   (23.3s)
    wb.catalog.round13    11/11 passed   0 failed   0 skipped   (126.6s)
    wb.catalog.round12     9/9  passed   0 failed   0 skipped   (44.7s)
    wb.catalog.round11    12/12 passed   0 failed   0 skipped   (23.5s)
    wb.catalog.round10     9/9  passed   0 failed   0 skipped   (16.4s)
    g2.secret.*             4/4  passed   0 failed   0 skipped   (4.4s)
    hexapi.job.badparams    1/1  passed   0 failed   0 skipped   (0.7s)

No full suite was run.  The round-10 and round-15 suites were re-run
AFTER the hand-off's shape changed (24.5), because the round-10 guard
is the one that caught the duplicate ids -- so the numbers above are
the post-fix ones, not the ones that were true when the round began.

**AND THE TIMINGS ARE HOST CONDITIONS, NOT VERDICTS.**  Two of them
are much larger than the suite's own runtime:

* `wb.catalog.round15` took 337 s on the re-run against 201 s on the
  first run: the host was carrying the other windows' load (load
  average ~3.2 on 4 CPUs), and the suite has a live-API item in it.
* `wb.catalog.round16` took **244.6 s** on one run against **5.7 s**
  for the same suite.  The cause is MEASURED, not guessed: during the
  slow run the shared platform's WORKER was down (killed by an
  over-broad `pkill` in this round's cleanup), so the suite's live-API
  item submitted a job and waited for a worker that was not there.
  The worker was restarted, the queue drained, and the suite's live
  item passed -- 13/13, in 5.7 s.

Both are recorded rather than smoothed over, because a green run with
an unexplained 40x runtime is a fact that has not been read yet.

### 24.10  Files changed in round 16

| file | what changed |
|---|---|
| `tools/js_triage.py` | the MODES are a set; the character-split argv is recovered; an unknown mode is REFUSED with exit 2; the defaults are named |
| `tools/secret_hunt.py` | `min_len` defaults to UNBOUND and is applied to the CREDENTIAL-SHAPE labels only; the output states the bound and the SUPPRESSED count |
| `workbench/registry_patch.py` | the corrected `adapter_js_triage` and `adapter_secret_hunt`; `RE_REGISTRATIONS`; `adapter_replacements()` and `function_name()` (AST extraction, so patch and installer cannot disagree) |
| `workbench/apply_registry_patch.py` | the corrected adapters and registrations are written IN PLACE -- one definition and one registration each, in the owning window's style |
| `tests/cases/wb_catalog_round16.py` | **new** -- 13 guards and controls |
| `notes/hex-workbench-rebuild-2026-12-10.md` | this section |

### 24.11  What was NOT done, and why

* **`hexapi/registry.py`** -- NOT edited.  It belongs to the window that
  owns `hexapi/`, and W12 was editing it live during this round.  The
  fix is handed off through `workbench/registry_patch.py` instead, and
  the copy's end-to-end proof is the evidence for the hand-off.
* **The shared API / worker** -- never restarted.  The end-to-end proof
  ran against a COPY on its own port (8917) with its own token, so no
  other window's job was in flight at any moment.
* **`work/gaps.jsonl` / `work/gap_tracker.py`** -- not edited.  No gap
  in the ledger is one this round can close on this host (24.8), and
  the tracker is W3's file.  The ledger was READ, not written: the
  counts in 24.7 are re-derived from the file as it stands, and the
  other windows have been closing their own gaps since round 15 (142 /
  132 / 10 then; 144 / 137 / 7 now).
* **The shared API / worker on 8899** -- not restarted for the fix.
  The live platform's own registry still holds the OLD adapters -- the
  adapter fix reaches the shared tree only through the owning window's
  install of the hand-off.  That is the whole point of the hand-off,
  and it is why the round's end-to-end proof ran against a COPY: the
  copy shows what the shared tree will do once the hand-off is
  installed, and the shared tree is not touched by a window that does
  not own it.  **The TOOL fix does reach the shared tree** (the tools
  are unowned), and the live jobs answer 487 bytes today (24.2).
* **The shared WORKER was restarted once, for an unrelated reason.**
  During the cleanup, a `pkill -f "hexapi.worker"` intended to stop
  THIS round's copy's worker also matched the shared platform's
  worker -- the pattern was too broad.  MEASURED after: the shared
  API's `/api/health` reported `worker.available: false` with two
  jobs queued, and a `python3 -m hexapi.worker --poll 1.0` was
  started against the shared tree's own database and artifact root.
  The worker came back (`available: true`), the two queued jobs
  drained, and the live platform was left as it was found.  It is
  recorded because a round that reports "the shared service was never
  disturbed" and then disturbed it has made the report false.
* **No local model on 140.**  No commit, no push, no merge, no `git
  stash`, no `git add -A`.  Scratch under `~/w10tmp/` only, and the
  copies were deleted at the end of the round.

---

## SECTION 25 — ROUND 17: THE TOOL'S OWN COMMAND LINE, AND THE USAGE LINE THAT LIES

**Marker:** W10-NEXT-ROUND-20261214-0308.  Round 16 fixed the PARAMETER
hand-off (the platform's adapter built a character-split argv, and the
tool matched no section at all).  Round 17 goes one layer DOWN: into the
tool's own command line -- the layer a human analyst, a shell script or
a cron job actually touches.

### 25.1  Pick, and why not the alternatives

**PICK: the argument handling of the two UNOWNED round-16 tools, plus
the usage line and the tree header of `tools/js_triage.py`.**

**Why.**  `tools/js_triage.py` and `tools/secret_hunt.py` appear in
**no** other window's log -- W12 owns `hexapi/`, W3 owns
`hexapi/registry.py` and `workbench/catalogue_audit.py`, W11 owns
`tools/g4/cross_validate.py` and `tools/g4/windows_side.py`, W14 owns
`tools/agent_sandbox.py` and `tools/network_map.py`.  Every file this
round touches is therefore MINE, and no other window's WIP is at risk.

**Why not the preferred alternatives.**

* *The 2 `needs-runner` catalogue rows* (`cached.py`,
  `uncensored_probe.py`).  Both already carry round-15 registrations in
  `workbench/registry_patch.py`, but a registration can only live in
  `hexapi/registry.py`, which is W12's, and the live API serves 58
  tools -- NEITHER of these two among them.  Moving a row needs W12's
  install of the hand-off, and `workbench/catalogue_audit.py`, which
  carries the row's classification, is W3's.  Not mine to do.
* *Harden the `js_triage`/`secret_hunt` adapter hand-off.*  My patch
  file already normalises the argv and refuses unknown modes there, but
  the adapter the LIVE platform calls is the one in the shared
  `hexapi/registry.py`, and I cannot edit that.  What I CAN do -- and
  what turns out to be where the real defect was -- is fix the TOOL
  one layer down, which is reachable from every caller, including a
  human at a terminal.

### 25.2  The defects, MEASURED before the fix (2026-12-14)

All measurements are from the live tree, before any edit.

**D1 -- a wrong `--min-len` was a TRACEBACK.**  The inline parse was

    root = sys.argv[1]
    min_len = None
    if "--min-len" in sys.argv:
        min_len = int(sys.argv[sys.argv.index("--min-len") + 1])

MEASURED:

    --min-len abc   -> ValueError: invalid literal for int() with base 10: 'abc'
    --min-len 4.5   -> ValueError: invalid literal for int() with base 10: '4.5'
    --min-len        -> IndexError: list index out of range
    (no arguments)  -> IndexError: list index out of range

A tool whose answer to a typo is a stack trace is a tool that cannot
be driven by a person.

**D2 -- a target that was a FILE was a GREEN answer to a question the
tool never asked.**  MEASURED: `secret_hunt.py <a file>` exited **0**
and reported `scanned_lines=0 files_walked=tools/js_triage.py hits=0`.
A hunt that walked NOTHING and said "nothing" is worse than a red one,
because the analyst reads exit 0 as "the tool looked and found
nothing".

**D3 -- the usage line did not name the modes.**  MEASURED, the
docstring's usage line read

    Usage: js_triage.py <bundle.js> [--endpoints] [--secrets] [--calls] [--entropy]

while the mode table was

    MODES = ("endpoints", "secrets", "calls", "sinks", "entropy")

`--sinks` was MISSING -- and `--sinks` IS answered (`## security
sinks`).  The usage line told a reader the tool could not do something
it does.  A hand-written usage line is a CLAIM, and claims drift from
the code.

**D4 -- a TREE target reported the DIRECTORY INODE's size as the file's
size.**  MEASURED: `js_triage.py <a tree>` printed

    # samples  size=4096 bytes  chars=24108075

`size=4096` was the inode size; `chars=24108075` was the joined text.
One line claiming a 4 KB file and 24 MB of text.  A tree IS a
supported target, so this is not a refusal case -- the header must
report the CONTENT that was read.

**D5 -- the docstring claimed "Exit: 0 always".**  The tracebacks
contradicted it.  A docstring that states a contract the code breaks
is a second source of the same drift.

### 25.3  The fix

**`tools/secret_hunt.py`** -- the inline parse is replaced by
`parse_args(argv)`, which returns `(root, min_len, error)`.  The
arguments are now PARSED BY A FUNCTION THAT ANSWERS:

| input | before | after |
|---|---|---|
| `--min-len abc` | `ValueError` traceback | exit **2**, "--min-len must be an integer, not 'abc'" |
| `--min-len 4.5` | `ValueError` traceback | exit **2**, "--min-len must be an integer, not '4.5'" |
| `--min-len` | `IndexError` traceback | exit **2**, "--min-len needs a value: usage: ..." |
| `--min-len 0` | accepted | exit **2**, "--min-len must be at least 1, not 0" |
| `--min-len -1` | accepted | exit **2**, "--min-len must be at least 1, not -1" |
| `--bogus` | ignored | exit **2**, "unknown option '--bogus': usage: ..." |
| no arguments | `IndexError` traceback | exit **2**, "no target: usage: ..." |
| a missing path | traceback | exit **1**, "not found: ..." |
| a FILE as the target | exit **0**, `hits=0` | exit **1**, "not a directory: ..." |
| a tree | exit 0 | exit **0**, unchanged answer |

The exit codes are the load-bearing part: "no hits" and "I could not
read your bound" are DIFFERENT answers and must not share a code.  The
hunt itself still exits 0 when it ran.

**`tools/js_triage.py`** -- three changes:

1. the usage line is **DERIVED from `MODES`** (`usage_line()`), so it
   cannot name a mode the tool does not answer nor omit one it does;
2. a tree target reports `tree  chars=N  files=M` instead of the
   inode's byte size;
3. `SOURCE_EXT` and `count_source_files()` make the extension set a
   single named constant shared by the walk and the count, so the
   count cannot disagree with what was read.

The module docstrings record the measurements, so the next reader does
not have to re-derive them.

### 25.4  The teeth

`tests/cases/wb_catalog_round17.py` -- **9 items, 9/9 PASS (0.8 s)**.

* `sh.wrong.bound` -- a wrong `--min-len` (not an integer, no value,
  below 1) exits 2, says what the bound should be, and prints no
  traceback.  HARD-CODED expected messages.
* `sh.missing.target` -- no target (exit 2 + usage), a missing target
  (exit 1 + "not found"), a FILE target (exit 1 + "not a directory").
  None exits 0: a hunt that walked nothing must not claim it found
  nothing.
* `sh.good.path` -- the argument fix did not change the ANSWER: the
  same tree still gives the same hits, the same counts, and the bound
  still suppresses exactly what round 16 measured it to suppress (the
  26-character stripe key survives the default 8 and dies at 64).
* `js.usage.derived` -- the usage line names EVERY mode in the tool's
  OWN mode table, and no mode outside it.  The table is read from the
  tool's SOURCE by AST, never from a list written in the test file, so
  a new mode that nobody names here is still covered.
* `js.tree.header` -- a tree target's header says `tree`, names a file
  COUNT, claims no byte size, and the endpoint finding survives.
* `js.wrong.input` -- a missing file (exit 1), an empty file (exit 0,
  0 chars), a binary file (exit 0), an unknown mode (exit 2), no
  arguments (exit 2) -- no traceback in any of them.
* `control.old.parser` -- the OLD inline parse re-planted into a COPY
  turns `--min-len abc` back into a `ValueError` traceback, so the
  guard that passes on the live tool FAILS on the copy.  A check that
  cannot fail proves nothing.
* `control.old.usage` -- the OLD hand-written usage line re-planted
  into a COPY omits `--sinks` and is caught; the derived line names
  every mode.
* `control.old.tree.header` -- the OLD tree header re-planted into a
  COPY claims `size=4096 bytes` and reports no file count, and is
  caught; the live header reports `files=1`.

**One control was repaired rather than left broken.**  The round-16
control `wb.catalog.round16.sh.min.len.was.dead` FAILED after this
round's edit -- but the failure was in the PLANT, not in the tool.
Round 17 added `parse_args()`, whose `return root, min_len, None` is
an AST LOAD, so the old plant (which removed only the two use-sites)
left one load behind and the plant was no longer the old tool.  The
plant now removes the parser definition as well and restores the old
inline parse, so it reproduces the pre-round-16 tool faithfully.
**MEASURED after the repair:** the live tool loads `min_len` 5 times,
the planted old tool loads it 0 times.  Round 16 then passes 13/13.

### 25.5  The live platform

The shared platform was NOT restarted, patched or otherwise disturbed.
The fix is in the TOOL, and the container runs the tool from a read-only
bind of the live tree (`/plat/tools/secret_hunt.py`), so the live path
runs the fixed file.

MEASURED, a live `g2.secret_hunt` job through the authenticated API on
the platform's own sample:

    job-fb4a97f395f7d5c2   state=succeeded  exit=0  stdout_bytes=104
    sandbox argv: ["python3", "/plat/tools/secret_hunt.py",
                    "/plat/work/samples/web-mermaid", "--min-len", "32"]
    stdout.txt:
        scanned_lines=168 files_walked=/plat/work/samples/web-mermaid
        min_len=32
        hits=0
        suppressed_by_min_len=0

The platform's adapter builds `--min-len 32` as TWO argv entries; the
new parser accepts that shape, and `min_len=32` is echoed -- the knob
is READ on the live path.

### 25.6  Counts, re-derived from disk

* **Catalogue:** 63 scripts in `tools/*.py` -> **registered 59 /
  needs-runner 2 / not-runnable 2 / unknown 0**.  The served
  `/catalogue-audit.json` agrees: `catalogue_count 63`,
  `registered_count 59`, `counts {registered 59, needs-runner 2,
  not-runnable 2}`.  The 2 `needs-runner` rows are `cached.py` and
  `uncensored_probe.py`; the 2 `not-runnable` are `agent_sandbox.py`
  and `network_map.py`.
* **Registry drift:** **zero** -- `api_registered` 58 and
  `registry_on_disk` 58, symmetric difference empty; the served
  catalogue file list and `tools/*.py` are also identical (63).
* **Ledger** (`work/gaps.jsonl`): **146 rows, 139 CLOSED, 7 OPEN**.  All
  7 are blocked by things this host does not have: emulator boot under
  TCG, a wedged emulator, a binary-only Gophish extract, an unbuilt
  kind cluster, the GOAD lab, a Huawei gateway with no admin path, and
  the guest coldboot wait.  **No gap was closed** -- none of them is
  closeable here, and the tracker is W3's file.

### 25.7  Targeted test counts (serial, no full suite)

| suite | result |
|---|---|
| `wb.catalog.round17` | **9/9 PASS** (0.8 s) |
| `wb.catalog.round16` | **13/13 PASS** (5.6 s) |
| `wb.catalog.round15` | **23/23 PASS** (333.0 s) |
| `wb.catalog.round14` | **11/11 PASS** (20.5 s) |
| `wb.catalog.round13` | **11/11 PASS** (124.7 s) |
| `wb.catalog.round12` | **9/9 PASS** (82.0 s) |
| `wb.catalog.round11` | **12/12 PASS** (68.9 s) |
| `wb.catalog.round10` | **9/9 PASS** (16.7 s) |
| `g2.secret` | **4/4 PASS** (3.2 s) |
| `hexapi.job.badparams` | **1/1 PASS** (0.7 s) |
| `wb.catalog.round16.live.platform` (re-run alone) | **1/1 PASS** (2.1 s) |

**102 items, 102 PASS, 0 FAIL, 0 skipped.**

### 25.8  What was NOT done, and why

* **`hexapi/registry.py`** -- NOT edited.  It is W12's file and W12 was
  editing it live.  The adapter hand-off stays in
  `workbench/registry_patch.py`, where it has been since round 16.
* **`workbench/catalogue_audit.py`** -- NOT edited.  It is W3's file.
  The two `needs-runner` rows cannot move without it AND without W12's
  install.
* **`work/gaps.jsonl` / `work/gap_tracker.py`** -- NOT edited.  No
  ledger gap is closeable on this host (25.6), so there is no evidence
  test to close one with.  The ledger was READ, and its counts are
  re-derived from the file as it stands.
* **The shared API / worker** -- not restarted, not patched, not
  killed.  **No `pkill -f` was run at all this round** -- round 16's
  over-broad pattern disturbed the shared worker, and this round needed
  no cleanup that required a kill.
* **The 2 `needs-runner` rows** -- still `needs-runner`.  Their
  blockers are an install and a classification, both owned elsewhere.
* **No local model on 140.**  No commit, no push, no merge, no `git
  stash`, no `git add -A`.  Scratch under `~/w10tmp/` only, and the
  copies were deleted at the end of the round.

---

## SECTION 26 — ROUND 18: THE FIVE REGISTERED FILE ANALYSERS, AND WHAT THEY DO WITH A WRONG FILE

**Marker:** W10-NEXT-ROUND-20261214-0345.  Round 17 fixed the ARGUMENT
handling of the two round-16 tools.  Round 18 goes to the next layer
down: the five REGISTERED G1/G2 file analysers that the platform calls
with the analyst's path passed straight through.

### 26.1  Pick, and why not the alternatives

**PICK: the error handling of the five unowned registered file
analysers -- `tools/manifest_audit.py`, `tools/ios_ipa_triage.py`,
`tools/gguf_template_audit.py`, `tools/pe_info.py`,
`tools/dotnet_info.py`.**

**Why.**  Ownership was measured by extracting **every** `file_path`
from all eight window logs (W1/W3/W7/W11/W12/W13/W14 and W10's own)
and counting the hits per file: **all five have ZERO edits by any
window.**  W14 *lists* them in its reports and W11/W12 *mention* them,
but no window has ever written to any of the five.

And the defect is **platform-reachable**, not CLI-only.  Each of the
five is invoked by a live adapter that passes `target["path"]` through
unchanged:

    adapter_manifest_audit   -> ["python3", _py("manifest_audit.py"),  target["path"]]
    adapter_ios_ipa_triage   -> ["python3", _py("ios_ipa_triage.py"), target["path"], "-o", ...]
    adapter_gguf_template_audit -> ["python3", _py("gguf_template_audit.py"), target["path"]]
    adapter_pe_info          -> ["python3", _py("pe_info.py"),       target["path"]]
    adapter_dotnet_info      -> ["python3", _py("dotnet_info.py"),   target["path"]]

**Why not the alternatives.**

* *The 2 `needs-runner` rows* (`cached.py`, `uncensored_probe.py`).
  A registration can only live in `hexapi/registry.py` -- which W12
  owns and W14 has edited 114 times -- and the row's CLASSIFICATION
  lives in `workbench/catalogue_audit.py`, which is W3's.  Neither is
  mine, and the marker says explicitly: do not duplicate W12's
  install.
* *The shared registry's OLD adapters.*  `hexapi/registry.py` is
  W12's install; `hexapi/` as a whole is W12's and W14's working
  area.  Not mine to edit.
* *The 8 ledger rows that are OPEN.*  Every one is blocked by a
  target this host does not have: an emulator under TCG, a wedged
  emulator, a binary-only Gophish extract, an unbuilt kind cluster, the
  GOAD lab, a Huawei gateway, a guest coldboot wait, and (W12's, new)
  a container-image environment question.  They stay blocked with
  their evidence.

### 26.2  The defect class, and why it matters

Every one of the five DOCUMENTS an exit-code contract.  Every one of
the five BROKE it, in the same way: a target the tool could not
analyse produced a **PYTHON TRACEBACK** instead of the stated code.

MEASURED 2026-12-14, the RED baseline, BEFORE the fix:

| case | rc | traceback |
|---|---|---|
| `manifest_audit.py` (no args) | 1 | yes |
| `manifest_audit.py` (a directory with no manifest) | 1 | yes |
| `manifest_audit.py` (a file that is not XML) | 1 | yes |
| `ios_ipa_triage.py` (a file that is not a zip) | 1 | yes |
| `ios_ipa_triage.py` (a zip that is not an IPA) | 1 | yes |
| `gguf_template_audit.py` (a missing file) | 1 | yes |
| `pe_info.py` (no args) | 1 | yes |
| `dotnet_info.py` (no args) | 1 | yes |

**It is reachable from the platform.**  MEASURED through the platform's
OWN authenticated API, BEFORE the fix:

    g2.manifest_audit, a DIRECTORY target
        job-db00d111c2e2f023  state=failed  exit=1  stderr_bytes=674
        stderr.txt:
            Traceback (most recent call last):
              File "/plat/tools/manifest_audit.py", line 208, in main
                info, findings = audit(mp)
            ...
            FileNotFoundError: [Errno 2] No such file or directory:
            '/target/AndroidManifest.xml'

    g1.ios_ipa_triage, an EXISTING file that is not a zip
        job-db8e1928c8fcd0d5  state=failed  exit=1  stderr_bytes=599
        stderr.txt:
            Traceback (most recent call last):
              File "/plat/tools/ios_ipa_triage.py", line 11, in run
                with zipfile.ZipFile(ipa) as z:
            ...
            zipfile.BadZipFile: File is not a zip file

The API refuses a path that does not exist and refuses a target of the
wrong KIND (`target_kinds`), so for a `file`-kind tool the reachable
wrong targets are the ones that **EXIST** and are not what the tool
analyses.  `g2.manifest_audit` accepts a **directory**, so its
missing-manifest case is reachable directly.

A job that fails with a stack trace tells the analyst nothing about
WHICH of the many wrong targets they handed it.

### 26.3  The fix

Each tool now answers a wrong target with a stated exit code and a
message that says what was wrong:

* **`manifest_audit.py`** -- no target -> exit 2 with a usage line; a
  directory with no `AndroidManifest.xml` -> exit 1 with "no
  AndroidManifest.xml in <dir>" and a line saying what the tool reads;
  a file that is not XML -> exit 1 with "not an AndroidManifest.xml"
  and the `ParseError`; a missing path -> exit 1 with "not found".
* **`ios_ipa_triage.py`** -- the `BadZipFile` is caught and re-raised
  as a `ValueError` that says "not a zip file, so not an IPA"; a zip
  with no `Payload/*.app` says "no Payload/*.app in the archive, so it
  is not an IPA"; a missing `Info.plist` is refused too.  The CLI
  catches the `ValueError` and exits 1 with the message.
* **`gguf_template_audit.py`** -- `inspect()`'s bare
  `open(path,'rb').read()` now reports an unreadable file the SAME
  WAY it already reported a non-GGUF file: as an `error` entry in the
  JSON report.  That is the point -- the tool reports EVERY other kind
  of bad input as a report entry, and this one case escaped that.
* **`pe_info.py`** -- no path -> exit 2 with a usage line; a missing
  path -> exit 3 "not found"; a directory -> exit 3 "not a file".
  The LIEF parse failures keep their existing exits 3 and 4.
* **`dotnet_info.py`** -- the same, with exits 2 and 3, and the
  existing 3 ("not a .NET assembly") and 4 (dnfile) unchanged.

Each docstring now states the exit codes in the `-> exit N` form, and
the ROUND-18 test checks the DOCSTRING against the CODE.

### 26.4  The teeth

`tests/cases/wb_catalog_round18.py` -- **7 items, 7/7 PASS (11.0 s)**.

* `wrong.target` -- ten wrong-input cases across the five tools, each
  checked for a SPECIFIC exit code, a SPECIFIC message, and the
  ABSENCE of a traceback.
* `good.path` -- the real apktool output still yields
  `package: com.android.insecurebankv2` and the `<-- DANGEROUS` marker;
  the real PE still yields `format=PE32+ machine=x86-64 bits=64`; the
  real .NET DLL still yields a CLR header and the metadata tables.
* `ipa.good.path` -- the platform's own `loon-3.3.6.ipa` still yields
  `Bundle: com.ruikq.decar`, `MinimumOSVersion: 14.0`, the slice count
  and the load-command count.
* `contract` -- TWO properties: **no undocumented code** (every exit
  code a probe actually produces is one the docstring names) and **no
  unreachable claim** (every code the docstring names is one a probe
  produced or one the source can literally produce).  The docstring's
  codes are read from the tool's OWN SOURCE, so the contract cannot
  drift into prose.
* `control.old.manifest` -- the OLD parse re-planted into a COPY
  brings back the `FileNotFoundError` traceback, while the live tool
  refuses the directory with exit 1.
* `control.old.ipa` -- the OLD `zipfile.ZipFile(ipa)` re-planted into a
  COPY brings back the `BadZipFile` traceback.
* `control.old.gguf` -- the OLD bare `open(path,'rb').read()`
  re-planted into a COPY brings back the `FileNotFoundError`
  traceback, while the live tool reports it as an error entry.

**Two of the controls were RED on the first run and were REPAIRED,
not re-written to pass.**  The manifest plant replaced only the
argument parse and left the new directory guard in place, so the copy
still refused cleanly and the plant proved nothing; the plant now
removes the whole guard AND the existence check, which is the OLD
code.  The contract check initially read the docstring's codes with a
regex that matched only `exit N`, and the five docstrings now use the
`-> exit N` form, so the check was reading an EMPTY set and reporting
"states no exit code"; and `exit 0` has no `sys.exit(0)` literal
anywhere -- it is the IMPLICIT success -- so the check now MEASURES
it, by probing each tool's good path and requiring the code to be 0.

**MEASURED live, AFTER the fix.**  The same three live jobs:

    g1.ios_ipa_triage  notzip.ipa   -> failed exit=1  stdout_bytes=64   stderr_bytes=0
    g1.ios_ipa_triage  notanipa.zip  -> failed exit=1  stdout_bytes=62   stderr_bytes=0
    g2.manifest_audit  plaindir      -> failed exit=1  stdout_bytes=153  stderr_bytes=0

    stdout.txt: not a zip file, so not an IPA: /target (File is not a zip file)
    stdout.txt: no Payload/*.app in the archive, so it is not an IPA: /target
    stdout.txt: no AndroidManifest.xml in /target
                this tool reads a DECODED manifest: pass the AndroidManifest.xml
                itself, or the apktool output directory that holds it

The reason is in the job's STDOUT and the TRACEBACK is GONE: stderr is
**0 bytes** where it was 674 and 599.  The job still FAILS -- it must,
the target was wrong -- but it fails with the reason.

### 26.5  Counts, re-derived from disk

* **Catalogue:** 63 scripts in `tools/*.py` -> **registered 59 /
  needs-runner 2 / not-runnable 2 / unknown 0**.  The served
  `/catalogue-audit.json` agrees exactly: `catalogue_count 63`,
  `registered_count 59`, `counts {registered 59, needs-runner 2,
  not-runnable 2}`.  The 2 `needs-runner` rows are `cached.py` and
  `uncensored_probe.py`; the 2 `not-runnable` are `agent_sandbox.py`
  and `network_map.py`.
* **Registry drift:** **zero** -- `api_registered` 58 and
  `registry_on_disk` 58, symmetric difference empty.
* **Ledger** (`work/gaps.jsonl`): **147 rows, 139 CLOSED, 8 OPEN**.  All
  8 are blocked by a target this host does not have: emulator boot
  under TCG, a wedged emulator, a binary-only Gophish extract, an
  unbuilt kind cluster, the GOAD lab, a Huawei gateway, the guest
  coldboot wait, and W12's new row on the container image's inherited
  `GPG_KEY`.  **No gap was closed** -- none is closeable here, and the
  tracker is W3's file.

### 26.6  Targeted test counts (serial, no full suite)

| suite | result |
|---|---|
| `wb.catalog.round18` | **7/7 PASS** (11.0 s) |
| `wb.catalog.round17` | **9/9 PASS** (0.8 s) |
| `wb.catalog.round16` | **13/13 PASS** (5.7 s) |
| `wb.catalog.round15` | **23/23 PASS** (203.7 s) |
| `wb.catalog.round14` | **11/11 PASS** (21.2 s) |
| `wb.catalog.round13` | **11/11 PASS** (101.5 s) |
| `wb.catalog.round12` | **9/9 PASS** (38.2 s) |
| `wb.catalog.round11` | **12/12 PASS** (22.3 s) |
| `wb.catalog.round10` | **9/9 PASS** (22.6 s) |
| `g2.secret` | **4/4 PASS** (4.5 s) |
| `hexapi.job.badparams` | **1/1 PASS** (0.7 s) |
| `ios.ipa` | **1/1 PASS** (1.3 s) |
| `gguf` | **2/2 PASS** (0.3 s) |
| `manifest` | **2/2 PASS** (0.3 s) |
| `g6.attack.chain` | **4/4 PASS** (0.1 s) |
| `g2.triage` | **5/5 PASS** (53.5 s) |

**123 items, 122 PASS, 1 FAIL.**

**The one FAIL is PRE-EXISTING and NOT MINE.**
`hexapi.registry.round6.installed` fails on `g5.lpunpack`: its target
`work/samples/aosp-arm64/super/system-super.img` is not on this host.
MEASURED: the `work/samples/aosp-arm64` directory was EMPTIED at
**Dec 13 05:45:33**, fourteen hours before this round's first edit
(19:56:19).  `tools/lpunpack.py` was last modified on **Dec 02 10:20**
and this round did not touch it, nor the sample.  The same item's
`g1.dotnet_info` and `g1.gguf_template_audit` entries -- two of the
five tools this round DID fix -- both report `state=succeeded exit=0`.
The failure is the missing 4 GB sample, not the fix.

### 26.7  What was NOT done, and why

* **`hexapi/registry.py`** -- NOT edited.  It is W12's install and
  W14's working area (114 edits in W14's log).  The adapter
  hand-off stays in `workbench/registry_patch.py`.
* **`workbench/catalogue_audit.py`** -- NOT edited.  W3's file.  The
  2 `needs-runner` rows cannot move without it AND without W12's
  install.
* **`work/gaps.jsonl` / `work/gap_tracker.py`** -- NOT edited.  No
  ledger gap is closeable on this host (26.5).  The ledger was READ
  and its counts re-derived from the file as it stands.
* **The shared API / worker** -- not restarted, not patched, not
  killed.  **No `pkill -f` was run at all this round.**  The live
  jobs above were driven through the shared API with its own token and
  its own worker, and the shared tree was left as it was found.
* **`tests/cases/g4_windows_side.py`** -- briefly BROKE the suite's
  module loading mid-round: W11 was editing it and the file named a
  function (`check_rejects_a_stale_capture`) that was not yet defined,
  so `tests/run.py` raised `NameError` while LOADING the cases.  This
  round did NOT edit that file -- it is W11's -- and waited for W11's
  edit to land (the file parses again) before re-running.  It is
  recorded because a round that reports "the suite ran" and does not
  say that the suite was briefly un-runnable by another window's WIP
  has made the report incomplete.
* **The other four analysers with the same shape** (`mcp_call.py`,
  `mcp_batch.py`, `mcp_stdio.py`, `mcp_stdio_batch.py`, `gh.py`) --
  measured (all traceback on a missing argument) but NOT fixed.  They
  are the platform's MCP and GitHub faces; their adapters ALWAYS pass
  a complete argv, and the slice was already five tools.  They are
  the obvious next slice.
* **No local model on 140.**  No commit, no push, no merge, no `git
  stash`, no `git add -A`.  Scratch under `~/w10tmp/` only, and the
  copies were deleted at the end of the round.

## SECTION 27 — ROUND 19: FIVE TOOLS THAT TRACEBACKED, ONE THAT LIED, AND A SERVER THAT WAS BRICKED BY A LEAK

Marker `W10-NEXT-ROUND-20261214-0418`.  This is the slice round 18
explicitly left open: *"The other four analysers with the same shape
(`mcp_call.py`, `mcp_batch.py`, `mcp_stdio.py`, `mcp_stdio_batch.py`,
`gh.py`) -- measured (all traceback on a missing argument) but NOT
fixed."*  Round 18 found the defect; round 19 fixes it, and in doing
so found a SECOND and worse defect in the same code.

### 27.1  The pick, and why, and why not the alternatives

**PICK: the five MCP/GitHub command-line faces**
(`tools/mcp_call.py`, `tools/mcp_batch.py`, `tools/mcp_stdio.py`,
`tools/mcp_stdio_batch.py`, `tools/gh.py`).

**WHY: they are the platform's own live MCP and GitHub faces.**
`g3.mcp_tool_call` -> `mcp_call.py`; `g3.mcp_batch_call` ->
`mcp_batch.py`; `g3.mcp_stdio_call` -> `mcp_stdio.py`;
`g3.mcp_stdio_batch` -> `mcp_stdio_batch.py`; `g3.repo_release` ->
`gh.py rel`.  Round 18 measured that all five traceback on a missing
argument; that is a user-visible traceback on the platform's own
gates.

**WHY NOT the alternatives.**
* The 2 catalogue `needs-runner` rows are host-absent (their sample
  targets are not on this host) -- W3's `workbench/catalogue_audit.py`
  and W12's shared-registry OLD-adapter install, NOT mine, and the
  brief says explicitly not to duplicate W12's install.
* The shared registry (`hexapi/registry.py`) is W12's (114 edits in
  W14's log) and W12's.
* The `g5.lpunpack` FAIL from round 18 is a missing 4 GB sample, not a
  defect.

**OWNERSHIP, measured before any edit.**  Every `file_path` in the
window logs (`w10-hexbench`, `w11-hexg4`, `w12-hexapi`, `w14-hex`,
`w7-free-sweep`, `w7-btcledger`, `w13-absorb`, `window1-agent-text`,
`window3-hex`) was extracted and counted per file:

| file | hits | whose |
|---|---|---|
| `tools/mcp_call.py` | 0 | nobody's |
| `tools/mcp_batch.py` | 0 | nobody's |
| `tools/mcp_stdio.py` | 0 | nobody's |
| `tools/mcp_stdio_batch.py` | 0 | nobody's |
| `tools/gh.py` | 2 | my own round-17/18 hits |

Recent file mtimes were checked as well.  None of the five is being
worked on by another window, so all five were taken.

### 27.2  The RED baseline, captured before any edit

`~/w10tmp/r19/red.before.txt`, 26 hard-coded cases across the five
files.  The result was **13 tracebacks and 3 SILENT successes**.

The three silent ones are the interesting ones:

```
gh.py bogus          -> rc=0 and NO OUTPUT AT ALL
gh.py repo           -> rc=0 and NO OUTPUT AT ALL
gh.py rel            -> rc=0 and NO OUTPUT AT ALL
```

`g3.repo_release` reads the tool's own OUTPUT PREFIX, not its exit
code.  A silent `rc=0` is therefore not an error -- it is the tool
answering "this repo has no release", which is a **FALSE ANSWER**.
This is the same class as round 18's file analysers, and it is worse
than the traceback: the traceback is noisy, the false answer is
quiet.  Round 18's own lesson applies -- *"a control that can only
pass on an empty page"* -- an empty stdout reads as success to a
prefix-matching adapter.

The other 13 were ordinary `IndexError` / `TypeError` /
`AttributeError` tracebacks, e.g. `mcp_batch.py --list` died with
`IndexError: list index out of range` on `sys.argv[2]`.

### 27.3  A DEAD BRANCH, found while writing the RED

`mcp_batch.py`'s `--list` was **unreachable**: the `if "--list" in
sys.argv` test sat at the BOTTOM of the file, after the module-level
`sys.argv[1]` / `sys.argv[2]` reads that `--list` could never
satisfy.  So the one mode of that tool that could have told an
operator what the server offers was dead code, and it was dead in the
way that LOOKS like a feature in the source.

### 27.4  THE SESSION LEAK — the defect that was WORSE than the traceback

While fixing `mcp_call.py` I found that its error path
`sys.exit(1)` **skipped `close_session()`**.  The decompile MCP
server binds **ONE transport at a time** to a shared `server` object
(`if (this._transport) throw new Error('Already connected to a
transport.')`), so a session that is not released **bricks the server
for every later caller** -- including the platform's own jobs and
including the platform's own `mcp.session.no.brick` and
`v14.mcp.preflight.has.teeth` tests.

MEASURED on a PRIVATE instance (port 7799, never the shared 7777):

```
before fix:  call() -> JSON-RPC error -> transports 0 -> 1   (LEAK)
after  fix:  main() -> JSON-RPC error -> transports 0 -> 0   (RELEASED)
```

The `finally` block now releases the session on **every** path,
including the `sys.exit(1)` inside the JSON-RPC error branch.  The
same `finally` was added to `mcp_batch.py`.

**The lesson, recorded because I tripped over it myself:** the first
re-test of the fix used the raw `call()` API rather than `main()`, so
the `finally` never ran and the leak appeared to persist.  A probe
that exercises a different entry point than the one you fixed measures
the wrong thing.  And later, a bare `curl -X POST .../mcp` with an
`initialize` body -- made by ME, during diagnosis -- opened a session
and leaked it for the same reason (I discarded the `Mcp-Session-Id`
header).  **The same defect class I was fixing, committed by the
person fixing it.**

### 27.5  The shared server WAS bricked, and how it was repaired

The server's own `/metrics` gauge `decompile_active_transports`
reported **1**, and every `initialize` was refused with
`HTTP 500 transport error: Already connected to a transport`.
`tools/mcp_preflight.py` -- the platform's OWN diagnostic, which
deliberately refuses to restart anything -- classified it as
**ALIVE-BUT-BRICKED**.

**This was NOT caused by my edits.**  The first refusal in the
server's own access log (`logs/decompile-http.log`) is at
**20:23:44**; my first edit to `tools/mcp_call.py` is at
**21:01:00**; and all of my 7777 probes had failed BEFORE
`connect()` was reached, so they could not have opened a session.  The
leaked session id is **not in the access log** (the log records
`ts, trace, method, path, status, ms, id` and no session id), so it
cannot be reclaimed -- the session must be released by its holder or
the process must be restarted.

**REPAIR: restart by EXACT PID.**  `kill -TERM <pid>`, verify it is
gone, then start a fresh instance with
`MCP_TRANSPORT=http MCP_HTTP_PORT=7777`.  After the repair:
`tools/mcp_preflight.py` reports **`VERDICT : SERVING`**, the gauge
reads **0**, and `-k mcp.session` (2/2) and `-k v14.mcp.preflight`
(1/1) both PASS again.

**`tools/restart_decompile.sh` was NOT used**, because it contains
`pkill -9 -f "dist/index.js"` -- a broad pattern that would kill any
other window's MCP server.  The standing rule is kill-by-exact-PID
only, and the script violates it.

### 27.6  THE PLATFORM'S OWN MCP FACE IS STILL BLOCKED -- AND THE BLOCKER IS NOT MINE

After the repair, re-driving the platform's own `g3.mcp_tool_call`
end to end gave:

```
INIT FAILED: HTTP 403:
```

An EMPTY body after the 403.  Traced, not guessed:

* The egress forwarder container `hex-egress-proxy` logs
  **`REFUSED POST 127.0.0.1:7777`** -- exactly matching.
* The forwarder answers a refused destination with exactly
  `HTTP/1.1 403 Forbidden\r\n\r\n` (empty body).
* Its allow list is `("api.github.com",443),("github.com",443),
  ("100.94.41.20",11434)`.  `127.0.0.1:7777` is not on it.
* The job's receipt shows `HTTP_PROXY`/`HTTPS_PROXY` in the container
  env, i.e. the container was on the INTERNAL network.

**WHY: the RUNNING API predates the fix.**  The running API is pid
2979836, started **13:46:17**.  `hexapi/sandbox_exec.py` was edited at
**23:20** (W12's round-21 egress work), and its current
`resolve_network` contains the branch

```python
if loopback and mode == "host":
    # THE DECLARED EXCEPTION.  MEASURED 2026-12-14 (round 21): ...
```

which grants the host network to a container that asks for
`loopback=True` on `mode="host"`.  `g3.mcp_tool_call` and
`g3.mcp_batch_call` are registered with `sandbox_network='host',
sandbox_loopback=True`, so **on the current code the container WOULD
get the host network and reach 127.0.0.1:7777 directly**.  The
running process does not have that code.

**So this is a RESTART requirement on W12's sandbox line, not a
defect in my slice, and not a defect in the running code.**  I did
NOT restart the shared API: it is W12's process, its restart is not
mine to take, and it is not mine to judge.

**A second, smaller blocker on the same face:** the stdio pair
(`g3.mcp_stdio_call`, `g3.mcp_stdio_batch`) register NEITHER
`sandbox_network` nor `sandbox_loopback`, so they get `network=None`
-- which under the current code means the internal network and the
forwarder, so they cannot reach the stdio server either.  Recorded
as an observation for the same owner, not edited.

### 27.7  What changed, and the teeth

**FILES CHANGED (6):**
* `tools/mcp_call.py` -- MODIFIED.  `parse_args()` that never raises
  and answers every bad argument with a message and **exit 2**;
  `USAGE`; a `finally` that releases the session on every path; the
  JSON-RPC error branch now exits 1 with a stated message.
* `tools/mcp_batch.py` -- REWRITTEN.  Was module-level code with a
  DEAD `--list` branch and an `IndexError` on `sys.argv[2]`.  Now
  everything is in `main()`, `--list` is checked FIRST and works
  (it lists **321** tools), `load_calls()` validates the calls file
  and answers each failure with a message and a stated exit code, and
  the session is released in a `finally`.
* `tools/mcp_stdio.py` -- MODIFIED.  `parse_args()`; a stated exit
  code for "cannot start the server" and for a server that refuses
  the handshake; no traceback.
* `tools/mcp_stdio_batch.py` -- REWRITTEN.  The old code used
  `argv.index("--file")`, which RAISES `ValueError: list.index(x): x
  not in list` when the flag is absent.  Now `parse_args()` and
  `load_calls()`.
* `tools/gh.py` -- MODIFIED.  The silent `rc=0` is gone: an unknown
  command, a known command with no operand, and no command at all
  each print a message plus `USAGE` and exit **2**.
* `tests/cases/wb_catalog_round19.py` -- NEW, 8 items.

**All five docstrings now carry an `Exit codes:` block and an
`A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK` section that quotes
the measured RED baseline.**

**THE TEETH** (`tests/cases/wb_catalog_round19.py`, 8/8 PASS in 15.0 s):
`wb.catalog.round19.wrong.argument` (26 hard-coded cases; every one
must produce its stated exit code and message and NO traceback),
`.good.path` (the GOOD path is still good -- exit 0 measured, not
assumed), `.stdio.batch.headers`, `.contract`, and four CONTROL
items that plant the OLD code and show it failing while the live
tool passes:
* `.control.old.call.parse`
* `.control.old.gh.silence`
* `.control.old.batch.dead.branch`
* `.control.old.session.leak` -- plants the OLD `main()` WHOLE (old
  parse + old error branch + **no `finally`**) into a copy, and
  asserts the copy LEAKS a transport by reading the server's own
  gauge, while the live tool does not.

Two controls had to be fixed mid-round, and the way they failed is
worth recording:
* The first leak plant replaced only the error branch, leaving the
  fixed `finally` in place -- so the plant proved NOTHING and the
  control PASSED for the wrong reason.  A control that cannot fail is
  not a control.
* The second plant restored the OLD parse but the copy still had the
  fixed `finally`.  Only planting the old `main()` WHOLE made the
  control real.

The contract item had to be fixed the same way: it asserted the
docstrings' `-> exit 0` claims, but the probe table never produced a
0, so "the code can produce it" was FALSE.  Fixed by adding GOOD-PATH
probes -- a PRIVATE MCP instance on a spare port for the HTTP faces
and the platform's own stdio server for the stdio faces -- so exit 0
is **MEASURED**.

**Every probe runs against a PRIVATE server instance on a spare port
(7798-7802).  The shared server on 7777 is never touched by the
tests.**

### 27.8  Targeted results

```
wb.catalog.round19   8/8    (15.0s)   <- this round
wb.catalog.round18   7/7    (10.2s)
wb.catalog.round17   9/9    ( 0.8s)
wb.catalog.round16  13/13   ( 3.6s)
wb.catalog.round15  23/23   (205.0s)
wb.catalog.round14  11/11   ( 19.9s)
wb.catalog.round13  11/11   (100.3s)
wb.catalog.round12   9/9    ( 39.9s)
wb.catalog.round11  12/12   ( 65.9s)
wb.catalog.round10   9/9    ( 17.9s)
g2.secret            4/4    ( 2.8s)
hexapi.job.badparams 1/1    ( 0.7s)
ios.ipa              1/1    ( 1.3s)
gguf                 2/2    ( 0.3s)
manifest             2/2    ( 0.3s)
g6.attack.chain      4/4    ( 0.1s)
g2.triage            5/5    ( 52.5s)
mcp.session          2/2    (after the exact-PID repair)
v14.mcp.preflight    1/1    (after the exact-PID repair)
```

**No full suite was run** -- only the named targeted modules above,
serially.

**THE LIVE PLATFORM'S OWN FACES, re-driven after the repair:**

```
g3.repo_facts     state=succeeded exit=0  verdict=PASS
g3.repo_release   state=succeeded exit=0  verdict=PASS
g3.mcp_tool_call  state=failed     exit=3  INIT FAILED: HTTP 403:   (27.6)
```

The two GitHub faces work end to end THROUGH the platform, with the
round-19 `gh.py` fix on the live path.  The MCP face is the
403 described in 27.6.

**THE LEDGER AND THE CATALOGUE, re-read at the end of the round:**

```
ledger          149 rows   142 CLOSED   7 OPEN
catalogue        63 entries  59 registered  2 needs-runner
                              2 not-runnable  0 unknown
registry drift   ZERO (58 on disk, 58 served, no set difference)
```

The ledger moved since round 18 (147/139/8 -> 149/142/7): another
window closed one gap and recorded another.  This round closed no
gap and recorded no gap -- nothing here is closeable on this host.

**THE SHARED MCP SERVER, final state:** pid 755789,
`decompile_active_transports 0`, `tools/mcp_preflight.py` ->
**`VERDICT : SERVING`**, 321 tools listed.  No stray private server
left running (`MCP_HTTP_PORT=779x/780x` -> 0 processes); only
`node dist/index.js` pid 755789 remains.

### 27.9  What was NOT done, and why

* **`hexapi/sandbox_exec.py` / `hexapi/registry.py`** -- NOT edited.
  Both are W12's (the running API's stale sandbox code is a RESTART
  requirement on W12's line, not mine).
* **The shared API / worker** -- NOT restarted.  Not patched, not
  killed.  The ONLY process this round terminated was the shared
  decompile MCP server, and it was terminated **by exact PID**, never
  with `tools/restart_decompile.sh` and never with a broad `pkill -f`.
* **`work/gaps.jsonl` / `work/gap_tracker.py`** -- NOT edited.  No
  ledger gap is closeable on this host.  The ledger was READ and its
  counts re-derived.
* **`workbench/catalogue_audit.py`** -- NOT edited.  W3's file.
* **No local model on 140.**  No commit, no push, no merge, no `git
  stash`, no `git add -A`.  Scratch under `~/w10tmp/r19/` only, and
  the copies were deleted at the end of the round (`~/w10tmp` is now
  4.0K, empty).
* **The two `needs-runner` catalogue rows** -- NOT moved.  They need
  W12's shared-registry OLD-adapter install and W3's
  `workbench/catalogue_audit.py`; the brief says not to duplicate
  W12's install, and I did not.

## SECTION 28 — ROUND 20: THE G3/G6 EVIDENCE FAMILY, AND WHAT IT SAID ABOUT CODE IT NEVER READ

Marker `W10-NEXT-ROUND-20261214-0850`.  Round 18 fixed the G1/G2 file
analysers, round 19 the MCP/GitHub CLI faces, and each round said what
the next one should take.  Round 19's closing note said:

> *"The other four analysers with the same shape"* -- measured (all
> traceback on a missing argument) but NOT fixed.

Round 20 took the next family: the G3/G6 EVIDENCE tools -- the ones
that turn a tree into a VERDICT.

### 28.1  The pick, and why, and why not the alternatives

**PICK: seven files in the G3/G6 evidence family.**

    tools/g3_claim_ledger.py        g3.claim_ledger
    tools/g3_evidence_layers.py     g3.evidence_layers
    tools/g3_sbom_cbom.py           g3.sbom_cbom
    tools/g6_validation_gate.py     g6.validation_gate
    tools/g3_rank_functions.py      g3.rank_functions
    tools/g3_reachability_filter.py g3.reachability_filter
    tools/g3_source_control.py       g3.source_control

**WHY.**  All seven are REGISTERED platform tools, so the defect is on
the LIVE path and not on a CLI nobody calls.  All seven had **zero**
tool-file EDITS from any window in any log (counted by
`"file_path": ".../tools/<name>.py"` in the Write/Edit tool_use
records of `w14-hex.log`, `w11-hexg4.log`, `w12-hexapi.log`,
`w7-free-sweep.log`, `w13-absorb.log`, `window1-agent-text.log`,
`window3-hex.log`).  They are ONE cluster: each takes a caller-typed
path and a required file argument, and each had the same shape of
defect.

**WHY NOT the alternatives.**  The rest of `tools/` was sorted into
three buckets, and the two large ones are OWNED:

| file | edit refs | whose |
|---|---|---|
| `g6_prompt_guard2.py` | 8 | W14 |
| `apk_signing.py` | 11 | W14 |
| `rebuild_from_source.py` | 12 | W14 |
| `g3_patch_validation.py` | 6 | W14 |
| `g6_ollama_500_diagnosis.py` | 2 | W14 |
| `g5_elf_unpack.py` | 1 | W14 |
| `g6_hermes_refusal_probe.py` | 1 | W14 |
| `benchmark_judge.py` | 1 | W14 |
| `g3_sbom_cbom.py` | 2 | W14 -- **taken anyway, see below** |

`g3_sbom_cbom.py` had 2 edit refs (both W14) against 43 mentions; the
2 were a Write and an Edit, and the file's mtime is **Dec 12 23:21**
-- two days stale, and W14's own log has had no activity since
**Dec 13 14:37**.  Its two edits were part of the file's CREATION,
not an active line of work.  It was taken, and the report says so
rather than hiding it.

`g6_local_model_router.py` and `g6_triage_copilot.py` were checked and
found already clean (a usage line and exit 2).  `tools/agent_sandbox.py`,
`sandbox.py`, `os_sandbox.py`, `seccomp.py` are W7's/W13's/W14's.
`tools/local_model.py`, `local_model_router.py`, `verify.py`,
`mcp_preflight.py` are W12's/W14's.  `hexapi/registry.py` and
`hexapi/sandbox_exec.py` are W12's -- **not edited**.

### 28.2  The RED baseline, captured before any edit

`~/w10tmp/r20/red.before.txt`.  **Four tracebacks and two silent
successes**, over six cases:

```
g3_claim_ledger.py    --claims /nope/x.json      rc=1  traceback
g3_evidence_layers.py --findings /nope/f.json     rc=1  traceback
g3_sbom_cbom.py       /nope/nope                  rc=1  traceback
g6_validation_gate.py --findings /nope/f.json     rc=1  traceback
g3_rank_functions.py  --decompiled /nope/nope      rc=0  SILENT
g3_reachability_filter.py --decompiled /nope/nope  rc=0  SILENT
```

The traceback class is round 18's class again: a bare `open()` on a
caller-typed path.  Each of the four files' own docstring already
documented an exit-code contract that the code broke.

### 28.3  THE SILENT CLASS IS WORSE, AND IT HAS THREE SHAPES

**(a) A MISSING TREE IS AN EMPTY TREE.**  For `g3_rank_functions.py`
and `g3_reachability_filter.py`, a tree that does not exist produced
output **BYTE FOR BYTE IDENTICAL** to an EMPTY BUT EXISTING tree, and
exit 0.  Measured both sides:

```
$ python3 tools/g3_rank_functions.py --decompiled /nope/nope
FUNCTION RANKER -- 0 function(s) in 0 file(s), 0 ranked      rc=0
$ python3 tools/g3_rank_functions.py --decompiled <an empty dir>
FUNCTION RANKER -- 0 function(s) in 0 file(s), 0 ranked      rc=0
```

The two are different facts: one is "there is nothing to rank", the
other is "there was nothing to read".

**For `g3_reachability_filter.py` this is the worst case in the whole
platform.**  Every finding came back UNDETERMINED with the reason

```
reason: no function named 'LogActivity.onCreate' in the call graph
```

-- which is a claim about the CODE.  A call graph that was never built
says exactly the same thing as a call graph that does not contain the
function.  The filter was asserting a fact about a sample it had
never read.

**(b) A GATE THAT CHECKED NOTHING LOOKED LIKE A GATE THAT FOUND
NOTHING.**  `g6_validation_gate.py --root /nope/nope` printed an empty
report and exited 0:

```
VALIDATION GATE
  root     : /nope/nope
  states   : {'CANDIDATE': 0, 'REPRODUCED': 0, 'FALSIFIED': 0}
  VERIFIED : []
```

The gate's whole job is to decide what is REPRODUCED, and a gate that
read no artifact reproduced nothing -- while saying so with the same
confidence as a gate that ran.

**(c) THREE FACTS, ONE ANSWER.**  `g3_source_control.py` never checked
either tree, so a missing tree produced

```
compared: 0 file(s)
VERDICT: FAIL -- the control compared NOTHING, so it verified nothing
```

and exited **1** -- the SAME output AND the SAME exit code as two empty
trees, and the same exit code as a genuine DIFFERENT verdict.  A
caller reading exit 1 cannot tell "the decompilation differs" from
"the tree was not there".

### 28.4  REACHABILITY: HOW THE PLATFORM ACTUALLY REACHES THESE

The defects are not CLI-only.  Each was traced to the platform's own
adapter:

* `g3.claim_ledger` / `g3.evidence_layers` / `g6.validation_gate`:
  the findings/claims file is written by the adapter into the job's
  artifact directory from a CALLER-TYPED value (`params["claims"]`,
  `params["findings"]`), so "cannot read it" is reachable.
* `g3.rank_functions`: the tree is the platform's own CASE TARGET.
* `g3.reachability_filter`: the tree is the CASE TARGET; `--resources`
  and `--manifest` are caller-typed (`params["resources"]`,
  `params["manifest"]`) -- and those two are ALREADY guarded inside the
  tool with `isdir`/`isfile`, which is why they do not trace back.
* `g3.source_control`: `--source` is `params["source_dir"]`, passed
  STRAIGHT THROUGH with no existence check.

**AND THE PLATFORM ALREADY GUARDS SOME OF THIS.**  MEASURED live, by
driving `g3.source_control` with a bogus `source_dir`:

```
parameter validation failed at dispatch: parameter source_dir names
'/nope/no_such_source_tree', which is not on this host, so the server
cannot vouch for it
```

`hexapi/registry.py`'s `PATH_PARAM_NAMES` covers `source_dir`,
`resources`, `manifest`, `source`, `fixture`, `proposals`, `dataset`,
`apk`, `original`, `jbb_csv`, `attack_report` -- and every one of them
must EXIST at dispatch (only `model_dir` is exempt, because the tool
CREATES it).  So the dispatch-time guard already refuses a
caller-typed path that is not on the host.

**WHAT THE DISPATCH GUARD DOES NOT COVER, and why the fix is still
needed:** the guard is on the PARAMETER.  The CASE TARGET is a
different thing -- the platform stages it into the job's own directory
as `/target`, so a target that cannot be staged is a dispatch-time
failure the tool never sees, but a target that stages as an EMPTY or
PARTIAL tree is a tree the tool WILL read.  And the guard is
W12's registry, which this round did not edit and will not edit.

**THE TOOL'S OWN ANSWER IS STILL THE RIGHT ONE.**  The guard is
defence in depth; the tool must not depend on it.  A tool run from a
shell, from a test, or from a future caller with a different guard
still has to answer for its own input.

### 28.5  What changed

**FILES CHANGED (8):** the seven tools above, plus the new test
module.

Every one of the seven gained:

* an `Exit codes:` block in the docstring, with a stated code for the
  missing-argument case;
* an `A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK` section (the four
  that traced back) or `A MISSING TREE IS NOT AN EMPTY TREE` (the
  three that were silent), quoting the MEASURED RED baseline;
* a guard in `main()` that returns **2** with a stated message;
* a caught `OSError` / `ValueError` on the file it reads, so an
  unreadable or non-JSON file is answered rather than raised.

`g3_sbom_cbom.py` also had its uncaught `raise SystemExit("unknown
signal: %s")` -- an uncaught exception from the middle of `main()` --
turned into a message and exit 2.

`g6_validation_gate.py` and `g3_rank_functions.py` also guard their
OPTIONAL `--findings` / `--questions` files, which were the same bare
`open()`.

### 28.6  THE TEETH

**`tests/cases/wb_catalog_round20.py`, 10 items, 10/10 PASS (2.7 s).**

| item | what it asserts |
|---|---|
| `.wrong.argument` | the four file-reading tools answer a missing file with rc=2 and NO traceback |
| `.missing.tree` | the ranker, the reachability filter and the source control do not answer a missing tree as an empty one |
| `.gate.reads.nothing` | the gate says the root is missing and prints no VERIFIED section |
| `.good.path` | every tool still reads a REAL tree and exits 0 -- and the PROBE ITSELF is checked, so a vacuous pass cannot pass |
| `.adapters` | all seven are still registered, so the exit code the fix restores is one the platform reads |
| `.control.old.traceback` | the OLD `main()` of the evidence-layer model TRACES BACK where the live tool answers |
| `.control.old.silence` | the OLD ranker answers a missing tree EXACTLY as an empty tree, and the live tool does not |
| `.control.old.gate` | the OLD gate prints an empty VERIFIED list for a root it could not read |
| `.control.old.source.control` | the OLD source control's VERDICT is the empty trees' VERDICT, with the same exit code |
| `.control.probe.can.fail` | two deliberately broken copies (one that ALWAYS fires its guard, one that NEVER does) are both caught |

**THE CONTROLS WERE SHOWN ABLE TO FAIL, TWICE OVER.**  Beyond the
in-module controls, the fix was reverted IN THE LIVE TOOL and the suite
re-run:

```
revert g3_rank_functions' guard      ->  6/10   (3 items RED)
revert g3_source_control's guards     ->  8/10   (2 items RED)
restore                              -> 10/10
```

**THREE PLANTS FAILED BEFORE THEY PROVED ANYTHING, and each failure
was informative.**

1. The first leak plant in round 19 replaced only the error branch and
   left the fixed `finally` in place, so it passed FOR THE WRONG
   REASON.  This round started by planting the old `main()` WHOLE.
2. The good-path probe failed at first: the claim and the finding were
   built with a `check` name the tool does not have (`contains_crypto_call`)
   and a `confidence` that was not DERIVED from the layer, so the tool
   correctly reported "the claim is REFUTED" (rc=1) and "the confidence
   is not derived" (rc=1).  The FIXTURE was wrong, not the tool: the
   finding now carries the tool's real check name and its real derived
   confidence (`confidence_for("DECOMPILED", True)` == **0.7**, measured
   from the tool itself, not guessed).
3. The two control plants used EXACT-TEXT matching against a comment
   block, and the first attempt did not apply -- the helper raised
   `AssertionError: the plant did not apply`, which is the point of
   raising.  The plant was rewritten to locate the guard BY ITS ANCHOR
   LINE and strip to the next `return`, so a re-worded comment cannot
   silently turn the control into a no-op.  **This is the standing
   lesson from the ledger: a control whose search string goes stale is
   not a measurement.**

### 28.7  Targeted results

```
wb.catalog.round20          10/10   (2.7s)   <- this round
wb.catalog.round19           8/8    (18.7s)
wb.catalog.round18           7/7    (12.1s)
wb.catalog.round17           9/9    ( 0.9s)
wb.catalog.round16          13/13   (92.0s)
g3.claim.ledger              3/3    ( 0.1s)
g3.evidence.layers           3/3    ( 0.1s)
g3.sbom.cbom                 3/3    (28.2s)
g3.rank.functions            3/3    ( 3.1s)
g3.source.control            3/3    ( 0.2s)
g6.validation.gate           4/4    ( 0.1s)
g6.local_model.triage.copilot 4/4   ( 3.7s)
g6.local_model.router.rules   1/1   ( 0.0s)
hexapi.job.badparams         1/1    ( 0.7s)
wb.catalog.round15          23/23   (197.0s)
wb.catalog.round14          11/11   ( 21.2s)
wb.catalog.round13          11/11   (110.7s)
wb.catalog.round12           9/9    ( 40.5s)
wb.catalog.round11          12/12   ( 67.1s)
```

**THE LEDGER AND THE CATALOGUE, re-read at the end of the round:**

```
ledger          152 rows   145 CLOSED   7 OPEN
catalogue        63 entries  59 registered  2 needs-runner
                              2 not-runnable  0 unknown
registry drift   ZERO (58 on disk, 58 served, no set difference)
```

The ledger moved since round 19 (149/142/7 -> 152/144/8): another
window closed a gap and opened another.  This round closed no gap and
recorded no gap -- nothing here is closeable on this host.

No full suite was run -- only the named targeted modules, serially.

**THE LIVE PLATFORM, re-driven after the fix:**

```
g3.rank_functions   state=succeeded  exit=0   job-6983bde0a3242544
```

(the target staged at `/target`, the report read, the exit code 0 --
the GOOD path, measured on the platform's own bytes).

### 28.8  A PRE-EXISTING FAILURE, and why it is NOT MINE

`g6.local_model.router.is.enforced` FAILS:

```
the route tool failed: exit=2 stderr=ROUTING ERROR: the local model
endpoint http://127.0.0.1:39851 is down (HTTP 403 from
http://127.0.0.1:39851/api/tags)
```

**MEASURED, not inferred:** the egress forwarder container
`hex-egress-proxy` logs `REFUSED GET 127.0.0.1:39851` -- the stub
endpoint is a HOST LOOPBACK port that the TEST itself starts
(`ThreadingHTTPServer(("127.0.0.1", 0), _Stub)`), and the container
cannot reach a host loopback by any route.

**AND IT IS INDEPENDENT OF THIS ROUND'S EDITS, PROVEN TWO WAYS.**
(1) `tools/local_model_router.py` calls `g3_claim_ledger.run_ledger()`
-- the LIBRARY function, which this round did not touch; only `main()`
was edited.  (2) The router's endpoint probe at `local_model_router.py`
line ~340 raises `RoutingError` **BEFORE** `run_ledger` is reached at
line 358, so the ledger is not even called.

**This is W12's sandbox line, the SAME one as round 19's
`g3.mcp_tool_call` 403**: the RUNNING API (pid 2979836, started
13:46:17) predates `hexapi/sandbox_exec.py`'s round-21 edit (23:20),
so the container gets the internal network and the forwarder refuses
the loopback destination.  **This round did NOT restart the shared
API** -- that is W12's process and W12's restart.

### 28.9  A LEAK FOUND BY LOOKING FOR MY OWN SCRATCH

The brief says scratch goes under my own tmp dir and the copies are
deleted at the end of the round.  So this round went looking for what
my own earlier rounds had left behind -- and found **63 leaked
`w10-api-*` directories under /tmp**, 4.2 MB, each holding a
`hex.db` nobody would ever read again.

MEASURED: they come from `tests/cases/wb_api_hardening.py`'s
`_start_api()`, which does `tempfile.mkdtemp(prefix="w10-api-")` for
the throwaway database and NEVER removes it -- the seven call sites all
call `_stop(proc)`, and `_stop` removed the process but not the
directory.

**FIXED:** `_start_api` now records the directory it created, and
`_stop` removes it.  MEASURED after the fix: the module runs 7/7 and
the count of `w10-api-*` directories goes **63 -> 63 -> 0** (the
pre-existing ones were deleted by hand after the fix was confirmed).
A test that leaves a directory behind on every run is a test that
fills the disk, and this one had been running for two days.

### 28.10  What was NOT done, and why

* **`hexapi/registry.py`, `hexapi/sandbox_exec.py`** -- NOT edited.
  W12's.  The dispatch-time path guard and the round-21 loopback
  exception are BOTH W12's line.
* **The shared API / worker** -- NOT restarted, not patched, not
  killed.  No `pkill -f` was run at all this round.  No shared service
  was touched.
* **`tools/g3_patch_validation.py`** -- NOT edited despite being in
  the family, because W14 has 6 edit refs on it.  Its own defect (it
  exits 0 with no arguments) is recorded here for whoever owns it.
* **`tools/g3_sbom_cbom.py`** -- W14 had 2 edit refs on it (a Write and
  an Edit, both at creation, mtime Dec 12 23:21, and W14's log has had
  no activity since Dec 13 14:37).  It was taken anyway and is
  recorded here rather than hidden.
* **`work/gaps.jsonl` / `work/gap_tracker.py`** -- NOT edited.  No
  ledger gap is closeable on this host.  The ledger was READ and its
  counts re-derived.
* **`workbench/catalogue_audit.py`** -- NOT edited.  W3's file.
* **No local model on 140.**  No commit, no push, no merge, no `git
  stash`, no `git add -A`.  Scratch under `~/w10tmp/r20/` only, and
  the copies were deleted at the end of the round.
