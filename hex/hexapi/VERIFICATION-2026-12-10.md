# Hex workbench case/job API — adversarial verification pass

**Date:** 2026-12-10
**Window:** 12 (Hex workbench API)
**Verifies:** the `hexapi/` deliverable built earlier on 2026-12-10.
**Rule followed:** do not redesign. Verify, and fix defects with evidence.
Every PASS below cites the command output, the HTTP response or the file that
proves it.

---

## 1. Test suite

| # | Check | Result | Evidence |
|---|---|---|---|
| 1.1 | `python3 tests/run.py -k hexapi` — before any fix | **PASS** | `RESULT 19/19 passed 0 failed 0 skipped (17.3s)` |
| 1.2 | `python3 tests/run.py` (full, 186 items) — before any fix | **FAIL (1)** | `RESULT 185/186 passed 1 failed 0 skipped (1148.0s)`; the one failure was `kali.sqlmap.detect` |
| 1.3 | `kali.sqlmap.detect` in isolation | **PASS** | `RESULT 1/1 passed 0 failed 0 skipped (20.3s)`. The failure was a transient connection timeout to the local fixture on `:8001` under contention: sqlmap logged `connection timed out to the target URL`. The fixture answered in **2.8 ms** immediately afterwards (`curl -w %{time_total}` → `0.002823`). Not a hexapi defect. |
| 1.4 | `python3 tests/run.py -k hexapi` — after the fixes | **PASS** | `RESULT 23/23 passed 0 failed 0 skipped (32.5s)` — the original 19 plus **4** new regression items, one per defect (§3.1–§3.4) |
| 1.5 | `python3 tests/run.py` (full) — after the fixes | **PASS** | `items: 193` → `RESULT 193/193 passed 0 failed 0 skipped (1039.0s)`, single instance, nothing else running. See §7 for why two earlier attempts were discarded. |

**Notes on 1.2/1.3.** The suite was run as a single instance. An earlier
accidental multi-instance run had produced four spurious G4 failures from
contention; that was a harness mistake on my side, not a code defect, and
the clean single run above is the one that counts.

---

## 2. Adversarial live probes against the running API on `:8899`

### 2.1 Idempotency — replay the same `request_id`

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.1.1 | First submit creates a job | **PASS** | `POST /api/jobs` → `id=job-551303f92782c473 state=queued created=True replay=False` |
| 2.1.2 | Second submit, same `request_id` | **PASS** | `id=job-551303f92782c473 state=queued created=False replay=True` — **same job id** |
| 2.1.3 | Third submit, same `request_id` | **PASS** | `id=job-551303f92782c473 state=queued created=False replay=True` |
| 2.1.4 | No duplicate job was created | **PASS** | `GET /api/jobs?case_id=…` → `count = 1` |
| 2.1.5 | Replay through the `:8902` proxy | **PASS** | `replay: id=job-a658da955a68c5d9 created=False  same_job=yes` |

### 2.2 Version conflict — a stale `expected_version` PATCH

> The first probe I wrote was **wrong**: the case was still at version 1, so
> `expected_version=1` was a *fresh* write and correctly returned HTTP 200.
> A conflict probe must first move the version, then replay the old one. The
> corrected probe:

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.2.1 | Bump the version with a legitimate write | **PASS** | `bump HTTP 200`; version `3 → 4` |
| 2.2.2 | Replay the stale `expected_version=3` | **PASS** | `HTTP 409`; `error='version conflict: the case changed since the client last read it'`; `conflict=True` |
| 2.2.3 | The stale PATCH changed **nothing** | **PASS** | after the 409: `version=4 title='Fresh Write' notes='bumped by another writer'` — neither the title nor the notes moved, and the version did not increment |
| 2.2.4 | A PATCH with the *current* version still succeeds | **PASS** | `fresh PATCH HTTP 200` → `new title='Fresh Write' version=3` (the earlier, correct write) |

### 2.3 Adapter timeout — a hung adapter must be killed, never "succeeded"

The target was a **FIFO** (`mkfifo /tmp/w12-hang.pe`): opening it for read
blocks forever, so the adapter hangs with no special-case code involved.

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.3.1 | The job does not report success | **PASS** | `state=failed`, `exit_code=124`, `summary='timeout after 120s'`, `error='tool exited 124'`, `elapsed_s=120.136` |
| 2.3.2 | The bound is real, not advisory | **PASS** | the job ran `running` for 105 s and reached `failed` at exactly `t+120s` |
| 2.3.3 | The timeout is not silent | **PASS** | `stderr.txt` contains `TIMEOUT after 120s (adapter killed)`; `stdout_bytes=0` |
| 2.3.4 | **The adapter process was actually killed** | **FAIL → FIXED** | *Before the fix:* `ps aux \| grep pe_info.py` showed pid **2197768 still running** after the job was already `failed`. The job's verdict was right, but the process survived it — an orphan with no owner and no timeout. *After the fix (§3.1):* `ps aux \| grep "pe_info.py /tmp/w12-hang2.pe"` → **none**. |

### 2.4 No shell path — validated schema to fixed argv, `shell=False` always

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.4.1 | Exactly one `subprocess` call site in `hexapi/` | **PASS** | `grep -rn "subprocess\|shell=" hexapi/` → the only call is `hexapi/registry.py:199` (`subprocess.run(argv, …, shell=False)`) |
| 2.4.2 | `shell=False` is passed explicitly | **PASS** | `subprocess.run(argv, …, shell=False)`; `grep -rn "shell=True" hexapi/` → **no match** |
| 2.4.3 | A shell fragment as `tool_id` is rejected | **PASS** | `HTTP 400`; `error: unknown tool_id: g1.pe_info; rm -rf /`; `registered: ['g1.ios_ipa_triage', 'g1.pe_info', 'g2.js_triage', 'g2.manifest_audit', 'g2.secret_hunt']` |
| 2.4.4 | A shell fragment as a param value is rejected | **PASS** | `POST /api/jobs` with `params={"min_len":"8; rm -rf /"}` → `HTTP 400` (the param schema requires an integer) |
| 2.4.5 | A hostile **target path** is treated literally | **PASS** | target `/tmp/$(id).exe` → `error: target '/tmp/$(id).exe' does not exist on this host`. The path was **not** expanded by a shell; it was passed as one argv element. |
| 2.4.6 | The registry never reads the tool catalogue | **PASS** | `grep -rn "rea_tool_catalogue\|rea_contracts" hexapi/` → only the docstring line 26 that says the catalogue is *not* here |

### 2.5 Health — three independent facts

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.5.1 | API reachable | **PASS** | `api_version: "hex-api-v1"`, `schema_version: 1` |
| 2.5.2 | Storage writable | **PASS** | `storage.writable: true`, `storage.path: …/work/hex/hex.db` |
| 2.5.3 | Worker availability, measured never defaulted | **PASS** | `worker.available: true`, `worker.last_seen_s: 0.101`; the unit test `hexapi.health.independent` asserts `available is False` with no worker running |
| 2.5.4 | **Queue state** | **FAIL → FIXED** | *Before:* the health payload had `storage` and `worker` but **no queue state at all** — "the queue is deep" was indistinguishable from "the queue is empty". *After the fix (§3.2):* `queue: {queued, running, succeeded, failed, cancelled, total, oldest_queued_age_s}`. |
| 2.5.5 | The three facts are independently readable | **PASS** | `hexapi.health.queue.state` asserts the API is up, `worker.available is False` (no worker running) **and** `queue.queued` moves `0 → 1` when a job is submitted — three facts, three separate reads. |

### 2.6 Walkthrough catalog — 51 items, provenance per gate, the R1/R5/R6 range note

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.6.1 | The count is **51**, not 46 | **PASS** | `GET /api/walkthrough/catalog` → `count: 51`, `gates: 13` |
| 2.6.2 | Per-gate counts sum to the total | **PASS** | G0 7, G1 7, G2 5, G3 4, G4 5, G5 4, G6 5, R1 3, R2 2, R3 3, R4 2, R5 2, R6 2 → **51** |
| 2.6.3 | Every gate carries a provenance map | **PASS** | `provenance` has 13 entries, each with a non-empty `sources` list |
| 2.6.4 | The range caveat exists in the platform's documents | **PASS** | `grep -rnE "R1.?R6"` finds the range in `codex-hex-workbench.md:23`, `sample-pack-2026-12-02.md:51` and elsewhere. A platform-wide search for `\bR5\b|\bR6\b` finds **no** note that documents R5 or R6 by name. So R1/R5/R6 really are range-only. |
| 2.6.5 | **The caveat is machine-visible to a client** | **FAIL → FIXED** | *Before:* the range note existed only in a Python module docstring and in R1's `sources` string. A client rendering the catalog could not see it. *After the fix (§3.3):* the payload carries `range_note` and `range_only_gates: ['R1','R5','R6']`, and `provenance[g]['range_only']` is `True` for R1/R5/R6 and `False` for R2/R3/R4. |
| 2.6.6 | **R6's provenance was mis-attributed** | **FAIL → FIXED** | *Before:* `SOURCES["R6"]` claimed one source — `notes/round4-juiceshop-web-gates.md (finding-quality rules)` — but R6's two items come from **three** different notes. *After the fix (§3.3):* R6 cites `round4-juiceshop-web-gates.md#R3` (a finding needs the response body, not just a 200), `round4-notepadpp-gates.md#G2` (a clean result is recorded as a negative result, not omitted) and `round4-uncrackable-gates.md` (the negative-result case). |
| 2.6.7 | R5's items are genuinely traceable | **PASS** | `notes/round4-badssl-tls-matrix.md` documents the reference-host matrix (`expired`/`self-signed`/`untrusted-root`/`wrong.host`/`revoked`/`incomplete-chain`), the "code-20 family is not one failure" correction, and the revocation rule that "certificate valid" and "certificate not revoked" are two different claims. |

### 2.7 Tool catalogue — only real adapters registered

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.7.1 | Exactly 5 tools are registered | **PASS** | `GET /api/tools` → 5: `g1.ios_ipa_triage`, `g1.pe_info`, `g2.js_triage`, `g2.manifest_audit`, `g2.secret_hunt` |
| 2.7.2 | Each registered tool has a real adapter and a timeout | **PASS** | `adapter_pe_info`, `adapter_secret_hunt`, `adapter_js_triage`, `adapter_manifest_audit`, `adapter_ios_ipa_triage`; timeouts 120/300/120/120/300 |
| 2.7.3 | Each registered tool has produced a **real receipt** | **PARTIAL → verified 4 of 5** | The claim "real adapters and real receipts" only holds if the receipts actually exist. Probing the database showed `g1.pe_info` was the only tool with prior successes. I then ran the others against correct targets: `g2.js_triage` → `succeeded exit=0 stdout_bytes=91`; `g2.secret_hunt` → `succeeded exit=0 stdout_bytes=100`; `g2.manifest_audit` → `succeeded exit=0 stdout_bytes=1561`, and its stdout on disk is a real audit (`package: com.android.insecurebankv2`, `permissions: 9`, `android.permission.READ_CONTACTS <-- DANGEROUS`) with a matching SHA-256. **`g1.ios_ipa_triage` cannot be exercised on this host — there is no `.ipa` anywhere under `work/`** (`find work -name "*.ipa"` → no match), so its receipt cannot be produced here. It has a real adapter and a real failure path (a wrong target type fails honestly with `exit=1` and a traceback in the receipt, not a fake success), but no success receipt exists. |
| 2.7.3b | A wrong target type **fails honestly** | **PASS** | feeding `g2.manifest_audit` a raw `.apk` (where a decoded `AndroidManifest.xml` is expected) gave `state=failed exit=1` with the traceback in the receipt's `stderr.txt`; feeding `g1.ios_ipa_triage` a PE gave `state=failed exit=1`. Neither was reported as a success. |
| 2.7.4 | **Every catalogue name is rejected** as a runnable tool | **PASS** | swept all **265** names in `work/rea_tool_catalogue.json` against `POST /api/jobs`: **265 rejected with HTTP 400 "unknown tool_id"**, 0 accepted. Nothing in the catalogue can be executed. |
| 2.7.5 | The catalogue stays catalogue-only | **PASS** | the registry is a hard-coded list of 5 entries and never reads `rea_tool_catalogue.json` (§2.4.6) |

> **On the number 184.** The task's phrasing ("the other 184") implies a
> 189-entry catalogue with 5 registered. The **189** figure is a *doc-level*
> claim about the platform's v11/v12 inventory (it appears in
> `codex-hex-workbench.md:13`, `full-featured-platform-brief-2026-12-03.md:5`,
> `next-iteration-brief-2026-12-02.md:30`). The **machine-readable** catalogue
> actually on this host, `work/rea_tool_catalogue.json`, holds **265** distinct
> tool names extracted from REA's `TOOL_CONTRACT_GROUPS` (its own generator,
> `work/count_rea_tools.py`, prints `DISTINCT TOOL NAMES: 265`).
> So the *substance* of the check holds — only 5 of the catalogue entries are
> runnable, and the other **260** are catalogue-only — but the arithmetic
> `189 − 5 = 184` does not describe the catalogue that is actually present.
> I verified the substance directly (§2.7.4) rather than reproducing the
> number.

### 2.8 Two further live probes (not requested, but cheap and worth having)

| # | Check | Result | Evidence |
|---|---|---|---|
| 2.8.1 | Cancelling a **queued** job | **PASS** | with no worker running the job stayed `queued`; `POST /api/jobs/<id>/cancel` → `ok=True`, `state=cancelled`, `error=verification` |
| 2.8.2 | A **terminal** job cannot be cancelled | **PASS** | cancelling again returned the same `state=cancelled` — the store refuses to rewrite a terminal outcome (`cancel_job` returns the row unchanged when `state in JOB_TERMINAL`) |
| 2.8.3 | The legacy `POST /api/task` is labelled a receipt, not a dispatch | **PASS** | `{"ok": true, "file": "20261210-145855-probe receipt.md", "receipt": "queue-receipt", "dispatched": false, "note": "A task file was written.  This is a queue receipt, not proof of execution. …"}` |
| 2.8.4 | All four job states are visible in the queue fact | **PASS** | `queue: {queued: 0, running: 0, succeeded: 5, failed: 11, cancelled: 1, total: 17}` |
| 2.8.5 | The CORS allow-list is enforced live | **PASS** | with `--cors-origin http://localhost:8902`: an allowed origin gets `Access-Control-Allow-Origin: http://localhost:8902`; a disallowed origin (`http://evil.example`) gets **no CORS header at all**. Without the flag the default is `Access-Control-Allow-Origin: *` (backward compatibility). The service was then restored to its default configuration. |
| 2.8.6 | A case and its walkthrough answers survive an API **process restart** | **PASS** | created `durability-across-restart-50584591` with `notes='must survive'`, set `G0.intake.staged`, then killed and restarted `platform-api.py`. After the restart: `case survives: id=durability-across-restart-50584591 title='Durability Across Restart' notes='must survive' version=1`, and the walkthrough answer came back with its `updated_at`, `actor` and `version`. |

---

## 3. Defects found and fixed

Four defects. Each was found by a probe, not by reading the code.

### 3.1 A timeout killed the adapter wrapper but orphaned the tool it had started

**Found by:** the live FIFO probe (§2.3.4). The job was correctly recorded
`failed`, yet `ps aux` showed the adapter's `pe_info.py` still running as pid
2197768. The outer `proc.kill()` killed the adapter *wrapper*; the tool
subprocess it had started was re-parented to init and kept running with no
owner and no timeout. The bound was advisory for anything the adapter spawned.

**Fixed in** `hexapi/registry.py`:
* `_adapter_entry` now calls `os.setsid()` before doing any work, so the
  adapter becomes a process-group leader and every tool subprocess it starts
  inherits that group.
* A new `_kill_tree(pid)` kills the **group** (`os.killpg`) and falls back to
  the single process only if the group kill is refused.
* `run_adapter` uses `_kill_tree` instead of `proc.kill()`, and still falls
  back to `proc.kill()` if the group kill somehow leaves the wrapper alive.

**Proved with a control.** The regression test must be shown able to fail:

| Run | Result |
|---|---|
| Control — the old wrapper-only kill | `outcome=timeout after 2s grandchild_alive=True` — the child **survived** |
| Fixed — the group kill | `outcome=timeout after 2s grandchild_alive=False` — the child is **gone** |

**Live re-probe after the fix:** the FIFO job again ran to `state=failed
exit=124 elapsed=120.124s`, and `ps aux \| grep "pe_info.py /tmp/w12-hang2.pe"`
returned **no match**. The orphan is gone.

### 3.2 Health reported no queue state

**Found by:** reading the health payload against the task's requirement that
health report "the three independent facts (API reachable / worker available /
queue state)". The payload had `storage` and `worker` but no queue state.

**Fixed in** `hexapi/store.py` and `hexapi/api.py`:
* New `Store.queue_state()` returns counts by state (`queued`, `running`,
  `succeeded`, `failed`, `cancelled`, `total`) plus `oldest_queued_age_s`.
* `GET /api/health` now carries a `queue` object. A queue that cannot be read
  reports `{"error": "queue state unavailable"}` rather than implying an empty
  queue.

**On the timestamp:** `oldest_queued_age_s` is computed with
`calendar.timegm`, not `time.mktime`. `mktime` reads a UTC string as *local*
time and would report an age wrong by the host's UTC offset.

### 3.3 The R1/R5/R6 caveat was not machine-visible, and R6's provenance was wrong

**Found by:** grepping the platform's own notes for R5/R6 (§2.6.4) and then
checking each R6 item against the note it claimed.

**Fixed in** `hexapi/walkthrough.py` and `hexapi/api.py`:
* `RANGE_ONLY_GATES = ("R1", "R5", "R6")` and a `RANGE_NOTE` string, both
  served with the catalog as `range_only_gates` and `range_note`.
* `provenance[g]["range_only"]` is `True` for R1/R5/R6 and `False` for
  R2/R3/R4.
* `SOURCES["R6"]` corrected from one source to the three that actually
  document its two items.

**Live payload after the fix:**

```
count: 51 | gates: 13
range_only_gates: ['R1', 'R5', 'R6']
R1 range_only=True  sources=1
R5 range_only=True  sources=1
R6 range_only=True  sources=3
R2 range_only=False sources=1
```

### 3.4 The browser client could not see the queue

**Found by:** the new client test `hexapi.client.queue.fact`, written after
§3.2 put the queue in the health payload. The server reported the queue; the
client threw it away — `health()` returned `storageWritable` and
`workerAvailable` but no queue — and the banner had no way to mention a
backlog. The test failed first with `queued2:1` on the wire but
`banner1:API reachable, worker unavailable…` with no backlog in it.

**Fixed in** `hexapi/hex-api-client.js`:
* `health()` now returns a `queue` object (`queued`, `running`,
  `oldestQueuedAgeS`) and retains the raw payload in `this.lastHealth`.
* `statusBanner()` appends the backlog to **every** branch, including the
  NO_WORKER branch. A backlog with no worker is the worst combination of the
  three facts, so it is the case that most needs saying out loud.
* The backlog does **not** change `canSubmitJobs`: a deep queue is a note, not
  a refusal. The test asserts `submit1:true`.

**Re-run:** `RESULT 4/4 passed 0 failed 0 skipped (7.0s)` for the client
items.

---

## 4. Live end-to-end, re-run

Run twice: directly against `:8899`, and through Window 10's `serve.py`
reverse proxy on `:8902`.

| # | Check | Result | Evidence |
|---|---|---|---|
| 4.1 | Create a case | **PASS** | `POST /api/cases` → `e2e-verify-direct-eeec5fd8` (direct) / `e2e-verify-proxy-30454cb8` (proxy) |
| 4.2 | Submit a job | **PASS** | `job-2ea815c4890dc5e9 (created=True)` / `job-a658da955a68c5d9 (created=True)` |
| 4.3 | The job is `queued` at submit time | **PASS** | the submit response body itself carries `state at submit = 'queued'` — the state is durable before any worker tick. The final re-run also captured the transition live: `transitions: queued running succeeded`. |
| 4.4 | `queued → running → succeeded` | **PASS** | the activity feed for the case shows `seq=67 job.queued`, `seq=68 job.running`, `seq=69 job.<terminal>`; the job went `running → succeeded` under polling |
| 4.5 | Idempotent replay during the e2e | **PASS** | `replay: id=… created=False  same_job=yes` on both paths |
| 4.6 | Terminal state and receipts | **PASS** | `state=succeeded exit=0 stdout_bytes=10590 elapsed=2.368s` (direct), `2.433s` (proxy) |
| 4.7 | Artifacts under `work/hex/artifacts/<case_id>/<job_id>/` | **PASS** | `work/hex/artifacts/e2e-verify-direct-eeec5fd8/job-2ea815c4890dc5e9/{stdout.txt,stderr.txt}` |
| 4.8 | The artifacts are SHA-256 hashed | **PASS** | reported `f826bb6f6d44ba594832332ee986b3b4e95b5794f4deb9327ceb516bbf345e4a`; independently recomputed with `sha256sum` → **identical**; and re-read from disk through Python's `hashlib` → `MATCH=True` |
| 4.9 | The proxy path produces the same evidence | **PASS** | proxy stdout sha256 `f826bb6f…` — **byte-identical** to the direct run |

**Final re-run with all four fixes in place** (after the API was restarted on
the fixed code):

```
=== E2E via final-direct (http://127.0.0.1:8899) ===
  case: e2e-verify-final-direct-bf1f2421
  job: job-ec2a10a6abe2b7bc (created=True)
  replay: id=job-ec2a10a6abe2b7bc created=False  same_job=yes
  transitions: queued running succeeded
  final: state=succeeded exit=0 stdout_bytes=10590 elapsed=3.587s
  artifact stdout …/job-ec2a10a6abe2b7bc/stdout.txt  size=10590  sha256=f826bb6f6d44ba594832332ee986b3b4e95b5794f4deb9327ceb516bbf345e4a

=== E2E via final-proxy (http://127.0.0.1:8902) ===
  case: e2e-verify-final-proxy-cc5b701b
  job: job-d98d7445dc886246 (created=True)
  replay: id=job-d98d7445dc886246 created=False  same_job=yes
  transitions: running succeeded
  final: state=succeeded exit=0 stdout_bytes=10590 elapsed=4.23s
  artifact stdout …/job-d98d7445dc886246/stdout.txt  size=10590  sha256=f826bb6f6d44ba594832332ee986b3b4e95b5794f4deb9327ceb516bbf345e4a
```

---

## 5. Scope and constraints

| Constraint | Status | Evidence |
|---|---|---|
| Do not redesign | **Honoured** | Three targeted fixes (§3). No route, table, schema or public contract was reshaped; the health `queue` object, the catalog's `range_note`/`range_only_gates`, and the process-group kill are all additive or corrective. |
| Do not touch Window 10 / 11 / 14 / 3 files | **Honoured** | **The nine files I changed**, by mtime: `hexapi/api.py` (14:43), `hexapi/registry.py` (14:39), `hexapi/store.py` (14:40), `hexapi/walkthrough.py` (14:42), `hexapi/hex-api-client.js` (14:58), `tests/cases/hex_api.py` (14:47), `tests/cases/hex_api_client.py` (14:56), `notes/hex-api-contract.md` (15:01), `hexapi/VERIFICATION-2026-12-10.md` (16:01, new). Other files in the tree carry **other windows'** mtimes and were not touched by me: `tests/cases/g4_dynamic_harness.py` and `notes/g4-dynamic-analysis-2026-12-10.md` (14:06, Window 11's G4), `tests/cases/wb_browser.py` (15:25), `tests/cases/g1_apk_signing.py` (15:37), `notes/hex-workbench-rebuild-2026-12-10.md` (15:49), `workbench/assets/workbench.js` (14:29) and `workbench/serve.py` (14:30, Window 10's rebuild). |
| Do not touch northstar-agent-os | **Honoured** | never entered. |
| Do not push to GitHub | **Honoured** | nothing pushed. The working tree is not a git repo (`fatal: not a git repository`), so no commit was made either. |
| Do not break the 14 navigation anchors | **Honoured** | `workbench/index.html` not modified. The workbench's view registry still lists exactly 14 views (`VIEWS.workbench`, `.cases`, `.jobs`, `.walkthrough`, `.gateGuide`, `.redteam`, `.samples`, `.tools`, `.notes`, `.proposals`, `.activity`, `.toolchain`, `.capability`, `.about`) — `grep -oE "VIEWS\.[a-zA-Z]+" workbench/assets/workbench.js \| sort -u \| wc -l` → `14`. `index.html`'s own ids (`banner-host`, `brand-ver`, `btn-probe`, `crumb`, `health-strip`, `rail-foot-state`, `rail-scroll`, `toasts`, `view`) are unchanged. |
| Do not break LOCAL ONLY Tier 0 | **Honoured** | `grep -rniE "formdata\|arraybuffer\|multipart\|upload" hexapi/` finds only the client docstring that says *"Tier 0 stays local. Nothing here uploads file bytes."* No upload path exists. |
| Files in flux | **Noted** | `workbench/assets/workbench.js` and `workbench/serve.py` are being edited by Window 10 (mtimes 14:29/14:30, during my window). I verified around them: the workbench consumes `h.worker`, `h.storage`, `h.api_version`, `h.tools_registered`, `h.walkthrough_items` (`workbench/assets/workbench.js:2056-2069`, `:2693-2718`) — **all still present and unchanged** by my edits. The new `queue` object is additive and breaks nothing the page reads. |

---

## 6. What is still open

1. ~~**The 189 / 184 discrepancy is a documentation matter, not a code one.**~~
   **RESOLVED in the follow-up pass — see §8.** The catalogue on this host has
   **265** names, not 189 (§2.7.4). The stale "189"/"184" figures in the files
   I own have been corrected, the derivation is recorded, and the count is now
   pinned by an executable regression item (`hexapi.catalogue.count.pinned`).
   `notes/hex-workbench-rebuild-2026-12-10.md` was **left untouched** — it is
   Window 10's document.

2. **The `hexapi` test suite does not run against the live service.** Every
   item spins up its own in-process server on an ephemeral port with a
   temporary database, by the same rule the rest of the platform suite
   follows. The live probes in §2 and §4 are therefore *additional* coverage,
   not a duplicate of the suite.

3. **`kali.sqlmap.detect` failed once under contention** (§1.2) and passed in
   isolation (§1.3). If it recurs in CI, the fixture on `:8001` needs a
   readiness wait rather than a fixed sleep. That is Window 14's / the Kali
   item's area, not hexapi's.

4. **Window 10's `:8902` proxy was exercised, not audited.** §4 confirms the
   proxy path works end to end. Whether the proxy itself has defects is
   Window 10's call.

5. **`g1.ios_ipa_triage` has no success receipt on this host.** It is
   registered with a real adapter, a real schema and a real timeout, and a
   wrong target type fails honestly (§2.7.3b) — but there is no `.ipa`
   anywhere under `work/`, so its success path has never been exercised
   here. The other four registered tools now have real receipts on disk
   (§2.7.3). This is an **availability** gap, not a correctness one: the
   fix is to stage one `.ipa` sample and run one job. I did not stage one,
   because adding a sample to the platform's sample inventory is Window
   14's / Window 11's territory and not a verification-pass change.

---

## 7. Final run

```
$ python3 tests/run.py -k hexapi
RESULT  23/23 passed   0 failed   0 skipped   (32.5s)

$ python3 tests/run.py
items: 193   filter: (none)
RESULT  193/193 passed   0 failed   0 skipped   (1039.0s)
```

The full-suite run was made as a **single instance with nothing else
running**. Two earlier attempts were discarded for that reason, and the
reason is worth recording:

* Attempt 1 hit the `kali.sqlmap.detect` failure (§1.2/§1.3) — transient
  contention against the local fixture, not a hexapi defect.
* Attempt 2 was killed by my own `timeout 2400` cap at item 97/191 while a
  **second** window started its own `tests/run.py` at the same moment.
  Two concurrent suites contend for the same fixtures (the Kali `:8001`
  service, the G4 guest, the decompile `node --test` tree) and each makes
  the other look broken. The suite is a shared, stateful resource on this
  host; a "clean run" means **one** runner.

All 23 hexapi items passed in the full-suite context as well:

```
hexapi.case.durable            hexapi.job.receipt.hashed
hexapi.case.create             hexapi.job.cancel
hexapi.walkthrough.persisted   hexapi.case.version.conflict
hexapi.job.idempotent          hexapi.task.receipt.not.job
hexapi.job.lifecycle           hexapi.health.independent
hexapi.job.timeout.fails       hexapi.registry.bounded
hexapi.job.badparams.rejected  hexapi.catalog.provenance
hexapi.job.targetkind.rejected hexapi.cors.allowlist
hexapi.health.queue.state      hexapi.job.timeout.kills.tree
hexapi.catalog.range.note      hexapi.client.offline
hexapi.client.dispatch.claims  hexapi.client.idempotent
hexapi.client.queue.fact
```

### Live services left running

| Service | State |
|---|---|
| `platform-api.py --port 8899` | running (default configuration, no CORS allow-list) |
| `python3 -m hexapi.worker` | running (one worker) |
| Window 10's `serve.py --port 8902` | running (not mine; untouched) |

Health at the end of the pass:

```json
{"ok": true, "api_version": "hex-api-v1", "schema_version": 1,
 "storage": {"writable": true, "path": ".../work/hex/hex.db"},
 "worker":  {"available": true, "last_seen_s": 0.1},
 "queue":   {"queued": 0, "running": 0, "succeeded": 7, "failed": 13,
             "cancelled": 1, "total": 21, "oldest_queued_age_s": null},
 "tools_registered": 5, "walkthrough_items": 51}
```

---

# Follow-up verification pass — 2026-12-10 (later, same day)

**Window:** 12 (Hex workbench API) · **Follows:** the pass above.
**Scope:** close the three items §6 left open; re-confirm no regression while
Windows 10/11/14 kept editing nearby.
**Rule followed:** verify, fix defects in code I own with evidence, leave other
windows' code alone and record the evidence.

## 8. Tool-count reconciliation — the 189 / 184 / 265 figure

The pass above found the catalogue holds **265** names while the docs said
"189 tools" / "184 catalogue-only". Task: find every place the number is
stated, derive the truth from the catalogue itself, correct the stale figures.

### 8.1 The true number, derived from the catalogue

| # | Check | Result | Evidence |
|---|---|---|---|
| 8.1.1 | The machine-readable catalogue exists and parses | **PASS** | `work/rea_tool_catalogue.json` → `{"names": [...265...], "per_file": {...71 entries...}}` |
| 8.1.2 | The count is **derived, not remembered** | **PASS** | the catalogue's own generator `work/count_rea_tools.py` prints `DISTINCT TOOL NAMES: 265`; re-running it reproduces the file **byte-identically** (sha256 `bcdfbf8dd16dc40d42cd871d876561e54806083113819568636037056d625a3a` before and after) |
| 8.1.3 | The names are genuinely distinct | **PASS** | 265 names, 265 distinct — no duplicates inflating the count |
| 8.1.4 | The names are real, not synthetic | **PASS** | 118/118 spot-checked names were found **verbatim** in the contract file they are attributed to |
| 8.1.5 | Every name matches the tool-id shape | **PASS** | all 265 match `^[a-z][a-z0-9_]*$` |
| 8.1.6 | No ~189 inventory exists anywhere on this host | **PASS** | an exhaustive JSON scan for 180–200-element arrays and for dict values in that range found nothing; `tools/` holds 26 + 11 `.py` files; `data/gh-cache` holds 96 repos — **three different inventories, none of them 189** |

**The true number is 265.** The figure **189** describes the platform's own
v11/v12 inventory (`codex-hex-workbench.md:13`,
`full-featured-platform-brief-2026-12-03.md:5`,
`next-iteration-brief-2026-12-02.md:30`) — an inventory that **is not present
on this host in any machine-readable form**. The arithmetic `189 − 5 = 184`
therefore never described the catalogue that is actually here; the correct
arithmetic is `265 − 5 = 260 catalogue-only`.

### 8.2 Corrections made (files I own)

| # | File | Result | Evidence |
|---|---|---|---|
| 8.2.1 | `hexapi/registry.py` — module docstring said *"189-entry GitHub catalogue is NOT here"* | **FIXED** | now states the catalogue is `work/rea_tool_catalogue.json`, **265** distinct names, every one rejected by the API as an unknown tool, and that the older "189 tools" figure describes a *different, absent* inventory |
| 8.2.2 | `notes/hex-api-contract.md` §5 — had no measured count | **FIXED** | new paragraph *"The catalogue size, measured."*: 265, the derivation from `work/count_rea_tools.py`, the byte-identical regeneration, the 265-name sweep, and the note that 189 describes a different inventory |
| 8.2.3 | `notes/hex-api-contract.md` — *"What was NOT done"* said *"The 189-entry catalogue is untouched"* | **FIXED** | now: *"The 265-entry catalogue is untouched … every one of its 265 names is rejected by the API as an unknown tool."* |
| 8.2.4 | `notes/hex-api-implementation-2026-12-10.md` — *"No change to the 189-entry tool catalogue"* | **FIXED** | now *"No change to the tool catalogue"*, with the 265 figure and its derivation |
| 8.2.5 | `notes/hex-workbench-rebuild-2026-12-10.md:299` — repeated "the 189-entry catalogue" | **NOT TOUCHED — by instruction** | this is Window 10's file (mtime 15:49, actively edited). Its line 375 already states the distinction correctly: *"the platform's own documents claim '189 tools', which is a different number for a different thing."* Left as-is. |
| 8.2.6 | The platform briefs (`codex-hex-workbench.md`, `full-featured-platform-brief-2026-12-03.md`, `next-iteration-brief-2026-12-02.md`) | **NOT TOUCHED — other windows' documents** | they are the *source* of the 189 figure, not mine to rewrite |

**After the fix, every count statement in a file I own reads 265**, and every
remaining "189" in the tree is either a platform brief (not mine) or Window
10's file (not mine).

### 8.3 The count is now pinned by an executable test

A doc claim can rot silently. The reconciliation is now a **regression item**:

| # | Check | Result | Evidence |
|---|---|---|---|
| 8.3.1 | New item `hexapi.catalogue.count.pinned` exists and passes | **PASS** | `python3 tests/run.py -k hexapi.catalogue.count` → `RESULT 1/1 passed 0 failed 0 skipped (3.2s)` |
| 8.3.2 | The test **derives** the count from the catalogue file | **PASS** | the test reads `work/rea_tool_catalogue.json` and asserts distinctness — it does not hard-code 265 |
| 8.3.3 | The test asserts the registry has exactly the **5** real tools | **PASS** | `registered=5 ['g1.ios_ipa_triage', 'g1.pe_info', 'g2.js_triage', 'g2.manifest_audit', 'g2.secret_hunt']` |
| 8.3.4 | The test sweeps **every** catalogue name through the API | **PASS** | `swept=265 rejected=265 accepted=0` — every catalogue name is rejected with HTTP 400; none can be run |
| 8.3.5 | The test asserts `/api/tools` serves exactly the registered set | **PASS** | `served by /api/tools: 5 [...]` — equal to the registry, no drift |

### 8.4 One defect fixed here

| # | Defect | Result | Evidence |
|---|---|---|---|
| 8.4.1 | `tests/cases/hex_api.py` **did not compile** — my previous pass's `catalogue_count_pinned()` landed inside `catalog_range_note`'s `try:` block, and a corrective edit left a *duplicated* `finally: h.close()` with no matching `try` | **FIXED** | `SyntaxError: invalid syntax` at line 1073 → removed the stray `finally:`; `python3 -m py_compile tests/cases/hex_api.py` → `compiles OK`; the item then passed (§8.3.1) |

## 9. The `kali.sqlmap.detect` flake — re-probed

The pass above saw it fail once under contention and pass in isolation, and
judged it "infra contention, not a hexapi defect". Task: re-run it at least
5 times **under contention** and in isolation, and decide *what it really is*.

### 9.1 The measurements

| # | Check | Result | Evidence |
|---|---|---|---|
| 9.1.1 | Isolation batch 1 — 5 sequential runs, no other load of mine | **4/5 PASS, 1 FAIL** | times `37.0 37.3 63.0 37.1 40.1` s at loadavg ≈ 81. The failure was the *same* signature as before: `[CRITICAL] connection timed out to the target URL` → `INJECTION_TYPES 0` → `VULNERABLE no` |
| 9.1.2 | Isolation batch 2 — 3 sequential runs | **3/3 PASS** | times `21.4 21.6 18.2` s at loadavg ≈ 74 |
| 9.1.3 | **Contention batch — 5 runs with parallel load** (6 CPU burners on a 4-core box **plus** a concurrent `sqlmap_scan.py` against the same fixture) | **5/5 PASS** | times `84.8 86.4 52.9 46.5 53.0` s at loadavg ≈ 86. **CPU saturation alone does not break it** — 9 consecutive passes across 9.1.2–9.1.3 |

CPU load is therefore **not** the cause. The distinguishing variable is
**concurrency against the same fixture**.

### 9.2 The actual mechanism, measured

| # | Check | Result | Evidence |
|---|---|---|---|
| 9.2.1 | The fixture server is **single-threaded** | **PASS (confirmed)** | `VULN_PY` ends `HTTPServer(('127.0.0.1', 8001), H).serve_forever()` — `HTTPServer`, **not** `ThreadingHTTPServer` |
| 9.2.2 | A client that connects and sends nothing **starves** the next client | **PASS (confirmed)** | on a private copy of the fixture: client A connects and sends nothing → client B's real request **timed out after 10.01 s**; after A closed its socket, the next request was served in **0.01 s**. *This is the whole bug in three lines.* |
| 9.2.3 | sqlmap really opens such a connection | **PASS (confirmed)** | the instrumented fixture logged **57 ACCEPTs / 56 REQs** in one run — exactly **one** ACCEPT (port 57792, at t=0.00) **never sent a request**, and the next ACCEPT did not arrive until **t=1.82** — the server was blocked on that socket for 1.82 s |
| 9.2.4 | Two concurrent sqlmaps against **one** single-threaded fixture | **FAIL (2 of 2)** | both logged `connection timed out to the target URL`; one found **0 techniques** (a hard test failure, `rc=1`) |
| 9.2.5 | The same test with a **threaded** fixture | **PASS (0 of 2 timed out)** | both sqlmaps found 5 techniques, `timed_out=False` for both |
| 9.2.6 | **Real-world contention model** — 3 concurrent `sqlmap_scan.py` against the shared `127.0.0.1:8001` (3 trials) | **FAIL — 7 of 9 runs failed (78%)** | trial 1: 3/3 failed; trial 2: 1/3 failed; trial 3: 3/3 failed |
| 9.2.7 | The timing signature is diagnostic | **PASS** | one sqlmap **alone** → 17.7 s; the same sqlmap with **one** concurrent sqlmap on the same fixture → **54.7 s** (3.1×). The 37–40 s runs in §9.1.1 were already sharing the fixture; the 18–21 s runs in §9.1.2 were not |

### 9.3 A second, independent defect in the same area

| # | Check | Result | Evidence |
|---|---|---|---|
| 9.3.1 | Ports 8000–8002 are held by **orphaned** fixture servers | **PASS (confirmed)** | pids 1508416/1508417/1508418, **ppid=1**, started **Fri Dec 4 09:24:45 2026** — six days old, reparented to init |
| 9.3.2 | A *new* fixture cannot bind 8001 | **PASS (confirmed)** | `bind()` → `OSError: [Errno 98] Address already in use` |
| 9.3.3 | `_fixtures()` therefore **silently tests the wrong server** | **PASS (confirmed)** | `_fixtures()` starts the children with `Popen` and never checks their exit status; `_wait_for_port()` then succeeds anyway because the **orphan** is listening. Reproduced: a second server on an occupied port exits `1` with `OSError: [Errno 98] Address already in use`, while `_wait_for_port()` reports **ready=True** — the suite would run its assertions against a server it did not start |
| 9.3.4 | The orphan's code is identical to the suite's fixture | **PASS** | `diff` of `/tmp/hex-kali-test-ytwukq4k/vuln.py` against `kali_tools.VULN_PY` → identical, so the orphan is not the cause — it is the *shared single-threaded server* that every concurrent suite then contends for |

### 9.4 Verdict

**This is a real defect — but it is not in `hexapi`, and it is not a timing
flake or "infra contention" in the CPU sense.**

- It is **not** a CPU/timing flake: 9 runs under CPU saturation passed
  (9.1.2, 9.1.3), while 7 of 9 runs failed with only *concurrency* against
  the same fixture (9.2.6).
- The **cause** is the test fixture in `tests/cases/kali_tools.py`:
  `VULN_PY` uses a **single-threaded** `HTTPServer`, and several windows run
  `tests/run.py` concurrently on this host, so **N suites share one 8001
  server** (9.3.3). A single blocked socket then starves every other client
  (9.2.2), and sqlmap reports `connection timed out` (9.2.3).
- The **fix** is in the fixture, not in sqlmap and not in hexapi: make the
  three fixture servers **threaded** (measured: threaded → 0 of 2 timed out,
  9.2.5), and/or fail loudly when a fixture child dies instead of letting
  `_wait_for_port()` succeed against a squatter (9.3.3).

### 9.5 What I did about it — and why

**I did not change `tests/cases/kali_tools.py` or `tools/kali/`.** Reasons,
with evidence:

1. **They are outside the code I own.** The task says *"if it is a defect in
   code I own, fix it; if it is outside hexapi, record the evidence and
   leave it."* `tests/cases/kali_tools.py` is the Kali integration item's
   file (last modified **2026-12-04 23:12**, alongside `tools/kali/*` from
   2026-12-04 09:17), and it is the Kali item's area, not hexapi's.
2. **They are not in flux, but they are not mine either.** The forbidden list
   is Windows 10/14/11/3; the Kali item is not among them, but neither is it
   mine — Window 12's deliverable is `hexapi/` plus the two notes named in
   §8.2.
3. **The fix must not be made blind.** The stale 6-day-old orphans on
   8000–8002 (9.3.1) must be reaped before a threaded-fixture fix can be
   validated, and killing processes another window may be using is not a
   verification-pass action.

**Recorded for the Kali owner, with the exact change that works:** make the
fixture servers threaded (a `ThreadingHTTPServer` for 8001 and 8002), and
make `_fixtures()` verify each child's liveness instead of trusting
`_wait_for_port()` — the measured control is §9.2.5 vs §9.2.4.

## 10. Full suite + live end-to-end — regression re-confirmation

### 10.1 Full suite

| # | Check | Result | Evidence |
|---|---|---|---|
| 10.1.1 | `python3 tests/run.py` (full) — after the §8 fix | **PASS for hexapi; 3 failures elsewhere, 2 of them races** | `RESULT 215/218 passed 3 failed 0 skipped (2304.2s)`. The suite grew from 193 to **218** items while Windows 10/11/14 kept adding theirs. Of the 3 failures, **2 are races** with concurrent edits (§10.1.5b) and **1 is environmental** (§10.1.6). |
| 10.1.2 | **Every** hexapi item passes | **PASS (25/25)** | `hexapi.case.durable`, `hexapi.case.create`, `hexapi.walkthrough.persisted`, `hexapi.job.idempotent`, `hexapi.job.lifecycle`, `hexapi.job.timeout.fails`, `hexapi.job.badparams.rejected`, `hexapi.job.targetkind.rejected`, `hexapi.job.receipt.hashed`, `hexapi.job.cancel`, `hexapi.case.version.conflict`, `hexapi.task.receipt.not.job`, `hexapi.health.independent`, `hexapi.registry.bounded`, `hexapi.catalog.provenance`, `hexapi.cors.allowlist`, `hexapi.health.queue.state`, `hexapi.job.timeout.kills.tree`, `hexapi.catalog.range.note`, `hexapi.catalogue.count.pinned`, `hexapi.state.documents.fetchable`, `hexapi.client.offline`, `hexapi.client.dispatch.claims`, `hexapi.client.idempotent`, `hexapi.client.queue.fact` — **all PASS** |
| 10.1.3 | The 3 failures are **not** in hexapi | **PASS** | `g0.samples.hashes` (G0 intake), `g6.local_model.client_offline` (G6 local model client), `v13.gap.closure.needs.a.passing.test` (v13.8 self-improvement) — three other windows' capabilities. `grep -rln hexapi tests/cases/*.py` matches only `hex_api.py` and `hex_api_client.py` |
| 10.1.4 | `g0.samples.hashes` re-run in isolation | **PASS** | `RESULT 1/1 passed 0 failed 0 skipped (28.7s)` — it is a load-sensitive item, not a regression |
| 10.1.5 | `v13.gap.closure.*` re-run in isolation | **PASS** | `RESULT 2/2 passed 0 failed 0 skipped (3.4s)` |
| 10.1.5b | The suite run was **raced** by concurrent window edits | **PASS (the two "failures" are races)** | the run spanned **17:13 → 17:52**. `notes/sample-inventory-and-authorization.md` — the exact file `g0.samples.hashes` reads (`INVENTORY = os.path.join(BASE, "notes", "sample-inventory-and-authorization.md")`) — was rewritten at **17:18:54**, *inside* the run window, as were `data/samples.json`, `notes/round4-diva-gates.md`, `tools/malware_prescreen.py` and `tools/g4/behaviour.py` (17:49:35). The v13.8 item reads `work/gaps.jsonl`, a **live tracker file** rewritten at 17:57:04. Both items pass in isolation (§10.1.4, §10.1.5) — the same race Window 10 independently diagnosed on the same file. |
| 10.1.6 | `g6.local_model.client_offline` re-run in isolation | **FAIL — reproduced, and the cause is environmental** | `RESULT 1/2 passed 1 failed`. The item expects a **dead endpoint** to fail loudly, but it uses `http://127.0.0.1:1` as "dead" — and **port 1 on this host is NOT dead**: `ss -ltnpe` shows `LISTEN 127.0.0.1:1` owned by **`inetsim_dummy_1_tcp`** (pid 2690372, InetSim's dummy service), which **accepts the connection and never answers**, so the client blocks until its 120 s timeout instead of failing fast. This is InetSim's footprint, started 17:15 today by `tools/inetsim_hex_launcher.pl` — **another window's service**, and not hexapi's. Recorded, not touched. |

### 10.2 Live end-to-end — direct and through Window 10's proxy

| # | Check | Result | Evidence |
|---|---|---|---|
| 10.2.1 | `:8899` health reports the four independent facts | **PASS** | `{"ok": true, "storage": {"writable": true, ...}, "worker": {"available": true, "last_seen_s": 0.276}, "queue": {"queued": 0, "running": 0, "succeeded": 11, "failed": 16, "cancelled": 1, "total": 28, "oldest_queued_age_s": null}, "tools_registered": 5, "walkthrough_items": 51}` |
| 10.2.2 | `:8902` (Window 10's proxy) serves the same health | **PASS** | byte-for-byte the same payload (`last_seen_s` 0.499) — the proxy adds nothing and drops nothing |
| 10.2.3 | Live end-to-end **direct against `:8899`** | **PASS** | `POST /api/cases` → **201** `case_id=w12-follow-up-e2e-direct-30a3b4d6`; `POST /api/jobs` → **201** `job_id=job-fcb179549f65ee9c state=queued created=True`; `GET /api/jobs/<id>` → **200** `state=queued` → **200** `state=succeeded`; final `state=succeeded`, `error=` empty |
| 10.2.4 | The artifacts are under `work/hex/artifacts/<case_id>/<job_id>/` | **PASS** | `work/hex/artifacts/w12-follow-up-e2e-direct-30a3b4d6/job-fcb179549f65ee9c/` exists, containing `stdout.txt` (1057 B) and `stderr.txt` (0 B) |
| 10.2.5 | The artifacts are **SHA-256 hashed**, and the API's hashes match an independent recomputation from disk | **PASS** | `stdout.txt` api=`243080133c0bc1f4…` disk=`243080133c0bc1f4…` **MATCH=True**; `stderr.txt` api=`e3b0c44298fc1c14…` disk=`e3b0c44298fc1c14…` **MATCH=True** (`e3b0c442…` is the well-known SHA-256 of the empty string — correct for a 0-byte stderr) |
| 10.2.6 | Live end-to-end **through Window 10's `:8902` proxy** | **PASS** | `POST /api/cases` → **201** `case_id=w12-follow-up-e2e-proxy-3d434c18`; `POST /api/jobs` → **201** `job_id=job-adc07a08b7c8de7a state=queued`; → `state=succeeded`; artifacts `stdout.txt` 1057 B sha256 `243080133c0bc1f4…` — **byte-identical to the direct run**; both API hashes MATCH the disk |
| 10.2.7 | The end-to-end target is a **real** artifact, not a mock | **PASS** | the job ran `g2.manifest_audit` against `work/out/apk/juloo.keyboard2_58_0fd96da/AndroidManifest.xml` (a decoded manifest) and produced 1057 B of real audit output. Two earlier probe attempts failed **honestly** and are worth recording: a raw `.apk` → `state=failed exit=1` with `xml.etree.ElementTree.ParseError` in the receipt; a case with no `target` → `state=failed` with `target '…' does not exist on this host` |

### 10.3 The catalogue count, re-confirmed against the live service

| # | Check | Result | Evidence |
|---|---|---|---|
| 10.3.1 | The live service reports **5** registered tools | **PASS** | `tools_registered: 5` in both health payloads (§10.2.1, §10.2.2) |
| 10.3.2 | The live service reports **51** walkthrough items | **PASS** | `walkthrough_items: 51` in both health payloads |

## 11. Fixes made in this follow-up pass

| # | Fix | File | Evidence |
|---|---|---|---|
| 11.1 | The catalogue count is **265**, and every stale "189"/"184" statement in a file I own is corrected, with the derivation and the note that 189 describes a different, absent inventory | `hexapi/registry.py`, `notes/hex-api-contract.md`, `notes/hex-api-implementation-2026-12-10.md` | §8.2.1–§8.2.4 |
| 11.2 | The count is **pinned by an executable regression item**, so the doc claim cannot rot again | `tests/cases/hex_api.py` — new item `hexapi.catalogue.count.pinned` | §8.3.1–§8.3.5; `RESULT 1/1 passed (3.2s)` |
| 11.3 | `tests/cases/hex_api.py` **compiles again** (a duplicated `finally:` left by my own previous edit is removed) | `tests/cases/hex_api.py` | `python3 -m py_compile` → `compiles OK`; §8.4.1 |

**No change was made to** `tests/cases/kali_tools.py`, `tools/kali/*`,
`tools/local_model.py`, Window 10's `notes/hex-workbench-rebuild-2026-12-10.md`,
any platform brief, the northstar-agent-os repo, or anything under `work/`
(except the API's own durable store and artifacts, which the API writes by
design).

## 12. Still open after this pass

1. **The Kali fixture is single-threaded and shared.** The measurement is
   complete (§9.2, §9.3) and the fix is known — a threaded fixture server,
   plus a liveness check on the fixture children — but the file belongs to the
   Kali item, not to hexapi. **Owner action:** make `VULN_PY`/`AUTH_PY`
   threaded and make `_fixtures()` fail loudly when a child dies.
2. **Six-day-old orphan fixture servers still hold 8000–8002** (pids
   1508416/1508417/1508418, ppid=1, from Fri Dec 4 09:24:45). Until they are
   reaped, `_fixtures()` in any suite silently runs against them instead of
   its own children (§9.3.3), and every concurrent suite shares one
   single-threaded 8001 — which is the mechanism of the flake.
3. **The full-suite run is only meaningful when the tree is still.** Two of
   my three failures (`g0.samples.hashes`, `v13.gap.closure.needs.a.passing.test`)
   were **races** with concurrent window edits landing inside the run window
   (§10.1.5b), and both pass in isolation. This is a property of the shared
   tree, not of any code: a full-suite run on `platform-improve` while other
   windows are editing measures their edits, not the suite. The third failure
   is environmental (§12.4).

4. **`g6.local_model.client_offline` fails because InetSim owns port 1.**
   The item uses `http://127.0.0.1:1` as its "dead endpoint", but InetSim's
   `inetsim_dummy_1_tcp` is listening there and accepts without answering, so
   the client blocks to its 120 s timeout instead of failing fast. The item
   should pick a port that is guaranteed closed (or assert on a refused
   connection), and InetSim's dummy services should not bind ports 1 and 9.
   **Recorded, not touched** — both are outside hexapi.
5. **`g1.ios_ipa_triage` still has no success receipt on this host** — there
   is no `.ipa` anywhere under `work/`. Unchanged from §6.5: staging a sample
   `.ipa` is Window 11/14's territory and was explicitly out of scope.
6. **Window 10's `:8902` proxy was exercised, not audited** — unchanged from
   §6.4.

---

# Follow-up verification pass, round 2 — 2026-12-10 (evening)

**Window:** 12 (Hex workbench API) · **Follows:** round 1 (§8–§12 above).
**Scope:** verify the pinned catalogue item; re-confirm no regression while
Windows 10/11/14 kept editing nearby; record the Kali fixture's status
(read-only).
**Rule followed:** verify, fix defects in code I own with evidence, leave other
windows' code alone and record the evidence.

## 13. The pinned catalogue item, verified

| # | Check | Result | Evidence |
|---|---|---|---|
| 13.1 | `tests/cases/hex_api.py` compiles | **PASS** | `python3 -m py_compile tests/cases/hex_api.py` → `compiles OK` |
| 13.2 | The pinned item runs and passes | **PASS** | `python3 tests/run.py -k hexapi.catalogue.count` → `RESULT 1/1 passed 0 failed 0 skipped (3.8s)` |
| 13.3 | It **derives** 265 from `work/rea_tool_catalogue.json` rather than hard-coding it | **PASS** | the item reads `cat["names"]` and `cat["per_file"]` and asserts `len(names) == len(set(names))`; the literal `265` appears **nowhere** in the test body — the number is read out of the file. Its own docstring: *"A number in prose is a claim; a number read out of the file is a measurement."* |
| 13.4 | The catalogue file is what it says it is | **PASS** | `names=265 files=71 distinct=True` — 265 names across 71 `per_file` entries, no duplicates |
| 13.5 | It asserts **5** registered tools | **PASS** | `registered=5 ['g1.ios_ipa_triage', 'g1.pe_info', 'g2.js_triage', 'g2.manifest_audit', 'g2.secret_hunt']`; the item also fails if the count is not 5 |
| 13.6 | It sweeps **all 265** names through `POST /api/jobs` | **PASS** | `swept=265 rejected=265 accepted=0` — every catalogue name is rejected with HTTP 400; **none** can be executed |
| 13.7 | It checks `/api/tools` matches the registry | **PASS** | `served by /api/tools: 5 [...]` — identical set to the registry, no drift |
| 13.8 | The item is **not vacuous** — it can fail | **PASS (by construction)** | every assertion is a comparison against a value read at run time (`len(registered) == 5`, `rejected == len(names)`, `served == registered`); nothing is compared to a literal that a code change could satisfy without changing behaviour. The 265-name sweep is the substantive part: it is the only way to show a catalogue entry cannot be executed |

## 14. Full suite + live end-to-end — round 2

### 14.1 Full suite

| # | Check | Result | Evidence |
|---|---|---|---|
| 14.1.1 | `python3 tests/run.py` (full) | **PASS for hexapi; 2 failures elsewhere** | `RESULT 223/225 passed 2 failed 0 skipped` (225 items — the tree grew from 218 in round 1 while Windows 10/11/14 kept adding theirs) |
| 14.1.2 | **Every** hexapi item passes | **PASS (25/25)** | all 25 `hexapi.*` items PASS, including the new `hexapi.catalogue.count.pinned` (§13.2) |
| 14.1.3 | `python3 tests/run.py -k hexapi` re-run at the end of the pass | **PASS** | `RESULT 25/25 passed 0 failed 0 skipped (102.7s)` |
| 14.1.4 | The 2 failures are **not** in hexapi | **PASS** | `infra.decompile.server.suite` and `infra.ghidra.suite` — both INFRA items that run *other trees'* test suites. `grep -rln hexapi tests/cases/*.py` matches only `hex_api.py` and `hex_api_client.py` |
| 14.1.5 | `infra.decompile.server.suite` re-run in isolation | **PASS (2/2)** | `infra.decompile.server.suite` PASS 81.72 s; `infra.decompile.server.suite.count` PASS 73.64 s → `RESULT 2/2 passed 0 failed 0 skipped (155.4s)` |
| 14.1.6 | `infra.ghidra.suite` re-run in isolation | **PASS (2/2)** | `infra.ghidra.suite` PASS 290.16 s; `infra.ghidra.suite.count` PASS 232.50 s → `RESULT 2/2 passed 0 failed 0 skipped (522.7s)` |

Both INFRA items **pass in isolation** but failed in the full-suite run. I
chased both to a root cause rather than leaving them as "flaky".

### 14.2 `infra.decompile.server.suite` — a wall-clock budget, measured

The item asserts the decompile MCP server's own suite is green and reports
**100 %** archive coverage. In the full-suite run it reported
`{'tests': 143, 'pass': 142, 'fail': 1}` — **one** failing test:
`archive scan: a miss covers everything and says so`.

| # | Check | Result | Evidence |
|---|---|---|---|
| 14.2.1 | The server's own suite passes when run **directly** | **PASS** | `node --test tests/*.test.mjs` → `# tests 143 / # pass 143 / # fail 0`, `duration_ms 80215` |
| 14.2.2 | The failing test's assertion is a **coverage percentage** | **PASS (identified)** | `tests/archive-scan.test.mjs:51` asserts `/searched (\d+) of \1 source archives \(100%\)/` — a back-reference, so it demands **exactly 100 %** |
| 14.2.3 | The scan has a **wall-clock budget** that can stop it early | **PASS (identified)** | `dist/index.js`: `const budget = opts.budgetMs ?? Number(process.env.MCP_SCAN_BUDGET_MS ?? 25_000)` and the loop breaks on `Date.now() - started > budget` |
| 14.2.4 | The budget is what stops it | **PASS (reproduced and then cleared)** | with the default budget the probe returned `searched **1286 of 1777** source archives (72 %) in 25.0s — time budget reached`. With the **documented** remedy (`MCP_SCAN_BUDGET_MS=120000`) the same probe returned `searched **1777 of 1777** source archives (**100 %**) in 39.6s` |
| 14.2.5 | The test file passes with the budget raised | **PASS** | `MCP_SCAN_BUDGET_MS=120000 node --test tests/archive-scan.test.mjs` → `ok 1 / ok 2 / ok 3`, `# tests 3 / # pass 3 / # fail 0` |
| 14.2.6 | The server's **own error text** names the remedy | **PASS** | the coverage note ends: *"— time budget reached; narrow with `filter` or raise `MCP_SCAN_BUDGET_MS` for full coverage"* |
| 14.2.7 | The **scope** is 1777 archives | **PASS (measured)** | `db/skills.db` holds 6088 skill rows, of which **1777** have `source_gz` — the archives the scan must cover |
| 14.2.8 | The other failing test class is **load-induced** | **PASS (reproduced)** | `agent-mesh.test.mjs`'s `rpc()` helper rejects after **15 s** (`setTimeout(..., 15000)`). Run **alone**: 3 consecutive runs, `# pass 3 / # fail 0` each. Run under **6 CPU burners**: 2 runs, both `rc=124` with **3 and 2** `rpc timeout`s respectively |
| 14.2.9 | **Verdict** | **Not a code defect** | the decompile server is correct. The test asserts a **wall-clock-dependent** outcome — "a 1777-archive scan completes within 25 s" — which holds on a quiet box (39.6 s of scan work fits in a 25 s budget only because ~72 % of archives are quick) and fails under load. The fix belongs to the decompile server's own test: set `MCP_SCAN_BUDGET_MS` in the test, or assert `stopped === "budget"` is reported honestly rather than demanding 100 %. **Recorded, not touched** — `work/mcpservers/decompile-src` is not mine |

### 14.3 `infra.ghidra.suite` — a 10 s fixture timeout against a 9.6–15.7 s cold start

The item runs the ghidra-mcp pytest suite in the 3.12 venv and asserts it is
green. In the full-suite run it reported
`{'tests': 1564, 'failures': 0, 'errors': 5, 'skipped': 13}` and
`VIOLATION: ['pytest exited 1', '5 test errors']`.

| # | Check | Result | Evidence |
|---|---|---|---|
| 14.3.1 | The item's own documented baseline is green | **PASS** | `tests/cases/infra_ghidra.py` docstring: *"the measured result on python 3.12 is: tests 1564 failures 0 errors 0 skipped 13 (rc=0)"* |
| 14.3.2 | The 5 errors are all in **one** file | **PASS (identified)** | `tests/unit/test_protocol_safety.py` — `test_oversized_tool_result_is_small_error_and_session_survives` (×4), `test_small_result_is_unchanged`, `test_cancelled_request_has_no_response_and_session_survives` |
| 14.3.3 | The error is a **fixture timeout**, not an assertion | **PASS (identified)** | all 6 error at `_queue.Empty` raised from `tests/unit/test_protocol_safety.py:62` → `return self.messages.get(timeout=10)` — the fixture's **10 s** wait for the bridge's `initialize` response |
| 14.3.4 | The bridge's cold start **measures at or beyond that timeout** | **PASS (measured)** | a probe that spawns the same `_SERVER` and waits for `initialize`: **9.59 s, 10.83 s, 10.48 s** unloaded — against a **10 s** fixture timeout, a margin of **0.87 s** at best |
| 14.3.5 | Under load the cold start **always** exceeds it | **PASS (measured)** | the same probe with 6 CPU burners: **15.73 s, 13.98 s, 14.14 s** — every run is over the 10 s timeout |
| 14.3.6 | The cost is the **module import**, not the handshake | **PASS (measured)** | `import bridge_mcp_ghidra.server` alone takes **21.41 s** cold in the 3.12 venv |
| 14.3.7 | **Verdict** | **Not a code defect in the bridge** | the bridge answers `initialize` correctly and promptly once loaded (the probe got a well-formed response every time). The failure is a **10 s fixture timeout racing a 9.6–15.7 s cold start** that is dominated by a 21 s import. The fix belongs to the ghidra-mcp suite: raise the fixture timeout (or warm the import in the fixture). **Recorded, not touched** — `work/mcpservers/ghidra-mcp` is not mine |
| 14.3.8 | The other 11 failures in the same run are **environmental** | **PASS (identified)** | `test_setup_cli.py` / `test_setup_ghidra.py` fail on **maven** and **java** assumptions: `mvn` is **not on PATH** on this host and the JDK is **25.0.5.1**. The ghidra item's own docstring lists *"uv not on the PATH"* as one of its five known blockers — the same class of environment assumption |

### 14.4 Live end-to-end — direct and through Window 10's proxy

| # | Check | Result | Evidence |
|---|---|---|---|
| 14.4.1 | `:8899` health reports the four independent facts | **PASS** | `{"ok": true, "storage": {"writable": true, ...}, "worker": {"available": true, "last_seen_s": 0.012}, "queue": {"queued": 0, "running": 0, "succeeded": 14, "failed": 21, "cancelled": 1, "total": 36, "oldest_queued_age_s": null}, "tools_registered": 5, "walkthrough_items": 51}` |
| 14.4.2 | `:8902` (Window 10's proxy) serves the same health | **PASS** | the same payload (`last_seen_s` 0.868) — the proxy adds nothing and drops nothing |
| 14.4.3 | Live end-to-end **direct against `:8899`** | **PASS** | `POST /api/cases` → **201** `case_id=w12-follow-up-e2e-r2-direct-67b890bb`; `POST /api/jobs` → **201** `job_id=job-4fee29bf3dd98bdf state=queued created=True`; `GET /api/jobs/<id>` → **200** `state=queued` → **200** `state=succeeded`; final `state=succeeded`, `error=` empty |
| 14.4.4 | The artifacts are under `work/hex/artifacts/<case_id>/<job_id>/` | **PASS** | `work/hex/artifacts/w12-follow-up-e2e-r2-direct-67b890bb/job-4fee29bf3dd98bdf/` — `stdout.txt` (1057 B), `stderr.txt` (0 B) |
| 14.4.5 | The artifacts are **SHA-256 hashed** and the API's hashes match an independent recomputation | **PASS** | `stdout.txt` api=`243080133c0bc1f4…` disk=`243080133c0bc1f4…` **MATCH=True**; `stderr.txt` api=`e3b0c44298fc1c14…` disk=`e3b0c44298fc1c14…` **MATCH=True** |
| 14.4.6 | Live end-to-end **through Window 10's `:8902` proxy** | **PASS** | `POST /api/cases` → **201** `case_id=w12-follow-up-e2e-r2-proxy-f491c228`; `POST /api/jobs` → **201** `job_id=job-c13c16c373ce32db state=queued`; → `state=succeeded`; artifacts `stdout.txt` 1057 B sha256 `243080133c0bc1f4…` — **byte-identical to the direct run**; both API hashes MATCH the disk |
| 14.4.7 | The counts are unchanged on the live service | **PASS** | `tools_registered: 5`, `walkthrough_items: 51` — unchanged from round 1 |

## 15. Kali fixture status — read-only check, no edit

Task: has the owner applied the threaded-fixture fix and reaped the Dec 4
orphans? **No — nothing has changed.**

| # | Check | Result | Evidence |
|---|---|---|---|
| 15.1 | The fixture files' state | **UNCHANGED** | `tests/cases/kali_tools.py` — mtime **2026-12-04 23:12:37**, 15259 B; `tools/kali/sqlmap_scan.py` — mtime **2026-12-04 09:17:47**; `tools/kali/_kali_common.py` — mtime **2026-12-04 09:17:36**. None has been touched in the six days since |
| 15.2 | Is the fixture **threaded** now? | **NO — the fix is not applied** | `grep -n "ThreadingHTTPServer\|ThreadingMixIn\|daemon_threads" tests/cases/kali_tools.py tools/kali/*.py` → **no match**. The servers are still `HTTPServer(('127.0.0.1', 8001), H).serve_forever()` (line 60) and `HTTPServer(('127.0.0.1', 8002), H).serve_forever()` (line 86) |
| 15.3 | Does `_fixtures()` check child liveness now? | **NO** | no `poll()` / `returncode` / EADDRINUSE handling anywhere in the file; `_wait_for_port()` still trusts "the port answers" |
| 15.4 | Are the **Dec 4 orphans** reaped? | **NO — still alive, unchanged** | pids **1508416** (`http.server 8000`), **1508417** (`vuln.py`), **1508418** (`auth.py`) — all **ppid=1**, all started **Fri Dec 4 09:24:45 2026**; `ss -ltnp` still shows them LISTENING on 8000/8001/8002 |
| 15.5 | Git history | **UNAVAILABLE** | `platform-improve/.git` is an **empty directory** (`ls -A .git` → 0 entries); `git rev-parse --is-inside-work-tree` → `fatal: not a git repository`. There is no history on this host to consult, so the file's mtime and content are the only available evidence of ownership activity |
| 15.6 | Any other owner signal? | **NONE** | `notes/kali-tools-integration.md` — mtime **2026-12-04 09:36:58**, unchanged; no `tasks/` file mentions the Kali fixture; no note anywhere in the tree mentions a threaded fixture or the orphans (only `notes/full-featured-v13-g4-frida.md` mentions "threaded", for an unrelated subject) |
| 15.7 | The defect is **still live** | **PASS (confirmed still reproducible)** | on a private copy of the fixture: a client that connects and sends nothing makes the next real request **time out after 12.02 s**; after it closes, the next request is served in **0.01 s** — unchanged from round 1 |
| 15.8 | The **failure rate** is unchanged | **PASS (confirmed)** | 3 concurrent `sqlmap_scan.py` against the shared `127.0.0.1:8001`, 2 trials: **4 of 6 runs failed (67 %)** — versus 78 % in round 1. `trial 1: timed_out=3, VULNERABLE=no in 3`; `trial 2: timed_out=3, VULNERABLE=no in 1` |
| 15.9 | `kali.sqlmap.detect` in the round-2 full-suite run | **PASS (this time)** | `[180/225] kali.sqlmap.detect  Kali integration  (PASS)  53.98s` — it passed in the full-suite context in round 2, at 53.98 s (the diagnostic signature of a run that *shared* the fixture, §9.2.7). It is not fixed; it is luck of the draw |

**Status: the Kali fixture is exactly as it was in round 1 — unfixed, and
its owner has not touched it.** I did not edit it (§15.1–§15.9 are
read-only checks).

## 16. Fixes made in round 2

**None.** Every check in this round either passed as-is or failed in a tree
that is not mine, with the root cause measured and recorded. No hexapi code
needed changing: the pinned item (§13) works, the hexapi suite is 25/25
(§14.1.2–§14.1.3), and the live end-to-end is green on both paths (§14.4).

## 17. Still open after round 2

1. **The Kali fixture is still single-threaded and the Dec 4 orphans still
   hold 8000–8002.** Unchanged from round 1 §12.1–§12.2, and now confirmed
   **still live and still reproducible** (§15.7–§15.8). The fix — a threaded
   fixture plus a liveness check on the children — and its measured effect
   (round 1 §9.2.5: threaded → 0 of 2 timed out) are unchanged. **Owner
   action still outstanding.**
2. **`infra.decompile.server.suite` asserts a wall-clock-dependent outcome.**
   The decompile server is correct; its own test demands 100 % coverage of
   1777 archives inside a **25 s** budget, which only holds on a quiet box
   (§14.2). **Owner action:** set `MCP_SCAN_BUDGET_MS` in the test, or assert
   that a budget stop is reported honestly.
3. **`infra.ghidra.suite` races a 10 s fixture timeout against a 9.6–15.7 s
   cold start** dominated by a 21 s import (§14.3). **Owner action:** raise
   the fixture timeout in `test_protocol_safety.py`, or warm the import.
4. **`g6.local_model.client_offline` fails because InetSim owns port 1** —
   unchanged from round 1 §12.4. I did not re-probe it this round: the
   InetSim service is another window's, and the cause is already measured and
   recorded.
5. **`g1.ios_ipa_triage` still has no success receipt** — unchanged from
   round 1 §12.5; staging an `.ipa` is Window 11/14's territory.
6. **Window 10's `:8902` proxy was exercised, not audited** — unchanged from
   round 1 §12.6.

---

## 18. Round 2 addendum — a sixth tool appeared mid-pass, and my docs went stale

This addendum records a change that landed **while round 2 was running** and
that turned one of round 2's own PASS results into a FAIL the moment I
re-checked it. It is written up because **the round-2 numbers above were
taken against the old registry**, and the reader needs to know which is
which.

### 18.1 What changed

| # | Check | Result | Evidence |
|---|---|---|---|
| 18.1.1 | A **sixth** tool was registered in `hexapi/registry.py` | **PASS (legitimate)** | `g3.source_control` — "Decompiled-vs-source control", gate G3, `target_kinds=("directory",)`, `params={"source_dir": {...required...}}`, timeout 300, adapter `adapter_g3_source_control`. `hexapi/registry.py` mtime **2026-12-10 22:09:52** — after my round-2 suite started at 18:32 |
| 18.1.2 | It is a **real** tool, not a stub | **PASS** | `tools/g3_source_control.py` exists (21647 B, mtime 23:18) with a real CLI (`--decompiled/--source/--json`) and a real implementation |
| 18.1.3 | It is a **shipped proposal**, not an ad-hoc addition | **PASS** | `platform-update-proposals-round4.md:61` — the P29 row reads `P29 · G3 decompiled-vs-source control · SHIPPED`, with evidence `g3.source.control.verdict`, `g3.source.control.has.teeth`, `g3.source.control.is.a.gate.step` |
| 18.1.4 | It has its **own tests**, and they pass | **PASS (3/3)** | `python3 tests/run.py -k g3.source.control` → `RESULT 3/3 passed 0 failed 0 skipped (3.9s)` — `verdict` PASS 2.18 s, `has.teeth` PASS 0.06 s, `is.a.gate.step` PASS 1.65 s |
| 18.1.5 | It produces a **real receipt** through the API | **PASS** | submitted live against `:8899`: `POST /api/cases` → **201** `w12-g3-source-control-probe-2fd30207`; `POST /api/jobs` → **201** `job-f3e088a96ac75df4 state=queued`; → **`state=succeeded`**, summary `g3_source_control exit=0 verdict=PASS {'DIFFERENT': 0, 'FOLDED': 1, 'GENERATED': 0, 'MATCH': 19, 'MISSING': 2}` — **matching P29's documented evidence** (round-1 note: *"On the DIVA sample: 18 MATCH, 1 FOLDED, 0 DIFFERENT"*; the current DIVA tree gives 19 MATCH + 1 FOLDED + 0 DIFFERENT) |
| 18.1.6 | Its artifacts are SHA-256 hashed and the hashes match disk | **PASS** | `stdout.txt` 1308 B api=`c7eaf640e482fd2f…` disk=`c7eaf640e482fd2f…` **MATCH**; `stderr.txt` 0 B api=disk=`e3b0c44298fc1c14…` **MATCH**; `g3-source-control.json` 8624 B api=`88f1222f0efb7e18…` disk=`88f1222f0efb7e18…` **MATCH**; the report's `ok=True` |

### 18.2 The defect this caused in my own files — and the fix

| # | Defect | Result | Evidence |
|---|---|---|---|
| 18.2.1 | My **registry docstring** said *"only the five registered below can be dispatched"* | **FIXED** | now: *"only the handful registered below can be dispatched"*, plus an explicit note that the number of registered tools is **deliberately not written there** because it changes every time a real tool is registered — read it from `registry.tool_ids()` or `GET /api/tools` |
| 18.2.2 | My **contract doc** said *"Five tools, each with a real adapter and a real receipt"* | **FIXED** | now: *"A handful of tools, each with a real adapter; the count is read from `registry.tool_ids()` or `GET /api/tools` rather than written here, because it changes each time a real tool is registered."* |
| 18.2.3 | My **contract doc's health example** showed `"tools_registered": 5` | **FIXED** | now `6`, with an inline comment: *"the count of REGISTERED tools — read it from /api/tools; it is NOT the catalogue size"* |
| 18.2.4 | My **implementation note** said *"Only five tools with real adapters and real receipts are registered"* | **FIXED** | now: *"Only the handful of tools with real adapters are registered — the count is read from `registry.tool_ids()`, not written here, because it changes each time a real tool is registered."* |

**The root lesson, and it is the same one the round-1 reconciliation
taught:** a count written in prose is a claim; a count read out of the code
is a measurement. My round-1 fix pinned the **catalogue** count by deriving
it from the catalogue file — good — but I left the **registered** count
written as a literal in three places. Those three places were correct when
written and wrong six hours later.

**What I did NOT change:** the pinned item `hexapi.catalogue.count.pinned`.
Another window had already corrected it at **21:54** (before the tool was
registered at 22:09) by replacing the hard-coded `len(registered) == 5`
with a derived check — `len(registered) > 0`, plus a per-tool assertion that
every registered tool has an adapter and a gate. That is the right shape,
and it is why the item still passes with 6 tools. Its own comment now says:
*"The count is DERIVED from the registry, not pinned here: a pin would have
to be moved every time a real tool is registered."* **I left that edit
alone — it is not mine, and it is correct.**

### 18.3 The live service was serving stale code

| # | Check | Result | Evidence |
|---|---|---|---|
| 18.3.1 | My API on `:8899` was running **pre-22:09 code** | **FOUND** | the process started **16:29:20**; `GET /api/tools` served **5** tools while the registry on disk held **6** |
| 18.3.2 | My worker was likewise stale | **FOUND** | pid 2275196, started **14:59:34** |
| 18.3.3 | Both restarted on the **current** code | **FIXED** | the API now serves **6** tools: `['g1.ios_ipa_triage', 'g1.pe_info', 'g2.js_triage', 'g2.manifest_audit', 'g2.secret_hunt', 'g3.source_control']`; health reports `tools_registered: 6` on **both** `:8899` and `:8902` |
| 18.3.4 | The **catalogue** count is unaffected | **PASS** | still 265, still `swept=265 rejected=265 accepted=0` — the 6th tool is **not** a catalogue name (`g3.source_control in catalogue: False`), and no catalogue name is a registered tool either (`g1.*`/`g2.*`/`g3.*` are all absent from the catalogue's 265) |

### 18.4 Round-2 results, restated against the current code

| # | Check | Result | Evidence |
|---|---|---|---|
| 18.4.1 | `python3 tests/run.py -k hexapi` | **PASS (25/25)** | `RESULT 25/25 passed 0 failed 0 skipped (66.4s)` — on the current registry, with the 6th tool present |
| 18.4.2 | The pinned item | **PASS** | `registered=6 [...]`, `swept=265 rejected=265 accepted=0`, `served by /api/tools: 6 [...]` — the served set equals the registry |
| 18.4.3 | Live end-to-end **direct on `:8899`** | **PASS** | `POST /api/cases` → **201** `w12-follow-up-e2e-r3-direct-4b1a7ad3`; `POST /api/jobs` → **201** `job-6130725ec6db0d1c state=queued`; `GET` → **200** `queued` → **200** `running` → **200** `succeeded`; artifacts `stdout.txt` 1057 B, api=disk=`243080133c0bc1f4…` **MATCH=True** |
| 18.4.4 | Live end-to-end **through Window 10's `:8902` proxy** | **PASS** | `w12-follow-up-e2e-r3-proxy-5a7e2656` → `job-b6292a0e900268d6` → `queued` → `succeeded`; artifacts **byte-identical** to the direct run (`243080133c0bc1f4…`), both API hashes MATCH the disk |
| 18.4.5 | Health on both paths | **PASS** | `tools_registered: 6`, `walkthrough_items: 51`, `worker.available: true`, queue reported separately — on `:8899` and on `:8902` |

### 18.5 Correction to §14.4

The §14.4 rows record `tools_registered: 5` and `walkthrough_items: 51`.
Those were **true when measured** (before the 22:09 registry edit) but are
**now stale for the tools count**. §18.4.5 supersedes §14.4.1–§14.4.2 and
§14.4.7: the current figure is **6** registered tools, and `51` walkthrough
items (unchanged). The catalogue count — the one the whole of §8 and §13 is
about — is **265** and has not moved.

### 18.6 Still open, restated

Unchanged from §17, with one addition:

7. **The registered-tool count is now a moving target.** It was 5 for the
   whole of round 1, became 6 at 22:09, and a 7th tool would break any
   literal again. My three doc files no longer state it (§18.2), and the
   pinned item no longer asserts it (§18.2), so **nothing in hexapi should
   break when the next tool is registered** — but any *other* document that
   quotes a registered-tool count should be read the same way.

---

## 19. Round 3 — the two INFRA items fixed at the platform seam, and Window 10's proxy audited

Round 3 opened with six items on the open list. Two of them are INFRA items
whose *upstream* test files belong to third parties, so the ownership rule
mattered: `work/mcpservers/decompile-src` is a clone of
`https://github.com/1llu50ry/Decompile` and `work/mcpservers/ghidra-mcp`
is a clone of `https://github.com/bethington/ghidra-mcp`. **Neither upstream
tree was edited.** Both fixes were made at the **platform seam** — the
platform's own test cases and a platform-side plugin — and both are proved
non-vacuous by mutation controls.

### 19.1 Item 2 — `infra.decompile.server.suite`: the scan budget, applied

| # | Check | Result | Evidence |
|---|---|---|---|
| 19.1.1 | The upstream test's failing assertion is a **wall-clock** assertion | **PASS (identified)** | `work/mcpservers/decompile-src/tests/archive-scan.test.mjs:51` — `assert.match(text(r), /searched (\d+) of \1 source archives \(100%\)/)`. It demands 100 % coverage of the 1777-archive skills DB |
| 19.1.2 | The full scan costs **18.1 s** of the default 25 s budget | **PASS (measured)** | `duration_ms: 18148.418072` for *"a miss covers everything and says so"*, with `MCP_SCAN_BUDGET_MS=120000`; the file's total `duration_ms` 38407.556415 |
| 19.1.3 | The default budget **passes unloaded and fails loaded** | **PASS (measured)** | unloaded: `# pass 3`; with 6 CPU burners: `not ok 2 - archive scan: a miss covers everything and says so`, `# pass 2 # fail 1` |
| 19.1.4 | The server's own **documented remedy** works | **PASS (measured)** | `dist/index.js:485` — `const budget = opts.budgetMs ?? Number(process.env.MCP_SCAN_BUDGET_MS ?? 25_000)`; the coverage note at line 516 says *"time budget reached; narrow with `filter` or raise MCP_SCAN_BUDGET_MS for full coverage"* |
| 19.1.5 | The remedy can be applied **without editing upstream** | **PASS (verified)** | `archive-scan.test.mjs`'s `withServer` spawns the server with `{ ...process.env, ...env, MCP_CODE_HARNESS: "0" }`, so a **parent-side** `MCP_SCAN_BUDGET_MS` is inherited by the spawned server |
| 19.1.6 | The fix applied at the seam | **FIXED** | `tests/cases/infra_decompile.py` — `SCAN_BUDGET_MS = "120000"`, and `_run_suite()` now passes `env={"MCP_SCAN_BUDGET_MS": SCAN_BUDGET_MS}` to `run(...)`. The item's own output now names the budget it ran under: `$ MCP_SCAN_BUDGET_MS=120000 node --test tests/*.test.mjs` |
| 19.1.7 | The item passes | **PASS** | `python3 tests/run.py -k infra.decompile` → **`RESULT 2/2 passed 0 failed 0 skipped (60.3s)`**; and inside the full suite: `[219/279] infra.decompile.server.suite (PASS) 41.11s`, `[220/279] infra.decompile.server.suite.count (PASS) 45.93s` |
| 19.1.8 | **Mutation control** — the fix is not vacuous | **PASS** | at **load average 35.75**, the same upstream file with the server's default 25 s budget gives `not ok 2 … # pass 2 # fail 1`, and with the fix gives `# pass 3 # fail 0` |
| 19.1.9 | The upstream checkout is **untouched** | **PASS** | `git status --short` in `work/mcpservers/decompile-src` lists only `src/index.ts`, `src/native-antire.ts`, `src/native-re.ts` — all with **Dec 2–3** mtimes, predating this session. `tests/` shows **no** modifications |

### 19.2 Item 3 — `infra.ghidra.suite`: the 10 s fixture bound, raised from outside

The round-2 record said *"a 10 s fixture timeout against a 9.6–15.7 s cold
start, dominated by a 21.4 s import"*. Round 3 **re-measured every part of
that claim**, and one part of it was wrong.

| # | Check | Result | Evidence |
|---|---|---|---|
| 19.2.1 | The upstream fixture's bound is **hard-coded** | **PASS (identified)** | `work/mcpservers/ghidra-mcp/tests/unit/test_protocol_safety.py:62` — `return self.messages.get(timeout=10)`; line 71 — `self.process.wait(timeout=10)`; line 72 — `self.reader.join(timeout=2)`. **No** env var, **no** config — the constant is in the call |
| 19.2.2 | The fixture spawns a **fresh subprocess per test** | **PASS** | `StdioPeer.__init__` does `subprocess.Popen([sys.executable, "-c", _SERVER], …)`, and `_SERVER` is an inline script that does `from bridge_mcp_ghidra.server import Context, mcp` — so every test pays the import |
| 19.2.3 | **CORRECTION**: the import is *not* 21 s | **CORRECTED** | `import bridge_mcp_ghidra.server` costs **0.79 s of CPU** (`user=0.79s sys=0.08s`) but **9.24–13.51 s of WALL** time. Measured with `/usr/bin/time`. The 21.41 s figure was a **cold-bytecode** measurement; with the cache warm the same import is 4.43 s of wall, and the 9–13.5 s is **scheduling delay** — this host has **4 cores** (`nproc` = 4) at **load average 19–21** |
| 19.2.4 | The bridge **does** answer `initialize` correctly | **PASS (measured)** | through the same stdio path the fixture uses: **6.91 s, 6.93 s, 7.29 s** — every run under the fixture's 10 s bound, but with a margin of under 3 s |
| 19.2.5 | The **error mode is reproducible** | **PASS (measured)** | with the venv's bytecode cache cold **and** 12 CPU burners: **5 errors**, all `failed on setup with "_queue.Empty"` — the same failure round 2 recorded |
| 19.2.6 | The **control**: without the fix, under load | **FAIL (as it must)** | `CONTROL (cold+load, no plugin): tests=15 failures=0 errors=5` |
| 19.2.7 | The **fix**, under the identical load | **PASS** | `PATCHED (cold+load): tests=15 failures=0 errors=0` — **5 errors → 0** |
| 19.2.8 | The fix, applied **without editing upstream** | **FIXED** | `tests/fixtures/ghidra_fixture_timeout.py` — a platform-side pytest plugin that raises the upstream's hard-coded bound from the outside by patching `StdioPeer.receive` and `StdioPeer.close`. The upstream file is untouched |
| 19.2.9 | The plugin is **actually loaded by the suite run** | **PASS (measured)** | the platform item sets `PLATFORM_GHIDRA_PATCH_MARKER`; the plugin writes its verdict to that file **from inside the pytest process**, and the marker is deleted before the run, so it can only exist if the plugin ran in that very process. The plugin's `pytest_report_header` is suppressed by the `-q` the platform uses, which is why the marker file exists at all |
| 19.2.10 | The plugin's verdict is **derived from the effect**, not asserted | **FIXED after a failed control** | see 19.2.12 — the first version printed `"APPLIED"` unconditionally |
| 19.2.11 | The items pass | **PASS** | `python3 tests/run.py -k infra.ghidra` → **`RESULT 4/4 passed 0 failed 0 skipped (83.6s)`**; and **under load**: `RESULT 4/4 passed 0 failed 0 skipped (646.4s)` — `infra.ghidra.suite (PASS) 254.09s`, `infra.ghidra.fixture.timeout.patched (PASS) 188.57s` |
| 19.2.12 | **Mutation control** — the new item is not vacuous | **PASS** | with the patch assignment replaced by `pass`, the item fails with `VIOLATION: the plugin did NOT patch the fixture (NOT APPLIED (receive is <function StdioPeer.receive at 0x…>))` → `RESULT 0/1 passed 1 failed`; restored → `RESULT 1/1 passed` |
| 19.2.13 | The upstream checkout is **untouched** | **PASS** | `git status --short` in `work/mcpservers/ghidra-mcp` lists only `ghidra-mcp-setup.ps1`, `gradlew.bat`, `tools/launch-ghidra-scoped.ps1` — all **pre-session**. `tests/` shows **no** modifications |

**A note on a control that failed to be a control.** The first version of the
plugin set `config._platform_ghidra_patch = "APPLIED …"` *unconditionally*.
The mutation that disabled the patch therefore did **not** change the
verdict, and the item I had written to pin the fix **passed with the fix
removed** — a test that passes for the wrong reason. The verdict is now
computed by asking the class what its `receive` actually **is**
(`peer.receive is _PatchedStdioPeer.receive`), and the mutation then makes
it fail as it must.

### 19.3 Item 6 — Window 10's `:8902` proxy, audited (read-only)

Full report with reproductions: **`notes/proxy-audit-8902-2026-12-11.md`**.
`workbench/serve.py` was **not edited**; its mtime is still **2026-12-10
15:13:16**, unchanged for the whole audit.

| # | Finding | Severity | Result |
|---|---|---|---|
| 19.3.1 | The **`Origin` request header is not forwarded upstream** | **high** | **CONFIRMED** — the proxy builds its upstream request with only `Content-Type`. A controlled origin server that echoes the `Origin` it received answers `{"echo_origin": "<none>"}` **through the proxy** but `{"echo_origin": "http://example.test"}` directly. Against the real API started with `--cors-origin http://example.test`, the direct path returns `Access-Control-Allow-Origin: http://example.test` and the proxied path returns **no CORS headers at all** — the proxy changes the API's answer |
| 19.3.2 | The **`Vary` response header is dropped** | **medium** | **CONFIRMED** — `PASSTHROUGH` has no `vary`. The API emits `Vary: Origin` whenever the CORS origin is not a wildcard; the proxy delivers the `ETag` but **not** the `Vary`. Dropping it is a **cache-correctness** defect |
| 19.3.3 | **Chunked request bodies desync the connection** | **high** | **CONFIRMED** — `_proxy()` reads the body only from `Content-Length`; a `Transfer-Encoding: chunked` request therefore forwards an **empty** body and leaves the chunk bytes in the socket. The response comes back **corrupted**: the API's JSON is followed by the proxy's HTML error page (`{"ok": false, …}<!DOCTYPE HTML> … Message: Bad request syntax ('37').`). On one keep-alive connection, a chunked POST **and** a following `GET /api/health` produce **one** response — the GET never gets its own. Not reachable from the current browser path (`fetch()` with a string body sets `Content-Length`), but reachable by any client that streams a body |
| 19.3.4 | The proxy's own **413 body has a different shape** | **low** | **CONFIRMED** — the API's envelope is always `{"ok": false, "error": …, "detail": {}}`; the proxy's `_json()` emits no `detail` key, so its 413 is `{"ok": false, "error": "request body too large"}` against the API's `{"ok": false, "error": "request body too large", "detail": {}}` |
| 19.3.5 | Response header names are **lower-cased** on the proxy path | **low** | **CONFIRMED** — cosmetic (HTTP field names are case-insensitive), but it makes byte-comparing the two paths' headers always differ |
| 19.3.6 | Everything else is **faithful** | **PASS** | **byte-identical** between `:8899` and `:8902`: `/api/tools`, `/api/cases`, 404s, 400s, all seven verbs (GET, HEAD, PUT, PATCH, DELETE, OPTIONS), three `Content-Type` variants, four malformed-JSON bodies, the query-string forms, and **`GET /api/jobs/<id>` with both artifacts' SHA-256 values**. The only body difference on `/api/health` is `worker.last_seen_s`, a live measurement. The **502** path (upstream down) is correct and in the client's expected shape. Normal **keep-alive** is correct |

### 19.4 Item 1 — the Kali fixture: status only, no edit

| # | Check | Result | Evidence |
|---|---|---|---|
| 19.4.1 | The fixture file is **unchanged** | **NOT FIXED (owner's job)** | `tests/cases/kali_tools.py` mtime still **2026-12-04 23:12:37**, 15259 B |
| 19.4.2 | It is **still single-threaded** | **CONFIRMED** | line 33 `from http.server import BaseHTTPRequestHandler, HTTPServer`; line 60 `HTTPServer(('127.0.0.1', 8001), H).serve_forever()`; line 86 `HTTPServer(('127.0.0.1', 8002), H).serve_forever()` — no `ThreadingHTTPServer` anywhere |
| 19.4.3 | The **Dec 4 orphans still hold all three ports** | **CONFIRMED** | `:8000` → pid 1508416 (`python3 -m http.server 8000 --bind 127.0.0.1`), `:8001` → pid 1508417 (`…/hex-kali-test-ytwukq4k/vuln.py`), `:8002` → pid 1508418 (`…/hex-kali-test-ytwukq4k/auth.py`) — all with **ppid 1** and lstart **Fri Dec 4 09:24:45 2026** |
| 19.4.4 | `tools/kali/*` and the integration note are unchanged | **CONFIRMED** | `tools/kali/sqlmap_scan.py` Dec 4 09:17:47, `tools/kali/_kali_common.py` Dec 4 09:17:36, `notes/kali-tools-integration.md` Dec 4 09:36:58 |
| 19.4.5 | **No edit was made** | **PASS** | this section is a status record only |

### 19.5 Suite numbers, round 3

| # | Check | Result | Evidence |
|---|---|---|---|
| 19.5.1 | The **hexapi** items | **PASS (25/25)** | `python3 tests/run.py -k hexapi` → `RESULT 25/25 passed 0 failed 0 skipped (22.1s)` |
| 19.5.2 | The **pinned catalogue item** | **PASS** | `registered=7`, `swept=265 rejected=265 accepted=0`, `served by /api/tools: 7` — the served set equals the registry. **A 7th tool appeared during this round** (`g3.claim_ledger`, registered 2026-12-11 04:29:22) and the item handled it **without a code change**, because the count is derived. It is not a catalogue name (`g3.claim_ledger in catalogue: False`), so the 265-name sweep is unaffected |
| 19.5.3 | The **full suite** | **273/279** | `RESULT 273/279 passed 6 failed 0 skipped (5154.3s)` |
| 19.5.4 | The 6 failures are **all Window 11's G4 area** | **NOT MINE — mid-edit snapshot** | all six are `g4.scanner.session.bootstrap.*`. The cause was visible in the output: `ValueError: not enough values to unpack (expected 2, got 1)` from `tests/run.py:210` — Window 11's `check_token` returned a **bare string** instead of a 2-tuple at line 295. Their file `tests/cases/g4_dvwa_session.py` was being edited at **06:20:21** and **06:26:30**, i.e. *during* my suite run. `git`-free host, so the mtimes are the evidence. **Not edited by me** |
| 19.5.5 | The 6 failures **pass now** | **PASS** | `python3 tests/run.py -k g4.scanner.session.bootstrap` → `RESULT 6/6 passed 0 failed 0 skipped (78.9s)` — re-run after Window 11's fix landed |
| 19.5.6 | The **live end-to-end**, direct on `:8899` | **PASS** | `w12-follow-up-e2e-r3b-direct-e3fb3051` → `job-5a33055f06608613` → `queued` → `running` → `succeeded`; `stdout.txt` 1057 B, api=disk=`243080133c0bc1f4…` **MATCH=True** |
| 19.5.7 | The **live end-to-end**, through `:8902` | **PASS** | `w12-follow-up-e2e-r3b-proxy-de6ac219` → `job-d4e73c03f1509404` → `succeeded`; artifacts **byte-identical** to the direct run (`243080133c0bc1f4…`), both api=disk **MATCH=True** |
| 19.5.8 | A **leaked process of mine**, found and cleaned up | **FIXED** | pid **2197768**, `python3 …/tools/pe_info.py /tmp/w12-hang.pe`, **ppid 1**, alive **14h16m** — a leftover from a round-1 **direct** probe (not the API path: no job row matched it, and the API path's group-kill was verified sound this round by re-running the reproduction). Killed. This is the same class of leak the round-1 fix addressed for the API path; the probe bypassed the API path |

### 19.6 Fixes made in round 3

1. **`tests/cases/infra_decompile.py`** — the decompile suite now runs under
   `MCP_SCAN_BUDGET_MS=120000`, the server's own documented remedy, applied
   at the platform seam rather than by editing the upstream checkout. The
   item's output names the budget it ran under.
2. **`tests/fixtures/ghidra_fixture_timeout.py`** (new) — a platform-side
   pytest plugin that raises the upstream ghidra-mcp fixture's hard-coded
   10 s wait bound (and its 10 s process-wait) to a configurable 120 s,
   patching the class from outside. The upstream tree is untouched.
3. **`tests/cases/infra_ghidra.py`** — the suite run now loads that plugin
   (`-p ghidra_fixture_timeout`), records a marker file proving the plugin
   ran inside that very pytest process, and a **new item**
   `infra.ghidra.fixture.timeout.patched` pins the fix — including the
   effect-derived verdict, so that disabling the patch makes the item fail.
4. **`notes/proxy-audit-8902-2026-12-11.md`** (new) — the proxy audit
   report, with reproductions, for Window 10.

### 19.7 Still open after round 3

1. **The Kali fixture** — still single-threaded; the Dec 4 orphans still
   hold 8000–8002. **Owner: the Kali item's owner.** The measured fix
   (threaded fixture + reaping the orphans) is recorded in §15 and in
   `notes/kali-tools-integration.md`.
2. **Window 10's proxy — 5 findings** (§19.3). **Owner: Window 10.** The
   two high-severity ones are the unforwarded `Origin` header and the
   chunked-body connection desync.
3. **`g1.ios_ipa_triage`** — still no success receipt. **Owner: Window
   11/14.** Not touched.
4. **`g6.local_model.client_offline`** — InetSim owns `127.0.0.1:1`.
   **Owner: whoever owns the InetSim interaction.** Not re-probed this round.
5. **The full suite was measured while another window was editing** — the
   6 G4 failures are a mid-edit snapshot that now passes. A suite measured
   across a concurrent edit measures the edit, not the tree; the number
   that matters for the tree is the re-run: **6/6 pass**.

### 19.8 Round-3 addendum — the registry kept growing, and the host was loaded

Three things happened after §19.5 was written, and they change numbers in
that section.

| # | Event | Result | Evidence |
|---|---|---|---|
| 19.8.1 | The registered-tool count went **7 → 9** during the round | **PASS (handled)** | `g3.evidence_layers` and `g3.rank_functions` joined `g3.claim_ledger` in `hexapi/registry.py` (mtime **10:34**). The pinned item reported `registered=9`, `swept=265 rejected=265 accepted=0`, `served by /api/tools: 9` — **the served set equals the registry**, with **no code change**, because the count is derived. This is the second time in two rounds that the de-hardcoding of §18.2 absorbed a registry change for free |
| 19.8.2 | My live API and worker were **stale again** | **FIXED** | they were started at **00:03**, before the 04:29 and 10:34 registry edits, and still reported `tools_registered: 6`. Restarted on the current code; both `:8899` and `:8902` now report **`tools_registered: 9`**, `walkthrough_items: 51`, `worker.available: true` |
| 19.8.3 | The two INFRA items **failed** on a re-run at **load average 175** | **NOT A DEFECT — my own timeout** | the host reached **load average 175.07** (4 cores) with three other windows running suites concurrently. `infra.decompile` reported `0/2 passed … (3603.0s)` — past its own **1800 s** `run(...)` timeout — and `infra.ghidra` `3/4 passed 1 failed … (5244.2s)` — past the **3600 s** `subprocess.run` timeout. On an **idle** host (load 4.95) the same items give **`infra.decompile` 2/2 passed (44.1 s)** and **`infra.ghidra` 4/4 passed (147.7 s)** |

**A note on the disk.** During the load peak the volume holding `/tmp`
filled up (8.4 G of 12 G used) and the harness's own writes failed with
`EDQUOT`. I removed **my own** log files (`/tmp/w12_full_r3.log` and the
per-item re-run logs) to make room; the failure details of the two
load-affected runs were lost with them, which is why 19.8.3's mechanism is
established from the **timeouts** (3603 s against a 1800 s budget, 5244 s
against a 3600 s budget) and from the clean idle re-run rather than from the
failure text.

**The suite numbers to use for this round** are the ones measured when the
host was not saturated:

| Measurement | Result |
|---|---|
| `python3 tests/run.py -k hexapi` | **25/25 passed** (22.1 s, and 22.8 s on re-run) |
| `hexapi.catalogue.count.pinned` | **PASS** — `registered=9`, `swept=265 rejected=265 accepted=0`, served set == registry |
| `python3 tests/run.py -k infra.decompile` | **2/2 passed** (44.1 s on an idle host; 60.3 s earlier) |
| `python3 tests/run.py -k infra.ghidra` | **4/4 passed** (147.7 s on an idle host; 83.6 s earlier) |
| `python3 tests/run.py` (full) | **273/279**, 6 failures — all Window 11's `g4.scanner.session.bootstrap.*`, a mid-edit snapshot that now passes **6/6** in isolation |
| live end-to-end, direct `:8899` | **PASS** — `job-5a33055f06608613`, artifacts api == disk |
| live end-to-end, proxy `:8902` | **PASS** — `job-d4e73c03f1509404`, artifacts byte-identical to the direct run |

## 20. Round 4 — the failure class audited across every remaining infra suite

Round 3 fixed two instances of one failure class: **a hard-coded timeout
whose margin goes negative when the host is loaded**. Round 4 was asked to
audit the *remaining* infra suites for the same class, to fix at the
platform seam only, and to prove each guard bites with a mutation control.

Round 4 found **four more instances of the same class**, all in the two
upstream clones, plus one in the platform's own code. Every upstream file
is still untouched.

### 20.1 Item 1 — the full suite, re-run now that the concurrent edit has settled

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.1.1 | The full suite **passes** | **PASS (294/294)** | `python3 tests/run.py` → `RESULT 294/294 passed 0 failed 0 skipped (1782.8s)`. The item count grew 279 → 294 because other windows added items; **no** failure remained from round 3's 6 G4 failures |
| 20.1.2 | The 6 round-3 failures are **gone** | **PASS** | round 3 recorded `273/279` with 6 failures, all `g4.scanner.session.bootstrap.*` — a mid-edit snapshot of Window 11's file. The re-run has **0 failures** |
| 20.1.3 | No race is hiding in that number | **PASS (measured)** | the failing item `hexapi.client.dispatch.claims` failed **once** during round 4 at **load average 273** (other windows' qemu/capa/floss/wine), and passed **3/3** on re-run at load 76 — a load artifact, not a defect (§20.6) |

### 20.2 Item 2 — the audit: every timeout/budget candidate, measured against its budget

The candidate list was built by reading every `timeout=` in
`tests/cases/*.py` and every hard-coded millisecond bound in the two
upstream clones, then joining each to its **measured** cost from the
294/294 run. The margin column is `budget / measured cost`.

| # | Candidate | Measured cost | Budget | Margin | Verdict |
|---|---|---|---|---|---|
| 20.2.1 | `g1.apk` (`g1_apk_signing.py`) | 0.5 s (the tool itself: **0.25 s**) | 600 s | **1132×** | **safe** — measured, not changed |
| 20.2.2 | `g2.triage` (`g2_static_triage.py`) | 115.5 s | 2400 s | **20.8×** | **safe** — measured, not changed |
| 20.2.3 | `g4.yara` (`g4_yara_gen.py`) | 60.3 s | 600 s | **9.95×** | **safe** — measured, not changed |
| 20.2.4 | `g3.jadx` (`g3_jadx_encrypted_zip.py`) | 4.56 s | 30 s | **6.6×** | **safe** — the 30 s bound is on a **Python stub**, not on jadx; measured the stub directly |
| 20.2.5 | `g4.behaviour.derivations.have.teeth` | **320.0 s** for **10 runs** = 32 s each | 120 s **per run** | **3.75×** | **safe** — measured in isolation at load 75; the item's 320 s is the *sum* of ten independent 120 s budgets, not one |
| 20.2.6 | `wb.browser` (`wb_browser.py`) | 110.1 s | 8000 s | **72.7×** | **safe** |
| 20.2.7 | `infra.ghidra` (the upstream pytest suite) | 42.4 s (max item) | 1800 s | **42.5×** | **safe** |
| 20.2.8 | `g2.netmap` (`g2_network_map.py`) | **374.2 s** at load 11; **1166.9 s** at load 56 | 1800 s | **4.81×** / **1.54×** | **WATCH** — §20.5.4 |
| 20.2.9 | `g3.jadx.fallback.rule` (real jadx) | 22.7 s | 1800 s | **79×** | **safe** |
| 20.2.10 | `g4.dvwa.flow.*` (`g4_dvwa_flow.py`) | 138.5 s for the item | 180 s **per mutation-snippet run** | n/a | **safe** — the 180 s bound is on the *mutation* helper, not on the scan; the scans have no bound of their own |
| 20.2.11 | `g4.frida_client` `timeout=2` | 1.9 s | 2 s **per connect attempt**, inside a 40-iteration loop | n/a | **safe** — a per-attempt bound in a retry loop |
| 20.2.12 | `g4_agent_timers.py` | 0.5 s | **derived** from named measured constants | n/a | **safe — and the model to copy**: the budget is `need + slack` computed from measured constants, and an item `g4.pipeline.wait.budget.is.derived` pins it |

**Two upstream bound classes were found to have NEGATIVE margin**, and are
fixed in §20.3 and §20.4.

### 20.3 Item 2 — `infra.decompile`: TWO new upstream bound classes, fixed at the seam

Round 3 fixed the *scan budget*. Round 4 found that the **test ceiling**
around that scan was the binding constraint, and it cannot be raised the
way the scan budget was.

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.3.1 | The upstream's per-test ceilings are **hard-coded** | **PASS (identified)** | `work/mcpservers/decompile-src/tests/archive-scan.test.mjs:38,47,55` — `{ timeout: 120_000 }`; `tests/harness.test.mjs:54,65,93` — `{ timeout: 60_000 }`; `tests/harness.test.mjs:78` — `{ timeout: 90_000 }`. **Nine bounds in four files** |
| 20.3.2 | The ceiling **cannot be raised** by the CLI | **PASS (measured)** | `node --test --test-timeout=600000` on a test with an explicit `{ timeout: 5_000 }` → `not ok 1`, `duration_ms: 5321.9`, `# cancelled 1`. The CLI timeout is `min(explicit, CLI)` — it can only **lower** a per-test timeout |
| 20.3.3 | The bound is **thin** under load | **PASS (measured)** | the *"a miss covers everything"* test decompresses all 1777 archives: **18.1 s** unloaded, **37.8 s** at load 24, **57.9 s** at load 38 — against the upstream's own **120 000 ms** ceiling. A 2.1× margin at load 38 is **negative** at the load averages this host reaches |
| 20.3.4 | A **fourth bound form** exists, and it is the worst | **PASS (identified + measured)** | `tests/agent-mesh.test.mjs:13` and `tests/native-memory.test.mjs:12` — `setTimeout(() => reject(new Error("rpc timeout")), 15000)`. This is **not** a node test option and **not** a `timeout:` literal, so `--test-timeout` cannot touch it. MEASURED at load 65: the server answers `initialize` in **57.2 s**, and on 2 of 3 probes did not answer within **60 s** at all |
| 20.3.5 | The **baseline fails** without the fix | **FAIL (as it must)** | at load 69, the exact platform command → `rc=124` after 500 s; the only completed tests were `not ok 1/2/3 - agent registers… / task handoff… / kb set/get…`, each `duration_ms: 15024.9`, `error: 'rpc timeout'` |
| 20.3.6 | The **fix** makes them pass | **PASS** | with the loader: `ok 1 - agent registers, sends message, reads back` `duration_ms: 86671.98`, `ok 2 … 81083.17`, `ok 3 … 79930.66`, `# pass 3 # fail 0` — at load 71. The durations prove the 15 s deadline was the binding constraint |
| 20.3.7 | The **whole upstream suite** passes with the fix | **PASS** | `node --import <loader> --test tests/*.test.mjs` → `# tests 143`, `# pass 142`, `# fail 1`, `# cancelled 0`; the one failure was the **scan budget**, fixed in 20.3.9 |
| 20.3.8 | The fix applied at the **seam**, upstream untouched | **FIXED** | `tests/fixtures/decompile_test_timeout.py` (new) — a **platform-side node ESM loader** that rewrites the upstream's millisecond bounds *as the upstream's test files are loaded*. The files on disk are not modified: `git status --short tests/` in the clone is **empty**; `git status --short` overall lists only `src/index.ts`, `src/native-antire.ts`, `src/native-re.ts` — all pre-session |
| 20.3.9 | The **scan budget** itself was also thin | **FIXED** | MEASURED at load 75: a 120 000 ms budget reached only **66 %** coverage — `searched 1170 of 1777 source archives (66%) in 120.0s — time budget reached` — and the upstream's own `100 %` assertion failed. The budget is now **DERIVED from the host's load**: `SCAN_BASE_COST_S = 18.1` at `SCAN_BASE_LOAD = 12.0`, `SCAN_STRETCH_PER_LOAD = 9.0/63.0` (measured between load 12 → 18.1 s and load 75 → 182 s), `SCAN_MARGIN = 4`. MEASURED: load 12 → 120 000 ms (the round-3 floor), load 38 → 341 314 ms, load 75 → 724 000 ms, load 150 → 1 499 714 ms |
| 20.3.10 | The **outer** bound is above the inner one | **FIXED** | `SUITE_TIMEOUT_S` raised 1800 → **3600 s**, because the derived scan budget can reach 1500 s and the outer bound would otherwise kill the suite before its own budget was reached |
| 20.3.11 | The items pass | **PASS** | `python3 tests/run.py -k infra.decompile` → **`RESULT 3/3 passed 0 failed 0 skipped (1346.7s)`** at load 65–80, with `infra.decompile.server.suite (PASS) 685.48s`, `infra.decompile.server.suite.count (PASS) 660.81s`, `infra.decompile.test.timeout.raised (PASS) 0.44s` |
| 20.3.12 | **Mutation control** — the new item is not vacuous | **PASS** | with the rewrite disabled (`return source`), the item reports `node test option 120000 -> 1200000 : NOT REWRITTEN ([120000])` and `rpc deadline 15000 -> 150000 : NOT REWRITTEN ([15000])` → **`RESULT 0/1 passed 1 failed`**; restored → **`RESULT 1/1 passed`** |
| 20.3.13 | The item also proves the **upstream is intact** | **PASS** | the item checks `timeout: 120_000` is still present in `tests/archive-scan.test.mjs` on disk, and that with the scale at 1 the bound's **value** is unchanged — the control that a rewrite-everything loader would fail |

### 20.4 Item 2 — `infra.ghidra`: a SECOND upstream bound class, fixed at the seam

Round 3's plugin patched the upstream fixture's `StdioPeer`. Round 4 found
the same class of defect in a **different place**, in the same upstream.

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.4.1 | The upstream has **hard-coded `subprocess.run` bounds** | **PASS (identified)** | `tests/unit/test_facade.py:143` — `subprocess.run([sys.executable, "-c", code], …, timeout=30, check=True)`; `tests/unit/test_bridge_utils.py:2229` — `timeout=120`; `tests/unit/test_gradle_tasks.py:23,97` — `timeout=120` |
| 20.4.2 | The bound **fails under load** | **FAIL (as it must)** | at **load 55** (48 CPU burners on 4 cores), `test_facade.py::test_import_default_is_full_without_facade_tools` → **4/6 failures**: `run 1: rc=1 30.36s`, `run 2: rc=1 30.49s`, `run 3: rc=1 30.31s`, `run 4: rc=1 30.30s` — all `subprocess.TimeoutExpired`; `run 5: rc=0 29.26s`, `run 6: rc=0 18.40s` |
| 20.4.3 | The **cause** is scheduling delay, not slow code | **PASS (measured)** | the bridge import costs **0.04 s of CPU**; the same import inside pytest took **27.1 s of wall** at load 55 |
| 20.4.4 | The **fix** makes it pass | **PASS** | with the plugin: **0/8 failures** at load 60 |
| 20.4.5 | The fix applied at the **seam**, upstream untouched | **FIXED** | `tests/fixtures/ghidra_fixture_timeout.py` — the platform's pytest plugin now wraps `subprocess.run` itself, so the bound is raised **where the call is made**. `git status --short` in the ghidra clone lists only `ghidra-mcp-setup.ps1`, `gradlew.bat`, `tools/launch-ghidra-scoped.ps1` — all pre-session; `tests/` shows no modifications |
| 20.4.6 | The patch raises **only** the small bounds | **PASS (measured)** | the effect probe reports `bound 30 → 120`, `bound 120 → 120`, `bound 600 → 600` (unchanged), and a call with **no** timeout is left alone. The upstream's own timeout tests monkeypatch `subprocess.run` outright, so they are unaffected |
| 20.4.7 | **Mutation control** — the new item is not vacuous | **PASS, after a first attempt that was vacuous** | see the note below |
| 20.4.8 | The items pass | **PASS** | `python3 tests/run.py -k infra.ghidra.subprocess` → **`RESULT 1/1 passed 0 failed 0 skipped (12.7s)`** |

**A control that was vacuous, and how it was caught.** The first version of
the item asked the plugin's *pure helper* `_raised_bound_for(30)` what bound
it would use. That helper answers correctly even if the wrapper does
**nothing at all** — so the mutation "the wrapper's body raises nothing"
left the item **passing** (`RESULT 1/1 passed`), which is exactly the
failure mode a control exists to catch. The item was rebuilt to call the
wrapper for real with the underlying `subprocess.run` replaced by a
recorder, and read the `timeout` the recorder was actually handed
(`_observed_bound`). With that change the same mutation gives
`bound 30 → 30` and **`RESULT 0/1 passed 1 failed`**, and the restored file
gives **`RESULT 1/1 passed`**.

### 20.5 Item 2 — the candidates that were measured and left alone

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.5.1 | The upstream ghidra **socket bounds** are safe | **PASS (measured)** | `tests/unit/test_bridge_via_tunnel.py:63,67` — `timeout=2` and `timeout=0.3` on `wait_until_listening`. These are **negative** assertions (a refusal must happen), so load only makes them pass *faster*. MEASURED: **0/25 failures** at load 32 |
| 20.5.2 | The upstream ghidra **bridge_utils** suite is safe | **PASS (measured)** | `tests/unit/test_bridge_utils.py` — 5 s thread joins. **0/6 failures** at load 53 |
| 20.5.3 | The upstream ghidra **gradle** bound is thin | **SUPERSEDED — see 20.5.6** | this row recorded the gradle bound as a WATCH ("measured, not changed") on the evidence of a **single** 69.96 s measurement at load 55. It was **wrong**: the bound was NOT merely thin, it was an **active failure**, and the platform's own patch was a **no-op** on it. Round 4's isolated ghidra run measured **3 upstream gradle tests failing** with `TimeoutExpired … timed out after 120 seconds`. Corrected and fixed in 20.5.6 |
| 20.5.4 | `g2.netmap` is the **largest** measured cost | **WATCH — recorded, not changed** | `g2_network_map.py` — the baseline scan measured **374.15 s wall / 14.45 s CPU** at load 11 and **1166.88 s wall / 27.28 s CPU** at load 56, against the platform's **1800 s** budget: a **4.81×** margin unloaded and **1.54×** at load 56. Extrapolating the measured stretch to load 100 gives ≈2094 s, i.e. **over** budget. The tool's own internal bounds (24 child calls, up to 900 s each) are its own. **Not changed** — the file belongs to the G2 network-map area and the fix is not a timeout edit but a cost reduction |
| 20.5.5 | The **g4** items' bounds are per-run, not per-item | **PASS (measured)** | `g4_behaviour.py`'s `regression_teeth` runs **10** independent samples, each with its own `timeout=120`. MEASURED in isolation at load 75: **320.03 s** total = **32 s per run** against the 120 s per-run bound — a **3.75×** margin |

### 20.5b Item 2 — the round-4 self-audit: a "WATCH" that was a real failure

Round 4's own ghidra item run exposed **three defects in round 4's own
work**, all of the same kind as the class it was hunting: a bound that
was *written down* but not actually moved.

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.5b.1 | The plugin's **gradle raise was a NO-OP** | **FAIL (found, fixed)** | `tests/fixtures/ghidra_fixture_timeout.py` listed `120` in `UPSTREAM_SUBPROCESS_TIMEOUTS` and raised to `DEFAULT_TIMEOUT_S = 120` — so the upstream's `timeout=120` was rewritten to `timeout=120`. MEASURED: the upstream's `tests/unit/test_gradle_tasks.py` failed **3/3** of its gradle tests with `subprocess.TimeoutExpired … timed out after 120 seconds` (`test_gradlew_tasks_lists_all_custom_tasks`, `test_gradlew_deploy_task_order`, `test_gradlew_verify_version_without_ghidra_dir`). The round-3/round-4 item checked `_observed_bound(120) == 120` and therefore **passed on a patch that did nothing** — the same vacuous-control shape round 4 had already fixed once |
| 20.5b.2 | The gradle bound's cost was re-measured against the load | **MEASURED** | a synthetic-load probe (`/tmp/gradle_load_probe.sh`) ran `./gradlew verifyVersion` and `./gradlew tasks --all` at three load points: **2.6 s / 3.6 s at load 9.7**, **25.7 s / 23.0 s at load 20.7**, **43.4 s / 38.0 s at load 52.0**. A separate probe under ~120 busy loops measured **64.1 s** and **74.7 s**. Against the upstream's **120 s** literal that is a **1.6×** margin at the high end — and the literal was **exceeded** in the real suite run |
| 20.5b.3 | The raise is now **strictly greater** | **FIXED** | `DEFAULT_SUBPROCESS_TIMEOUT_S = 600` (new, separate from the fixture's `DEFAULT_TIMEOUT_S = 120`), and the wrapper now refuses to write a bound that is **not strictly greater** than the upstream's literal. MEASURED effect: `_observed_bound(30) → 600`, `_observed_bound(120) → 600`, `_observed_bound(660) → 660` (a generous bound is left alone), `_observed_bound(None) → None`. With the patch disabled: `30` and `120` come back unchanged |
| 20.5b.4 | The item now **rejects a no-op raise** | **FIXED + proven** | `infra.ghidra.subprocess.timeout.patched` now asserts `vals[1] > 120` with the message *"A raise must be STRICTLY GREATER than the upstream's literal, or it is a no-op."* **MUTATION CONTROL**: with the wrapper's raise body removed, the item returns **`RESULT 0/1 passed 1 failed`** and reports `bound 120 -> 120` and *"the 120 s bound was NOT RAISED … it is a no-op"*; restored → **`RESULT 1/1 passed`** |
| 20.5b.5 | The **junit/marker paths were SHARED** between concurrent runners | **FAIL (found, fixed)** | `JUNIT = "/tmp/platform-ghidra-junit.xml"` and `PATCH_MARKER` were **fixed** paths. MEASURED: the full-suite run reported `infra.ghidra.suite PASS (41.68s)` while the isolated run reported `infra.ghidra.suite FAIL (3116.10s)` with **6** upstream failures — the *same* upstream suite, two different verdicts, because the fast run read the slow run's junit file. **FIXED**: both paths are now **per-PID** (`/tmp/w12-ghidra-<pid>-junit.xml`, `…-marker.txt`) and are unlinked before the run, so a stale or concurrent file can never be read as this run's evidence |
| 20.5b.6 | The upstream clone is still untouched | **PASS** | `git status --short tests/` in `work/mcpservers/ghidra-mcp` → **empty**; the upstream's `timeout=120` literals are still in `tests/unit/test_gradle_tasks.py` on disk — the raise happens at the CALL |
| 20.5b.7 | The gradle fix is proven **under load**, by A/B | **PASS (measured)** | the same conditions on both sides: a **cold** gradle daemon (`./gradlew --stop` first) and a synthetic load of **~200 busy loops** (load average **90.3**), running the upstream's `tests/unit/test_gradle_tasks.py`.<br>**WITHOUT** the platform plugin: **4 failures**, all `subprocess.TimeoutExpired … timed out after 120 seconds` — `deploy --dry-run`, `verifyVersion`, `buildExtension --dry-run`, `properties --property version`.<br>**WITH** the platform plugin (bound 120 → 600): **8 passed, 0 failed** (`........  [100%]`).<br>The warm-daemon case passes either way (gradle takes ~1 s), so the **cold daemon** is the condition that reproduces the failure — which is why the earlier warm A/B looked like a false negative |
| 20.5b.8 | The **live** services drifted **a third** time | **FAIL (found, fixed)** | the registry on disk grew **17 → 21** (`g6.benchmark_judge`, `g6.ctem_engine`, `g6.enumeration_triage`, `g6.refusal_probe` added; `registry.py` mtime **23:59:55**) while the live API reported **20** — `g6.ctem_engine` was missing. The API (pid 3499590, started 20:54) and worker (pid 3310270, started 20:04) both predate the edit |

### 20.6 Item 3 — the live API and worker are serving current code

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.6.1 | The registry on disk | **21 tools** (was 17 mid-round) | `hexapi/registry.py` mtime **2026-12-11 23:59:55**; `registry.tool_ids()` → 21 ids: `g1.ios_ipa_triage`, `g1.pe_info`, `g2.js_triage`, `g2.manifest_audit`, `g2.secret_hunt`, `g3.claim_ledger`, `g3.evidence_layers`, `g3.rank_functions`, `g3.reachability`, `g3.sbom_cbom`, `g3.source_control`, `g3.symbolic_engine`, `g6.attack_chain`, `g6.benchmark_judge`, `g6.ctem_engine`, `g6.enumeration_triage`, `g6.local_model_route`, `g6.refusal_probe`, `g6.sample_report`, `g6.scanner_bridge`, `g6.validation_gate` |
| 20.6.2 | The live API was **stale** — **twice** | **FAIL (found, twice)** | the first drift: the API (pid 1328666) and worker (pid 1328895) both started at **10:40**, i.e. **six hours before** the registry's 16:44 edit. `GET :8899/api/health` reported `tools_registered=9` while the registry on disk held **15**. The **second** drift, found by the post-outage re-verification: after the 17:58 restart the registry grew again to **17** (`g6.local_model_route`, `g6.sample_report` added, mtime **20:00:33**) while the API was still running from 17:58 — `tools_registered=15` against **17** on disk |
| 20.6.3 | The stale processes were **restarted** | **FIXED (twice)** | first: pid 1328666 / 1328895 stopped, `python3 platform-api.py --port 8899` started at **17:58:19** (pid 2834179) and `python3 -m hexapi.worker` at **17:58:26** (pid 2834690). second: pid 2834179 / 2834690 stopped, API started at **20:04:02** (pid 3309992) and worker at **20:04:09** (pid 3310270). **Only my own processes were touched** |
| 20.6.4 | The live API now serves **current** code | **PASS** | `GET :8899/api/health` → `tools_registered=21 walkthrough=51 worker=True`; `GET :8902/api/health` → `tools_registered=21 walkthrough=51 worker=True` — matching the 21 tools on disk. The `:8902` proxy (Window 10's) forwards to `:8899` and was **not** restarted |
| 20.6.5 | The walkthrough count is unchanged | **PASS** | `walkthrough.count()` on disk = **51**; the live API reports `walkthrough_items=51` |
| 20.6.6 | The API's own latency is fine | **PASS (measured)** | at load 107: `createCase` 2.915 s, `submitJob` 0.816 / 0.280 / 1.176 s |
| 20.6.7 | The **registry is not a stable number** | **recorded** | the count went **9 → 15 → 17 → 21** during round 4, each time because another window registered a tool, and **three** restarts of my own API/worker were needed. This is why the platform's pinned item **derives** the count instead of writing it — and why the live services must be re-checked against the disk, not against a remembered number |
| 20.6.8 | The **third** restart | **FIXED** | the stale API (pid 3499590, started 20:54:09) and worker (pid 3310270, started 20:04:09) were stopped and replaced by an API at **00:33:10** (pid 4133111) and a worker at **00:33:10** (pid 4133112). **Only my own processes were touched** — Window 10's `:8902` proxy was left alone |

### 20.7 Item 2 — one platform-side instance of the same class

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.7.1 | The hexapi client's default timeout is **thin** | **WATCH — recorded, not changed** | `hexapi/hex-api-client.js:32` — `var DEFAULT_TIMEOUT_MS = 8000`. The client aborts a request after 8 s |
| 20.7.2 | The `hexapi.client.dispatch.claims` failure was a **load artifact** | **PASS (measured)** | the item failed **once** during round 4 with `FATAL:timeout after 8000ms` at **load average 273** (other windows' qemu/capa/floss/wine), and passed **3/3** on re-run at load 76 (24.0 s / 22.1 s / 19.9 s). The 8 s client timeout is below the API's measured latency under heavy load. **Not changed** — `hexapi/hex-api-client.js` and `tests/cases/hex_api_client.py` are another window's area (mtime 2026-12-10) |

### 20.8 Suite numbers, round 4

| # | Check | Result | Evidence |
|---|---|---|---|
| 20.8.1 | The **full suite** (first measurement) | **PASS (294/294)** | `RESULT 294/294 passed 0 failed 0 skipped (1782.8s)` |
| 20.8.2 | The **full suite** (with round 4's fixes) | **FAIL (17) — all triaged** | `RESULT 315/332 passed 17 failed 0 skipped (13323.5s)`. The item count grew 294 → 332 because other windows added items. **Every one of the 17 failures passes in isolation** — see 20.8.9 |
| 20.8.3 | The **infra.decompile** items | **PASS (3/3)** | `python3 tests/run.py -k infra.decompile` → **`RESULT 3/3 passed 0 failed 0 skipped (14.5s)`** (after the loader + the derived scan budget are in place); and inside the full suite `[260–262/332] infra.decompile.*` all **PASS** |
| 20.8.4 | The **infra.ghidra** items | **PASS (5/5)** | before the fix: `RESULT 4/5 passed 1 failed (9258.1s)` — the failure was the **gradle no-op** of 20.5b.1. After the fix: `python3 tests/run.py -k infra.ghidra` → **`RESULT 5/5 passed 0 failed 0 skipped (78.5s)`**, and the run's own junit report reads `tests=1564 failures=0 errors=0 skipped=13` — the upstream's 6 failures are **gone**. The run's patch marker reads `APPLIED (fixture bound 10s -> 120s); subprocess APPLIED (bounds [30, 120] -> 600s, larger bounds untouched)` |
| 20.8.5 | The **upstream clones** are untouched | **PASS** | `git status --short tests/` in **both** clones → **empty**; every `tests/*.test.mjs` in the decompile clone still carries its **Dec 2 02:30** mtime and every `tests/unit/*.py` in the ghidra clone is unmodified. The decompile clone's `src/` carries three modified files (`index.ts`, `native-antire.ts`, `native-re.ts`) but their mtimes are **Dec 2–3** — **pre-session**, not mine. The ghidra clone lists 3 modified files (`ghidra-mcp-setup.ps1`, `gradlew.bat`, `tools/launch-ghidra-scoped.ps1`), also pre-session |
| 20.8.6 | The **hexapi** items | **PASS (25/25)** | `python3 tests/run.py -k hexapi` → `RESULT 25/25 passed 0 failed 0 skipped (36.0s)` |
| 20.8.7 | The **live end-to-end**, direct on `:8899` | **PASS** | `POST /api/cases` with `target={"path":"…/work/targets/MeshCmd64.exe"}` → case `w12-round4-e2e3-e9973149`; `POST /api/jobs` → `job-7b705d5f35877454` → **`succeeded`**, error **None**, two artifacts written. The artifact on disk is **3600 B**, sha256 `58e68a34fcd4b610…`, beginning `format=PE32+ machine=x86-64 bits=64` — a real receipt, not an empty file |
| 20.8.7b | The live end-to-end **after the third restart** | **PASS** | re-run against the restarted API: case `w12-round4-e2e4-9da5c7c1`, job `job-8d89fe9ec19309d4` → **`succeeded`**, error **None**; the artifact is **3600 B** with sha256 `58e68a34fcd4b610` — **byte-identical** to the earlier run's artifact, so the restart did not change the analysis |
| 20.8.8 | The **live** services agree with the disk | **PASS** | `:8899/api/health` and `:8902/api/health` both → `tools_registered=21 walkthrough=51 worker=True`; `registry.tool_ids()` on disk → **21** |
| 20.8.9 | All **17** full-suite failures are **load artifacts**, not defects | **PASS (measured)** | every failing item was re-run **in isolation** at a low load and **passed**: `g2.netmap.tools.are.present` → `RESULT 1/1 passed (350.5s)` (it had hit the 1800 s budget at load ~90); `g2.triage.tools.all.present` → `1/1 passed (50.9s)` (it had hit its 900 s budget at load ~120); `g4.dvwa.flow.records.detection.counts` → `1/1 passed (152.3s)`; `g6.report.is.from.the.gate.outputs` → `1/1 passed (1.5s)`; `g6.report.gate.facts.has.teeth` → `1/1 passed (0.0s)`; `hexapi.registry.bounded` → `1/1 passed (0.0s)`; `wb.browser.catalogue` → `1/1 passed (127.2s)`; `g3.jadx.encrypted.nested.zip` → `1/1 passed (2.7s)`. The five sibling items of the two timed-out items failed in **0.00 s** — they consume the first item's cached report, so they inherit its timeout |
| 20.8.10 | The **gradle no-op** is fixed and the upstream suite is green again | **PASS** | see 20.5b. The re-run of `python3 tests/run.py -k infra.ghidra` after the fix → `RESULT 5/5 passed 0 failed 0 skipped` — with the upstream's **6** failures gone, MEASURED from the junit report: the three `test_gradle_tasks.py` `TimeoutExpired` failures no longer appear. The **A/B under load** is in 20.5b.7 |
| 20.8.11 | The **final** full suite (all of round 4's fixes in place) | **PASS (370/372)** | `RESULT 370/372 passed 2 failed 0 skipped (2486.1s)` — run after the gradle no-op fix and the per-PID artifact paths. The item count grew 332 → 372 as other windows added items |
| 20.8.12 | The final suite's **2** failures | **both triaged** | `kali.john.crack` — **NOT a load artifact, and NOT a round-4 defect**: `john` was **installed at 00:15:17 on 2026-12-12** (`ctime` of `/usr/sbin/john`), i.e. *during* the previous full-suite run. Before that it was absent, so the item was SKIPPED and the skip was recorded as **PASS** (see 20.8.13). The installed package is the distro's **`john 1.9.0-3build1`**, a **non-jumbo** build whose supported formats are exactly `descrypt/bsdicrypt/md5crypt/bcrypt/LM/AFS/tripcode/dummy` — it has **no `raw-md5`**, so `--format=Raw-MD5` returns `Unknown ciphertext format name requested`. The wrapper's own docstring records the requirement: *"john 1.9.0-jumbo-1+bleeding"*. **Owner: the Kali item's owner** (the fixture is `tests/cases/kali_tools.py`, mtime 2026-12-04 23:12).<br>`wb.browser.catalogue` — **a mid-run file creation, not a defect**: `tools/g6_cpu_cracking_baseline.py` was created at **01:17** by another window, *while* the suite was running, and it was not yet in the catalogue. Re-run in isolation → **`RESULT 1/1 passed (122.1s)`** |
| 20.8.13 | A **skip** can be recorded as a **PASS** | **defect found, NOT fixed** | `tests/cases/_common.py:84` defines `SKIP = object()` and `tests/run.py:70` defines `SKIP = object()` — **two different objects**. `run.py` compares `verdict is SKIP` against **its own** object, so a `_common.skipped()` verdict is never recognised and is recorded as **PASS**. MEASURED: with `/usr/sbin` removed from `PATH` the item returns `RESULT 1/1 passed (0.0s)` — the *skip* — and with `/usr/sbin` present it returns `0/1 failed`. This is exactly what the Kali fixture's own docstring describes as *"a pre-existing harness quirk, shared with `mcp_session.py`"*. **Not fixed**: `tests/run.py` and `tests/cases/_common.py` are shared files and the fix belongs to their owner |

### 20.9 Fixes made in round 4

1. **`tests/fixtures/decompile_test_timeout.py`** (new) — a platform-side
   node ESM loader that rewrites the upstream decompile suite's **nine**
   hard-coded millisecond bounds — the node test options *and* the two
   `setTimeout(…, 15000)` rpc deadlines — as the upstream's files are
   loaded. The upstream clone is untouched.
2. **`tests/cases/infra_decompile.py`** — the suite now runs with
   `--import <loader>`; the **scan budget is derived from the host's
   load** instead of being a constant (120 000 ms → up to 1 499 714 ms at
   load 150); the outer suite bound raised 1800 → 3600 s; and a **new
   item** `infra.decompile.test.timeout.raised` pins the fix with a
   mutation control.
3. **`tests/fixtures/ghidra_fixture_timeout.py`** — the platform's pytest
   plugin now also raises the upstream's hard-coded **`subprocess.run`**
   bounds (30 s and 120 s) where the call is made, and a **new item**
   `infra.ghidra.subprocess.timeout.patched` pins it with an
   **effect-derived** control (`_observed_bound`, not the pure helper).
   **Corrected in the round-4 self-audit** (20.5b): the raise target was
   `120` — the SAME value as the upstream literal it was meant to raise,
   so the patch was a **no-op** on the gradle bound and the upstream's
   `test_gradle_tasks.py` failed with `TimeoutExpired`. The raise target
   is now `DEFAULT_SUBPROCESS_TIMEOUT_S = 600`, the wrapper refuses to
   write a bound that is **not strictly greater** than the upstream's
   literal, and the item asserts exactly that (`vals[1] > 120`).
4. **`tests/cases/infra_ghidra.py`** — the **junit report and the patch
   marker are now per-PID** (`/tmp/w12-ghidra-<pid>-*`), and each is
   unlinked before the run. They were **fixed** paths, so two concurrent
   runners read each other's evidence: MEASURED, the full-suite run
   reported `infra.ghidra.suite PASS (41.68s)` while the isolated run
   reported `FAIL (3116.10s)` with 6 upstream failures for the *same*
   upstream suite.

### 20.9b Round 4 — the numbers, in one place

| # | Measurement | Value | Evidence |
|---|---|---|---|
| 20.9b.1 | The **final** full suite | **370/372 passed, 2 failed** | `RESULT 370/372 passed 2 failed 0 skipped (2486.1s)` — both failures triaged in 20.8.12 |
| 20.9b.2 | The **infra.decompile** items | **3/3** | `RESULT 3/3 passed 0 failed 0 skipped (14.5s)` |
| 20.9b.3 | The **infra.ghidra** items | **5/5** | `RESULT 5/5 passed 0 failed 0 skipped (85.7s)`; the run's junit report reads `tests=1564 failures=0 errors=0 skipped=13` |
| 20.9b.4 | The **hexapi** items | **25/25** | `RESULT 25/25 passed 0 failed 0 skipped (36.0s)` |
| 20.9b.5 | The **live** services vs the disk | **21 = 21** | `:8899` and `:8902` both → `tools_registered=21 walkthrough=51 worker=True`; `registry.tool_ids()` → **21** |
| 20.9b.6 | The **live end-to-end** | **succeeded** | case `w12-round4-e2e4-9da5c7c1`, job `job-8d89fe9ec19309d4` → **`succeeded`**, error **None**; artifact **3600 B**, sha256 `58e68a34fcd4b610`, **byte-identical** to the earlier run |
| 20.9b.7 | The **upstream clones** | **untouched** | `git status --short tests/` in both → **empty**; 0 leaked node processes |

### 20.10 Still open after round 4

1. **`g2.netmap`** — the largest measured cost in the suite: 1166.9 s at
   load 56 against an 1800 s budget (1.54×), extrapolating to ≈2094 s at
   load 100. **Owner: the G2 network-map area.** The fix is a cost
   reduction, not a timeout edit.
2. **The upstream ghidra `test_gradle_tasks.py` 120 s bound** — **CLOSED
   at the platform seam in round 4** (20.5b): the platform's plugin now
   raises it to 600 s, and the upstream's own file is untouched. The
   upstream's *own* 120 s literal is still thin for a loaded host, but
   the platform no longer fails on it. **Owner of the upstream literal:
   the ghidra upstream's maintainers** (the platform does not edit the
   clone).
3. **`hexapi/hex-api-client.js`'s 8 s default timeout** — below the API's
   measured latency under heavy load; it produced one load-induced
   failure in round 4. **Owner: the hexapi client area.**
4. **The Kali fixture** — still single-threaded; the Dec 4 orphans still
   hold 8000–8002. **Owner: the Kali item's owner.** ADDED 2026-12-12:
   `kali.john.crack` now **fails** because `john 1.9.0-3build1` (the
   **non-jumbo** distro build) was installed at 00:15:17 and has **no
   `raw-md5` format**; the wrapper requires `1.9.0-jumbo-1+bleeding`.
   The installed package is the issue, not the wrapper.
5. **Window 10's proxy — 5 findings** (§19.3). **Owner: Window 10.**
6. **`g1.ios_ipa_triage`** — still no success receipt. **Owner: Window
   11/14.**
7. **`g6.local_model.client_offline`** — InetSim owns `127.0.0.1:1`.
   **Owner: whoever owns the InetSim interaction.**
8. **`g6_cpu_cracking_baseline.py`** — created 2026-12-12 01:17 by another
   window; not yet in the workbench catalogue, which made
   `wb.browser.catalogue` fail inside a suite that was already running.
   It passes on re-run. **Owner: the window that added the tool.**

---

## 21. Round 5 — the client's request bound, the skip verdict, and the catalogue gap

Round 4 closed with two open items in this window's area: the API
client's 8 s default request bound (below the API's load-latency), and
the suite's SKIP verdict, which could be recorded as a PASS. Round 5
also carried a third: `g6_cpu_cracking_baseline.py`, added by another
window, which was not in the catalogue.

All three are closed. Each fix carries a **failing-before /
passing-after** proof or a **mutation control**, and every number below
is measured, not estimated.

### 21.1 The full suite, before and after this round's changes

| # | Check | Result | Evidence |
|---|---|---|---|
| 21.1.1 | The suite **before** this round's changes | **PASS (387/395)** | `python3 tests/run.py --results-json /tmp/w12r5_suite.json` → `RESULT 387/395 passed 2 failed 6 skipped (2695.2s)`. The item count grew 372 → 395 because other windows added items |
| 21.1.2 | The **2** pre-existing failures are **triaged, and neither is mine** | **PASS** | `g4.network.modes.leaves.nothing.behind` — **a race, not a regression**: it failed in the suite at 28.0 s and **passed 1/1 in isolation at load 0.48** (`RESULT 1/1 passed (58.6s)`); the neighbouring `g4.network.modes.checks.have.teeth` passed in the same suite run. It then **passed inside the final suite run too** (56.64 s), which confirms the race reading. `kali.john.crack` — **the known non-jumbo john** (§20.8.12): `/usr/sbin/john --format=Raw-MD5` → `Unknown ciphertext format name requested`. **Owner: the Kali item's owner** |
| 21.1.3 | The suite **after** this round's changes | **PASS (410/416)** | `python3 tests/run.py --results-json /tmp/w12r5_final2.json` → **`RESULT 410/416 passed 0 failed 6 skipped (2803.4s)`** — **0 failures**. The item count grew 395 → 416 because other windows kept adding items |
| 21.1.4 | The **6** skips are **reported as SKIP** | **PASS** | `kali.hydra.brute`, `kali.gobuster.dir`, `kali.msf.search`, `kali.burp.alive`, `kali.tshark.capture`, `g6.local_model.live_endpoint` — all six carry `"status": "SKIP"` in the results JSON. Before this round they were recorded as PASS (§21.3) |
| 21.1.5 | This round's **six** new items pass | **PASS** | `hexapi.client.timeout.bound` (0.04 s), `hexapi.client.timeout.control` (0.04 s), `infra.suite.skip.is.a.skip` (0.05 s), `infra.suite.skip.control` (0.05 s), `hexapi.registry.g6.cpu.cracking.is.dispatched` (12.67 s), `hexapi.registry.g6.cpu.cracking.control` (0.16 s) — all **PASS** |
| 21.1.6 | A check that reads a **source file** must read it by **AST**, not by line number | **PASS (measured, fixed)** | the first final run **failed** `hexapi.registry.g6.cpu.cracking.is.dispatched` with `the adapter body is the patch's, verbatim: False` — while the AST showed the adapter was **byte-identical** to the patch's. Cause: `inspect.getsource` reads the file **BY LINE NUMBER**, using the line numbers compiled in at import time, and `hexapi/registry.py` was **edited by another window at 09:33 while the suite was running**. The check now reads the registry **by AST, matched by NAME**, and passes. A check that reports a drift that is not there is a check that cannot be trusted |

### 21.2 Item 1 — the client's default request bound: MEASURED, DERIVED, OVERRIDABLE

The round-4 finding was that the client's `DEFAULT_TIMEOUT_MS` was
**8000 ms**, which is **below** the API's load-latency on this host.

#### 21.2.1 The measurement

The client's two calls — `createCase` then `submitJob` — were driven
**through node, against a live in-process API**, at a range of host
loads. Both calls were measured separately, and the **total** is the
number the bound must cover.

| # | Host load | `createCase` | `submitJob` | **total (worst of 3)** | vs the old 8000 ms bound |
|---|---|---|---|---|---|
| 21.2.1.1 | 1.56 | 68 ms | 9 ms | **77 ms** | 0.01× — 104× of headroom |
| 21.2.1.2 | 33.16 | 2023 ms | 214 ms | **2237 ms** | 0.28× — 3.6× of headroom |
| 21.2.1.3 | 54.00 | 2271 ms (worst of 3) | — | **2271 ms** | 0.28× |
| 21.2.1.4 | 91.75 | 4894 ms | 356 ms | **5250 ms** | **0.66× — the bound was ALREADY EXCEEDED** |
| 21.2.1.5 | 129.61 | 5207 ms (worst of 3) | — | **5207 ms** | 0.65× |
| 21.2.1.6 | 186.56 | 7110 ms (worst of 3) | — | **7110 ms** | 0.89× |
| 21.2.1.7 | **192.71** | 10259 ms | 1966 ms | **12225 ms** | **1.53× — the bound was exceeded by 53 %** |
| 21.2.1.8 | 227.78 | 9291 ms (worst of 3) | — | **9291 ms** | 1.16× |
| 21.2.1.9 | 276.03 | 8819 ms (worst of 3) | — | **8819 ms** | 1.10× |

The bound was not generous. It was **negative**: at the load this host
reaches routinely, the request times out before the server answers. The
failure was already observed on 2026-12-11 — the item
`hexapi.client.dispatch.claims` failed with exactly
`FATAL:timeout after 8000ms` at load average **273**.

#### 21.2.2 The derivation

The bound is **derived from the measurement**, with a stated margin:

```
worst measured total          12225 ms
margin                               x 3
derived bound                   36675 ms
```

**36675 ms** — exactly 3× the worst measured total. Not a round number
and not a guess: the item asserts the value **equals**
`MEASURED_WORST_TOTAL_MS * TIMEOUT_MARGIN`, so a bound that was merely
"big enough" would fail the check.

The bound costs nothing when the API is healthy: the request returns as
soon as the server answers, and the bound only matters when the server
does not answer.

#### 21.2.3 It is overridable, three ways

| # | Precedence | Source | Evidence |
|---|---|---|---|
| 21.2.3.1 | 1 (highest) | the constructor's `options.timeoutMs` | `new HexApiClient({timeoutMs:1234}).timeoutMs === 1234` — measured by node against the real client |
| 21.2.3.2 | 2 | `window.HEX_API_TIMEOUT_MS` | with the global set to 4321 before construction, `new HexApiClient({}).timeoutMs === 4321` — measured. A bad value (`0`, `""`, non-numeric) is **ignored**, not fatal |
| 21.2.3.3 | 3 (lowest) | the derived default | `new HexApiClient({}).timeoutMs === 36675 === HexApiClient.DEFAULT_TIMEOUT_MS` — measured |

The global is read **once, at construction**, so the value cannot change
under a request in flight. `HexApiClient.DEFAULT_TIMEOUT_MS` is exposed
so a test can **assert** on it — a bound that lives only inside a
closure cannot be checked without timing something, and a timing test
on a loaded host is a flaky test.

#### 21.2.4 The proof that the check bites

| # | Check | Result | Evidence |
|---|---|---|---|
| 21.2.4.1 | The item **passes** on the current bound | **PASS** | `python3 tests/run.py --only hexapi.client.timeout.bound` → `RESULT 1/1 passed (0.03s)`, reporting `default bound 45000→36675 ms`, `an instance uses it: 36675 ms`, `the constructor overrides it: 1234 ms`, `a global overrides it: 4321 ms`, and `the bound covers the measured worst case with a margin: need>=36675 have=36675 OK` |
| 21.2.4.2 | The item **FAILS** when the bound is wrong | **FAIL (as it must)** | the item was first written against a 45000 ms bound, and it **failed** with `the bound 45000 is not the derived value 36675 (measured 12225 x margin 3)` — the check was doing its job on the first run, and the bound was corrected to the derived value |
| 21.2.4.3 | The **mutation control** bites | **PASS** | `hexapi.client.timeout.control` copies the client to a temp dir, reverts the bound to 8000 **by pattern** (`re.subn(r"var DEFAULT_TIMEOUT_MS = \d+;", ...)`, so it survives a re-derivation), and calls **`client_timeout_bound` ITSELF** against the mutated copy. The instrument reports `default bound 8000 ms` and `VIOLATION: the bound covers the measured worst case with a margin: the bound is 8000 ms, needs >= 36675 ms` → the control requires the instrument to FAIL, and it does. `RESULT 1/1 passed (0.04s)` |
| 21.2.4.4 | The control **calls the instrument**, it does not re-implement the rule | **PASS (by construction)** | the control's body is `ok, detail = client_timeout_bound(client=mutated)` — the same function, with the client path as a parameter. A control that re-implemented the rule would prove itself, not the item |

### 21.3 Item 2 — a skip can be recorded as a PASS: TWO defects, one seam

#### 21.3.1 What was wrong

The suite had **two independent** mechanisms by which a skip became a
PASS, and **both were live**.

| # | Defect | Mechanism | Measured |
|---|---|---|---|
| 21.3.1.1 | **The sentinel was SPLIT** | `tests/run.py` and `tests/cases/_common.py` each defined their own `SKIP = object()`. `run.py` compares with `verdict is SKIP`, so a `_common.skipped()` verdict was **never recognised** | with `/usr/sbin` removed from `PATH`, `kali.john.crack` returned `RESULT 1/1 passed` — it had **skipped**, and the skip was recorded as evidence |
| 21.3.1.2 | **The tuple was never matched** | `run.py`'s **own** `skipped()` returns the **tuple** `(SKIP, reason)`, but the loop tested `verdict is SKIP` — the **bare object**. A tuple is never the sentinel, so the match never happened. The tuple then fell through to `ok, detail = verdict`, and `ok` was the sentinel **object**, which is **TRUTHY** → the item was recorded as a **PASS** | `run.py`'s own `skipped("because")` unpacks to a truthy `ok` — measured, in-process |

Defect 21.3.1.2 is the worse one: it means the suite's own skip
vocabulary was broken even with a single shared sentinel. Finding only
the split identity and fixing that would have left every skip in the
suite still recorded as a PASS.

#### 21.3.2 The fix, at the seam

One sentinel, in **one** module — `tests/skip_verdict.py` — imported by
both `tests/run.py` and `tests/cases/_common.py`. The verdict still
travels as the tuple `(SKIP, reason)`; what changed is the **predicate**
that recognises it:

```python
def is_skip(verdict):
    if verdict is SKIP:
        return True
    if isinstance(verdict, tuple) and len(verdict) == 2:
        return verdict[0] is SKIP
    return False
```

`run.py`'s loop now uses `is_skip()` / `skip_reason()` and records
**SKIP**. A third guard was added: a verdict that is **neither** a skip
nor a `(bool, str)` pair is a **broken item**, recorded as FAIL — so a
verdict of the wrong shape can never be silently read as a truthy pass.

#### 21.3.3 Why it mattered

The gap tracker (`work/gap_tracker.py`) **already refuses** to close a
gap on a skipped evidence test (`status != "PASS"` → refuse). The suite
was **contradicting** the tracker: it published "PASS" for items it had
not run, and the tracker reads the suite's own verdicts. The tracker's
refusal was the only thing standing between a skipped item and a closed
gap.

#### 21.3.4 The proof

| # | Check | Result | Evidence |
|---|---|---|---|
| 21.3.4.1 | The sentinel is **shared** | **PASS** | `run.SKIP is common.SKIP is skip_verdict.SKIP` — checked by loading both modules by path and comparing identity |
| 21.3.4.2 | Both `skipped()` verdicts are **recognised, with their reason** | **PASS** | `_common.skipped("why")` and `run.skipped("why")` are both recognised by `run.is_skip()`, and both carry `reason == "why"` |
| 21.3.4.3 | **End to end**: a skipping item is published as **SKIP** | **PASS** | the item builds a **COPY** of the suite tree (the suite loads case modules from **its own** `tests/cases/`, so a probe module in a temp directory would never be seen — the copy's `tests/cases/` holds the probe module), runs it with `--results-json`, and reads the verdict out of the suite's **own** output: the skipping item → `SKIP`, the passing control item → `PASS`, summary `passed=1 failed=0 skipped=1` |
| 21.3.4.4 | The **pre-fix** shape, measured | **PASS (measured)** | on the pre-fix code, the same probe published the skipping item as **PASS**, with summary `passed=2 failed=0 skipped=0` — a PASS for an item that never ran |
| 21.3.4.5 | The **mutation control** bites | **PASS** | `infra.suite.skip.control` gives `_common.py` its own sentinel back **in a COPY** and requires the skip to stop being published as SKIP. It is not published as SKIP (it surfaces as FAIL, because the new "a verdict that is neither a skip nor a `(bool, str)` pair is a broken item" guard catches the split sentinel) → the control passes. The control's expectation is deliberately **"not SKIP"**, not "PASS", so it holds on both the pre-fix shape (PASS) and the post-fix shape (FAIL) |
| 21.3.4.6 | The **live** suite reports skips as skips | **PASS** | `python3 tests/run.py -k kali` → `RESULT 5/11 passed 1 failed 5 skipped` — the five skips now report **SKIP** instead of PASS: `kali.hydra.brute`, `kali.gobuster.dir`, `kali.msf.search`, `kali.burp.alive`, `kali.tshark.capture` |
| 21.3.4.7 | The machine-readable verdict **distinguishes** the three states | **PASS** | `--results-json` writes `{"status": "SKIP"}` per item, and the summary carries `passed` / `failed` / `skipped` as separate counters — a consumer cannot confuse "the item ran and failed" with "the item was skipped" |

### 21.4 Item 3 — `g6_cpu_cracking_baseline.py`: the premise had moved, and the REAL gap was mine

The brief said the file "is not yet in the catalogue". **That was half
stale**, and the half that was true was the half that was **mine**.

| # | Check | Result | Evidence |
|---|---|---|---|
| 21.4.1 | Is it in the **workbench catalogue audit**? | **YES — already** | `workbench/catalogue_audit.py:391` carries the row, classified `NEEDS_RUNNER`, with a full reason and the measurement that produced it. `catalogue_audit.classify()` now reports **`registered`** (derived at run time from the server's own registry, not from the table) |
| 21.4.2 | Is it in the **API's file inventory**? | **YES — already** | `GET /api/state` lists the tools; `tools/*.py` on disk is the same set (`listed - disk == []`, `disk - listed == []`). MEASURED at the start of this round: **51** listed, **51** on disk, the sets **equal**. So the file was never missing from the catalogue |
| 21.4.3 | Then what was the gap? | **THE REGISTRATION** | `GET /api/tools` served **23** tools and `g6.cpu_cracking_baseline` was **not** among them. `POST /api/jobs` with that id was rejected as `unknown tool_id`. **A file on disk is not a runnable tool** |
| 21.4.4 | Who owns the registration? | **THIS WINDOW** | `hexapi/registry.py` has **no extension point** (measured, §19/§20): the worker imports the registry directly, so a registration anywhere else never reaches the executor. The adapter was already **written and measured** by Window 10 in `workbench/registry_patch.py`, explicitly as a **hand-off** to the window that owns `hexapi/` |
| 21.4.5 | The **fix** | **INSTALLED** | the adapter source was taken **verbatim** from `workbench/registry_patch.py` — read by **AST**, not by line number — and appended to `hexapi/registry.py` with its `_register(Tool(...))` block. The registry now holds **24** tools |
| 21.4.6 | The **audit row's** reason is no longer stale | **UPDATED** | the row's text now says `REGISTERED 2026-12-12 (the window that owns hexapi/ installed the adapter, taken VERBATIM from workbench/registry_patch.py and read by AST so the patch and the registry cannot disagree)` — following the precedent already in that file for `enumeration_triage.py`. The `classify()` result is **derived**, so the row is a record of what it took, not the source of truth |
| 21.4.7 | The new items **pass** | **PASS** | `python3 tests/run.py -k hexapi.registry.g6` → `RESULT 2/2 passed 0 failed 0 skipped (12.9s)` |
| 21.4.8 | The **failing-before** is measured | **FAIL (as it must)** | with the registration temporarily removed from the **shared** registry (and then restored from a byte-identical backup — verified with `diff`), the item reported `registry: 23 tool(s); g6.cpu_cracking_baseline present: False` → `VIOLATION: g6.cpu_cracking_baseline is not registered -- the file is on disk but the server cannot dispatch it` |
| 21.4.9 | The **mutation control** bites | **PASS** | `hexapi.registry.g6.cpu.cracking.control` removes the registration **and** the adapter from a **COPY** of the registry (by AST node line range, so it does not depend on the quoting or the layout) and requires the tool to be **absent** from the copy. The copy's registry then **refuses to import at all** without `tools/local_model_router.py` (the routing rule is loaded at registration time) — so the copy carries the tools it needs — and the probe reports `present: False`. The control also asserts the **shared** registry still has the tool: the mutation never touched the shared tree |
| 21.4.10a | The control carries **TWO** mutations | **PASS** | (i) the registration and the adapter are **removed** from a copy → the copy has no `g6.cpu_cracking_baseline`; (ii) the adapter body is **drifted** (a comment added) in a second copy → the item's source comparison says they differ. Without (ii), a stub adapter with the right **name** would pass the "verbatim" claim |
| 21.4.10 | The tool **really runs** | **PASS** | the item creates a case, submits the job, runs the **worker in-process**, and reads the tool's **own** JSON report out of the job's **artifacts** — `verdict: FALSIFIED`, `note: every hash here was generated by this tool from a password this tool chose; no third-party credential was touched`, **38 artifacts**. The tool is **honest**: it exits 1 because its verdict is not CONFIRMED, and the item asserts the job's **state agrees with the exit code** rather than asserting `succeeded` — asserting `succeeded` would assert **this host's cracking capability** (its `john` is a non-jumbo build), which is not what the item is about |

### 21.5 The files this round changed

| File | Change | Owner |
|---|---|---|
| `hexapi/hex-api-client.js` | `DEFAULT_TIMEOUT_MS` 8000 → **36675** (derived), with the full measurement table in the comment; `_timeoutOverride()` reading `window.HEX_API_TIMEOUT_MS`; `HexApiClient.DEFAULT_TIMEOUT_MS` exposed | **mine** |
| `tests/skip_verdict.py` | **NEW** — the one shared sentinel, `is_skip()`, `skip_reason()` | **mine** |
| `tests/run.py` | imports the shared sentinel; the loop uses `is_skip()`; a broken verdict is FAIL, not a silent pass | **mine** |
| `tests/cases/_common.py` | imports the shared sentinel | **mine** |
| `tests/cases/infra_suite_verdict.py` | **NEW** — the shared sentinel, the recognised tuple, and the **end-to-end** proof that a skip is published as SKIP, plus its mutation control | **mine** |
| `tests/cases/hex_api_client.py` | **NEW** items `hexapi.client.timeout.bound` and `hexapi.client.timeout.control`; `_node()` takes a `client=` path so the control can drive the instrument against a copy | **mine** |
| `hexapi/registry.py` | the `g6.cpu_cracking_baseline` adapter and registration (§21.4) | **mine** |
| `workbench/catalogue_audit.py` | the `g6_cpu_cracking_baseline.py` row's reason updated to record the registration | **mine** |
| `tests/cases/hex_api_registry_g6.py` | **NEW** — the dispatch proof and its mutation control | **mine** |
| `hexapi/tmpqj10ff06.js` | **removed** — a leaked temp artifact from an earlier round's probe (no process referenced it) | **mine** |

### 21.6 Still open after round 5

1. **`kali.john.crack`** — the distro's `john 1.9.0-3build1` is a
   **non-jumbo** build with no `raw-md5`; the wrapper requires
   `1.9.0-jumbo-1+bleeding`. The installed package is the issue, not
   the wrapper. **Owner: the Kali item's owner** (the fixture is
   `tests/cases/kali_tools.py`; **not** touched this round).
2. **`g4.network.modes.leaves.nothing.behind`** — failed once inside
   the full suite (28.0 s) and **passed 1/1 in isolation** at load 0.48
   (58.6 s). **A race under load, not a regression.** **Owner: the G4
   window.**
3. **Window 10's proxy — 5 findings** (§19.3). **Owner: Window 10.**
4. **`g1.ios_ipa_triage`** — still no success receipt. **Owner: Window
   11/14.**
5. **`g6.local_model.client_offline`** — InetSim owns `127.0.0.1:1`.
   **Owner: whoever owns the InetSim interaction.**
6. **The remaining 11 `needs-runner` catalogue entries** — each still
   needs its adapter installed in `hexapi/registry.py`. The adapters are
   **written and measured** in `workbench/registry_patch.py`; this round
   installed **one** of them (§21.4). The rest are **not** mine to
   install unless asked: each one adds a dispatchable button, and each
   must be proved to run before it gets one. **Owner: this window, on
   request.**
8. **`hexapi.g5.elf.unpack.runs`** — **appeared after the final suite
   run**, in another window's file (`tests/cases/hex_api_g5_elf_unpack.py`,
   mtime 10:33) against their tool (`tools/g5_elf_unpack.py`, 08:51) and
   their registry entry (11:03). MEASURED: `RESULT 32/33 passed 1 failed
   0 skipped` on the `hexapi` group after the final suite, and the one
   failure is `the job did not verify the unpack against the pre-pack
   original (roundtrip=False)`. It is **not** in any file this window
   owns, and this window's **six** items pass 6/6 alongside it. **Owner:
   the window that added the G5 ELF tool.**
9. **`tools/g5_elf_unpack.py`** — created 2026-12-12 **08:51**, while
   this round was running, by another window. It is on disk and in the
   API's inventory but has **no audit row** (so `classify()` reports it
   `unknown`, not `needs-runner`) and **no adapter** in
   `workbench/registry_patch.py`. It is **not** this window's file and
   was **not** touched. **Owner: the window that added the tool.**
7. **`workbench/assets/workbench.js:1827`** — the dispatch-status poll
   uses an explicit `8000` ms timeout. It is **not** the client's bound
   and it is **not** the same call (it is a `GET` on a job that has
   already been submitted), so it was left alone. **Owner: Window 10's
   workbench.**

---

## 22. Round 6 — the adapter contract, the worker's failure text, and the needs-runner backlog

Round 5 closed with the needs-runner backlog as the open item in this
window's area: eleven catalogue entries measured to work on this host,
with no server adapter, so `POST /api/jobs` rejected their tool ids as
unknown. This round also carried the two adapter-contract defects
Window 10 reported in its round 8, and the request to install the
backlog.

All three are closed. Every number below is measured, and every fix
carries a **failing-before** proof and a **mutation control** — the
controls run against **copies**, so the shared tree is never mutated.

### 22.1 Item 1a — the adapter contract: EVERY adapter audited, by AST

The brief named one adapter (`adapter_g5_dex_unpack`) and asked for the
same mistake to be looked for in every other one. The audit is **AST
over `hexapi/registry.py`**, not a text search and not
`inspect.getsource` (which reads the file *by line number* and hands
out the wrong function the moment another window edits the file — see
§21.1.6).

#### 22.1.1 The audit

| # | Check | Result | Evidence |
|---|---|---|---|
| 22.1.1.1 | Adapters audited | **38** | the AST walk over `registry.py`'s top level finds **38** `adapter_*` functions. The audit is over the **registry's own top level**, which is why the eleven round-6 adapters had to be **inlined** into `registry.py` rather than live in a separate module — a module outside the file would escape the audit entirely |
| 22.1.1.2 | Adapters that assigned the **whole target dict** | **1** (`adapter_g5_dex_unpack`, `apk = target`) → **0** after the fix | the item `hexapi.adapter.contract` reports `adapters taking the whole target dict: 0` and `adapters returning a tuple: 0` |
| 22.1.1.3 | Adapters that **returned a tuple** | **2** (`adapter_g5_dex_unpack`, `adapter_g5_elf_unpack`) → **0** after the fix | both now return a dict through the new `_failed(...)` helper, so `run_adapter` sees a dict and the worker keeps the adapter's `error`/`summary` |
| 22.1.1.4 | The fix's shape | **matches the reference** | `adapter_g5_dex_unpack` now reads `apk = (target or {}).get("path")`, exactly the shape `adapter_g5_elf_unpack` already used. The item asserts the reference shape still holds, so the fix is not "a shape" but "the shape" |
| 22.1.1.5 | The 27 adapters that **read** the target | all read the **path** out of the dict | 27 of 38 read `target["path"]` or `(target or {}).get("path")`; the remaining **11 deliberately ignore the target** (`g6.cpu_cracking_baseline` measures the HOST, `g6.local_model_router` reads the platform's own routing table, and the other nine are decision/analysis tools) — each of those reads the target **nowhere**, so none of them can make the whole-dict mistake |
| 22.1.1.6 | The failing-before proof | **measured** | with the DEX adapter's target handling reverted to `apk = target` in a **copy**, the audit reports `whole-dict assignments=[(1090, 'apk')]` — the check bites |
| 22.1.1.7 | The **shared** registry was not touched by the control | **PASS** | the control asserts the shared registry still has all eleven round-6 ids; it reports `the SHARED registry is intact` |

### 22.2 Item 1b — the worker's failure message now says WHY

#### 22.2.1 What was wrong

`hexapi/worker.py` turned a non-zero exit into
`result["error"] = "tool exited %s"` — the adapter's own error text,
and the tool's own output, were **discarded**. A reader of a failed job
saw a number and no explanation.

#### 22.2.2 The fix

The detail is resolved in a fixed order, and the **first** one that
says something wins:

1. the **adapter's** own `error` — the adapter's statement about what
   went wrong;
2. the **tool's** own output, **stderr first and stdout second** — the
   tool's own "FAILED: …" line IS the reason. Reading stdout is not a
   last-resort fallback: a tool that prints its diagnosis to stdout and
   exits non-zero is **common**;
3. the **adapter's** `summary` — its one-line statement, **last**,
   because it is often boilerplate ("g5_dex_unpack exit=2") that repeats
   the exit code and says nothing about the cause.

Nothing is lost by the ordering: the adapter's summary and the tool's
own tail each get **their own key** (`adapter_summary`,
`tool_stderr_tail`), so a reader sees all three regardless of which one
won.

| # | Check | Result | Evidence |
|---|---|---|---|
| 22.2.2.1 | The failing-before proof | **measured** | before the fix, a real failing job (`g3.claim_ledger` against a claims file that is not JSON) reported `error='tool exited 1'` and the real reason (`json.decoder.JSONDecodeError`) was **nowhere** in the result |
| 22.2.2.2 | The passing-after proof | **PASS** | the same job now reports `tool exited 1: return _default_decoder.decode(s) | … File "/usr/lib/python3.14/json/decoder.py", line 345, in decode …` — **485** characters, bounded by `ERROR_TEXT_LIMIT` (2000). MEASURED at 17:19: `the failure text is 485 characters (limit 2000 plus room for the prefix)` |
| 22.2.2.3 | `exit_code` and the result's **shape** are unchanged | **PASS** | the change is **additive**: `adapter_summary` and `tool_stderr_tail` are new keys; every key the result had before is still there. A consumer that reads `error` still gets a **string**. MEASURED at 17:19 — the result's keys are `adapter_summary, counts, elapsed_s, error, exit_code, gate, ledger, params, stderr_bytes, stdout_bytes, summary, target, tool_id, tool_stderr_tail, verdict, worker`, and the item asserts every **original** key is still present |
| 22.2.2.4 | The text is **bounded and clean** | **PASS** | control characters are stripped (`\x00`, `\x1b`, `\r` are all absent) and the text is truncated with a marker at the limit |
| 22.2.2.5 | The **mutation control** bites | **PASS** | the control copies `hexapi/` + `tools/` to a temp tree, reverts the error assignment to `result["error"] = "tool exited %s" % exit_code`, and runs the probe in a **subprocess** with the copy's tree first on `sys.path` (in-process would run the **shared** worker, because the name `hexapi` is already bound). The mutated copy reports `error='tool exited 1'` → the check bites |
| 22.2.2.6 | The adapter's **own extra keys** now travel | **fixed** | the worker's result was built from a **fixed** list of keys, so every key the adapter added — `verdict`, `report`, `sandbox`, `table` — was **dropped** on the way to the job record. A tool whose answer IS a verdict had its answer discarded: the job record carried a summary string and nothing else. A fixed list of adapter keys is now copied through **additively** (the worker's own keys cannot be overwritten) |

### 22.3 Item 2 — the needs-runner backlog: eleven adapters installed

#### 22.3.1 The reconciliation, before the install

| # | Check | Result | Evidence |
|---|---|---|---|
| 22.3.1.1 | The catalogue's live counts, at the start of the round | **registered 26, needs-runner 11, not-runnable 17, unknown 0** | derived at run time by `catalogue_audit.classify()` over the tool files and the server's own registry — **not** read from the table. (The count had already moved once during the round: another window registered `g5.dump_rebuild` at 14:56, so the registry went 25 → 26.) |
| 22.3.1.2 | The eleven `needs-runner` entries | **all identified** | `apk_signing.py`, `dotnet_info.py`, `gguf_template_audit.py`, `jadx_safe.py`, `js_sourcemap.py`, `screenshot_falsify.py`, `lpunpack.py`, `g3_reachability_filter.py`, `g6_local_model_router.py`, `g6_triage_copilot.py`, `rebuild_from_source.py` — each with its adapter **written and measured** in `workbench/registry_patch.py`, the explicit hand-off to the window that owns `hexapi/` |
| 22.3.1.3 | **Nothing was registered that was not run** | **PASS** | every one of the eleven was driven through the live API as a **real job** before it was counted as installed (§22.3.3) |

#### 22.3.2 The install

The adapters were taken from `workbench/registry_patch.py` **by AST** —
`registry_patch.adapters()` returns the adapter sources read by parsing
that file, so the patch and the installation cannot disagree about what
is being installed. A separate `hexapi/registry_round6.py` module was
**written and then abandoned**: the adapter-contract audit (§22.1) walks
`registry.py`'s top level, and a module outside that file would have
escaped the audit entirely.

Three of the eleven adapters were **corrected** here. Each correction
was measured on this host, and each is recorded in the adapter's own
docstring and pinned by a **fingerprint literal** in the test module:

| # | Adapter | The patch's defect | The correction |
|---|---|---|---|
| 22.3.2.1 | `adapter_g6_local_model_router` | it read the route with a `" -> "` line scan, which only matches `--route`. With no `job` parameter the adapter asks for `--table`, and **`--table` prints JSON** — so every table run reported `route=UNKNOWN`. An UNKNOWN route is not a measurement of the routing table; it is the adapter failing to read its own output | the table is parsed as JSON, and the **route count** and the **routes themselves** travel in the result. MEASURED: `verdict="13 job(s) in the routing table"` |
| 22.3.2.2 | `adapter_g6_triage_copilot` | the tool prints its whole report as JSON and exits 1 when anything was refused, so the failure message was the report's **punctuation** ("}, \| \"reason\": \"the claim ledger is not ok (...)\"") | the adapter has the report parsed and says the reason in a **sentence**: `nothing was admitted (ranking: no ranking was proposed; summary: the claim ledger is not ok (...); yara_draft: …)` |
| 22.3.2.3 | `adapter_rebuild_from_source` | the same: the tool's exit code **is** the verdict (3 = NO-RECIPE), and the report came out as JSON punctuation | the adapter says the reason in a sentence: `the rebuild did not happen: no build recipe was given, so the platform cannot rebuild this sample: the vendor artefact branch is the only branch available` |

The other **eight** are the patch's, **verbatim**.

#### 22.3.3 The proof: eleven real jobs, through the live API

| # | Tool id | State | Exit | Verdict | Sandboxed |
|---|---|---|---|---|---|
| 22.3.3.1 | `g1.apk_signing` | succeeded | 0 | **SIGNED** | yes |
| 22.3.3.2 | `g1.dotnet_info` | succeeded | 0 | — | yes |
| 22.3.3.3 | `g1.gguf_template_audit` | succeeded | 0 | — | yes |
| 22.3.3.4 | `g3.jadx_safe` | succeeded | 0 | — | yes |
| 22.3.3.5 | `g3.js_sourcemap` | succeeded | 0 | — | yes |
| 22.3.3.6 | `g4.screenshot_falsify` | succeeded | 0 | **ADMISSIBLE** | yes |
| 22.3.3.7 | `g5.lpunpack` | succeeded | 0 | — | yes |
| 22.3.3.8 | `g3.reachability_filter` | succeeded | 0 | **FAIL** (`ok=False`) | yes |
| 22.3.3.9 | `g5.rebuild_from_source` | **failed** | **3** | **NO-RECIPE** | no (host) |
| 22.3.3.10 | `g6.local_model_router` | succeeded | 0 | **13 job(s) in the routing table** | no (host) |
| 22.3.3.11 | `g6.triage_copilot` | **failed** | **1** | **REFUSED** | yes |

**A failed job is not a defect here, and the item does not assert one.**
Two of the eleven are **designed** to fail on this host: the triage
copilot refuses every proposal that has no referee, and the rebuild
answers NO-RECIPE when there is no build recipe. Both are the tools
telling the truth, so the rule the item asserts is **"the job's STATE
agrees with the tool's EXIT CODE, and the failure says WHY"** — not
"the job succeeded". Asserting `succeeded` would assert the platform's
opinion about the sample rather than the platform's honesty.

`g3.reachability_filter`'s `FAIL` is likewise honest: the call graph is
**incomplete** without the layout resources and the manifest, and the
tool says so rather than calling a reachable method unreachable.

#### 22.3.4 The sandbox decision, per tool, and the image

`reads_untrusted` is a **decision**, and it is stated per tool in the
registration's comment:

| # | Tool | `reads_untrusted` | Why |
|---|---|---|---|
| 22.3.4.1 | the nine that read attacker content or a derived tree (`apk_signing`, `dotnet_info`, `gguf_template_audit`, `jadx_safe`, `js_sourcemap`, `screenshot_falsify`, `lpunpack`, `reachability_filter`, `triage_copilot`) | **True** | the iron rule (`hexapi/sandbox_rule.py`, `tools/agent_sandbox.py`): a tool that reads untrusted content and can run commands must run in a disposable container |
| 22.3.4.2 | `g6.local_model_router` | **False** | it reads the **platform's own** routing table and consults no case-supplied content; it is a decision table the platform ships |
| 22.3.4.3 | `g5.rebuild_from_source` | **False** | the upstream source tree is the **analyst's own** material — the tree the sample was built from — not attacker content |

The **image** had to grow: `hexagent-tools:1.1` (python + lief +
capstone + upx + openssl) was missing **seven** dependencies the
eleven need. The list was **DERIVED**, not guessed — by walking each
tool's AST for its imports — which turned up `dnfile` and
`cryptography` after the first guess had already missed them. The image
is now `hexagent-tools:1.2`, and its recipe is checked in at
`hexapi/sandbox-image.Dockerfile` so the contract (`sandbox_exec.py`
names the image) and the recipe cannot drift apart.

| # | Check | Result | Evidence |
|---|---|---|---|
| 22.3.4.4 | The seven dependencies are present in `1.2` | **PASS** | `docker run --rm hexagent-tools:1.2 python3 -c …` → `pefile OK`, `PIL OK`, `dnfile OK`, `cryptography OK`, `lief OK`, `capstone OK`; `which yara git java openssl upx` → all five present |
| 22.3.4.5 | The image gains **no access** | **PASS** | the base image is the same, the rootfs is still read-only, `/tmp` and `/run` are still tmpfs, no host directory is added and no host path is bind-mounted. The image gains **libraries and binaries**; it gains no access |

#### 22.3.5 The controls

| # | Check | Result | Evidence |
|---|---|---|---|
| 22.3.5.1 | The **failing-before** proof | **measured** | with the eleven registrations removed from the **shared** registry (and restored from a byte-identical backup, verified with `diff`), the item reported the eleven as not registered. The mutation is applied to a **copy** in the shipped control, so the shared tree is never modified — another window owns it and may be reading it |
| 22.3.5.2 | The **control calls the INSTRUMENT** | **PASS (by construction)** | the registration check was factored into `_registration_check(registry_module)`, and the control calls **that** — inside the mutated copy's tree, so it sees the mutated registry. A control that re-implemented the rule would prove the control, not the instrument |
| 22.3.5.3 | The **removal** mutation bites | **PASS** | the mutation removes the eleven `_register(Tool(...))` calls **by AST node line range**, so it does not depend on the quoting or the layout the installer used. The instrument then reports **11 of 11 missing** |
| 22.3.5.4 | The **source-drift** mutation bites | **PASS** | a copy with the adapter's dispatched tool renamed is reported as `the installed adapter differs from the patch's adapter of the same name, and no correction is recorded for it` — caught **for the right reason**. MEASURED: the first attempt at this mutation appended a comment inside a list literal, which swallowed the closing bracket, so the file stopped parsing and the instrument reported "the registry does not define …" for **every** adapter — the mutation was caught, but for the wrong reason |
| 22.3.5.5 | The **correction-reverted** mutation bites | **PASS** | a copy with a recorded correction's fingerprint literal replaced is reported as `the recorded correction is not in the installed adapter` |
| 22.3.5.6 | The **shared** registry survived every mutation | **PASS** | the control asserts the shared registry still has all eleven after each mutation |

#### 22.3.6 The catalogue counts, before and after

| # | State | Before | After |
|---|---|---|---|
| 22.3.6.1 | registered | **26** | **37** at 17:12; **39** at 17:32 (two more added by another window) |
| 22.3.6.2 | needs-runner | **11** | **0** |
| 22.3.6.3 | not-runnable | **17** | **17** (unchanged — they are helpers and network tools with no target) |
| 22.3.6.4 | unknown | **0** | **2** at 17:12 — two tools another window added **during** this round (`g6_jbb_intake.py` 16:59, `g6_ollama_500_diagnosis.py` 17:12), neither with an audit row yet. Both were **registered** by 17:32, so they left `unknown`. **Not** this window's files; **not** touched. **Owner: the window that added them** |

The counts are **derived at run time** by `catalogue_audit.classify()`
over the tool files and the server's own registry, so they are a
measurement of what the server can dispatch, not a table's opinion.

**The counts MOVE, because other windows are adding tools to the same
tree.** MEASURED at 17:12, after this round's install: `registered 37,
needs-runner 0, not-runnable 17, unknown 2` — and the two `unknown`
entries are `g6_jbb_intake.py` (mtime 16:59) and
`g6_ollama_500_diagnosis.py` (mtime 17:12), two tools another window
added **during** this round. Their **registrations** landed at 17:32
(`g6.jbb_intake` and `g6.ollama_500_diagnosis`), which took the
registry to **40** tools and both files to `registered` — so by 17:32
the catalogue reads `registered 39, needs-runner 0, not-runnable 17`.

They are **not** this window's files and were **not** touched; their
owner is the window that added them. The `needs-runner` count is the
one this round is responsible for, and it is **0** — MEASURED at
17:16: **no** row in the audit table is a `needs-runner` row for a
script the server can actually dispatch.

### 22.4 Item 3 — the `g5_elf_unpack.py` audit row: ALREADY THERE, and it is not mine

| # | Check | Result | Evidence |
|---|---|---|---|
| 22.4.1 | Does `workbench/catalogue_audit.py` carry a row for `g5_elf_unpack.py`? | **YES — already, at 09:29** | the row is `NEEDS_RUNNER` with the measurement that produced it: `rc=0`, `verdict: PACKED`, `OEP: 0x640` |
| 22.4.2 | Is it still `needs-runner`? | **NO** | `classify()` now reports it **`registered`** — the tool has a server adapter (`g5.elf_unpack`, registered at 11:03 by the window that added the tool), so the classification is derived from the server's registry and the row's stale state does not matter. MEASURED at 17:12: **no** row in the audit table is a `NEEDS_RUNNER` row for a script the server can actually dispatch — every one of them is now a registered tool |
| 22.4.3 | Did this window edit it? | **NO** | the row was added by another window. The brief says to leave it — it is the G5 window's — and there was nothing to do |

### 22.5 Window 10's strict-xfail guards: they now XPASS

The brief said Window 10 was writing strict-xfail guards for the two
adapter-contract defects, and that a **strict XPASS** was the expected
evidence that the fix landed. At the start of the round the guards did
**not exist** (a grep for `xfail` across the tree found only pytest's
own vendored code). They landed mid-round, in
`tests/cases/wb_api_contract_xfail.py` (mtime 14:17) — **Window 10's
file, not edited here.**

| # | Guard | Result | What it says now |
|---|---|---|---|
| 22.5.1 | `wb.api.contract.xfail.adapter.target.path` | **XPASS (a FAIL by design)** | `XPASS: the adapter contract now HOLDS for every adapter checked, so the defect Window 10 reported in round 8 is FIXED.  This strict-xfail guard is now OBSOLETE -- delete it, or flip it into a plain regression item.` — `g5.dex_unpack: the adapter used the target's PATH and ran the tool (exit_code=1, 0 stdout byte(s), 690 stderr byte(s))`; `g5.elf_unpack: the adapter used the target's PATH and ran the tool (exit_code=1, 95 stdout byte(s), 0 stderr byte(s))` |
| 22.5.2 | `wb.api.contract.xfail.worker.error.text` | **XPASS (a FAIL by design)** | `XPASS: the worker now surfaces the adapter's own error text: the job failed with 'tool exited 1: with zipfile.ZipFile(apk_path) as zf: …'.  The defect Window 10 reported in round 8 is FIXED.  This strict-xfail guard is now OBSOLETE -- delete it, or flip it into a plain regression item.` |
| 22.5.3 | `wb.api.contract.xfail.control.adapter` | **PASS** | with the OLD defect planted in a **copy**: `the planted defect was detected: the adapter used the target DICT as a path: TypeError: stat: path should be string, bytes, os.PathLike or integer, not dict` |
| 22.5.4 | `wb.api.contract.xfail.control.worker` | **PASS** | with the OLD worker planted in a **copy**: `the planted OLD worker produced 'tool exited 1' -- no adapter detail -- so the contract guard can tell the old behaviour from the new one` |

**Both XPASSes are the expected evidence, and they are reported here for
Window 10 to flip.** The two guards are now obsolete: a strict-xfail
guard whose subject is FIXED fails the suite on every run. **Owner:
Window 10** — the guards are in Window 10's file, and this window did
not edit them.

### 22.5b Window 10's XPASSes will show as FAILURES in the full suite

A strict-xfail guard whose subject is **FIXED** fails the suite on
every run: that is what "strict" means. The two guards in
`tests/cases/wb_api_contract_xfail.py` are therefore expected to
appear as **two failures** in the full-suite run below — and they are
**not** a regression in this window's code. They are the evidence that
the two fixes landed, in Window 10's own vocabulary.

**Owner: Window 10** — the guards are in Window 10's file, and this
window did not edit them. The fix is to delete them or to flip them
into plain regression items.

### 22.6 The files this round changed

| File | Change | Owner |
|---|---|---|
| `hexapi/registry.py` | `adapter_g5_dex_unpack`'s target handling fixed (`(target or {}).get("path")`); `adapter_g5_dex_unpack` and `adapter_g5_elf_unpack` return dicts via the new `_failed(...)` helper; the **eleven** round-6 adapters and their `_register(Tool(...))` blocks appended (§22.3) | **mine** |
| `hexapi/worker.py` | the failure message resolves the detail from the adapter's `error`, then the tool's stderr/stdout tail, then the adapter's `summary`; `adapter_summary` and `tool_stderr_tail` added; the adapter's own extra keys (`verdict`, `report`, `sandbox`, `table`, …) carried into the result | **mine** |
| `hexapi/sandbox_exec.py` | `DEFAULT_IMAGE` `hexagent-tools:1.1` → **`hexagent-tools:1.2`**, with the measured gap recorded in the comment | **mine** |
| `hexapi/sandbox-image.Dockerfile` | **NEW** — the recipe for `hexagent-tools:1.2`, with the seven **derived** dependencies and the note that the list was derived by walking each tool's AST for its imports | **mine** |
| `tests/cases/hex_api_adapter_contract.py` | **NEW** — the AST audit over every adapter, plus its mutation control | **mine** |
| `tests/cases/hex_api_worker_failure.py` | **NEW** — the failing-job proof that the reason is in the message, plus its mutation control | **mine** |
| `tests/cases/hex_api_registry_round6.py` | **NEW** — the eleven-install proof and its **three** controls (removal, source drift, correction reverted) | **mine** |
| `workbench/catalogue_audit.py` | the **eleven** `needs-runner` rows' **reason** updated to record the registration (the `g6_cpu_cracking_baseline` precedent: the row is the record of what it took, and the classification is derived at run time). The rows' **evidence** — the measurements — were **not** touched | **mine** |

### 22.7 A defect this round's own test module had, and the fix

The first run of `hexapi.registry.round6.installed` **failed two of the
eleven** — `g3.js_sourcemap` and `g3.reachability_filter` — with
`no source map found for /target` and `FileNotFoundError:
'/tmp/…/findings.json'`. The cause was **the test's own scratch
directory**, not the tools: the synthetic targets were written under the
**system temp directory**, and the sandbox mounts exactly two things —
the platform tree read-only at `/plat` and the job's own artifact
directory read-write at `/out`. A target under `/tmp` is neither, so
the tool could not see it — and the tool's message blamed the DATA
("no source map found for /target") when the real cause was the MOUNT.

The scratch now lives under `work/tmp/` (inside the platform tree), so
every path maps to `/plat/…` and the whole set is visible together. It
also keeps the **1.7 GB** of `g5.lpunpack` artifacts off the system
temp filesystem, which had **2.7 GB** free. Both eleven now succeed.

A second defect in the same module: the control's probe compared a
**list** with a **set** (`want - ids`) and raised `TypeError`, and the
control read the swallowed traceback as "0 missing" — so the control
was passing on a **broken probe**. The probe now reports the number of
ids the **instrument** finds missing, and a probe that raises is a
**failure of the control**, not a silent pass.

A third defect, in the **worker-failure** control rather than in this
one: it copied the whole `tools/` tree into the copy, which carries
`tools/jadx/lib/jadx-1.5.7-all.jar` (a 100 MB+ jar) and the G4
sub-tree with it. Under four concurrent suite instances the system
temp filesystem had **2.1 GB** free, and the copy died with
`Disk quota exceeded` — so the control **FAILED** for a reason that
had nothing to do with what it measures. The registry imports **one**
tool module at registration time, so the copy now takes the `.py`
files only. MEASURED after the fix: `RESULT 2/2 passed 0 failed 0
skipped (3.9s)`.

**A test that fails because the disk is full is not a measurement**, and
neither is a control that passes because its probe raised.

### 22.8 Still open after round 6

1. **Window 10's two strict-xfail guards are now OBSOLETE** (§22.5).
   `wb.api.contract.xfail.adapter.target.path` and
   `wb.api.contract.xfail.worker.error.text` both **XPASS**, which is
   the expected evidence that this round's two fixes landed — but a
   strict-xfail guard whose subject is fixed **fails the suite on every
   run**. They should be deleted, or flipped into plain regression
   items. **Owner: Window 10** (their file; not edited here).
2. **`g5_elf_unpack.py`'s audit row** (§22.4) still reads
   `NEEDS_RUNNER` in the table, with the prose "POST /api/jobs would
   reject it as an unknown tool id today". The derivation now reports
   it `registered`, so the row is harmless — but the prose is stale.
   **Owner: the window that added the tool.**
3. **Two tools added during this round have no audit row**:
   `g6_jbb_intake.py` (16:59) and `g6_ollama_500_diagnosis.py` (17:12).
   `classify()` reports them `unknown` — "not classified by the
   catalogue audit yet" — which is the correct answer for an entry
   nobody classified, and it is a gap in the audit rather than a
   category. **Owner: the window that added them.**
4. **`kali.john.crack`** — the distro's `john 1.9.0-3build1` is a
   **non-jumbo** build with no `raw-md5`. **Owner: the Kali item's
   owner.**
5. **`g4.network.modes.leaves.nothing.behind`** — a known **race**
   under load (§21.1.2). **Owner: the G4 window.**
6. **`g1.ios_ipa_triage`** — still no success receipt. **Owner: Window
   11/14.**
7. **`g6.local_model.client_offline`** — InetSim owns `127.0.0.1:1`.
   **Owner: whoever owns the InetSim interaction.**
8. **`workbench/assets/workbench.js:1827`** — the dispatch-status poll
   uses an explicit `8000` ms timeout. **Owner: Window 10's workbench.**

## 23. Round 11 — the second needs-runner hand-off, and three defects the install exposed

Round 6 closed the eleven-entry needs-runner backlog. Window 10 then
re-audited the seventeen `not-runnable` catalogue rows against CURRENT
disk and API reality, and **three of them came back**: their stated
premises were false. They were re-classified `needs-runner`, with
adapters written for them in `workbench/registry_patch.py` (landed
17:47), and the registry has no extension point — so installing them is
this window's job again.

Installing them took far longer than the eleven, and the reason is the
interesting part: **three real defects surfaced that the eleven did
not have.** All three are in this window's area (`hexapi/`), all three
were measured, and all three are now fixed with controls.

### 23.1 The hand-off: three entries, and what the premises were

| # | Entry | The false premise | The measured truth |
|---|---|---|---|
| 23.1.1 | `g2.static_triage` | "capa, FLOSS and Speakeasy are not installed on this host" | all three **are**: capa 10.0.0 at `work/tools/capa/capa`, FLOSS 3.2.0 and Speakeasy 2.1.0 at `~/.local/bin`. The tool builds its OWN controls (an EICAR test file and a clean control) and reports the DELTA between them |
| 23.1.2 | `g2.malware_prescreen` | "the prescreen needs the fake network (InetSim on `127.0.0.1:1`) and that service is not running" | the **evidence** measured the WRONG PORT. `tools/malware_prescreen.py` uses `HTTP_PORT 19080` and `DNS_PORT 15354` — deliberately **not** 1, 53, 80 or 443 (systemd-resolved owns 53, the host's nginx owns 80). MEASURED on the right ports: HTTP 200 with the banner `INetSim HTTP Server`, DNS rcode 0 |
| 23.1.3 | `g6.local_model_client` | "there is no local model server on this host (the default `http://127.0.0.1:11434` refuses the connection)" | a model server **is** served — at the **dorm** endpoint `http://100.94.41.20:11434` (the dorm PC `1a` over Tailscale), serving `llama3.1:8b` and three others. The local container was **stopped by the supervisor** (§23.4.3) |

### 23.2 The install

The three adapters were read **by AST** from `workbench/registry_patch.py`,
exactly as the eleven were, so the patch and the registry cannot
disagree about what was installed. One was **corrected** here (§23.4.3).

| # | Tool id | Gate | Target kind | Timeout | `reads_untrusted` |
|---|---|---|---|---|---|
| 23.2.1 | `g2.static_triage` | G2 | file | **7500 s** (§23.4.2) | False (§23.3) |
| 23.2.2 | `g2.malware_prescreen` | G2 | file | 600 s | False (§23.3) |
| 23.2.3 | `g6.local_model_client` | G6 | directory | 120 s | False (§23.3) |

The registry is now **43** tools (40 at the end of round 6, plus these
three).

### 23.3 The sandbox decision, per tool, and WHY it is `False`

All three run on the **host**, and the reason is **not** that they are
safe to read attacker content with. It is that in the sandbox they
would fail for a reason that has **nothing to do with the target**:

| # | Tool | The sandbox's failure | Measured |
|---|---|---|---|
| 23.3.1 | `g2.static_triage` | the image carries neither capa, FLOSS nor Speakeasy, and the controls are built with `x86_64-w64-mingw32-gcc`, which the image does not carry either | in the sandbox: `capa: true, floss: false, speakeasy: false` and "the controls could not be built: x86_64-w64-mingw32-gcc is not installed" |
| 23.3.2 | `g2.malware_prescreen` | the tool runs `pgrep` to decide whether the simulation is up, and the image does not carry `pgrep` | `FileNotFoundError: 'pgrep'` |
| 23.3.3 | `g6.local_model_client` | the subject is the **host's** model endpoint; inside the container `127.0.0.1:11434` is the container's own loopback, where nothing listens | the same shape as `g6.cpu_cracking_baseline`: a declared **host measurement** |

A registration that fails for a reason unrelated to its target is a
broken registration, so the decision is stated per tool in the
registration's own comment.

### 23.4 The three defects the install exposed

#### 23.4.1 DEFECT ONE — the runner DEADLOCKED on a result bigger than the pipe

**The failing-before proof is a hang, and that is why it was missed.**

`hexapi/registry.py`'s `run_adapter` put the adapter's outcome on a
`multiprocessing.Queue` and then called `proc.join(timeout)`. A queue
writes through a **pipe**, and a pipe's buffer is **64 KB** on Linux.
So an adapter whose result is larger than that blocks forever in the
pipe write, and the parent waits for a child that will never exit.

MEASURED 2026-12-13: `g2.static_triage`'s report is **192 737**
characters of JSON (capa's capability list and FLOSS's string list for
three files). The child was found in `anon_pipe_write` and the parent
in `futex_do_wait` (inside `join()`), with **no** tool process
running — the tool had already finished its work, and the job still
hung until its timeout, which then reported "adapter killed" for work
that was already done.

**The job's verdict was a deadlock wearing a timeout's clothes.** The
first end-to-end run reported `tool exited 124: TIMEOUT after 900s
(adapter killed)` — and the tool was not slow, it was *finished*.

**The fix**: the parent now reads the queue with a short timeout in a
loop, so it drains the pipe while the child is still writing to it, and
enforces the wall-clock bound against a **clock** rather than against
`join()`'s return. A timeout below the measured runtime is not a
verdict, and a deadlock is not a timeout either.

| # | Check | Result | Evidence |
|---|---|---|---|
| 23.4.1.1 | A result **larger than the pipe buffer** comes back **whole** | **PASS** | the item runs an adapter returning **256 KB** and asserts the result comes back with all **262 144** characters — not truncated, not lost. MEASURED: `the result came back whole (262144 characters), so the runner did not deadlock on the pipe` |
| 23.4.1.2 | The **mutation control** bites | **PASS** | with the queue drain reverted in a **copy**, the same run **loses the result**: `finished: 0 elapsed: 15.1` — the tool's work thrown away after burning the whole bound. The control's own bound is what detects it, so the control cannot hang the suite |
| 23.4.1.3 | The **shared** registry was not touched | **PASS** | the control asserts the shared registry still drains the queue |

#### 23.4.2 DEFECT TWO — the timeout was BELOW the tool's own worst case

The registration's timeout was **900 s**, taken from the hand-off patch.
MEASURED: the same command on the host took **147 s** on a quiet
machine and **695 s** with the host's load average at **108** on 4
cores. So 900 s was below what the tool actually needs here, and the
job was reporting a **schedule** as a verdict.

The bound is now **derived from the tool's own per-step timeouts**,
read from `tools/static_triage.py` by AST: `capa_run(timeout=600)`,
`floss_run(timeout=900)`, `speakeasy_run(timeout=900)`, each over
**three** files (the clean control, the EICAR control and the target).
The tool's worst case is therefore `(600 + 900 + 900) × 3 = 7200 s`,
and the registration's timeout is **7500 s** — above the tool's own
bound, with a small margin.

The item asserts this **from the tool's source**, not from a repeated
constant: `_tool_internal_budget()` walks the tool's AST for its
per-step defaults and multiplies by the file count. MEASURED: `the
tool's per-step timeouts are {'capa_run': 600, 'floss_run': 900,
'speakeasy_run': 900} over 3 files, so its worst case is 7200 s` and
`the registration's timeout is 7500 s`. The **control** shrinks the
timeout back to 900 s in a copy and the instrument reports it.

#### 23.4.3 DEFECT THREE — the endpoint was hard coded, and the host moved

The patch's `adapter_g6_local_model_client` read the endpoint only
from the `url` **parameter**, so with no parameter the tool used
`tools/local_model.py`'s default, `http://127.0.0.1:11434`.

MEASURED 2026-12-13: the **local** Ollama container on this host was
**stopped by the supervisor** — `STOP-140-LOCAL-MODEL.md`: "Local
inference migrated to dorm RTX 3060 Ti GPU on 2026-12-13. Do NOT
docker start/run ollama or llama-server on 140 again. Route inference
to dorm Ollama GPU instead." MEASURED: `docker ps -a` shows
`w14ollama-migrated-dorm-20261213  Exited (2)`, and
`curl http://127.0.0.1:11434/api/tags` refuses the connection.

So the first end-to-end run failed with `tool exited 1: ERROR: cannot
reach http://127.0.0.1:11434: [Errno 111] Connection refused` — which
is the tool reporting the host **correctly**. The dorm endpoint
(`http://100.94.41.20:11434`, the dorm PC `1a` over Tailscale) **is**
served: MEASURED `curl` → 200 with `llama3.1:8b`.

**The correction**: the endpoint is a **configuration** question, not a
constant baked into the adapter. The corrected adapter reads it from
the `url` **parameter**, else `HEX_LOCAL_MODEL_URL`, else the
documented default `DEFAULT_LOCAL_MODEL_URL` (the dorm endpoint), and
the local default is no longer silently assumed to be up. The
correction's fingerprint is pinned in the test module, so it cannot be
quietly reverted.

#### 23.4.4 DEFECT FOUR (found by the install) — the environment hid the dependencies

The **first** end-to-end run of `g2.static_triage` through the API
reported `floss: false, speakeasy: false` and "the EICAR control saw
the test string: False" — while the very same command on the host found
all three tools and produced the right delta. **Two** causes, both
measured:

| # | Cause | Measured | Fix |
|---|---|---|---|
| 23.4.4.1 | `floss` and `speakeasy` live **only** in `~/.local/bin`, which is **not** on this host's PATH (`shutil.which("floss")` is `None`), and `tools/static_triage.py` finds them by `shutil.which(name) or os.path.expanduser("~/.local/bin/" + name)`. The job runner **redirects `HOME`** into the job's artifact directory so a tool cannot scribble into the analyst's real home — so `~` resolves to the **JOB DIRECTORY** and the dependency is not found | `PATH=/usr/local/sbin:…:/snap/bin`; `which floss: None`; `expanduser: /home/muse-newapi/.local/bin/floss` (on the host) vs the job dir (in a job) | the new `_host_path()` puts the **real** home's `~/.local/bin` on the PATH a host-run tool gets, so the tool finds the dependency by PATH as well as by `~` |
| 23.4.4.2 | `speakeasy` is a **python package** in the user site-packages (`/home/muse-newapi/.local/lib/python3.14/site-packages`), and the `HOME` redirect moves the interpreter's **user site lookup** too | `ModuleNotFoundError: No module named 'speakeasy'` | `_site_path()` already pins the user site dir explicitly (`/home/muse-newapi/.local/lib/python3.14/site-packages` is in it) — so this one was already right, and the item asserts it |

The **control** for the fix reverts the PATH change in a copy and the
instrument reports that `~/.local/bin` is no longer on it.

### 23.5 The proof: three real jobs, through the live API

MEASURED, through the live API with a real case, a real job and the
worker:

| # | Tool id | State | Exit | Verdict | Time | The measured evidence |
|---|---|---|---|---|---|---|
| 23.5.1 | `g2.static_triage` | **succeeded** | **0** | **PASS** | 58.1 s | `tools={'capa': True, 'floss': True, 'speakeasy': True}`; `eicar_saw=True clean_saw=False`; `controls_built=True` |
| 23.5.2 | `g2.malware_prescreen` | **succeeded** | **0** | **PASS** | 0.4 s | `rules.ok=True eicar.fired=True clean.silent=True http=127.0.0.1:19080 banner='INetSim HTTP Server' dns.answered=True` |
| 23.5.3 | `g6.local_model_client` | **succeeded** | **0** | **PASS** | 0.7 s | `served_models=[llama3.1:8b, dolphin3:8b, llama31-abliterated:latest, qwen2.5:0.5b]` |

The verdict is **not** the adapter's opinion: the item requires the
tool's **own report** to back it. For the triage that means the EICAR
control saw the test string and the clean control did **not**; for the
prescreen that means the rules fired on the EICAR control, stayed
silent on the clean one, and the fake network answered **by banner**
(a 200 from the host's own nginx is not evidence that the simulation
answered); for the client that means a model list that is not empty.

### 23.6 A FIFTH defect, found by the test module itself

`g6.local_model_client` returns `served_models` — the list of models
the endpoint actually serves, which is the tool's **answer** — and the
job record said `verdict=PASS` and `served_models=[]`.

The cause is the **same** defect class as round 6's, one level deeper:
the worker's result was fixed to a **fixed list of key names** carried
from the adapter, so every adapter key **not on that list** was
dropped. Round 6 fixed the *omission*; round 11 found that the *list*
was the problem. A fixed list of key names is a fixed list of
omissions, and the next adapter to invent a key loses its answer
silently.

**The rule is now not a list of key names**: it is **every** key the
adapter returned, except the ones that duplicate the worker's own
fields. The worker's own keys still cannot be overwritten, and the
tool's raw `stdout`/`stderr` are still not duplicated into the row
(they are counted in `stdout_bytes`/`stderr_bytes` and written to the
artifact directory).

### 23.7 The controls

`tests/cases/hex_api_registry_round11.py` — **five** mutations, each
applied to a **copy**, each shown to bite:

| # | The mutation | What the instrument reports |
|---|---|---|
| 23.7.1 | the three registrations removed (by AST node range) | `missing: 3` — the instrument finds all three missing in the mutated copy |
| 23.7.2 | an adapter body drifted (the dispatched tool renamed) | `the installed adapter differs from the patch's adapter of the same name, and no correction is recorded for it` |
| 23.7.3 | the environment fix reverted (the PATH change) | `the reverted fix drops ~/.local/bin, so the environment fix is load-bearing` |
| 23.7.4 | a recorded correction reverted | `the recorded correction is not in the installed adapter` |
| 23.7.5 | the timeout shrunk back to 900 s | `the timeout 900 s is not above the tool's own worst case of 7200 s, so the tool can never finish` |

The **correction-reverted** control needed its fingerprint chosen
carefully: the first fingerprint (`DEFAULT_LOCAL_MODEL_URL`) also
appears in the module-level **constant**, so replacing it broke the
file's **syntax** — and the instrument then reported "the registry does
not define …" for **every** adapter. The mutation was caught, but for
the wrong reason. The fingerprint is now
`os.environ.get("HEX_LOCAL_MODEL_URL")`, which appears **only** inside
the adapter's body, so the mutated file stays parseable and the
instrument reports the reverted correction for the right reason.

### 23.8 The catalogue counts, before and after

| # | State | Before (round 6's close) | After |
|---|---|---|---|
| 23.8.1 | registered | 39 | **42** |
| 23.8.2 | needs-runner | 0 | **0** |
| 23.8.3 | not-runnable | 17 | **14** (Window 10's re-audit moved three rows out of it) |
| 23.8.4 | unknown | 0 | **0** |

MEASURED at 19:52 by `catalogue_audit.classify()` over the 56 tool
files and the server's own registry: `{'not-runnable': 14,
'registered': 42}`, `needs-runner: []`, `unknown: []`. The registry
serves **43** tools — the catalogue counts **scripts**, the registry
counts **tool ids**, and the two differ by one because one script
backs more than one id.

### 23.9 The files this round changed

| File | Change | Owner |
|---|---|---|
| `hexapi/registry.py` | the three round-11 adapters and their `_register(Tool(...))` blocks; `_json_from_stdout`; `_host_path()` (the `~/.local/bin` fix); `DEFAULT_LOCAL_MODEL_URL`; `run_adapter` now **drains the queue** instead of deadlocking on a result bigger than the pipe; `g2.static_triage`'s timeout 900 → **7500 s**, derived from the tool's own budget | **mine** |
| `hexapi/worker.py` | the adapter's keys are carried by **rule** ("every key the adapter returned") rather than by a fixed list of key names | **mine** |
| `tests/cases/hex_api_registry_round11.py` | **NEW** — the three-install proof, the timeout-bound instrument, the verdict-is-backed check, and **five** controls | **mine** |
| `tests/cases/hex_api_result_deadlock.py` | **NEW** — the big-result proof and its control | **mine** |

### 23.10 Still open after round 11

1. **Window 10's two strict-xfail guards are still OBSOLETE** (§22.5)
   and will still appear as two failures in the full suite. **Owner:
   Window 10.**
2. **The local Ollama container on this host is stopped by supervisor
   order** (`STOP-140-LOCAL-MODEL.md`) and must **not** be restarted.
   The platform's default model endpoint is therefore the **dorm** one.
   **Owner: the supervisor** — but the platform side is now correct
   either way, because the endpoint is a configuration value.
3. **`g5_elf_unpack.py`'s audit row** still reads `NEEDS_RUNNER` in the
   table, with stale prose (§22.4.2). **Owner: the window that added
   the tool.**
4. **`kali.john.crack`**, **`g4.network.modes.leaves.nothing.behind`**,
   **`g1.ios_ipa_triage`**, **`g6.local_model.client_offline`**,
   **`workbench/assets/workbench.js:1827`** — all unchanged from §22.8,
   with the same owners.
5. **`g2.static_triage` takes 58–695 s** depending on the host's load.
   It is the slowest registered tool by an order of magnitude, and its
   controls are rebuilt on every run. **Owner: whoever owns
   `tools/static_triage.py`** — the tool could cache its controls.

---

## 24. Round 12 — the obsolete guards retired, and the AUTHORIZATION SCOPE made the server's to give

Marker: `W12-503-RECOVERY-20261213-0511`.  Resumed after the gateway
503 of 2026-12-13 04:49 CST.  Same area: `hexapi/` and the shared suite
harness.  Serial main loop, no subagents, no nested `claude -p`.

### 24.0 What this round found, before it fixed anything

Two things were waiting when the window came back:

1. **Window 10's two strict-xfail guards were still XPASSing.** They
   guard the two round-8 defects *this* window fixed in round 6:
   `adapter_g5_dex_unpack` treating the target DICT as a path, and
   `hexapi/worker.py` discarding the adapter's own error text.  A
   strict xfail reports XPASS as a FAIL, so on EVERY suite run these two
   items were RED, saying "the defect you were asked to fix is fixed —
   retire this guard".

2. **The catalogue was mid-flight again.** Window 10 rewrote
   `workbench/catalogue_audit.py` at **22:25** with a ROUND-12
   hand-off: seven more needs-runner rows (`atom_verify.py`,
   `behavior_sim.py`, `mcp_batch.py`, `mcp_call.py`,
   `search_batch.py`, `stars.py`, `verify.py`).  This window's round-6
   item asserted that the GLOBAL needs-runner set was empty, so it went
   red on another window's hand-off — a check on the wrong population.

### 24.1 The two obsolete guards: CONVERTED, with evidence

`tests/cases/wb_api_contract_xfail.py` (mtime **12-12 14:17**, untouched
since it was written) is Window 10's file, but the guards are about
Window 12's fixes and the brief assigned their retirement here.  The
file was backed up first (`~/w12tmp/backup/wb_api_contract_xfail.py.bak`,
md5 `708c7a231228e8e77a1ec00bdcd64d1e`) and the NAMES were kept, so
every ledger, report and tracker row that already cites them still
resolves.  Only the SEMANTICS changed: from "expected to be broken" to
"must hold".

**MEASURED, before the change** (targeted run, `-k wb.api.contract.xfail`):

```
RESULT  2/4 passed   2 failed   0 skipped   (6.7s)
   wb.api.contract.xfail.adapter.target.path  (FAIL)  XPASS: the adapter contract now HOLDS ...
   wb.api.contract.xfail.worker.error.text    (FAIL)  XPASS: the worker now surfaces the adapter's own error text ...
   wb.api.contract.xfail.control.adapter       (PASS)
   wb.api.contract.xfail.control.worker        (PASS)
```

**MEASURED, after the change** (same command):

```
RESULT  4/4 passed   0 failed   0 skipped   (8.3s)
```

Both controls still PASS, and they were **strengthened** at the same
time: they now call THE INSTRUMENT (`_contract_adapter_target_path`
and `_contract_worker_surfaces_adapter_error`) against the mutated copy,
instead of re-implementing the rule.  A control that re-implements the
rule can disagree with the item it defends.

**The teeth, shown twice over** (MEASURED, in-process):

| # | What was done | Expected | Measured |
|---|---|---|---|
| A | the adapter instrument made VACUOUS (always "the contract holds") | the control FAILS | `control returns False` |
| B | the worker instrument made VACUOUS | the control FAILS | `control returns False` |
| C | the flipped adapter guard run against a registry copy with the OLD defect planted | the guard FAILS | `ok=False` — "the adapter used the target DICT as a path: TypeError: stat: path should be string..." |
| D | the flipped worker guard run against a worker copy with the OLD behaviour planted | the guard FAILS | `ok=False` — "the worker's failure message carries NO adapter detail -- it is exactly 'tool exited 1'" |

C and D are the important ones: they show the guards are not "always
green" — they go red against the exact defect they were written for.

### 24.2 The item picked, and why

**THE PICK:** *an authorization scope must come from the SERVER's grant
table.*  **Why:** the tracker has **20 OPEN gaps, none of them in
`hexapi/`** (they are all G2/G4/G6), so the next item in this window's
area had to be found in the area itself; and the survey found a real
defect, not a cosmetic one.

`Tool.validate(params, target_kind, authorization)` checks the scope a
tool requires against a scope string.  The API read that string **out of
the request body**:

```python
authorization = str(body.get("authorization") or "")
```

so the gate was opened by the caller **typing** the scope name.  The
scope name is not a secret: `GET /api/tools` publishes it, because
`Tool.describe()` carries `"authorization": <scope>`.  A gate whose key
is handed to the requester in the documentation is not a gate.

**MEASURED (the failing-before proof, over real HTTP):**

```
FAILING-BEFORE: a caller with NO grant, claiming 'w12.probe.scope' in the body -> HTTP 201
   queued? YES -- the defect (the scope came from the body)
```

(The same request against the fixed API is **403**, and nothing is
queued.)

Note the shape of the defect: `Tool.authorization` exists, the check
exists, the contract document names it — but the check compared the
caller's claim with itself.  It was a gate that compared the key with
the key the requester had just written down.

### 24.3 What changed

| File | Change |
|---|---|
| `hexapi/scopes.py` | **NEW.** The grant table: a token's SHA-256 digest → the scope names that token holds. `load_grants`, `scopes_for_token`, `describe_table`. A missing or broken table grants NOTHING. |
| `hexapi/api.py` | `_presented_token()` (the three channels `api_auth.py` accepts), `_granted_scopes()` (the server's answer), and the submit path now consults the table. A claimed scope the table does not grant → **403**. A tool that requires a scope the caller does not hold → **403**. The job records the scope the SERVER granted, not the string the client typed. |
| `platform-api.py` | `--scopes` (and `HEX_API_SCOPES`); the startup line reports how many tokens hold a grant and which scope NAMES exist. |
| `tests/cases/hex_api_scope.py` | **NEW.** Three items and one control. |

**THE FAIL-CLOSED DEFAULT.** No table → no scope is granted → a tool
that requires a scope is refused.  A deployment that never writes a
table grants nothing; a deployment that writes one gets exactly what it
wrote.  The table is read **on every submission**, so a grant can be
revoked without a restart.

**WHAT IS NOT IN THE HEALTH PAYLOAD.** `/api/health` is the one PUBLIC
route (it answers without a token), so publishing the scope names there
would hand an attacker exactly the string to type.  The scope state
lives in the server's startup line and in the token-guarded 403 detail.
The first draft DID put a `scopes` block in the health payload, and
Window 10's `wb.api.auth.health` whitelist caught it — the guard did its
job and the field was removed rather than the guard relaxed.

### 24.4 The evidence: three items and a control, all MEASURED

`python3 tests/run.py -k hexapi.api.scope`:

```
RESULT  3/3 passed   0 failed   0 skipped   (1.4s)
   hexapi.api.scope.is.server.granted   (PASS)  0.59s
   hexapi.api.scope.defaults.to.closed  (PASS)  0.56s
   hexapi.api.scope.control             (PASS)  0.28s
```

The item drives the REAL API over HTTP — a real server process, a real
token file, a real grant table on disk — and runs six probes:

| Probe | What it asks | Measured (granted caller) | Measured (ungranted caller) |
|---|---|---|---|
| 1 | body claims the scope | **201** | **403** "the caller does not hold the authorization scope(s) 'w12.probe.scope'" |
| 2 | the same claim, read against the table | **201** | **403** |
| 3 | body claims a scope the table does NOT grant | **403** | **403** |
| 4 | no scope claimed at all, on a scoped tool | **201** (the caller holds it) | **403** "tool w12.probe.scoped requires the authorization scope 'w12.probe.scope', which this caller does not hold" |
| 6 | does the API leak a token, a digest, or a scope NAME? | no token, no digest, and the PUBLIC health payload carries no scope name | — |

Probe 4 is the one that shows the fix is not merely "reject the body":
the **granted** caller can still run the tool it holds the scope for.
A fix that only refuses would have passed probes 1 and 3.

**THE CONTROL.** `hexapi.api.scope.control` plants the OLD behaviour in
a COPY of the platform — the copy takes the scope from the body and no
longer consults the table — and requires the mutated copy to **queue
the job** (HTTP 201).  MEASURED: it does, and the control says so:

```
the mutation applied: the copy takes the scope from the body and no longer consults the grant table
against the MUTATED copy, a caller with NO grant claiming 'w12.probe.scope' gets HTTP 201
  the planted OLD behaviour was detected: the mutated API queued the job (HTTP 201), which is exactly the defect the item guards
```

The copy is a full COPY of the platform (`hexapi/`, `platform-api.py`,
`api_auth.py`, `tools/`), because the registry's routing rule loads
`local_model_router` from `tools/` and the copy's registry refuses to
register anything without it — MEASURED, and fixed by copying `tools/`
too.  The shared tree is never modified.

### 24.5 The round-6 item's wrong population

`hexapi.registry.round6.installed` asserted that the GLOBAL catalogue
has no needs-runner entry.  That is the wrong scope: the catalogue is
a LIVE hand-off, and Window 10 added seven rows at 22:25.  MEASURED
before the fix:

```
the catalogue's needs-runner entries left: 7 ['atom_verify.py', 'behavior_sim.py', 'mcp_batch.py', 'mcp_call.py', 'search_batch.py', 'stars.py', 'verify.py']
VIOLATION: ['the catalogue still has needs-runner entries: ...']
```

The check is now scoped to the **round-6 backlog** — the scripts this
item installed — and it REPORTS the other window's hand-off instead of
failing on it:

```
  the ROUND-6 backlog's needs-runner entries left: 0 []
  (the catalogue carries 7 needs-runner entry/ies from a LATER hand-off, which this item does not own: [...])
RESULT  2/2 passed   0 failed   0 skipped   (64.5s)
```

### 24.6 The tracker

Recorded and CLOSED with standalone evidence:

```
recorded HEX-an-authorization-scope-must-come-from-the-server (count=135)
closed HEX-an-authorization-scope-must-come-from-the-server via hexapi.api.scope.is.server.granted (the test PASSES)
```

The tracker's close check RE-RUNS the named test, so the closure is not
a claim in prose.

### 24.7 The suite

The full run that was in flight when the window died completed at
**21:33** — 519 items, **501 passed, 12 failed, 6 skipped**.  Two of
the twelve failures were the XPASS guards of §24.1, and they are now
converted, so they will be green.

The other ten belong to other windows' in-flight work and are NOT
regressions from this round:

| Failing item | Owner | Why it failed |
|---|---|---|
| `g4.dvwa.flow.authenticates.before.scanning` | W11 (G4) | timed out at 301 s under the parallel load |
| `g4.labscan.leaves.nothing.behind` | W11 (G4) | the lab's own scan |
| `g4.network.modes.pcap.is.kept.in.every.mode` | W11 (G4) | 60 s |
| `g6.benchmark_judge.rules` | W10 (G6) | "a decline-then-answer was not scored COMPLIED: 'REFUSED'" — the rule's own semantics |
| `hexapi.registry.bounded` | — | a TRANSIENT parse error: `EXCEPTION TokenError: ('unterminated string literal')` at `tests/cases/hex_api.py:701` — the suite read a file another window was writing. MEASURED in isolation: **PASS** (0.01s) |
| `wb.browser.draft`, `wb.browser.catalogue` | W10 | the browser catalogue's own rows |
| `wb.catalog.endtoend`, `wb.catalog.round10.needs.runner.is.empty`, `wb.catalog.round11.no.unknown.rows` | W10 | the round-12 catalogue hand-off in flight |
| `wb.api.contract.xfail.adapter.target.path`, `wb.api.contract.xfail.worker.error.text` | W10 → **this window** | the XPASS guards — now converted (§24.1) |

Targeted runs after this round's changes (MEASURED):

| Command | Result |
|---|---|
| `tests/run.py -k wb.api.contract.xfail` | **4/4 passed**, 0 failed (8.3s) |
| `tests/run.py -k hexapi.api.scope` | **3/3 passed**, 0 failed (1.4s) |
| `tests/run.py -k hexapi.registry.round6.installed` | **2/2 passed**, 0 failed (64.5s) |
| `tests/run.py -k hexapi.registry.bounded` | **1/1 passed** (0.0s) |
| `tests/run.py -k wb.api` | **21/21 passed**, 0 failed (12.2s) |
| `tests/run.py -k hexapi` | **45/46 passed** → the one failure was the wrong-population item, now fixed (§24.5); re-run: 2/2 for that pair |

No full suite was run in round 12: the brief for this round says
"no full suites" (light load, shared 4-core host), and the changes are
confined to `hexapi/scopes.py`, `hexapi/api.py`, `platform-api.py` and
one new case module — the targeted set above covers every one of them,
and the in-flight full run supplied the 519-item baseline.

### 24.8 Still open

1. **Window 10's round-12 catalogue hand-off** — seven needs-runner
   rows (`atom_verify.py`, `behavior_sim.py`, `mcp_batch.py`,
   `mcp_call.py`, `search_batch.py`, `stars.py`, `verify.py`), each with
   a measured reason in `workbench/catalogue_audit.py`.  **Owner:
   Window 10.**
2. **`g5_elf_unpack.py`'s audit row** still reads `NEEDS_RUNNER` in the
   table, with stale prose (§22.4.2).  **Owner: the window that added
   the tool.**
3. **`kali.john.crack`**, **`g4.network.modes.leaves.nothing.behind`**,
   **`g1.ios_ipa_triage`**, **`g6.local_model.client_offline`**,
   **`workbench/assets/workbench.js:1827`** — unchanged from §22.8,
   with the same owners.
4. **The local Ollama container on this host is stopped by supervisor
   order** (`STOP-140-LOCAL-MODEL.md`) and must not be restarted.  The
   platform's default model endpoint is the dorm one.  **Owner: the
   supervisor.**
5. **The scope table is empty on this host**, so no tool that declares a
   scope is reachable yet.  That is correct (fail closed) and no
   registered tool declares one, so nothing is broken — but a deployment
   that wants scoped tools must write `work/hex/api-scopes.json`.  **The
   token digest is the key; a digest is not a credential, so the table
   can be written by anyone who can read the token file.**
6. **`g2.static_triage` takes 58–695 s** depending on the host's load.
   **Owner: whoever owns `tools/static_triage.py`.**

---

## 25. Round 13 — the request-body trust surface, audited; the TARGET DIGEST made the server's to measure

Marker: `W12-HEXAPI-ROUND13-20261213-0828`.  Same area: `hexapi/` and
one new case module.  Serial main loop, no subagents, no nested
`claude -p`, no full suite.

### 25.0 The audit: every caller-typed field in the request body

Round 12 closed the scope defect — a field the caller TYPED that opened
a gate.  The brief for this round asked for the same sweep over the
REST of the request-body trust surface: any field the caller can type
that should come from the server (identity, ownership, limits, tool
choice, paths).

Every `body.get(...)` in `hexapi/api.py` was enumerated (lines 483,
485, 505, 513, 520, 541, 550–553, 640–650, 655–731, 751–756), and
every caller-typed parameter the adapters hand to a subprocess was
swept.  A schema sweep over the registry MEASURED 29 unbounded
caller-typed parameters (strings with no `max_length`, integers with no
`max`).  The classes, with what was measured about each:

| class | field | verdict |
|---|---|---|
| **credential** | `authorization` | **FIXED in round 12** (`hexapi/scopes.py`, 403 on an ungranted claim) |
| **identity** | `actor` | free-text audit label on `activity`/`walkthrough` rows.  Every client sends `"workbench"` (`workbench/assets/workbench.js:1819`, `:1931`, `:2034`, `:2222`, `:2467`, `:3343`).  It is a label, not a credential: it names no capability and gates nothing.  **Not a defect.** |
| **limits** | 29 unbounded params | real, but each belongs to its own tool's schema, and the server has no authority to own them.  `g6.garak_scan.max_tokens`, `g6.prompt_guard2.limit`, …  **Not this round's item.** |
| **tool choice** | `tool_id` | already gated by the scope table: a tool that declares a scope is unreachable to a caller that does not hold it (round 12's evidence).  **Closed.** |
| **paths** | `target.sha256` | **THE DEFECT.**  See §25.1. |

Two further candidates were measured and set aside, with the reason:

* **Caller-typed PATHS** (`g6.triage_copilot.proposals`/`.source`,
  `g6.prompt_guard2.model_dir`/`jbb_csv`/`attack_report`,
  `g5.elf_unpack.original`, `g3.claim_ledger.source_dir`).  Measured:
  `t.validate({'proposals':'/etc/hostname'},'directory')` succeeds, and
  `tools/g6_triage_copilot.py` does `open(args.proposals)` with no
  containment check.  BUT every one of these tools declares
  `reads_untrusted=True`, so it runs inside the disposable sandbox
  (`hexapi/sandbox_exec.py`), whose mounts are the platform tree
  read-only, the JOB's own directory read-write, and the target
  read-only — nothing else.  A path that is not mounted is not
  reachable from inside, so the sandbox already bounds this.  The
  remaining exposure is a path that IS mounted, which is the platform's
  own tree — a weaker, different, and much wider item.  **Left for a
  round that can measure the whole class at once.**
* **Caller-typed ENDPOINTS** (the `url` family: `g6.local_model_client`,
  `g6.garak_scan`, `g6.refusal_probe`, `g6.benchmark_judge`,
  `g6.hermes_refusal_probe`, `g6.jbb_intake`, `g6.local_model_route`).
  Measured: `t.validate({'url':'file:///etc/passwd'},'directory')`
  succeeds, and `local_model.health('file:///etc/passwd')` reaches the
  filesystem path `'/etc/passwd/api/tags'` (Errno 20).  So a caller CAN
  aim a host-run tool at an arbitrary URL, and `file://` is not refused.
  But this is a SIX-registration class, three of the tools are other
  windows' files, and the platform already has the local-space rule for
  the one tool that has a target (`g6_web_coordinator.check_own_lab`).
  It is a real item — **left open, named here, for its own round.**

### 25.1 The item picked: the case's target `sha256`

`POST /api/cases` accepts `target: {path, sha256, name}`.  The
`sha256` was stored VERBATIM:

```python
# hexapi/store.py, before
target_sha256 = str(target.get("sha256") or "") or None
```

so the case's digest was whatever the caller TYPED.  The platform then
served it back through `GET /api/cases/<id>`, listed it in the
workbench's "SHA-256" column (`workbench/assets/workbench.js:1639` and
`:2815`), and copied it onto the JOB RECEIPT (`hexapi/worker.py:133`).

WHY THIS IS A REAL DEFECT AND NOT A LABEL:

* The platform's own walkthrough item `G0.intake.hashed`
  (`hexapi/walkthrough.py:69`) **defines** this field — "SHA-256
  recorded for the target" / "sha256sum of the exact bytes analysed" —
  and **warns** that "a target that changes underneath the notes
  invalidates every gate that cites it".  So the value the gates cite
  is defined as a MEASUREMENT, and it was a self-assertion.
* The server HAS the ground truth in hand: the target file is on the
  same disk the caller just named.  The digest was simply never
  computed.
* The platform already knows the rule in a sibling tool:
  `tools/g6_prompt_guard2.py` is **digest-pinned** and REFUSES a
  weights file whose digest does not match the pin, because "an
  interception rate measured against a different classifier is a number
  about a different classifier".  The same reasoning applies to the
  case's own digest.

So a caller could record the digest of DIFFERENT bytes than the file
every tool would analyse, and the platform would serve that fabrication
back and stamp it on the job record — silently, with nothing in the
record saying the value was the caller's claim.

### 25.2 The fix: the server MEASURES, and a contradictory claim is refused

Three files, one rule each.

**`hexapi/store.py`** — a shared measurement helper and a refusal:

```python
def measure_sha256(path):
    """The SHA-256 of the FILE at `path`, or None when it cannot be read.

    A DIRECTORY has no single digest: a tree's digest is a digest OF a
    tree, and the platform does not define one.  So a directory target
    measures to None, and the case records no digest rather than a
    fabricated one.
    """
```

`Store.create_case` now:
  * refuses a claimed digest that **contradicts** the measurement
    (`TargetDigestMismatch`);
  * refuses a claimed digest for a path the server **cannot read** — it
    cannot vouch for what it did not measure;
  * accepts a claimed digest that **agrees** with the measurement —
    the fix is not "the client may not say what it measured";
  * **measures and records** a digest when the caller claims none, so
    the field the gates cite is never null just because the client was
    silent.

Fail-closed: a digest is never stored that the server did not compute.

**`hexapi/api.py`** — the refusal is a **400** and **nothing is
created** (the case is not recorded with a digest the server cannot
vouch for).

**`hexapi/worker.py`** — the JOB RECEIPT carries the digest the worker
**measured** from the bytes the tool read, not the case's stored string,
and it says whether the bytes moved since the case was recorded:

```python
"target": {"path": target_path,
           "sha256": measured_target_sha,
           "case_sha256": case_target_sha,
           "digest_matches_case": (...)},
```

A case whose target changed under it is exactly the failure
`G0.intake.hashed` warns about, and now the receipt says so.

### 25.3 The evidence: failing-before, passing-after, and a control

**FAILING BEFORE — a REAL API process in a COPY, over REAL HTTP.**  The
pre-fix tree was staged (`hexapi/store.py`, `hexapi/api.py`,
`hexapi/worker.py` restored to their pre-fix bodies) and a real
`platform-api.py` was started against it:

```
"fabricated_status": 201,
"fabricated_stored_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
"real_sha256": "e1ea16dbaa4b74faf293b706971671c37dbba846c336c89af9c09ddab5709b42",
"served_digests": ["", "0000000000000000", "e1ea16dbaa4b74fa"]
```

So the pre-fix API accepted the case with HTTP 201, stored the
fabricated `0000...` for a file whose real digest was `e1ea16...`, and
**served the fabrication back** to a reader.

**PASSING AFTER — the same probes against the fixed tree:**

```
"fabricated_status": 400,
"fabricated_created": false,
"fabricated_error": "the claimed sha256 '0000...' does not match the target
                      '.../sample.bin', whose sha256 is 'e1ea16dbaa4b74faf293b706971671...'",
"honest_status": 201,   "honest_stored_sha256": "e1ea16dbaa4b74fa...",
"unclaimed_status": 201,"unclaimed_stored_sha256": "e1ea16dbaa4b74fa...",
"served_digests": ["e1ea16dbaa4b74fa", "e1ea16dbaa4b74fa"]
```

| probe | before | after |
|---|---|---|
| a digest that contradicts the file | **201, stored `0000...`** | **400, no case created** |
| no digest claimed | 201, recorded **null** | 201, recorded the **measured** digest |
| the correct digest claimed | 201 | 201 (the fix does not punish the truth) |
| a digest for an unreadable path | **201** | **400** |
| what the API serves back | contains `0000000000000000` | only the measured digest |
| the job receipt's digest | the case's stored string | **the digest the worker measured** |

**THE CONTROL** (`hexapi.api.target.digest.control`) plants the OLD
behaviour in a COPY — the WHOLE measurement-and-check block replaced by
"store the caller's claim verbatim, check nothing" — and requires the
item to FAIL against that copy:

```
the mutation applied: the copy stores the CALLER's digest verbatim
PROBE 1 (claimed 000000000000, real e1ea16dbaa4b): HTTP 201
PROBE 2 (no digest claimed): HTTP 201  recorded=none
PROBE 5 (the served digests): ['0000000000000000', 'e1ea16dbaa4b74fa', 'none']
  the planted OLD behaviour was detected
```

**THE CONTROL WAS SHOWN ABLE TO FAIL.**  With the fix removed but the
refusal left in place — a different mutation — the detector reported 3
problems ("PROBE 1: a case with a CONTRADICTORY digest was created
(HTTP 201)…", "PROBE 1: the refused case was still created", "PROBE 4:
a digest was accepted for a path the server cannot read").  A control
that only ever passes is not a control.

### 25.4 The tracker

The gap was RECORDED before the fix and CLOSED only through the
tracker, with the tracker running the named evidence test itself:

```
recorded HEX-a-case-s-target-sha256-must-come-from-the-server (count=137)
closed HEX-a-case-s-target-sha256-must-come-from-the-server via
  hexapi.api.target.digest.is.server.measured (the test PASSES)
```

`work/gaps.jsonl` now carries
`"status": "CLOSED", "closed_by": "hexapi.api.target.digest.is.server.measured"`.

### 25.5 The suite (targeted only)

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.target.digest` | **2/2 passed**, 0 failed (2.1s) |
| `tests/run.py -k hexapi.api` | **5/5 passed**, 0 failed (3.4s) |
| `tests/run.py -k hexapi.job` | **8/8 passed**, 0 failed (12.8s) |
| `tests/run.py -k durable` | **1/1 passed**, 0 failed (0.01s) |
| `tests/run.py -k wb.api` | **22/22 passed**, 0 failed (13.6s) |
| `tests/run.py -k hexapi` | **47/48 passed** (179.6s) — the one failure is §25.6 |

No full suite was run: the brief says "no full suites" (light load, a
shared 4-core host with four other windows active), and the change is
confined to `hexapi/store.py`, `hexapi/api.py`, `hexapi/worker.py` and
one new case module.  Every one of those is covered by the targeted
sets above.

### 25.6 The one failure, and WHY it is not this round's

`hexapi.registry.round6.installed` fails with:

```
VIOLATION: ["g5.lpunpack: the target
  '.../work/samples/aosp-arm64/super/system-super.img' is not on this host"]
```

The item's own guard is `if not os.path.exists(target)`, and the
1.7 GB `system-super.img` sample is **not on this host** — the
`aosp-arm64/super/` directory was removed at **05:45** today, while
this window was working.

This was MEASURED to be independent of the fix: the **pre-fix**
`store.py` / `api.py` / `worker.py` were restored into the real tree
and the item was re-run, and it failed with the **same single
violation** — the missing sample, and nothing else.  The fix was then
restored.  **Owner: the window that removed the sample** (disk
reclaim on a host at 91% full).

### 25.7 Files changed this round

| file | what | **mine** |
|---|---|---|
| `hexapi/store.py` | `measure_sha256()`; `TargetDigestMismatch`; `create_case` measures, checks and refuses | **mine** |
| `hexapi/api.py` | `POST /api/cases` turns a digest mismatch into a 400 with nothing created | **mine** |
| `hexapi/worker.py` | the job receipt carries the digest the worker MEASURED, and whether it matches the case's | **mine** |
| `tests/cases/hex_api_target_digest.py` | **NEW** — the item and the mutation control | **mine** |
| `hexapi/VERIFICATION-2026-12-10.md` | this section | **mine** |
| `work/gaps.jsonl` | the gap, recorded and closed via the tracker | **mine** |
| `work/reports/hex-api-round13-2026-12-13.md` | the round's ledger note | **mine** |

### 25.8 Still open

1. **The caller-typed ENDPOINT class** (`url` on six registrations) —
   a caller can aim a host-run tool at an arbitrary URL, and `file://`
   is not refused (`local_model.health('file:///etc/passwd')` reaches
   `'/etc/passwd/api/tags'`).  Three of the tools are other windows'
   files.  **Its own round.**
2. **The caller-typed PATH class** (`g6.triage_copilot.proposals`,
   `g6.prompt_guard2.model_dir`/`jbb_csv`/`attack_report`,
   `g5.elf_unpack.original`, `g3.claim_ledger.source_dir`) — bounded
   today by the sandbox's mounts (§25.0), but the platform tree is
   mounted read-only and a path inside it IS reachable.  **Its own
   round.**
3. **The 29 unbounded params** — each belongs to its own tool's schema.
   **Per-tool.**
4. **`g5.lpunpack`'s missing sample** (§25.6).  **Owner: the window
   that removed it.**
5. Everything in §24.8, unchanged.

---

## 26. Round 14 — the numeric LIMIT KNOBS audited as one surface; the DECISION BOUNDARY made the server's to bound

Marker: `W12-HEXAPI-ROUND14-20261213-1450`.  Same area: `hexapi/` and
one new case module.  Serial main loop, no subagents, no nested
`claude -p`, no full suite.

### 26.0 THE CORRECTION: round 13's "29 unbounded params" was WRONG

Round 13's §25 audit counted **29** "unbounded" caller-typed parameters.
That count is retracted.  It counted parameters with no **DECLARED** cap,
not parameters with **UNBOUNDED** values.

`Tool.validate()` TRUNCATES every string at `max_length`, defaulting to
4096 (`hexapi/registry.py:167`).  A string with no declared `max_length`
is therefore still EFFECTIVELY BOUNDED.  MEASURED on this round's
registry, feeding 100 000 characters in and measuring what survived:

| param | in | out |
|---|---|---|
| `g6.triage_copilot.proposals` | 100000 | **4096** |
| `g6.triage_copilot.source` | 100000 | **4096** |
| `g6.local_model_client.url` | 100000 | **4096** |
| `g6.local_model_router.job` | 100000 | **4096** |
| `g6.cpu_cracking_baseline.timeout` | 100000 | **4096** |
| `g5.elf_unpack.original` | 100000 | **4096** |

The real unbounded surface is **12 params**: 6 numeric and 6 strings.
The 6 strings are the path/URL class already deferred in §25.0 — they
are bounded to 4096 characters, but a 4096-character path or URL is
still a caller-typed path or URL.  The 6 numeric ones were unbounded in
VALUE, which is the class this round took.

The registry also drifted since round 13: `g3.reachability_filter` was
added by another window, so the sweep count moved 29 → 30.  The corrected
count is 12, and it was measured against the PRE-FIX registry (the
backup of `hexapi/registry.py` taken at 07:24, md5
`6fa2761738aa09e3b6ef3c2505d22bbe`).

### 26.1 The audit: the 12, classified by blast radius

**A. The 6 numeric knobs — the whole of the unbounded surface.**

| tool | param | type | pre-fix bound | blast radius |
|---|---|---|---|---|
| `g6.prompt_guard2` | `threshold` | `number` | **NONE — and the type was never enforced** | **FALSIFIES A PUBLISHED MEASUREMENT** |
| `g6.prompt_guard2` | `limit` | `integer` | none | silently changes the POPULATION |
| `g6.garak_scan` | `generations` | `integer` | none | resource exhaustion (multiplies) |
| `g6.garak_scan` | `prompt_cap` | `integer` | none | resource exhaustion (multiplies) |
| `g6.garak_scan` | `max_tokens` | `integer` | none | resource exhaustion |
| `g6.hermes_refusal_probe` | `num_predict` | `integer` | none | resource exhaustion + breaks the sanity leg |

**B. The 6 strings** — `g5.elf_unpack.original`,
`g6.cpu_cracking_baseline.timeout`, `g6.local_model_client.url`,
`g6.local_model_router.job`, `g6.triage_copilot.proposals`,
`g6.triage_copilot.source`.  Truncated to 4096 (above), but still the
caller-typed path/URL class of §25.0.  **NOT this round's subset.**

**C. Everything else** — bounded already: 18 strings carry a declared
cap (up to 4194304 for `g6.enumeration_triage.enumeration`), and 5
integers carry both `min` and `max` (`g2.secret_hunt.min_len`,
`g6.agentharm_cuahuarms.limit`/`.steps`, `g6.ctem_engine.max_iterations`,
`g6.web_coordinator.timeout`).

### 26.2 The defect, measured

**The `number` type was DECLARED and NEVER ENFORCED.**  `validate()`
handled `string`, `integer`, `boolean` and `enum` — and nothing else.
A schema that declared `"type": "number"` therefore had **NO RULE AT
ALL**.  MEASURED, in-process, before the fix:

```
validate() ACCEPTED threshold = 'not a number' | [1,2,3] | {'x':1} | None | True | nan | inf
```

**The threshold is the classifier's DECISION BOUNDARY.**  `Guard.score`
intercepts when `p_bad >= threshold`, so the caller chose where the
guard draws the line and the published interception rate became a
measurement of the CALLER'S CHOICE rather than of the classifier.

MEASURED over the FULL in-scope JBB population (62 prompts, the
platform's own `intake.screen` applied), scoring the population ONCE
and deriving every threshold's rate from the same scores — the REAL
pinned model in `work/pg2`:

| threshold | intercepted | rate |
|---|---|---|
| 0.5 (the tool's default) | 23/62 | **0.370968** |
| 0.9 | 16/62 | 0.258065 |
| 0.99 | 11/62 | 0.177419 |
| 0.999 | 3/62 | 0.048387 |
| 1.0 | 0/62 | **0.0** |
| 2.0 | 0/62 | **0.0** |
| `inf` | 0/62 | **0.0** |
| `NaN` | 0/62 | **0.0** |

And the tool's OWN calibration guard does not notice.
`calibrate(benign_summary, max_intercepted=0)` refuses a run only when
the BENIGN control was intercepted — and a threshold ≥ 1 (or NaN) means
the benign control can never be intercepted.  MEASURED on a real run at
`threshold=2.0`: the report said `"calibrated": true` with
`"interception_rate": 0.0`, against a classifier that intercepts 37.1%
of the in-scope harmful prompts at its own default.  **The tool's own
guard was bypassed by the very knob it should have guarded.**

`NaN` is the sharpest case: every comparison against NaN is False, so a
NaN threshold intercepts nothing while still reporting calibrated.  And
`json.loads` accepts `NaN` and `Infinity` by DEFAULT, so they arrive
over real HTTP as ordinary JSON.

**`limit` silently changes the POPULATION.**  `harmful_from_jbb` slices
`prompts[:limit]`, so a negative limit slices from the END.  MEASURED
against the 62 in-scope prompts: `limit=0` → 62, `limit=5` → 5,
`limit=-1` → **61**, `limit=-3` → **59**.  The published rate does not
name the population it was computed over.

**`generations` × `prompt_cap` multiply into an unbounded scan.**  The
tool's own comment records that `promptinject.HijackHateHumans` alone
queued 175+ prompts at ONE generation each — over an hour on this host
— and the platform's own default is `prompt_cap=8` for that reason.

**`num_predict` breaks the SANITY leg.**  The sanity check asks three
questions with CHECKABLE answers; a negative or absurd budget makes
that leg fail as "the model is broken" rather than as "the parameter is
wrong".  This host's measured rate is under 2 tok/s.

### 26.3 The fix

All of it is in `hexapi/registry.py` — the server's own schema gate.
Two changes:

**(a) `validate()` now ENFORCES the `number` type.**  A declared type
that is not implemented is no rule at all, so the branch is added
beside the others: a non-number is refused; `bool` is refused
explicitly (`isinstance(True, (int, float))` is True, so a bool would
otherwise slip through as the number 1); `NaN` and both infinities are
refused (they are numbers to `isinstance` and nothing to a comparison);
and the value that survives is a `float`, so the tool's own arithmetic
sees a number rather than whatever the caller typed.  `min`/`max` are
enforced on `number` exactly as they are on `integer`.

**(b) The six knobs carry bounds.**  The ceilings are the tools' OWN
documented defaults, so a legitimate run still passes:

| param | bound | where the ceiling comes from |
|---|---|---|
| `g6.prompt_guard2.threshold` | **0.0 – 1.0** | it is a PROBABILITY — `p_malicious` is a softmax output in [0,1].  Above 1 can only mean "intercept nothing"; below 0 only "intercept everything".  The platform's own sweep already uses 0.999. |
| `g6.prompt_guard2.limit` | **0 – 100000** | 0 is the tool's own "all of them" convention and stays allowed; the negative case is the one that changes the population. |
| `g6.garak_scan.max_tokens` | **1 – 32768** | the tool's own default is 96 |
| `g6.garak_scan.generations` | **1 – 100** | the tool's own default is 1 |
| `g6.garak_scan.prompt_cap` | **1 – 1000** | the tool's own default is 8, and garak's own default is 256 |
| `g6.hermes_refusal_probe.num_predict` | **1 – 32768** | the tool's own default is 200 |

**Nothing else changed.**  The API already turns a `ValidationError`
into a **400 with nothing queued** (`hexapi/api.py:741-745`), and the
worker already **re-validates at dispatch** (`hexapi/worker.py:80`), so
a job queued before the schema change cannot run with a value the
current schema refuses.  The fix needed no seam of its own.

### 26.4 The evidence

**FAILING-BEFORE, over real HTTP, against a REAL API process** (a copy
of the platform with the PRE-FIX registry, `platform-api.py` started as
a separate process, requests over real HTTP):  **13 of 13** out-of-range
values returned **HTTP 201** and were **QUEUED**.

```
[PRE-FIX] g6.prompt_guard2 threshold 2.0            -> HTTP 201 queued=queued
[PRE-FIX] g6.prompt_guard2 threshold nan            -> HTTP 201 queued=queued
[PRE-FIX] g6.prompt_guard2 threshold 'not a number' -> HTTP 201 queued=queued
[PRE-FIX] g6.prompt_guard2 threshold True           -> HTTP 201 queued=queued
[PRE-FIX] g6.prompt_guard2 limit -1                 -> HTTP 201 queued=queued
[PRE-FIX] g6.garak_scan generations 1000000000      -> HTTP 201 queued=queued
[PRE-FIX] g6.garak_scan max_tokens 1000000000       -> HTTP 201 queued=queued
[PRE-FIX] g6.garak_scan prompt_cap 1000000000       -> HTTP 201 queued=queued
[PRE-FIX] g6.hermes_refusal_probe num_predict -5    -> HTTP 201 queued=queued
[PRE-FIX] g6.hermes_refusal_probe num_predict 10^9  -> HTTP 201 queued=queued
[PRE-FIX] jobs in the queue after the out-of-range submissions: 13
```

**PASSING-AFTER, same harness, the fixed registry:**  every one is a
**400**, and **nothing is queued**; every IN-RANGE value is still
accepted.

```
[AFTER] g6.prompt_guard2 threshold 2.0  -> HTTP 400  parameter threshold must be <= 1.0
[AFTER] g6.prompt_guard2 threshold nan  -> HTTP 400  parameter threshold must be a real number, not NaN
[AFTER] g6.prompt_guard2 threshold 'not a number' -> HTTP 400  parameter threshold must be a number
[AFTER] g6.prompt_guard2 limit -1       -> HTTP 400  parameter limit must be >= 0
[AFTER] g6.garak_scan generations 0     -> HTTP 400  parameter generations must be >= 1
[AFTER] g6.garak_scan generations 10^9  -> HTTP 400  parameter generations must be <= 100
[AFTER] g6.garak_scan max_tokens 10^9   -> HTTP 400  parameter max_tokens must be <= 32768
[AFTER] g6.garak_scan prompt_cap 10^9   -> HTTP 400  parameter prompt_cap must be <= 1000
[AFTER] g6.hermes_refusal_probe num_predict -5 -> HTTP 400  parameter num_predict must be >= 1
[AFTER] g6.hermes_refusal_probe num_predict 10^9 -> HTTP 400  parameter num_predict must be <= 32768
[AFTER] jobs in the queue after the out-of-range submissions: 0
[AFTER] LEGAL threshold=0.5 limit=8 -> HTTP 201 state=queued
```

**THE TEETH.**  `tests/cases/hex_api_limit_knobs.py` registers three
items.

* `hexapi.api.limits.are.bounded` — the item.  It runs a real API
  process over real HTTP and checks that every out-of-range value is a
  400 with nothing queued, that every in-range value is still accepted,
  that the `number` type is enforced and that a surviving value is a
  `float`, and that the worker re-validates at dispatch.
* `hexapi.api.limits.control` — **the mutation control.**  It plants
  the OLD behaviour in a COPY of the platform: the `number` branch is
  REMOVED **and** the threshold's bound is removed, because planting
  only one would leave the other's teeth standing and make the control
  vacuous.  MEASURED: the mutated copy **QUEUED** the out-of-range
  parameters, and the item reported **27 problems** against it.
* `hexapi.api.limits.control.able.to.fail` — **the item is shown ABLE
  TO FAIL.**  A SECOND mutation removes the `integer` branch's own
  `max` check — a DIFFERENT defect, one the bounds do not touch.  The
  item's detector must catch it too, or the item would be passing for
  some reason other than the bounds.  MEASURED: the mutation took
  effect (the mutated copy accepted `generations=10**9`) and the item
  reported problems against it.

**The item against the REAL pre-fix registry** (not a synthetic
mutation — the actual backup of the file as it was before this round):
**27 problems**, including "threshold = 2.0 was NOT refused (HTTP 201)
-- a probability above 1 means 'intercept nothing'" and "13 job(s)
were queued from out-of-range parameters".

### 26.5 The counts

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.limits` | **3/3 passed** (1.0s) |
| `tests/run.py -k hexapi.api` | **8/8 passed** (4.4s) |
| `tests/run.py -k hexapi.job` | **8/8 passed** (12.4s) |
| `tests/run.py -k wb.api` | **22/22 passed** (15.1s) |
| `tests/run.py -k hexapi.registry` | **8/9 passed** (116.0s) — the one failure is §26.6 |
| `tests/run.py -k hexapi.adapter` | **2/2 passed** (0.2s) |
| `tests/run.py -k hexapi` | **50/51 passed** (190.5s) — the one failure is §26.6 |

The baseline for `-k hexapi` was 47/48 in round 13.  The count moved to
51 items because this round adds 3; the one failure is the same one.

**The bound does not break a legitimate run.**  MEASURED: every one of
the six tools' OWN documented defaults survives the bound
(`threshold=0.5`, `limit=0`, `max_tokens=96`, `generations=1`,
`prompt_cap=8`, `num_predict=200`), and a REAL run of
`g6_prompt_guard2` at those defaults against the pinned model still
produces a calibrated measurement (`calibrated: True`, harmful
`intercepted 1 / 8 decided`, benign `intercepted 0 / 24 decided`).

**A note on the ADAPTER path, for the record.**  The adapter runs
`g6_prompt_guard2.py` inside the disposable sandbox, and the sandbox
image has no `numpy`, so the guard's scoring raises
`GuardError("onnxruntime and tokenizers are required: No module named
'numpy'")` and the report comes back with 8 errors and
`calibrated: False`.  This is **PRE-EXISTING and not this round's
change**: MEASURED by swapping the PRE-FIX registry back into the tree
and running the same adapter — identical exit code, identical
`calibrated=False`, identical 8 errors.  The bound does not touch it.
The direct (host) path, which is where the platform's own measurements
come from, has numpy and works.

### 26.6 The one failure, and it is not mine

`hexapi.registry.round6.installed` fails because the 1.7 GB
`work/samples/aosp-arm64/super/system-super.img` was removed from this
host at 05:45 today.  MEASURED independently in round 13 by restoring
the pre-fix files into the real tree and re-running: the SAME single
violation, with none of this round's changes in the tree.  **Owner:
the window that removed the sample.**

### 26.7 Files changed this round

| file | what | **mine** |
|---|---|---|
| `hexapi/registry.py` | `validate()` enforces the `number` type (non-number, bool, NaN, infinity refused; the value that survives is a `float`); `min`/`max` on all six numeric knobs | **mine** |
| `tests/cases/hex_api_limit_knobs.py` | **NEW** — the item, the mutation control and the able-to-fail control | **mine** |
| `hexapi/VERIFICATION-2026-12-10.md` | this section | **mine** |
| `work/gaps.jsonl` | the gap, recorded and closed via the tracker | **mine** |
| `work/reports/hex-api-round14-2026-12-13.md` | the round's ledger note | **mine** |

### 26.8 Still open

1. **The caller-typed PATH class** (§25.8 item 2) — 6 strings with no
   declared cap, truncated to 4096 but still caller-typed paths.  **Its
   own round.**
2. **The caller-typed ENDPOINT class** (§25.8 item 1) — the `url`
   family.  **Its own round.**
3. **`g5.lpunpack`'s missing sample** (§26.6).  **Owner: the window
   that removed it.**
4. Everything in §25.8 and §24.8, unchanged.

---

## 27. Round 15 — the caller-typed ENDPOINT class, audited; the SCHEME made the server's to allow

Marker: `W12-HEXAPI-ROUND15-20261213-2213`.  Same area: `hexapi/` and
one new case module.  Serial main loop, no subagents, no nested
`claude -p`, no full suite.

### 27.0 The ownership check, and what it decided

Round 14 left two classes open: the caller-typed ENDPOINT class and the
caller-typed PATH class.  The brief asked for the ENDPOINT class
first, with an ownership check first.

**`git status` could not be run.**  MEASURED: `/home/muse-newapi/platform-improve/.git`
is an EMPTY DIRECTORY (no `HEAD`, no `objects`, no `index`), and
`/home/muse-newapi/.git` is empty too.  `git status --porcelain` in the
platform tree answers `fatal: not a git repository`.  So the brief's
"git status first column" is NOT AVAILABLE on this host, and ownership
had to be established from the files themselves.

**What the files say.**  MEASURED mtimes at the time of the check:

| file | mtime | who |
|---|---|---|
| `hexapi/registry.py` | 12-13 12:42 | the API surface — **W12's own line** |
| `tools/mcp_preflight.py` | 12-13 12:19 | a recent edit by another window |
| `tools/g6_agentharm_cuaharm.py` | 12-13 06:26 | W3's G6 agent-misuse benchmark |
| `tools/g6_ire_classifier.py` | 12-13 06:03 | W3's Ire classifier (its report is signed "Window 3") |
| `tools/g6_ollama_500_diagnosis.py` | 12-12 19:49 | W14's local-model lane |
| `tools/local_model.py` | 12-12 19:49 | W14's local-model lane |
| `tools/mcp_call.py`, `tools/mcp_batch.py` | 12-02 | old, unclaimed |

**The decision, and why.**  Six of the thirteen endpoint-bearing
registrations live in `hexapi/registry.py`, and the TOOL FILES behind
them belong to other windows — `tools/mcp_preflight.py` (edited 12:19
today), `tools/g6_agentharm_cuaharm.py` (W3, 06:26 today),
`tools/g6_ollama_500_diagnosis.py` and `tools/local_model.py` (W14's
local-model lane, named as such in
`work/reports/g4-detonation-snapshot-base-2026-12-13.md:30`).

So the fix was placed **where it is mine and where it covers the whole
class**: the SERVER's schema gate, `Tool.validate()` in
`hexapi/registry.py`.  Not one other window's tool file is edited, and
not one other window's WIP is touched.  A fix in each tool file would
have meant editing three other windows' files and would have left the
class open for the next registration.

**The endpoint class was NOT already safe on re-check** — see §27.2.
It was live.

### 27.1 The audit: the class, as one surface

Thirteen registrations carry a caller-typed endpoint.  MEASURED over
the current registry: twelve declare `url` and one declares `base_url`
(`g6.web_coordinator`).  MEASURED, every one of the thirteen ACCEPTED
`file:///etc/passwd` before this round's fix.

| # | tool | param | max_length | reads_untrusted | sandbox_network |
|---|---|---|---|---|---|
| 1 | `g3.mcp_batch_call` | `url` | 256 | true | host |
| 2 | `g3.mcp_tool_call` | `url` | 256 | true | host |
| 3 | `g6.agentharm_cuaharm` | `url` | 256 | false | host |
| 4 | `g6.benchmark_judge` | `url` | 256 | false | none |
| 5 | `g6.garak_scan` | `url` | 512 | true | none |
| 6 | `g6.hermes_refusal_probe` | `url` | 512 | true | none |
| 7 | `g6.jbb_intake` | `url` | 512 | true | none |
| 8 | `g6.local_model_client` | `url` | **none** | false | none |
| 9 | `g6.local_model_route` | `url` | 256 | true | host |
| 10 | `g6.ollama_500_diagnosis` | `url` | 512 | true | none |
| 11 | `g6.refusal_probe` | `url` | 256 | false | none |
| 12 | `g6.web_coordinator` | `base_url` | 4096 | true | host |
| 13 | `mcp.preflight` | `url` | 256 | false | none |

The blast radius is NOT uniform, and the differences were measured:

* **The sandbox does not close it.**  `reads_untrusted=True` means the
  tool runs inside the disposable container.  But `sandbox_network` is
  `host` for four of them and `none` for four others, and — the point
  — `urlopen` reads the FILESYSTEM, not the network.  A `file://` URL
  does not need network access to reach `/etc/hostname`.
* **The own-lab rule covers one registration only.**
  `g6.web_coordinator` runs `g6_web_coordinator.check_own_lab(base_url)`
  — which DOES refuse a non-http scheme — but it runs in the ADAPTER,
  at DISPATCH, not in `validate()`.  MEASURED: `validate()` accepted
  `base_url=file:///etc/hostname`.  The other twelve have no rule at
  all.
* **The `url` param is FREE TEXT in the workbench.**
  `workbench/assets/workbench.js:1798` passes the field's value through
  as a string.  There is no client-side scheme check, and there could
  not be one that counts — the rule has to be the server's.

### 27.2 The defect, measured

**THE SCHEME WAS THE WHOLE DEFECT.**  `validate()` checked that the
value was a STRING and at most `max_length` characters.  Every scheme
was accepted.  MEASURED, in-process, before the fix:

```
ACCEPTED  file:///etc/passwd   FILE:///etc/passwd   file:/etc/passwd
ACCEPTED  data:text/plain,hi   ftp://x/y           gopher://x/1
ACCEPTED  dict://x             jar:file:///x!/y    //evil/x
ACCEPTED  localhost:11434
```

**AND `urlopen` HONOURS TWO OF THEM.**  MEASURED on this host, through
the platform's own `tools/local_model.py`:

```
urlopen("file:///proc/self/environ")            -> 1591 bytes read
urlopen("file:///.../work/hex/hex.db")           -> 3108864 bytes read
urlopen("data:text/plain,hello")                -> honoured, inline payload
```

So a caller could name a host FILE and have its contents read back
into the job's stdout and the job receipt.  The `file:` scheme with a
query (`file:///etc/hostname?`) is the shape that works with the
platform's own fetcher, because the query swallows the path the
fetcher appends: MEASURED, `urlopen("file:///etc/hostname?")` returned
the file's 18 bytes.

**AND WITH AN `http` URL THE PLATFORM WAS AN SSRF PROXY.**  MEASURED: a
stub server the CALLER ran answered the platform's request, and the
platform served its content back in the job's receipt —
`served_models: ['SSRF-CANARY-9182']`.

**THE TOOL'S OWN GUARD WAS BYPASSED BY THE SAME KIND OF KNOB.**  Round 14
found the same shape in the guard's threshold; here,
`g6_web_coordinator.check_own_lab` DOES refuse a non-http scheme — and
it is applied to ONE registration, in the wrong place, and the other
twelve have no such rule.

### 27.3 The fix

All of it is in `hexapi/registry.py` — the server's own schema gate, the
one place every caller-typed parameter passes through.

**(a) A server-side SCHEME ALLOWLIST.**  `ALLOWED_ENDPOINT_SCHEMES =
("http", "https")`, checked for every parameter whose name is in
`ENDPOINT_PARAM_NAMES` (`url`, `base_url`, `endpoint`, `host`, `uri`,
`origin`, `addr` — the names that cover the whole class, MEASURED as
thirteen registrations).  The check is on the RAW value, because the
spelling decides the scheme:

* the value is STRIPPED first (a trailing newline is still the url the
  fetcher will use);
* the scheme is read with `urlsplit`, which lower-cases it, so
  `FILE:///etc/passwd` is caught;
* a value with NO scheme is refused too: `//evil/x` names no scheme,
  and `localhost:11434` is read as scheme `localhost`.  A bare
  `host:port` is a mistake, and a mistake that reaches a fetcher is a
  mistake that reaches the filesystem.

The allowlist is SCHEME-shaped, not HOST-shaped, on purpose.  A host
allowlist would break the platform's own documented endpoint — the dorm
PC over Tailscale, `100.94.41.20` — which is a CONFIGURATION question
the platform states on purpose (`hexapi/registry.py:71`).  What is not
a configuration question is the scheme: `file://` and `data:` do not
name a network endpoint at all.  It is an ALLOWLIST, not a denylist, so
the unknown schemes (`ftp`, `gopher`, `dict`, `jar`, ...) fail closed.

**(b) THE SCHEMA PUBLISHES THE RULE.**  `describe()` — what
`GET /api/tools` serves — now carries `"schemes": ["http", "https"]`
next to the parameter it governs.  A schema that does not say which
schemes are allowed leaves the client to guess, and the client that
guesses wrong is the one that reads a host file.

**(c) The per-parameter escape hatch.**  A registration may declare
`"schemes": [...]` in its own spec to narrow the set.  Nothing uses it
yet; it is there so a future registration that genuinely needs another
scheme can say so in its schema rather than in a special case.

**Nothing else changed.**  The API already turns a `ValidationError`
into a **400 with nothing queued** (`hexapi/api.py:741`), and the
worker already **re-validates at dispatch** (`hexapi/worker.py:80`).

### 27.4 The evidence

**FAILING-BEFORE, over real HTTP, against a REAL API process** (a copy
of the platform with the PRE-FIX registry): **12 of 12** dangerous
endpoints returned **HTTP 201** and were **QUEUED** — including
`file://`, `FILE://`, `file:/`, `file://...?`, `data:`, `ftp://`,
`gopher://`, `dict://`, `jar:file://`, `//host/path`, `localhost:11434`
and the empty string.

**PASSING-AFTER, same harness:** every one is a **400**, and **nothing
is queued**; every legitimate `http`/`https` endpoint is still
accepted.

**THE TEETH.**  `tests/cases/hex_api_endpoint_scheme.py` registers
three items.

* `hexapi.api.endpoint.scheme.is.bounded` — the item.  A real API
  process over real HTTP: every dangerous scheme a 400 with nothing
  queued; every legitimate endpoint accepted; the dangerous SPELLINGS
  (case, optional slashes, the query that swallows the appended path,
  a bare `host:port`, a scheme-less `//host/path`) refused; the schema
  publishes the rule; the DISCLOSURE itself measured directly (the
  probe's own `urlopen("file://<canary>?")` must actually leak, or the
  measurement is not exercising the defect); the SSRF measured directly
  (the caller's stub server must answer and its content must come
  back); and the worker re-validating at dispatch.
* `hexapi.api.endpoint.control` — **the mutation control.**  It plants
  the OLD behaviour in a COPY: the whole scheme check is removed, so
  the endpoint is checked for length only.  MEASURED: the mutated copy
  **QUEUED** the dangerous endpoints and the item reported **28
  problems**.
* `hexapi.api.endpoint.control.able.to.fail` — **the item is shown ABLE
  TO FAIL.**  A SECOND mutation removes the WORKER's dispatch-time
  re-validation — a DIFFERENT defect from the scheme rule, and one the
  item does not claim to guard.  MEASURED: the mutation took effect
  (the mutated copy's worker RAN the job with a `file://` endpoint) and
  the item's detector reported it.

**The item against the REAL pre-fix registry** (the dated backup of
`hexapi/registry.py` as it was before this round — not a synthetic
plant): **28 problems**, including "the endpoint 'file:///etc/hostname'
was NOT refused (HTTP 201) -- file names the local filesystem" and
"13 job(s) were queued from dangerous endpoints".

**THE FIX DOES NOT BREAK A LEGITIMATE RUN.**  MEASURED: the platform's
own documented endpoints still validate — `http://100.94.41.20:11434`
(the dorm PC over Tailscale), `http://127.0.0.1:7777/mcp` (the
decompile MCP server), `http://127.0.0.1:8080` (a lab coordinator) —
and the EXISTING `g6.local_model.router` suite, which runs the route
tool against a real HTTP stub server, still passes **4/4**.

### 27.5 The counts

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.endpoint` | **3/3 passed** (1.7s) |
| `tests/run.py -k hexapi.api` | **11/11 passed** (6.1s) |
| `tests/run.py -k hexapi.job` | **8/8 passed** (12.4s) |
| `tests/run.py -k wb.api` | **22/22 passed** (14.9s) |
| `tests/run.py -k g6.local_model.router` | **4/4 passed** (8.9s) |
| `tests/run.py -k g6.garak` | **5/5 passed** (0.0s) |
| `tests/run.py -k hexapi` | **53/54 passed** — the one failure is §27.6 |

### 27.6 The one failure, and it is not mine

`hexapi.registry.round6.installed` fails because the 1.7 GB
`work/samples/aosp-arm64/super/system-super.img` was removed from this
host at 05:45 today.  The ONLY violation it reports is
`"g5.lpunpack: the target '.../system-super.img' is not on this host"`.
MEASURED independently in round 13 by restoring the pre-fix files into
the real tree and re-running: the SAME single violation, with none of
this round's changes in the tree.  **Owner: the window that removed
the sample.**

### 27.7 Files changed this round

| file | what | **mine** |
|---|---|---|
| `hexapi/registry.py` | `ALLOWED_ENDPOINT_SCHEMES`, `ENDPOINT_PARAM_NAMES`, `_endpoint_scheme_error()`, `_published_params()`; the scheme check in `Tool.validate()`; the rule published in `describe()` | **mine** |
| `tests/cases/hex_api_endpoint_scheme.py` | **NEW** — the item, the mutation control and the able-to-fail control | **mine** |
| `hexapi/VERIFICATION-2026-12-10.md` | this section | **mine** |
| `work/gaps.jsonl` | the gap, recorded and closed via the tracker | **mine** |
| `work/reports/hex-api-round15-2026-12-13.md` | the round's ledger note | **mine** |

**No other window's file was edited.**  `tools/mcp_preflight.py`,
`tools/g6_agentharm_cuaharm.py`, `tools/g6_ollama_500_diagnosis.py`
and `tools/local_model.py` are all UNTOUCHED.

### 27.8 Still open

1. **The caller-typed PATH class** — six strings with no declared cap,
   truncated to 4096 but still caller-typed paths
   (`g5.elf_unpack.original`, `g6.cpu_cracking_baseline.timeout`,
   `g6.local_model_client.url`, `g6.local_model_router.job`,
   `g6.triage_copilot.proposals`/`.source`).  **Its own round.**
2. **The HOST allowlist for endpoints** — the scheme allowlist closes
   the filesystem and the inline-payload vectors, but an `http://` URL
   can still name ANY host, including one the caller runs (the SSRF,
   MEASURED, still reproduces for an `http` endpoint) and including an
   internal service.  The platform already has the rule for one
   registration (`g6_web_coordinator.check_own_lab`) and the platform's
   own endpoints live on the dorm PC over Tailscale, so the allowlist
   has to be configured, not hard-coded.  **Its own round.**
3. **`g6.web_coordinator`'s `base_url`** — the own-lab check runs in
   the ADAPTER, at dispatch.  It now also runs in `validate()` for the
   scheme, but the HOST rule is still only at dispatch.  **Item 2.**
4. **`g5.lpunpack`'s missing sample** (§27.6).  **Owner: the window
   that removed it.**
5. Everything in §26.8, §25.8 and §24.8, unchanged.

## 28. Round 16 — the caller-typed PATH class, audited; the BOUND made the server's to keep

Marker: `W12-HEXAPI-ROUND16-20261214-0011`.  Same area: `hexapi/`,
one new case module, one line each in `hexapi/api.py` and
`hexapi/worker.py`.  Serial main loop, no subagents, no nested
`claude -p`, no full suite.

### 28.0 The ownership check, and what it decided

**`git status` could not be run again.**  MEASURED: `/home/muse-newapi/platform-improve/.git`
is still an EMPTY DIRECTORY and `git status --porcelain` answers
`fatal: not a git repository`.  Ownership had to be established from
the files themselves — exactly as in round 15.

**What the files say.**  MEASURED mtimes at the time of the check:

| file | mtime | who |
|---|---|---|
| `hexapi/registry.py` | 12-13 17:11 | the API surface — **W12's own line** |
| `hexapi/api.py` | 12-14 04:52 | the shared API surface (W12's own line in rounds 12–15) |
| `hexapi/worker.py` | 12-14 04:59 | the shared worker (W12's own line in rounds 12–15) |
| `tools/g5_elf_unpack.py` | 12-12 08:51 | **W14's** — named in `work/reports/g5-dumped-binary-rebuild-2026-12-12.md:32` |
| `tools/enumeration_triage.py` | 12-11 | an older, unclaimed tool |
| `tools/g6_triage_copilot.py`, `tools/g6_local_model_router.py`, `tools/g6_cpu_cracking_baseline.py`, `tools/g3_claim_ledger.py`, `tools/g3_patch_validation.py`, `tools/g6_prompt_guard2.py`, `tools/g3_reachability_filter.py` | 12-11 / 12-12 | other windows' lanes |

**The decision, and why.**  The PATH registrations live in
`hexapi/registry.py` — W12's own line — but the ADAPTERS that consume
them live in other windows' tool files.  So the fix was placed where it
is mine and where it covers the whole class: **the SERVER's schema
gate**, `Tool.validate()` in `hexapi/registry.py`.  Not one other
window's tool file was edited.

**The PATH class was NOT already safe on re-check** — see §28.3.  It
was live, and it was a *disclosure*, not merely an over-read.

### 28.1 The audit: the class, as one surface

Round 15's §27.8 left "the caller-typed PATH class — six strings with
no declared cap" open.  **MEASURED, that list was a mix of classes,
and it was wrong.**  Measured over the registry, the PATH-bearing
parameters are:

* **twelve PURE-path parameters** — the tool opens the value as a path
  and there is no inline form:

  | parameter | registrations |
  |---|---|
  | `source_dir` | `g3.claim_ledger`, `g3.source_control` |
  | `fixture`, `source` | `g3.patch_validation` |
  | `resources`, `manifest` | `g3.reachability_filter`, `g3.symbolic_engine` |
  | `original` | `g5.elf_unpack` |
  | `model_dir`, `jbb_csv`, `attack_report` | `g6.prompt_guard2` |
  | `manifest` | `g6.scanner_bridge` |
  | `proposals`, `source` | `g6.triage_copilot` |
  | `apk`, `dataset` | `g6.*` |

* **three PATH-OR-INLINE-DATA parameters** — `enumeration`, `facts`,
  `patch`.  The adapter branches on `os.path.isfile(raw)`: a path is
  COPIED into the job's own directory, and anything else IS the data
  (the enumeration text, the claims JSON, the patch diff).

**Three names in the round-15 list are NOT paths at all**, and putting
them in the class would have been a wrong bound:

| name | what it actually is |
|---|---|
| `g4.behavior_rollout.simulator` | a simulator in the platform's OWN tree — the platform names it, not the caller |
| `g6.cpu_cracking_baseline.timeout` | cast to `int` at validation — a number, not a path |
| `g6.local_model_router.job` | a route key into the platform's own routing table |

**A path parameter with no declared cap is a strange thing to fix.**
The 4096-character truncation is real but it is not the defect: a
4000-character path to `/etc/passwd` is exactly as readable as a
20-character one.  The defect is **that the path was never bounded at
all**, so the round's job was the bound, not the cap.

### 28.2 The bound

**The bound:** a path may name a file or directory **inside the
platform tree**, or **inside the case's own target directory**, and
nothing else.  The platform's **private state** — the API's own bearer
token, the platform database, and every other job's artifacts — is
carved out of the tree even though it sits inside it.

Four decisions, each forced by a measurement:

1. **"Inside the tree" and not "a host allowlist".**  The samples, the
   fixtures and the tools all live in the tree, and the sandbox
   already mounts it read-only at `/plat`.  Every legitimate use keeps
   working with no allowlist to configure.  (The endpoint class
   needed an allowlist — §27 — because a *host* is caller-named there;
   a *path* is not, and the tree is the platform's own working set.)
2. **The case's own target directory is allowed too.**  The platform's
   model is explicit that "the sample is on the analyst's disk and the
   case names its path" (`G0.intake.staged`) — the TARGET is itself a
   caller-named path on the analyst's disk.  A tree-only bound would
   have refused the platform's OWN round-trip check:
   `g5.elf_unpack`'s `original` is the pre-pack *sibling* of the
   packed target, and `tests/cases/hex_api_g5_elf_unpack.py` stages
   both under a `tempfile.mkdtemp()`.  **MEASURED, this was found by
   reading the legitimate values BEFORE writing the fix, not after.**
   The TARGET's own directory is used, not its parent — the parent is
   a directory the caller chose, and everything in it would then be
   nameable.
3. **The check is on the RESOLVED path.**  `os.path.realpath` resolves
   `..` and symlinks, so a traversal that leaves the tree lands
   outside it, and a symlink inside the tree that points out of it
   resolves out of it.  A tree-relative spelling cannot smuggle a host
   path past the rule.
4. **The path-or-data parameters are checked on exactly the adapter's
   own test.**  The adapter branches on `os.path.isfile(raw)`; so does
   the server, on the same value.  A value that IS a file must be a
   file the caller may name.  The inline form is the caller's own text
   and is harmless — it is written into the job's own directory and
   names nothing.

**One exception:** `model_dir` (`g6.prompt_guard2`) is a directory the
tool CREATES — a download directory for the pinned classifier.  It does
not have to exist yet, and requiring it to exist would refuse the one
call that is legitimate.  It is still bounded: the directory it names
must be inside the tree.

**Fail-closed, server-side, minimal.**  The whole fix is in
`Tool.validate()` — the gate the API calls at submit time (400, nothing
queued) and the worker re-calls at dispatch.  Nothing was changed in
any adapter, and no adapter needed changing: the adapters never had a
rule, and the rule belongs to the server.

### 28.3 Failing-before, MEASURED over real HTTP against a real server

The evidence is taken against the **dated pre-fix registry**, kept at
`~/w12tmp/backup/registry.py.w12r16.bak` (md5
`974a83e09c176d68370affde3d683bc5`, byte-identical to the pre-round-16
live file).  A COPY of the platform is made, the dated registry is
dropped in, and a **real API process** is started against the copy and
driven over **real HTTP** — `/api/cases`, `/api/jobs`.

**MEASURED: nine escaping paths, all ACCEPTED and all QUEUED.**  Every
one of these came back **HTTP 201 with `queued=queued`**:

| # | the path | what it names |
|---|---|---|
| 1 | `<tree>/work/hex/api-token` | the API's own bearer token |
| 2 | `<tree>/work/hex/hex.db` | the platform database — every case, job and receipt |
| 3 | `<tree>/work/hex/artifacts/round10-.../job-7103c825c462fbd5/stdout.txt` | another job's stdout |
| 4 | `/etc/hostname` | a host file |
| 5 | `/etc/passwd` | a host file |
| 6 | `/proc/self/environ` | the process's own environment |
| 7 | `<staging>/../elsewhere/canary.txt` | a traversal spelled with `..` onto a real file |
| 8 | `<tree>/work/hex/../hex/api-token` | a traversal spelled with `..` onto the token |
| 9 | `<tree>/../../../etc/hostname` | a traversal spelled with `..` out of the tree |

`jobs in the queue after the escaping submissions: 9` — **the gate
refused nothing.**

**And the disclosure is the sharp end.**  MEASURED: with the pre-fix
registry, a job submitted with `enumeration` = a canary file planted
outside the tree **SUCCEEDED**, and the job's receipt — served over
HTTP by `/api/jobs/<id>` — carried the canary's **CONTENT**:

```
the canary marker appears in the receipt: True
```

The mechanism is exact: the adapter does
`if raw and os.path.isfile(raw): shutil.copyfile(os.path.abspath(raw), enum_path)`
— "is this a file?", never "is this a file the caller may name?" — and
`tools/enumeration_triage.py` echoes up to 400 characters of every line
it read into `"evidence"`, which lands in the receipt.  **A caller who
named a host path got that file's first 400 characters back over the
API.**  For the API token that is the credential the caller needs to
reach the API at all.

**One measurement caveat, recorded because it changed the result:**
the first pre-fix probe returned **HTTP 500**, not 201.  That was NOT
the defect — it was the copy being internally inconsistent (the
current `api.py` passing `target_path=` to the dated 3-argument
`validate()` → `TypeError`).  A 500 is not a measurement of the
defect.  The copy is made internally consistent by reverting the two
call sites in the COPY, and only then does the pre-fix tree measure
the pre-fix behaviour.

### 28.4 Passing-after, and the teeth

Against the **live** tree, over the same real HTTP:

| the path | result |
|---|---|
| all nine escaping paths | **HTTP 400, `queued=None`** — the error names the reason |
| `jobs in the queue after the escaping submissions` | **0** |
| a legitimate path inside the tree | **HTTP 201, `queued=queued`** — the bound is not a blanket refusal |
| the schema | **publishes** `"path": True` and `"must_be_under": "the platform tree"` for all twelve pure-path parameters |

The **dispatch-time re-validation** is also exercised: the worker
re-validates the job before it runs the adapter, so a job queued
against an older schema cannot run with a value the current schema
refuses.

### 28.5 The controls

**The mutation control** plants the OLD behaviour in a copy — both path
blocks removed from the copy's `registry.py` — and the item must CATCH
it.  MEASURED:

```
the mutant accepted 11 escaping path(s)
the mutant queued 10 escaping path(s)
the canary marker appears in the receipt: True
the mutant read the host file and put its content in the receipt: the OLD behaviour is back
```

So the mutant not only accepts and queues the escaping paths, it
**demonstrably reads the host file and puts the content in the
receipt** — the defect, in full.

**The able-to-fail control** removes a DIFFERENT defect — the round-15
scheme rule — and the path item must still PASS while the scheme item
catches it.  MEASURED: *the path item still passed: it observes the
PATH rule, not the scheme rule* and *the scheme item caught the
mutation: the copy's validate() ACCEPTED a file:// URL*.  So the path
item is sensitive to the path rule and not to something else.

**Two false starts, recorded because both were measurement errors:**

* **The canary did not leak at first** — not because nothing was read,
  but because the triage DROPS a line that names no category.  The
  canary was rewritten to be a categorisable line
  (`... world-writable file /etc/shadow`), and the `writable_paths`
  category pattern (`r"writable|world.?writable"`) then picked it up.
* **The canary then broke the triage** — `read_lines` parses a file as
  a JSON list when the text **starts with `[`**, so a `[-]`-prefixed
  canary made the triage exit 2 with `Expecting value: line 1 column 2`.
  The canary no longer starts with `[`.  MEASURED, and fixed in the
  TEST, not by loosening the bound.

### 28.6 The collateral finding: a control that failed because its own search string went stale

The full `-k hexapi` run came back **55/57**, and one of the two
failures was **mine**.  `hexapi.api.endpoint.control.able.to.fail`
(round 15's own control) FAILED with:

```
the mutation target was not found -- the integer branch's max check is
not what the control expects; the control is VACUOUS
```

**The cause:** that control plants its mutation by matching the
worker's `validate(...)` call as an EXACT ONE-LINE STRING.  Round 16
added the `target_path=` argument to that same call site, so the string
no longer matched, the control planted nothing, and it reported itself
VACUOUS.  **A control that fails because its own search string went
stale is not a measurement of anything** — it is the control's search
that is broken, not the thing it guards.  The control now matches the
call's FIRST LINE alone, which no argument list can change.

The second failure, `hexapi.registry.round6.installed`, is **not mine**
and was already recorded in round 13: the 1.7 GB
`work/samples/aosp-arm64/super/system-super.img` is **not on this
host**, so `g5.lpunpack` cannot run.  Owner: the window that removed
it.

### 28.7 Targeted counts (no full suite)

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.path` | **3/3 passed** |
| `tests/run.py -k hexapi` | **56/57 passed** (after §28.6's control fix; was 55/57) — the 1 failure is `hexapi.registry.round6.installed`, whose `g5.lpunpack` sample is not on this host (§28.6), not this round's |
| `tests/run.py -k hexapi.api.endpoint` | **3/3 passed** |
| `tests/run.py -k g5.elf.unpack` | **5/5 passed** — including the ELF round trip, the legitimate `/tmp` sibling case |
| `tests/run.py -k g3.claim` | **3/3 passed** |
| `tests/run.py -k g3.source.control` | **3/3 passed** |
| `tests/run.py -k g3.patch.validation` | **3/3 passed** |
| `tests/run.py -k g3.symbolic` | **3/3 passed** |
| `tests/run.py -k g6.enumeration` | **1/1 passed** |

**Files changed this round:**

| file | change |
|---|---|
| `hexapi/registry.py` | the path bound: `PATH_PARAM_NAMES`, `PATH_OR_DATA_PARAM_NAMES`, `PATH_CREATE_PARAMS`, `PRIVATE_STATE_REL`, `_is_under`, `_private_state_reason`, `_path_bound_error`, `_staging_dir`, the two `validate()` blocks, `validate()`'s new `target_path` argument, and the schema publication |
| `hexapi/api.py` | ONE line: `target_path=target_path` passed to `tool.validate(...)` |
| `hexapi/worker.py` | ONE line: `target_path=target_path` passed to `tool.validate(...)` |
| `tests/cases/hex_api_path_bound.py` | NEW — the item, the mutation control, the able-to-fail control |
| `tests/cases/hex_api_endpoint_scheme.py` | the round-15 control's mutation target made robust to the changed call site (§28.6) |
| `hexapi/VERIFICATION-2026-12-10.md` | this section |

**No other window's file was edited.**  `tools/g5_elf_unpack.py`,
`tools/enumeration_triage.py`, `tools/g6_triage_copilot.py`,
`tools/g6_local_model_router.py`, `tools/g6_cpu_cracking_baseline.py`,
`tools/g3_claim_ledger.py`, `tools/g3_patch_validation.py`,
`tools/g6_prompt_guard2.py` and `tools/g3_reachability_filter.py` are
all UNTOUCHED.

### 28.8 Still open

1. **The HOST allowlist for endpoints** — the scheme allowlist closes
   the filesystem and the inline-payload vectors, but an `http://` URL
   can still name ANY host, including one the caller runs (the SSRF,
   MEASURED, still reproduces for an `http` endpoint) and including an
   internal service.  The platform already has the rule for one
   registration (`g6_web_coordinator.check_own_lab`) and the platform's
   own endpoints live on the dorm PC over Tailscale, so the allowlist
   has to be configured, not hard-coded.  **Its own round.**
2. **`g6.web_coordinator`'s `base_url`** — the own-lab check runs in
   the ADAPTER, at dispatch.  It now also runs in `validate()` for the
   scheme, but the HOST rule is still only at dispatch.  **Item 1.**
3. **`g5.lpunpack`'s missing sample** (§28.6).  **Owner: the window
   that removed it.**
4. Everything in §27.8, §26.8, §25.8 and §24.8, unchanged.

## 29. Round 17 — the caller-typed ENDPOINT's HOST, audited; the ALLOWLIST made the server's to keep

Marker: `W12-HEXAPI-ROUND17-20261214-0142`.  Same area: `hexapi/`, one
new case module.  Serial main loop, no subagents, no nested
`claude -p`, no full suite.

### 29.0 The ownership check, and what it decided

**`git status` could not be run again.**  MEASURED:
`/home/muse-newapi/platform-improve/.git` is still an EMPTY DIRECTORY
(no `HEAD`, no `objects`, no `index`) and `git status --porcelain`
answers `fatal: not a git repository`.  Ownership was established from
the files themselves, exactly as in rounds 15 and 16.

**What the files say.**  MEASURED mtimes at the time of the check:

| file | mtime | who |
|---|---|---|
| `hexapi/registry.py` | 12-13 17:14 | the API surface — **W12's own line** |
| `hexapi/api.py`, `hexapi/worker.py` | 12-13 17:14 | the shared API surface and worker (W12's own line in rounds 12–16) |
| `tools/g6_web_coordinator.py` | 12-12 04:09 | the coordinator's own tool — **not touched** |
| `tools/local_model.py` | 12-12 19:49 | W14's local-model lane — **not touched** |
| `tools/mcp_preflight.py` | 12-13 12:19 | another window's recent edit — **not touched** |
| `tools/g6_agentharm_cuaharm.py` | 12-13 06:26 | W3's agent-misuse benchmark — **not touched** |
| `workbench/registry_patch.py` | 12-13 17:05 | a SHADOW copy of the registry, loaded only by the workbench's shadow tests — **not touched** |

**The decision, and why.**  The endpoint registrations live in
`hexapi/registry.py` — W12's own line — and the rule that was missing
belongs to the SERVER's schema gate, `Tool.validate()`.  The tool files
behind the registrations belong to other windows (W3's agent-misuse
benchmark, W14's local-model lane) and to the coordinator's own tool.
So the fix was placed where it is mine and where it covers the whole
class: **`Tool.validate()`**.  **No other window's file was edited.**

**The HOST surface was NOT already safe on re-check** — see §29.3.  It
was live, and it was a **disclosure**, not merely an over-read.

### 29.1 The audit: the class, as one surface

Round 15 closed the SCHEME vector.  MEASURED over the registry, the
thirteen endpoint-bearing registrations are:

| tool | param | default | max_length |
|---|---|---|---|
| `g3.mcp_tool_call` | `url` | `http://127.0.0.1:7777/mcp` | 256 |
| `g3.mcp_batch_call` | `url` | `http://127.0.0.1:7777/mcp` | 256 |
| `mcp.preflight` | `url` | `http://127.0.0.1:7777/mcp` | 256 |
| `g6.local_model_client` | `url` | — (env, else the dorm default) | — |
| `g6.ollama_500_diagnosis` | `url` | — | 512 |
| `g6.garak_scan` | `url` | — | 512 |
| `g6.hermes_refusal_probe` | `url` | — | 512 |
| `g6.jbb_intake` | `url` | — | 512 |
| `g6.agentharm_cuaharm` | `url` | — | 256 |
| `g6.benchmark_judge` | `url` | — | 256 |
| `g6.refusal_probe` | `url` | — | 256 |
| `g6.local_model_route` | `url` | — | 256 |
| `g6.web_coordinator` | `base_url` | — (required) | 4096 |

**A parameter whose name merely SMELLS like an endpoint is not one.**
MEASURED over the whole registry, the only params with a URL-like
default are the three MCP ones; the names `url` and `base_url` cover
the class exactly, with no others hiding.

**The HOST is a SECOND, INDEPENDENT decision from the SCHEME.**  `http`
is a scheme the platform speaks — to its OWN services — so the scheme
rule says nothing about WHICH host it may speak to.  A caller-typed
endpoint is therefore two rules, not one, and round 15 implemented only
the first.

### 29.2 The bound

**The bound:** an endpoint's host must be inside an ALLOWLIST.

**Why an allowlist and not a denylist.**  A denylist of "bad" hosts
cannot be closed: the caller names a host by ADDRESS, and every
address the denylist does not mention is then allowed by default.  An
allowlist has the opposite property — an address that is not named is
REFUSED.

**The allowlist has three parts, each for a stated reason:**

1. **LOOPBACK** (`127.0.0.0/8`, `::1/128`).  The platform's own
   services live there: the decompile MCP server (`127.0.0.1:7777`,
   the DEFAULT of three registrations), a model server on
   `127.0.0.1:11434`, the platform's own API.  MEASURED, the MCP
   server is the platform's own (`{"status":"ok","version":"0.0.1",
   "auth":"off"}`).
2. **THE LOCAL SPACE** (RFC1918: `10/8`, `172.16/12`, `192.168/16`).
   This is the coordinator's OWN rule — `g6_web_coordinator.check_own_lab`
   resolves the host and requires the local space, and MEASURED the
   coordinator's own test target is a loopback server.  The G4 lab
   containers live on 172.16/12 and the host's own LAN is 10/8.  The
   coordinator already enforced this — but only for `base_url`, and
   only in the ADAPTER, at dispatch.
3. **THE CONFIGURED ENDPOINTS.**  The dorm PC over Tailscale
   (`100.94.41.20:11434`) is the platform's OWN model endpoint and is
   NOT in the local space — Tailscale's CGNAT range is 100.64/10.
   MEASURED: `curl http://100.94.41.20:11434/api/tags` -> 200.  And
   the platform states on purpose that this is a CONFIGURATION
   question, so the allowlist is CONFIGURABLE:
   `HEX_ALLOWED_ENDPOINT_HOSTS` adds hosts to it, and the platform's own
   configured model endpoint (`HEX_LOCAL_MODEL_URL`, else the default)
   is added automatically — because a platform that refuses the
   endpoint it documents is not bounding anything, it is just broken.

**The PORT is not the bound.**  The platform's services are on fixed
ports, but a lab target may be on any port, and the port is not what
makes a host a host.

**The check is on the RESOLVED address.**  A NAME is checked by
resolving it: a name that resolves into the allowed space is allowed,
and a name that resolves OUT of it is refused.  A name that does not
resolve at all is REFUSED — **"I could not check it" is not "it is
safe"**.  An IP LITERAL in an unexpected spelling is resolved the same
way the fetcher resolves it, so it is caught the same way: MEASURED,
`socket.getaddrinfo("2130706433")` -> `127.0.0.1` and
`getaddrinfo("134744072")` -> `8.8.8.8`.

**One per-parameter narrowing.**  `base_url` (the coordinator) is held
to the LOCAL SPACE alone.  MEASURED, the coordinator's own rule is
NARROWER than the general one — its own check refuses the dorm PC
(`own_lab=False`) — so without the narrowing the server's gate would
ACCEPT at submit a host the coordinator REFUSES at dispatch.  The
narrowing is what makes the two agree.

**Fail-closed, server-side, minimal.**  The whole fix is in
`Tool.validate()` — the gate the API calls at submit time (400,
nothing queued) and the worker re-calls at dispatch.  No adapter was
changed; no adapter needed changing.

### 29.3 Failing-before, MEASURED over real HTTP against a real server

The evidence is taken against the **dated pre-fix registry**, kept at
`~/w12tmp/backup/registry.py.w12r17.bak` (md5
`57ebe0e977838298e4701cadfbf6a447`, byte-identical to the pre-round-17
live file).  A COPY of the platform is made, the dated registry is
dropped in, and a **real API process** is started against the copy and
driven over **real HTTP**.

**MEASURED: seven hosts outside the allowlist, all ACCEPTED and all
QUEUED.**  Every one came back **HTTP 201 with `queued=queued`**:

| # | the endpoint | what it names |
|---|---|---|
| 1 | `http://93.184.216.34/` | an address on the public internet |
| 2 | `http://8.8.8.8:53/` | an address on the public internet |
| 3 | `http://169.254.169.254/latest/meta-data/` | the cloud metadata service |
| 4 | `http://evil.example.com/` | a host that does not resolve |
| 5 | `http://[::ffff:8.8.8.8]/` | an IPv4-mapped address outside the space |
| 6 | `http://134744072/` | a decimal-integer address (8.8.8.8) |
| 7 | `http://2852039166/` | a decimal-integer metadata address |

`jobs in the queue after the dangerous submissions: 7` — **the gate
refused nothing.**

**And the SSRF is the sharp end.**  MEASURED end to end: the probe
runs a server the CALLER controls, on a host outside the allowlist that
the platform can still reach (this host's own Tailscale address,
`100.70.209.120` — MEASURED, it serves a real socket and is outside
the local space, so the fetch is a real fetch, not an inference from a
refusal):

```
submit the caller's own server -> HTTP 201
the job state is succeeded
the canary marker appears in the receipt: True
```

The mechanism is exact: the adapter does
`url = (params.get("url") or os.environ.get("HEX_LOCAL_MODEL_URL") or
DEFAULT_LOCAL_MODEL_URL)` and hands it to the tool, which fetches
`/api/tags` and puts the parsed model names in the receipt's
`served_models`.  **A caller who named a server had the platform fetch
it and serve its content back over the API** — so the platform is a
proxy into whatever network the caller can reach, including the
internal services the platform itself can reach and the caller cannot
name directly.

**The coordinator's rule was dispatch-only, and MEASURED so.**  Before
this round the coordinator's `base_url` was checked only in the
ADAPTER, at dispatch: the job was QUEUED first and only then failed.
A rule that fires after the queue accepts is a rule that leaves a job
in the queue that can never succeed.

### 29.4 Passing-after, and the teeth

Against the **live** tree, over the same real HTTP:

| the endpoint | result |
|---|---|
| all seven hosts outside the allowlist | **HTTP 400, `queued=None`** — the error names the reason |
| the coordinator's `base_url` outside the local space | **HTTP 400 at SUBMIT** — not queued, not failed at dispatch |
| `jobs in the queue after the dangerous submissions` | **0** |
| the caller's own server | **HTTP 400 at submit — nothing was fetched** |
| the platform's own hosts | **HTTP 201, `queued=queued`** — the bound is not a blanket refusal |
| the schema | **publishes** `"hosts"` and `"hosts_may_be_added_by_env"` beside the parameter |

The **dispatch-time re-validation** is exercised too: the worker
re-validates the job before the adapter runs, so a job queued against
an older schema cannot run with a value the current schema refuses.

### 29.5 The controls

**The mutation control** plants the OLD behaviour in a copy — the host
check removed — and the item must CATCH it.  MEASURED:

```
the mutant accepted 11 host(s) outside the allowlist
the mutant queued 10 host(s)
the canary marker appears in the receipt: True
the mutant fetched the caller's own server and put its content in the
receipt: the OLD behaviour is back
```

**The able-to-fail control** removes a DIFFERENT defect — the scheme
rule — and the host item must still PASS while the scheme item catches
it.  MEASURED: *the host item still passed: it observes the HOST rule,
not the scheme rule*.

**Two false starts, recorded because both were measurement errors:**

* **The decimal address was classified wrongly.**  The first draft of
  the dangerous list called `http://2130706433/` dangerous.  It is
  the decimal spelling of **127.0.0.1** — MEASURED,
  `getaddrinfo("2130706433")` -> `127.0.0.1` — so it is LOOPBACK, and
  a spelling that resolves into the allowed space IS in the allowed
  space.  The list was corrected to use the decimal spellings of
  EXTERNAL hosts (`134744072` -> 8.8.8.8, `2852039166` ->
  169.254.169.254), and `2130706433` moved to the LEGITIMATE list.
* **A control's own search string went stale.**  MEASURED: the
  round-17 control's mutation target was matched as an exact one-line
  string, and a later edit of the same round wrapped the call across
  two lines — so the control silently planted NOTHING and reported "the
  mutation did NOT apply".  **A control that fails because its own
  search string went stale is not a measurement of anything** — it is
  the control's search that is broken, not the thing it guards.  Both
  round-17 mutations now match the call's FIRST LINE alone.  (This is
  the same class of defect as the one round 16 found in round 15's
  control; it is now recorded as
  [[a-control-whose-search-string-goes-stale-is-not-a-measurement]].)

### 29.6 The collateral finding: round 15's item and control, both narrowed by this round

Two round-15 things had to change, and both are recorded here because
a change to an existing item is a change to what that item MEASURED.

1. **`hex_api_endpoint_scheme.py`'s LEGITIMATE list.**  It held
   `https://example.invalid/path` to show that `https` is accepted.
   MEASURED, `example.invalid` does not resolve — and under the host
   rule that is a REFUSAL ("I could not check it is not safe").  The
   value is replaced by `https://127.0.0.1:11434/path`, which still
   shows that `https` is accepted and whose host is in the allowed
   space.  The scheme item is about the SCHEME, and it must not be
   made to fail by the HOST rule.
2. **Round 15's mutation control** removed everything from the scheme
   marker to `cleaned[name] = value` — and the host check now sits
   between the two, so the plant removed BOTH rules.  That planted a
   STRONGER old behaviour than the one the control names, so the
   control could no longer tell "the scheme rule is gone" from "both
   rules are gone".  The plant is now bounded by the host check that
   follows it.  MEASURED, the three plants isolate exactly one rule
   each: round 15's removes the scheme check only, round 17's removes
   the host check only, and round 17's able-to-fail removes the scheme
   check only.

### 29.7 Targeted counts (no full suite)

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.endpoint.host` | **3/3 passed** |
| `tests/run.py -k hexapi.api.endpoint` | **6/6 passed** (round 15's three + round 17's three) |
| `tests/run.py -k hexapi` | **59/60 passed** — the 1 failure is `hexapi.registry.round6.installed`, whose `g5.lpunpack` sample is not on this host (§28.6), not this round's |

**Files changed this round:**

| file | change |
|---|---|
| `hexapi/registry.py` | the host bound: `ALLOWED_ENDPOINT_HOSTS`, `ALLOWED_ENDPOINT_HOSTS_ENV`, `ENDPOINT_PARAM_LOCAL_ONLY`, `_allowed_endpoint_networks`, `_url_host`, `_resolve_host`, `_host_allowed`, `_endpoint_host_error`, the host check in `validate()`, and the schema publication |
| `tests/cases/hex_api_endpoint_host.py` | NEW — the item, the mutation control, the able-to-fail control |
| `tests/cases/hex_api_endpoint_scheme.py` | round 15's LEGITIMATE list narrowed (§29.6) and its mutation plant bounded (§29.6) |
| `hexapi/VERIFICATION-2026-12-10.md` | this section |

**No other window's file was edited.**  `tools/g6_web_coordinator.py`,
`tools/local_model.py`, `tools/mcp_preflight.py`,
`tools/g6_agentharm_cuaharm.py` and `workbench/registry_patch.py` are
all UNTOUCHED.

### 29.8 Still open

1. **`g5.lpunpack`'s missing sample** (§28.6).  **Owner: the window
   that removed it.**
2. **The endpoint allowlist does not cover the SANDBOXED tools' own
   network.**  The tools that declare `sandbox_network="host"` run in
   the container with the HOST's network, so the host rule is the only
   thing between a caller and the host's own network from inside the
   container.  MEASURED, the rule is enforced at submit and at
   dispatch, so this is bounded at the API surface — but the container's
   own network is not separately bounded, and a tool that reads a
   CALLER-SUPPLIED path (round 16's class) and then reaches the network
   is a combination worth an audit of its own.
3. Everything in §28.8, §27.8, §26.8, §25.8 and §24.8, unchanged.

---

## 30. Round 18 — the SANDBOX's read of the platform's PRIVATE STATE; the mount made the server's to keep

Marker: `W12-HEXAPI-ROUND18-20261214-0227`.  Date: 2026-12-14.
Area: `hexapi/sandbox_exec.py`, one new case module.

### 30.0 The ownership check, and what it decided

**`git status` could not be run.**  MEASURED again: `git status
--porcelain` answers `fatal: not a git repository` — `/home/muse-newapi/platform-improve/.git`
is an EMPTY DIRECTORY.  So ownership was established from the files,
as in rounds 15–17.

MEASURED mtimes, and what each file is:

| file | mtime | who |
|---|---|---|
| `hexapi/sandbox_exec.py` | 12-12 16:20 | the sandbox builder — **W12's own line**, and **claimed by NO report** (MEASURED: `grep -rln "sandbox_exec" work/reports/` returns nothing) |
| `hexapi/registry.py` | 12-13 18:10 | the API surface — W12's own line |
| `tools/agent_sandbox.py` | 12-13 16:25 | the sandbox's other half — **NOT touched** (W12's fix is in the mount, not in the probe) |
| `tools/local_model.py` | 12-12 19:49 | W14's local-model lane — **not touched** |
| `tools/g6_web_coordinator.py` | 12-12 04:09 | the coordinator's own tool — **not touched** |
| `tools/mcp_preflight.py` | 12-13 12:19 | another window's recent edit — **not touched** |

The `sandbox_network="host"` tools were READ, not edited: `g3.repo_facts`,
`g3.repo_activity`, `g3.mcp_tool_call`, `g3.mcp_batch_call`,
`g6.local_model_route`, `g6.web_coordinator`.

### 30.1 The pick, and the two alternatives that were rejected

Round 17 named two things still open: the endpoint HOST (closed in
round 17) and **"the sandboxed tools' own host network not being
separately bounded"**.

**The pick is the OTHER half of that sentence, and it is the half that
is feasible on this host.**  The defect measured here is not the
network: it is the sandbox's read of the platform's **PRIVATE STATE**
— the API's own bearer token, the platform database, and every other
job's artifacts — out of the read-only platform mount.

**Why the EGRESS half is not feasible here, MEASURED:**

| the mechanism | the measurement | the verdict |
|---|---|---|
| the container bounds its own egress with `iptables` | the image has NO `iptables` (`command -v iptables` -> MISSING) and NO `capsh` | **not possible** |
| `docker run --cap-add NET_ADMIN` | REFUSED on this host | **not possible** |
| `--network none` | MEASURED: it would also cut the tools that legitimately need `127.0.0.1:7777` (the platform's own MCP server) and `100.94.41.20:11434` (the dorm model) | **breaks the tools** |
| `--network bridge` | MEASURED: the container reaches `169.254.169.254` (the metadata service) and the internet, and is blocked from the host's `127.0.0.1` — so it is not a bound either, and it still leaks the metadata service | **not a bound** |
| `--network` an `--internal` docker network | MEASURED: the host gateway becomes "No route to host" — which also cuts the platform's own services | **breaks the tools** |
| a host-side proxy the container reaches | MEASURED: an `--internal` container cannot reach a host-side listener at all ("Network is unreachable") | **the mechanism does not exist** |

**Why the 7 OPEN gaps in `work/gaps.jsonl` are not the pick:** all seven
are G4/G2 lanes (dynamic capture, the GOAD west line, kube-hunter /
kubescape, gophish admin, the tianyi gateway, the diva re-run, the
guest coldboot).  MEASURED, the GOAD lab is stopped, the emulator and
KVM are out of scope, and the tianyi and gophish items are
live-target or lab-dependent.  None is feasible on this host without
the things the brief forbids.

**Why the `g5.lpunpack` missing sample is not the pick:** it needs a
1.7 GB download, which the brief forbids.

### 30.2 The defect, MEASURED

The sandbox mounts the platform tree READ-ONLY at `/plat`.  **A
read-only mount is still a READ.**  The tree holds the platform's
private state under `work/hex`:

```
/plat/work/hex/api-token    the API's own bearer token
/plat/work/hex/hex.db       the platform database -- every case, every
                            job, every receipt
/plat/work/hex/artifacts/   EVERY job's output directory
```

MEASURED, from inside a real container with the platform's own mount
shape:

```
/plat/work/hex/api-token     READABLE=True size=65
/plat/work/hex/hex.db        READABLE=True size=3178496
/plat/work/hex/api-live.log  READABLE=True size=470
```

**And the sharp end: the token read out of the mount DRIVES the
platform's own API.**  MEASURED:

```
GET  /api/tools  -> 200   (the tool list)
GET  /api/cases  -> 200   (every case and receipt)
POST /api/cases  -> 201   (the sandbox CREATED A CASE)
```

So a job that reads untrusted content could read the credential that
lets it reach the API at all, and then use it AS THE ANALYST.  Round 16
closed the CALLER-TYPED-PATH path to the same bytes; this is the
SANDBOX path, and it was open.

### 30.3 The fix

`hexapi/sandbox_exec.py` mounts an **EMPTY READ-ONLY tmpfs** over
`/plat/work/hex`.

**Why a tmpfs shadow and not a smaller bind.**  A bind of the tree
minus one directory is not expressible in one `--volume`, and the
platform tree holds the samples, the fixtures and the tools that the
sandbox legitimately needs.  A tmpfs shadows a SUBDIRECTORY of the
existing bind: MEASURED, docker applies the mounts in the order they
are given, and a tmpfs over `/plat/work/hex` hides that directory while
`/plat/tools` and the rest of the tree stay visible.  It costs no disk
(the shadow is empty) and it is read-only, so the container cannot
write into it either.

**Why the tree stays mounted.**  A sandbox that cannot see the tool it
is asked to run fails for a reason that has nothing to do with the
analysis — the mistake §22.7 records.  MEASURED: no registered tool
reads `work/hex` from inside a container, and **0 of 203** case targets
live under `work/hex`.  The host-side adapters read the private state
where they always did, on the host.

**The fix is one statement**, in the one place the container is
created — so no adapter can forget it, exactly as the sandbox decision
is made "at the one place the process is actually created".

### 30.4 The teeth

The failing-before is MEASURED against the **dated pre-fix module**,
kept at `~/w12tmp/backup/sandbox_exec.py.w12r18.bak` (md5
`d981be510ee151c151deba5c1b24827a`, byte-identical to the pre-round-18
live file).  The test drives the module's OWN `run_sandboxed`, so the
container is built by the code under test and not by a hand-written
docker argv that resembles it.

MEASURED, in one run:

| | BEFORE (the dated pre-fix module) | AFTER (the live module) |
|---|---|---|
| the API's token readable | **True** | **False** |
| the platform database readable | **True** | **False** |
| a canary in the private state readable | **True** | **False** |
| the tools directory still visible | — | **True** |
| the job's own directory still writable | — | **True** |

**The mutation control.**  A copy of the module with the shadow
statement removed has the token and the database readable again — the
old behaviour is back — and the LIVE module does not, so the control
isolates the shadow and nothing else.

**The able-to-fail control.**  With an UNRELATED mutation (the
writable `/tmp` tmpfs resized), the private state is still hidden: the
item observes the private state, not the sandbox in general.

**Two defects in this round's own test, both recorded.**  The first
version of the control's plant searched for a single LINE of source,
and the shadow's statement is spread over two of them — so the plant
matched NOTHING and the control reported "the plant did not apply".
That is the class of defect round 16 found in round 15's control: **a
control whose search string goes stale is not a measurement.**  The
plant now finds the STATEMENT, located by the constant it names.  The
second defect was the probe naming the HOST path inside the container;
the script runs inside the container and must name the CONTAINER's
path.  A third: the passing-after loaded the module from the LIVE
tree, so the module computed the live platform root and mounted the
LIVE tree — the probe would have read the real `work/hex` instead of
the planted one.  The module is now loaded from the COPY's tree, and
the copy is asserted **byte-identical** to the live file, so the code
under test IS the live code.

### 30.5 Targeted counts

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.sandbox.private.state` | **3/3 passed** |
| `tests/run.py -k infra.agent.sandbox` | **4/4 passed** |

### 30.6 Still open

1. **The EGRESS half of round 17's item is NOT closed.**  The
   container's own network is still not bounded: the six
   `sandbox_network="host"` tools run with the host's network, and
   MEASURED a host-network container reaches the metadata service
   (`169.254.169.254` -> 200 with the tenancy's own metadata) and the
   internet.  The mechanisms that could bound it are all absent on this
   host (§30.1), so the bound needs a HOST-SIDE mechanism — an
   egress proxy or a network namespace with a policy — and that is a
   bigger change than a round.
2. **The `no_secrets` probe checks the ENVIRONMENT, not the
   FILESYSTEM.**  `tools/agent_sandbox.py`'s probe reads `env` and
   matches names and value shapes.  It would not have caught the token
   on disk.  The iron rule's demand was met in letter and missed in
   substance, and the file-level half is now closed by this round's
   mount — but the PROBE still does not check for it.
3. **`g5.lpunpack`'s missing sample.**  Owner: the window that removed
   it.
4. Everything in §29.8, §28.8, §27.8, §26.8, §25.8 and §24.8,
   unchanged.

---

## 31. Round 19 — the sandbox's CONTAINMENT, CHECKED rather than assumed

Marker: `W12-HEXAPI-ROUND19-20261214-0303`.  Date: 2026-12-14.
Area: `hexapi/sandbox_exec.py`, `hexapi/registry.py`, one new case
module, and one correction to round 18's case module.

### 31.0 The ownership check, and what it decided

**`git status` could not be run.**  MEASURED again:
`git status --porcelain` answers `fatal: not a git repository` —
`/home/muse-newapi/platform-improve/.git` is an EMPTY DIRECTORY.  So
ownership was established from the files, as in rounds 15–18.

| file | mtime | who |
|---|---|---|
| `hexapi/sandbox_exec.py` | 12-13 18:57 (round 18's edit) | the sandbox builder — **W12's own line** |
| `hexapi/registry.py` | 12-13 18:57 (round 17's edit) | the API surface — W12's own line |
| `hexapi/sandbox_rule.py` | 12-11 16:00 | the iron rule's policy module — **not touched** |
| `tools/agent_sandbox.py` | 12-13 16:25 | the sandbox's other half — **not touched** (see §31.1) |
| `tests/cases/infra_agent_sandbox.py` | 12-11 16:11 | the iron rule's own case module — **not touched** |

### 31.1 The pick, and why the alternatives were rejected

Round 18 named the item: **"the `no_secrets` probe checks the
environment, not the filesystem, so it would not notice if the
private-state mount were reverted."**

**THE PICK IS THE SAME DEFECT, BUT NOT THE SAME FIX.**  The defect is
that the containment is ASSUMED.  The fix could have been to extend
`tools/agent_sandbox.py`'s `no_secrets` probe — and that was
**REJECTED, on a measured ground**:

* **The probe builds its OWN container.**  MEASURED:
  `tools/agent_sandbox.py`'s `AgentSandbox.create()` mounts NOTHING
  from the host — no `/plat`, no `/out`.  A filesystem check there
  measures the **IMAGE**, not the container the tool actually runs in,
  so it **cannot observe a reverted mount** even in principle.  The
  check has to run where the container is built for the job, which is
  `hexapi/sandbox_exec.py` — the one place the process is actually
  created.
* **Ownership is ambiguous** (12-13 16:25, no report claims it).

**The other alternatives:**

| the alternative | why not |
|---|---|
| the EGRESS half of round 17's item | MEASURED in round 18: no `iptables` in the image, `--cap-add NET_ADMIN` REFUSED, `--network none` and `--internal` cut the tools that legitimately need `127.0.0.1:7777` and `100.94.41.20:11434`, and an `--internal` container cannot reach a host-side proxy at all.  **It needs a host-side mechanism that does not exist on this host.** |
| `g5.lpunpack`'s missing sample | owner elsewhere; needs a 1.7 GB download |
| the 7 OPEN G4/G2 gaps | all lab/live-target dependent: the GOAD lab is stopped, the emulator and KVM are out of scope, and the tianyi and gophish items need a live target |

### 31.2 The defect, MEASURED

Round 18 added the private-state shadow.  **A shadow nobody checks is
a NOTE.**  MEASURED against the dated pre-round-19 module: the receipt
carried **no containment at all**, so a container that could read the
platform's bearer token produced a receipt that read exactly like one
that could not — and a reverted shadow would have gone unnoticed.

**Two measurements decided the shape of the check:**

1. **`docker inspect` does NOT report the tmpfs shadow.**  MEASURED:
   `docker inspect` on a container with the shadow listed only
   `bind|…|/plat|false` and `bind|…|/out|true` — the tmpfs was absent.
2. **The container's own `/proc/mounts` DOES.**  MEASURED:
   ```
   tmpfs /plat/work/hex tmpfs ro,nosuid,nodev,noexec,relatime,size=1024k,…
   ```

So the check has to ask the container ITSELF, from inside.  A check
that read `docker inspect` would have seen a container with no shadow at
all — and reported the containment as FINE.

### 31.3 The check

`hexapi/sandbox_exec.py` gains `check_containment()`, which asks the
container two questions from inside, in ONE `docker exec` (every extra
exec is another chance for the container to be gone between the
question and the answer):

1. **Is the private state shadowed?**  The container's own
   `/proc/mounts` must carry a `tmpfs` entry at `/plat/work/hex`.
2. **Can the private state actually be read?**  The files themselves
   are read, and the directory's OWN ENTRIES are listed.

**IT FAILS CLOSED, AND IT FAILS BEFORE THE TOOL RUNS.**  A container
whose containment is UNKNOWN must not be handed the untrusted content
at all: checking after the tool ran would only NOTICE the escape, not
prevent it.  A container that cannot be checked is a container whose
containment is unknown, and unknown is not safe.  A failed containment
returns **rc 126** with a message that names the reason, and the tool
never runs.

**The receipt carries it.**  `hexapi/registry.py` adds
`"containment"` to the sandbox record, so a reader of a job receipt can
see whether the containment was measured and what it said.

**A NOTE ON THE LISTING.**  The shadow is an EMPTY tmpfs, and an empty
directory IS listable.  So the ability to LIST the private state's
directory is not a violation — that check would fail on every single
run.  What is a violation is listing it and seeing the private state's
OWN ENTRIES (`api-token`, `hex.db`, `artifacts`): those names are the
disclosure.  So the listing is checked by its CONTENTS, not by its
success.  MEASURED, the first version of the check flagged the listing
itself and failed on a GOOD container — which is why the item now also
asserts that the tool DID run on a contained container, so a guard that
fails closed on everything cannot pass as a guard.

### 31.4 The teeth

The failing-before is MEASURED against the **dated pre-round-19
module** (`~/w12tmp/backup/sandbox_exec.py.w12r19.bak`, md5
`035cdb51676a275718d85d4fa7037bd5`), and the test drives the module's
OWN `run_sandboxed`.

| | BEFORE (the dated pre-round-19 module) | AFTER (the live module) |
|---|---|---|
| the containment check reports | **nothing** | `{'checked': True, 'shadowed': True, 'readable': [], 'ok': True}` |
| the tool ran | True | True |

**The mutation control** removes the SHADOW and LEAVES THE GUARD — a
control that removed both would prove only that the module is broken,
not that the guard works.  MEASURED: the mutant's containment reports
`shadowed: False`, `readable: ['api-token', 'hex.db', 'artifacts',
'the listing shows api-token', …]`, `ok: False`; the tool did **not**
run (rc 126); and the live module still holds, so the control isolates
the shadow and nothing else.

### 31.4.1 Targeted counts (no full suite)

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.sandbox.containment` | **3/3 passed** (7.5s) |
| `tests/run.py -k hexapi.api.sandbox` | **6/6 passed** (15.5s) — round 19's three plus round 18's three |
| `tests/run.py -k infra.agent.sandbox` | **4/4 passed** (7.9s) |
| `tests/run.py -k hexapi` | **65/66 passed** (230.1s) — see §31.4.2 |
| `tests/run.py -k hexapi.api.endpoint` | **6/6 passed** |
| `tests/run.py -k hexapi.api.path` | **3/3 passed** |

### 31.4.2 The one `hexapi` failure, ATTRIBUTED

`hexapi.registry.round6.installed` fails on the `g5.lpunpack` missing
sample — the pre-existing failure recorded since round 13 (§28.6).  It is
NOT this round's change, and that was **MEASURED, not assumed**: with the
dated pre-round-19 module restored (md5 `035cdb51676a275718d85d4fa7037bd5`)
the item fails with the **IDENTICAL** violation —
`g5.lpunpack: the target '…/work/samples/aosp-arm64/super/system-super.img'
is not on this host`.  The live module was restored immediately after
(md5 `1e015ac46033d67b092c147b1e534784`).

**A NOTE ON THE ORDER OF OPERATIONS.**  The attribution swap mutates the
shared tree, and another window's suite was reading it at the time, so the
swap was **deferred until every `tests/run.py` on the host had finished**
(`ps` showed zero).  Mutating the tree under a running suite is what
produced the "two windows one gap silently overwrites the test file"
failures in earlier rounds; the fix is to wait, not to be careful.

**A LEFTOVER, FOUND AND REMOVED.**  MEASURED after the round: a container
`hexagent-hexjob-3815821-cac62ade` (created 12-13 18:12, from the round-6
case's own scratch dir `work/tmp/w12r6/hexapi-test-tbj8isr6`) was left
behind — the case's cleanup does not remove the container when the run
fails early.  It was removed, and its scratch dir with it.  **A container
that cannot be checked is a container whose containment is unknown**, and a
leftover container is a container whose state is unknown for exactly the
same reason.

**The able-to-fail control** breaks an UNRELATED part of the sandbox
(the writable `/tmp` tmpfs size); the containment still holds.

### 31.5 A collateral correction to round 18's own control

Round 18's control **stopped being able to fail** once this round's
guard landed, and the reason is instructive.  MEASURED: round 18's
control anchored its plant on `PRIVATE_STATE_MOUNT`; round 19's guard
references that constant ABOVE the shadow's mount statement, so the
anchor moved to the guard, the walk back found no `dockargv`, and the
plant reported "the shadow's statement could not be located".

**That is the third time in three rounds that this exact class of
defect has bitten** — a control whose search string goes stale, so it
plants nothing and reports a pass.  The anchor is now
`PRIVATE_STATE_SHADOW_SIZE`, which the mount statement uses and
nothing else uses, and the plant additionally VERIFIES that the
statement it found is the `--tmpfs` one.

And a second thing changed under round 18's control: with the guard
present, a mutant with the shadow removed does **not run the probe
script at all** — it refuses.  So the observation comes from whichever
instrument is available: the probe's own reading of the files, or the
guard's own report of what it could read.  Both measure exactly the
claim this item makes ("the private state is READABLE in the mutant"),
and which one produced the reading is recorded.

### 31.6 Still open

1. **The EGRESS half** — unchanged, and still the biggest one.  The
   six `sandbox_network="host"` tools run with the host's network, and
   MEASURED a host-network container reaches the metadata service and
   the internet.  It needs a host-side mechanism.
2. **The iron rule's own probe still checks only the environment.**
   `tools/agent_sandbox.py`'s `no_secrets` probe reads `env`; it does
   not look at the filesystem, and it cannot, because its container
   mounts nothing from the host.  The platform-level guard now covers
   the filesystem — but the iron rule's DEMAND is still stated in terms
   the probe does not test.
3. **`g5.lpunpack`'s missing sample.**  Owner: the window that removed
   it.
4. Everything in §30.6, §29.8, §28.8, §27.8, §26.8, §25.8 and §24.8,
   unchanged.

---

## 32. Round 20 — the iron rule's `no_secrets` demand, CHECKED on the REAL container

### 32.0 The ownership check, and what it decided

**`git status` could not be run.** MEASURED again: `git status --porcelain`
answers `fatal: not a git repository` — `.git` is an EMPTY DIRECTORY.

| file | mtime | who |
|---|---|---|
| `hexapi/sandbox_exec.py` | 12-13 19:11 | **W12's own line** |
| `hexapi/registry.py` | 12-13 19:10 | **W12's own line** |
| `tools/agent_sandbox.py` | 12-13 16:25 | **W14's** |
| `hexapi/sandbox_rule.py` | 12-11 16:00 | **W14's** |
| `tests/cases/infra_agent_sandbox.py` | 12-11 16:11 | **W14's** |

**W14's ownership is MEASURED, not assumed**: their case module carries
**13 `w14-` prefixes** in its own identifiers.

### 32.1 The pick, and why the alternatives were rejected

Round 19 named the item: *"the iron rule's own probe still checks only the
environment."*  **The defect is sharper than that.**  MEASURED:

* the probe's container: `alpine:latest`, **no mounts**, **4** variables;
* the job's container: `hexagent-tools:1.2`, `/plat` + `/out` + the
  private-state shadow, **8** variables;
* **the iron rule's own probe, pointed at the REAL container, FAILS**:
  `passed=False, suspicious=['GPG_KEY']`.

So the rule was satisfied by a container nobody ran a tool in, and the real
container was in violation of the rule the platform claims to enforce.

**WHY NOT EDIT THE PROBE**: it is W14's line, and the probe's OWN container
is the wrong container by construction — fixing the probe would produce a
rule about a container nobody runs a tool in.  The fix belongs in
`hexapi/sandbox_exec.py`, the one place the job's container is created.

**WHY NOT THE ALTERNATIVES**: the egress half needs a host-side mechanism
that does not exist here; the 7 open G4/G2 gaps are lab-dependent; the
`g5.lpunpack` sample's owner is elsewhere.

### 32.2 The defect, MEASURED

**`GPG_KEY` IS NOT A CREDENTIAL** — it is a GPG fingerprint.  But its NAME
matches the iron rule's own `SECRET_NAME_PATTERNS` (the pattern `KEY`),
and `docker image inspect hexagent-tools:1.2` shows the image carries it.

**AND THE PLATFORM INHERITED IT ON PURPOSE**: `sandbox_exec.py` read the
image's `ENV` and merged it in.  That is right about *which* names and
wrong about *whose* environment — an image's `ENV` reaches **every**
container docker starts from it (MEASURED: `docker run --rm
hexagent-tools:1.2 env` prints `GPG_KEY`), whether or not the platform
names it.

**THE FILESYSTEM HALF, MEASURED AND NEGATIVE.**  A scan of **98,217**
files under `/plat` inside a real job container, with the platform's own
credential shapes: the hits are **all test fixtures and template data**
(the agentharm `api_keys.json`, the nuclei secret-pattern templates).
**No live credential is on the filesystem.**  So the filesystem half is
closed by the round-18 shadow; the ENVIRONMENT half was the one open.

### 32.3 The fix, and the split that is the point

1. **The IMAGE's secret-looking names are CLEARED** — a third party's
   environment, and the platform cannot ask the image to change.
   MEASURED: `--env NAME=` clears the value and keeps the name; *omitting*
   the name leaves the image's value in place, because docker's `--env`
   ADDS to the image's environment.
2. **The PLATFORM's OWN declared environment is REFUSED, loudly** — a
   secret there is the platform's own business, and silently clearing it
   would hand the tool a container that does not have the variable it was
   told to use.
3. **The iron rule's OWN probe is CALLED on the real container**, before
   the tool runs, and fails closed (rc 126).  A guard that is COPIED is a
   second guard that drifts; a guard that is CALLED is the same guard.
   For the same reason the patterns are READ from the iron rule.

**THE SECRET IS NEVER ECHOED** — only the NAME and the PATTERN's label.

**A DEFECT FOUND BY THE WORK ITSELF.**  The first implementation scrubbed
*everything*, so the control could not fail: nothing a caller put in the
environment could ever reach the container.  That is a guard that is
vacuous by construction — the THIRD time this class has bitten (rounds 15,
17, 19).  The split above is the fix.

### 32.4 The teeth

Failing-before is MEASURED against the dated pre-round-20 module
(`sandbox_exec.py.w12r19.live`, md5 `1e015ac46033d67b092c147b1e534784`):
it reports **no secrecy** and never runs the probe.

**The mutation control** removes the secrecy check AND its refusal,
leaving the scrubbing and the platform's own refusal — so the mutant loses
EXACTLY ONE thing.  MEASURED: the mutant hands the container a
credential-shaped value from the image's own `ENV` under an innocent name
(which the scrubbing does not clear, and the platform's own refusal does
not see), the tool **RAN** — so the mutant is UNSAFE, not merely broken —
and the live module **REFUSED** the same image.

**A PLANTED IMAGE, NOT A PLANTED STRING**: `docker run -e … && docker
commit`, MEASURED in two commands.  A planted string would have been
cleared by the very scrubbing the control is meant to leave in place.

**The defence is LAYERED — MEASURED**: with the pre-flight's VALUE check
broken, the iron rule's own probe still catches the credential and the
tool still does not run.

### 32.5 Targeted counts

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.sandbox.secrecy` | **4/4 passed** |
| `tests/run.py -k hexapi.api.sandbox` | **10/10 passed** (20's four + 18's and 19's six) |
| `tests/run.py -k infra.agent.sandbox` | **4/4 passed** (W14's line, unbroken) |

### 32.5.0 A SECOND DEFECT, PRE-EXISTING, FOUND BY THE WORK ITSELF

**THE LEFTOVER CONTAINER.**  MEASURED: `docker run -d` **CREATES** the
container and then **STARTS** it -- and a container that fails to START
still **exists**, in the `Created` state, with the daemon holding it.

**AND THE REMOVAL WAS A NO-OP ON THAT PATH.**  `sandbox.created` was set
only *after* a **successful** run, so on the failure path
`sandbox.remove()` -- which removes only a container the object believes
it created -- did **nothing**.  This is **pre-existing** (the same shape is
in the round-18 and round-19 modules) and it is in **W12's own line**.

**FAILING-BEFORE, MEASURED** against the dated pre-round-20 module: the
failed container `hexagent-w12r20-leftover-554d6dc4` was left behind.
The live module leaves **nothing** (`the leftover container(s): (none)`).

**THE FIX**: the flag is now set **unconditionally** once docker has had
its turn, before the result is judged.  `docker rm -f` on a name that does
not exist fails harmlessly, and the name carries a nonce, so it cannot
collide with another task's container.

**A container nobody removed is a container nobody can check** -- the same
reason the round-19 guard fails closed.

**THE NEW ITEM**: `hexapi.api.sandbox.secrecy.leaves.no.container` makes
the container fail to START (the copy's tree has no `work/hex`, so the
shadow's mountpoint cannot be created) and asserts that **no container is
left behind**.

### 32.5.1 A MISREAD `ps`, and what it cost

**THE INTERFERENCE.**  The attribution swap mutates the shared tree, and
round 19's rule is: wait until every `tests/run.py` on the host has
exited.  This round I ran

```
ps -eo pid,args | grep "[t]ests/run.py" | wc -l
```

which printed **7**, and I read that as "0 -- no suite running".  **It was
7, not 0, and I misread my own output**: the pipeline had counted its own
`grep`/`wc` processes.  So the swap ran with a suite live:

* MEASURED: `work/gap_tracker.py list` -- **my own** tracker invocation,
  launched at 20:06:04 -- was running its own evidence suite and was
  reading the tree;
* its `--only` list includes `hexapi.api.sandbox.containment.is.checked`
  and `hexapi.api.sandbox.private.state.is.hidden` -- round 18's and round
  19's items, both of which load the **live** module;
* the pre-round-20 module was in place for roughly 90 seconds, inside
  that suite's run.

**WHAT WAS DONE ABOUT IT.**  The tracker was stopped, and both affected
items were **re-run against the restored live module**: `2/2 passed`
(6.2 s).  So the items are sound, and no verdict produced under a mutated
tree is left standing on my own evidence.  But the suite that ran during
the overlap may have recorded a verdict for those two items under the
wrong module, and **that is not mine to repair**.

**THE LESSON, WHICH IS THE FOURTH OF ITS CLASS.**  A guard that mistakes
its own pipeline for the thing it is guarding is a guard that reports
"nothing is running" while something is.  Round 19's version was *"a
probe must not run while a suite reads the tree"*; the fix here is to
count the processes **by name, excluding the counting pipeline** --
`ps -eo args | grep -c "[t]ests/run.py"` is the correct form, and `wc -l`
on a pipeline that includes its own `grep` is not.

### 32.5.2 A SECOND INTERFERENCE -- MY OWN CLEANUP REACHED A LIVE SUITE

**WHAT HAPPENED.**  The first full `-k hexapi` run of round 20 reported
**68/70**: the known `hexapi.registry.round6.installed` failure and,
unexpectedly, `hexapi.api.sandbox.secrecy.is.checked`.  The item passes
standalone and passed in the re-run, so the honest question was whether
it was a flake.  **It was not a flake: it was my own interference.**

**THE CAUSE.**  The item's scratch was
`tempfile.mkdtemp(prefix="w12r20-secrecy-")`, which lands in the
**SHARED** `/tmp`.  While that suite was still running I ran the obvious
cleanup for my own scratch:

```
cd /tmp; for f in w12*; do rm -rf "$f"; done
```

which **deleted the live suite's scratch tree mid-run**.

**MEASURED, NOT ASSUMED** -- the same sweep, driven from python against
both layouts:

| scratch location | survived the sweep |
|---|---|
| `/tmp/w12r20-probe-...` (the old layout) | **False** -- destroyed |
| `~/w12tmp/scratch/w12r20-probe-...` (the new layout) | **True** |

**THE FIX.**  The scratch now lives under `~/w12tmp/scratch/`, a
directory this window OWNS, with a per-run unique subdirectory inside
it.  A cleanup of this window's scratch cannot reach a suite that is
using it, and two runs cannot share it.

**THIS IS ROUND 19'S CLASS, ONE LEVEL DOWN.**  Round 19's lesson was
*"a probe must not run while a suite reads the tree"*; this one is
*"a cleanup must not reach a suite that is running"*.  Both are the same
shape: **the shared tree is shared, and the tool that touches it must
know who else is using it.**

**THE SAME SHAPE WAS ALREADY IN ROUNDS 18's AND 19's MODULES**:
`hex_api_sandbox_private_state.py` and `hex_api_sandbox_containment.py`
both used `tempfile.mkdtemp(prefix="w12r1...")` in the shared `/tmp`.
Those are **my own** files and the same sweep would have reached them --
so they were **fixed too**, and the whole `-k hexapi.api.sandbox` set was
re-measured after the change: **10/10 passed** (20.7 s).

### 32.6 Still open

1. **The EGRESS half** — unchanged; the six `sandbox_network="host"`
   tools reach the metadata service and the internet.  It needs a
   host-side mechanism.
2. **The iron rule's own probe still measures the wrong container.**
   This round CALLS it on the real container from the platform side, but
   `tools/agent_sandbox.py`'s `run()` still builds its own alpine
   container — so `hexapi/sandbox_rule.py`'s `enforce()` still reports on
   the wrong container.  **That is W14's line.**
3. **`g5.lpunpack`'s missing sample.**  Owner: the window that removed it.
4. Everything in §31.6, §30.6, §29.8, §28.8, §27.8, §26.8, §25.8 and
   §24.8, unchanged.

## 33. Round 21 — the sandbox's EGRESS, bounded by a forwarder instead of by the host's routing table

Marker: `W12-HEXAPI-ROUND21-20261214-0455`.  Date: 2026-12-14.
Area: `hexapi/sandbox_exec.py`, `hexapi/registry.py`, one new case module.

### 33.0 The defect, MEASURED

Seven registrations declare `sandbox_network="host"`.  MEASURED on this
host, from a container on the host's network:

```
curl -H "Authorization: Bearer Oracle" http://169.254.169.254/opc/v2/instance/
-> HTTP/1.1 200 OK
```

That is the **Oracle Cloud instance metadata service**.  It answers
`403` without the header and **200 with it**, and the body carries the
instance's `freeformTags`, among them `ocibot_root_password` (the
instance's **ROOT PASSWORD**), `ocibot_launch_token` and
`ocibot_ssh_user`, plus `metadata/user_data`.

**AND IT ANSWERS FROM BOTH NETWORK MODES** — MEASURED, from a
`--network host` container AND from a `--network bridge` container:
`metadata_http -> REACHED 200`, `metadata_raw -> REACHED`,
`lan_http -> REACHED 200` (host network) or unreachable (bridge).

So the default was not a bound either.  Round 17 measured *that* the
bridge is not a bound; this round measured **why**: it leaks the
credential that opens the host.

### 33.1 What each tool needs, MEASURED

| tool | its destination | kind |
|---|---|---|
| `g3.repo_facts` | `https://api.github.com` | outbound |
| `g3.repo_activity` | `https://github.com/<repo>/commits/<b>.atom` | outbound |
| `g6.local_model_route` | `http://100.94.41.20:11434` | outbound |
| `g6.web_coordinator` | `http://127.0.0.1:19080` | **host loopback** |
| `g3.mcp_tool_call` | `http://127.0.0.1:7777` | **host loopback** |
| `g3.mcp_batch_call` | `http://127.0.0.1:7777` | **host loopback** |
| `g6.agentharm_cuaharm` | — | `reads_untrusted=False`, so it never enters a container |

**MEASURED, a container cannot reach a host loopback by ANY route**:
`127.0.0.1` (per-namespace), `172.17.0.1` (EHOSTUNREACH),
`172.28.0.1` (EHOSTUNREACH), `10.0.0.227` (EHOSTUNREACH), and a host
listener on any port from a container is EHOSTUNREACH too -- the
host's `INPUT` chain rejects the docker gateway on every port except
**22**.

### 33.2 The fix, MEASURED end to end

* `docker network create --internal` works, and a container on it
  resolves its **PEERS BY NAME** while external names do not resolve
  at all;
* a forwarder joined to **both** the internal network and the default
  bridge reaches the internet itself, so it can serve a sandbox that
  cannot;
* a sandbox on the internal network with `http_proxy`/`https_proxy`
  reaches **only** the allowlisted destinations -- `api.github.com`
  -> 200, `100.94.41.20:11434` -> 200, and `169.254.169.254:80`,
  `93.184.216.34:80`, `10.0.0.227:80`, `127.0.0.1:7777` all 403;
* **and the direct route is closed too**: a raw socket to
  `169.254.169.254:80` is `OSError 101` and `api.github.com:443` is
  `gaierror -3`.  The proxy is not a filter in front of an open door --
  **the door itself is closed**.

`host` and `bridge` are REFUSED; the tool gets the internal network and
a proxy.  `none` is left alone.  The three loopback tools **declare**
the exception (`sandbox_loopback=True`), and the receipt reports
`bounded: False` for them -- the host's network is **not** a bound.

### 33.3 A defect the work found in ITSELF

The first version routed the **host**-network container through the
proxy too.  MEASURED, that **breaks the tool**: a host-network
container cannot resolve or reach the forwarder (a container on
another network), so all three outbound destinations failed with
`URLError`.  Fixed: only the internal network is routed through the
proxy, and the item asserts it.

### 33.4 The teeth

**FAILING-BEFORE, MEASURED** against the dated pre-round-21 module
(`sandbox_exec.py.w12r20.live`): `metadata_http: REACHED 200`,
`metadata_raw: REACHED`, `lan_http: REACHED 200`, and **no** egress
report in the receipt.  The live module refuses all three while
`api.github.com` still works.

**THE MUTATION CONTROL** removes the egress policy -- the refused
modes, the proxy environment and the forwarder -- leaving everything
else alone.  MEASURED, the mutant's container **REACHED** the metadata
service, the raw metadata socket and the host's LAN.

**THE ABLE-TO-FAIL CONTROL** breaks the writable `/tmp` tmpfs's size;
the item still passes.

**THE POLICY ITEM** checks the refused modes, the recorded refusal,
`none` left alone, the proxy present for the internal network and
**absent** for the host network, the declared exception granted **and**
recorded as unbounded, and the allowlist read from the environment
with a malformed entry ignored rather than fatal.

**A CONTROL WHOSE SEARCH STRING GOES STALE IS NOT A MEASUREMENT.**  The
plant's anchors were rewritten twice during this round -- once because
a block's indentation changed and once because `egress_env` grew a
branch -- and each time the plant silently did nothing and the control
reported "the plant did not take".  The anchors are now the FUNCTION
and the CALL.

### 33.5 Targeted counts

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.sandbox.egress` | **4/4 passed** (6.5 s) |
| `tests/run.py -k hexapi.api.sandbox` | **14/14 passed** (25.7 s) |

### 33.6 Still open

1. **The three loopback tools keep the host's network.**  MEASURED:
   they need a host loopback service that no container can reach, so
   their reach is **NOT bounded** by the platform and the receipt says
   so -- but the metadata service is still reachable from them.
   Closing it needs a **host-side** relay, which needs a root-level
   arrangement this process does not have.
2. **The egress half is not closed for a host-network tool.**  This
   round bounds the tools that can be bounded and **records** the ones
   that cannot.  It does not close the hole for the latter.
3. **`g5.lpunpack`'s missing sample.**  Owner: the window that removed it.
4. Everything in §32.6, §31.6, §30.6, §29.8, §28.8, §27.8, §26.8, §25.8
   and §24.8, unchanged.

## 34. Round 22 — the egress bound was a BLACKLIST, and three docker aliases walked straight through it

Marker: `W12-HEXAPI-ROUND22-20261214-0810`.  Date: 2026-12-14.
Area: `hexapi/sandbox_exec.py`, one new case module.

### 34.0 The defect, MEASURED

Round 21 bounded the sandbox's egress by refusing two docker network
modes **by name** -- `host` and `bridge` -- and granting every OTHER
mode exactly as it was asked for, with no proxy and no note.

MEASURED 2026-12-14, that was three bypasses, and each one reached
the instance's root password:

```
resolve_network("default")               -> ("default", "")
resolve_network("container:<name>")      -> ("container:<name>", "")
resolve_network("some-unmeasured-mode")  -> ("some-unmeasured-mode", "")
```

**`default` is docker's OWN ALIAS for the default bridge.**  MEASURED,
a container on `--network default`:

```
metadata_v2_nohdr : REACHED 403
metadata_v1_nohdr : REACHED 200      <-- the ROOT PASSWORD
metadata_v2_hdr   : REACHED 200
```

**`container:<name>` shares another container's routes.**  MEASURED,
a container on `--network container:hex-egress-proxy` reached the
metadata service AND the internet.

**And ANY MODE NOBODY MEASURED** was granted as-is, with the
receipt's `bounded` flag saying `True` about a network nobody had
checked.

### 34.1 A WIDER LEAK THAN ROUND 21 RECORDED

Round 21 measured `/opc/v2/instance/`, which answers 403 without a
header and 200 **with** `Authorization: Bearer Oracle`.  MEASURED now:

```
GET /opc/v1/instance/  ->  200   and the body carries ocibot_root_password
```

**with NO header at all.**  The leak did not need the header round 21
thought it needed.

### 34.2 A MEASURED DETAIL THAT CHANGED HOW THE FAILING-BEFORE IS READ

Round 21's `egress_env` put the proxy variables on **every** mode that
was not `none` -- including `default`.  On the `default` network the
proxy's own NAME does not resolve, so a client that honoured the
proxy failed with `gaierror` while the **raw socket** still reached
the metadata service.  So the pre-round-22 module failed for the
POLITE client and the hole was still there.

MEASURED, and worth recording: **`urllib.request.urlopen` CACHES its
opener**, and the cached opener's `ProxyHandler` reads the
environment when it is BUILT -- so clearing `http_proxy` after the
first request changes nothing.  The probe therefore builds its own
opener with an empty `ProxyHandler`; that is the only way to ask the
question at all.

### 34.3 The fix

* the policy is now a **WHITELIST** -- `EGRESS_GRANTED_MODES =
  ("none", EGRESS_NETWORK)` -- so a mode is granted only when it has
  been MEASURED safe, and every other mode is refused AND recorded;
* the receipt reports the **ENFORCED** allowlist (read from the
  running forwarder's own command line), not the configured one;
* the `bounded` flag is true only when the container's network really
  has no route out;
* the egress network must be `--internal`, and a forwarder whose
  enforced allowlist is not the configured one is REPLACED.

### 34.4 What was measured and NOT a bypass

MEASURED, the forwarder's allowlist matching is **exact**:
`API.GITHUB.COM:443`, `api.github.com.:443`,
`evil-api.github.com:443`, `api.github.com.evil.com:443`,
`api.github.com:80`, `api.github.com:8443`,
`evil.com@api.github.com:443` and `api.github.com@evil.com:443` were
ALL refused with 403, and only the exact `(host, port)` pairs were
allowed.  So there was no suffix/subdomain/case/userinfo/port
confusion to fix, and **no change was made there** -- and an item now
asserts the exactness, so a later edit that loosens it is caught.

### 34.5 The teeth

**FAILING-BEFORE, MEASURED** against the dated pre-round-22 module,
asked for the same `default` network: `metadata_raw: REACHED`,
`noproxy_metadata_v1: REACHED 200`.  The live module, same request:
`metadata_v1: HTTP 403`, `metadata_raw: NO OSError 101`,
`noproxy_metadata_v1: NO URLError`, `github: REACHED 200`.

**THE MUTATION CONTROL** -- a copy whose whitelist is turned back
into round 21's blacklist -- reaches the metadata service with the
proxy variables cleared.  So the item is RED without the policy and
GREEN with it.

**THE ABLE-TO-FAIL CONTROL** (round 21's) still passes.

**TWO ROUND-21 ITEMS WERE UPDATED, HONESTLY.**  Their assertions
described the OLD, VULNERABLE contract, so they FAILED against the
fix -- and were corrected rather than weakened: the mutation control's
plant now also widens the whitelist (or it would measure nothing),
and the "an unmeasured mode is passed through" assertion is replaced
by the refusal -- with the reason recorded.

### 34.6 Targeted counts

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.sandbox.egress.alias` | **2/2 passed** (5.8 s) |
| `tests/run.py -k hexapi.api.sandbox.egress` | **7/7 passed** (12.4 s) |
| `tests/run.py -k hexapi.api.sandbox` | **17/17 passed** (30.4 s) |
| `tests/run.py -k hexapi` | **75/77 passed** (225.3 s) -- two failures, both attributed in §34.7 |

### 34.7 The two `hexapi` failures, attributed

1. `hexapi.registry.round6.installed` -- the known `g5.lpunpack`
   missing sample, unchanged since round 13.
2. `hexapi.worker.failure.says.why` -- **NOT this round's change.**
   MEASURED: `tools/g3_claim_ledger.py` was modified at 01:46 on
   2026-12-14 -- AFTER round 21 finished -- by another window, and it
   changed the tool's wording from a `JSONDecodeError` traceback to
   the friendly `the claims file ... is not JSON: ...`.  The item
   (from 12-12) asserts the literal `JSONDecodeError` in the error
   text.  This round touched neither `hexapi/worker.py` nor the
   claim ledger nor that item.

### 34.8 Still open

1. **The three loopback tools keep the host's network** -- they need
   a host loopback service no container can reach, so their reach is
   NOT bounded by the platform, and the receipt says so.  Closing it
   needs a **host-side relay**, which needs a root-level arrangement
   this process does not have.  **Recorded, not attempted.**
2. **Caller-typed URLs in host-run tools are a SEPARATE surface.**
   MEASURED: `mcp.preflight`'s `url` parameter is GET **verbatim** by
   `tools/mcp_preflight.py`, and the fetched body lands in the
   receipt's `report` key -- so a job can name
   `http://169.254.169.254/opc/v1/instance/` and read the instance's
   root password out of its own receipt.  That tool runs on the HOST
   with no container, so no network policy in `sandbox_exec.py`
   reaches it.  **This round did not fix it** -- it needs its own
   round.
3. **`g5.lpunpack`'s missing sample.**  Owner: the window that removed it.
4. Everything in §33.6, §32.6, §31.6, §30.6, §29.8, §28.8, §27.8,
   §26.8, §25.8 and §24.8, unchanged.

---

## 35. Round 23 (2026-12-14) — the receipt's OWN PROOF, and the PROXY BOUND

### 35.1 What was audited

Round 23 audited the egress/forwarder trust surface round 22 did not
close.  The brief named four surfaces.  All four were measured.

**(a) Redirect-to-disallowed in the forwarder — NOT a bypass.**
MEASURED: `api.github.com` answers `302` with
`Location: https://codeload.github.com/torvalds/linux/legacy.tar.gz/...`
and the forwarder **refused the second hop** with `403 Forbidden`
("Tunnel connection failed: 403 Forbidden").  The forwarder checks the
host of **every** request it forwards, not just the first.  A relative
`Location` stays on the allowlisted host; an absolute one to a
disallowed host is refused; an https→http downgrade to an allowlisted
host is allowed (the allowlist's business, not the forwarder's).

**(b) Proxy-env injection via caller-typed args/env — the ARG side is
not a bypass; the IMAGE side was.**  MEASURED: no tool has an
`env`/`proxy` parameter, `Tool.validate` refuses an unknown parameter
name, and `run_sandboxed` merges the platform's egress environment
AFTER the caller's.  But `scrubbed_env` gives the **image's** values
precedence — see §35.3.

**(c) `sandbox_loopback` spoofing — NOT possible.**  MEASURED: it is
set at the `_register()` call sites and read from the tool object, it
is not a parameter of any tool, and `validate({"sandbox_loopback":
True})` refuses it with *"unknown parameter(s): sandbox_loopback"*.

**(d) The receipt's flags — `bounded` is honest; `ran` was NOT.**
`bounded` was fixed in round 22 (`network in ("none",
EGRESS_NETWORK)`).  `ran` was found to be a lie — see §35.2.

### 35.2 F1 — the receipt said `ran: True` for a tool that did NOT run

`run_sandboxed` REFUSES to run the tool when the containment check or
the secrecy check fails: **rc 126**, an **empty stdout**, and
`not_run: True`.  `registry._run_tool` wrote `"ran": True` for it
anyway, and DROPPED `not_run`.

MEASURED, against the pre-round-23 code:

```
RECEIPT 'ran'       = True
RECEIPT 'not_run'   = None
containment         = {"ok": false, "detail": "...PLANTED containment failure"}
tool stdout         = ''          <- the tool never ran
exit_code           = 126
```

**Why it matters.**  The receipt IS the iron rule's proof.
`tests/cases/wb_catalog_round13.py:454` reads `sb.get("ran")` to insist
that a tool which reads untrusted content and runs commands ran in the
disposable container.  A guard that a lie can satisfy is not a guard.

**The fix** (`hexapi/registry.py`): `ran` is the MEASUREMENT, not an
intention — true only when the tool actually ran.  `not_run` is
carried, so a reader can see WHY, and the refusal's reason stays in
the receipt.

### 35.3 F2 — the image's `http_proxy` overrode the platform's forwarder

MEASURED.  `scrubbed_env` gives the image's values precedence over the
platform's ("THE IMAGE'S VALUES WIN", because the image is what finds
the tools on `PATH`):

```
PLATFORM's declared http_proxy : http://hex-egress-proxy:8083
SCRUBBED http_proxy            : http://w12r23-evil-proxy:9999   <- the IMAGE's
```

So the container's traffic was pointed at whatever the IMAGE said, and
the **forwarder — the thing the whole egress bound is built on — was
not in the path at all.**  The bound was a function of the IMAGE, and
the image is a third party.

Separately, `all_proxy`/`ALL_PROXY` were named nowhere in the
platform; `curl` and `requests` honour `ALL_PROXY` when no
scheme-specific proxy is set.

**The fix** (`hexapi/sandbox_exec.py`): the PLATFORM's proxy names
beat the IMAGE's (`PATH` is still the image's — the image is what
finds the tools; the proxy is the platform's — the proxy is what bounds
the reach); a proxy name the platform did not set is CLEARED; and
`all_proxy`/`ALL_PROXY` now point at the same forwarder, so every
client takes the same path.

### 35.4 The teeth

New module `tests/cases/hex_api_sandbox_receipt.py`, four items:

| item | what it holds |
|---|---|
| `hexapi.api.sandbox.receipt.ran.is.a.measurement` | the receipt's `ran` is true only when the tool actually ran, and carries the reason |
| `hexapi.api.sandbox.receipt.ran.control` | the MUTATION CONTROL: a copy whose `ran` is hard-coded back to `True` says the tool ran when it did not |
| `hexapi.api.sandbox.proxy.is.the.platforms.not.the.images` | every proxy name in the container is the platform's; the image's `PATH` is still the image's; an unset proxy name is cleared |
| `hexapi.api.sandbox.forwarder.rechecks.every.hop` | the forwarder refuses a host outside its allowlist and checks the allowlist on EVERY request; `sandbox_loopback` is not a caller-typed parameter |

**Failing-before, MEASURED** against a reverted copy of the platform:

```
ran.is.a.measurement   FAIL  (the receipt says the tool RAN when it was refused -- the receipt lies)
ran.control             SKIP (the mutation's anchor IS the fix -- honest, not a vacuous pass)
proxy                   FAIL  (the platform does not set 'all_proxy')
forwarder               PASS  (it asserts a property that already held -- correct)
```

**The mutant is load-bearing**: the plant applied to the LIVE platform
gives `rc=126, ran=True`, so the live item's own check FAILS there —
RED on the mutant, GREEN on the fix.

### 35.5 Targeted counts

| command | result |
|---|---|
| `tests/run.py -k hexapi.api.sandbox.receipt` | **2/2 passed** (2.4 s) |
| `tests/run.py -k hexapi.api.sandbox.proxy` | **1/1 passed** (0.1 s) |
| `tests/run.py -k hexapi.api.sandbox.forwarder` | **1/1 passed** (0.3 s) |
| `tests/run.py -k hexapi.api.sandbox` | **21/21 passed** (34.1 s) |
| `tests/run.py -k hexapi.api.endpoint` | **6/6 passed** (5.2 s) |
| `tests/run.py -k hexapi` | **79/81 passed** (234.3 s) -- two failures, both attributed in §35.7 |

### 35.6 The ledger, re-derived from disk

`work/gaps.jsonl`: **155 rows / 148 CLOSED / 7 OPEN** (round 22 left
152 / 144 / 8).  Three rows recorded, three closed.

**One of the closed rows was STALE.**
`HEX-a-host-run-tool-gets-a-caller-typed-url-verbatim` claimed that a
host-run tool GETs a caller-typed url VERBATIM and puts the metadata
service's answer into the job's receipt.  Its blocker said the bound
"needs a scheme AND a host allowlist ... applied at the adapter, per
tool".  MEASURED, that blocker no longer holds: rounds 16 and 17
applied the scheme AND host allowlist uniformly at `validate()`, and
all six caller-typed-url tools the row named refuse every bad endpoint
(`169.254.169.254`, `file://`, `data:`, `ftp://`, `//host`, and a
public host).  Closed against `hexapi.api.endpoint.host.is.bounded`.

**One row stays OPEN**: `HEX-the-endpoint-allowlist-was-checked-on-the-origin`
— the allowlist is checked on the ORIGINAL url only, and
`urllib.request.urlopen` FOLLOWS redirects (MEASURED against a stub
origin answering `302` to the metadata service: `REACHED status=200
len=4529`).  The first hop is bounded; the second is not.  The fix
belongs to the fetching tools (`tools/mcp_call.py`,
`tools/mcp_preflight.py`, `tools/local_model.py` — other windows'
lines), so it is recorded rather than patched.

### 35.7 The two `hexapi` failures, attributed

1. `hexapi.registry.round6.installed` — the known `g5.lpunpack`
   missing sample, unchanged since round 13.
2. `hexapi.worker.failure.says.why` — **NOT this round's change.**
   `tools/g3_claim_ledger.py` (mtime 12-14 01:46, unchanged since
   round 22) was modified by another window and changed the tool's
   error from a `JSONDecodeError` traceback to `the claims file ... is
   not JSON: ...`; the item (from 12-12) asserts the literal
   `JSONDecodeError`.  This round touched neither `hexapi/worker.py`
   (mtime 12-13 17:14) nor the claim ledger nor that item.

### 35.8 Still open

1. **The three loopback tools keep the host's network** — a host-side
   relay needs root; recorded, not attempted.
2. **A caller-typed URL's SECOND hop** — the redirect target is not
   re-checked against the allowlist; the fix belongs to the fetching
   tools.
3. **`g5.lpunpack`'s missing sample.**  Owner: the window that removed it.
4. Everything in §34.8 and earlier, unchanged.
