# Hex workbench API — contract

The API on 140 (`platform-api.py`, port 8899) is the **authority** for the
Hex workbench's durable state. The browser is a client of this API and a
cache of its state — not the other way round.

This document is the contract a workbench client codes against. It exists
because the failure mode this design is built to prevent is a UI that
*looks* like it dispatched work that was never dispatched.

---

## 1. The three claims, and what proves each

| Claim | Proved by |
|---|---|
| "The analysis ran." | a job in a terminal state, with a result and artifact hashes |
| "The work was accepted." | a durable job id and the `queued` state |
| "It was accepted." | the API returned a job id — not a filename |

A **filename** is a queue receipt. It proves a file was written and
nothing else. `POST /api/task` still returns one, but now labels it
(`"receipt": "queue-receipt"`, `"dispatched": false`) and points at the
job API for anything that needs tracking.

## 2. Job states

```
queued ──► running ──► succeeded
   │           │
   │           └──────► failed
   └──────────────────► cancelled
```

* `queued` — a durable row exists. The API has **accepted** the request.
* `running` — a worker has **claimed** it.
* `succeeded` / `failed` / `cancelled` — terminal. Only these are
  "complete", and `succeeded` additionally carries a result.

A timeout is a `failed`, never a `succeeded`. A tool that exits non-zero
is a `failed`, never a partial success.

## 3. Submitting a job

```http
POST /api/jobs
Content-Type: application/json

{
  "request_id": "analyst-2026-12-10-001",   // REQUIRED, idempotency key
  "case_id":     "live-pe-case-d8d7d7c3",    // REQUIRED
  "tool_id":     "g1.pe_info",               // REQUIRED, must be registered
  "params":      {},                         // validated against the tool schema
  "authorization": "",                        // scope string, if the tool needs one
  "actor":       "analyst"
}
```

**`request_id` is the idempotency key.** Submitting the same one twice
returns the *same* job id with `"created": false` and
`"idempotent_replay": true`. It does **not** launch a second job.

```json
{ "ok": true,
  "job": { "id": "job-e44a184af78c8869", "state": "queued", ... },
  "created": true,
  "idempotent_replay": false }
```

A duplicate submit returns **HTTP 200** (not 201) with `created: false`.
A first submit returns **HTTP 201**.

### Rejections

A rejected request queues **nothing**. There is no job row, so nothing
can later be claimed.

| HTTP | When |
|---|---|
| 400 | `request_id` missing/malformed, unknown `tool_id`, unknown/mistyped parameter, target kind not accepted by the tool, missing authorization scope |
| 404 | `case_id` does not exist |
| 413 | body over 8 MB |

On a 400 the body carries `detail.queued: false` — a client can assert on
that rather than on the absence of a job.

### Finding a job by its idempotency key

```http
GET /api/jobs/by-request/<request_id>
```

Use this **before offering a retry**. On a submit timeout the API may have
accepted the request and lost the response; the correct UI message is
*"Dispatch status unknown — check job list before retrying"*, and this
route is how you check.

## 4. Reading a job

```http
GET /api/jobs/<job_id>
GET /api/jobs?case_id=<id>&state=<state>&limit=100&offset=0
```

A job carries `state`, `params`, `authorization`, `result`, `error`,
`artifacts`, `worker_id`, and the four timestamps (`created_at`,
`claimed_at`, `started_at`, `finished_at`).

`artifacts` is a list of `{kind, path, size, sha256}`. The path is
relative to the artifacts root; the SHA-256 is of the bytes on disk.

## 5. The tool registry

```http
GET /api/tools
```

Each tool declares a stable id, its gate, the target kinds it accepts,
its parameter schema, its timeout, the authorization scope it requires,
and whether it produces artifacts.

**A GitHub link is not a runnable tool.** The catalogue is not in this
registry; only tools with a real adapter and a real receipt are.
Adding a catalogue entry to the registry would make a link look runnable,
which is the thing this design refuses to do.

**The catalogue size, measured.** The machine-readable catalogue on this
host is `work/rea_tool_catalogue.json`: **265 distinct tool names**,
extracted from 71 of REA's `TOOL_CONTRACT_GROUPS` contract files by
`work/count_rea_tools.py` (which prints `DISTINCT TOOL NAMES: 265`).
Re-running that generator is byte-identical, so the number is derived,
not remembered. Every one of the 265 names has been swept against
`POST /api/jobs` and every one is rejected with HTTP 400
`unknown tool_id` — nothing in the catalogue can be executed.

The figure **189** that appears in older platform briefs
(`full-featured-platform-brief-2026-12-03.md`, `intel-2026-12-02.md`)
describes a different inventory — the platform's own v11/v12 tool count,
which is not present on this host in any machine-readable form (a scan of
every JSON under the tree for a 180–200-entry array found none). Do not
use it to describe the catalogue above.

### The shell boundary

There is no path from a browser-supplied string into a command line:

* the API validates parameters against the tool's schema **before**
  anything is queued;
* the adapter builds a **fixed argv** from the validated parameters only;
* the subprocess call is `shell=False`, always;
* the adapter runs in a **separate process** so a hang can be killed
  rather than merely observed — the timeout is a real bound, not advisory.

Current tools:

| tool_id | gate | accepts | timeout |
|---|---|---|---|
| `g1.pe_info` | G1 | file | 120 s |
| `g1.ios_ipa_triage` | G1 | file | 300 s |
| `g2.secret_hunt` | G2 | directory | 300 s |
| `g2.js_triage` | G2 | file | 120 s |
| `g2.manifest_audit` | G2 | file, directory | 120 s |

## 6. Cases and the walkthrough

```http
POST  /api/cases                   {title, notes?, target?}
GET   /api/cases?status=open&limit=100&offset=0
GET   /api/cases/<case_id>
PATCH /api/cases/<case_id>         {title?, notes?, status?, expected_version?}
```

A case carries a `target` (`path`, `sha256`, `name`), a `version` that
increments on every update, and `created_at` / `updated_at`.

### Version conflict — how offline reconciliation is made safe

`PATCH` accepts an optional `expected_version`. If it does not match the
stored version, the server returns **HTTP 409**, changes **nothing**, and
returns the current case in `detail.case`:

```json
{ "ok": false,
  "error": "version conflict: the case changed since the client last read it",
  "detail": { "conflict": true, "case": { ... } } }
```

This is the mechanism the offline rule needs. A client that edited a case
while the API was down records the version it last saw; on reconnect it
sends that version. If the server has moved on, the write is refused and
the conflict is surfaced for the analyst to resolve — **the server never
picks a winner on its own**, because the two edits may be legitimately
different and only the analyst knows which to keep.

The walkthrough catalog is **server-authoritative**:

```http
GET /api/walkthrough/catalog
```

returns every item with its gate, kind (`check` or `text`), title and
hint, plus a `provenance` map giving the note each gate's criteria came
from. The page renders what the server declares; it does not hard-code
the list. A list that drifts from the platform's notes shows up as a drift
in this response rather than being baked into the UI.

The response also carries two fields that keep an inference from being
presented as a documented rubric:

| field | meaning |
|---|---|
| `range_note` | The R1/R5/R6 caveat, in prose. |
| `range_only_gates` | `["R1", "R5", "R6"]` — the gates whose individual subjects are **not** documented on this host. |
| `provenance[g]["range_only"]` | `true` for those gates, `false` for the rest. |

R1, R5 and R6 are named in the platform's documents only as part of the
range "R1-R6"; their individual subjects are not spelled out anywhere. The
items filed under them are the web-track criteria the notes **do** document
and that are not already covered by R2/R3/R4. A client that renders these
items without saying so would be presenting an inference as a rubric, so
the caveat travels with the catalog.

The catalog currently holds **51** items across **13** gates. That count is
a claim, and the server is the thing that makes it true — it is not a
number the page hard-codes.

Answers:

```http
GET /api/cases/<case_id>/walkthrough
PUT /api/cases/<case_id>/walkthrough   {item_id, answer, actor?}
```

Each answer records `answer`, `updated_at`, `actor` and `version`. An
unknown `item_id` is a 400 — the server owns the catalog, so a typo
cannot silently create a checkbox that nothing renders.

**These answers survive a refresh and a server restart.** They are
durable rows, not browser state. That is the whole point: the old
behaviour was that checkboxes lived in session memory and vanished on
refresh.

## 7. Activity

```http
GET /api/activity?case_id=<id>&limit=100&since_seq=<n>
```

Append-only. Every case creation, case update, walkthrough change, job
submission, state transition and cancellation produces one entry with a
monotonic `seq`, an `actor`, and a `detail` object. Entries are never
updated or deleted.

## 8. Health — four independent facts

```http
GET /api/health
```

```json
{
  "ok": true,
  "api_version": "hex-api-v1",
  "schema_version": 1,
  "storage": { "writable": true, "path": "...", "schema_version": 1 },
  "worker":  { "available": true, "last_seen_s": 0.39 },
  "queue":   { "queued": 2, "running": 1, "succeeded": 40, "failed": 3,
               "cancelled": 0, "total": 46, "oldest_queued_age_s": 4.1 },
  "tools_registered": 6,   // the count of REGISTERED tools -- read it from
                              // /api/tools; it is NOT the catalogue size
  "walkthrough_items": 51
}
```

The facts are reported **separately** because the UI must distinguish four
distinct states:

| api | worker | meaning |
|---|---|---|
| unreachable | — | **API offline.** Tier 0 local analysis still works; server tasks are not being sent. |
| reachable | unavailable | jobs can be **queued** but not run. |
| reachable | available | jobs are claimed and run. |

`worker.available` is measured from a heartbeat file the worker writes and
the API reads. It is never a default-True. A health check that always
says the worker is ready is worse than no health check.

### The queue is a fourth fact

`queue` is the state of the job queue, independent of the other three.
"The API is down", "the worker is down" and "the queue is deep" are three
different problems and need three different messages, so the counts are
reported rather than folded into a single status.

A backlog does **not** change whether a job may be submitted: a deep queue
is a note, not a refusal. The browser client's `statusBanner()` appends the
backlog to every branch — including the "worker unavailable" branch, because
a backlog with no worker is the worst combination of the three.

If the queue cannot be read, `queue` is `{"error": "queue state
unavailable"}` — never an empty-looking queue, which would read as "nothing
is waiting" when in fact nothing is known.

## 9. Offline behaviour — the rules a client must follow

These are not suggestions. Each one exists because violating it produced
a specific lie in the old workbench.

1. **Tier 0 stays local.** Hashing, entropy, strings and the hex viewer
   run in the browser. The file is not uploaded. Label the results
   *"Local to this browser; not uploaded."* Never upload file bytes as a
   side effect of opening a case or of reconnecting.

2. **Do not flush a queued task on reconnect.** Target state and
   authorization may have changed. Require the analyst to review and
   resubmit while online.

3. **Disable server-job submission when offline**, and say why. Do not
   optimistically add a job to the activity timeline.

4. **On a submit timeout, do not auto-retry.** The API may have accepted
   the request before the response was lost. Show *"Dispatch status
   unknown — check job list before retrying"* and query by
   `request_id` first.

5. **A failed health check sets a persistent banner**: *"API offline —
   Tier 0 local analysis is available; server tasks are not being sent."*
   Show the last successful API contact time and a retry action.

6. **Offline walkthrough edits are an explicitly marked local draft**,
   stored locally with the case id and last-synced version, each marked
   *"Not synced"*. Reconcile by case/version on reconnect and surface
   conflicts for the user to resolve rather than silently overwriting.

7. **Never treat a checkbox, a task file, a screenshot or a 200 response
   as proof that an analysis completed.**

## 10. The offline-probe shape

`/api/health` is a **short bounded probe with backoff**, not an
unconditional 30-second poll. Report the last successful contact time
and the current state; do not poll silently forever.

## 11. CORS

The default is the legacy wildcard (`Access-Control-Allow-Origin: *`), so
the existing workbench client keeps working unchanged.

The design doc calls this out: *"avoid wildcard CORS for an unauthenticated
task-writing API."* This API has no authentication and can create cases
and queue jobs, so a wildcard lets any page the analyst visits queue jobs
against this host.

A deployment that does not need the wildcard should set an explicit list:

```sh
python3 platform-api.py --cors-origin http://localhost:8080 \
                         --cors-origin http://127.0.0.1:8080
# or
HEX_API_CORS_ORIGINS="http://localhost:8080,http://127.0.0.1:8080" \
    python3 platform-api.py
```

With an explicit list, a cross-origin request from an origin that is not
on the list gets **no** `Access-Control-Allow-Origin` header at all —
which is how a browser is told the request is not allowed. An allowed
origin is echoed back with `Vary: Origin`.

## 12. What is still open

* **The workbench page is not on this host.** The canonical checkbox
  lists live in `index.html`; this catalog is derived from the platform's
  own documented gate criteria instead, with a `provenance` map naming the
  source note for every gate. The count here is **51**, not the page's
  27 + 19 — the catalog is a superset of the *documented* criteria, and
  every item is auditable to a note. `R1`, `R5` and `R6` are named in the
  platform's documents only as part of the range "R1–R6"; their
  individual subjects are not spelled out anywhere on this host, and the
  items filed under them say so in their own text.

* **The server-side tool registry is small.** A handful of tools, each
  with a real adapter; the count is read from `registry.tool_ids()` or
  `GET /api/tools` rather than written here, because it changes each
  time a real tool is registered. The 265-entry catalogue is untouched
  and stays a catalogue — every one of its 265 names is rejected by the
  API as an unknown tool.

* **Job cancellation is a state change, not a kill.** A cancelled job
  that a worker had already claimed may still be running; the worker
  checks the terminal state when it reports.

* **No authentication.** The API is internal to 140 and writes to the
  platform tree. It must not be exposed publicly without auth.
