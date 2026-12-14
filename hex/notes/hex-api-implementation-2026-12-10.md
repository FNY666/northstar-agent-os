# Hex workbench case/job API — implementation note

**Date:** 2026-12-10
**Window:** 12 (Hex workbench API implementation)
**Implements:** `codex-hex-workbench.md` priority 1 — "Make the API and durable
work state real".

## What was built

| Piece | File | What it does |
|---|---|---|
| Durable store | `hexapi/store.py` | SQLite. Cases, walkthrough answers, jobs, append-only activity. Schema-versioned, forward-migrated. |
| Tool registry | `hexapi/registry.py` | Stable tool ids, input schemas, target-kind rules, authorization scopes, timeouts, bounded adapters. |
| Worker | `hexapi/worker.py` | Claims jobs, runs registered adapters under a hard timeout, writes hashed receipts. |
| HTTP API | `hexapi/api.py` | The routes. The API is the authority; the browser is a cache. |
| Walkthrough catalog | `hexapi/walkthrough.py` | 51 items across G0–G6 and R1–R6, each with a source note. |
| Liveness | `hexapi/heartbeat.py` | Worker heartbeat, so health reports worker availability as a measured fact. |
| Browser client | `hexapi/hex-api-client.js` | The page's client. Enforces the dispatch and offline rules in one place. |
| Server | `platform-api.py` | Serves everything above on 8899, plus the legacy routes unchanged. |
| Contract | `notes/hex-api-contract.md` | What a workbench client codes against. |
| Regression | `tests/cases/hex_api.py`, `tests/cases/hex_api_client.py` | 18 items, all passing. |

## The rules that are enforced, and how

### A job is dispatched only on a durable job id

`POST /api/jobs` returns a job id and `queued`. `POST /api/task` (legacy)
still returns a filename but now labels it `"receipt": "queue-receipt"` and
`"dispatched": false`. **Guarded by** `hexapi.task.receipt.not.job`.

### A duplicate request_id launches no second job

`request_id` is the idempotency key, enforced by a UNIQUE index on
`jobs(request_id)`. A replay returns HTTP 200, the same job id, and
`created: false`.

**Guarded by** `hexapi.job.idempotent` and `hexapi.client.idempotent`.

### A timeout is a failure, never a success

The adapter runs in a **separate process** so a hang can be *killed*, not
merely observed. An in-process timeout guard was tried first and measured
as wrong: it did not cover an adapter that hung, and the job reported
`succeeded` after a 30-second hang with a 1-second timeout. The bound is
now real.

**Guarded by** `hexapi.job.timeout.fails`, which asserts both the `failed`
state and that the run was actually cut short.

### The shell boundary

There is no path from a browser-supplied string into a command line:
parameters are schema-validated before anything is queued; the adapter
builds a fixed argv; `shell=False` always.

**Guarded by** `hexapi.registry.bounded`, which inspects every registered
adapter's source for `shell=True` and asserts that
`{"shell_command": "id"}` and friends are rejected.

### A lost update is a conflict, not a silent overwrite

`PATCH /api/cases/<id>` accepts `expected_version`. A mismatch returns
**409**, changes nothing, and returns the current case. The server never
picks a winner — the analyst resolves it. This is what makes the offline
"reconcile by case/version, surface conflicts" rule enforceable.

**Guarded by** `hexapi.case.version.conflict`.

### Health reports three independent facts

`api_version`, `storage.writable` and `worker.available` are reported
separately, so the UI can tell "API unreachable" from "API reachable but
worker unavailable". `worker.available` is read from a heartbeat file and
is never default-True.

**Guarded by** `hexapi.health.independent`, which asserts that with no
worker running the answer is `False`.

### Walkthrough answers are durable

Server-side rows with `updated_at`, `actor` and `version`. They survive a
refresh and an API restart. The catalog is server-authoritative: the page
renders what the server declares, so a list that drifts from the platform's
notes is visible as a drift.

**Guarded by** `hexapi.walkthrough.persisted` and `hexapi.case.durable`.

## Two bugs the tests caught

1. **Case-id collision.** Two cases with the same title created in the same
   second produced the same id, because the suffix was a hash of
   `title + utcnow()`. The second create failed with an opaque UNIQUE
   violation. Fixed with a monotonic counter in `meta`.

2. **A health check that could not fail.** The first version of the
   worker-availability test read the *shared* default heartbeat path, so it
   measured the real worker on this host rather than the test's own. It
   reported "worker available" with no worker of its own running. Fixed by
   isolating the heartbeat path per test harness — which is what makes the
   assertion mean what it says.

Both were caught by the regression items, not by inspection.

## The catalog: 51 items, and why not 46

The design doc names "all 46 walkthrough answers" (27 G + 19 R). Those
checkboxes live in the workbench `index.html`, which **is not on this
host** — Window 10 reached the same conclusion independently, and this
window confirmed it by searching the filesystem, the transcripts, the
logs and the docker volumes.

Rather than invent items to hit a number, every catalog item is derived
from criteria the platform has **documented in its own notes**, and
`GET /api/walkthrough/catalog` returns a `provenance` map naming the
source note for every gate:

* G0–G6 from `notes/case-walkthrough-g0-g3.md`, the v13 roadmap's gate
  table, and `notes/sample-inventory-and-authorization.md` (the G-Auth
  rule).
* R2, R3 and R4 from `notes/round4-juiceshop-web-gates.md`, which
  documents them **by name**.
* R1, R5 and R6 — the platform's documents name them only as part of the
  range "R1–R6"; their individual subjects are not spelled out anywhere
  on this host. The items filed under them are the web-track criteria the
  notes *do* document, and each says so in its own text.

So the count is 51, not 46: the catalog is a superset of the
**documented** criteria, and every item is auditable to a note.
**Guarded by** `hexapi.catalog.provenance`.

## What was NOT done

* **No UI work.** The workbench page is not on this host, so there was
  nothing to wire. The client is written to be loaded by the page; the
  contract says exactly how.
* **No change to the tool catalogue.** It stays a catalogue. Only
  the handful of tools with real adapters are registered -- the count
  is read from `registry.tool_ids()`, not written here, because it
  changes each time a real tool is registered. A GitHub
  link is not a runnable tool, and adding one to the registry would make it
  look runnable. The catalogue on this host holds **265** names
  (`work/rea_tool_catalogue.json`, regenerated deterministically by
  `work/count_rea_tools.py`); all 265 are rejected by the API as unknown
  tools.
* **No authentication.** The API writes to the platform tree and is
  internal to 140. It must not be exposed publicly without auth.
* **No cancellation of a running job.** `cancel` is a state change. A job
  a worker has already claimed may still be running; the worker checks the
  terminal state when it reports.
* **No Tier 0 changes.** The browser-local analysis path is untouched.

## How to verify

```sh
cd /home/muse-newapi/platform-improve

# 1. The API is up and reports its four readiness facts.
python3 platform-api.py &            # port 8899
curl -s http://127.0.0.1:8899/api/health | python3 -m json.tool

# 2. The worker is running (otherwise worker.available is false).
python3 -m hexapi.worker &
curl -s http://127.0.0.1:8899/api/health | python3 -c \
  "import sys,json; print(json.load(sys.stdin)['worker'])"

# 3. The regression items.
python3 tests/run.py -k hexapi        # 18/18

# 4. A job end to end.
CID=$(curl -s -X POST http://127.0.0.1:8899/api/cases \
  -H 'Content-Type: application/json' \
  -d '{"title":"Manual Check","target":{"path":"/home/muse-newapi/platform-improve/work/samples/OpenConsole.exe"}}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['case']['id'])")
curl -s -X POST http://127.0.0.1:8899/api/jobs \
  -H 'Content-Type: application/json' \
  -d "{\"request_id\":\"manual-1\",\"case_id\":\"$CID\",\"tool_id\":\"g1.pe_info\"}"
sleep 3
curl -s http://127.0.0.1:8899/api/jobs/<job_id> | python3 -m json.tool
```

The durable state lives in `work/hex/hex.db`; artifacts in
`work/hex/artifacts/<case_id>/<job_id>/`.
