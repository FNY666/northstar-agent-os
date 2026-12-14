# Hex Workbench: Architecture and Build Order

## Recommendation

Make Hex a local-first case workbench with the browser as a client of a versioned, same-origin API and the API as the authority for durable cases, jobs, evidence, and audit history. Keep Tier 0 analysis in the browser: its defining guarantee is that the file is not uploaded. The UI must not silently send a sample to the server when the API reconnects.

### The single most important decision

Adopt one explicit API contract and one durable case/job state model before expanding the UI or wiring tools. Serve `index.html` and `/api/*` from the same origin where practical (or use an explicit configured API base URL with strict CORS); remove the ambiguous hard-coded offline/retry path. The API on port 8899 becomes the authority for case metadata, walkthrough answers, task/job status, evidence references, and activity events. Browser state is a cache and working view, not the only copy.

Today `platform-api.py` exposes `/api/state`, `/api/notes/<name>`, `/api/health`, and `POST /api/task`. The task POST writes `tasks/<timestamp>-<title>.md` and returns a filename. That is a queue receipt, not proof a worker accepted or ran the task. Preserve that distinction in the contract. Add stable IDs and explicit states (`queued`, `running`, `succeeded`, `failed`, `cancelled`) plus timestamps and result/evidence references; expose `GET /api/jobs/<id>` and an activity feed. Use SQLite for transactional local persistence and migrations rather than growing ad-hoc JSON/file state; keep task files as an optional human-readable export/compatibility artifact.

Do not make tool cards execute arbitrary shell commands. Define a server-side registry for the supported tools: stable tool ID, input schema, allowed target types, required authorization, timeout/resource bounds, output schema, and evidence artifacts. The API validates and dispatches only registered jobs. Start with the existing validated G4/G5/G6 pipelines and the tools with measured receipts; the 189-entry graph remains a catalog until each entry has a real adapter and verification evidence.

## Prioritized build plan

### 1. Make the API and durable work state real

**Build:**

- Serve the page and API from a stable same-origin endpoint where feasible. Add an explicit API base setting for deployments that cannot do this; avoid wildcard CORS for an unauthenticated task-writing API.
- Extend `platform-api.py` with schema-versioned case, walkthrough, job, and activity records. Persist to SQLite. Add health details (`api_version`, storage writable, worker available) and job status/result routes.
- Persist G0–G6 and R1–R6 checkbox state per case, with `updated_at`, actor/source, and an append-only activity entry for each change. Keep offline unsynced edits visibly marked and reconcile by case/version on reconnect.
- Define `POST /api/jobs` with a stable request ID/idempotency key, case ID, tool ID, validated parameters, authorization scope, and a response containing a job ID and `queued` state. A duplicate request ID must not launch a second job.
- Keep the page usable without the API for Tier 0. Hash and analyze the file locally; persist local-only artifacts in IndexedDB only after an explicit user action, and label those artifacts “This browser only.” Never upload file bytes as a side effect of opening a case or reconnecting.

**Fixes:** The API is currently unreachable to the workbench, checkboxes disappear on refresh, and a task filename can be mistaken for execution. This creates a reliable boundary between local analysis and server-backed workflows.

**Verify:** Refresh and reopen a case and confirm all 46 walkthrough answers and their timestamps remain. Submit the same request ID twice and confirm one job. Kill the API and confirm Tier 0 still computes SHA-256/entropy/strings with a clear local-only label. Restore the API and confirm no sample bytes or queued request are sent automatically. Confirm health reports API, storage, and worker readiness independently.

### 2. Turn tool execution into bounded, observable jobs

**Build:**

- Add a worker that claims jobs from the durable queue, records each state transition, captures stdout/stderr and exit status, enforces timeout/resource limits, and writes outputs to a case artifact directory with SHA-256 and provenance metadata.
- Register tools by stable IDs and input/output schemas; execute by server-side adapters, never by passing browser-provided shell strings. Require explicit target selection and authorization for network or destructive tools. Start with one narrow, already validated static pipeline and one G4 pipeline, not all 189 links.
- Represent G4 runs as evidence-bearing jobs: target identity/hash, environment facts, instrumentation configuration, behavioral events, capture outputs, errors, and run receipt. Preserve the roadmap’s measured validations and failures; screenshots are supplemental evidence.
- Integrate partial G5 routes as explicit pipeline steps with validation and failure states. Clearly identify unsupported target formats; do not report “unpacked” without checking output validity.
- Convert G6 reporting from hand-maintained notes to a generated case report that cites inputs, tool versions, job IDs, gate status, evidence hashes, analyst notes, and unresolved gaps. Keep Markdown export, with a report generated timestamp and stable case ID.

**Fixes:** The tool graph becomes an execution surface only where there is a real, bounded adapter. It advances the documented G4 dynamic-analysis gap, partial G5 unpacking, and manual G6 reporting in the order evidence can be captured and trusted.

**Verify:** Run a known safe sample through one registered static tool and one approved G4 target. Confirm each job can be followed from queued to terminal state after page reload, has a reproducible receipt and artifact hashes, and records failures as failures. Force a timeout and malformed parameters; confirm neither produces a success state. Generate G6 Markdown and compare every headline claim to a job/evidence reference.

### 3. Build the case investigation workbench around linked evidence

**Build:**

- Replace disconnected long-form sections with case-centered navigation: case summary, files, jobs, findings, evidence, walkthrough, activity, and report. Keep compact density; show verdict/status and highest-value findings first.
- Link a selected file, hash, finding, function, process event, and job into one case graph. Provide a chronological timeline and entity relationships, but every edge must point to a source artifact or analyst assertion with provenance.
- Provide a linked multi-pane reverse-engineering view where supported: hex/strings and file structure for Tier 0, then decompiler/disassembly/function graph through existing Ghidra/JADX integrations. Selecting a function or address synchronizes panes only when the backend returns a stable address/function identifier.
- Make activity append-only and visible: case edits, checklist changes, job submissions, state transitions, and report generation. Show similar cases and related entities only when a real index exists.
- Keep the tool graph searchable and categorized, but distinguish `catalog`, `available`, `validated`, `queued`, and `running` capabilities. A GitHub link is not a runnable tool.

**Fixes:** This connects the current Tier 0 browser analysis, seven-gate and red-team walkthroughs, tool catalog, and G4/G5 evidence into one investigation rather than separate panels and stale documentation snapshots.

**Verify:** Open one sample case, select a finding, follow it to the source bytes/function and the job receipt, and export the report. Confirm every visualized relationship has a source and every activity entry survives reload. Confirm all unimplemented tools remain clearly labeled as catalog entries and cannot be launched.

### 4. Expand capability coverage only behind evidence gates

Use the existing v13 roadmap sequence: close G4 on measured target families first, widen G5 routes next, then add further tool adapters and richer dashboards. Keep G0–G3 as useful intake/static/decompilation paths, but do not claim end-to-end coverage while G4 is missing or G5 is partial. Promote each new capability only after a regression demonstrates it works, fails visibly when broken, and emits the evidence needed by G6.

**Verify:** Maintain a per-capability matrix keyed by target format and environment, with validation fixture, expected evidence, known limitations, and last verified build. A capability is “validated” only when its regression passes on the declared target family and a deliberate fault is detected.

## What not to build

- Do not rewrite the 400 KB `index.html` into a framework as the first project. A component rewrite does not fix unreachable APIs, volatile state, or non-executable tools.
- Do not spend the first milestone on a customizable widget dashboard, generated dashboard layouts, animated graphs, or decorative cards. First establish trustworthy case and job data; then expose queries worth pinning.
- Do not add a giant live Threat Graph or process tree before jobs produce normalized, provenance-bearing events. Empty or inferred edges look authoritative and mislead analysts.
- Do not connect all 189 catalog entries to arbitrary command execution. Implement only registered adapters with input validation, containment, authorization, timeouts, and verifiable receipts.
- Do not upload Tier 0 samples to make server integrations easier. Keep browser-local analysis a clear privacy boundary; require an explicit, per-action handoff if a server-side job needs bytes.
- Do not add a chatbot or AI-generated verdict before evidence, provenance, and uncertainty are structured. It should summarize sourced findings later, not invent missing analysis.
- Do not treat a checkbox, task file, screenshot, or successful HTTP response as proof that an analysis completed.

## Offline and disconnected behavior

The UI must distinguish **API unreachable**, **API reachable but worker unavailable**, **job queued**, **job running**, and **job terminal**. Use `/api/health` for a short bounded probe with backoff; do not poll every 30 seconds indefinitely without showing status. A failed health check sets a persistent banner: “API offline — Tier 0 local analysis is available; server tasks are not being sent.” Show the last successful API contact time and a retry action.

When offline:

- Tier 0 remains functional and labels results “Local to this browser; not uploaded.”
- Disable server-job submission and explain why. Do not optimistically add a job to the server activity timeline.
- Allow walkthrough edits as an explicitly marked local draft if desired, stored locally with case ID and last-synced version. Show “Not synced” on each affected item. Reconcile after reconnection; surface conflicts for user resolution rather than silently overwriting.
- Do not automatically flush a queued task on reconnect. Require the analyst to review and resubmit it while online, since target state and authorization may have changed.
- On a submit timeout, show “Dispatch status unknown — check job list before retrying,” because the API may have accepted the request before the response was lost. Query by idempotency key before offering a retry.

A task is “dispatched” only after the API returns a durable job ID and `queued` state. It is “running” only after a worker claims it. It is “complete” only after a terminal successful state with result references. The current `/api/task` response filename supports none of those claims by itself.
