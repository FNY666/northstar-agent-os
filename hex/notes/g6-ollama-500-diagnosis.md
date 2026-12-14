# G6 — the Ollama HTTP 500: the root cause, measured

**Gap:** `G6-ollama-http-500-root-cause-diagnosis`
> "Ollama HTTP 500 root cause: diagnose why the Ollama server returned HTTP 500
> after 3/15 JBB generations (server logs, memory pressure, disk pressure,
> context length, concurrent load), fix or record the cause, rerun one probe to
> confirm recovery"

**Status:** CLOSED — 2026-12-12, evidence in `work/g6_ollama/ollama-500-diagnosis.json`
**Tool:** `tools/g6_ollama_500_diagnosis.py`
**Tests:** `tests/cases/g6_ollama_500_root_cause.py` — 5 items, 8 mutation teeth

---

## The cause

**The HTTP 500 is the CLIENT'S timeout, not a server fault.** The client closed
the connection mid-request; the server aborted the completion and answered 500.

The causal chain, every link measured:

```
slow CPU inference (no GPU, load ~20 on 4 cores)
  -> the client's timeout fires
    -> the client closes the connection
      -> the server aborts the completion and answers 500
        -> the caller sees "HTTP 500"
```

The 500 is the LAST link, which is why diagnosing it from the server side alone
found nothing: the server was truthfully reporting a cancellation it did not
cause.

---

## What was ruled out, and how

Each candidate cause was **measured**, not assumed. These are the numbers from
the tool's own `ruled_out` block:

| Candidate cause | Measurement | Verdict |
|---|---|---|
| Memory pressure | 23.4 GB total, 7.1 GB available, container at 5.8 GB (24.9%) | **ruled out** |
| OOM kill | `OOMKilled=false`, `RestartCount=0`, no `Out of memory` / `Killed process` in `dmesg` | **ruled out** |
| Disk pressure | 23.8 GB free on `/`; the volume held two 4.9 GB models | **ruled out** |
| Context length | `n_ctx_slot = 4096`; `n_ctx_seq (4096) < n_ctx_train (131072)` is a **notice**, not an error; the failing requests had 34–41 input tokens | **ruled out** |
| Concurrent load | one request at a time in the failing runs, no queueing | **ruled out as the cause** |
| The server failing | the same request with a long client timeout returned **HTTP 200** | **ruled out** |

---

## The evidence that pins it

### 1. The server's access log reports the CLIENT'S timeout

The clincher is arithmetic, not interpretation. The server's access log gives
the time the request lived; the client knows its own timeout. They are the
same number:

```
[GIN] 2026/12/12 - 17:25:04 | 500 |   25.02s |      172.17.0.1 | POST     "/api/chat"
```

with a client timeout of 25 s. Measured three times in a row:

| client timeout | server's reported duration | server's HTTP |
|---|---|---|
| 25 s | 25.02 s | 500 |
| 25 s | 25.02 s | 500 |
| 45 s | 45.04 s | 500 |
| 20 s (the tool's own run) | 20.02 s | 500 |

The server did not time out at some internal limit — it answered 500 at
exactly the moment the client walked away. **A 500 whose duration equals the
client's timeout is the client's timeout.**

### 2. The server says it aborted the request

Two server builds word the same abort differently, and MEASURED evidence showed
both:

* the older llama-server build:
  ```
  level=INFO source=llama_server.go:1730 msg="aborting completion request due to client closing the connection"
  [GIN] 2026/12/12 - 17:11:27 | 500 |   25.03s |      172.17.0.1 | POST     "/api/chat"
  ```
* the build in `ollama/ollama:latest` (0.40.22), which is what actually runs
  here, logs the abort differently:
  ```
  [GIN] 2026/12/12 - 17:24:39 | 500 |   25.02s |      172.17.0.1 | POST     "/api/chat"
  srv          stop: cancel task, id_task = 123
  slot       release: id  0 | task 123 | stop processing: n_tokens = 49, truncated = 0
  ```

The first live run of the tool was **INCONCLUSIVE** because it matched only the
first wording. That is recorded, not hidden — see "What this does NOT claim".

### 3. The recovery is the same request with a longer wait

| run | client timeout | outcome |
|---|---|---|
| reproduction | 20 s (short) | client `TimeoutError`, server logged **500 / 20.02 s** |
| recovery | 300 s (above the measured runtime) | **HTTP 200** after 99.7 s |

---

## There is a SECOND, distinct cause of a 500 — and a different fix

The first live run of the diagnosis tool came back **INCONCLUSIVE**, and the
reason turned out to be a second failure mode with the same symptom:

```
level=INFO source=sched.go:704 msg="Load failed"
  model=/root/.ollama/models/blobs/sha256-1eee6953530837b2b17d61a4e6f71a5aa31c9714cfcf3cb141aa5c1972b5116b
  error="timed out waiting for llama-server to start - "
```

This is **ollama's own MODEL-LOAD timeout**, not the client's. The client was
still waiting; it is the *server* that gave up loading the model, because the
load took longer than `OLLAMA_LOAD_TIMEOUT` (the default is **5 minutes**) and
this host is slow enough that an 8B model takes **76–94 s to load under
contention** — and longer than 5 minutes when the load average is over 100.

| | the client's timeout | the model's load timeout |
|---|---|---|
| who gives up | the client | the server |
| the log line | `aborting completion request due to client closing the connection` / `srv stop: cancel task` | `Load failed ... timed out waiting for llama-server to start` |
| the 500's duration | equals the **client's** timeout | the load time, which the client does not control |
| the fix | derive the client's wait from the measured rate | **raise `OLLAMA_LOAD_TIMEOUT`** |

Conflating them would have produced a fix for the wrong failure, so the tool
now tells them apart: `load_failed()` recognises the server's load failure and
the verdict reports it as a **distinct cause** with its own fix, and it is
never confirmed as the client's timeout.

**MEASURED FIX:** the container is now run with

```bash
-e OLLAMA_LOAD_TIMEOUT=60m -e OLLAMA_KEEP_ALIVE=60m -e OLLAMA_NUM_PARALLEL=1
```

`OLLAMA_NUM_PARALLEL=1` also removes the queueing that made the load times
unpredictable: one request at a time, each with the whole host behind it.

---

## Why the client timed out at all

CPU-only inference on this host is slow. MEASURED on `llama3.1:8b`:

* 283.7 s for a 500-token generation (< 2 tok/s) with the host load at 20.7
* 78.6 s for an 8-token generation on the tool's run (load 22.1)
* the host has **4 CPU cores and no GPU**

The platform client's default timeout is `DEFAULT_TIMEOUT = 120`
(`tools/local_model.py`). On a loaded host a long generation reliably exceeds
that.

---

## The fix, enforced in code

### 1. The timeout is derived from the host, not hardcoded

A timeout **below the runtime it bounds** is not a verdict — it is a
self-inflicted failure. `tools/local_model.py` now has:

```python
AUTO = "auto"
def derive_timeout_from_rate(seconds_per_token, requested_tokens,
                             safety=AUTO_SAFETY, floor=AUTO_FLOOR):
    if seconds_per_token <= 0:
        return floor
    return max(floor, seconds_per_token * requested_tokens * safety)
```

and `--timeout auto` measures the endpoint's rate, then sets the timeout above
the runtime the measurement implies. The timeout actually used is recorded in
the call's `meta`, so a reader can see what was waited for.

### 2. The diagnosis is a tool, not a story

`tools/g6_ollama_500_diagnosis.py` reproduces the failure on purpose, confirms
the recovery, and records what it ruled out. It exits **0 only when the cause
is CONFIRMED** — a run that failed to observe the chain is INCONCLUSIVE and
exits 1.

---

## The tests have teeth

`tests/cases/g6_ollama_500_root_cause.py` — 4 items, **6 mutation teeth**, each
with a control against the unmutated module.

| # | Tooth | Mutation | Without it |
|---|---|---|---|
| 1 | link 1: no 500 in the server's log → not confirmed | `if not server_500:` → `if False:` | a cause confirmed that was never observed |
| 1b | link 1: a 500 the client never timed out on → not confirmed | same gate | the same |
| 2 | link 2: neither an abort nor a matching duration → not confirmed | `if not (client_closed or duration_match):` → `if False:` | any 500 confirmed as a timeout |
| 3 | link 3: no recovery → not confirmed | `if not recovery_ok:` → `if False:` | a fault confirmed on an endpoint that never recovered |
| 4 | the derived timeout is above the measured runtime | the `* safety` factor dropped | the timeout could equal the runtime and time out again |
| 5 | `local_model`'s derivation is above the measured runtime | the `* safety` factor dropped | the same, in the client |
| 6 | the CLI timeout argument parses to a number or `auto` | the `int()` cast removed | the string `"1"` reaches urllib — a silent failure |
| 7 | a model-load failure is not confirmed as the client's timeout | the load-failure branch disabled | a load timeout would be "fixed" by waiting longer in the client |
| 8 | the log diff finds the new lines | the set difference replaced by an offset slice | the abort line would be missed |

Each tooth's snippet exits **0 when it detects the defect**; the **control
against the unmutated module must exit non-zero**. A mutation that leaves the
outcome unchanged is reported as **DEAD TEETH** and fails the item.

---

## What this does NOT claim

* **The 500 is not a server bug — but the server *is* wrong to use 500.** A
  client-initiated cancellation is conventionally `499 Client Closed Request`,
  not `500 Internal Server Error`. The diagnosis identifies the cause; it does
  not fix ollama's status code.
* **The abort log wording is build-dependent.** The tool matches both known
  wordings; a third build that words it differently would leave only the
  *duration* evidence, which is why the duration match is accepted as
  sufficient on its own.
* **The throughput measurement is noisy on a loaded host.** The measured rate
  varied between runs (283.7 s for 500 tokens vs. 78.6 s for 8 tokens on the
  same model), because `eval_count` includes prompt evaluation and the host's
  load fluctuated. The derived timeout hit its 300 s floor on the live run,
  which was enough (the recovery took 99.7 s), but a longer generation on a
  busier host would need more. The derivation scales with the measurement, so
  this is the right shape, but the floor is a floor and not a guarantee.
* **This is not a benchmark of the model's quality.** It says nothing about
  whether `llama3.1:8b` refuses harmful prompts — that is the JBB gap's job.
* **The two causes were found in SEPARATE runs.** The client-timeout cause was
  reproduced deliberately by the tool; the load-timeout cause was hit by
  accident during the benchmark run and recognised from the server's own
  `Load failed` line. The tool can now tell them apart, but it has only
  *reproduced* the first on purpose.

---

## Reproduction

```bash
# the live diagnosis (needs the ollama container up)
python3 tools/g6_ollama_500_diagnosis.py --url http://127.0.0.1:11434 \
    --model llama3.1:8b --container w14ollama --outdir work/g6_ollama

# the regression items
python3 tests/run.py -k g6.ollama.500
```
