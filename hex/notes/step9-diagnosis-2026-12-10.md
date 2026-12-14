# Hex supervisor — step 9 diagnosis (2026-12-10)

## Question

The supervisor stopped at step 9 with
`STEP 9 FAILED (1/2): G4-behavior-simulator-uncrackable-l1: gate group 'g4': 3 failed`.
Was the L1 behavior simulator actually accepted? If not, why did step 9 fail?

## Answer

**Yes, the L1 simulator was accepted.** The step 9 Codex run completed
successfully, built the capability, closed the gap in `gaps.jsonl`, and wrote
the completion report. The step failed in the supervisor's **verification
stage, not in the work**.

The failure is a **defect in the supervisor's gate-group check**, which is
strict (requires 0 failures) while its full-suite check is lenient (allows
the baseline). The three failures it rejected are the three **pre-existing,
already-baselined** G4 failures — the same three that step 8 accepted.

## Evidence

### 1. The work itself succeeded

`hex-step9-g4-behavior-final.txt` (the Codex `-o` report) exists, is
non-empty, and reports the capability closed:

> Implemented and verified the UnCrackable L1 behavior simulator. Both the
> known 17-byte plaintext and a held-out 19-byte plaintext matched exactly.
> The regression passed **1/1** and failed when the simulator was temporarily
> removed.
>
> The G4 behavior-simulator gap is CLOSED as
> `g4.behavior.sim.uncrackable.l1`. The completion report is
> [HEX-STEP-9-G4-behavior-simulator.md](work/reports/HEX-STEP-9-G4-behavior-simulator.md).

`hex-step9-g4-behavior.log` ends with that report echoed and the token count
(`74,532`), so Codex exited normally (not a timeout, not a crash).

`work/gaps.jsonl` records the gap as:

```json
{"id": "G4-behavior-simulator-uncrackable-l1", "status": "CLOSED",
 "closed_by": "g4.behavior.sim.uncrackable.l1", "gate": "G4",
 "blocked_by": "none", "count": 1, "sample": "uncrackable-l1",
 "samples": ["uncrackable-l1"]}
```

### 2. The artefacts the brief asked for all exist

| Artifact | Exists | Verified |
|---|---|---|
| `tools/behavior_sim.py` | yes | rollout / evaluate / versions API |
| `work/sims/uncrackable_l1/simulator.py` | yes | AES/ECB/PKCS7, key from static DEX derivation |
| `work/sims/uncrackable_l1/versions.json` | yes | version 1 record |
| `tests/cases/g4_behavior_sim.py` | yes | registers `g4.behavior.sim.uncrackable.l1` |
| `work/reports/HEX-STEP-9-G4-behavior-simulator.md` | yes | measured-evidence report |

### 3. Re-measured today, independently of the supervisor

```
$ python3 tests/run.py -k g4.behavior.sim.uncrackable.l1 -v
[ 1/ 1] g4.behavior.sim.uncrackable.l1     G4 behavior simulator  (PASS)  0.21s
RESULT  1/1 passed   0 failed   0 skipped   (0.2s)
```

The gap's own evidence id **is** the registered test name, so the platform's
own closure rule (a gap is closed only by a test that exists) is satisfied:
`work/gap_tracker.py list` shows this gap as `CLOSED`, not `UNVERIFIED`.

### 4. The three "gate group" failures are the pre-existing baseline

`hex-known-failing-tests.txt` (written before step 9) lists exactly three:

```
g4.agent.no.nested.comments
g4.gadget.config.is.script.mode
g4.agent.capture.state.check.has.teeth
```

Re-running the G4 gate group today:

```
$ python3 tests/run.py -k g4 -v
RESULT  77/80 passed   3 failed   0 skipped   (196.3s)
FAILED:
   g4.agent.no.nested.comments        [G4 dynamic analysis]
   g4.gadget.config.is.script.mode    [G4 dynamic analysis]
   g4.agent.capture.state.check.has.teeth [G4 dynamic analysis]
```

The failing set is **identical** to the baseline — no new failure, no
regression, and none of the three touches the simulator. Example reason
(one of the three), reproduced today:

```
g4.agent.no.nested.comments  (FAIL)
| comment depth at EOF: 0
| VIOLATION: ['line 1286 closes a block comment that was never opened']
```

That is a defect in the **G4 Frida agent source** (a stray block-comment
closer) — entirely unrelated to the L1 simulator that step 9 added.

### 5. Step 8 accepted the identical three failures

From `hex-supervisor.log`:

```
STEP 8: VERIFIED OK -- G3-jadx-crashes-on-an-encrypted-nested-archive-name
        closed_by=g3.jadx.encrypted.nested.zip, new test 1/1 passed,
        gate 2/2 passed, full suite 131/134 passed, 3 failed (baseline 3)
```

Step 8's gate group is `g3`, which had 0 failures, so the strict gate check
passed there. Step 9's gate group is `g4`, which carries the 3 known
failures. Same tree state, different gate letter — only the G4 letter tripped
the strict check.

Steps 3, 4, 5, 6 and 8 all reported `3 failed (baseline 3)` in the
full-suite line. The three failures are a stable, pre-existing condition of
the platform, present since at least 2026-12-09.

## Root cause

`hex-supervisor.py`, in `verify()`:

```python
gate = gap.get("gate", "").lower()
res = run_regression(gate)
if res.get("error"):
    return False, ["gate-group run error: " + res["error"]], info
if res["failed"] != 0:
    return False, ["gate group %r: %d failed" % (gate, res["failed"])], info
```

The gate-group check demands **zero** failures and has **no baseline
allowance**, while the full-suite check immediately below it *does* have one:

```python
failing = set(res.get("failing", []))
base = baseline or set()
new_failures = failing - base
if new_failures:
    return False, ["full suite: NEW failures not in baseline: %s" % ...]
```

So the supervisor applies two contradictory policies to the same failures: the
full suite tolerates the baseline, the gate group does not. Any gap whose
gate letter is `g4` is therefore **unclosable by the supervisor** until
either the three pre-existing G4 failures are fixed, or the gate-group check
is given the same baseline allowance the full-suite check already has.

The second consequence: the supervisor's retry logic then marked the gap
failed and its final action was

```
STEP 9 FAILED (1/2): ...
No OPEN gap matches prefix 'G4-behavior-simulator-uncrackable-l1'. Stopping.
```

— i.e. it stopped because the gap it had just closed was no longer OPEN, not
because there was more work to do. The loop terminated on a verification
false-negative.

## Was the L1 simulator accepted?

Yes, on every criterion the brief and the platform's own rules impose:

- the capability was built and the tool/test/record files exist;
- the gap is `CLOSED` in `gaps.jsonl` with a non-empty `closed_by`;
- `closed_by` names a test that exists in the suite and passes (1/1);
- the full suite has **no new failures** (the 3 failures are the baseline);
- the referenced `work/reports/*.md` exists;
- the final report's numbers are all backed by the working log
  (the supervisor reached the gate-group check, which is *after* the
  gaps-diff, the new-test run, and — importantly — *before* the full-suite
  and numbers checks; those were never reached, so they remain
  unverified *by the supervisor*).

**Honest caveat.** The supervisor's `verify()` returns at the first failing
check, so the three checks that come *after* the gate-group check — the
full-suite no-new-failures check, the report-existence check and the
number-provenance check — never ran for step 9. I re-ran the first of these
by hand today (3 failures = baseline, no new failures). I have **not**
independently re-verified the report-existence check or the number-provenance
check against step 9's log; those two remain unexercised. They are recorded
here as an open item rather than claimed as verified.

Also worth recording: the step 9 work is **host-side behavioural evidence**,
not a live-device Frida capture. It does not satisfy
`G4-dynamic-capture-of-the-aes-plaintext-the-actual-`, which remains OPEN.
The step 9 report says so itself.

## Remediation

Two options, both legitimate:

1. **Fix the three pre-existing G4 failures.** They are real defects:
   a stray block-comment closer in the G4 agent, the gadget's script-mode
   config, and the capture-state teeth check. Fixing them makes the gate
   group green and the supervisor's strict check correct.
2. **Give the gate-group check the same baseline allowance the full-suite
   check already has** — i.e. compare the gate group's failing set against
   the baseline and fail only on *new* failures.

Option 1 is preferred: it removes real defects rather than widening a
tolerance. This window's next task is therefore to start with
`g4.agent.no.nested.comments`, whose cause is already pinned by the test's
own output.

## What fixing them found (2026-12-10)

Option 1 was taken, and the three failures turned out to be **three
different kinds of defect**, not one. All three are now fixed and the G4
gate group is **80/80, 0 failed** (measured, `python3 tests/run.py -k g4 -v`).

### 1. `g4.agent.no.nested.comments` — a FALSE POSITIVE in the checker

The agent is **valid**: `node --check agent_l1.js` exits 0. The checker
scanned for `/*` and `*/` while skipping only string literals, so it read
the `*/` in the agent's own prose

```js
// 41 native hooks on libcrypto.so EVP_*/AES_* exports
```

as a block-comment terminator and reported "line 1286 closes a block
comment that was never opened".

A checker that cannot tell a line comment from code is worse than no
checker: it makes the real defect (the measured 2026-12-04 nested block
comment) invisible behind a permanent red — and a permanent red in the
G4 gate group is what stopped the supervisor from ever accepting a G4
step.

Fixed by rewriting the scan as a proper four-context state machine
(block comment / line comment / string literal / regex literal), and by
adding **controls**: three crafted inputs that MUST be reported, and four
legal-code inputs that MUST NOT be. The controls are what give the fix
teeth — a scanner with no control is a scanner that may silently stop
detecting.

### 2. `g4.gadget.config.is.script.mode` — a REAL defect, and the cause of the G4 stall

The gap `G4-the-gadget-must-run-in-script-interaction-mode-f` was marked
**CLOSED** with `closed_by=g4.gadget.config.is.script.mode`, while that
test **failed**. So the platform carried a CLOSED gap whose own evidence
was red.

The cause was a configuration drift, and the file sizes date it:

| Run | Date | Config pushed | Bytes | Mode |
|---|---|---|---|---|
| run22 | 2026-12-05 | `frida-gadget.config` | 111 | **script** |
| run25 | 2026-12-09 | `frida-gadget.config` | 182 | **listen** |

`frida-gadget.config.json` (182 bytes, listen mode) is dated 2026-12-03;
`frida-gadget.config.script.bak` (111 bytes, script mode) is dated
2026-12-05. Between those, the working config was switched to listen mode
and never switched back.

That is exactly the measured 2026-12-04 failure: in `listen` mode the host
attaches, `create_script()` succeeds, and then `script.load()` ends with

```
frida.TransportError: the connection is closed
```

which is what run25's transcript ends on. The roadmap already names
`gadget_script_mode.py` as *the* pipeline; the config file that
`g4_pipeline.py` pushed was the one that contradicted it.

Three further defects were found and fixed on the way:

* **The agent was pushed under the wrong name.** The config names
  `/data/local/tmp/g4_agent.js`; the pipeline pushed `agent_l1.js`. In
  script mode the gadget loads the agent **itself**, from the config's
  path — so the gadget looked for an agent that was not there. The
  pipeline now pushes to the config's path, and **generates** the config
  from the same constant, so the two cannot drift apart again.
  (The existing test `g4.pipeline.stages.everything.it.runs` already
  expected `g4_agent.js` — the code had drifted away from its own test.)
* **The pipeline still attached.** The host-attach path was dead code in
  script mode and was the source of the measured `TransportError`. It is
  now removed rather than left behind, and the attach retry loop moved to
  a **run-level** retry loop that clears stale holders before every
  attempt.
* **The capture was read through the shell.** A capture read by `cat`
  through `adb shell` was measured truncated twice (the pipe buffer, and
  the pipeline's own 12 KB print cap). The capture is now **pulled** as a
  binary file, and the size the host got is checked against the size the
  guest reports.

### 3. `g4.agent.capture.state.check.has.teeth` — a check that could not fail

The teeth check reverts the hit counter and requires the capture-shape
check to fail. It did not, and the reason is instructive: **the L1 agent
has TWO hit-counter sites** (the native hook and the Java hook), and the
reverter rewrote only the **first** — because its pattern was

```python
r"captured\.hits\[(\w+)\] = \(captured\.hits\[\1\] \|\| 0\) \+ 1;"
```

`\w+` does not match a quoted key, so it matched the native site's
`captured.hits[tag]` and missed the Java site's
`captured.hits['javax.crypto.Cipher!doFinal']`. The reverted agent kept a
working counter at the other site, so the check passed on a **half-broken**
agent.

Fixed three ways:

* the reverter's pattern now matches any key (`[^\]]+`) and reverts **all**
  sites, with the site count **measured** from the agent rather than
  assumed (the test fails if the reversion is partial);
* the shape check is now **per-site**: *every* `captured.hits[...] = ...`
  assignment must be an increment, not merely *at least one*;
* the check asserts its own site count in the output, so a future
  half-reversion is visible.

### The gap this exposed

Recorded as a new OPEN gap:
`G4-a-gap-must-not-be-closed-while-its-own-evidence-`.

The platform's own rule is "a gap is closed only by a measured capability
plus a test" — but nothing checked that the test still **passes**. A
CLOSED gap whose evidence test is red is the exact state the supervisor's
own `verify()` treats as a failure, and it survived for at least two days
(2026-12-08 to 2026-12-10) because the gap tracker only checks that the
test *exists*.

### Also found: the supervisor's policy contradiction is now visible

With the G4 gate group green, the supervisor's strict gate-group check
and its lenient full-suite check no longer disagree for G4 — but the
contradiction is still there for any other gate that carries a
baselined failure. It is recorded above as remediation option 2 and has
**not** been applied: changing the supervisor's policy is a separate
decision from fixing the defects, and this window changed the defects.

## Reproduction

```sh
cd /home/muse-newapi/platform-improve
python3 tests/run.py -k g4.behavior.sim.uncrackable.l1 -v   # 1/1 PASS
python3 tests/run.py -k g4 -v                               # 80/80, 0 failed
cat /home/muse-newapi/hex-known-failing-tests.txt          # the 3 that were
```
