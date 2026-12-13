# Professional audit: core-path isolation and the revocation protocol

**Window 7, 2026-12-12.** Scope: `northstar-agent-os`, the OS-isolation path and
the revocation/authorization protocol. This audit is a **read-and-measure**
audit: every finding below is backed either by an executable probe or by a
line reference in the tree. The probes live in `scripts/audit-probes/` and
are **read-only** with respect to the repository — they build their state in
a temporary directory and mutate nothing in the tree, so running them cannot
perturb a suite that is reading the same tree.

Nothing was pushed. The audit program's files are delivered as a git bundle.

## What was set up

The repository had no static-analysis workflow at all — only
`.github/workflows/release.yml` and `test.yml`. The audit added:

| File | What it does |
|---|---|
| `.github/workflows/codeql.yml` | CodeQL `security-and-quality` over `python` and `javascript-typescript`; weekly cron plus push/PR. Does **not** fail on findings: the alert set is the deliverable, and a workflow that fails on its own alert set gets muted and stops being read. |
| `.github/workflows/scorecard.yml` | OSSF Scorecard, weekly; publishes the SARIF and **fails** below a score floor of `6.0`, and fails if no score was produced at all. |
| `.github/workflows/semgrep-trivy.yml` | Two jobs: Semgrep (the repo's own ruleset plus `p/python` and `p/security-audit`) and Trivy (`vuln,secret,misconfig` + `trivy config`). Trivy reports advisories but **fails on any secret**; an unfixable upstream CVE is a record, not a build break. The Semgrep job also **fails if any rule was skipped** — a rule that times out reports nothing and the scan still exits 0, so a green build can sit over a file the rule never looked at. |
| `.semgrep/northstar-security.yml` | Nine rules encoding the repository's own stated security invariants as patterns. |
| `scripts/check-semgrep-rules-can-fire.py` | A **plant-based** proof that every rule can fire. |

The last one is the part that makes the rest meaningful. A rule that cannot
fire on a planted defect passes the scan whether the repository is sound or
broken — it measures nothing. Each rule has a small file carrying the defect
it is written to catch, and the rule must report it on **every** planted
line. Every plant is written into one directory under a per-rule file name
and the directory is scanned **once**, with the attribution done by file
name, so a rule cannot be credited with another rule's plant. The current
state:

```
$ python3 scripts/check-semgrep-rules-can-fire.py
all 9 rules fire on every line of their planted defect
```

### The ruleset had to be tuned before it measured anything

The first working version produced **2,481 findings**. That number is
meaningless: a rule that fires on every line measures nothing. Each
over-broad rule was retargeted until the findings were signal:

| Rule | Before | After | What changed |
|---|---|---|---|
| `sandbox-guard-default-off` | 2,323 → 530 → 2,290 → 1 | 0 | The regex matched any `if something_enabled:` and then any docstring saying `allowed=False` is *data*. Narrowed to named security controls whose value is the disabling one — spelled out as AST patterns, then rewritten as a regex when the AST form timed out on the repository's largest file (see below). |
| `fail-open-on-authorization-error` | 51 | 0 | The rule was **inverted**. In this codebase `return True` means *blocked* (fail-closed), so the rule flagged 51 correct fail-closed handlers. It now requires an explicit ALLOW token (`return ALLOW`, `= allow`). |
| `delete-outside-workspace` | 153 | 39 | `$X.remove(...)` matched `list.remove`, not a filesystem delete. The first exemption ("inside a function with an `if`") exempted the whole tree. |
| `revocation-check-bypassed` | 153 MB of output | 1 | A bare-call match fires on every line. Retargeted to a named-check anchored regex. |
| `hardcoded-secret` | 10 | 0 | All ten were the detector modules' own fixtures (`secret_scanner.py`, `credential_detector.py`, `stream_guard.py`) — the detectors, not the holders. Excluded by path. |
| `shell-true` | 8 | 2 | Six were **docstrings** saying "No ``shell=True``". The rule now matches the *call*, not the prose. |
| `landlock-disabled` | 0 → 5 | 0 | It first matched the audit report's `"landlock"` key (whose value is the report, not a mode), and then the dataclass field `landlock: dict | None = None` — a report slot that is empty until a run fills it. Both are the rule reading a *mode* where there is none. |

#### `metavariable-regex` is silently ignored — the rule that nearly shipped broken

The AST form of `sandbox-guard-default-off` was written as

```yaml
pattern-either:
  - pattern: '$NAME: $TYPE = $VALUE'
  - pattern: $X.$NAME = $VALUE
  - pattern: $NAME = $VALUE
metavariable-regex:
  - metavariable: $NAME
    regex: '^(?i)(sandbox_enforced|…|landlock)$'
  - metavariable: $VALUE
    regex: '^(?i)(False|None|0|"off"|''off'')$'
```

`--validate` accepted it. The plant check accepted it. **And the rule fired
2,290 times on a two-file scan** — on `LONG_HORIZON_VERSION = "long-horizon.v1"`
and every other assignment in the file.

The cause: **`metavariable-regex` is not honoured for a metavariable that
binds to a string literal.** It is silently ignored, so the rule degenerates
into "every assignment". This was isolated with a minimal case:

```yaml
- id: t19
  pattern: $X = "$STR"
  metavariable-regex:
    metavariable: $STR
    regex: 'sk-[a-z0-9]{10,}'
```

against `KEY = "notasecret"` — the rule still reported the finding. The
constraint is not applied at all.

This is worth stating as a general lesson, because the failure mode is
silent in every direction: a `metavariable-regex` that is ignored makes a
rule fire on **everything** (noise), and a `metavariable-regex` that is
honoured but too narrow makes it fire on **nothing** (a rule that cannot
fire). Only the plant check distinguishes the two, and the plant check
passed here precisely because the rule fired — on the wrong thing.

Two consequences for the ruleset:

1. **The control names are spelled out**, one `pattern` each, rather than
   matched by a metavariable. 135 explicit patterns is the price of a rule
   whose silence means something.
2. **The disabling values are spelled out** too, for the same reason.

A second trap sat on top of the first: `pattern-not` cannot be negated
inside an `Or`, so a rule cannot exclude one shape of a `pattern-either`
branch — the exclusion has to be baked into the pattern itself. And
`pattern-not` is a **list**, not a repeated key: a repeated key is a
duplicate-key error that `--validate` reports, while a *list* is the only
form that works.

#### A rule that times out reports nothing, and semgrep exits 0

The third trap is the one that would have shipped a green build over a
blind spot.

Spelled out as **90 AST patterns**, the `sandbox-guard-default-off` rule
timed out on `components/northstar-agent-runtime/governance_bench.py`
(1.4 MB) during a full scan:

```
"errors": [
  {"code": 2, "type": "Timeout",
   "rule_id": "semgrep.northstar-sandbox-guard-default-off",
   "path": "components/northstar-agent-runtime/governance_bench.py"}
]
```

A timed-out rule reports **nothing** for that file. The file is "skipped
due to scan failures" and the scan's exit code is still 0 — the build
would have been green over a file the rule never looked at. That is the
same failure as a rule that cannot fire, reached by a different road, and
the plant check cannot see it: the plant check proves the rule *can* fire,
not that it *did*.

Two things were done about it.

**The rule was rewritten as a regex.** A regex is linear in the file's
lines; 90 AST patterns are proportional to patterns × AST nodes, and on the
largest file in the repository the difference is the whole outcome. The
regex keeps the AST form's coverage — the plant harness now plants the
attribute form (`self.mandatory_mediation = 'off'`) as well, because a
naive regex would have silently dropped it, and a rule that covers only
part of its own shapes is a rule that measures part of what it claims.

**The CI job now fails when any rule was skipped.** `semgrep ci
--no-suppress-errors` covers a rule that could not be *parsed* (exit 2),
but it does **not** cover a timeout — a timeout is a warning, and the job
still exits 0. Measured, not assumed:

```
# a rule that times out on four files
$ semgrep ci --config w7-ast-variant.yml --timeout 1 --no-suppress-errors ...
rc=0                                     # <-- the job still passes
Skipping components/northstar-agent-runtime/cli.py due to scan failures. Error: Timeout ...
```

So the workflow adds a **"No rule was skipped"** step that reads the
SARIF and fails the job if any file was skipped for a rule error. Both
directions were tested: on a clean scan the step prints `every rule ran on
every file it was asked to scan` and exits 0; on the timeout SARIF it
prints the four skipped files and exits 1.

That timeout was **load-dependent** — the same 90-pattern rule, run alone
against the same file, did not time out. That is precisely why it would
have gone unnoticed: it appears only under CPU contention, which is exactly
when a CI runner is busiest. The rule that catches it cannot be a rule
about the ruleset's content; it has to be a check on the scan's own
output.


#### What the ruleset actually reports

The scan over `components/` and `scripts/` reports **42 findings** as of
this branch's HEAD, and the same 42 come out of the baseline commit's
tree plus the P1-4 fix below — the number is a property of the ruleset and
the committed code, not of any window's uncommitted work:

```
$ semgrep scan --config .semgrep/northstar-security.yml components/ scripts/
42 findings
  northstar-delete-outside-workspace  39
  northstar-landlock-disabled          2
  northstar-revocation-check-bypassed  1
```

**This number was 44 when the report was first written.** The two findings
that came off are the two `northstar-shell-true` hits, which were **P1-4**
and which this branch has since fixed (see the finding below). The
baseline commit's tree reports 44; this branch's tree reports 42, and the
difference is exactly the fixed finding — not a change to the ruleset, not
a narrowed exclusion set, and not a rule that stopped firing. The
plant check still proves all 9 rules fire on every line of their planted
defect, so the ruleset measures the same thing it measured before.

Every one was read against the source rather than counted:

* The 39 `delete-outside-workspace` hits are all on paths the code itself
  owns — its own temporary file, its own state directory, a socket path it
  created and then removes (`socket_path.unlink()`), a lease file, an
  evidence directory. The two that were read with the most suspicion are
  sound on inspection: `plugin_load._remove_tree` refuses symlinks first
  (`_check_removable_tree` walks the tree and raises on any symlink) and
  derives its target from the admitted workspace, and
  `session_ui` opens with `O_EXCL | O_NOFOLLOW` and unlinks only the file
  it just created. The rule is a **review nudge**, not a defect list; it
  fires where destructive calls happen so a human looks, and these 39 were
  looked at.
* The 2 `landlock-disabled` hits are the **benchmark's own** probes
  (`governance_bench.py` deliberately constructs a `SandboxRequest` with
  `seccomp="off"` to test that the capdrop report is enforced when seccomp
  is off). They are the measurement, not a bypass.
* The 1 `revocation-check-bypassed` hit is a module **self-check** in
  `safr_checkpoint.py`, asserting that a denied declaration cannot be
  assessed afterwards.

So the ruleset contributes **one** live finding now (P1-4 is fixed), and
the rest is either sound-by-inspection or a deliberate probe. That is the
shape a security ruleset should have: a rule that fires 39 times on code
that is correct is a rule that has been read, not a rule that has been
tuned away.

## Findings

Severity means: **P0** = the mechanism's stated guarantee is not held and the
failure is silent; **P1** = a stated guarantee holds only in a narrower case
than the prose claims.

**Where the findings stand on this branch.** P1-3 is **fixed** (see its
section). P1-4 was fixed in the previous slice (see its section). P0-1 and
P0-2 are **not fixed** — they are blocked by the Phase 0 spec freeze and
are carried by `docs/design/core-path-p0-handoff.md`, which names each
finding, its probe evidence, and the gate that blocks the fix. P2-5 and P2-6
are **informational**: they record what is already sound, and nothing in them
was changed. No finding is reported as fixed on the strength of a partial
change.

| finding | severity | status | owner / blocker |
| --- | --- | --- | --- |
| P0-1 | P0 | open, blocked | Phase 0 spec freeze (G1, G3) — `core-path-p0-handoff.md` |
| P0-2 | P0 | open, blocked | Phase 0 spec freeze (G1, G2, G3) — `core-path-p0-handoff.md` |
| P1-3 | P1 | **fixed on this branch** | this window |
| P1-4 | P1 | fixed (previous slice) | this window |
| P2-5 | P2 | informational | — |
| P2-6 | P2 | informational | — |

### P0-1 — Lease fencing prevents the stale *write*, not the stale *effect*

`DurableRunner.execute` runs `plan.action(action_key)` first and calls
`_check_fence(owner_id)` **after** it returns
(`components/northstar-durable-run/runner.py:1092` runs the action,
`:1104` checks the fence, `:1106` appends `step.finished`).
The fence therefore proves the holder is still current *before the receipt
lands* — and the action's irreversible effect has already happened.

The repository's own test
(`components/northstar-durable-run/tests/test_runner.py::test_stolen_lease_refuses_the_stale_write_and_raises_fencing`)
proves exactly this much: `step.finished` does not land. It does not assert
anything about the effect, because the effect already ran.

**Probe** (`fence_effect_probe.py`, read-only against the tree): the
action writes a file to the world, the lease lapses mid-action and worker-b
takes over, and the run then raises `FencingError`.

```
fence raised          : FencingError
step.finished landed  : False
history               : ['run.created', 'run.started', 'step.planned', 'step.started']
EFFECT SURVIVED TAKEOVER: True -> EFFECT APPLIED BY worker-a

VERDICT: the stale holder's effect is still in the world after the fence refused its write.
```

This is the gap the repository's own design review already names
(`docs/gap-design-review.md`, Gap 1 finding 2): *"post-effect fencing alone
prevents stale recording, not the effect."* The audit's contribution is the
executable proof, and the observation that the current test **reads** as if
the guarantee were held — a reviewer reading
`test_stolen_lease_refuses_the_stale_write_and_raises_fencing` would
reasonably conclude the stale holder did nothing.

**Consequence.** Two workers can both apply an effect for the same step.
The ledger is correct about *who recorded what*; it says nothing about *who
applied what*.

**What would close it.** The fence must be checked at the effect boundary,
not after it: the action has to present the fencing token to whatever
performs the effect, and the effect's owner must validate it at commit. For
effects that cannot be rolled back, the design needs the "effect happened,
receipt did not" case answered explicitly (queryable / idempotent /
irreversible-unknown), the way `tool_ledger.py` already classifies its own
three-state reconcile.

### P0-2 — Revocation is checked at admission only; a scope revoked mid-effect is not enforced

The revocation protocol's claim is that a revoked scope is denied *at the
operation*. The implementation checks it *before* the gate decides and then
runs the effect with no further check.

* `GovernedActionRunner.run` consults the deny dispatcher once, at
  `components/northstar-agent-runtime/governed_action_runner.py:452-454`,
  inside the gate phase.
* The executor is then invoked at
  `components/northstar-agent-runtime/governed_action_runner.py:642`
  (`result = run_executor(tool, tool_args)`), **outside** the lock, with no
  revocation check between the check and the effect.
* The scope-qualifier check (`_check_scope`) is in the same place, and is
  likewise a single admission-time read.
* The prose is explicit about the admission semantics and equally explicit
  that it is admission: *"every dispatch consults the sealed deny … before
  the gate decides, so a revoked scope never reaches the gate"*
  (`components/northstar-agent-runtime/loop.py:256-262`, the `deny_store_path`
  docstring). That claim is **true**. The stronger claim — that the
  revocation is enforced at the operation — is what the protocol needs and
  what is missing.

**Probe** (`revocation_effect_probe.py`, read-only against the tree): the real
`GovernedActionRunner`, a real `DenyStore`, a real `DenyDispatcher`. The
effect starts, the host revokes the scope while the effect is in flight, and
the effect completes.

```
admission result   : executed
revocation landed  : True
effect completed   : True

VERDICT: the scope was revoked while the effect was in flight, and the
         effect ran to completion anyway.  Revocation is checked at
         ADMISSION only; there is no check at the operation.
```

The probe's control matters: with the tool *not* in the gate's allow-list,
the dispatch is blocked at `authorize` and the effect never runs — so the
blocking the probe observes is the permission gate's, not the revocation's.
The revocation changes nothing about an admitted effect.

**Consequence.** A host that revokes a scope mid-run believes it has stopped
the agent. It has stopped *new* admissions of that scope. An effect already
in flight completes, and nothing in the trail distinguishes "ran under a
valid grant" from "ran under a grant revoked 200 ms earlier". The sealed
ledger records `outcome="executed"` for both.

**What would close it.** Either (a) admission is declared the
linearization point and the user-facing guarantee is restated as "an
admitted effect may complete" — with the revocation's epoch recorded next
to the effect so a reviewer can tell the two apart; or (b) the adapter that
performs the effect owns it, shares a lock/lease with the revocation, and
the revocation waits for a drain acknowledgement. `docs/gap-design-review.md`
Gap 3 finding 1 already asks for exactly this choice; it has not been made.

### P1-3 — FIXED on this branch: the effective isolation class is a first-class, host-acknowledged property

**Status: fixed.** The finding below is the original text; the fix and its
evidence follow it.

#### The finding

`tools/os_sandbox.py` is honest about the two backends:

* `bwrap` gives OS isolation (namespace, read-only binds, unshared net).
* `process` gives **cwd pinned and env scrubbed, but the host filesystem is
  still reachable** — `tools/os_sandbox.py:1120-1123` says so in the
  `base_detail` string.

`probe_capabilities` picks `preferred = "bwrap" if usable else "process"`
(`tools/os_sandbox.py:341`), and `resolve_backend("auto")` returns that
preferred backend. `shell_backend` defaults to `"auto"`
(`components/northstar-agent-runtime/loop.py:280`). So **on a host without
working bubblewrap, the default runtime runs agent-chosen commands with no
filesystem isolation at all**, and the isolation label the runtime reports
in its init record is `"process"`
(`components/northstar-agent-runtime/loop.py:2279-2287`).

This is disclosed, not hidden — `doctor.py` warns ("host FS reachable"), and
the sandbox's own error strings refuse the cases that would over-promise
(`landlock='on'` without Landlock → refuse; narrowed pledges without
Landlock → refuse; `network=true` → refuse). The fail-closed discipline
around the *individual* controls is good.

What is missing is at the **product** level: nothing in the runtime's
construction path requires that the run's isolation class is what the caller
believed. `shell_backend="bwrap"` fails at construction
(`loop.py:453-461`) — that is the right behaviour — but `shell_backend="auto"`
never fails; it silently becomes `process`. A host that asked for "auto" gets
"whatever this host can do", and the difference is a filesystem boundary, not
a performance knob. The report line is `"isolation": "process"`, buried in an
init record.

**What would close it.** Make the effective isolation class a first-class,
host-visible property that the host must acknowledge — the same shape the
runtime already uses for `shell_backend="bwrap"` (fail at construction). A
host that wants `process` should have to say so, exactly as it has to say
`--allow-tool Shell` to get the Shell tool at all.

#### A measurement that corrected the premise

The finding said the process backend means "no filesystem isolation at all".
**That is only true on a host without Landlock**, and the difference is a
filesystem boundary rather than a detail. Measured on this host
(`components/northstar-agent-runtime/tools/os_sandbox.py`, a file outside the
workspace read by the sandboxed command):

| host | effective boundary |
| --- | --- |
| bubblewrap usable | OS isolation (mount + network namespace) |
| no bubblewrap, **Landlock present** | a **real filesystem boundary**: reading the host file returned `Permission denied` |
| no bubblewrap, **no Landlock** | **no filesystem boundary**: the host file was read |

So the danger P1-3 describes is narrower than the text says — but the
*silence* is exactly as described. `auto` still became `process` with nobody
acknowledging it, and the init record's `"isolation": "process"` could not
tell "filesystem-confined" from "unconfined". The fix below therefore
resolves a **class**, not a backend.

#### The fix

A new first-class property, `shell_isolation`, on `RuntimeConfig`, and a
resolver in the sandbox:

| file | what changed |
| --- | --- |
| `components/northstar-agent-runtime/tools/os_sandbox.py` | `ISOLATION_CLASSES = ("os", "fs", "none")`, the ladder `ISOLATION_LADDER = ("none", "fs", "os")`, `resolve_isolation_class(...)`, `isolation_class_at_least(...)`, `isolation_class_detail(...)`, and `isolation_class` on `SandboxResult`. |
| `components/northstar-agent-runtime/loop.py` | The `shell_isolation` config field, its construction-time check, the class in the init record, and the class in the services dict so the tool sees it. |
| `components/northstar-agent-runtime/tools/shell.py` | The call-time check, and the class in every tool result and in the render line. |
| `components/northstar-agent-runtime/cli.py` | `--sandbox-isolation {auto,os,fs,none}`. |
| `components/northstar-agent-runtime/doctor.py` | The status line names the class. |
| `components/northstar-agent-runtime/tests/test_isolation_class.py` | The teeth (new). |

**The rules.**

1. The class is **resolved** from the host, never asserted: `bwrap` → `os`;
   the process backend → `fs` with Landlock, `none` without it (and `none`
   when the operator sets `--landlock off`, because the class follows the
   setting, not the kernel).
2. The class is a **ladder**, weakest first: `none` < `fs` < `os`. An
   acknowledged class is a **minimum** — a host that asked for `fs` and got
   `os` was not downgraded.
3. `auto` (the default) **requires at least `fs`**. A host whose effective
   class is `none` is **refused at construction**, with the way out named in
   the message. A run that cannot execute any command is not affected:
   there is no boundary to promise, and refusing it would be refusing a
   read-only analysis over a setting that cannot affect it.
4. A host that names a class gets a **refusal** when this host cannot
   deliver it — the same shape as `bwrap` on a host without bubblewrap.
5. The class is **re-checked at the call**, because the host's capabilities
   can change between construction and execution, and because a host
   approval callback may approve a mutating call that construction could
   not foresee.
6. The class is **reported**: the init record's `sandbox.isolation_class`,
   every Shell tool result's `isolation_class`, the `class=…` in the render
   line, and the doctor / dry-run status line.

**The teeth** — `components/northstar-agent-runtime/tests/test_isolation_class.py`,
**31 tests**:

```
$ python3 -m pytest -q tests/test_isolation_class.py
31 passed
```

Every expectation is hard-coded: the ladder is pinned to
`("none", "fs", "os")`, the default floor to `"fs"`, and the refusals to
their message text.

**The revert check** — each mutant was applied to a copy, the teeth run
against it, and the copy deleted:

| mutant | result |
| --- | --- |
| the construction-time class gate disabled (`if False and not isolation_class_at_least(...)`) | **5 failed**, 26 passed |
| the call-time class gate disabled (same mutation in `tools/shell.py`) | **1 failed**, 30 passed |

Neither mutant is left in the tree.

**The cost, stated plainly.** Four existing configurations had to name the
class they accept, because they turn the path layer off or pin the process
backend: `tests/test_verification.py`, `tests/test_systemd_scope.py`,
`tests/test_code_tools.py` and `tests/test_code_cli.py` (which passes
`--sandbox-isolation none`), and the five governance-bench cases that run
the process backend. That is the fix working: those runs now say what
boundary they are getting instead of inheriting one by default.

### P1-4 — Two `shell=True` sites execute host-declared command strings

`components/northstar-agent-runtime/long_horizon.py:583` and `:716`:

```python
completed = subprocess.run(  # noqa: S603 - the command comes from the host plan
    command,
    shell=True,
    cwd=str(self.workspace),
    ...
```

and

```python
completed = subprocess.run(  # noqa: S603 - the command is host-declared
    check.command,
    shell=True,
    ...
```

Both are reached only from a caller-supplied plan or a caller-supplied
`AuditCheck.command`, and the surrounding prose says the commands are
host-declared. So the *trust boundary* is the host, not the agent — which is
why this is P1 and not P0. But two things make it worth stating:

1. The `ExecutorBackend`'s docstring calls the module "the default Executor
   backend runs shell commands in a workspace", and the loop's
   `plan` callback is a `Callable[[RoundState], StepPlan]` — a host
   callback. In this repository the host *is* the trust boundary, so a
   `shell=True` on a host-declared command is not a defect today.
2. The `long_horizon` loop is **not reachable from a production entrypoint**:
   `LongHorizonLoop` is constructed nowhere outside the tests
   (`grep -rn "LongHorizonLoop(" --include=*.py .` returns only
   `components/northstar-agent-runtime/tests/`). The module is registered in
   `runtime_registration.py` as a capability, and referenced by
   `durable_resume.py`, `state_budget.py` and `horizon_gate.py` in
   **prose only** — none of them import it.

So the exposure today is: a module whose whole purpose is to run shell
commands, with no production caller, exercised only by tests. The finding
is that the pattern is *established* in a module named "the agent runtime's
long-horizon harness" — and the repo's absorption priority is
**red-team attack > blue-team defense**, so this module is exactly the kind
of thing that gets wired up later without re-reading the `# noqa` comment.

**What would close it.** Use an argv list instead of a shell string, or make
the shell explicit in the type (`AuditCheck.shell: bool`) so that the
injection surface is named at the call site rather than implied. If the
shell must stay, the rule belongs in the checks: `northstar-shell-true` is
already the Semgrep rule for it, and it fires on exactly these two sites.

#### P1-4 is FIXED on this branch

The first of the two options was taken, and the second was rejected
because it keeps the surface: making the shell explicit at the call site
still leaves a shell to inject into.

**The contract.** A declared command — `StepPlan.commands` and
`AuditCheck.command` — is an **argv line, not a shell script**. It is split
with `shlex.split(..., posix=True)` and executed **without a shell**. The
consequence is not a smaller blast radius but an absent one: the shell
never sees the string, so the shell's *syntax* is never available to it.
`;`, `&&`, `||`, `|`, `&`, `$(...)`, backticks and redirections are
literal argument text, not operators. `true; touch /tmp/pwned` becomes the
argv `("true;", "touch", "/tmp/pwned")` — three arguments to a program
named `true;`, which does not exist, and no file is created.

**Before → after, per site.**

| Site | Before | After |
|---|---|---|
| `long_horizon.py:583` (executor) | `subprocess.run(command, shell=True, …)` | `subprocess.run(list(split_command(command)), shell=False, …)` |
| `long_horizon.py:716` (auditor's check) | `subprocess.run(check.command, shell=True, …)` | `subprocess.run(list(split_command(check.command)), shell=False, …)` |

**Where the contract is stated, so a caller sees it:** the module
docstring's new "Command contract" section; `StepPlan`'s docstring;
`AuditCheck`'s docstring; `ExecutorBackend`'s docstring; `AuditorBackend`'s
docstring; and the public `split_command()` function, whose docstring is
the normative statement of the rule. The module version pin moved
`long-horizon.v1` → `long-horizon.v2` (the shape of every record is
unchanged, so the *schema* pin did not move), and the two backend
identities moved `executor.shell.v1` → `executor.argv.v2` and
`auditor.commands.v1` → `auditor.argv.v2` — the latter because
`backend_id` is persisted as the session checkpoint's `provider` label,
and a label that says "shell" would be a lie after the fix.

**A shell is still available, deliberately and visibly.** A caller that
wants one names it: `sh -c "<script>"` is the argv
`("sh", "-c", "<script>")`. The injection surface is then the caller's
and it is at the call site, not implied by the shape of a string.

**The teeth, and the revert check.** Two tests in
`components/northstar-agent-runtime/tests/test_long_horizon_shell_free.py`:

* a **guard** that parses the module's source with `ast` and refuses any
  `shell=True` keyword argument, anywhere in the file (source, not
  namespace: `subprocess.run`'s `shell` parameter defaults to `False`, so
  a call that *omitted* the argument would be shell-free at runtime while
  a call that *passes* `shell=True` is caught only by reading the text);
* a **behavioural** test that a metacharacter payload does not execute
  the injected command — asserted about the *file's existence*, not about
  the step's verdict, because a step that failed loudly would still have
  executed the injected command. There is one for the executor and one for
  the auditor's check (a different caller, and the half that decides
  whether a round becomes trusted state), plus one that sweeps the whole
  metacharacter class.

Both were run against the **pre-fix module** and both fail there: the
guard reports the two `shell=True` sites, and the behavioural test watches
the payload's file get created. That check was run in a scratch tree
holding `git show HEAD:…/long_horizon.py` and the new test file, and it
was confirmed that the reverted module was the one imported (14 failed
assertions, 10 tests). The mutant was not left in.

The sweep covers the whole metacharacter class and not one payload: the
separator forms (`;`), the conditional forms (`&&`, `||`), the pipe, the
background form, the two substitution forms (`$(…)`, backticks), the
redirection form, and the two **whitespace** separators a shell honours —
a newline and a tab. The last two were added after the first pass of the
sweep missed them: under the old `shell=True` a newline separated
commands, so `true\ntouch <file>` ran the payload. Under the argv
contract they are inert, because `shlex.split` turns the newline into a
word separator and the payload's words become *arguments* to `true`.

**The teeth found two things in the module that were not in the plan.**
A missing program (`FileNotFoundError`) had to become a failed step rather
than an exception out of the executor — under `shell=True` it was exit 127,
a failure, and the argv form would otherwise have taken the loop down with
it. And `exit` is a shell **builtin**, not a program: the argv form has no
`exit` to find, which is a real behaviour change and is stated as one
below.

**The migration, and what it cost.** Three existing test commands used
shell syntax and could not survive the argv form:

* `printf 'MARKER\n' > marker.txt` and `printf 'fixed\n' > artifact.txt`
  / `printf 'broken\n' > artifact.txt` became
  `sh -c 'printf MARKER > marker.txt'` — the redirection is shell syntax,
  so the command now names the shell explicitly.
* `exit 3` became `sh -c 'exit 3'` — `exit` is a shell **builtin**, not a
  program, so the argv form has no `exit` to find.

The second of those is a real behaviour change, and it is worth stating
plainly: **a shell builtin is no longer directly reachable.** `exit`,
`cd`, `export`, `set`, `.` and the other builtins are reachable only by
naming `sh`. The alternative — resolving builtins some other way — would
have put a shell back into the picture under a name that does not say
"shell", which is the failure this finding is about. The compensating
change is that a **missing program is now a failed step, not a crash**:
under `shell=True` a missing program was exit 127 (a failure); under the
argv form `subprocess.run` raises `FileNotFoundError`, so the executor
catches `OSError` and reports the step as failed with evidence, and the
auditor reports the check as failed — never as a pass. A check that
could not be run has not passed.

### P2-5 — `os/` does not exist as a directory; the "os isolation" path is `tools/os_sandbox.py`

The brief asked for a core-path audit of "`os/` isolation". There is no
`os/` directory in the repository. The design documents that describe one
(`docs/os-implementation-plan.md`, `docs/process-supervisor-contract.md`,
`docs/capability-ipc-brokers.md`, `docs/resource-accounting.md`,
`docs/agent-os-process-model.md`, `docs/gap-design-review.md`) are **untracked
drafts**. The implemented isolation path is
`components/northstar-agent-runtime/tools/os_sandbox.py` (1,295 lines), with
`tools/seccomp.py` for the BPF filter and `tools/shell.py` for the tool
surface.

This is recorded so that the audit's scope is unambiguous: the findings above
are about the **implemented** path, not about the drafts.

### P2-6 — The seccomp BPF-program offset bug class is handled, and the handling is commented

Worth recording because it is a bug class the audit was primed to look for
(bwrap reads a BPF program from an fd's **current** offset; a missing
`seek(0)` makes `prctl` fail `EINVAL`, which is misreported as "this kernel
has no `CONFIG_SECCOMP_FILTER`").

* `tools/os_sandbox.py:1023` rewinds the filter file before handing it to
  bwrap, with the comment naming the reason.
* `tools/seccomp.py`'s `_PRCTL_LOADER` passes the BPF program **in memory**
  via base64 in argv — there is no fd, so the offset bug class does not apply
  there at all.

### The semgrep gate is a ratchet, not a red build

`semgrep ci --error` fails the job on findings. The repository's own
ruleset reports **42 findings** on code that predates it (they are the
triaged findings above), so a workflow that is red on its first run gets
muted — which is worse than no workflow. The job therefore runs with
`--baseline-commit` pinned to the commit the ruleset was introduced on, so
it fails only on **new** findings. The baseline is a literal commit hash in
the workflow file, not a repository variable: a variable can be changed by
anyone with write access, and a baseline that moves on its own absorbs
exactly the findings it is supposed to catch.

The mechanism was verified in a fresh clone at the baseline commit, with
the **final** ruleset, in all three directions that matter:

```
# 1. a benign edit to a file that ALREADY has baseline findings
#    -> the pre-existing hits are not re-reported
$ semgrep ci --config .semgrep/northstar-security.yml \
    --baseline-commit d642b483... --sarif --output sg3.sarif
rc=0
Findings: 0 (0 blocking)

# 2. one new shell=True committed on top
#    -> the new finding is located and the job fails
$ semgrep ci ... --baseline-commit d642b483... --sarif --output sg4.sarif
rc=1
Findings: 1 (1 blocking)
FINDING: semgrep.northstar-shell-true
         components/northstar-agent-runtime/long_horizon.py line 1308
```

Direction 2 was run twice, on two different files: once on a brand-new file
(`w7_probe_defect.py`, "Targets scanned: 1", `rc=1`) and once appended to
`long_horizon.py`, a file that already carries two baseline findings. In
both cases the job failed **and** reported the new finding — so the ratchet
is not merely "the build is red when something changes".

One trap is worth recording, because it makes a passing gate look like a
passing *test*: with `--baseline-commit` equal to the checked-out HEAD,
`semgrep ci` is a **diff scan** and reports `Targets scanned: 0` — it
examines no files at all and exits 0. That is correct behaviour (there is
nothing new), and it is also indistinguishable, from the exit code alone,
from a gate that is not working. The direction-1 test above therefore has
to include a *behaviour-changing* commit somewhere in the history, or the
"no new findings" result proves nothing. Direction 2 is what actually
establishes that the gate bites.

The plant harness (`scripts/check-semgrep-rules-can-fire.py`) is excluded
from the scan by path, because it holds every planted defect **in source
form** — scanning it reports the plants, which is the whole point of the
file. The exclusion is passed by every invocation, and the ruleset says so
in a comment, so an invocation that forgets it fails loudly rather than
quietly reporting phantom findings. Measured, the file alone reports **3**
(the three plants whose text is also a live pattern — `allow_all=True`, an
`EXTERNAL_ACCEPTED` status, and the `sk-…` literal); the other six plants
are string fragments that the AST rules cannot see until the harness writes
them to disk. So the exclusion is worth **3** phantom findings, not 9.

## What is sound

Stating this matters as much as the findings: a review that only lists
defects is not a review.

* **`_validate_request` is fail-closed throughout.** It rejects `network=true`
  outright; bounds argv and env size; requires `cwd` under `workspace` after
  `realpath` + `relative_to`; refuses `seccomp='on'` off Linux; refuses
  `landlock='on'` without Landlock; refuses a narrowed pledge set without
  Landlock or with seccomp off. No silent downgrades anywhere.
* **The deny dispatcher fails closed and records before it reads.**
  `DenyDispatcher.check` writes the refusal row *before* the lookup, so
  "no row" never reads as "nothing was denied"; a store that cannot be
  opened produces a denial
  (`components/northstar-agent-runtime/deny_hotpath.py:692-740`).
* **The governed-action gate order is right**: declare → deny-hotpath →
  scope-qualifier → authorize → assess → bash-parser → execute, with the
  executor outside the lock and the assess gate verifying the arguments have
  not changed since authorize time.
* **`LeasedTaskClaim._check_token` is sound write-time fencing**: it refuses
  when the task is not `STATE_LEASED`, when the presented token ≠ the
  current token, or when the lease has expired, and it changes nothing when
  it refuses.
* **`DurableRunner._append` fences every write inside an epoch** — every
  append proves it still holds the current token before it touches the
  stream.

Every one of these is a correct fail-closed implementation. The findings
above are about **where** the boundary is drawn, not about a missing check.

## The one-line summary

Both P0 findings are the same shape: the repository's controls are real and
fail-closed, and they are all placed at **admission**, while the guarantees
the design documents state are about the **effect**. The fence refuses the
stale receipt but not the stale effect; the revocation refuses the new
admission but not the admitted effect. Nothing in the tree distinguishes the
two, and the sealed ledger records both as `executed`.

The two P1 findings were a different shape, and they are now fixed: the
controls were sound but the **product** did not require the host to
acknowledge what it was getting. A run that got no filesystem boundary said
`"isolation": "process"`, which is true and useless — the host filesystem
was reachable and the label could not say so. The isolation class is now a
first-class property that is resolved from the host, reported everywhere, and
refused unless the host names it.

## The CI supply chain

The findings above are about the runtime. The **CI** had the same class of
defect, and it is recorded separately, in
[`ci-supply-chain-audit.md`](ci-supply-chain-audit.md).

The sharpest of them: `ossf/scorecard-action@v2` named a ref that does not
exist in that repository — no `v2` tag, no `v2` branch — so the Scorecard
workflow **could not start**. The runner resolves the exact ref and fails
when it is absent; nothing is downloaded and no action code runs. A workflow
that has never run is a workflow whose breakage nobody has seen, and this one
had never been on `main`.

The rest is the ordinary supply-chain posture: every third-party action was
pinned to a mutable tag, the Semgrep container was pinned to `:latest`, and
every checkout left the job token in `.git/config` for the whole job. All
four are now pinned to an immutable reference, the checks that keep them
pinned are a **CI step** rather than a tool somebody remembers to run, and
the audit record carries the teeth.

**A second pass found more, and they were worse.** The pin gate settles
where a CI step points; it says nothing about what the step *asks* for. The
second pass read each workflow against the upstream action's own source at
the pinned SHA, and found nine more defects that a pinned workflow can carry
without anyone noticing: the CodeQL workflow passed `language:` to an action
that declares `languages:` (ignored), passed a *file name* where the action
wants a *directory*, and pointed the upload at a file that the action never
writes; the SARIF uploads had no `security-events: write`, so the scan
measured and the result was dropped; the Semgrep job's secret made
`semgrep ci` exit 2 before it scanned anything; the Trivy job ran a binary
the runner image does not carry; and the Scorecard job's `run:` step made
the Scorecard API refuse the published results — silently, because the
refusal is only a warning. All nine are fixed, and a second CI gate now
settles the class. The record is in
[`ci-supply-chain-audit.md`](ci-supply-chain-audit.md), under CI-16 through
CI-24.

## Reproducing this

```bash
# the ruleset proves it can fire
python3 scripts/check-semgrep-rules-can-fire.py

# the scan -- this is the exact command the numbers above come from,
# and it must report 42 findings and NO errors in the scan's `errors`
# array. (An error there means a rule timed out and reported nothing
# for that file; see "A rule that times out reports nothing" above.)
semgrep scan --config .semgrep/northstar-security.yml \
  --no-git-ignore --max-target-bytes 2000000 --timeout 30 \
  --exclude '**/tests/**' --exclude '**/build/**' \
  --exclude '**/benchmarks/**' --exclude '**/examples/**' \
  --exclude '**/research/**' --exclude '**/docs/**' \
  --exclude 'scripts/check-semgrep-rules-can-fire.py' \
  components/ scripts/

# the two P0 probes
python3 scripts/audit-probes/fence_effect_probe.py
python3 scripts/audit-probes/revocation_effect_probe.py

# the P1-4 teeth: no shell=True in the module, and a metacharacter
# payload does not run
python3 -m unittest discover \
  -s components/northstar-agent-runtime/tests \
  -p 'test_long_horizon_shell_free.py'

# the P1-3 teeth: the isolation class is resolved, acknowledged, and
# refused without an acknowledgement (31 tests)
python3 -m pytest -q \
  components/northstar-agent-runtime/tests/test_isolation_class.py
```

The exclusion set matters, and not only for speed: dropping the harness
exclusion raises the scan's count from **42** to **45**, because the
harness file itself carries three of its plants in source form. The
`docs/` exclusion, by contrast, changes **nothing** here — there is no
`docs/` directory under `components/` or `scripts/`, so it excludes no
target. Both facts were measured rather than assumed, after the count
moved from 44 to 42 when P1-4 was fixed. The number quoted in this
report is the one from the command above.

The probes live in `scripts/audit-probes/`. They only ever **read** the
tree and write into a temporary directory, so they can be run against the
checkout directly — no copy is needed, and running them cannot perturb a
suite that is reading the same tree. They also accept a path argument, so
they can be pointed at a copy if a reader prefers that:

```bash
python3 scripts/audit-probes/fence_effect_probe.py
python3 scripts/audit-probes/revocation_effect_probe.py
python3 scripts/audit-probes/fence_effect_probe.py /path/to/a/copy
```
