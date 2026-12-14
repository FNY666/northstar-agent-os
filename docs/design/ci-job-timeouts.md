# CI job timeouts

## The rule

> **Every CI job in every workflow under `.github/workflows/` declares a
> `timeout-minutes`.**

A GitHub Actions job that declares no `timeout-minutes` inherits the
platform default of **360 minutes**. A step that hangs — a `pip install`
that stalls on a dead index, a test suite that blocks on a socket, a
`node --test` that never returns — therefore burns six hours of CI
before GitHub cancels the job and reports anything. On a runner fleet
that is six hours of paid capacity spent on a job that will fail anyway.

**The rule was once scoped to one file**, and the scope was the defect:
it said *every CI job in `.github/workflows/test.yml`*, and so the guard
read `test.yml` and enforced the rule over its four jobs and over
nothing else. The repository has six workflows and eleven jobs, and the
one that was left unbounded was `release.yml`'s `release` job — the
only job with `contents: write`, the one that creates the GitHub
Release and attaches the published wheels. See
`docs/design/ci-supply-chain-audit.md`, CI-29.

## What the workflow looked like

Measured on this branch, before the fix:

| job | steps | declared timeout | effective timeout |
|---|---|---|---|
| `egress-sidecar` | 4 | `5` | 5 min |
| `test` | 23 | **none** | **360 min** |
| `agent-runtime` | 11 | **none** | **360 min** |
| `documentation` | 7 | `15` | 15 min |

Two of the four jobs were unbounded, and they are the two largest: the
`test` job runs every sidecar and contract component's compile, unit
and packaging steps, and the `agent-runtime` job runs the runtime's
21,352-test pytest suite plus the 13-guard invariant verification.

**And one job in another file was unbounded too**, and nothing looked
at it, because the guard read this one file. The complete picture
across the repository's six workflows, before the second fix:

| workflow | job | declared timeout | effective timeout |
|---|---|---|---|
| `clusterfuzzlite.yml` | `fuzz` | `10` | 10 min |
| `codeql.yml` | `analyze` | `60` | 60 min |
| **`release.yml`** | **`release`** | **none** | **360 min** |
| `scorecard.yml` | `analysis` | `15` | 15 min |
| `scorecard.yml` | `floor` | `5` | 5 min |
| `semgrep-trivy.yml` | `semgrep` | `20` | 20 min |
| `semgrep-trivy.yml` | `trivy` | `20` | 20 min |
| `test.yml` | `egress-sidecar` | `5` | 5 min |
| `test.yml` | `test` | `30` | 30 min |
| `test.yml` | `agent-runtime` | `45` | 45 min |
| `test.yml` | `documentation` | `15` | 15 min |

The repository already had the convention and the precedent —
`egress-sidecar` declares `timeout-minutes: 5` and
`tests/test_egress_ci.py` pins that value — but nothing covered the
workflow as a whole. The precedent was the only thing that stopped
the pattern from spreading.

## How the limits were chosen

Each limit is set well **above** the job's measured workload on this
host, so a slower GitHub runner cannot produce a false failure, and
well **below** 360 minutes, so a hang is bounded. The measured
workloads:

| job | measured workload | limit | headroom |
|---|---|---|---|
| `egress-sidecar` | 4.5 s | 5 min | unchanged |
| `test` | ~3 min | **30 min** | 10× |
| `agent-runtime` | ~8 min | **45 min** | 5.7× |
| `documentation` | 64.4 s + 6.1 s | 15 min | unchanged |
| `release` (in `release.yml`) | 3.2 s + 14.7 s (six wheels) + 7.6 s + 0.2 s | **15 min** | unchanged |

The `agent-runtime` job's 8 minutes is the sum of two measured runs:

* the runtime's pytest suite: 31,435 passed / 27 failed / 14 skipped /
  1,020 subtests in **404.48 s** (6m44s);
* `tools/verify_invariants.py`: **66.87 s** across 13 guards, each of
  which already carries its own inner `timeout=300`.

That second figure was **5m06s** before CI-38, and the 5m06s was not a
workload: the harness took its baseline over the **whole** suite, which is
404.48 s against its own inner `timeout=300`, so the baseline **always**
timed out and the step was running a timed-out copy of the suite it was
already running. CI-38 gives each guard a baseline over **its own pattern**
instead, and the whole step now measures **66.87 s** — the same 13 guards,
each still bounded by its own `timeout=300`.

So 45 minutes is roughly 5.7× the measured wall clock, leaving room for
a runner materially slower than this host.

The workflow contains **no failure-masking patterns** — no
`continue-on-error`, no `|| true`, no `--skip`, no `--exit-zero` — so
the limits cannot hide a failure; they can only end a job that has
already stopped making progress.

## The guard

`tests/ci_job_timeouts.py` holds the detector; `tests/test_ci_job_timeouts.py`
holds the guard and the detector's own tests.

The detector lives in a module rather than in the test file because the
mutant probe mutates a *module* and reruns the slice's tests, and a
test file is excluded from the probe by name. A guard whose logic lives
entirely inside a test file cannot be mutation-probed at all — the
probe skips it.

### Reading the workflow

The detector does **not** parse YAML, and that is a deliberate choice:
the repository's tests carry no YAML dependency. Instead it reads the
`jobs:` mapping with an indentation-aware reader, because three
properties of this workflow make the naive readings wrong:

1. **`on:` is not `jobs:`.** The workflow's trigger block carries `push:`
   and `pull_request:` indented exactly like job names. A reader that
   scans the whole file for two-space-indented keys reads two triggers
   as jobs. The detector therefore scopes itself to the region under
   the top-level `jobs:` key.

2. **A job's own keys are one level below its header, not a fixed
   column.** The detector finds each job's header at the shallowest
   indentation of the `jobs:` region and reads the job's own keys at
   the next level down.

3. **A step-level `timeout-minutes` is not a job-level one.** GitHub
   allows `timeout-minutes` on a step, and a step's keys are two levels
   below its job's. A reader that looked for the key anywhere in the
   job's text would let a step-level value bound a job whose other
   steps are unbounded. The detector only accepts a value at the job's
   own child indentation.

Two independent checks back this up:

* the crafted-workflow tests, which pin each of those three properties
  against a hand-built workflow; and
* a cross-check against **PyYAML** — an independent implementation of
  the same question — which asserts that the detector's timeouts and
  step counts equal the parser's for the real workflow. The test
  skips when PyYAML is absent, so no new dependency is introduced.

### Reading every workflow

The detector originally read **one file**, and the second fix made it
read every workflow in `.github/workflows/`. Four functions answer the
rule's question about the repository rather than about one file:
`all_job_names()`, `all_jobs_without_timeout()`,
`all_jobs_with_nonsensical_timeout()` and `all_effective_timeout()`.
Every report is keyed `"<workflow file>:<job>"`, so a report names the
file the job is in — "a job declares no timeout" is not actionable
without it.

The cross-check against a real YAML parser is applied to **each**
workflow for the same reason: one workflow is not enough to make the
argument that the indentation-aware reader agrees with an independent
implementation.

### The crafted-input tests

The repository-level checks read the real workflows, which — once the
fix lands — declare a timeout everywhere. On their own they could not
tell a working detector from one that never fires. The crafted tests
therefore pin:

* a job without a timeout is named;
* a timeout belongs to its own job, and is not attributed to another;
* a job without a timeout inherits the 360-minute default;
* a zero or a negative timeout is reported as nonsensical;
* a step-level timeout does not count as a job timeout;
* the step count is read correctly;
* a workflow with no jobs yields no missing timeouts;
* a job whose only key is its own name still counts as a job;
* `timeout-minutes: "30"` and `timeout-minutes: soon` are not read as
  declared bounds;
* **empty input does not raise** — an empty workflow, a comment-only
  workflow and the empty string all yield no missing timeouts.

The last group is the one that keeps the rule usable: a detector that
raises on empty input cannot be called on a file that is not there.

## What did not change

* No job's steps, commands, or ordering.
* No component's source.
* No version change, no tag, no release, no push, no merge.
* The **limits** of the ten jobs that already declared one. The `release`
  job gained a limit; nothing else moved.
