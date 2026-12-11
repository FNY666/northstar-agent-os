# Agent-text ablation — December 2026

This is the harness that produced the ablation in
`docs/design/agent-text-audit.md`.  It is kept in the repository so the
measurement can be re-run and re-checked rather than taken on trust.

## What it measures

Whether the repository's agent-facing text changed any outcome.  Three
conditions, each run three times against real tasks from the offline
code-task pack:

| Condition | Instructions |
|---|---|
| `A-full` | the root instructions plus the skill catalogue |
| `B-domain` | the skill catalogue only |
| `C-minimal` | one paragraph, no skills |

The score is the task pack's own evaluator replayed against the
delivered patch: the public checks' fractional credit (50) plus the
hidden suite's (50).  A separate blind judge scores the same artefact
with every identifier stripped, and the leak audit reads the runtime's
own transcript for which files were actually **opened** rather than
merely listed.

The pruning rule was fixed **before** any run:

> The larger text set is deleted unless its median score is at least 2
> points above the smaller text set's median.

## What is here

| File | What it is |
|---|---|
| `ablation.py` | The task specs, the score function, the pre-registered rule. |
| `run_condition.py` | One run: build the condition, run the agent loop, score the patch. |
| `drive_ablation.py` | The driver.  `--only` selects disjoint run keys for parallel workers. |
| `merge_workers.py` | Merges the workers' raw files; refuses a key that appears twice. |
| `scorecard.py` | The scorecard: medians, the rule's verdict, the never-opened list. |
| `blind_judge.py` | The independent judge, and the blinding it applies. |
| `messages_provider.py` | The Messages API transport, in place of an SDK. |
| `model_channel.py` | The scriptable model channel the judge uses. |
| `textsets/` | The pre-pruning text snapshot the conditions are built from. |

## The text snapshot

`textsets/` is byte-identical to commit `cfd554fb`, the last commit before
the audit's pruning.  The conditions read the snapshot, never the live
files: if they read the live files, the audit's own step 2 would change
the experiment halfway through it, and the arms would no longer differ
only in the text that was measured.

The commit named here is one that is in this branch's history, so a
reader who clones the delivered bundle can check the claim; `80d8eef6`
carries the same blobs but lives on another branch, and a bundle carries
one branch's history.

## Running it

Credentials come from the environment (`ANTHROPIC_API_KEY` or
`ANTHROPIC_AUTH_TOKEN`, and `ANTHROPIC_BASE_URL`); nothing is written to
disk.

```sh
# One condition, one replicate.
python3 drive_ablation.py --tasks py-sec-001-archive-path \
    --conditions A-full --replicates 1 --out results.json

# Disjoint workers, in parallel, then merge.
python3 drive_ablation.py ... --only py-sec-001-archive-path/A-full/r2 \
    --out w1.json
python3 merge_workers.py w1.json w2.json w3.json --out results.json

# Re-score every recorded run from its saved patch, without re-running
# the model.  The patch is the expensive artefact; the scoring is cheap.
python3 drive_ablation.py --rescore --out results.json
```

## Three things that went wrong, and what they teach

This harness produced five bugs that all looked like findings about the
model.  They are worth knowing about, because each one would have
produced a clean, plausible, false result:

1. `max_output_tokens` truncated the turn mid tool-call, so the model
   could never reach `SubmitPlan`.
2. The tool allow-list omitted the code-task tools, making the protocol
   unsatisfiable.
3. The turn ceiling was too tight to explore, plan, edit and verify.
4. The hidden suite was copied to `.northstar-evaluator` when the pack
   puts it in `.northstar_evaluator`, so every hidden check failed —
   including the ones that should have passed.  A uniform 50-point
   haircut across every arm erases exactly the discrimination the
   experiment exists to measure.
5. The skill catalogue named skills at the repository's own paths
   (`.claude/skills/<name>/SKILL.md`).  `skills.discover_skills` scans
   `.northstar/skills` and nothing else, so those paths are never
   discovered and never offered to a model — the experiment was
   measuring a catalogue a real run would not have shown.  The skills
   are now installed under `.northstar/skills` and named there.

The general rule: **a result that reproduces identically across every
condition is a harness bug, not a finding.**  Read the transcript before
believing it.

## A sixth bug, found by asking where the files actually were

The leak audit — the one measurement the audit said discriminated where
the score could not — was measuring the harness.

`sdk.run_code` does not run the agent in the fixture directory.  It
prepares an `IsolatedCodeWorkspace`, which creates a **detached Git
worktree from the fixture's start commit**.  A worktree materialises
the commit, not the working directory.  The harness installed the skills
after the pack's `prepare()` had made that commit, so the installed
skills were **untracked** and therefore did not exist in the worktree at
all.

Every catalogue row named a path the model could not open, and the
audit read "three skill bodies, eighteen runs, zero opens" as a finding
about the model's curiosity.  It was a finding about the harness.  The
runs' own evidence says so, without being asked:

```json
"source_status": ["?? .northstar/skills/northstar-batch/SKILL.md", ...]
```

The fix commits the installed skills into the fixture's own repository
before the run starts, so the worktree carries them.

The rule generalises: **a measurement of "the model never opened X" is
only a measurement of the model if X was there to open.**  The harness
now records, for every run, which of the listed files were present in
the agent's workspace — read from the run's own
`repository-snapshot.json` — and the scorecard reports an unreachable
file separately from a file the model declined to read.

The recorded runs predate the fix, so the leak audit's finding was
withdrawn pending a re-run.

**The re-run is done, and it reverses the finding.**  With the skills
committed into the fixture, **four of the eighteen runs opened a skill,
every one of them on the security task** (`py-sec-001-archive-path`):
`security-audit` three times, `northstar-batch` three times,
`northstar-verify` never.  `B-domain` reached for `northstar-batch` in
all three replicates of the security task.  So the catalogue was not
dead weight — it was load-bearing on exactly the task it was written
for, and the withdrawn "zero opens" was the harness talking.

The score is unchanged: all eighteen runs still score 100.0, and a
rescore from the saved patches changes **0 of 18**.  The saturation
finding stands; the leak-audit finding does not.

## The `--rescore` path exists because of the fourth bug
: the patch is the
expensive artefact and the scoring is cheap, so every score in the
scorecard is recomputable from the artefact the run left behind.

## What the eighteen recorded runs say

`runs/ablation.raw.json` holds every run with its patch.  Two tasks ×
three conditions × three replicates.

**The score saturated.**  Every run earned every public check and every
hidden check, so the metric's spread across the whole experiment is
zero.  The pre-registered rule's verdict is "prune" with a margin of
0.0, and that verdict is *uninformative* rather than decisive: a metric
pinned at its ceiling cannot show a difference between conditions.

**The leak audit is the measurement that does discriminate** — and after
the harness fix it discriminates in the catalogue's favour.  Across the
eighteen re-run arms, **four runs opened a skill**, all on the security
task: `security-audit` three times, `northstar-batch` three times,
`northstar-verify` never.  The pre-fix runs reported zero opens for all
three rows; that number was the harness's.

**The finer metric is the one with spread, and it is not a result.**
Each run's graded note also carries `model_tests_written` — the number
of test functions the model added that the fixture did not define.  It
runs 0 to 15 across the eighteen arms, with medians 7.5 (`A-full`),
7.0 (`B-domain`) and 4.0 (`C-minimal`): the arms given more text wrote
more of their own tests.  Two things keep that from being a finding.
The model's own tests **all passed** in every run, so the metric counts
self-testing *volume*, not correctness; and with six runs per arm the
pooled comparison is **p = 0.38**.  It is the route out of the
saturated score, and the experiment has not yet been driven along it.

The count is reproducible without the harness: the number of `def
test_*` lines added by each run's patch equals the recorded
`model_tests_written` in all eighteen runs.

**The catalogue paths are correct in the re-run.**  The pre-fix runs
named the repository's own skill paths and were rewritten afterwards to
the paths a real run carries; the re-run installs the skills under
`.northstar/skills/` and names them there from the start, so the
recorded runs need no rewriting.  The descriptions the model read are
byte-identical either way — the descriptions are the content, the paths
are the address.

**Wall-clock is not a finding.**  Three workers hitting the model
channel at once made every worker's first run ~1400–1560s and every
later run ~74–281s, across all three arms.  The timing tracks the
worker's queue position, not the condition.
