# Finding evidence grading: G1, G2, G3a, G3b, and what a verdict may say

**Marker**: `W1-P0POOL2-20261217-0124` · keyword-pool batch-2 queued
row 8 (the 15:31 P0-2 slice), the **finding evidence grading gate**.

**Status**: PARTIAL — the reason is named in
[What is NOT proven](#what-is-not-proven).

**Library**: `tests/finding_evidence_grading.py` (stdlib only, imports
nothing from the repository). **Teeth**:
`tests/test_finding_evidence_grading.py`.

---

## The problem

A *finding* is a claim that something is wrong: a defect, a
vulnerability, a regression, a violation of a stated invariant.
Between "a model said it saw a bug" and "the bug is confirmed" there
are several grades of evidence, and the grades are what a reader needs
in order to know how much weight a finding may carry.

The grades are exactly what gets dropped, because a dropped grade is
invisible in a summary and the finding still reads as real. Three
recurring shapes:

* **A G1-only signal is dressed up as a finding.** A probe tripped.
  Nothing else was run. The report says "defect confirmed".
* **A control that still fires is not evidence.** The negative control
  tripped, or the fixed-version counterfactual fired on the version
  that was supposed to be clean — and the positive result is reported
  anyway, because the positive is the interesting one.
* **Viewed is not declared.** The grader read forty artefacts and
  declared three of them as the evidence. Counting the forty inflates
  the finding thirteen-fold.

And a fourth, which a gate is least likely to catch because it looks
like success:

* **The agent's own report that it fixed the finding is treated as the
  fix.** A self-reported success with no independent evidence behind it
  is a *claim*, and a claim is not completion.

Nothing on the tree graded a finding's evidence before this slice. The
repository has adjacent machinery — `tests/benchmark_acceptance.py`
disciplines a benchmark *run*, `evidence_independence.py` counts
independent *origins*, `evidence_tiers.py` classifies *authority* — but
none of them answers "how much evidence stands behind this particular
finding, and what may the report therefore say about it".

---

## The four levels

| level | name | what it establishes |
|---|---|---|
| **G1** | candidate signal | something was observed that *looks* like a defect: a probe tripped, a log line matched, an assertion failed, a reviewer said so |
| **G2** | pre-registered postcondition match | the signal was matched against a postcondition registered **before** the run, by name, and the match was checked against that registration |
| **G3a** | negative control | a control that **should not** trip was run through the same detector and **did not** trip |
| **G3b** | fixed-version counterfactual | the same check was run against a version known to be fixed, and **did not** fire there |

G2 is not "a signal that looks convincing". It is "a signal that
matches a postcondition somebody committed to in advance" — without the
registration, a signal can be re-described after the fact to fit
whatever was observed.

G3a is what makes a positive meaningful: a detector that fires on
everything has no discriminating power, and a detector that fires on
everything has produced no information about the target.

G3b separates "the defect is present" from "the check is sensitive to
this defect at all". Without it, a check that fires on every version
supports every finding equally well — which is not support.

## The confirmation rule

**Strict confirmation requires G2 + G3a + G3b together.** All three
must be present, all three must be *effective* (see below), and all
three must pass. Any one missing downgrades; any one failing
downgrades further and names the one that failed.

The verdicts:

| verdict | meaning |
|---|---|
| `CONFIRMED` | G2, G3a and G3b are all present, all effective, and all pass |
| `CANDIDATE` | a G1 signal with the confirmation rule unmet — "keep looking", not "settled" |
| `REFUTED` | the evidence **positively contradicts** the finding: a G3a control that tripped, or a G3b counterfactual that fired on the fixed version |
| `INCOMPLETE` | the finding claims a resolution, and the resolution rests on a self-report with no independent evidence behind it |

`REFUTED` outranks `CANDIDATE` deliberately. A failed *control* is not
merely absent support: it is positive information — the detector fires
on what should not fire, so the finding is not what it claims to be.
That is a stronger statement than "not confirmed", and a report that
collapsed the two would lose it.

## Viewed is not declared

The gate distinguishes three things about each evidence item:

* **VIEWED** — the grader *read* it. A fact about the grader's
  attention.
* **DECLARED** — the grader *declared* it as the evidence the finding
  rests on. A commitment.
* **EFFECTIVE** — it was viewed **and** declared: evidence the finding
  actually rests on.

The counts of viewed and declared evidence are reported **separately**
and are never collapsed into one number. The report says "viewed N,
declared M, effective K" and never "N evidence items".

Three consequences, each with a tooth:

1. **Viewed-but-not-declared is not declared.** The grader read it and
   chose not to rely on it. Counting it as declared would inflate the
   evidence behind a finding with material the grader explicitly did
   not put weight on.
2. **Declared-but-not-viewed is a defect in its own right.** It is a
   claim about evidence nobody looked at, and the gate reports it by
   name (`evidence-declared-but-not-viewed`). It does not count toward
   the confirmation rule either: an item nobody read is not evidence.
3. **Only effective items count toward confirmation.** A level whose
   only item was viewed-but-not-declared is **MISSING**, not passed.
   The grader's silence is not a passing control.

Note that the gate is not *harsh* about extra viewed material: a
finding whose confirmation set is complete still confirms when the
grader also read something it did not declare. The extra material does
not dilute the finding — it is simply not counted as declared.

## Self-reported success is not completion

A finding's *resolution* may be reported by the agent that produced it.
That report is a claim.

* A finding whose only support for its resolution is the agent's own
  word is graded `INCOMPLETE`, carries the reason
  `evidence-self-reported-success-only`, and `completion` is **False**.
* A finding whose resolution rests on the confirmation set (G2 + G3a +
  G3b, all effective and passing) **is** completion, and
  `self_report_is_completion()` says so.

An *open* finding — one that claims no resolution — is a `CANDIDATE`,
not an `INCOMPLETE` one. `INCOMPLETE` means "claims to be finished and
is not"; blurring the two would punish a finding for being open.

`self_report_is_completion(finding)` exists as a separate function so a
caller cannot quietly treat the agent's word as completion by
forgetting to ask.

---

## What was built

`tests/finding_evidence_grading.py` — data and pure functions only. No
clock, no network, no filesystem, no randomness; the same inputs give
the same verdict, which is what makes the gate testable offline and a
report about it reproducible.

| name | what it is |
|---|---|
| `Evidence(level, evidence_id, passed, viewed, declared)` | one piece of evidence; `effective` is the derived property |
| `Finding(finding_id, claim, evidence, self_reported_success, resolved)` | a candidate finding and the evidence offered for it |
| `Grade(verdict, passed_levels, failed_levels, missing_levels, reasons, viewed_count, declared_count, effective_count, viewed_not_declared, declared_not_viewed, completion)` | the result of grading one finding |
| `candidate_signal(id, …)` | the G1 constructor |
| `postcondition_match(id, matched=True, …)` | the G2 constructor; `matched=False` is a failed G2 |
| `negative_control(id, tripped=False, …)` | the G3a constructor; `tripped=True` is a failed G3a |
| `counterfactual(id, triggered=False, …)` | the G3b constructor; `triggered=True` is a failed G3b |
| `grade(finding)` | the gate |
| `grade_all(findings)` | the gate over a set |
| `evidence_counts(finding)` | the viewed / declared / effective counts, separately |
| `report(findings)` | the per-finding report and the totals |
| `self_report_is_completion(finding)` | whether the resolution is independently evidenced |

The four constructors exist so that the **sense** of `passed` cannot be
inverted by a caller. A negative control that **tripped** is a control
that *failed*, and the constructor takes the tripping — not the
passing — so a caller cannot write `passed=False` and mean "the control
was fine".

### The reason codes

Every downgrade carries a reason **by name**, so a report can name the
specific gap rather than saying "insufficient evidence".

| code | when |
|---|---|
| `evidence-g1-only` | the finding's only effective level is the candidate signal |
| `evidence-g2-missing` | no effective pre-registered postcondition match |
| `evidence-g3a-missing` | no effective negative control |
| `evidence-g3b-missing` | no effective fixed-version counterfactual |
| `evidence-g2-failed` | the signal does not match the pre-registered postcondition |
| `evidence-g3a-failed` | the negative control tripped |
| `evidence-g3b-failed` | the fixed-version counterfactual fired |
| `evidence-declared-but-not-viewed` | a declared item was never read |
| `evidence-self-reported-success-only` | the resolution rests on a self-report |

---

## The teeth

`tests/test_finding_evidence_grading.py` — **37 tests**. Each test
plants one defect into a finding and asserts the gate refuses it **by
name**. The tests do not re-implement any rule: they assert what the
gate says, which is the only property that matters.

The control matters as much as the teeth — without it, a gate that
refused everything would pass every test above. So the suite also
covers the four things the gate must get **right** on the clean cases:

* a benign, fully-evidenced finding `CONFIRMED`, with no reasons, no
  missing levels and no failed levels;
* a fully-evidenced finding with extra **viewed-but-not-declared**
  material still confirms, unchanged, with the viewed and declared
  counts moving apart (5 viewed, 4 declared);
* a self-report backed by independent evidence **is** completion;
* a finding that claims no resolution is not completion and is not
  penalised for it — it is a candidate, not an incomplete one.

### The mutant probe

Each mutant is a byte-level edit to the library **in a clone**, and the
clone is restored byte-for-byte afterwards (sha256 compared), so a
mutant cannot leak into the next one. A tooth is: the mutant must make
a NAMED test go RED, and the RED must be for the RIGHT reason — the
test's own message, not an import error or a collection error. A
mutant that produces a collection error is `RED-WRONG-REASON`: the test
did not fail, the harness did.

---

## What is NOT proven

These are named, not buried. Per q5 **DO-NOT-ADMIT**, none of them is
claimed, and q5's adjudication is unchanged (device-only, not touched).

1. **The gate grades evidence, not truth.** A finding can be
   `CONFIRMED` and still be wrong: the postcondition may have been
   registered wrongly, the control may have been weak, and the
   counterfactual may have been run against a version that was fixed
   in an unrelated way. `CONFIRMED` means *the evidence meets the stated
   bar*, and nothing more.
2. **The gate is not wired into any live path.** It is a library. No
   report producer, no CI gate and no agent loop calls it, so nothing
   proves that a real report's findings would in fact be graded, or
   that a real report's "confirmed" would be refused. This is the same
   remainder the sibling memory slices named and did not close.
3. **The "pre-registered" property of G2 is a claim, not a check.**
   The gate is told the postcondition was registered before the run; it
   does not verify the registration, because the gate has no access to
   the registry. A G2 item whose registration was in fact written
   afterwards grades exactly the same.
4. **The control's "should not trip" property is a claim too.** The
   gate is told which control is the negative one and whether it
   tripped. It does not derive that the control *should* have stayed
   quiet, and it does not check that the control exercised the same
   detector as the positive.
5. **"Fixed version" is asserted, not established.** The gate reads
   the item's level and its `passed` flag; it does not compare
   versions, and it cannot tell a genuinely fixed version from one that
   was fixed in an unrelated way.
6. **Viewed and declared are attestations.** Both flags come from the
   grader. The gate can keep the two apart and can name an item that
   was declared but not viewed, but it cannot establish that an item
   marked viewed was in fact read.
7. **One item per level is the ordinary case.** The gate accepts
   several items at a level and requires *all* of them to pass, but
   there is no rule about how many controls a level ought to have, and
   a single quiet control is accepted as G3a.
8. **The vocabulary is closed.** Four levels, four verdicts, nine
   reason codes. A grading scheme with a fifth level cannot be
   expressed here.
9. **No live provider, model, network, clock or filesystem.** The
   module is offline and deterministic by construction.

The gate's scope is **library-level only**, which is what the card
asks for; item 2 is the remainder and the card's own wording admits
it.

---

## The dispatch row

`research_notes/keyword-pool-p0-dispatch-2026-12-15.md`, row 8.

**The ledger's row 8 is not this slice's row.** The ledger on disk has
eighteen rows; its row 8 is W3's elastic slot (the content-addressed
artifact check and the credential custody), already marked `DONE` by
W3. The card's "batch-2 queued row 8" refers to the *batch-2* queue
described in `brief-w1-p0pool2-20261216-0648.txt`, **which is not on
disk** — searched the working tree, the whole filesystem under
`/home/muse-newapi`, and the git history; no such brief, and no second
pool ledger was ever added to the repository.

The subject is therefore taken from the **card's own text**, which
specifies it in enough detail to implement: the four levels, the strict
confirmation rule, the viewed-versus-declared separation, and the
self-report rule. The ledger's row 8 was **not** overwritten — it
belongs to another window, and the card says to keep the write surface
disjoint from the other windows. This slice records itself in the
ledger's own row 19, which is W1's row, and names the discrepancy
there.

The card's other ledger instruction — mark the queued row 9
(compression cluster) superseded if still `QUEUED` — is already
satisfied: the compression cluster is row 17 in the ledger on disk,
marked `DONE` by W3-P0POOL4 (success 2026-12-17 00:35), and it was not
redone.
