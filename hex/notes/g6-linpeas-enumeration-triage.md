# G6 — the read-only enumeration triage

**Gap:** `G6-linpeas-readonly-enumeration-baseline`
> LinPEAS read-only enumeration baseline and finding triage for lab hosts
> (no privesc, no exploits)

**Status:** CLOSED — verified by `g6.enum.triage.verdicts` (and the other
three `g6.enum.triage.*` items).

## What it is

LinPEAS prints thousands of lines. Two people reading the same run twice
reach two different conclusions, and the reading is the bottleneck. This
tool is the **triage** half: raw enumeration output in, a normalised
**finding** per triageable line out, each in one of three states.

- `tools/enumeration_triage.py` — the tool (importable and CLI).
- `tests/cases/g6_enumeration_triage.py` — four items.
- `hexapi/registry.py` — `g6.enumeration_triage`, the API surface.

## The three rules the tool holds

**1. The severity is derived, never read.** A linpeas line says
"HIGH: ...". The tool does not take that on faith: each category carries a
severity **rule** and the **reason** for it, and the finding carries the
evidence that was rated. A severity with no reason is a number somebody
typed; the test refuses any category whose rule has no `why`.

**2. The category comes from the evidence, not from a keyword.** A real
linpeas line says `-rwsr-xr-x 1 root root 4096 /usr/bin/sudo` and never the
word "SUID". The category is decided by the **mode's own bits**: the `s` in
the owner triplet ⇒ `suid`, the `s` in the group triplet ⇒ `suid`, the `w`
in the other triplet ⇒ `writable_paths`. Only when the mode says nothing
does the keyword pattern decide.

**3. A finding that cannot be checked is never promoted.** Three states:

| state | meaning |
|---|---|
| `REPRODUCED` | the rule matched AND a deterministic check of the host confirmed the fact |
| `FALSIFIED` | the rule matched but the host check REFUTED it — it is dropped, with the reason |
| `CANDIDATE` | the rule matched but the fact could not be checked here — not promoted, not dropped |

**The facts must describe the enumerated host.** A triage run on this
machine for an enumeration of *another* host has facts about the wrong
machine; the tool refuses to promote anything in that case (`scope=local`)
and says why. The container's own filesystem is not the enumerated host's
filesystem, and a verdict that pretends otherwise is a lie about the
measurement.

## Read-only, in fact and not only in prose

The gap says *no privesc, no exploits*. The tool runs exactly one command
(`id`) and stats files. The test asserts this against the **source**: no
`os.system`, `os.popen`, `shell=True`, `os.remove`, `os.chmod`,
`shutil.rmtree`, `os.exec` or `Popen`, and every `subprocess.run` call
must be `id`. The report carries `privesc_attempted: False` and
`exploits_attempted: False`, and the triage is a pure function of its
input (the test checks the working directory is unchanged after a run).

## What was measured while building it (and what it cost)

Three real defects were found by running the items, not by reading them:

- **The facts came back empty.** `id` prints
  `uid=1001(muse-newapi) gid=... groups=1001(...),109(docker),983(...)` —
  the names are in parentheses and the groups are COMMA separated, so
  `int("1001(muse-newapi)")` raised and every finding degraded to
  `CANDIDATE`. Fixed with `uid=(\d+)` and `groups=([^\s]+)`, and the
  group fact is keyed on the NAMES (`group_names`).
- **The mode pattern was one character short.** A mode is TEN characters —
  a type character plus nine permission characters — so the pattern for
  nine matched `rwsr-xr-` and the mode came out empty. The set-uid bit
  is at index 3, set-gid at index 6, world-writable at index 8 (the
  *middle* of the other triplet, not its last).
- **The category was matched by the literal word "SUID".** A bare
  `ls -l` line contains no category keyword at all, so it was dropped
  before the mode was even looked at — the test only passed because the
  fixture path happened to end in `some-suid`. The evidence now decides.

## Teeth

The `g6.enum.triage.has.teeth` item mutates a **copy** of the tool (never
the shared tree) three ways and shows each stops working, while the
unmutated tool catches all three:

| mutation | control (unmutated) | mutated copy |
|---|---|---|
| the verification removed | some findings stay `CANDIDATE` | everything is promoted to `REPRODUCED` |
| the `FALSIFIED` state removed | a refuted docker membership is `FALSIFIED` | it is reported as an unverified lead |
| the evidence requirement removed | prose is not a finding | prose becomes a finding |

## The API surface

`g6.enumeration_triage` — target: the raw enumeration file; parameters:
`enumeration` (the raw output), `facts` (the enumerated host's facts, as
JSON), `scope` (`host` or `local`). It declares `reads_untrusted=True`, so
the iron rule puts it in the disposable sandbox — the enumeration output is
attacker-controlled text and must not be parsed on the host.
