# CI supply-chain audit

**Window 7, 2026-12-13.** Scope: the repository's own CI configuration
(`.github/`) and the Python dependencies that CI installs. This audit is
the fallback named in the slice-3 brief: the core-path findings (P0-1,
P0-2) are blocked by the Phase 0 spec freeze, and P1-3 and P1-4 are fixed,
so the remaining verified work in this audit line was the CI supply chain.

Nothing was pushed. The work is delivered as a git bundle.

**Slice 5 (2026-12-13, second pass).** The first pass found the pins. The
second pass read each workflow's *contents* against the upstream action's
own source, and found **nine** more defects that the pin gate could not see
because they are not about pins: CI-16 through CI-24. All nine are fixed.
A second gate,
`scripts/check-ci-workflow-contracts.py`, now settles the class in CI, with
a self-test and a mutation record. CI-9's recorded `SECURITY.md` claim was
**false** and is corrected below.

**Slice 5 (continued) — the dependency surface.** The same question asked
of the Python packages rather than the CI steps: *does the declared version
exclude the ones with published advisories?* Three floors did not. CI-25
is fixed; a third gate,
`scripts/check-dependency-advisories.py`, settles the class in CI. The
absence of a lockfile (CI-26) was recorded as a finding.

**Slice 9 (2026-12-14, sixth pass) — the jobs, not the file.** The
timeout guard existed and read **one workflow**. The `release` job --
the only job with `contents: write`, the one that creates the GitHub
Release -- declared no `timeout-minutes` at all, so it inherited
GitHub's 360-minute default, and the guard reported green over it
because it never read `release.yml`. The same shape as slice 8: a gate
that reads only what its author edited. CI-29 is **fixed**: the release
job declares a limit, and the guard reads every workflow.

**Slice 10 (2026-12-14, seventh pass) — the locks, and what CI
installs.** The repository has **two** hashed locks: `requirements.lock`
(what the runtime imports) and `build-constraints.lock` (what CI installs
from the index). The drift gate read **one** of them, and the workflow's
own install of the gate's parser was an unhashed pin from the index that
did not match either. CI-30 is **fixed**: the gate reads both pairs and
names them, the parser comes from the hashed lock with
`--require-hashes`, and a new rule refuses any CI step that installs
from the index without a hashed lock.

**Slice 11 (2026-12-14, eighth pass) — the other surface.** CI-30 closed
the drift gate's blind spot. The **advisory** gate had the same one: it
read the runtime's requirement files, and the packages CI installs *from
the index* sat outside it. `pyyaml` and `packaging` were in no advisory
table at all, and the build gate's table listed `pip` with an empty list
-- a false clearance, because pip has thirteen published advisories. CI-31
is **fixed**: both surfaces are read, both tables carry the real
advisories, and a table-coverage rule refuses a package the lock pins and
the table does not name.

**Slice 13 (2026-12-14, tenth pass) — the TypeScript face.** CI-32 closed
the advisory gate's blind spot over the components' own manifests, and its
"still open" list named the TypeScript face as *recorded, not enforced*.
It was worse than that. The face's CI step ran `node --test "test/*.test.ts"`,
and **`node --test` exits 0 when its glob matches nothing** -- measured, in
a directory with an empty `test/`. So the step reported success whether
the suite existed, was collected, or ran at all. CI-33 is **fixed**: the
step proves it collected tests, and a new gate settles both that and the
face's having no dependency that no lock pins.

**Slice 14 (2026-12-14, eleventh pass) — the surface that is not
there.** The hunt for CI-33's shape (a runner that exits 0 over zero
tests) came up empty on the Python faces -- `unittest discover` and
`pytest` both **exit 5** when they collect nothing, measured -- so the
hole was the *other* direction: **a gate that reports its property over
a surface that is absent**. Every surface read by the six gates was
guarded by "if it is not there, skip it", so deleting the surface and
the gate reported its property over nothing at all. The advisory gate
printed "every declared dependency's floor ... excludes the versions the
recorded advisories affect" and exited 0 with `components/` deleted; the
TypeScript gate printed "the face's suite step proves it collected
tests, and the face installs nothing" and exited 0 with `sdk-ts/`
deleted. A second facet sat underneath: the build gate's component list
was a **hand-written tuple**, so a component added to the tree later
carried no build-environment rule at all. CI-35 is **fixed**: every gate
now refuses a governed surface that is missing, and the build gate's
component list is derived from the tree.

**Slice 15 (2026-12-14, twelfth pass) — the step that could never
pass.** The gates had all been fixed, but one of the *steps* had not: the
`Semgrep ruleset can fire` step in the `documentation` job shelled out to
`semgrep`, which the GitHub runner image does not carry, so it died with
exit 2 before it planted anything. It sat at position 7 of 21, so the
gates *after* it never ran -- including every gate this audit added. The
contracts gate already had a rule for the shape ("a `run:` step that
shells out to a tool the job never installs"), but it checked only
`trivy`. CI-36 is **fixed**: the step runs in the pinned semgrep
container, the requirement is declared where the gate can read it, and
the rule now settles every gate's declared tools.

**Slice 16 (2026-12-14, thirteenth pass) — the released set, five
times over.** The gates were all fixed, and the thing they could not
see was the **release path**. The set of components that ship a wheel
was enumerated by hand in five places, and one of those enumerations
was already wrong: `tests/release_check.py` named **five** components
while `release.yml` published **six**. `northstar-run-evidence` was
built, wheel-installed and published, and no version check covered it.
And the check that names the set was run by **nothing** -- no CI step,
no importer, no `make` target -- while three documents promised
`make release-check`. CI-37 is **fixed**: the set is derived once, from
the tree, and a new gate requires every site that publishes a wheel to
agree with it.

**Slice 12 (2026-12-14, ninth pass) — the components' own manifests.**
CI-31 closed the advisory gate's blind spot over the *index* installs.
The gate had a second blind spot over the *components*: it read the
runtime's `pyproject.toml` and nothing else, so the other five
components' `project.dependencies` were read by **no gate at all**. A
component could gain an index dependency -- carried in the wheel's
`Requires-Dist` metadata to every installer of that wheel -- and nothing
would say so. Today every one of those dependencies is a sibling
component, so there was nothing to flag: that was luck, not a rule. CI-32
is **fixed**: every component's declarations are read, the set of sibling
packages is derived from the tree instead of hand-written, and a package
that is neither a sibling nor in an advisory table is a problem.

**Slice 8 (2026-12-14, fifth pass) — the declaration itself.** Slice 7
locked the build environment in CI, and left every component's own
`[build-system] requires = ["setuptools>=61"]` exactly as it was — so
the range still admitted nine advisories, and the exclusion lived in a
CI setting rather than in the package's contract. The **published**
wheels were worse: `release.yml` built them with no constraint and no
locked pip, and the gate read only `test.yml`, so it never saw that
job. CI-28 is **fixed**: the six declarations are narrowed to
`setuptools>=84.1.0`, the release workflow applies the lock, and the
gate now checks the declarations themselves and reads every workflow.

**Slice 7 (2026-12-14, fourth pass) — the build environments.** Slice 6
locked what the runtime *imports*. It did not lock what the runtime is
*built with*: `pip install <component>` builds in an ISOLATED environment
whose own requirements — the build backend — pip installs **from the
index**, resolving an open range. Every component declares
`setuptools>=61`, so that open range reached the index on every CI run
that installed a component, and `setuptools>=61` admits **nine**
published advisories. CI-27 is **fixed**: `build-constraints.lock` pins
the build backend (and pip, and the gates' own parser) to hashed
versions, and every CI step that builds a component applies it.

**And the mechanism had a hole in it.** The first version applied the
constraint through the `PIP_BUILD_CONSTRAINT` **environment variable**
only — and that variable **does not exist before pip 25.3**. On an older
pip it is **ignored silently**: the build succeeds with the backend
resolved from the index and the log says nothing. The runner's Python is
pinned to 3.12, and CPython 3.12's `ensurepip` bundles **pip 25.0.1** —
so the environment variable alone would have been a **no-op on every CI
run**. The fix now **upgrades pip from the hashed lock first** and
applies the constraint with the **CLI flag** `--build-constraint`, which
an old pip **refuses** (`no such option`, exit 2) rather than quietly
ignoring. The gate checks all three: the variable, the flag, and the
ordering (the pip that honours the flag must be installed before the
first build).

### The ledger, re-derived

The triage table has **27 numbered findings** (CI-1 … CI-27), plus three
CI-9 sub-rows in the "Remaining, honestly" table. Counted from the table
itself: **21 fixed**, **4 clean** (CI-10 … CI-13 — the audit looked, found
no defect, and recorded that), **2 finding-only** (CI-9's signed releases
and branch protection, CI-14's fork-PR token). Before slice 6 the counts
were 19 / 4 / 3; CI-26 moved from finding-only to fixed in slice 6, and
CI-27 moved from finding-only to fixed in slice 7.

**Slice 6 (2026-12-13, third pass) — the lockfile.** CI-26 is **fixed**.
The runtime's dependencies are compiled into
`components/northstar-agent-runtime/requirements.lock`: 29 packages, each
pinned to an exact version and to the sha256 of every artefact that carries
it, and the CI job installs from it with `--require-hashes`. A fourth gate,
`scripts/check-lockfile-drift.py`, fails when the lock stops describing the
requirements it was compiled from. The advisory gate was also extended to
read the lock's pins, because a floor that excludes a vulnerable release
protects nothing if the lock pins the vulnerable one.

## Triage

| # | Finding | Severity | Status |
|---|---|---|---|
| CI-1 | `ossf/scorecard-action@v2` names a ref that does not exist upstream — the Scorecard job cannot start | **P1** | **fixed** |
| CI-2 | Every third-party action was pinned to a mutable tag (`@v4`, `@v3`, `@v2`) | **P1** | **fixed** |
| CI-3 | The Semgrep job's container was pinned to `:latest` | **P1** | **fixed** |
| CI-4 | `actions/checkout` persisted the job token into `.git/config` for the whole job | P2 | **fixed** |
| CI-5 | `scorecard.yml` granted `permissions: read-all` at the workflow level | P2 | **fixed** |
| CI-6 | No dependency updater, so a SHA pin is a freeze | P2 | **fixed** |
| CI-7 | `test_egress_ci.py` asserted on the literal `uses: actions/checkout@v4` — pinning would have broken it | P2 | **fixed** |
| CI-8 | `release.yml` needed `contents: write` at the workflow level, so the whole workflow's token could write | P3 | **fixed** — the grant moved to the release job's own block |
| CI-9 | No signed release artifacts and no branch protection visible; the recorded `SECURITY.md` claim was false | P3 | **finding only, record corrected** — signed releases and branch protection need repository settings and a release-signing decision, which are not this window's to make. `SECURITY.md` **does exist and is tracked**; the claim that it does not was wrong |
| CI-10 | No `pull_request_target`, no `issue_comment`, no `workflow_run` trigger anywhere | — | **clean** — nothing to fix |
| CI-11 | No `curl \| sh`, no `wget`, no tool downloaded from a URL in any workflow | — | **clean** |
| CI-12 | No `${{ github.event.* }}` interpolation inside any `run:` block — no script injection surface | — | **clean** |
| CI-13 | No cache is configured, so there is no cache-poisoning surface | — | **clean** |
| CI-14 | `pull_request` runs with a read-only token and no secrets; the repository is public, so a fork's PR reaches the workflows | — | **finding only, and the exception is gone** — the `pull_request` event is the safe one. The `SEMGREP_APP_TOKEN` exception recorded here turned out not to be informational: it **broke the scan** (CI-19), and it has been removed |
| CI-15 | The gate's own action-name pattern allowed at most three path segments, so a **deeper** action reference was skipped entirely — and the first real defect it caught was in the gate, not in a workflow | **P1** | **fixed** |
| CI-16 | `codeql.yml` passed `language:` to `codeql-action/init`, which declares `languages:` — the input was ignored and both matrix legs auto-detected the repository's languages | **P1** | **fixed** |
| CI-17 | `codeql.yml` passed a **file name** as `analyze`'s `output`, which is a **directory**; the upload step then pointed at a path that was never written | **P1** | **fixed** |
| CI-18 | `clusterfuzzlite.yml` passed `run-seconds`, which the action does not declare, and omitted the **required** `github-token` | **P1** | **fixed** |
| CI-19 | `semgrep-trivy.yml` set `SEMGREP_APP_TOKEN` on a `semgrep ci --config` step, which exits 2 before it scans anything | **P1** | **fixed** |
| CI-20 | The Trivy job ran `trivy` with no install step; Trivy is not on the runner image, so the step failed with exit 127 | **P1** | **fixed** |
| CI-21 | The Scorecard job had a `run:` step, which the Scorecard API's verifier rejects — the published results were refused, and the repository silently stopped appearing on the dashboard | **P1** | **fixed** |
| CI-22 | `scorecard.yml` passed `file: results.sarif`, which scorecard-action v2.6.0 does not declare, and read the score from a SARIF `properties` key that scorecard v5.7.0's result has no field for | **P1** | **fixed** |
| CI-23 | `codeql.yml` uploaded the same SARIF twice — `analyze` uploads by default, and the workflow uploaded it again under a second category | P2 | **fixed** |
| CI-24 | `codeql.yml` asked for the alias `javascript-typescript`, but the SARIF file is named after the **canonical** id `javascript`, so the upload pointed at a file that does not exist | **P1** | **fixed** |
| CI-25 | `opentelemetry-api>=1.20` and `opentelemetry-sdk>=1.20` admit two published advisories; `pytest>=8,<10` admits a third | **P1** | **fixed** — the floors are raised to the versions that fix them |
| CI-26 | The repository had **no lockfile**, so every Python install resolved to whatever the index offered at that moment | P2 | **fixed** — the runtime's dependencies are compiled into a hashed lock and CI installs from it with `--require-hashes` |
| CI-27 | Every component's **build environment** resolved its backend from the index: `setuptools>=61` is an open range, and it admits eleven published advisories | **P1** | **fixed** — `build-constraints.lock` pins the backend (and pip) to hashed versions, and every CI step that builds a component applies it through `PIP_BUILD_CONSTRAINT` **and** the `--build-constraint` flag, with the locked pip installed first (the variable alone is silently ignored by the pip CI starts with) |
| CI-28 | The build backend was still an open range **in the component's own manifest**: every `pyproject.toml` declared `setuptools>=61`, so the exclusion of the nine advisories lived in a CI setting rather than in the package's contract — and the **release workflow**, which builds the six published wheels, had no constraint and no locked pip at all | **P1** | **fixed** — every declaration is narrowed to `setuptools>=84.1.0` (the fix for the newest advisory, so the range admits none), the release workflow installs the locked pip and passes `--build-constraint` to `pip wheel`, and the gate now reads **every** workflow in `.github/workflows/` and checks each component's **own declaration** against the advisory table |
| CI-29 | The `release` job -- the only job with `contents: write`, the one that creates the GitHub Release -- declared **no `timeout-minutes`**, so it inherited GitHub's 360-minute default; and the timeout guard read **only `test.yml`**, so it reported green over it | **P2** | **fixed** — the release job declares `timeout-minutes: 15` (measured workload: ~15 s of wheel building plus an 8 s doc verify), and the guard now reads **every** workflow in `.github/workflows/`, names the file and the job in every report, and cross-checks itself against a real YAML parser in each one |
| CI-30 | The drift gate read **one** of the repository's two hashed locks, so `build-constraints.in` could drift away from `build-constraints.lock` with every rule reading green; and the workflow's own install of the gate's parser was an **unhashed pin from the index** (`packaging==26.4`) that was neither the version the lock pins (26.0) nor hash-verified | **P2** | **fixed** — the drift gate now reads **both** lock pairs and names the pair in every message, the parser is installed **from the hashed lock with `--require-hashes`**, and a new rule refuses any CI step that installs from the index without a hashed lock |
| CI-31 | The advisory gate read **one** surface -- the runtime's requirement files -- so the packages CI installs **from the index** (`pyyaml`, `packaging`) were in **no** advisory table at all; and the build gate's table listed `pip` with an **empty** list, which reads as "looked up, nothing affects it" and is false (OSV reports 13 advisories for pip) | **P2** | **fixed** -- the advisory gate now reads the build-constraint surface (input, lock and table), the two tables carry the real advisories, and a **table-coverage** rule refuses a package the lock pins and the table does not name |
| CI-32 | The advisory gate read **one** component's manifest -- the runtime's -- so the **other five** components' `project.dependencies` were read by **no gate at all**; a component could gain an index dependency and nothing would say so. Today every one of those dependencies is a sibling component, so there was nothing to flag -- but that was luck, not a rule | **P2** | **fixed** -- the advisory gate now reads **every** component's `project.dependencies` and `optional-dependencies`, the set of sibling packages is **derived from the tree** rather than hand-written, and a package that is neither a sibling nor in an advisory table is a problem |
| CI-33 | The TypeScript face's CI step ran `node --test "test/*.test.ts"`, and **`node --test` exits 0 when its glob matches nothing** -- measured. The step was green whether the suite existed, was collected, or ran at all. And the record that the face "installs nothing" was a **property of the source text**, read by no gate | **P2** | **fixed** -- the step now proves it collected tests (node's TAP reporter plus a check that `# tests N` is non-zero), and a new gate settles both: the step's assertion, and the face's having no unpinned dependency |
| CI-35 | Every surface the six gates read was guarded by "if it is not there, skip it", so a **missing** surface was indistinguishable from a **clean** one: the advisory gate printed "every declared dependency's floor ... excludes the versions the recorded advisories affect" and exited 0 with `components/` deleted, and the TypeScript gate printed that the face's suite step proves it collected tests and exited 0 with `sdk-ts/` deleted. Separately, the build gate's component list was a **hand-written tuple**, so a component added to the tree later was governed by no build-environment rule | **P2** | **fixed** -- every gate now refuses a governed surface that is absent (and reports the surface by name), and the build gate's component list is **derived from the tree**, so a component added later is governed without anyone editing the gate |
| CI-36 | The `Semgrep ruleset can fire` step in the `documentation` job could **never pass**: it shelled out to `semgrep`, which is **not on the GitHub runner image** (the `actions/runner-images` Ubuntu 24.04 and 22.04 toolsets contain zero occurrences of "semgrep"), and no job installed it -- so the step died with exit 2 **before it planted anything**, at position 7 of 21, and every gate after it never ran. The gate that already knew this shape -- "a `run:` step that shells out to a tool the job never installs" -- checked only `trivy`, and skipped container jobs entirely | **P2** | **fixed** -- the step runs in the **pinned semgrep container** (the same image the `semgrep` job scans with), the gate declares its tool requirement in its own source so the contracts gate can read it, and the contracts gate now refuses a step that runs a tool the job does not provide **at that step** |
| CI-37 | The released set was enumerated **by hand in five places** -- the release workflow's readiness gate, its wheel build, the install-smoke script, the release check and the release test -- and one of those enumerations was already **wrong**: `tests/release_check.py` named **five** components while `release.yml` published **six**. `northstar-run-evidence` was built, wheel-installed and published, and **no version check covered it**. Worse, the check that names the set was run by **nothing**: no CI step, no importer, and no `make` target -- while three documents promised `make release-check` | **P2** | **fixed** -- the set is derived **once**, from the tree, and every site reads it or is checked against it by a new gate, `scripts/check-release-component-set.py`, which refuses a site that names a different set (including one that names **none**) |
| CI-38 | The **guard-reverting harness** -- `tools/verify_invariants.py`, the `Guard verification` step -- could report a guard as **covered by a suite that never ran**. It read a non-zero exit as "the test caught it", and a module that raises on import produces exactly that: `unittest` exits 1 with `ERROR: <name> (unittest.loader._FailedTest.<name>)` and no test ever executed. It also named each guard's **witness** -- the test that is supposed to notice -- and one witness was in a file the guard's own pattern **never collects** (`test_plugin_install.py` against the pattern `test_plugin_manifest*`), so the mismatch could only be a printed note. And the baseline ran **last**, after every mutation had been judged | **P2** | **fixed** -- a run is judged by what it names, not by its exit code: a collection error is `ERRORED` (neither a pass nor a catch), a witness the pattern cannot collect is a **failure**, the registry is checked before any mutation runs, and the baseline is taken over **each guard's own pattern** and **before** the mutations it justifies |
| CI-39 | The release workflow's readiness gate was a **second, separately written copy** of the release rule, inside the one workflow that carries `contents: write`. The copy enumerated the six components **by hand** instead of deriving them, and it never checked the runtime's `_version.py` against the components' `pyproject.toml` versions -- so the copy that actually guarded a release was **weaker** than the module CI ran on every push. A **seventh** component would have been published and version-checked by nobody, and a runtime `_version.py` that disagreed with the components would have passed the gate | **P2** | **fixed** -- the rule has ONE implementation, `tests/release_check.py`, and both workflows call it (the CI step on every push, the release gate with `--tag` on a tag push). The gate now requires both call sites to call it, requires the release call site to pass a tag, and reports a workflow that carries its own copy |
| CI-40 | The advisory gate read **three requirement files named by hand**, while the file that decides **what CI installs** -- `requirements-lock.in` -- was read by a DIFFERENT gate and never tied to that list. So a requirement file CI installs but the hand-written list does not name was checked by **nobody**, and the lock's input's **own** bare requirements were not a declaration surface at all. Measured: a fourth requirement file carrying `opentelemetry-api>=1.20` (two recorded advisories), named by the lock's input, left the advisory gate printing "every declared dependency's floor ... excludes the versions the recorded advisories affect" and **exiting 0**; a bare `opentelemetry-api>=1.20` added to the lock's input did the same | **P2** | **fixed** -- the requirement files are **derived from the lock's input** at call time, the lock's input's own requirements are a **declaration surface** held to the same advisory table, and a requirement file the lock's input names but that is absent is reported. The floor rule was also found to be written **three times** in the gate; it is now **one** rule with the wording as a parameter |
| CI-41 | The advisory table named only the packages the repository **DECLARES**, while the lock pins the packages it **INSTALLS** -- and the second set is the larger one. So the table could not be kept current by hand, and the packages it did NOT name were exactly the packages CI installs and nobody checks: `httpx2` (five advisories), `idna`, `anyio` and `h11` were pinned by the lock and in no table at all. Measured: with `httpx2==2.10.0` in the runtime's lock, the advisory gate printed its clearance line and **exiting 0**, and so did the drift gate and the build gate. Separately, a package name was normalised on **one side** of every comparison and not the other, so a lock that pins `opentelemetry_api` (which pip indexes as `opentelemetry-api`, PEP 503) was read as a DIFFERENT package -- one no table names -- and escaped every rule. Measured: `opentelemetry_api==1.45.0` in the runtime's lock, `setup_tools==70.0.0` in the build lock and `PyYAML==5.0` in the build input each left the advisory gate **exiting 0**. Third: a **version constraint on a sibling component** passed EVERY gate and CI FAILED, because the sibling is installed by local path at the tree's version `0.1.0.dev0`, which does not satisfy `>=0.1.0` | **P2** | **fixed** -- the table now names **every** package the two locks pin (29 + 4) and a rule refuses a pin the table does not name; every lookup normalises the name on **both** sides, each side by its own helper; a sibling constraint is checked against the version this tree declares; and the table is kept current by a **command** (`scripts/refresh-advisory-table.py`) rather than by hand |
| CI-42 | The command that keeps the advisory table current could write a table the gate would still **clear**. Three holes, all measured on a crafted tree: (1) a **degraded answer** emptied a table entry -- the OSV API answers `{}` for a package with no advisory AND `{}` for a package that does not exist, byte-identical -- so a loss looked exactly like "no advisory", the refresh wrote it, and the gate then reported `[]` for a pin of `httpx2==2.10.0` and **exited 0**; (2) the **extras marker** is not part of a distribution's name -- pip installs `httpx2`, not `httpx2[http2]` -- so the gate's DECLARATION path stripped it and its LOCK path did not, and the refresh had a **third** copy of the rule: a lock pinning `httpx2[http2]==2.10.0` reported **nothing** while the same pin without the marker was reported three times; (3) a response that is **not an answer** -- a body that is not an object, or an object with no `vulns` key -- was read as "no advisory", recording a lookup that never happened | **P2** | **fixed** -- an advisory may leave the table only when the answer **explains** it (the answer says it is withdrawn, or a human names it with `--accept-removal`), so a loss is refused and nothing is written; the name rule lives in the **gate** and the refresh takes it from there; a non-answer is refused; and the empty object `{}` is still read as the legitimate "no advisory" answer |
| CI-43 | The **build** surface's advisories were recorded **twice**, under **two** rules, and a drift between the two copies was invisible to **both** gates. `scripts/check-dependency-advisories.py` holds `BUILD_ADVISORIES` -- the copy a **command** writes (`scripts/refresh-advisory-table.py`) -- while `scripts/check-build-constraints.py` holds a **hand-maintained** `ADVISORIES` table of its own, checked by its own rule. Measured: changing the record of record's `setuptools` fix version from `84.1.0` to `84.2.0` while the hand-written copy stayed at `84.1.0` left **both** gates **exiting 0**; every component declares `setuptools>=84.1.0`, which **admits** the vulnerable `84.1.0`, and the advisory gate never reads a component's `build-system.requires` at all -- it reads `build-constraints.in`. Separately, the two rules gave **different counts** for the same pin (`setuptools==70.0.0`: the build gate said **5**, the advisory gate said **3**), because the build gate records the **PYSEC** identifier of an advisory the advisory gate records under its **GHSA** identifier -- the same advisory counted twice | **P2** | **fixed** -- the build gate now **reads the record of record** and compares it against its own copy, reporting a disagreement about a package, an advisory, or a **fix version**; a record that **cannot be read** is reported rather than treated as a clearance; and the **PYSEC** identifiers are dropped before the comparison, because a PYSEC id is the **same** advisory under its other name. The comparison is wired into the build gate's own problem assembly, so a drift is reported by **both** gates rather than resolved by whichever ran last |
| CI-44 | The **component** surface -- every component's own `build-system.requires`, the build requirements pip actually resolves in the isolated build environment of every `pip install <component>` -- was governed by a **floor rule only**. A floor rule says nothing about a package it does not know, so a component could declare a build requirement on a package no advisory table names and the gate read **green**: the floor rule skipped it (`if not advisories: continue`), because a package with no advisories looks exactly like a package nobody checked. Second: a component that declares **NO** build system at all was read as "declares nothing" -- but pip's PEP 517 default for a project with no `[build-system]` section is `setuptools>=40.8.0` (read from pip's own `pip._internal.pyproject`), a floor below **every** published setuptools advisory. Measured: removing a component's `[build-system]` section left **BOTH** gates **exiting 0** | **P2** | **fixed** -- the build gate now reads the **component surface** and checks it against the **record of record**: a build requirement on a package the record does not name is reported, a component with no build system is reported (with pip's default floor checked against the record's fix versions, not merely against the record's package set -- the default's package IS named by the record, so a coverage check alone would pass it), a manifest that **cannot be read** is reported, and a record that **cannot be read** is reported rather than treated as a clearance |
| CI-45 | The build gate held a **declaration set** -- six components declare `setuptools`, so six declarations collapse into one list -- and the rule took `declarations[0]`, the **alphabetically first** component's specifier, and compared the lock's pinned version against **that one**, while the report named **all six** components. Two defects follow: a **stricter** floor declared by any component other than the first is **invisible** (the first declaration's looser floor is satisfied, so the lock passes and the stricter declaration is never read), and a **looser** floor is **attributed to every component**, including the components that declared a floor the lock *does* satisfy -- so the report says "does NOT satisfy every declaration of it" and then quotes one component's specifier while naming six culprits. Measured: `northstar-run-contract` (the fifth of six) declaring `setuptools>=90.0.0` against a lock pinning `84.2.1` left **both** gates **exiting 0**; making `northstar-agent-interop` (the first) the strict one exited 1, but the report named **all six** components | **P2** | **fixed** -- the declaration set is a **parameter**, **every** declaration of a package is compared against the lock's pinned version, and one report per package names **each failing component with the specifier it declares** -- the satisfied components are no longer named |
| CI-46 | The workflow-contract gate's `ACTION_INPUTS` table is **hand-enumerated** -- one row per third-party action -- and the rule that reads it said **nothing** about an action it did not know (`if table is None: return []`). The workflows used **thirteen** third-party actions and the table named **twelve**: `actions/setup-node` was missing. Measured: a step setting `node-verison: '22'` (a misspelling) on that action left **every gate in the repository exiting 0** -- the runner ignores an input the action does not declare, so the step installed the runner's default Node instead of 22, and the TypeScript face ran on the wrong version. Second: the table records the SHA it was **read at**, and nothing tied that to the SHA the workflow **pins**, so a workflow that moved to a different commit was checked against a table describing a different version of the action | **P2** | **fixed** -- the missing row is added (read from the action's own `action.yml` at the pinned SHA); an action the table does not name is now **reported**, with the set of actions derived from the workflows; and an action pinned at a SHA the table was not read at is **reported** |
| CI-47 | The release-component-set gate held the publishing sites in a hand-written table (`SITES`), and **two of its three patterns never matched their own sites** -- the component lists in `release.yml` and `install_smoke.sh` are written across two lines with a backslash between them, and `[^^\n]*?` cannot cross a line boundary. A pattern that does not match falls back to "every component name the FILE mentions anywhere", so the fallback could not see an **omission**: a file that mentioned the omitted component in a **comment** still yielded the whole set. Measured: `release.yml`'s wheel build changed to omit `northstar-agent-runtime`, with a comment naming it, left the gate printing its clearance line and **exiting 0** -- the gate was green on a release workflow that would publish **five** wheels. Second: the table named three sites, and a fourth -- a new script that publishes wheels -- was checked by nothing; a planted `examples/new_smoke.sh` publishing five of the six components left the gate **exiting 0** | **P2** | **fixed** -- the sites are now **derived** from the tree (a surface that runs a `pip install`/`pip wheel` reaching into `components/`), each site's set is read from the **loop header whose body contains the command** rather than from the whole file, the tree's files are read **through git** and the tree must be the **top** of its own repository, and a tree whose files **cannot be listed** is **reported** -- an unknown set of sites is not an empty one |

## CI-30 — The gate read one lock, and the parser came from the index unhashed

**The findings.** Three, all measured, all the same shape as CI-29: the
gate was scoped to what its author had edited, and the thing it did not
read was the thing that mattered.

**F1 — the drift gate read one of the repository's two hashed locks.**
`scripts/check-lockfile-drift.py` compared `requirements.lock` against
`components/northstar-agent-runtime/requirements-lock.in` and stopped
there. `build-constraints.in` and `build-constraints.lock` — the pair
that covers *everything this repository's CI installs from the index*,
including the build backend, pip itself and the parser the gates read
the workflows with — were invisible to it.

Measured, on a copy of the tree with `build-constraints.in` drifted from
`setuptools==84.2.1` to `setuptools==84.3.0`:

```
PRE-slice  scripts/check-lockfile-drift.py   ->  exit 0   (green)
POST-slice scripts/check-lockfile-drift.py   ->  exit 1
  LOCKFILE DRIFT: the build-constraints lock: the requirement
  'setuptools==84.3.0' is declared by the lock's input, but the lock
  pins setuptools==84.2.1, which does NOT satisfy it.
```

The other two gates were green over the same drift too — they do not
read that pair either, which is a different question and a different
gate.

**F2 — the workflow installed a version the lock does not pin.** The
`agent-runtime` job's drift-gate step began:

```
python -m pip install --quiet 'packaging==26.4'
```

and the comment beside it claimed the pin was "the version the lock
itself pins". It was not: `build-constraints.lock` pins
`packaging==26.0`. Measured: 26.4 against 26.0 — a mismatch, described
in prose as a match.

**F3 — that install was not hash-verified.** The line carried no
`--require-hashes`, so the artefact pip fetched was verified against
nothing. A pin without a hash is a version, not an artefact: the same
version can be re-uploaded under a different hash and pip would accept
it. (26.4 *is* hashed in the runtime lock, but the install did not use
that lock, so the hash was never consulted.)

**The fixes.**

1. `scripts/check-lockfile-drift.py` holds `LOCK_PAIRS` — a list of
   *named* pairs — and checks each one. Every message carries the
   pair's label, because "the lock" is ambiguous the moment there are
   two, and an anonymous lock cannot be acted on: nobody knows which
   file to regenerate.
2. The gate's own **coverage** is now checked: the self-test verifies
   that the gate's own constant still names both pairs, and that every
   problem carries its pair's label. Without this, the crafted
   self-test cases — which build their own pairs — cannot see the
   constant losing a pair, because every case hands the gate a pair to
   read. Measured: reverting `LOCK_PAIRS` to one pair left the
   pre-slice self-test **green** (12/12); with the coverage check it
   fails.
3. `.github/workflows/test.yml` installs the parser **from the hashed
   lock**:

   ```
   python -m pip install --quiet --require-hashes -r ../../build-constraints.lock
   ```

4. `scripts/check-build-constraints.py` gained the class rule: **no CI
   step may install from the index without a hashed lock**. The
   exemptions are each for a stated reason — a component install (this
   repository's own package, covered by the `--build-constraint` rule),
   a line that installs nothing (`--version`, `--dry-run`), a line that
   names a hashed lock or carries `--require-hashes`, and pip itself
   (covered by its own rule, so that one defect is not counted twice).

**F4 — found while fixing F3: a lock path that names a file that is not
there.** The `documentation` job ran at the workspace root but named the
lock `../../build-constraints.lock` — a path copied from the
`agent-runtime` job, which *does* run in a subdirectory. Resolved from
the workspace root, `../../` climbs out of the repository, so pip would
have failed on a missing file and reported a broken lock rather than a
wrong path. The path is now `build-constraints.lock`, and
`scripts/check-build-constraints.py` resolves every lock path against
**the job's own working directory**, so it cannot rot back. The same
`../../` path in the `agent-runtime` job is still correct — that job's
working directory is `components/northstar-agent-runtime`, so `../../`
lands on the repository root, where the lock is.

**Teeth.**

*Mutation teeth on the drift gate* — each mutation breaks one rule, and
the self-test must fail:

| # | Mutation | Self-test |
|---|---|---|
| M1 | `LOCK_PAIRS` reverts to **one** pair (the original defect) | **fails** — "the gate does not read the build-constraints lock" |
| M1b | the build pair is **renamed** (same pair, wrong label) | **fails** — the coverage check |
| M2 | the "pin without a hash" rule never fires | **fails** |
| M3 | the "requirement the lock does not cover" rule never fires | **fails** |
| M3b | the same rule fires for **every** requirement | **fails** |
| M4 | the "locked version does not satisfy the requirement" rule never fires | **fails** |
| M5 | the label is dropped from the messages | **fails** |

*Mutation teeth on the build-constraints gate*:

| # | Mutation | Self-test |
|---|---|---|
| N1 | the index-install rule never fires | **fails** |
| N2 | the index-install rule fires on every line | **fails** |
| N3 | the comment exemption is removed | **fails** |
| N4 | the lock-path rule never fires | **fails** |
| N5 | the job's working directory is ignored (always the root) | **fails** |
| N6 | a hashed lock is no longer an exemption | **fails** |
| N7 | `--require-hashes` is no longer an exemption | **fails** |

**Two count assertions that were counts and had to become
assertions.** The drift gate's crafted cases asserted only the *number*
of problems. Two of its rules can fire on one crafted input — "the lock
does not cover this requirement" and "the locked version does not satisfy
it" — and a count that expects 1 is satisfied by *either*. So a rule
that stopped firing could leave the count untouched and the self-test
green. Measured: with count-only assertions, mutation M3 (the
"not covered" rule disabled) left the self-test **green** (12/12). Every
case now also says **which** problem it expects, and M3 fails.

The same shape on the build gate: the "COMMENTED install is not an
install" case named a comment about `pip install --upgrade pip`, which
is exempt *anyway* — so the case would pass whether or not the comment
exemption worked. It was vacuous. The comment now names an install the
rule *would* fire on, and the mutation that removes the comment
exemption fails.

**Counts.** The drift gate's self-test grew from 6 to **12** cases; the
build-constraints gate's from 30 to **37**. All five gates and all five
self-tests pass.

**The hash check is real, not just a flag.** Measured in a fresh venv:
`pip install --require-hashes -r build-constraints.lock` succeeds and
yields `packaging 26.0` — the locked version, not the 26.4 the workflow
used to pin. With every hash in the lock rewritten to zeroes, pip
refuses:

```
ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE.
  packaging==26.0 from https://files.pythonhosted.org/...
      Expected sha256 0000...0000
           Got        b36f1fef9334a5588b4166f8bcd26a14e521f2b55e6b9de3aaa80d3ff7a37529
```

**Open.** The `documentation` job's lock path was fixed as part of this
slice (F4), and the rule that keeps it fixed is in
`scripts/check-build-constraints.py`. Nothing else in this slice is left
open.


## CI-31 — The advisory gate read one surface, and an empty table entry read as a clearance

**The findings.** Two, both in the same shape as CI-29 and CI-30: a gate
scoped to what its author had edited, and a record that said nothing where
it was read as saying something.

**F1 — two of the four packages CI installs from the index were in NO
advisory table.** `scripts/check-dependency-advisories.py` has a rule:

> *"a dependency that is not in the table is a dependency nobody
> checked"*

and it applied that rule to the runtime's three requirement files. The
packages CI installs **from the index** -- declared in
`build-constraints.in` and pinned in `build-constraints.lock` -- were
never read by it at all. Measured across both tables:

| surface | declared | in a table | not in a table |
|---|---|---|---|
| the runtime's requirement files | 6 packages + 3 internal | 6 | 0 |
| `build-constraints.in` | `setuptools`, `pip`, `pyyaml`, `packaging` | 2 | **`pyyaml`, `packaging`** |

`pyyaml` has **eight** published advisories (four GHSA + four PYSEC
aliases). The pin is 6.0.3, above every fix version, so the pin was
*safe* -- but "safe by luck" is not "checked", and the table is what
turns luck into a record.

**F2 — the build gate's table listed `pip` with an EMPTY list.** An empty
list in a table whose other entries are all real advisories reads as
"looked up, nothing affects it". OSV reports **thirteen** advisories for
pip, the newest fixed in 26.2.0. The pin is 26.3.1, above every fix
version, so again the pin was safe and the *record* was not.

**A third, smaller finding.** The runtime's own advisory table carried
`pyyaml` and `packaging` entries -- packages the runtime does **not**
declare. They were harmless (the table is keyed by package, and the
runtime never declares them) but they were the wrong table: a table
entry for a package the surface does not declare is a record of a lookup
that does not match what CI installs. Removed, and the two tables now
partition the surfaces exactly:

```
runtime ADVISORIES  : anthropic, jsonschema, opentelemetry-api,
                       opentelemetry-sdk, pytest, regex
build ADVISORIES    : setuptools, pip, pyyaml, packaging
```

**The fixes.**

1. `scripts/check-dependency-advisories.py` reads the **second surface**:
   `build-constraints.in` (the declarations), `build-constraints.lock`
   (the pins) and its own `BUILD_ADVISORIES` table (the record). The
   same three rules apply -- the floor must exclude the vulnerable
   versions, the pin must exclude them, and a package in no table is a
   problem.
2. `scripts/check-build-constraints.py`'s table now carries pip's
   **thirteen** advisories and pyyaml's **four** (GHSA ids), and
   `packaging` with an empty list -- which is a claim about a lookup
   rather than a silence.
3. **A table-coverage rule.** A table entry that is *deleted* is
   invisible to every other rule: the advisory rule reads the table and
   finds nothing to say, and the lock rule finds a pin that satisfies
   the declared range. Measured: removing `packaging` from the build
   table left the gate **green** (42/42) -- the exact shape of the
   CI-31 finding. The rule now requires every package the lock pins to
   be named by the table, and every table entry to be pinned by the
   lock.

**Teeth.**

*Failing-before* -- on a copy of the tree:

| planted defect | pre-slice gate | post-slice gate |
|---|---|---|
| the build lock pins `pyyaml==5.1` (below three fix versions) | **exit 0** | **exit 1** -- six problems, three on the floor and three on the pin, each naming the advisory |
| a package (`tomli`) declared and pinned, in **no** table | **exit 0** | **exit 1** -- "not in the advisory table" |

*Mutation teeth on the advisory gate*:

| # | Mutation | Self-test |
|---|---|---|
| A1 | the build surface is never checked | **fails** |
| A2 | the build **lock** is never checked | **fails** |
| A3 | the build **declarations** are never read | **fails** |
| A4 | the build table has **no pip advisories** (the original hole) | **fails** |
| A5 | the build table has **no pyyaml advisories** (the original hole) | **fails** |
| A7 | a package in no table is not a problem | **fails** |
| A8 | the build pin rule never fires | **fails** |

*Mutation teeth on the build gate*:

| # | Mutation | Self-test |
|---|---|---|
| B1 | the build advisory rule never fires | **fails** |
| B2 | the table has `pip` with an **empty** list (the original hole) | **fails** |
| B3 | the table has **no pyyaml** entry (the original hole) | **fails** |
| B4 | the table has **no packaging** entry | **fails** (before the coverage rule: **passed**) |

**The coverage case, and why it is two cases.** The first version of the
advisory self-test called the rule functions *directly*, so a gate whose
`problems()` stopped reading the build surface still passed every crafted
case -- the same shape as the CI-30 finding, where a self-test that
exercises the FUNCTION cannot see the CALLER stop calling it. The gate's
coverage is therefore checked through its **own entry point**, against a
crafted tree.

And it is **two** cases, not one: one plants the defect in the build
*lock* only, and one in the build *input* only. A case that plants it in
both halves cannot tell the halves apart, because either one alone would
still fire -- measured, and the case was split.

**Counts.** The advisory gate's self-test grew from 16 to **24** cases;
the build-constraints gate's from 37 to **46**. All five gates and all
five self-tests pass.

**Open.** Nothing in this slice. The runtime's *transitive* pins remain
outside the table, by the standing decision recorded in the advisory
gate's docstring: a table naming all of them is a table nobody keeps
current, and a table nobody keeps current looks like coverage where there
is none.

> **CLOSED by CI-41.** The standing decision was measured and found
> wrong: the table named the packages the repository **DECLARES**, the
> lock pins the packages it **INSTALLS**, and the second set is the
> larger one -- so the packages the table did NOT name were exactly the
> packages CI installs and nobody checks. The table now names every
> package the lock pins, a rule refuses a pin it does not name, and a
> **command** (`scripts/refresh-advisory-table.py`) keeps it current.

## CI-32 — The advisory gate read one component's manifest, and the other five were read by no gate at all

**The finding.** CI-31 closed the advisory gate's blind spot over the
packages CI installs *from the index*. It had a second, quieter blind
spot over the **components**: it read `project.dependencies` from
**one** manifest -- `components/northstar-agent-runtime/pyproject.toml`
-- and from nothing else in the repository.

Every component in `components/` ships a wheel, and a wheel's metadata
carries its `Requires-Dist` list. So a component that declares an index
dependency makes **every installer of that wheel** resolve that package
from the index -- unpinned, unhashed, and, unless the advisory table
happens to name it, unchecked. Six components ship wheels; one was read.

Measured, the surface that was invisible:

| component | declares | read by a gate? |
|---|---|---|
| `northstar-agent-runtime` | 5 extras, 6 packages + 3 internal | **yes** -- by the runtime surface |
| `northstar-agent-interop` | `northstar-run-contract`, `northstar-host` | **no** |
| `northstar-host` | `northstar-run-contract` | **no** |
| `northstar-durable-run` | `northstar-run-contract`, `northstar-host`, `northstar-run-evidence` | **no** |
| `northstar-run-contract` | none | **no** |
| `northstar-run-evidence` | none | **no** |

Every one of those declarations is a **sibling component**. There is no
published version of a sibling to pin -- the code that runs is the code
in this tree -- so today there was nothing to flag. That is exactly the
point: the absence of a finding was a **property of the tree at this
moment**, not a property of any rule. One `dependencies = ["requests"]`
added to `northstar-host/pyproject.toml` would have reached every
installer of the `northstar-host` wheel unchecked, and no gate in this
repository would have said so.

**Two facts that made the fix harder than it looked.**

*F1 -- "internal" was a hand-written list.* The first version of the rule
knew the siblings from a literal set in the gate. A component added
later would not be in that set, and the gate would report the
repository's own component as an unchecked index dependency -- a false
positive, which is worse than no rule, because a gate that cries wolf
is a gate people learn to ignore. The set is now **derived from the
tree**: every component's `project.name` is read and normalised. The
hand-written set survives only as the **fallback** for a tree whose
manifests cannot be read, where the alternative would be reporting the
repository's own components as unchecked.

*F2 -- names must be normalised on both sides.* pip treats
`northstar_run_contract` and `northstar-run-contract` as the same
distribution. A comparison that normalises one side and not the other
calls a sibling an index package. Both sides are normalised
(`re.sub(r"[-_.]+", "-", name).lower()`), and the self-test's crafted
tree carries a sibling whose directory name, distribution name and
declared dependency are written in three different forms, so the
normalisation is exercised rather than assumed.

**The fixes.**

1. `scripts/check-dependency-advisories.py` reads a **third surface**:
   every component's `project.dependencies` and
   `project.optional-dependencies`. A declared package that is neither
   a sibling component nor a package in an advisory table is a problem
   -- and the message says why it matters: *"a wheel's metadata carries
   this dependency to every installer of the wheel."*
2. A package that **is** in the table gets the same treatment as on the
   other surfaces: its floor must exclude every version the recorded
   advisories affect, and a declaration with **no** floor is a problem
   too, because a range with no floor is a range that admits everything.
3. The internal set is derived from the tree, and the derivation falls
   back to the hand-written list only when the tree cannot be read.

**A rule written twice is a rule that can drift.** The component and
build surfaces each grew a rule body, and then a rule body each. The
copy that drifts is the copy nobody reads, so both surfaces now have
ONE implementation, with the no-argument variant delegating to the
`_for` variant that takes the crafted input.

**Teeth.**

*Failing-before* -- on a copy of the tree, with `requests>=2.0` planted
into `northstar-host/pyproject.toml`:

| planted defect | pre-slice gate | post-slice gate |
|---|---|---|
| a component declares an unchecked index package | **exit 0** | **exit 1** -- "northstar-host [dependencies] declares 'requests', which is neither a sibling component nor a package in the advisory table" |

*Properties measured on the crafted tree*:

| planted case | post-slice gate |
|---|---|
| a **new** sibling component depends on a sibling | **exit 0** -- not a problem; the internal set is derived, so a new component is internal without anyone editing the gate |
| the **new** component depends on an unchecked index package | **exit 1** |
| the new component's floor admits a known advisory (`pytest>=8,<10`) | **exit 1** -- names the advisory and the fix version |
| a sibling named with **underscores** (`northstar_run_contract`) | **exit 0** -- still a sibling; the comparison normalises both sides |

*Mutation teeth on the advisory gate*:

| # | Mutation | Self-test |
|---|---|---|
| C1 | the component surface is never checked | **fails** |
| C2 | the components' manifests are never read | **fails** |
| C3 | the component list is empty (no component is read) | **fails** |
| C4 | a sibling is no longer treated as internal | **fails** |
| C5 | an index package nobody checked is not a problem | **fails** |
| C6 | the component floor rule never fires | **fails** |
| C7 | the internal set falls back to the hand-written list | **fails** |
| C8 | a sibling's name is normalised differently on each side | **fails** |

**The coverage case asserted the wrong thing, and said so.** The first
version of the component coverage case asked only "did the gate report
*some* problem?". A mutation that emptied the derived internal set left
that case **green**, because the gate then reported the repository's own
siblings as unchecked index packages -- a problem, but not the one the
case was about. A coverage case that accepts any report passes for the
wrong reason the moment the gate reports something else. The case now
pins the **count and the content** of the report, and it carries a copy
of the real component tree (not a replacement), because a derived set
over a tree that holds only the fake component would flag the real
siblings -- the same wrong reason, from the other direction.

**Counts.** The advisory gate's self-test grew from 24 to **29** cases.
All five gates and all five self-tests pass; the targeted CI and release
tests pass (46 tests, 42 subtests).

**Open.** The *transitive* pins remain outside the table, by the same
standing decision as CI-31 -- **closed by CI-41**, which measured that
decision wrong and named every package the lock pins. A sibling
component has **no published version to pin**: `northstar-host/pyproject.toml` says so in its own
comment -- *"Install the dependency from this repository first until
northstar-run-contract is published; then a bare `pip install .` resolves
it."* The rule above is what keeps that sentence true, by refusing a
dependency that is neither a sibling nor a checked index package.

## CI-33 — The TypeScript face's suite step was green over an empty suite

**The findings.** Two, and the first is the sharpest of this audit's
shape: a step that reported success over nothing at all.

**F1 — `node --test` exits 0 when its glob matches nothing.** The face's
suite step in `test.yml` read:

```yaml
      - name: TypeScript face tests
        run: |
          node --version
          cd sdk-ts && node --test "test/*.test.ts"
```

Measured on this host, in a directory with an empty `test/`:

```
# tests 0
# pass 0
# fail 0
exit=0
```

So the step was green whether the tests existed, whether the glob matched
them, and whether the runner collected them at all. A step that reports
success over nothing is not a check; it is a green light wired to
nothing. The same is true of `python -m pytest`, which also exits 0 with
no tests collected -- so this is a property of the *runner*, not of node,
and it applies to every "run the suite" step in any language.

**F2 — "the face installs nothing" was a property of the source text, read
by no gate.** The audit's own "Remaining, honestly" table said the
TypeScript face has no `package-lock.json` "because the evidence says
they install nothing". The evidence was: every import in `src/` and
`test/` is relative or `node:`-prefixed. That is **true today** --

```
$ grep -rn 'from "[^".]' sdk-ts/src sdk-ts/test | grep -v 'from "node:'
  (nothing)
```

-- and it was a **reading of the source text**, not a rule. One bare
`import something` would make the face depend on a package from a
registry that no lock pins and no advisory table names, and the pipeline
would say nothing. CI-26 locked the Python runtime's dependencies, CI-27
locked the build environment, CI-32 covered the components' manifests --
and the one face that ships as TypeScript was covered by a sentence in a
table.

**The fixes.**

1. **The step proves it collected tests.** Node's TAP reporter prints a
   `# tests N` summary line, and the step now insists that N is not zero:

   ```yaml
          tap=$(mktemp)
          cd sdk-ts && node --test --test-reporter=tap "test/*.test.ts" > "$tap"
          grep -E '^# tests [1-9]' "$tap"
   ```

   The output goes to a **file**, not through a pipe, and that is
   deliberate: this workflow's default `run:` shell is `bash -e` **without
   `pipefail`**, so `node ... | tee` would report *tee's* exit status and
   hide a failing suite. With a redirect, a failing suite fails the step,
   and a missing suite fails the grep.

2. **A new gate**, `scripts/check-typescript-face.py`, settles three
   rules: the suite step must assert a test count; the face must declare
   **no** dependency (`dependencies`, `devDependencies`,
   `optionalDependencies`, `peerDependencies`) and no source may import a
   bare module; and a `package-lock.json` must not exist, because no CI
   step installs from it -- a lockfile nobody installs from is a promise
   of pinned installs that nothing honours.

**Teeth.**

*Failing-before*, measured on the actual step, in a copy of the tree with
the suite emptied:

| step | suite emptied |
|---|---|
| the pre-slice step, verbatim | **exit 0** -- six lines of TAP, zero tests, green |
| the post-slice step, verbatim | **exit 1** -- the grep finds no `# tests [1-9]` line |

The three failure modes of the new step, each measured: an **empty
suite** -> exit 1; a **missing `sdk-ts` directory** -> exit 1; a **failing
test** -> exit 1.

*Failing-before*, on a crafted tree with the pre-slice workflow and a
planted bare import:

```
TYPESCRIPT FACE: test.yml: job 'agent-runtime': the step that runs the
  TypeScript face's suite does not assert that it collected any test.
TYPESCRIPT FACE: components/northstar-agent-runtime/sdk-ts/src/run.ts
  imports 'some-registry-package'. ...
```

*Mutation teeth on the new gate*:

| # | Mutation | Self-test |
|---|---|---|
| T1 | the collection assertion is never required | **fails** |
| T2 | the bare-import rule never fires | **fails** |
| T3 | the declared-dependency rule never fires | **fails** |
| T4 | a bare import is not detected | **fails** |
| T5 | the lockfile rule never fires | **fails** |
| T6 | the workflow is never read | **fails** |
| T7 | the `export ... from` form is not read | **fails** |
| T8 | the coverage case is never run | **fails** |
| T9 | the lockfile rule is not reached | **fails** |

**Two shapes the self-test had to be taught.** The first version of the
crafted cases handed the gate its workflow directly, so a gate that
stopped reading the workflow still passed every case -- the CI-30
finding, for the fourth time. The coverage is therefore checked through
the gate's **own entry point**, with its globals pointed at a crafted
tree, and the coverage check covers **all three** surfaces (the
workflow, the manifest, the sources). The second: a check on the checks
can itself be switched off, so the coverage check's **run count is
pinned** at 1 -- otherwise removing the call narrowed what the self-test
covers without anything failing.

**Counts.** The new gate's self-test is **14** cases. All six gates and
all six self-tests pass; the targeted CI, release and TypeScript-parity
tests pass (67 tests, 42 subtests).

**Open, and why it is not closed here.** The face's `tsconfig.json`
carries `strict: true` and the package declares a `typecheck` script --
and **no workflow runs it**, and `typescript` is not a dependency, so
**nothing type-checks the TypeScript sources today**. That is recorded as
**CI-34** rather than fixed here: making the face type-checked means
adding `typescript` to `devDependencies`, which means a lockfile, which
means the CI step must install from it -- a larger change to the face's
install model than this slice takes on, and one that would undo the
"installs nothing" property this slice enforces. It needs a decision
about whether the face's zero-dependency property is worth more than its
type-checking.

## CI-35 — A gate that reports its property over a surface that is not there

**The findings.** Two, and the second one is the older habit this audit
keeps finding.

**F1 — an absent surface read as a clean one.** CI-33 found a runner that
exits 0 over zero tests. The hunt for that shape in the other faces came
up empty, and the measurement is worth recording:

| runner | zero tests collected | exit |
|---|---|---|
| `node --test "test/*.test.ts"` (empty `test/`) | `# tests 0` | **0** |
| `node --test` (nonexistent path) | -- | 1 |
| `python -m unittest discover -s tests -p 'test_*.py'` | -- | **5** |
| `python -m pytest -q tests` (empty dir) | -- | **5** |

So the Python faces are safe: `unittest` and `pytest` both exit **5**,
not 0, when they collect nothing. The hole was the *other* direction, and
it is the one every gate in this repository shared: **every surface read
by the six gates was guarded by "if it is not there, skip it"**. The
advisory gate walked `REQUIREMENTS_FILES`, `PYPROJECT` and `LOCK`, and
skipped whichever did not exist. The TypeScript gate read a workflow and
a manifest, and skipped whichever did not exist. So a **missing** surface
was indistinguishable from a **clean** one.

Measured on this host, on a copy of the tree with one surface deleted and
nothing else changed:

| surface deleted | pre-slice: which gates still exited 0 | what a gate said |
|---|---|---|
| `components/` | advisory, **typescript-face**, action-pins, workflow-contracts | advisory: *"every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect"* |
| `sdk-ts/` | **all six** | typescript-face: *"the TypeScript face's suite step proves it collected tests, and the face installs nothing"* |
| the runtime's `pyproject.toml` | **all six** | advisory: *"every declared dependency's floor ... excludes the versions the recorded advisories affect"* |
| `build-constraints.in` | advisory, typescript-face, action-pins, workflow-contracts, build | -- |
| the runtime's `requirements.txt` | advisory, typescript-face, action-pins, workflow-contracts, build | -- |
| **every** workflow | advisory, typescript-face | action-pins and workflow-contracts both reported their property and exited 0 |

The sharpest row is `sdk-ts/`: **all six gates exited 0**, and the
TypeScript gate -- the one whose entire subject is that face -- said the
face's suite step proves it collected tests, about a face that does not
exist. A green light wired to nothing (CI-33) and a green light wired
to nothing *at all* (here) are the same defect seen from two sides.

**F2 — the build gate's component list was hand-written.** CI-27 moved
the build environment into the lock, and CI-28 narrowed the six
components' `[build-system] requires`. Both of those enumerated the
components -- but the **build gate enumerated them in a literal tuple**
in its own source:

```python
COMPONENTS = (
    "northstar-agent-runtime",
    "northstar-agent-interop",
    ...
)
```

so a component added to `components/` after that tuple was written would
carry **no build-environment rule at all**. Measured: a planted
component with `[build-system] requires = ["setuptools>=61"]` -- the
**exact** CI-27 defect -- was reported by the advisory gate (for its
`requests` dependency) but was **green** in the build gate, both before
and after this slice's other work:

```
$ python3 scripts/check-build-constraints.py     # with the planted component
every component's build environment is locked to a hashed version, and
every CI step that installs one applies the lock
exit=0
```

The same shape as the CI-32 finding, one level down: the advisory gate
read **every** component's manifest, but the build gate read **the ones
its author listed**.

**The fixes.**

1. **Every gate refuses a governed surface that is absent.** Each gate
   gained an `_absent_surface_problems()` that names the missing
   surface, says what the gate could not establish because of it, and is
   called from the gate's **own entry point** -- `problems()` for the
   advisory and build gates, `all_problems()` for the TypeScript,
   action-pins and workflow-contracts gates. The rule is deliberately
   **not** in the per-item rule function: the gates' crafted self-test
   cases hand the gate their own manifests and workflows, and a rule
   that fired on those would fail every case for the wrong reason.

   The advisory gate's absent surfaces are: the three requirement files,
   the runtime's `pyproject.toml`, the lock, the build-constraint input
   and lock, and the components directory. The TypeScript gate's are:
   the face directory, the face's `package.json`, and the workflow that
   runs the face's suite. The two workflow gates' is: `.github/workflows`
   and at least one workflow in it.

2. **The build gate's component list is derived.** `_components()` walks
   `components/*/pyproject.toml` and returns the names it finds; the
   hand-written `COMPONENTS` tuple survives only as the **fallback** for
   the case where the components directory is missing (and that case is
   now itself a reported problem). A component added to the tree is
   governed without anyone editing the gate.

**Teeth.**

*Failing-before*, measured by deleting each surface from a copy of the
tree and running all six gates:

| surface deleted | pre-slice all-green? | post-slice all-green? | post-slice: which gate refuses |
|---|---|---|---|
| `components/` | no | **no** | advisory, typescript-face, build-constraints, lockfile-drift |
| `sdk-ts/` | **YES** | **no** | typescript-face |
| the runtime's `pyproject.toml` | **YES** | **no** | dependency-advisories |
| `build-constraints.in` | no | **no** | dependency-advisories, lockfile-drift |
| the runtime's `requirements.txt` | no | **no** | dependency-advisories, lockfile-drift |
| every workflow | no | **no** | typescript-face, ci-action-pins, ci-workflow-contracts, build-constraints |

*Failing-before* on the hand-written component list, with a planted
component declaring `setuptools>=61`:

```
PRE-SLICE  check-build-constraints    exit 0  every component's build environment is locked ...
POST-SLICE check-build-constraints    exit 1  BUILD CONSTRAINT: northstar-planted-component
          declares the build requirement 'setuptools>=61', whose lower
          bound 61 is below 65.5.1, the version that fixes
          GHSA-r9hx-vwmv-q579. ...
```

*Mutation teeth* -- every mutation of a rule's own branch, applied to the
gate and run against its own self-test:

| # | Mutation | Self-test |
|---|---|---|
| A1 | the advisory gate's absent-surface rule is not reached | **fails** |
| A2 | the advisory gate's empty-components branch never fires | **fails** |
| A3 | the TypeScript gate's absent-surface rule is not reached | **fails** |
| A4 | the TypeScript gate's workflow-absent branch never fires | **fails** |
| A5 | the TypeScript gate's manifest-absent branch never fires | **fails** |
| A6 | the action-pins gate's absent-surface rule is not reached | **fails** |
| A7 | the workflow-contracts gate's absent-surface rule is not reached | **fails** |
| A8 | the build gate's component list is not derived | **fails** |
| A9 | the build gate's components-directory rule never fires | **fails** |

**Two shapes the self-test had to be taught.** The first: the coverage
is checked through the gate's **own entry point** with its globals
pointed at a crafted tree -- the CI-30 finding, for the fifth time. A
self-test that exercises the rule *function* cannot see the *caller*
stop calling it, which is precisely the defect F1 is.

The second: an **absent** directory and an **empty** directory are
different surfaces, and each has its own branch in the rule. The first
version of the coverage checked only the absent case, and two mutations
stayed green -- not because the rules were wrong, but because the
`elif` branches were **unreachable from the coverage case**. The
coverage now exercises all three TS surfaces (face absent, manifest
absent, workflow absent) and both component-directory states (absent,
present-but-empty).

**Counts.** The gates' self-tests are **29** (advisory), **14**
(TypeScript face), **12** (action pins), **22** (workflow contracts) and
**46** (build constraints) cases, all passing; the targeted CI, release
and TypeScript-parity tests pass (67 tests, 42 subtests).

**What is still open.** Nothing in this slice: the two findings are
closed by the gates themselves, and the gates' coverage of their own
rules is pinned by mutation. The open items of this audit are
unchanged -- CI-9 (branch protection, finding-only: the API answers
`GET /rulesets` with `[]` and `GET /branches/main/protection` with
401), CI-34 (the TypeScript face is never type-checked -- a decision,
not a mechanical fix), and the transitive-pin and sibling-version items,
which are **closed by CI-41**: the table now names every package the
lock pins, the names are normalised on both sides of every comparison,
and a sibling's version constraint is checked against the version this
tree declares.

## CI-36 — A step that could never pass, and the rule that only checked one tool

**The finding.** Two facts, and the first one made the second one
invisible.

**F1 — `semgrep` is not on the runner image.** The gate
`scripts/check-semgrep-rules-can-fire.py` plants one defect per rule in
`.semgrep/northstar-security.yml` and asks `semgrep` whether every rule
reports its plant. The `Semgrep ruleset can fire` step ran it on the
**bare runner**:

```yaml
      - name: Semgrep ruleset can fire
        run: python3 scripts/check-semgrep-rules-can-fire.py
```

The `actions/runner-images` Ubuntu 24.04 Readme (image version
`20261129.29.1`) was fetched in full: the **Tools** list, the **CLI
Tools** list, the apt package list and the cached-tools list between
them contain **zero** occurrences of "semgrep". The same is true of the
22.04 toolsets. The `semgrep` job in `semgrep-trivy.yml` does have it --
that job runs inside the pinned image
`semgrep/semgrep@sha256:6b9720fe...`, which carries semgrep 1.188.0 --
but the `documentation` job declares no `container:`, so it ran on the
bare runner, where the tool is absent.

The gate's own behaviour when the tool is missing:

```
$ python3 scripts/check-semgrep-rules-can-fire.py
semgrep is not installed; cannot check the rules. ...
$ echo $?
2
```

So the step could never pass. It died **before it planted anything** --
it did not measure the ruleset and find them wanting; it never reached
the measurement.

**And the step was in the middle of the job.** The `documentation` job's
steps, at the time:

| # | step | what it settles |
|---|---|---|
| 0-6 | checkout, install the parser, setup Node, structure tests, build and link check, agent-text checks | the repository's own suites |
| **7** | **Semgrep ruleset can fire** | **the ruleset's own teeth** |
| 8-20 | action pins, workflow contracts, dependency advisories, TypeScript face, lockfile drift, build constraints, task fixture controls, delivery seal | **every gate this audit added** |

A step that fails at position 7 stops the job there. The thirteen steps
after it -- **every gate this audit wrote** -- never ran. So the audit's
own gates were, on that job, unmeasured: the pipeline was red for a
reason that had nothing to do with the code, and the gates that would
have spoken about the code were silent.

**F2 — the gate that already knew this shape checked one tool.** The
contracts gate has a rule for exactly this defect:

> Every `run:` step that shells out to a tool the job never installs.

It checked `trivy`, and it read the tool from the step's own **text**.
Two things followed. First, the rule could not see a gate whose tool
requirement is not named in its step -- and this gate's step named
`python3`, not `semgrep`, so the rule never fired on it. Second, the
rule **skipped container jobs entirely** (`if job.get("container"):
continue`), because a container brings its own tools and a job inside
one is not measured against the runner image. That skip is right; but it
also meant the rule could not see a step that runs a container image
*from inside a bare-runner job* -- which is exactly how a bare job can
have the tool.

**How the fix was measured.** The tool requirement is now declared
**where the gate that needs it lives**:

```python
#: The tools this gate needs to run at all.
REQUIRED_TOOLS = ("semgrep",)
```

The contracts gate reads that declaration with `ast` -- it parses every
`scripts/*.py` and picks up the module-level `REQUIRED_TOOLS` -- so the
requirement is a machine-readable fact rather than a phrase in a
comment. The step now runs in the **pinned container**, the same image
the `semgrep` job scans with:

```yaml
        run: |
          docker run --rm \
            --volume "$GITHUB_WORKSPACE:/repo" \
            --workdir /repo \
            semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8 \
            python3 scripts/check-semgrep-rules-can-fire.py
```

The pinned image carries `ruamel.yaml` rather than PyYAML, so the gate
reads the ruleset with whichever reader is present.

**The rule, before and after.** Measured on a copy of the tree with the
step reverted to its pre-slice form:

| tree | the contracts gate |
|---|---|
| **pre-slice** (bare runner, one step) | exit **0** -- *"every workflow's declared action inputs are the ones the actions declare..."* |
| **post-slice** (the pinned container) | exit **0** |
| **pre-slice** step, with the new rule | exit **1** -- *"job 'documentation' runs 'check-semgrep-rules-can-fire.py', which needs the 'semgrep' tool, but nothing in the job provides it AT THAT STEP."* |

**The ordering, and why the rule had to change to catch it.** The first
version of the rule collected the available tools **per job**: any step
in the job that ran the semgrep container marked `semgrep` available for
the whole job. That passes the pre-slice case for the wrong reason --
the *later* container step vouched for the *earlier* bare step, and the
earlier step would still have failed. So the availability is now carried
**step by step**: a `setup-` action provides its tool to that step and
every step after it, and a container image provides its tool to **that
step only** -- the image is gone when the step ends.

The lesson is the same one this audit has recorded five times now: a
check that looks at the job instead of the step reports the *job*'s
property when the question was about the step. And it is a new instance
of "a container's tool does not outlast the container": a tool that is
present because of a container is present only where the container is.

**The gate's own blind spot, found by the mutation.** The semgrep gate
compared the ruleset and its plants in **one direction**:
`missing = rule_ids - set(PLANTS)` -- every rule must have a plant. That
is satisfied **vacuously** by an empty rule set, and by a reader that
failed to read the ruleset. The gate would then scan its plants, find
that every planted defect is reported -- the ruleset on disk still has
the rules -- and exit 0, having established nothing about the ruleset it
was supposed to read.

The check is now **bidirectional**: the ruleset and the plants must be
the same set, so a rule with no plant, a plant whose rule was deleted,
and an empty ruleset are all failures. A **self-test** was added for it,
so the rule is checkable without the semgrep binary:

```
$ python3 scripts/check-semgrep-rules-can-fire.py --self-test
semgrep-rule self-test: 5 case(s) passed
```

**Mutation teeth.** Every mutation of a rule's own branch, applied to
the gate and run against its own self-test:

| # | Mutation | Result |
|---|---|---|
| A1 | the contracts gate's tool-requirement rule is not reached | **fails** |
| A2 | the contracts gate never reads the declared requirements | **fails** |
| A3 | the contracts gate does not require the tool | **fails** |
| A4 | a container's tool survives the step that used it | **fails** |
| A5 | the action-pins gate does not check run-step images | **fails** |
| A6 | the action-pins gate cannot read the image out of the arguments | **fails** |
| A6b | the action-pins gate reads physical lines, not logical ones | **fails** |
| A6d | the action-pins gate reads a shell expansion as an image | **fails** |
| A6e | the action-pins gate does not skip a flag's value | **fails** |
| A7 | the semgrep gate's reader finds no rules | **fails** -- *"the ruleset declares no rules; the gate would plant every defect and check nothing"* |
| A8 | the semgrep gate never reports a plant with no rule | **fails** |

A7 and A8 are measured **inside the pinned container**, because that is
where the gate runs; A7 stayed green through four earlier attempts
before the bidirectional check existed, and the mutation record is what
found it.

**A facet the fix opened, and three holes in the rule that closed it.**
The repository had **no** `docker run` step before this one, so the
action-pins gate had never been asked about an image a *run step* pulls
-- its rule only covered `uses:` actions and job-level containers. A
step that pulls `semgrep/semgrep:latest` would have moved under the
gate's eye. The gate now reads the image out of a `docker run`/`docker
pull` argument list and requires a **manifest digest**, the same rule
the job-level containers are held to.

Writing that rule was where the slice found three more defects, each
of them a hole in a rule that looked right:

| the hole | what it missed | the fix |
|---|---|---|
| the command was read as **physical lines** | a `docker run` wrapped over five lines with backslash continuations -- which is how the Semgrep gate's own step is written -- put the image on a line the reader never looked at | the reader now joins **logical** lines, the way the shell does |
| the image was read as the **last** repository-looking token | the command after the image is often a PATH (`python3 scripts/check-semgrep-rules-can-fire.py`), which carries a `/` and was mistaken for the image | the image is the **first** non-flag argument, which is `docker run`'s own syntax |
| an image with **no tag at all** was not seen | `docker run alpine` names no `/`, no `:`, and no `@` -- and it resolves to `:latest`, the most movable name of all | the first non-flag argument is the image whatever its shape |

The third hole is the one the shape of the rule had baked in: the rule
looked for a *tag*, and so could not refuse a name that had none. A
mutation that made the flag-skipping inert (A6e) stayed green through
two rounds until the flags that take a value -- `--publish 8080:80`,
`--add-host example:10.0.0.1` -- were named, because a flag's value
carries a colon and was being read as the image.

**Counts.** The gates' self-tests are **29** (advisory), **26** (workflow
contracts), **17** (action pins), **14** (TypeScript face), **12**
(lockfile drift), **46** (build constraints) and **5** (semgrep rules),
all passing; the targeted CI, release and TypeScript-parity suites pass
(42 + 4 + 21 tests). In the pinned container the semgrep gate reports
*"all 9 rules fire on every line of their planted defect"*, and
`semgrep validate` reports *"Configuration is valid - found 0 fatal
errors, 0 skippable error(s), and 9 rule(s)"*.

**What is still open.** Nothing in this slice. The open items of this
audit are unchanged -- CI-9 (branch protection, finding-only: the API
answers `GET /rulesets` with `[]` and `GET /branches/main/protection`
with 401), CI-34 (the TypeScript face is never type-checked -- a
decision, not a mechanical fix), and the transitive-pin and
sibling-version items, which are **closed by CI-41**.

## CI-37 — The released set, enumerated five times, and wrong once

**The finding.** Two, and the second one is what made the first one
survive.

**F1 — one of the five enumerations was already wrong.** The set of
components that ship a wheel is named in five places:

| site | how it names them | before |
|---|---|---|
| `.github/workflows/release.yml` -- the readiness gate | a Python tuple | six -- **correct** |
| `.github/workflows/release.yml` -- the wheel build | a shell word list | six -- **correct** |
| `examples/install_smoke.sh` | a shell word list | six -- **correct** |
| `tests/test_release.py` | a Python tuple | six -- **correct** |
| `tests/release_check.py` | a Python tuple | **five** -- **wrong** |

Measured from disk:

```
$ grep -o "northstar-run-evidence" tests/release_check.py | wc -l
0
$ grep -o "northstar-run-evidence" .github/workflows/release.yml | wc -l
2
```

`northstar-run-evidence` was built by the release workflow, wheel-built
by the install smoke, published to the GitHub Release -- and **no
version check covered it**. Its `pyproject.toml` declares
`version = "0.1.0.dev0"` today, so nothing is broken *right now*; but
the check that exists to say "every component that ships a wheel
carries ONE aligned version" did not say it about this component, and
the release workflow's OWN readiness gate -- a second, separately
written copy of the same rule in the same file -- would have caught a
drift. The check did not, and the check is the one a developer runs.

**F2 — the check was run by nothing.** `tests/release_check.py` is the
release readiness check. It was invoked by **no** CI step, **no**
workflow, **no** importer, and **no** `make` target:

```
$ grep -rn "release_check" .github/
(nothing)
$ grep -rn "release_check" --include=*.py . | grep -v agent_text
(nothing but the inventory)
$ make -n release-check
make: *** No rule to make target 'release-check'.  Stop.
```

And three documents promise it:

- `docs/current-status.md`: *"make test / make demo / make bench /
  make release-check / make install-smoke"*
- `CONTRIBUTING.md`: *"Development checks do not publish anything: make
  test / make release-check / make install-smoke"*
- `docs/guides/packaging-and-ci.md`: *"`make release-check` validates the
  development version"*

So the rule existed as a **sentence in a guide**, as a **file nobody
executed**, and as a **promise of a command that did not exist**. That
is the shape this audit has been finding all along -- a fact that can
be checked, expressed as prose -- and this time the prose named a
command that would have failed with "No rule to make target".

**The fix.** The set is derived **once**, from the tree, and every site
either reads it or is checked against it.

`tests/release_components.py` derives it: a component ships a wheel
when its directory carries a `pyproject.toml`. The two sidecars carry
none -- they are scripts, not distributions -- so they are not in the
set, and a set that named them would ask for a wheel that does not
exist.

The two **Python** sites derive it and the three **text** sites keep
their lists, and the gate reads each in the way that suits it:

- `tests/release_check.py` and `tests/test_release.py` set
  `PACKAGED = tuple(release_components.components())`. They DERIVE, so
  their source does not name the components at all -- and a gate that
  read their TEXT would find no names in it. So the gate **imports**
  them, in a child process, and compares the **value**.
- `release.yml`, `install_smoke.sh` and the `Makefile` name the
  components in their own syntax, and the gate reads the **names** out
  of the text.

A third derivation existed -- `tests/docbuild.py::components_that_ship_a_wheel`
-- and it now shares the one definition.

**The gate.** `scripts/check-release-component-set.py` says that every
site that publishes a wheel publishes the **same** set. It has three
rules:

1. a site that names a component the derived set does not contain is a
   problem;
2. a site that names **none** is a problem -- it may have been
   emptied, or it may name them in a way the gate cannot read, and
   both are the same defect: **an unknown published set**;
3. a site that names a **subset** is a problem -- which is the shape
   the drift actually took.

Rule 2 is what makes the other two honest. Without it, a site the
gate cannot read is a site the gate passes, and that is the
"an absent surface reads as a clean one" defect CI-35 closed for the
CI gates. And rule 2 is why the gate matches component names by their
**shape** (`northstar-` followed by words) rather than by a list of the
names it knows: a pattern built from the known names could not report
an unknown one.

**The two families, kept apart.** The text sites and the Python sites
are checked differently, so the self-test plants a defect in **one**
family at a time. Without that separation a rule in one family could
stop firing and the other would cover for it -- the "two guards on one
failure mask each other" defect.

**The teeth.** Two layers, because a gate that reports nothing on a
tree that has drifted measures nothing:

- the gate's own `--self-test`, which drives every rule against a
  **crafted tree** -- a directory with a `components/` and the six
  publishing sites, written in the **real** syntax of each (the
  Makefile's install lines are tab-indented `./.venv/bin/pip install`,
  because a crafted tree written in a different syntax would not be
  exercising the pattern the real tree is read by);
- `tests/test_release_component_set.py`, which runs the gate against a
  crafted tree whose site omits a component and requires it to report,
  and which asserts the release check **derives** its set rather than
  holding a copy of it.

The derived-set property is checked by reading the release check's
**source**, not by comparing values: two equal tuples are two objects,
so a value comparison cannot tell a derived set from a hand-written
copy of the same set -- and a hand-written copy is exactly what fell
behind in the first place.

**Mutation teeth** -- every mutation of a rule's own branch, applied
to the gate and run against its own self-test:

| # | Mutation | Self-test |
|---|---|---|
| M1 | the gate does not report a site that omits a component | **fails** |
| M2 | the gate does not report a site that names an unknown component | **fails** |
| M3 | the gate does not report a site it cannot read | **fails** |
| M4 | the gate stops reading the Python sites | **fails** |
| M5 | the gate stops reading the text sites | **fails** |
| M6 | the gate's name pattern matches nothing | **fails** |
| M7 | the gate derives an empty set | **fails** |

M5 was **green** through the first version of the self-test, because
the crafted tree made both families report the same defect and the text
family's rule was covered by the Python family's. That is what
separating the two families in the self-test fixed.

**What else was measured.** The release workflow's readiness gate was a
**second, separately written copy** of the same rule, in the same
file, in a heredoc. It was not touched by this slice -- it is a step
inside the one workflow that carries `contents: write`, and replacing it
is a separate change. The gate covered it -- it was one of the six
sites, and the gate read its names -- so a drift in it was reported.

**That separate change was made**, and it is CI-39: the copy is gone, the
step calls the shared module, and the gate's new **call family** requires
both call sites to call it and neither to carry a copy.

The `Makefile`'s `install` target also names the six components, and
the gate reads it. **A `make release-check` target was written and then
withdrawn**: the Makefile is not in the report's scope claim, so
touching it adds a failing line to `tests/agent_text_measurements.py`,
and that report belongs to another window. The check is therefore
reachable in two places that do not need the Makefile -- a CI step, and
`python3 tests/release_check.py` -- and the promise in the three
documents remains unfulfilled, which is recorded here rather than fixed
here.

**Counts.** The new gate's self-test is **7** cases, all passing, and
the new test file is **7** tests, all passing. The release suites
(`test_release*.py`) are **11** tests, the docbuild suite **13**, and
the CI, install-smoke, packaging-closure, package-member and
compile-coverage suites all pass. The failing set of
`tests/agent_text_measurements.py` is **identical** to the base
commit's -- six lines, all of them another window's -- and
`tests/test_duplicate_definitions.py` fails the same two cases as the
base, over `fuzz/fuzz_run_contract.py`, another window's commit.

**What is still open.** The `make release-check` promise in three
documents, for the reason given above. The open items of this audit
are otherwise unchanged -- CI-9 (branch protection, finding-only: the
API answers `GET /rulesets` with `[]` and
`GET /branches/main/protection` with 401), CI-34 (the TypeScript face
is never type-checked -- a decision, not a mechanical fix), and the
transitive-pin and sibling-version items, which are **closed by
CI-41**.

## CI-38 — The harness read a suite that never ran as proof

**The finding.** `components/northstar-agent-runtime/tools/verify_invariants.py`
is the `Guard verification` step: for each of the repository's 13 guards it
reverts the guard in a scratch copy and requires the tests to go **red**. The
reverting is the whole point -- a guard that can be deleted without any test
noticing is a guard that is not there.

The harness judged a run by its **exit code**:

```python
red = code != 0 and not unknown
```

A module that raises at import time produces exactly that shape. `unittest`
cannot collect it, substitutes `unittest.loader._FailedTest.<name>`, prints
`ERROR: <name> (unittest.loader._FailedTest.<name>)` and exits **1** -- with
**no test having run at all**. The harness read that as "the mutation was
caught". The suite that never ran was the proof.

**The second finding: the witness could not be seen.** Each guard names the
test that is supposed to notice it, and the harness looked for it:

```python
hit = any(marker in line for line in names)
if not hit:
    print(f"    NOTE: marker {marker!r} did not appear ...")
```

A **note**. Not a failure. And for guard #6 the marker
`test_a_tampered_bundle_is_refused_until_it_is_reviewed_again` lives in
`tests/test_plugin_install.py`, while the guard's pattern was
`test_plugin_manifest*` -- a pattern that **never collects the file the
witness is in**. The harness therefore could never see that witness, and said
so only in a note that did not fail the step.

**The third finding: the baseline ran last, and always timed out.** The
baseline (the untouched copy the mutations are compared against) was taken
**after** every mutation had been judged, over the **whole suite**
(`test_*.py`). On this host that suite is **404.48 s** against the harness's
own inner `timeout=300` -- so the baseline **always** timed out, and the
timeout was swallowed by the same `unknown` branch that printed a note. Every
mutation was judged against a baseline that never ran.

**How it was measured.** All three were measured, not inferred:

- the OLD tool, run against a scratch tree whose test module raises at
  import, printed `red = True` -- the proof of a catch -- and `hit = False`;
- the NEW tool, on the same output, returns `verdict = ERRORED,
  caught = 0, unusable = 1`;
- the OLD tool, on guard #6's **real** output, computed `hit = False`; the
  widened pattern `test_plugin_*` collects the witness and the marker line
  `ERROR: test_a_tampered_bundle_is_refused_until_it_is_reviewed_again
  (test_plugin_install.LoadAndPinTests.test_a_tampered_bundle_is_refused_until_it_is_reviewed_again)`
  is present in the run;
- the whole-suite baseline was timed at **404.48 s** against the inner
  `timeout=300`.

**The discriminator.** `unittest` prints `FAILED (errors=1)` and
`FAILED (failures=1)` alike, so the summary line cannot tell them apart. The
**class name** can: a collection error names
`unittest.loader._FailedTest.<name>`, while a test that ran and raised names
its real class (`test_err.T.test_raises`). The harness now classifies a run
by what it **names**, not by what it **returns**.

**The fix, in three rules.**

1. **An unusable run is not a catch.** `classify_run(code, output)` returns
   `RED` only when the run names a real failure or error; a run whose only
   names are collection errors is `ERRORED`, and an `ERRORED` verdict is a
   **failure** -- "the test run ERRORED instead of failing -- the suite did
   not run, so this proves nothing about the guard".
2. **An unreachable witness is a failure.** `registry_problems()` checks, for
   every guard, that the named marker is inside a test file the guard's own
   pattern collects (`fnmatch` over the pattern against the file name, plus
   the marker in the file's text). A guard that names no witness is also
   reported. The check runs **first**: if the registry is broken, the harness
   prints `[   NOT JUDGED] <problem>` and returns 1 **without judging
   anything** -- a broken registry must not be able to report success.
3. **The baseline comes first, and it is the guard's own.** The baseline is
   taken over **each guard's own pattern**, **before** any mutation is
   judged, and it is **deduplicated** by pattern (10 distinct patterns for
   13 guards). A guard whose own baseline is not green is skipped with
   `[   NOT JUDGED] <title>` -- "the baseline copy is not green, so no
   mutation can be judged" -- rather than judged against a baseline that
   never ran.

The whole-suite baseline survives only for the degenerate case of **no
guards at all**, where it is still reported (with the failure details) as a
failure.

**The teeth.** `tests/test_tools_verify_invariants.py` grew from **8** tests
to **22**. Every rule above has a test that fails without it: a collected
suite that failed is a catch; a test that ran and raised is a catch; a suite
that could not be imported is **not** a catch; a green run is green; a
non-zero exit with no named failure is `ERRORED`; a real failure beside an
unimportable module is still a catch; every guard names a witness its
pattern collects; a marker outside the pattern is unreachable; a registry
without a witness is reported; a broken baseline prevents every mutation from
being judged; the baseline is consulted **before** the first mutation (one
`prepare` call); a green baseline lets the mutation be judged against **its
own** pattern; a mutation that went red through another test is a failure;
an errored run is not reported as a catch.

**Mutation teeth** -- five mutations of the harness's own branches, each run
against the harness's own tests:

| # | Mutation | Tests |
|---|---|---|
| M1 | the collection-error discriminator is dropped | **fails** |
| M2 | every `ERROR:` is treated as a catch | **fails** |
| M3 | the marker check is advisory again | **fails** |
| M4 | the mutation is judged against a baseline that is not its own pattern | **fails** |
| M5 | a broken baseline is still judged | **fails** |

Each mutation turns the tree red (exit 1); the tree was restored to green
(exit 0) after each.

**The real harness, in the final design:** exit 0 -- "all 13 guards
verified: reverting each one turns its test red" -- with all **10** per-pattern
baselines OK, and the plugin guard's `RED` line now listing the named
witness's file among the failures.

**What is still open.** The `make release-check` promise in three documents,
for the reason given above. The open items of this audit are otherwise
unchanged -- CI-9 (branch protection, finding-only: the API answers
`GET /rulesets` with `[]` and `GET /branches/main/protection` with 401),
CI-34 (the TypeScript face is never type-checked -- a decision, not a
mechanical fix), and the transitive-pin and sibling-version items, which
are **closed by CI-41**.

## CI-39 — The release gate was a second copy of the rule, and the weaker one

**The finding.** CI-37 closed the *set* drift: the released set is derived
once, from the tree, and every site that publishes a wheel agrees with it.
It left one site in place that the fix had to work around rather than
close. The release workflow's **readiness gate** still carried its own
list:

```yaml
      - name: Readiness gate
        run: |
          python3 - <<'PY'
          for component in ("northstar-run-contract", "northstar-run-evidence",
                            "northstar-host", "northstar-durable-run",
                            "northstar-agent-interop", "northstar-agent-runtime"):
              pyproject = tomllib.loads((Path("components") / component / "pyproject.toml").read_text())
              versions[component] = pyproject["project"]["version"]
          ...
          PY
```

That is a **second, separately written implementation of the release
rule** -- the rule `tests/release_check.py::validate_versions` already
implements, and that the CI step "The released set carries one aligned
version" runs on **every push**. CI-37 could not read that site as a
*derived* site, so the set gate kept reading it as a *text* site: the
pattern `for component in \(([^)]*)\):` exists only because the copy
enumerated the set.

**Why the copy was the weaker one.** Two differences, both measured:

1. **The copy enumerated the set by hand.** It named six components.
   A **seventh** component added to the tree would have been published
   and version-checked by **nobody** -- measured on a scratch tree
   carrying a seventh `pyproject.toml`: the shared rule reports
   `northstar-seventh` among the versions it checks, and the copy's
   tuple does not contain it.
2. **The copy never checked the runtime's `_version.py`.** It read the
   components' `pyproject.toml` versions and compared them with each
   other; it never compared `components/northstar-agent-runtime/_version.py`
   with them. That file is the single source the CLI prints and the MCP
   handshake advertises. Measured on a scratch tree whose `_version.py`
   said `0.9.9` while every component said `0.2.0`:

   ```
   OLD COPY:  readiness gate passed: releasing 0.2.0      (exit 0)
   NEW RULE:  ERROR: runtime _version.py does not match
                   northstar-agent-runtime: '0.9.9' != '0.2.0'   (exit 1)
   ```

So the copy that actually guarded a release was **weaker** than the
module CI ran on every push -- and the two could agree with each other
while both were wrong.

**The fix.** One rule, one implementation, two call sites. The
readiness gate's step is now:

```yaml
      - name: Readiness gate
        run: python3 tests/release_check.py --tag "$GITHUB_REF_NAME"
```

**The semantics are preserved, and fail-closed.** `--tag` makes the
shared rule refuse a dev-suffixed version and a tag that does not match
the aligned version -- the same two refusals the copy made, measured:

| tree | shared rule | the copy it replaced |
|---|---|---|
| `.dev0` tree, tag `v0.1.0` | **exit 1** -- dev version | exit 1 -- dev version |
| `.dev0` tree, tag `v0.1.0.dev0` | **exit 1** -- dev version | exit 1 -- dev version |
| bumped `0.2.0` tree, tag `v0.2.0` | **exit 0** -- `release-check: OK` | exit 0 -- passed |
| bumped `0.2.0` tree, `_version.py` `0.9.9` | **exit 1** -- mismatch | **exit 0** -- passed |
| bumped `0.2.0` tree plus a seventh component | covered | **not covered** |

The one difference is the strengthening: the shared rule refuses two
trees the copy accepted, and both refusals are the rule the copy was
supposed to be enforcing.

**The gate.** `scripts/check-release-component-set.py` gained a **call
family** beside its set families, with three rules:

1. a call site that does not call the shared module is a problem --
   the rule is not enforced by the one implementation of it;
2. a call site that must pass a tag and does not is a problem -- a
   release gate that cannot tell the tag from any other string checks
   the version alignment and refuses nothing about the tag;
3. a workflow that carries its own copy of the rule is a problem, even
   when it also calls the shared module -- a copy that replaced the
   call can be edited to disagree with the module while the call still
   passes.

Rule 3 detects a copy by the **vocabulary** an implementation of the
rule has to mention (the component manifests, the TOML parser that
reads them, the version key, the rule's own error strings), matched
against a **step's command** with the comments stripped -- so a
re-worded copy is still a copy, a workflow that explains in a comment
that it once held a copy is not one, and an unrelated step that mentions
a manifest is not one either.

The gate reads the workflows by **parsing** them, not by line-scanning:
a line-scanner has to re-implement indentation, block scalars and
quoting to find a step's command, and every one of those is a place
where the scanner answers a different question than the runner does.

**The teeth.** `tests/test_release_component_set.py` grew from **8** tests
to **19**. Each rule has a test that fails without it, and each of the
rule's own refusals has a test: both call sites call the one
implementation; the release call site passes a tag and the CI one does
not; neither workflow carries a copy; a workflow that carries a copy is
reported; a **re-worded** copy is still a copy; a workflow that only
calls the shared rule is **not** a copy; an unrelated step that mentions
a manifest is **not** a copy; the shared rule refuses a dev-suffixed tag
release, a tag that does not match, drifted component versions, and a
runtime `_version.py` that does not match.

The gate's own **self-test** grew from **7** cases to **11** -- the four
new ones plant a copy, a missing tag, a missing call and a clean tree
against a crafted tree, and each asserts the **text** the report must
contain rather than merely that the gate said something. A case that
stops firing for a different reason still says something, and then it
measures nothing.

**Mutation teeth** -- ten mutations, each against the gate's and the
rule's own branches:

| # | Mutation | Result |
|---|---|---|
| M1 | the copy rule is dropped entirely | **fires** |
| M2 | the copy vocabulary is narrowed to one literal | **fires** |
| M3 | the missing-call rule is dropped | **fires** |
| M4 | the missing-tag rule is dropped | **fires** |
| M5 | the workflow calls the rule but without the tag | **fires** |
| M6 | the workflow carries the rule AND a real copy | **fires** |
| M7 | the shared rule stops checking the runtime `_version.py` | **fires** |
| M8 | the shared rule stops refusing a dev-suffixed tag release | **fires** |
| M9 | the shared rule stops refusing a tag mismatch | **fires** |
| M10 | the copy rule is unscoped (reports the whole workflow) | **fires** |

Each turns the teeth red (or the gate red, or the self-test red); the
tree was restored to green after each.

**What else was measured.** The release job's measured workload gains
**0.2 s** (the shared check), so its 15-minute limit is unchanged. The
release workflow has **no** `defaults.run.working-directory`, so the
step runs at the workspace root, where `tests/release_check.py` resolves
-- measured from two different working directories, and both refuse a
`.dev0` tree.

**What is still open.** The `make release-check` promise in three
documents, for the reason given above -- the Makefile is not in the
report's scope claim, and touching it adds a failing line to another
window's report. The open items of this audit are otherwise unchanged --
CI-9 (branch protection, finding-only: the API answers `GET /rulesets`
with `[]` and `GET /branches/main/protection` with 401), CI-34 (the
TypeScript face is never type-checked -- a decision, not a mechanical
fix), and the transitive-pin and sibling-version items, which are
**closed by CI-41**.

## CI-40 — The advisory gate read a hand-written list of the requirement files CI installs

**The finding.** The advisory gate -- `scripts/check-dependency-advisories.py`
-- is the gate that holds every declared dependency's floor against the
recorded advisories. It read **three** requirement files, named by hand:

```python
REQUIREMENTS_FILES = (
    RUNTIME / "requirements.txt",
    RUNTIME / "requirements-tracing.txt",
    RUNTIME / "requirements-test.txt",
)
```

The file that decides **what CI actually installs** is a different one:
`components/northstar-agent-runtime/requirements-lock.in`. The CI job
installs `requirements.lock`, and that lock is compiled from the lock's
input; the input names the requirement files with `-r` lines and carries
requirements of its own. The two lists were never tied together, and
**no gate read the lock's input as a declaration surface at all**.

So the gate's claim -- "every declared dependency's floor, and every
lock pin, excludes the versions the recorded advisories affect" -- was a
claim about a hand-written list, and a requirement that CI installs but
that list does not name was checked by nobody.

**Measured, before this fix.** Two distinct shapes, both green:

```
$ # shape 1: a FOURTH requirement file, named by the lock's input, so CI installs it
$ cat components/northstar-agent-runtime/requirements-extra.txt
opentelemetry-api>=1.20
$ python3 scripts/check-dependency-advisories.py
every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect
$ echo $?
0
$ python3 scripts/check-lockfile-drift.py
the lockfile still describes the requirements it was compiled from, and every pinned version carries a hash
$ echo $?
0

$ # shape 2: a BARE requirement in the lock's input itself
$ echo 'opentelemetry-api>=1.20' >> components/northstar-agent-runtime/requirements-lock.in
$ python3 scripts/check-dependency-advisories.py
every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect
$ echo $?
0
$ python3 scripts/check-lockfile-drift.py
the lockfile still describes the requirements it was compiled from, and every pinned version carries a hash
$ echo $?
0
```

`opentelemetry-api>=1.20` admits **two** recorded advisories --
`GHSA-xcq7-p3pf-p88h` (fixed in 1.45.1) and `GHSA-mf5v-w3w3-f6cg`
(fixed in 1.45.2) -- and the gate that owns the advisory table said
nothing.

**The fix.** Two changes, and both derive rather than enumerate.

1. **The requirement files are derived from the lock's input.** The set
   is no longer three names; it is every `-r` line the lock's input
   carries. A requirement file added later is covered without anyone
   editing a list, and a file the lock's input stops naming leaves the
   set. The derivation happens **at call time**, from the current
   `LOCK_INPUT`, and not once at import -- a set computed once at
   import cannot be pointed at a crafted tree, so no case could ever
   exercise the derivation itself. The mutation probe found exactly
   that: with the set computed at import, reverting the derivation to a
   hand-written list left **every** case green.

2. **The lock's input's own requirements are a declaration surface.**
   A bare requirement line in `requirements-lock.in` is what the
   compiled lock covers, so it is what CI installs, and it is now held
   to the same advisory table as every other declaration.

3. **A requirement file the lock's input names but that is not there is
   reported.** CI installs it anyway, so its absence means a
   requirement nobody can check and the lock cannot cover.

**Two copies of the rule, found by the probe.** While probing the new
rule, the mutation probe found that the gate carried the floor rule
**twice**:

- `_problems_for()` -- the function the self-test's own cases drive --
  was a second, separately written copy of the floor rule, with a
  hard-coded source name;
- `_component_surface_problems_for()` was a **third** copy, written out
  for the component surface with the same three rules.

Both are now **one rule**: `_floor_problems_for()`, called by all three
surfaces. The one thing that differs between surfaces -- the wording of
the "nobody checked this" rule -- is a **parameter**, not a second
implementation. This is the CI-39 shape, found in the gate that CI-39
itself was about: *a rule written twice is a rule that can drift, and
the copy that drifts is the copy nobody reads.*

**The teeth.** The self-test grew from **29** cases to **36**, in a
separate family (`_LOCK_INPUT_SELF_TEST_CASES`) so that a defect in one
family cannot be covered by another. Each new case is a **crafted
tree** -- a lock's input, the requirement files it names, and each
file's text -- and each asserts the **TEXT** the report must carry, not
a count:

| case | asserts |
|---|---|
| a requirement file the lock's input names is READ | `requirements-extra.txt declares 'opentelemetry-api>=1.20'` |
| a requirement the lock's input declares ITSELF is READ | `requirements-lock.in declares 'opentelemetry-api>=1.20'` |
| a requirement file the lock's input names but that is ABSENT is reported | `names it, so CI installs it` |
| a requirement the lock's input declares with NO FLOOR is a problem | `with no lower bound` |
| an ABSENT lock's input is a problem | `does not exist. The gate cannot establish which` |
| **CONTROL** -- a requirement file the lock's input does NOT name is not read | **no problem at all** |
| **CONTROL** -- a SIBLING component the lock's input names is not a problem | **no problem at all** |

The two controls matter as much as the five: a gate that read an
unnamed requirement file would report a vulnerability no installer can
reach, and a gate that reported a sibling component would report a
false positive -- and a gate that is wrong often is a gate that is
ignored.

The component family was **converted from count assertions to text
assertions** in the same slice, because a count accepts a report that
fires for the wrong reason.

The gate also grew **two coverage checks** on its own entry point: one
that points the lock's input at a crafted tree carrying a bare
vulnerable requirement, and one that points it at a crafted tree whose
named requirement file carries one. The crafted cases call the rule
functions **directly**, so they can never see the caller stop calling
them -- the same shape as CI-30.

**The mutations.** Twelve mutants, each of which must turn the teeth
red (or the gate red, or the self-test red):

| mutant | result |
|---|---|
| M1 the derivation is reverted to a hand-written list of three files | **fires** |
| M2 the lock's input's own requirements are not read | **fires** |
| M3 the missing-requirement-file rule is dropped | **fires** |
| M4 the `-r` base resolution is inverted | **fires** |
| M5 the CONTROL: the gate reads a requirement file the lock's input does not name | **fires** |
| M6 the lock's input's own requirements are attributed to the wrong file | **fires** |
| M7 the "no lower bound" rule is dropped | **fires** |
| M8 the sibling exemption is dropped | **fires** |
| M9 the component surface's wording parameter is dropped | **fires** |
| M10 the lock's input's own requirements skip the no-floor case | **fires** |
| M11 the absent lock's input is not reported | **fires** |
| M12 the component surface's rule is reverted to its own copy | **fires** |

Each turns the teeth red (or the gate red, or the self-test red); the
tree was restored to green after each. **M1 and M12 survived the first
run** and were fixed: M1 because the derivation was computed at import
time and so could not be pointed at a crafted tree, and M12 because the
component surface still carried its own copy of the rule.

**What else was measured.** The gate's workload is unchanged: it reads
the same three requirement files it always did, plus the lock's input
(21 lines) and its own bare requirements. The self-test grew from 29 to
36 cases and still runs in well under a second. The change adds **no**
file to the tree and removes none.

**What is still open.** This slice does **not** close the
`make release-check` promise in three documents. That is a separate
change, and it is blocked for a reason measured rather than assumed:
`Makefile` is not among the top-level areas W1's `diff_scope_drift`
check names, and W1's report scope claim does not name it either, so
committing a Makefile edit adds exactly one new failing line to another
window's report (`the diff touches Makefile, which the report's scope
claim does not name`) -- measured, in a scratch clone, against the
committed report. `CONTRIBUTING.md` is outside that map the same way.
The open items of this audit are otherwise unchanged -- CI-9 (branch
protection, finding-only), CI-34 (the TypeScript face is never
type-checked -- a decision, not a mechanical fix), and the
transitive-pin and sibling-version items, which are **closed by
CI-41**.

## CI-41 — The advisory table named the packages DECLARED, and the lock pins the packages INSTALLED

**The finding.** `scripts/check-dependency-advisories.py` is the gate that
holds every declared dependency's floor -- and every lock pin -- against
the recorded advisories. Its table said, in its own docstring, that it
deliberately did **not** cover the lock's transitive pins:

> It does not check the lock's TRANSITIVE pins against the advisory table.
> The lock pins 29 packages, most of which are transitive (`certifi`,
> `idna`, `typing-extensions`, and so on). A table that named all of
> them would be a table nobody keeps current, and a table nobody keeps
> current is worse than no table: it would look like coverage where
> there is none. The table names the packages this repository DECLARES,
> and those are the ones whose versions are a decision this repository
> makes.

The reasoning is sound and the conclusion is wrong. The table named the
packages the repository **DECLARES**; the lock pins the packages it
**INSTALLS**; and the second set is the larger one. So the table could
not be kept current by hand -- it would have to name 29 packages, most
of them transitive -- and the packages it did **not** name were exactly
the packages CI installs and nobody checks.

**Measured, before this fix.** Three distinct holes, each green.

**1. The transitive pin.** The runtime's lock pins 29 packages and the
table named 6. Four of the 23 unnamed carry advisories:

```
$ # httpx2 in the lock (the real pin is 2.18.1; httpx2 carries five advisories)
$ python3 scripts/check-dependency-advisories.py
every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect
$ echo $?
0
$ python3 scripts/check-lockfile-drift.py
$ echo $?
0
$ python3 scripts/check-build-constraints.py
$ echo $?
0
```

The same held for `idna` (two advisories, fixed in 3.7 and 3.15),
`anyio` (three, fixed in 4.14.2) and `h11` (one, fixed in 0.16.0).
Every one of them is installed on every CI host by the lock, and every
one of them was in no table.

**2. The alias.** pip indexes a distribution by a **normalised** name:
every run of `-`, `_` and `.` folds into one `-`, and the name is
lowercased (PEP 503). So `PyYAML`, `pyyaml` and `py.yaml` are ONE
distribution, and `opentelemetry_api` is `opentelemetry-api`.

The gate normalised one side of every comparison and not the other, so
an alias was read as a DIFFERENT package -- one no table names -- and
escaped every rule at once: neither checked nor reported as unchecked.
Measured, all three green:

```
$ # the runtime's lock
$ echo 'opentelemetry_api==1.45.0' >> components/northstar-agent-runtime/requirements.lock
$ python3 scripts/check-dependency-advisories.py; echo $?     # 0
$ python3 scripts/check-lockfile-drift.py;      echo $?      # 0
$ python3 scripts/check-build-constraints.py;   echo $?      # 0

$ # the build lock, and the build input
$ echo 'setup_tools==70.0.0' >> build-constraints.lock
$ python3 scripts/check-dependency-advisories.py; echo $?     # 0
$ echo 'PyYAML==5.0' >> build-constraints.in
$ python3 scripts/check-dependency-advisories.py; echo $?     # 0
```

`opentelemetry_api==1.45.0` is `opentelemetry-api==1.45.0`, which
carries **two** advisories (`GHSA-xcq7-p3pf-p88h` fixed in 1.45.1,
`GHSA-mf5v-w3w3-f6cg` fixed in 1.45.2).

**3. The sibling version.** This repository's own components are
installed by **local path** from this checkout, so there is no
published version of them to be vulnerable -- and the gate correctly
exempted them. But a **version constraint** on a sibling is a different
thing, and the gate did not look at it.

Measured: with `northstar-host` declaring
`northstar-run-contract>=0.1.0`, **every** gate in the repository
exited 0 -- the advisory gate, the drift gate, the build gate, the
component-set gate, `tests/release_check.py` -- and CI **FAILED**,
because pip resolves the sibling by local path at the tree's version
`0.1.0.dev0`:

```
ERROR: Could not find a version that satisfies the requirement
northstar-run-contract>=0.1.0 (from northstar-host)
(from versions: none)
```

So the constraint is a statement about **this tree**, and a constraint
this tree's own version does not admit cannot be satisfied at all.

**The fix.** Four changes, and each one derives rather than enumerates.

1. **The table names every package the lock pins, and a rule refuses a
   pin it does not name.** The table was regenerated from the OSV API
   for all 29 packages the runtime's lock pins and all 4 the build
   lock pins, plus the packages the repository declares. The rule
   "every package the lock pins must be named by the table" is the
   direct answer to "a table nobody keeps current": a table a COMMAND
   keeps current is a record, and a package the table does not name is
   a package nobody checked. An **empty** entry is a CLAIM -- looked
   up, nothing affects it -- and the rule is what keeps that claim and
   a GAP apart.

2. **The table is kept current by a command.**
   `scripts/refresh-advisory-table.py` reads the OSV API for every
   package the two locks pin and rewrites the two tables. It is the
   **offline** half: the gate itself needs no network, because a check
   that needs the network to run is a check that does not run in the
   pipeline. `--check` reports whether the table on disk is what a
   refresh would produce.

   The refresh script found a real defect in the table while it was
   being written: an advisory can carry **several** fix versions -- one
   per affected range -- and the version a floor must exclude is the
   **highest** of them, not the lowest. `pydantic`'s
   `GHSA-5jqp-qgf6-3pvh` carries three ranges, fixed at 1.6.2, 1.7.4
   and 1.8.2, and it affects 1.8.1: a floor at the lowest fix would
   admit a version the advisory affects.

3. **Both sides of every comparison are normalised, each by its own
   helper.** `_advisory_index()` folds the TABLE side;
   `_normalised_pins()` folds the LOCK side. Two helpers, not one,
   because one helper makes the two normalisations an **equivalent
   mutant of each other** -- invisible to a mutation probe, and a rule
   with one untested half. The probe confirmed the difference: with one
   helper, the table-side mutant **survived**; with two, it fires.

4. **A sibling constraint is checked against the version this tree
   declares.** A sibling with no version bound is still fine; a
   constraint this tree's own version does not admit is reported; and a
   tree whose sibling version cannot be read is reported rather than
   waved through.

**The teeth.** The gate's own self-test grew from **36** cases to
**51**, in two new families -- `_TABLE_COVERAGE_SELF_TEST_CASES` and
`_SIBLING_SELF_TEST_CASES` -- so a defect in one family cannot be
covered by another. Each case asserts the **TEXT** the report must
carry, and a case whose expected text is `None` is a **CONTROL**: it
asserts that **nothing at all** is reported.

| case | asserts |
|---|---|
| a package the lock pins that the table does not name is a problem | `requirements.lock pins httpx2, which is not named by the advisory table` |
| **CONTROL** -- a package with an EMPTY table entry is not a problem | **no problem at all** |
| **CONTROL** -- a pin in ALIAS form is covered by the table | **no problem at all** |
| **CONTROL** -- a table entry for an unpinned package is not a problem | **no problem at all** |
| a sibling constraint that admits the tree's version is fine | **no problem at all** |
| **CONTROL** -- a sibling with no version bound is fine | **no problem at all** |
| a sibling constraint of `>=0.1.0` against the tree's `0.1.0.dev0` is a problem | `which does not satisfy the constraint` |
| a sibling constraint of `==0.0.1` is a problem | `which does not satisfy the constraint` |
| a sibling whose tree version cannot be read is a problem | `this tree's own version for it could not be read` |
| a lock pin of a vulnerable TRANSITIVE package is a problem | **5 problems** -- one per advisory in the entry |
| a lock pin in ALIAS form is checked against the table | **2 problems** |
| a lock pin is checked against a table entry in ALIAS form | **2 problems** |
| a package in ALIAS form is looked up in the table (floor rule) | **2 problems** |
| a build-constraint package in ALIAS form is looked up in the table | **3 problems** |

The transitive case exists because the table entry for a transitive
package is driven by **nothing else**: no declaration mentions it, so
if one advisory of it were dropped from the table, only a case that
pins it would notice. The mutation probe confirmed that -- see M1.

**The external teeth.** `tests/test_dependency_advisories.py` (21
tests) holds the gate's **structure**, and it has to be external: the
gate's own self-test calls the coverage function, so a coverage check
edited inside the gate is invisible to the gate's own self-test. That
is the CI-30 shape, and it is how the coverage went missing the first
time. So the external tests read the gate's **source** for the checks
that must be present, and run the gate against **crafted** trees for
the rules that must fire.

**The mutations.** Nineteen mutants, each of which must turn the teeth
red (or the gate red, or the self-test red):

| mutant | result |
|---|---|
| M1 the table loses ONE advisory of a transitive package | **fires** |
| M2 the table drops a transitive package ENTIRELY | **fires** |
| M3 the advisory index stops normalising the TABLE side | **fires** |
| M4 the pins helper stops normalising the LOCK side | **fires** |
| M5 the table-coverage rule is dropped | **fires** |
| M6 the table-coverage rule stops normalising the pin's name | **fires** |
| M7 the sibling-version rule is dropped | **fires** |
| M8 the sibling rule stops comparing the tree's own version | **fires** |
| M9 the sibling rule accepts an unreadable version | **fires** |
| M10 the floor rule's table lookup stops normalising | **fires** |
| M11 the coverage case for the table rule is DELETED from the list | **fires** |
| M12 the coverage case for the sibling rule is DELETED from the list | **fires** |
| M13 the build surface's table lookup stops normalising | **fires** |
| M14 the coverage list's pinned LENGTH is dropped | **fires** |
| M15 the coverage case COUNT is changed | **fires** |
| M16 the coverage-on-coverage count check is dropped | **fires** |
| M17 the refresh script records the LOWEST fix version | **fires** |
| M18 the refresh script reads the `-r` lines as packages | **fires** |
| M19 the refresh script stops normalising the package name | **fires** |

**Four survived the first run**, and each found a real weakness:

* **M1** -- the table's CONTENT was driven by no case, so one advisory
  disappearing from a transitive package's entry was invisible. Fixed
  by the transitive lock-pin case, whose expected count is the number
  of advisories in the entry.
* **M3** -- the table-side normalisation was an **equivalent mutant**
  of the lock-side one: `_locked_versions()` already normalised the
  keys, so removing the lookup-side normalisation changed nothing.
  Fixed by giving each side its own helper, so each is separately
  testable.
* **M11 and M12** -- the coverage checks were **inline blocks** in
  `_coverage_problems()`, and a block deleted from a function is
  invisible to every test: the self-test calls the function, and the
  function is what was edited. Fixed by making the coverage cases
  **rows in a list** whose length is pinned, so a deleted row is a
  shorter list.

**What else was measured.** The gate's workload is unchanged in kind: it
reads the same surfaces it always did, plus the pins of the two locks.
The self-test grew from 36 to 51 cases and still runs in well under a
second. The refresh script adds **one** file to the tree and the
external teeth add **one**.

**What is still open.** This slice does **not** close the
`make release-check` promise in three documents, and does not touch
CI-9 (branch protection, finding-only) or CI-34 (the TypeScript face
is never type-checked -- a decision, not a mechanical fix). The
transitive-pin and sibling-version items are closed by this slice.

## CI-42 — The command that keeps the advisory table current could write a table the gate would still clear

**The finding.** CI-41 closed the hole that made the advisory table
impossible to keep current by hand, and it shipped the fix as a
**command**: `scripts/refresh-advisory-table.py` reads the OSV API for
every package the two locks pin and rewrites the two tables in the
gate's source. A command that writes a security table is a place where
the table can be emptied without anyone noticing -- and this one could.

The gate itself was sound. The command was the hole: it took the API's
answer and wrote it into the table, and it took the package's name from
**its own** copy of a rule the gate also had. Three distinct ways to
write a table the gate still clears, all measured before they were
closed.

**Measured, before this fix.**

**1. A degraded answer emptied an entry.** The OSV API answers `{}`
for a package that has no advisory, and `{}` for a package that does
not exist -- **byte-identical**, measured. So a degraded answer, a
truncated response, or an answer about a different package is
**indistinguishable** from "no advisory", and the refresh wrote it into
the table. With `httpx2`'s five advisories gone:

```
$ # the refresh, with an API that answers {} for everything
$ python3 scripts/refresh-advisory-table.py
rewrote the advisory tables in .../check-dependency-advisories.py
$ echo $?
0
$ python3 scripts/check-dependency-advisories.py
every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect
$ echo $?
0
```

The table now says `"httpx2": []`, and the lock pins `httpx2==2.10.0` --
below all five fixes (2.10.0, 2.12.0, 2.10.0, 2.11.0, 2.11.0). The
gate clears it. **A table that lost an advisory clears a pin the
advisory affects**, and nothing about the write said so.

**2. The extras marker was a third copy of the name rule.** An extras
marker is not part of a distribution's name: pip installs `httpx2`, not
`httpx2[http2]`, and there is no distribution called the latter -- so
the index answers "no advisory" for it, exactly as it does for a
package that does not exist. The gate's **declaration** path already
stripped the marker (`packaging`'s `Requirement.name` does); the gate's
**lock** path did not, because it split the line on `==` and kept
whatever was on the left. So the two paths disagreed about the name of
the same pin, and the refresh -- which had a third copy of the rule
again -- looked up `httpx2[http2]` and wrote an empty entry for it,
while the real `httpx2` entry went unconsulted.

Measured, on the pre-fix tree:

```
$ python3 -c "...gate._locked_problems_for('httpx2[http2]==2.10.0\n')"
[]                                          # the marker pin: NOTHING
$ python3 -c "...gate._locked_problems_for('httpx2==2.10.0\n')"
[three advisories]                          # the same pin, without the marker
```

**3. A response that was not an answer was read as "no advisory".** A
body that is not an object, or an object with no `vulns` key, is a
*different response* -- a quota message, an error page, a proxy's
interstitial. Reading it as "no advisory" records a lookup that never
happened.

**What was measured and is NOT a hole.** The interrupted refresh. The
refresh writes the gate's whole file in ONE `write_text`, so the two
tables cannot be half-written; a crash mid-write leaves a syntactically
broken gate, which fails loudly -- measured: a truncated gate exits 1
with a `SyntaxError`. That is loud, so it is not a fail-open.

**The fix.** Three rules, each in one place.

1. **A lookup that did not happen is not a claim.** An advisory may
   leave the table only when the new answer **explains** it: the answer
   says the advisory is **withdrawn**, or a human names it with
   `--accept-removal`. Any other loss is **refused**, the refusal names
   the advisory and the package, and **nothing is written**. A package
   that leaves the *package set* is not a loss -- that set comes from
   the lock files and the requirement files, so it is a FILE change a
   reviewer reads.
2. **The name rule lives in the gate.** The refresh loads
   `scripts/check-dependency-advisories.py` and takes
   `_distribution_name` and `_normalise` from it. A second copy is the
   defect this slice is about, so there is none -- and if the gate
   cannot be loaded, the refresh refuses.
3. **A response that is not an answer is refused.** A body that is not
   an object is refused; an object that is **not empty** and has no
   `vulns` key is refused. The empty object `{}` **is** the API's
   legitimate "no advisory" answer and is still read as one -- a rule
   that refused it could never write an empty entry, and the empty
   entry is what says "looked up, nothing affects it".

**The teeth.** `tests/test_advisory_refresh_failclosed.py` (13 tests)
holds the refresh's rules, and it is **external** and **offline**: the
refresh's lookup is a **parameter**, so a degraded answer is handed to
it directly, and the script is driven over a **copy** of the gate in a
scratch tree -- never over the working tree.

| case | asserts |
|---|---|
| a degraded answer is refused and **nothing is written** | exit 1, and the gate's source is byte-identical afterwards |
| the refusal **names** the advisory and the package that would have been lost | `GHSA-7mj9-2mp8-4m2p` and `httpx2` are in the report |
| a **withdrawn** advisory may leave the table | exit 0, and the advisory's id is gone from the table |
| a human may accept a removal with `--accept-removal` | exit 0, and the accepted advisory's id is gone from the table |
| a body that is not an object is refused | `not an object` |
| an object with no `vulns` key is refused | `no 'vulns' key` |
| the **empty object** is the "no advisory" answer | `([], [])` -- and it is NOT refused |
| the refresh looks up the **distribution**, not the marker | `httpx2` was asked for, `httpx2[http2]` was not |
| the gate reads the same pin the way the refresh does | the gate's lock map holds `httpx2`, not `httpx2[http2]` |
| the gate **reports** the pin as the lock writes it | the report says `httpx2[http2]==2.10.0` |
| the lookup is a **parameter** | `def build_tables(rules=None, lookup=None,` |
| the gate is the **one source** of a package name | the refresh has no `def normalise(` of its own |
| a removal is refused unless it is explained | the refresh compares the old table with the new one |

Two cases were added to the **gate's own** self-test, because the gate's
self-test is the thing CI runs:

| case | asserts |
|---|---|
| a lock pin with an **extras marker** is checked against the table | **2 problems** -- the same count as the same pin without the marker |
| a **case deleted** from a self-test list is visible | the self-test list lengths are pinned, and `self_test` checks them |

The pinned list lengths are a real finding, not a formality: a mutation
that **renamed** the marker case left the self-test at "52 case(s)
passed" and the rule untested, because nothing pinned the list's
**length**. The counts are now pinned, and the pin is checked from
**outside** the gate as well -- a self-test cannot see its own list
shrink if the pin is deleted with it.

**The mutations.** Twelve mutants, each of which must turn the teeth
red (or the gate red, or the self-test red):

| mutant | result |
|---|---|
| M1 the removal check is not made | **fires** |
| M2 the removal check accepts every removal | **fires** |
| M3 the withdrawal is not read from the answer | **fires** |
| M4 a non-answer is read as "no advisory" | **fires** |
| M5 a body that is not an object is read as "no advisory" | **fires** |
| M6 the extras marker is not stripped from the **gate's** lock pin | **fires** |
| M7 the extras marker is not stripped from the **refresh's** lock pin | **fires** |
| M8 the refresh gets its own copy of the name rule | **fires** |
| M9 the lookup is not injectable | **fires** |
| M9b the refresh hard-codes the live lookup | **fires** |
| M9c the pinned self-test list lengths are not checked | **fires** |
| M10 the gate's self-test **loses** the marker case | **fires** |

M9 was a **no-op mutant** in the first run -- the pattern it patched
was a comment, so the mutant changed nothing -- and a no-op mutant
measures nothing. It was replaced with one that removes the parameter
itself, and M9b was added to cover the case where the parameter exists
but the code ignores it. M10 was a **rename** in the first run, which is
behaviour-equivalent; it now **deletes** the case, which is the
mutation that matters, and it fires because the list length is pinned.

**What else was measured.** The gate's workload is unchanged: it reads
the same surfaces it always did. The self-test grew from 51 to 52
cases. The refresh script adds **no** file to the tree -- it already
existed -- and the external teeth add **one**.

**What is still open.** This slice does **not** close the
`make release-check` promise in three documents, and does not touch
CI-9 (branch protection, finding-only) or CI-34 (the TypeScript face
is never type-checked -- a decision, not a mechanical fix). One further
gap is **recorded, not closed**: the advisory gate's table-coverage
rule covers the **runtime** lock only. The **build** lock is covered by
`scripts/check-build-constraints.py`, which has its own table and its own
coverage rule -- measured: a build lock pinning `left-pad` is reported
by the build gate -- so no pin is unchecked, but the two tables are
still maintained by two different rules. **That gap is closed by CI-43
below**: the build gate now compares its hand-written table against the
record of record, so a drift between them is reported by both gates.

## CI-43 — The build surface's advisories were recorded twice, under two rules

**The finding.** CI-42 closed the holes in the *command* that keeps the
advisory table current. The finding this slice closes is about the
**build** surface, and it is a *second copy* of a fact that a
*command* writes.

`scripts/check-dependency-advisories.py` holds `BUILD_ADVISORIES` --
the build surface's advisories. That is the copy of record: the
command `scripts/refresh-advisory-table.py` reads the OSV API and
**writes** it. `scripts/check-build-constraints.py` holds a table
called `ADVISORIES` of its own, which is maintained **by hand**, and
checks the build lock against **its own** rule.

Two records of one fact, under two rules. Nothing compared them.

**Measured, before this fix.** The drift plant. The record of record
says `setuptools`' newest advisory is fixed in `84.2.0`; the
hand-written copy still says `84.1.0`:

```
$ # the record of record is edited; the hand-written copy is not
$ python3 scripts/check-dependency-advisories.py ; echo "advisory gate: $?"
every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect
advisory gate: 0
$ python3 scripts/check-build-constraints.py ; echo "build gate: $?"
every component's build environment is locked to a hashed version, and every CI step that installs one applies the lock
build gate: 0
```

**Both gates exit 0.** And the drift is not harmless: every component
declares `setuptools>=84.1.0`, which **admits** `84.1.0` -- the
version the record of record says is affected. The advisory gate does
not notice, because it reads the build surface's *requirements* from
`build-constraints.in`, and it never reads a component's
`build-system.requires` at all. The build gate does not notice,
because it clears `setuptools>=84.1.0` against its **own stale copy**
of the table.

The second measurement: the two rules gave **different counts** for
the same pin. `setuptools==70.0.0` was reported **five** times by the
build gate and **three** times by the advisory gate. The build gate
records the **PYSEC** identifier of advisories the advisory gate
records under their **GHSA** identifier -- the same advisory, counted
twice under two names.

**What is NOT a hole, and was measured.** The **lock** is covered.
`scripts/check-build-constraints.py` has its own table-coverage rule,
and a build lock pinning a package no table names is reported --
measured: a build lock pinning `left-pad` is reported and the gate
exits 1. So no *pin* is unchecked. The uncovered surface was the
**declaration range** in a component's `build-system.requires`, checked
against a table that could drift from the record of record. That is
what this fix closes.

**The fix.** The build gate **reads the record of record** and
compares it against its own copy. The comparison reports three kinds
of disagreement, and each is reported by its **own** branch:

- a **package** the record of record names and this copy does not
  (its advisories were never checked by this gate), or the reverse;
- an **advisory** one copy records and the other does not;
- the same advisory recorded with a different **fix version** -- the
  case measured above, and the one that gives two gates two verdicts
  on the same pin.

Two rules make the comparison sound rather than vacuous:

- **A record that cannot be read is not a clearance.** If the advisory
  gate cannot be loaded, the comparison reports that, and the gate
  fails. `None` means "could not be read", **not** "no advisories" --
  the distinction is the whole point, so the "read from the tree" case
  is a separate sentinel from "the record is absent".
- **A PYSEC identifier is dropped before the comparison.** A PYSEC id
  is the *same* advisory under its other name, so comparing the two
  copies identifier-by-identifier would call a correct table a wrong
  one, and would double-count.

The comparison is wired into the build gate's own **problem
assembly**, so a drift is reported by **both** gates: the advisory
gate because the record changed, and the build gate because it
compared. Before the fix, the drift was resolved by **whichever ran
last**.

**The teeth.** `tests/test_build_table_agreement.py` (14 tests) holds
the comparison, and it is **external** and **offline**: the two
records are **parameters**, so a disagreement the repository does not
have is handed to the rule directly, and the real tables are read from
a **clone**.

| case | asserts |
|---|---|
| the **real** tables agree | no problem -- the **control** |
| a disagreement about a **fix version** is reported | **1** problem, and the report names **both** versions |
| a **package** one record names and the other does not | **1** problem, naming the package and **which** copy lacks it |
| the **other** direction of the same disagreement | **1** problem, naming the package and **which** copy lacks it |
| an **advisory** one record has and the other does not | **1** problem, naming the advisory and **which** copy lacks it |
| the **other** direction of the same disagreement | **1** problem, naming the advisory and **which** copy lacks it |
| a record that **cannot be read** is reported | the report says the record **could not be read** -- not "no advisories" |
| the same advisory under a **PYSEC** id is not a disagreement | **0** problems |
| the comparison is in the gate's **problem assembly** | `problems.extend(_table_agreement_problems_for())` |
| the record of record is the table a **command** writes | the refresh writes `BUILD_ADVISORIES` |
| the self-test list lengths are **pinned** | a case deleted from a list is visible |
| the comparison is in the gate's own **self-test** | the gate's self-test names the agreement cases |
| the gate's self-test **passes** | exit 0 |
| the gate **passes on the real tree** | exit 0 |

The **direction** is asserted, not just the count. Two branches that
report the same fact with the same wording are indistinguishable to a
count, so a rule that **swapped** them would pass a count-only test --
and a swapped report points at the wrong copy.

**The mutants.** Twelve mutants, each of which must turn the teeth
red:

| mutant | result |
|---|---|
| M1 the agreement rule is **never called** | **fires** |
| M2 the **fix-version** disagreement is not compared | **fires** |
| M3 a package **this one** lacks and the record has is not compared | **fires** |
| M3b a package the **record** lacks and this one has is not compared | **fires** |
| M4 an advisory **this one** has and the record lacks is not compared | **fires** |
| M4b an advisory the **record** has and this one lacks is not compared | **fires** |
| M5 the **PYSEC** entries are not dropped before the comparison | **fires** |
| M6 a record that **cannot be read** is treated as an answer | **fires** |
| M7 the record of record is not the **advisory gate's** table | **fires** |
| M8 the **pinned** self-test list lengths are not checked | **fires** |
| M9 the gate's own agreement case is **deleted** | **fires** |
| M10 the refresh stops writing the **BUILD** table | **fires** |

M3 and M4 **survived the first run** and the survivors were real. Two
causes, and both were fixed rather than explained away:

- The external test exercised only **one direction** of each pair. A
  mutation that disabled the *other* branch left the test green,
  because the branch that was still alive reported the same
  disagreement. **M3b and M4b** were added, and both branches now have
  their own case.
- The two missing-entry branches were an `if/elif` **chain**, so a
  missing advisory fell through to the **fix-version** comparison and
  was reported as a disagreement about a version of `None` -- and the
  branch that detects the absence was masked by a branch that merely
  mentioned it. The chain is now three branches that each `continue`,
  and the fix-version comparison says **explicitly** that both
  entries are present.

While fixing M4, the two branch **messages** were found to be
**swapped** relative to their conditions -- each said the opposite of
what its branch detected. A report that names the wrong copy is a
report that points a reader at the wrong file.

**What else was measured.** The build gate's workload is unchanged: it
reads the same surfaces it always did, plus the advisory gate's
source. The self-test grew from 46 to 56 cases. The external teeth add
**one** file.

**What is still open.** This slice does **not** close the
`make release-check` promise in three documents, and does not touch
CI-9 (branch protection, finding-only) or CI-34 (the TypeScript face
is never type-checked -- a decision, not a mechanical fix). One gap
remains **recorded, not closed**: the **declaration range** in a
component's `build-system.requires` is now checked against a table
that cannot silently drift, but the advisory gate still reads the
build surface's requirements from `build-constraints.in` rather than
from the components' own `build-system.requires`, so the two
declaration surfaces are still two. **CI-44 below** governs the
component surface itself: every component's own build requirement is
now checked against the record of record.

## CI-44 — The component surface was governed by a floor rule only

**The finding.** CI-43 closed the drift between the two copies of the
build surface's advisories. This finding is about a **third**
declaration surface, and it is the one pip itself resolves.

Three surfaces declare what this repository installs:

1. the runtime's **requirement files**, read by the advisory gate;
2. **`build-constraints.in`**, read by the advisory gate's build
   surface;
3. every **component's own `build-system.requires`** -- which pip
   resolves in the isolated build environment of every
   `pip install <component>`. CI builds all six components that way
   (`pip install . --build-constraint build-constraints.lock`).

The third surface was governed by a **floor rule** only
(`declaration_problems`): a declared range must not admit a version
an advisory affects. A floor rule says nothing about a package it
does not know. So:

**Measured, before this fix.**

**1. A build requirement on a package no table names was read green.**
A component declaring `left-pad>=1.0.0` -- a package neither
`build-constraints.in` nor the lock names -- was caught by the
*lock* rule (it is not pinned), but the **advisory** rule skipped it:
`if not advisories: continue`. A package with no advisories looks
exactly like a package nobody checked.

**2. A component that declares NO build system was read green.**
Removing a component's `[build-system]` section left **both** gates
**exiting 0**:

```
$ # northstar-host's [build-system] section removed
$ python3 scripts/check-build-constraints.py ; echo "build gate: $?"
every component's build environment is locked to a hashed version, and every CI step that installs one applies the lock
build gate: 0
$ python3 scripts/check-dependency-advisories.py ; echo "advisory gate: $?"
every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect
advisory gate: 0
```

"Declares nothing" was read as an answer. It is not an answer: pip's
PEP 517 default for a project with no `[build-system]` section is
`setuptools>=40.8.0` -- read from pip's own
`pip._internal.pyproject` source, quoted in the gate -- and that floor
is below **every** published setuptools advisory (the newest fix is
84.1.0). So the component that declared the least was the one that
admitted the most.

**3. A manifest that could not be read crashed the gate with a
traceback** rather than reporting. The floor rule parsed
`pyproject.toml` without a guard, so a malformed manifest produced a
`TOMLDecodeError` stack trace instead of a report naming the
component. A crash is loud, so it is not a fail-open -- but it is not
a report either, and the report is what a reader needs.

**The fix.** The build gate reads the **component surface** and
checks it against the **record of record** -- the table the refresh
command writes, so the rule cannot drift from it. Three rules:

1. **A build requirement on a package the record does not name is a
   problem.** The record is the table of what was looked up; a build
   requirement that is not in it was never looked up, and pip
   installs it in the isolated build environment of every install of
   that component.
2. **A component that declares no build system is a problem.** The
   default's **floor** is checked against the record's **fix
   versions** -- not merely against the record's *package set*. The
   default's package (`setuptools`) **is** named by the record, so a
   coverage check alone would pass it; only the floor catches it.
3. **A manifest that cannot be read is a problem**, and a record that
   **cannot be read** is a problem. Neither an unreadable
   declaration nor an unreadable record is a clearance.

The surface is read through one function, `_component_build_surfaces`,
which returns `(component, specifier, source)`. The `source` is
`None` for a component with no build system -- that `None` is the
signal, and it is what makes pip's default visible to the rule
instead of invisible.

**The teeth.** `tests/test_component_build_surface.py` (19 tests) is
**external** and **offline**. It drives the rule over crafted
surfaces *and* over a **scratch tree** -- a temporary directory with
a component in it -- so the rule's reading of the TREE is exercised,
not only its reading of a parameter.

| case | asserts |
|---|---|
| a requirement the record **names** is clean | the **control** |
| a requirement the record does **not** name is reported | the report names the package and says what is missing |
| a component with **no build system** is reported | the report says so, and names the version that fixes it |
| a component with no build system and a **safe** default is clean | the rule is not "no build system is always wrong" |
| a manifest that could **not be read** is reported | the report says so |
| a **record** that could not be read is reported | the report says so -- not "no advisories" |
| the **real** surface is clean | the **control** |
| the real surface names **every** component with a manifest | the enumeration is not a hand-written list |
| a component **outside** the hand-written list is checked | a **scratch tree** -- the CI-27 defect's shape |
| a component with no build system is read **from the tree** | the surface supplies pip's default, read from the constant |
| a manifest that could not be read is reported **from the tree** | the unreadable branch is reachable |
| a **deleted** case is visible **to the gate** | the gate's own self-test refuses a short list |
| pip's default is checked against **pip itself** | the constant is compared with `pip._internal.pyproject` |
| the gate's self-test **passes** | exit 0 |
| the gate **passes on the real tree** | exit 0 |

**The mutants.** Thirteen mutants, each of which must turn the teeth
red:

| mutant | result |
|---|---|
| M1 the component-surface rule is **never called** | **fires** |
| M2 a requirement the record does not name is not reported | **fires** |
| M3 a component with **no build system** is not reported | **fires** |
| M4 pip's default floor is not checked against the record | **fires** |
| M5 a manifest that could **not be read** is not reported | **fires** |
| M6 a record that could not be read is treated as an answer | **fires** |
| M7 the surface does not read pip's default | **fires** |
| M8 the surface enumerates only the components it already knows | **fires** |
| M9 the **pinned** self-test list lengths are not checked | **fires** |
| M10 the gate's own component-surface case is **deleted** | **fires** |
| M11 the rule reads its **own** table instead of the record of record | **fires** |
| M12 a **safe** default is reported as a problem | **fires** |
| M13 the rule reports a requirement the record **does** name | **fires** |

M7, M8 and M9 **survived the first run**, and each survivor was a real
gap in the teeth:

- **M7 and M8** survived because every case passed the surface in as
  a **parameter**, so the rule's reading of the **tree** -- pip's
  default, and the derived enumeration -- was never exercised. The
  **scratch-tree** cases were added: a component in a temporary
  directory, outside the hand-written list, with and without a build
  system.
- **M9** survived because the external file compared the list lengths
  **itself**, so it never noticed that the gate had stopped comparing
  them. The test now drives the gate's **own** self-test with a
  shortened list and requires it to refuse.

Writing the scratch-tree cases also found **two bugs in the rule
itself**: `Path.relative_to(REPO)` **raised** on a manifest outside
the repository (so the rule crashed exactly where a case needed it to
work), and the unreadable-manifest branch was reachable only by the
`try` in the wrong function.

**What else was measured.** The build gate's self-test grew from 56
to 63 cases. The external teeth add **one** file. The gate reads the
same surfaces it always did, plus the advisory gate's source.

**What is still open.** This slice does **not** close the
`make release-check` promise in three documents, and does not touch
CI-9 (branch protection, finding-only) or CI-34 (the TypeScript face
is never type-checked -- a decision, not a mechanical fix). One gap
remains **recorded, not closed**: the **lock** covers the build
backend a component declares, but a component that declares a build
requirement the **lock** does not pin is reported rather than
prevented -- the lock cannot pin a package the component does not
declare, so the two surfaces are still reconciled by a report rather
than by construction.

## CI-45 — The build gate checked only the FIRST declaration of each package

**The finding.** CI-44 closed the component surface's *coverage* -- every
component's `build-system.requires` is now read. This finding is about
what happens when **more than one component declares the same package**,
and it was found by re-reading the rule CI-44 left behind.

The build gate holds a **declaration set**: `package -> [(specifier,
component), ...]`. Six components declare `setuptools`, so six
declarations collapse into one list. The rule then took
`declarations[0]` -- the **alphabetically first** component's specifier --
and compared the lock's pinned version against **that one**, while the
report named **all six** components. Two defects follow, and they point
in opposite directions:

- a **stricter** floor declared by any component *other* than the first
  is **invisible**: the first declaration's looser floor is satisfied, so
  the lock passes and the stricter declaration is never read;
- a **looser** floor is **attributed to every component**, including the
  components that declared a floor the lock *does* satisfy.

The second is the more damaging one in practice, because the report is
what a reader trusts: it says "the lock does NOT satisfy every
declaration of it" and then quotes **one** component's specifier while
naming **six** components as the culprits. The reader cannot tell which
declaration the report is about.

**Measured, before this fix.** Two plants, both on a scratch tree with
the lock unchanged (`setuptools==84.2.1`) and every other component
declaring `setuptools>=84.1.0`:

**1. The stricter floor of a non-first component was invisible.**

```
$ # northstar-run-contract declares setuptools>=90.0.0
$ python3 scripts/check-build-constraints.py ; echo "build gate: $?"
every component's build environment is locked to a hashed version, and every CI step that installs one applies the lock
build gate: 0
$ python3 scripts/check-dependency-advisories.py ; echo "advisory gate: $?"
every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect
advisory gate: 0
```

`northstar-run-contract` is the **fifth** of the six, so its
`>=90.0.0` was never compared with the lock's `84.2.1`. Both gates read
green over a component whose declared floor the locked backend cannot
satisfy.

**2. The report attributed the failure to all six components.**

```
$ # northstar-agent-interop (the ALPHABETICALLY FIRST) declares setuptools>=90.0.0
$ python3 scripts/check-build-constraints.py ; echo "build gate: $?"
the build-constraints lock pins setuptools==84.2.1, which does NOT satisfy
every declaration of it: northstar-agent-interop declares 'setuptools>=90.0.0'.
...
build gate: 1
```

The exit code was right, but the sentence named **one** component's
specifier while the wording ("every declaration of it") invited the
reading that all six declarations disagreed. The five components that
declared `>=84.1.0` -- which the lock **does** satisfy -- were named as
though they had failed.

**The fix.** `lock_problems` takes the declaration set as a
**parameter**, and checks **every** declaration of a package against the
lock's pinned version:

```python
unsatisfied = [
    (component, spec)
    for spec, component in declarations
    if not _satisfies(spec, version)
]
```

One report is emitted per **package**, and it names **each failing
component with the specifier it declares** -- not the first component's
specifier, and not a list of components that includes the ones that
pass. The "the lock does not pin this package at all" branch was changed
the same way: it now names every declaring component with **its** spec.

Making the set a parameter is what lets the rule be **driven** over a
declaration set the repository does not have -- several components
declaring one package at **different** floors, which is the exact shape
the `declarations[0]` bug could not see.

**The teeth.** `tests/test_build_declaration_set.py` (14 tests) is
**external** and **offline**, and it asserts the **direction** of the
report, not only its existence -- a report that names the wrong
component is a failure even though the exit code is right.

| case | asserts |
|---|---|
| every declaration of a package is checked | the rule does not read one declaration |
| the **failing** declaration is the one named | the report names the component that disagrees |
| a **satisfied** component is **not** named | the false attribution is gone |
| every declaration satisfied is clean | the **control** |
| a package the lock does not pin is reported **once** | one report per package |
| the **real** declaration set is clean | the **control** on the tree |
| `declarations[0]` is **absent from the source** | the shape cannot come back |
| the rule iterates `declarations` | the shape is not reintroduced by another route |
| the `unsatisfied` list is present | the collection is not dropped |
| the declaration-set cases are in the gate's own self-test | the gate tests the rule |
| the self-test list lengths are **pinned** | a deleted case is visible |
| a **deleted** case is visible **to the gate** | the gate's own self-test refuses a short list |
| the gate's self-test **passes** | exit 0 |
| the gate **passes on the real tree** | exit 0 |

**The mutants.** Nine mutants, each of which must turn the teeth red:

| mutant | result |
|---|---|
| M1 the rule checks only the **first** declaration of a package | **fires** |
| M2 the unsatisfied declarations are **not** collected | **fires** |
| M3 the report names **every** component of the package | **fires** |
| M4 the report names **no** component of the package | **fires** |
| M5 the lock's version is **not** compared against the declaration | **fires** |
| M6 a package the lock does not pin is **not** reported | **fires** |
| M7 the **pinned** self-test list lengths are not checked | **fires** |
| M8 the gate's own declaration-set case is **deleted** | **fires** |
| M9 the declaration set is **not** a parameter | **fires** |

M2 and M5 **survived the first run** -- M5 because its pattern had gone
stale after the rule was rewritten (a stale pattern measures nothing, so
the mutant was corrected rather than counted), and M2 because the
mutant was written as `unsatisfied = [] or [...]`, which still yields
the list. Both were corrected and re-measured; the run above is 9/9
with **0 survivors**.

**What else was measured.** The build gate's self-test grew from 63 to
**67** cases. The external teeth add **one** file. The gate reads the
same surfaces it always did.

**What is still open.** The slice-24 item -- "a component that declares
a build requirement the **lock** does not pin is **reported**, not
prevented" -- was re-measured and is **sound as a report**: the report
is wired into the gate and it fires (a component declaring `left-pad`
produced two reports and exit 1). It cannot be closed by construction,
because the lock is compiled from `build-constraints.in` and a component
may legitimately declare a package the input does not name; a
**cross-check gate** would have to read both surfaces and refuse the
disagreement, which is what the report already does. That item stays
**recorded, not closed**, and this slice does not claim otherwise.

## CI-46 — The action-input table was hand-enumerated, and an action it did not name was governed by no rule

**The finding.** `scripts/check-ci-workflow-contracts.py` holds
`ACTION_INPUTS`: one row per third-party action, giving the inputs
that action declares and which of them are **required**. The row was
read from that action's own `action.yml` at the SHA the workflow pins
-- which is the only way to know an action's inputs offline, and the
reason the table is a table and not a guess.

The table was, however, **hand-enumerated**. A hand-enumerated list
covers what was there when it was written and nothing else, and the
rule that reads it says **nothing at all** about an action it does not
know:

```python
table = ACTION_INPUTS.get(action)
if table is None:
    return []          # <- silence, not a report
```

**Measured, before this fix.** The workflows used **thirteen**
third-party actions. The table named **twelve**. `actions/setup-node`
was missing.

**1. A misspelled input on the missing action was read green by every
gate.** The runner ignores an input the action does not declare, so a
typo is not a warning -- it is a line that does nothing, and the step
installs the runner's default instead of what it asked for:

```
$ # .github/workflows/test.yml: node-version -> node-verison
$ python3 scripts/check-ci-workflow-contracts.py ; echo "workflow gate: $?"
every workflow's declared action inputs are the ones the actions declare, ...
workflow gate: 0
$ python3 scripts/check-ci-action-pins.py ; echo "pin gate: $?"
(pin gate: 0)
$ python3 scripts/check-typescript-face.py ; echo "typescript gate: $?"
(typescript gate: 0)
```

**Every gate in the repository exited 0** over a step that silently
did not do what it says. The `node-version` the step asked for was
ignored, and the TypeScript face ran on the runner's default Node
instead of 22 -- a version difference, not a typo on a label.

**2. The table recorded the SHA it was read at, and nothing tied that
to the SHA the workflow pins.** So a workflow that moved to a
different commit was checked against a table describing a **different
version** of the action -- its inputs, and which of them are
**required**, were the ones of the commit the table was read at:

```
$ # actions/setup-python pinned at a different commit
$ python3 scripts/check-ci-workflow-contracts.py ; echo "workflow gate: $?"
(every workflow's declared action inputs are the ones the actions declare, ...)
workflow gate: 0
```

**The fix.** Three rules.

1. **The missing row is added.** `actions/setup-node` now has a row,
   read from its own `action.yml` at the SHA the workflow pins
   (`49933ea5...`): the twelve inputs that file declares, none of them
   required. The row was read from the upstream file during this
   slice; the gate itself remains **offline**.
2. **A missing row is a PROBLEM, not silence.** `action_table_problems`
   derives the set of third-party actions the workflow uses and reports
   every one the table does not name. The set is derived from the
   tree, so an action added later is covered without anyone editing
   the table.
3. **The table's recorded SHA is CHECKED.** `action_sha_problems`
   reports an action the workflow pins at a SHA the table was not read
   at, because the table then describes a different version of that
   action.

A **local** reusable workflow (`./.github/workflows/x.yml`) and a
**container** reference (`docker://image@sha256:...`) are not
third-party actions and have no input table, so neither is reported.
The container form is the one that makes the guard load-bearing: it
carries an `@`, so a rule that only tested for "no `@`" would read it
as an action.

**The teeth.** `tests/test_workflow_action_input_table.py` (20 tests)
is **external** and **offline**. It compares the table against the
set of actions **derived from the workflows**, so the coverage check
is not a hand-written list of its own.

| case | asserts |
|---|---|
| every action the workflows use is in the table | the **control** -- the table covers the tree |
| the `actions/setup-node` row is present | the specific row whose absence was measured |
| the row declares the inputs upstream declares | the row is not a stub |
| the table's read-at SHA matches the SHA the workflows pin | the second drift class |
| every row names an action the tree uses | a row nobody uses is a row checked against nothing |
| a local reusable workflow is not a missing row | the `./` shape |
| a container reference is not a missing row | the `docker://` shape |
| an action the table does not name is reported | the **report** names the action |
| an action the table names is not reported | the rule is not "any action is a problem" |
| an action pinned at another SHA is reported | the **report** names both SHAs |
| an action pinned at the read-at SHA is not reported | the **control** |
| an uncovered action is not reported **twice** | one defect, one report |
| a misspelled input on `setup-node` is reported | the measured defect, with the row present |
| a legitimate `setup-node` input is clean | the rule is not "any input is wrong" |
| the gate carries the coverage case | the gate tests the rule |
| the gate carries the SHA case | the gate tests the rule |
| the gate's self-test **passes** | exit 0 |
| the gate **passes on the real tree** | exit 0 |

The gate's **own** self-test gained **5** cases (26 -> **31**), and its
coverage check now drives `all_problems()` over a crafted tree that
uses an action the table does **not** name -- so the CALLER cannot
stop calling the rule, which is the CI-30 finding for the sixth time.

**The mutants.** Nine mutants, each of which must turn the teeth red:

| mutant | result |
|---|---|
| M1 the coverage rule is **never called** | **fires** |
| M2 the SHA-agreement rule is **never called** | **fires** |
| M3 the `setup-node` table row is **removed** | **fires** |
| M4 the coverage rule accepts **any** action | **fires** |
| M5 the SHA-agreement rule accepts **any** ref | **fires** |
| M6 the SHA rule does not read the SHA the table records | **fires** |
| M7 a local reusable workflow is read as a third-party action | **fires** |
| M8 the gate's own coverage self-test case is **deleted** | **fires** |
| M9 the gate's own SHA self-test case is **deleted** | **fires** |

M1 and M7 **survived the first run**, and each survivor was a real
gap in the teeth:

- **M1** survived because the crafted coverage tree used
  `actions/setup-node` with a **misspelled** input, so the marker
  matched the *input* rule's message rather than the coverage rule's
  -- the coverage check was satisfied by the wrong rule. The crafted
  tree now uses an action the table does **not** name, so only the
  coverage rule can report it.
- **M7** survived because it was a **no-op mutant**: with the prefix
  guard disabled, a local reusable workflow still returned `None` via
  the "no `@`" guard, so the mutant changed nothing. The prefix guard
  is now **first** in the function -- so it is reachable -- and the
  teeth exercise the shape that makes it load-bearing: a
  **digest-pinned** container (`docker://image@sha256:...`), which
  does carry an `@`.

**What else was measured.** The workflow-contract gate's self-test
grew from 26 to **31** cases. The external teeth add **one** file.
The gate reads the same surfaces it always did, plus the tree's own
workflows.

**What is still open.** This slice does not close the `make
release-check` promise in three documents, and does not touch CI-9
(finding-only) or CI-34 (a decision, not a mechanical fix). The
slice-24/25 item -- a component declaring a build requirement the
lock does not pin is **reported**, not **prevented** -- stays
**recorded, not closed**: the lock is compiled from
`build-constraints.in`, and a component may legitimately declare a
package the input does not name, so the two surfaces cannot be
reconciled by construction.

## CI-47 — The release gate named the publishing sites, and its own patterns never matched them

**The finding.** `scripts/check-release-component-set.py` answers one
question: *does every site that publishes a wheel publish the SAME set
of wheels as the tree derives?* It held the answer's inputs in a
hand-written table, `SITES` -- three rows, one per site, each with a
hand-written **pattern** that found that site's component list:

```python
SITES = (
    (".github/workflows/release.yml", "...", r"for component in ([^\n]*?); do"),
    ("examples/install_smoke.sh",    "...", r"for c in ([^\n]*?); do"),
    ("Makefile",                    "...", r"^(?:\t\./\.venv/bin/pip install \./components/\S+\n)+"),
)
```

Two independent defects follow, and **both were live in the tree as
it stood**.

**1. Two of the three patterns never matched their own sites.** The
component lists in `release.yml` and `install_smoke.sh` are written
across two lines with a backslash between them:

```
          for component in northstar-run-contract northstar-run-evidence northstar-host northstar-durable-run \
                            northstar-agent-interop northstar-agent-runtime; do
```

`[^\n]*?` cannot cross a line boundary, so `for component in
([^\n]*?); do` matched **nothing** in `release.yml`, and `for c in
([^\n]*?); do` matched **nothing** in `install_smoke.sh`. The gate
never noticed, because a pattern that does not match falls back:

```python
match = re.search(pattern, text, flags=re.MULTILINE)
if match is None:
    found = names_in(text, root)     # <- every name the FILE mentions
    return found or None
```

The fallback reads **every component name anywhere in the file**. In
the tree as it stood that fallback happened to yield the right six --
the two files name no other component -- so the gate printed its
clearance line. But the fallback cannot see an **omission**: a file
that mentions the omitted component *anywhere* -- in a comment, in an
unrelated step -- still yields the whole set.

**Measured, before this fix.** `release.yml`'s wheel build was
changed to omit `northstar-agent-runtime`, and a **comment** was added
naming it:

```
$ python3 scripts/check-release-component-set.py ; echo "exit: $?"
every site that publishes a wheel publishes the same 6 components: northstar-agent-interop, northstar-agent-runtime, northstar-durable-run, northstar-host, northstar-run-contract, northstar-run-evidence
exit: 0
```

The gate was green on a release workflow that would publish **five**
wheels. The **control** -- the same omission with **no** comment to
rescue it -- exited 1, which is what proved the hole was the
fallback and not the rule.

**2. A site that was not on the list was checked by nothing.** The
table named three sites; a fourth -- a new script that publishes
wheels -- matched no row and was never read. Measured: a planted
`examples/new_smoke.sh` publishing five of the six components left the
gate **exiting 0**. This is the CI-46 shape exactly: a hand-enumerated
table covers what was there when it was written and nothing else.

**The fix.** The sites are now **derived** from the tree, and each
site's set is read from the **loop header that feeds the `pip`
command** -- not from the whole file:

- a **site** is a surface (`.sh`, `.yml`, `Makefile`) that runs a
  `pip install` or a `pip wheel` reaching into `components/`;
- a site's **set** lives in a `for` header (`for c in a b c; do`), and
  the command inside names only the **variable** (`components/$c`), so
  the header is resolved by the **loop whose body contains the
  command** -- counted to its `done`, not taken as "the nearest header
  above";
- the tree's files are read **through git**, and the tree must be the
  **top** of its own repository, so a scratch tree left beside a
  checkout is not read as part of it;
- a tree whose files **cannot be listed** is **reported**: an unknown
  set of sites is not an empty one. The listing is done *first*, so a
  tree that cannot be read is not hidden behind a different problem.

Measured on the real tree: the derivation finds exactly the three real
sites, with **no** hand-enumerated exclusions -- the shared working
tree holds another window's worktree (`base/`) and a scratch tree
(`.poteto-scratch/`), and neither is read, because both are
untracked.

**The teeth.** The gate's own self-test grew from **11** to **24**
cases across **four** lists (the set family, the call family, the new
**discovery** family, and a new **unlistable** family), and every list
length is **pinned** -- a case deleted from a self-test list is
invisible to every other test, because the self-test iterates whatever
is there. The pin is checked from **outside** the gate, in the
external teeth, because the gate's own self-test cannot see its own
list shrink when the pin is deleted with it.

| mutant | result |
|---|---|
| M1 the discovery rule is **never called** | **fires** |
| M2 a continuation line is not joined onto the one before it | **fires** |
| M3 a comment line is read as a command | **fires** |
| M4 the innermost enclosing loop is not the one used | **fires** |
| M5 an unreadable set is read as an empty set | **fires** |
| M6 the set is read from the whole file, not the header | **fires** |
| M7 a site that names one component is not a site | **fires** |
| M8 the derived set is not compared with what the site publishes | **fires** |
| M9 the self-test list length is not checked | **survives -- checked from OUTSIDE** |
| M10 an unlistable tree is read as a tree with no sites | **fires** |
| M11 the reported omission is not reported | **fires** |
| M12 the tree's top is not checked against the tree asked about | **fires** |
| M13 an empty file list is read as a tree with no files | **fires** |
| M14 the loop body is not counted, so the wrong loop is found | **fires** |
| M15 a `pip install` of a lock file is read as publishing a component | **fires** |
| M16 an unreadable site is compared as an empty one | **fires** |

Fifteen of sixteen fire. **M9 survives by construction**: the pin
lives inside the gate, and a gate's own self-test cannot see its own
list shrink -- the same CI-42 lesson, and the pin is therefore read
from the external teeth.

Six mutants survived the **first** run, and every survivor was a real
gap in the teeth, not a stale pattern:

- **M3** survived because the case planted a commented *header*, and a
  header that begins `#` never matched `^\s*for` anyway -- so the
  guard was not load-bearing. The case now plants a commented **pip
  command**, which names a component the site does not publish: a
  reader that took the comment for a command would add it to the
  published set. The expected text is **empty**, so the case says the
  gate must report nothing at all.
- **M4** survived because no case had two loops with the **same
  variable name**, so "the innermost" and "the nearest" were the same
  answer. The case now has an inner loop under a different set.
- **M7** survived because every case named two or more components, so
  the "one component" branch was never taken.
- **M9** survived because the pin is external by construction.
- **M12** survived because the subtree case pointed at a directory with
  no `components/`, so it failed for the **empty derived set** -- a
  different problem -- and measured nothing. The case now points at a
  directory that has its own `components/`, so the only thing that can
  be wrong is the listing.
- **M14** survived because no case had a nested loop **before** the
  command. A reader that did not count the loop bodies took the inner
  loop's set -- which names a *different* set under the *same*
  variable name -- and published a set the site does not publish.

**What else was measured.** The gate's self-test grew **11 -> 24**
cases. The external teeth add **one** file,
`tests/test_release_component_set_discovery.py` (**16** tests). The
other seven gates and their self-tests are unchanged and green, except
the two that exit 2 in this environment for reasons that predate this
slice (`check-code-task-pack.py` needs Node >= 24 and finds v22.23.4;
`check-semgrep-rules-can-fire.py` needs semgrep, which is not
installed) -- both exit 2 at HEAD as well.

**What is still open.** This slice does not close the `make
release-check` promise in three documents, and does not touch CI-9
(finding-only) or CI-34 (a decision, not a mechanical fix). The
slice-24/25 item -- a component declaring a build requirement the
lock does not pin is **reported**, not **prevented** -- stays
**recorded, not closed**, for the reason CI-45 records.

## CI-1 — The Scorecard job could not start

**The finding.** `.github/workflows/scorecard.yml` used
`ossf/scorecard-action@v2`. There is no `v2` tag and no `v2` branch in
`ossf/scorecard-action`. Upstream publishes `v2.0.0` through `v2.6.0` and
keeps a moving `v2` *marketplace* alias, but the git ref `v2` does not exist.

**How it was measured.** Three independent resolutions of the upstream
repository, each of which must contain the ref for the workflow to work:

```
$ git ls-remote https://github.com/ossf/scorecard-action 'refs/tags/v2'
(empty)
$ git ls-remote https://github.com/ossf/scorecard-action 'refs/heads/v2'
(empty)
$ curl -sS https://api.github.com/repos/ossf/scorecard-action/git/ref/tags/v2
{"message": "Not Found", "status": "404"}
$ curl -sS https://api.github.com/repos/ossf/scorecard-action/branches
  -> ['codeql', 'debug/repojson', ..., 'main', ...]     # no 'v2'
$ curl -sS -o /dev/null -w '%{http_code}' \
    https://raw.githubusercontent.com/ossf/scorecard-action/v2/action.yaml
404
```

The last one is the decisive one: `raw.githubusercontent.com` resolves the ref
the same way the runner does, and it answers 404. The runner downloads what
the ref names and **fails** when the ref is absent — the documented error is
`Unable to resolve action ..., unable to find version`, and resolution happens
before any download, so the job stops with one line and nothing runs.

**The sharper reading, and why it is not the one I claim.** The
`refs/pull/N/head` fallback is a real pattern, and a `uses:` ref of the form
`owner/repo@2` can be reached through it. It does not apply here: PR #2 in
`ossf/scorecard-action` was merged in November 2021, its head tree is
`['.github', 'README.md']`, and it has **no `action.yaml`** — so even that
reading yields an action that cannot be loaded. The honest statement is the
weaker one: **the job cannot start**, whatever the resolution path.

**Why it was never noticed.** The Scorecard workflow only runs on
`branch_protection_rule`, a weekly cron, and pushes to `main` — and this
branch has never been on `main`. A workflow that has never run is a workflow
whose breakage nobody has seen. The same is true of the CodeQL and
Semgrep/Trivy workflows: they were added by this audit line and have not yet
executed on GitHub.

**The fix.** Pin to the release's commit SHA, with the version in a comment:
`ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5 # v2.6.0`.
The SHA was resolved from upstream's annotated `v2.6.0` tag and peeled to its
commit, and the `action.yaml` at that commit was fetched and confirmed to
exist.

## CI-2 — Every action was pinned to a mutable tag

**The finding.** All 24 `uses:` references across the five workflows pointed
at a moving name: `actions/checkout@v4`, `actions/setup-python@v5`,
`actions/setup-node@v4`, `github/codeql-action/*@v3`,
`ossf/scorecard-action@v2`.

A tag is a name that resolves at run time. The code that runs on Tuesday is
whatever the tag points at on Tuesday, not what a reviewer read on Monday. If
the upstream maintainer's account is compromised, the tag is repointed, and
these workflows run the new code with this repository's token and secrets —
and, because the Scorecard job holds `id-token: write` and
`security-events: write`, with the ability to publish to the repository's
security tab and to the Scorecard dashboard.

**The fix.** Every reference is now pinned to the full 40-character commit
SHA of a named release, with the version in a trailing comment so that a
human and a dependency updater can both read it:

| action | was | is |
|---|---|---|
| `actions/checkout` | `@v4` | `@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0` |
| `actions/setup-python` | `@v5` | `@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0` |
| `actions/setup-node` | `@v4` | `@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0` |
| `github/codeql-action/{init,autobuild,analyze,upload-sarif}` | `@v3` | `@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6` |
| `ossf/scorecard-action` | `@v2` | `@23f22cd43608bae7a1f1fa2603d7314dee9538a5 # v2.6.0` |

Every SHA was resolved from its upstream release tag and then **verified**: the
`action.yml`/`action.yaml` at that commit was fetched from
`raw.githubusercontent.com` and had to answer 200. A SHA that does not serve an
action definition is not a usable pin.

## CI-3 — The Semgrep container was pinned to `:latest`

The Semgrep job runs in `semgrep/semgrep:latest`. That is the same moving
name in a different place: the bytes under the tag change whenever upstream
publishes, so the scan that runs today is not the scan that runs next month,
and a compromised registry tag would replace the scanner with whatever the
attacker published.

The container is now pinned to the image's manifest-list digest,
`sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8`,
which is the multi-architecture index — so the runner still resolves the right
image for its own architecture. The digest was read from the registry's
`Docker-Content-Digest` header for `semgrep/semgrep:latest`, and its amd64
manifest digest was confirmed to be
`sha256:fd7955367751400a1c38cda93a251b855bdf76fd11f6e14c3463b3b76f5ba2cc`.

## CI-4 — The job token was persisted for the whole job

`actions/checkout` writes the job's token into `.git/config` by default, so
that a later step can push, and removes it in the post-job step — *after* the
job's last step has run. A credential that is present for the whole job is a
credential every later step can read, and the workflows run third-party code
(the Semgrep container, the CodeQL autobuild step).

Nothing in any workflow pushes, commits or tags: the only `git` write in the
tree is in a comment, and the one `gh` usage (`release.yml`) passes its token
through `GH_TOKEN` explicitly. So the credential was never needed. Every
checkout now carries `persist-credentials: false`.

## CI-5 — `permissions: read-all`

`scorecard.yml` granted `permissions: read-all` at the workflow level, which
is broader than the job's own block: it grants every permission the token
has, so a step that only reads the repository could write to issues, packages
and pull requests if it were ever changed. The workflow-level default is now
`contents: read` — the floor — and the job raises it to exactly what
Scorecard documents it needs (`security-events: write`, `id-token: write`,
`contents: read`, `actions: read`).

## CI-6 — A pin without an updater is a freeze

Pinning to a SHA removes the moving name, but it also stops the repository
from receiving upstream security fixes automatically. `.github/dependabot.yml`
now watches the `github-actions` ecosystem weekly. Dependabot reads the
version comment beside each SHA and opens a pull request that advances both,
so the pin stays a pin and stays current.

## CI-15 — The gate skipped the references it could not name

The pattern that recognises a `uses:` line accepted an action path of one,
two or three segments:

```python
r"(?P<action>[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?)"
```

That covers `owner/repo` and `owner/repo/subdir`. It does **not** cover
`owner/repo/actions/thing` — a four-segment path — and a line the pattern
does not match is not a reference, so the gate said nothing about it. A
check that skips a reference it cannot name is a check that passes on the
very references it was written to catch, and it would have done so
silently, in green, forever.

It was caught the way it was caught because the gate was run against the
**whole** `.github/workflows/` directory and not only the files this audit
had edited: another window's `clusterfuzzlite.yml` had landed on the
branch, and it uses

```yaml
uses: google/clusterfuzzlite/actions/build_fuzzers@v1
uses: google/clusterfuzzlite/actions/run_fuzzers@v1
```

Both were on a moving tag, and the gate passed them. Two things were
wrong and both are fixed:

1. the pattern now accepts any number of path segments
   (`(?:/[A-Za-z0-9_.\-]+)+`), because the depth of an action path is
   not bounded by anything in the platform;
2. the two ClusterFuzzLite actions are now pinned to
   `884713a6c30a92e5e8544c39945cd7cb630abcd1 # v1` — the peeled commit of
   the upstream `v1` tag — and both serve an `action.yml` at that commit
   (verified by fetching `actions/build_fuzzers/action.yml` and
   `actions/run_fuzzers/action.yml` at that SHA: HTTP 200).

This finding is also why the self-test is now a permanent part of the
gate rather than a set of crafted inputs run by hand. A case for a
four-segment action path is in it, with a mutant that restores the
three-segment pattern, and the mutant fails the self-test.

## CI-16 — The CodeQL input was named `language:`, not `languages:`

**The finding.** `codeql.yml` passed `language: ${{ matrix.language }}` to
`github/codeql-action/init`. The action declares `languages`:

```yaml
# github/codeql-action/init/action.yml, v3.39.6
inputs:
  languages:
    description: ...
```

An input the action does not declare is **ignored**. So the matrix never
selected a language; `init` fell through to `getRawLanguagesInRepo`, which
queries the GitHub Languages API for the repository and returns every
language the repository reports — Python, TypeScript, MDX, Shell,
Makefile, JavaScript — plus `"actions"` because a `.github/workflows`
directory exists. Both matrix legs then scanned the same set.

**How it was measured.** `src/config-utils.ts`, `getRawLanguages`:

```ts
export async function getRawLanguages(
  languagesInput: string,
): Promise<string[]> {
  ...
  if (languagesInput) { ... } else {
    languages = await getRawLanguagesInRepo();
  }
```

and `src/languages/builtin.json` maps the alias table
(`"javascript-typescript": "javascript"`, `"typescript": "javascript"`).

## CI-17 — `output` is a directory, not a file name

**The finding.** `codeql.yml` passed `output: ${{ matrix.language }}-results.sarif`
to `github/codeql-action/analyze`. The input is a **directory**:

```ts
// github/codeql-action/analyze/action.yml, v3.39.6
const outputDir = actionsUtil.getRequiredInput("output");
action.env.export(EnvVar.SARIF_RESULTS_OUTPUT_DIR, outputDir);
```

and the SARIF is written **into** it as `<outputDir>/<language>.sarif`. So
the workflow made a *directory* called `python-results.sarif`, and the
upload step pointed at `python-results.sarif/python-results.sarif` — a path
that was never written. The scan ran, measured, and the result was dropped.

## CI-18 — The ClusterFuzzLite input was `run-seconds`, and the token was missing

**The finding.** `clusterfuzzlite.yml` passed `run-seconds: 60` to
`google/clusterfuzzlite/actions/run_fuzzers`. The action declares:

```yaml
# google/clusterfuzzlite/actions/run_fuzzers/action.yml, v1
inputs:
  fuzz-seconds:
    description: "Number of seconds to run the fuzzers for."
    required: true
    default: 600
  github-token:
    description: "GitHub token to use for uploading crash files and SARIF."
    required: true
```

`run-seconds` is not declared, so it was ignored and the fuzzer ran for the
**default 600 seconds** — ten times the budget the comment and the job
timeout were written around. `github-token` is **required** and was absent,
so the action had no token to upload the crashing input or the SARIF.

## CI-19 — The Semgrep token broke the scan instead of covering it

**The finding.** `semgrep-trivy.yml` set `SEMGREP_APP_TOKEN` on the
`semgrep ci --config …` step. `semgrep ci` refuses to run when it is
logged in **and** given `--config`:

```python
# semgrep v1.188.0, cli/src/semgrep/commands/ci.py
token = state.app_session.token
if not token and not config:
    exit(INVALID_API_KEY_EXIT_CODE)
elif not token and config:
    pass
elif token and config:
    log.error("authenticated ci scans must use rules configured in the app; "
              "remove the config flag or log out")
    sys.exit(FATAL_EXIT_CODE)          # 2
```

`auth.get_token()` reads `SEMGREP_APP_TOKEN` from the environment, so the
secret made the job **exit 2 before it scanned anything**.

The token was recorded in CI-14 as an *informational* exception — "a fork
PR cannot access it; the job does not need it". That was half true and the
half that was true was the dangerous half: the job did not need the token,
and having it broke the scan. A secret that is present but breaks the scan
is worse than no secret, because the workflow reads as "authenticated and
covered".

The refusal lives **only** in `ci.py`. `semgrep scan` has no such check, so
the removal is scoped to the `semgrep ci` step.

## CI-20 — Trivy was never installed

**The finding.** The Trivy job ran `trivy fs …` with no install step.
Trivy is not on the GitHub runner image: the `actions/runner-images`
`toolset-2404.json` and `toolset-2204.json` contain **zero** occurrences of
"trivy". The step failed with exit 127 before it measured anything, and the
job read red for a reason that had nothing to do with the code it was
scanning.

`aquasecurity/setup-trivy` v0.3.1
(`81e514348e19b6112ce2a7e3ecbafe19c1e1f567`) is a composite action that
installs the binary through `aquasecurity/trivy`'s `contrib/install.sh` at
ref `75c4dc0f45c5d7ffd05ae26df1e0c666787bdf2a` and **verifies the SHA-256
checksum** of the downloaded archive, so the install itself is pinned and
checked.

## CI-21 — The Scorecard job had a `run:` step, so the API refused the results

**The finding.** `scorecard.yml`'s floor check was a `run:` step inside the
scorecard job. The Scorecard API **verifies the workflow** before it
accepts published results, and its verifier rejects any step in that job
that is not a `uses:` step:

```go
// ossf/scorecard-infra, api/app/server/verify_workflow.go
errEmptyStepUses = errors.New("scorecard job must only have steps with `uses`")
...
for _, step := range steps {
    stepUses := getStepUses(step)
    if stepUses == nil {
        return verificationError{e: errEmptyStepUses}
    }
```

(This file moved out of `ossf/scorecard-webapp` into `ossf/scorecard-infra`
on 2026-09-08, commit `c2d48dae3daa1053832f31851588c06533eee95c`. The
rules are unchanged.) `fail_on_publish_error` defaults to false, so the
rejection was only a **warning**: the score was still measured, and the
repository **silently stopped appearing** on the Scorecard dashboard and in
the badge.

The floor check now lives in a **separate job**, which the verifier does
not inspect.

## CI-22 — The floor read a score that was never there

**The finding.** Two defects in one step:

1. the workflow passed `file: results.sarif` to `ossf/scorecard-action`.
   The action's own `action.yaml` at v2.6.0 declares exactly eight
   inputs — `results_file`, `results_format`, `repo_token`,
   `publish_results`, `file_mode`, `fail_on_publish_error`,
   `internal_publish_base_url`, `internal_default_token` — and `file` is
   not one of them, so it was **ignored**;
2. the step then read the score from the SARIF's `properties`. The scorecard
   v5.7.0 SARIF `result` struct has **no `properties` field at all**:

   ```go
   type result struct {
       RuleID    string `json:"ruleId"`
       Level     string `json:"level,omitempty"`
       RuleIndex int    `json:"ruleIndex"`
       Message   text   `json:"message"`
       Locations []location `json:"locations,omitempty"`
       ...
   }
   ```

   so `props.get('score')` could never find a score, and the job would
   always exit 1 with "Scorecard produced no score".

The **aggregate** score — the single number the floor is about — lives in
the JSON output:

```go
type JSONScorecardResultV2 struct {
    ...
    AggregateScore jsonFloatScore `json:"score"`
    Checks []jsonCheckResultV2 `json:"checks"`
}
```

and `jsonFloatScore` marshals as `fmt.Sprintf("%.1f", s)`. The JSON exists
because scorecard-action's `main.go` rewrites the format when publishing:

```go
if os.Getenv(options.EnvInputPublishResults) == "true" && ... {
    if opts.InputResultsFormat != "json" {
        opts.InputResultsFormat = "json"
        opts.InputResultsFile = "results.json"
        err = scorecard.Format(&result, opts)
```

so with `publish_results: true` the action writes **both** `results.sarif`
and `results.json`. The floor job now downloads the artifact and reads the
top-level `score` from the JSON.

## CI-23 — The same SARIF was uploaded twice

`github/codeql-action/analyze` uploads by default: the `upload` input
defaults to `"always"`, and `getUploadValue` maps an undefined value to
`"always"`. So the workflow's own `upload-sarif` step uploaded the **same**
SARIF **again** under a second category — the same findings recorded
twice, under two names, in one alert set. Upstream's own
`.github/workflows/codeql.yml` has no `upload-sarif` step at all.

`upload: never` does not stop the SARIF from being **written**: the file
is produced by `codeql database interpret-results`, which runs before the
upload decision. So `upload: never` plus the workflow's own upload step
gives one upload of one file.

## CI-24 — The SARIF file is named after the canonical language, not the alias

The matrix asked for `javascript-typescript`. The action resolves that
through the CodeQL CLI's alias table to the canonical id `javascript`, and
the SARIF file is named after the **resolved** id — so the file is
`javascript.sarif`, not `javascript-typescript.sarif`. The matrix now names
the canonical id.

## CI-25 — Two dependency floors admitted published advisories

**The finding.** Every Python dependency this repository declares is an
open range with a floor:

| package | declared floor | advisory | fixed in |
|---|---|---|---|
| `opentelemetry-api` | `>=1.20` | GHSA-xcq7-p3pf-p88h / CVE-2026-126359 — unbounded `tracestate` parsing | 1.45.1 |
| `opentelemetry-api` | `>=1.20` | GHSA-mf5v-w3w3-f6cg / CVE-2026-126360 — quadratic-time `traceparent` parsing | 1.45.2 |
| `opentelemetry-sdk` | `>=1.20` | (follows the API) | 1.45.2 |
| `pytest` | `>=8,<10` | GHSA-6w46-j5rx-g56g / CVE-2025-71176 — `/tmp/pytest-of-{user}` directory handling | 9.0.3 |

**How it was measured.** The OSV API, once per package:

```
POST https://api.osv.dev/v1/query
{"package": {"name": "opentelemetry-api", "ecosystem": "PyPI"}}
```

and each advisory's `affected[].ranges[].events[]` was read for its
`fixed` version. The advisory text is upstream's own:

> `TraceState.from_header` splits the inbound W3C `tracestate` header with
> a regular expression that starts with an unbounded optional-whitespace
> run, and no length limit is applied first. A run of spaces or tabs that
> is not followed by a comma costs O(N²) CPU. A single unauthenticated
> request with a ~100 KB `tracestate` keeps the handling worker busy for
> ~6 s (spaces) to ~12 s (tabs).

**Whether it is reachable here.** Neither advisory's code path is used by
this repository:

* the runtime never extracts trace context from an untrusted carrier —
  `tracing.py` and `tests/test_tracing.py` contain no `propagator`,
  `extract(`, `traceparent` or `tracestate`;
* the test suite uses **no** pytest `tmpdir` fixture — the 58 occurrences
  of the word in the tree are `tempfile.TemporaryDirectory` and ordinary
  parameter names, and `grep 'def test_.*(.*tmpdir'` over `components/` and
  `tests/` returns **zero** lines.

**Why it is still fixed.** The floor is what decides which version is
installed onto a host that *does* reach the vulnerable code, and a floor
that admits a vulnerable version protects nothing: the installer is free
to resolve to it, and it will whenever that release is what satisfies the
range. Raising the floor is a tightening that does not change what this
repository's own code does, and the API surface it uses
(`TracerProvider`, `SimpleSpanProcessor`, `InMemorySpanExporter`) is
unchanged across the range — verified by running the runtime's tracing
suite against the resolved versions (`opentelemetry 1.46.1`,
`pytest 9.2.0`): **22 passed, 6 subtests passed**, and the
`json-schema`-guarded suite: **25 passed, 13 subtests passed**.

The floors are raised in **both** places that declare them — the three
`requirements*.txt` files and the `pyproject.toml` extras — because the
CI job installs from the requirements files while a user installs from the
extras, and a floor that is raised in only one of them leaves the other
one admitting the vulnerable version.

## CI-26 — There is no lockfile

**The finding.** The repository had no `requirements.lock`, no
`poetry.lock`, no `uv.lock`, no `package-lock.json` outside the offline
benchmark fixtures. Every Python install resolved to whatever the index
offered at that moment. CI was reproducible only in the sense that it
installed *something* on every run.

**The fix.** The runtime component now has a lock, and the CI job installs
from it.

### The input file

`components/northstar-agent-runtime/requirements-lock.in` is the INPUT to
the lock. Every entry in it is a **requirement** — a range — and the lock
resolves each one to an exact version and a hash:

```
-r requirements.txt
-r requirements-tracing.txt
-r requirements-test.txt
jsonschema>=4.26,<5
regex>=2025.7.31,<2027
```

The three `-r` lines are the runtime's own requirement files. The two bare
requirements are the `json-schema` extra, which CI installs separately —
so a lock that omitted them would not cover what CI installs, and the five
tests that guard that extra would SKIP in the pipeline that gates every
merge.

The companion components (`northstar-run-contract`, `northstar-host`,
`northstar-run-evidence`, `northstar-durable-run`) are **not** here: they
are this repository's own packages, installed by local path from the
checkout, and there is no published version of them to pin.

### The lock

`components/northstar-agent-runtime/requirements.lock` is compiled from the
input with `pip-compile`:

```
pip-compile --strip-extras --generate-hashes \
    --output-file requirements.lock requirements-lock.in
```

**29 packages**, each pinned to an exact version, and **537**
`--hash=sha256:` lines — one per artefact, so a wheel and a sdist of the
same version are both covered and a substituted artefact is refused.

The tool versions are recorded in the lock's own header comment: pip-tools
7.7.0, pip 26.3.1, Python 3.12. (pip-tools 7.5.1 is **broken** with modern
pip — `AttributeError: 'InstallRequirement' object has no attribute
'use_pep517'` — so the version is pinned in the recipe rather than left to
`pip install pip-tools`.)

The `via` comments in the lock carry **relative** paths. An earlier
absolute-path build was discarded: a lock that names `/home/somebody/...`
is a lock that only reproduces on one machine, and a lock that only
reproduces on one machine is a lock that reproduces nowhere else.

### The install

The runtime's CI job now installs:

```yaml
- name: Install
  run: |
    python -m pip install --upgrade pip
    pip install --require-hashes -r requirements.lock
```

`--require-hashes` makes pip **verify** every artefact's sha256 at fetch
time, and it refuses to install from a requirements file that has an
unhashed requirement. So the lock is not a note about what to install —
it is the thing that is checked, at install time, on every artefact.

### The drift gate

A lock that stops describing its requirements is worse than no lock: CI
keeps installing the pinned versions while the requirements say something
else, and the two disagree with nobody noticing which one is read. So
`scripts/check-lockfile-drift.py` settles it, and it is a **CI step**:

```yaml
- name: CI lockfile still describes the requirements
  run: python3 scripts/check-lockfile-drift.py
- name: CI lockfile drift gate can fail
  run: python3 scripts/check-lockfile-drift.py --self-test
```

It checks three properties, all **offline**:

1. every requirement in the input is satisfied by the version the lock
   pins — a stale pin is a drift;
2. every requirement in the input appears in the lock — a requirement
   added without recompiling is a drift;
3. every pinned version carries at least one `--hash=sha256:` line — a pin
   without a hash is a pin the installer cannot check.

It deliberately does **not** re-resolve against an index. Re-resolving
would make the verdict a function of what the index offers today, which is
the opposite of what a lockfile is for: a lock exists so that the answer
does not change because somebody published a release.

### The gate runs BEFORE the install, in the job that installs the lock

There are two places the gate runs, and the second one is the one that
matters:

* the `documentation` job runs it as a step, so the workflow fails when
  the lock and the requirements disagree;
* the `agent-runtime` job — the job that **installs** the lock — runs it
  as a step **before** the install:

```yaml
- name: Refuse to install a drifted lock
  run: |
    python -m pip install --quiet 'packaging==26.4'
    python ../../scripts/check-lockfile-drift.py
- name: Install
  run: |
    python -m pip install --upgrade pip
    pip install --require-hashes -r requirements.lock
```

A gate in another job fails the workflow, but the job that installs the
lock would already have installed it by then, and the run's log would
show a set of packages that the requirements do not ask for. Refusing
before the install is what makes the gate a gate rather than a report.

`packaging` is installed first, pinned to the version **the lock itself
pins** (`26.4`), because the gate compares versions as versions and a
gate that is tested against one `packaging` and run against another is a
gate whose verdict is a function of the day.

### The advisory gate now reads the lock too

A floor is only a floor. It says what the installer **may** resolve to;
the lock says what it **will**. Since CI installs from the lock, the pinned
version is what runs on a CI host, so
`scripts/check-dependency-advisories.py` was extended to check the lock's
pins against the same advisory table. A floor that excludes the vulnerable
release and a lock that pins the vulnerable release are a contradiction, and
the lock is the one that wins at install time.

> **Superseded by CI-41.** This section recorded the standing decision
> that the transitive pins were **not** in the advisory table, because
> "a table naming all of them would be a table nobody keeps current, and
> a table nobody keeps current looks like coverage where there is none".
> The decision was measured and found wrong: the table named the
> packages the repository **declares**, the lock pins the packages it
> **installs**, and the second set is the larger one -- so the packages
> the table did NOT name were exactly the packages CI installs and
> nobody checks. CI-41 names every package the lock pins, refuses a pin
> the table does not name, and keeps the table current with a
> **command**.

The teeth of the new half, on a copy of the tree:

| Mutation | The gate said | Result |
|---|---|---|
| the lock pins `opentelemetry-api==1.45.1` | "pins opentelemetry-api==1.45.1, and GHSA-mf5v-w3w3-f6cg affects every version below 1.45.2 … the floor in the requirements files does not change that" | **1 problem, exit 1** |
| the lock pins `pytest==9.0.2` | "pins pytest==9.0.2, and GHSA-6w46-j5rx-g56g affects every version below 9.0.3" | **1 problem, exit 1** |
| the real lock, unchanged | "every declared dependency's floor, and every lock pin, excludes the versions the recorded advisories affect" | **exit 0** |

Note what the first mutation is: the requirements file says
`opentelemetry-api>=1.45.2`, which the floor check accepts, and the gate
still fires — because the version that would actually install is
`1.45.1`. A floor that admits a vulnerable release and a lock that pins
it are a contradiction, and only the pin one matters at install time.

### Failing-before evidence

The drift gate run against the tree at the slice-6 base commit
(`37593a45`), with the gate copied in:

```
$ python3 scripts/check-lockfile-drift.py
LOCKFILE DRIFT: requirements-lock.in does not exist, so there is nothing
to check the lock against.

1 problem(s). exit 1
```

The gate's self-test still passed 6/6 on that tree: the rules are the
rules whether or not the repository satisfies them.

### Teeth — three mutations, each one problem, each exit 1

Run on a **copy** under `~/w7tmp/`, so the shared tree was never mutated:

| Mutation | The gate said | Result |
|---|---|---|
| the lock pins `pytest==9.0.2` while the requirement says `>=9.0.3` | "the lock pins pytest==9.0.2, which does NOT satisfy 'pytest>=9.0.3,<10'" | **1 problem, exit 1** |
| `pip-audit>=2.7` added to `requirements-lock.in`, lock not recompiled | "no version of pip-audit is pinned in the lock" | **1 problem, exit 1** |
| the `--hash` lines removed from the `opentelemetry-api` pin | "the lock pins opentelemetry-api==1.46.1 with no --hash line" | **1 problem, exit 1** |

Each mutation is a different rule: a stale pin, a missing pin, and an
unhashed pin. A gate that only knew one of them would have passed two of
the three.

### That the lock actually works

`pip install --require-hashes -r requirements.lock` in a fresh Python 3.12
virtualenv: **exit 0**, 30 packages installed — `anthropic` 2.20.0,
`opentelemetry-api` 1.46.1, `opentelemetry-sdk` 1.46.1, `pytest` 9.2.0,
`jsonschema` 4.26.0, `regex` 2026.12.10, `pydantic` 2.14.4, and the rest.

The runtime's own suites against the locked set —
`tests/test_tracing.py` and `tests/test_tool_input_schema.py` — **47
passed, 19 subtests passed**, 1.85 s. The second file is the one that
carries the five `json-schema` guards, so they ran rather than skipped:
with the lock covering the extra, the extra is installed, so the guards
measure something.

### What this slice did not do

The other components (`northstar-interop`, `northstar-host`,
`northstar-run-contract`, `northstar-run-evidence`, `northstar-durable-run`,
`northstar-egress-sidecar`, `northstar-codex-sidecar`) have **no lock**,
and the Node/TypeScript face (`sdk-ts`) has **no `package-lock.json`**.
Only the runtime was locked here, because only the runtime's CI job was
installing open ranges; the rest of the tree is a separate slice.

## CI-27 — The build environment was an open range too

**The finding.** Slice 6 locked what the runtime *imports*. It did not
lock what the runtime is *built with*.

`pip install <component>` runs the build in an **isolated build
environment**, and pip installs that environment's own requirements — the
build backend — **from the index**, resolving an open range. Every
component in this repository declares:

```toml
[build-system]
requires = ["setuptools>=61"]
```

so `setuptools>=61` reaches the index on **every** CI run that installs a
component, and the version that arrives is whatever the index offers that
day. `setuptools>=61` admits **nine** published advisories (the table
below lists **eleven** in all, but the two fixed in 0.7 are already
excluded by a floor of 61), read from the OSV API:

```
POST https://api.osv.dev/v1/query
{"package": {"name": "setuptools", "ecosystem": "PyPI"}}

GHSA-27x4-j476-jp5f / PYSEC-2013-22   fixed in 0.7
GHSA-r9hx-vwmv-q579 / PYSEC-2022-43012 fixed in 65.5.1
GHSA-cx63-2mw6-8hw5 / PYSEC-2026-1918  fixed in 70.0.0
GHSA-5rjg-fvgr-3xxf / PYSEC-2025-49     fixed in 78.1.1
GHSA-h35f-9h28-mq5c / PYSEC-2026-3447  fixed in 83.0.0
GHSA-xmj3-9gf7-h52w                     fixed in 84.1.0
```

This is a **separate surface** from the runtime's `requirements.lock`, and
the runtime's lock does not cover it: the lock covers the packages the
runtime **imports**, and `setuptools` is not one of them — `setuptools`
lives in the **build** environment. A lock that named only runtime
packages would leave the build environment open while looking closed.
`setuptools` appears **nowhere** in `requirements.lock`,
`requirements-lock.in` or the three `requirements*.txt` files.

### The per-component verdict

Evidence first: which components actually install anything open-ranged in
CI, and which never install at all. **No lock was added to a component
that does not need one** — a dead lock is a lock nothing checks.

| component | ships a wheel | third-party runtime deps | declared build deps | what CI installs | verdict |
|---|---|---|---|---|---|
| `northstar-agent-runtime` | yes | `anthropic`, `opentelemetry-*` (locked by CI-26) | `setuptools>=84.1.0` | the locked dependency set + the wheel | **locked** — CI-26 (runtime deps) + CI-27 (build env) |
| `northstar-agent-interop` | yes | **none** (only sibling packages) | `setuptools>=84.1.0` | the wheel; siblings by local path | **locked** — CI-27 covers the build env; its only deps are this repo's own packages |
| `northstar-host` | yes | **none** (only `northstar-run-contract`) | `setuptools>=84.1.0` | the wheel + the sibling by local path | **locked** — CI-27 |
| `northstar-run-contract` | yes | **none** | `setuptools>=84.1.0` | the wheel | **locked** — CI-27 |
| `northstar-run-evidence` | yes | **none** | `setuptools>=84.1.0` | the wheel | **locked** — CI-27 |
| `northstar-durable-run` | yes | **none** (only three siblings) | `setuptools>=84.1.0` | the wheel + three siblings by local path | **locked** — CI-27 |
| `northstar-egress-sidecar` | **no** — no `pyproject.toml` | — | — | **nothing**: `python -m py_compile` and `unittest` only, no install step | **no lock needed** — it never installs anything, so there is no open range to close. Recorded rather than given a dead lock |
| `northstar-codex-sidecar` | **no** — no `pyproject.toml` | — | — | **nothing**: `py_compile`, `unittest` and `sh -n` only | **no lock needed** — same |
| `sdk-ts` (the TypeScript face) | — | `dependencies: {}`, `devDependencies: {}` | — | **nothing**: `node --test` on source-only `.ts`; the workflow says so explicitly — "no `npm install`, no lockfile, no registry contact" | **no lock needed** — it has no dependencies to lock, and the CI step does not install any. A `package-lock.json` here would lock nothing and be a lie of a lock |

So: **six** components install in CI and all six are locked; **three**
never install and are recorded with the evidence instead.

### The fix

`build-constraints.lock` at the repository root, compiled from
`build-constraints.in` with `pip-compile --strip-extras --generate-hashes
--allow-unsafe`. Four packages, **79** hash lines:

| package | version | why it is here |
|---|---|---|
| `setuptools` | 84.2.1 | the build backend every component declares (`>=84.1.0`) |
| `pip` | 26.3.1 | the tool that verifies every other lock, and itself an open range (`pip install --upgrade pip`) |
| `pyyaml` | 6.0.3 | the parser the CI gates read the workflows with |
| `packaging` | 26.0 | the version comparison the gates use |

`--allow-unsafe` is required: pip-compile refuses to pin `pip` and
`setuptools` without it, and those are precisely the two packages this
lock exists for.

### The mechanism, measured

`PIP_CONSTRAINT` does **not** reach pip's isolated build environment.
pip 26.2 removed it — pip's own NEWS: *"Constraints files, including
`PIP_CONSTRAINT`, no longer affect isolated build environments. Use
`--build-constraint` or the `PIP_BUILD_CONSTRAINT` environment variable
to constrain build dependencies instead."*

That was **measured**, not read:

```
$ echo "setuptools==1.0" > constraint.txt
$ PIP_CONSTRAINT=constraint.txt pip install -v .
  Collecting setuptools>=61
  Successfully installed setuptools-84.2.1        <- the constraint was IGNORED

$ echo "setuptools==1.0" > constraint.txt
$ pip install --build-constraint constraint.txt -v .
  ERROR: Cannot install setuptools>=61 because these package versions
  have conflicting dependencies.
  ERROR: ResolutionImpossible                      <- the constraint was HONOURED
```

And the hashes are honoured in the build environment too, which is what
makes the lock a lock rather than a note:

```
$ printf 'setuptools==84.2.1 \
    --hash=sha256:0000...0000
' > bc.txt
$ PIP_BUILD_CONSTRAINT=bc.txt pip install .
  ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS FILE.
  ERROR: Failed to build 'file:///...northstar-run-contract' when installing build dependencies
```

One measurement caveat, recorded because it nearly produced a false
pass: the **first** hash test appeared to succeed because pip had the
artefact cached from an earlier run. Every hash test was then re-run with
a **fresh cache directory** and a **fresh venv**, which is what produced
the verdicts above. A hash check that passes because the artefact was
already in the cache is not a hash check.

### The part that nearly made the whole fix a no-op

The first version of this fix set the constraint through the
**environment variable** `PIP_BUILD_CONSTRAINT` only. That looked right —
pip's own documentation names it — and it was **measured** to work on the
pip this host had. But the measurement was made on pip 26.3.1, and the
mechanism does not exist on the pip **CI runs**:

`--build-constraint` and `PIP_BUILD_CONSTRAINT` were added in **pip 25.3**
(2025-10-24). On an older pip the **environment variable is ignored
silently** — the install succeeds, the build backend comes from the index,
and the log says nothing at all. The CLI **flag** on an older pip is
refused instead: `no such option: --build-constraint`, exit 2.

Bisected on this host, with the constraint naming an impossible
`setuptools==1.0`:

| pip | `PIP_BUILD_CONSTRAINT` | `--build-constraint` (flag) |
|---|---|---|
| 25.0.1 | **ignored** — built the wheel, exit 0 | `no such option`, exit 2 |
| 25.1.1 | **ignored** — built the wheel, exit 0 | `no such option`, exit 2 |
| 25.2 | **ignored** — built the wheel, exit 0 | `no such option`, exit 2 |
| 25.3 | honoured — `ResolutionImpossible`, exit 1 | honoured, exit 1 |
| 26.3.1 | honoured — `ResolutionImpossible`, exit 1 | honoured, exit 1 |

And the runner's Python is pinned to **3.12** in this workflow, and
CPython 3.12's `ensurepip` bundles **pip 25.0.1** (`_PIP_VERSION =
"25.0.1"` in `Lib/ensurepip/__init__.py`, unchanged through the 3.12.x
series). So the job-level `PIP_BUILD_CONSTRAINT` this slice originally
wrote would have been **a no-op on every CI run** — the exact failure
mode the fix existed to close, reproduced by the fix.

Two things make the constraint real now:

1. **pip is upgraded from the hashed lock first**, in a step that runs
   before any component is built. The runner's pip was itself an open
   range resolved from the index; now it is `pip 26.3.1`, hash-checked.
2. **the CLI flag `--build-constraint` is used as well as the
   environment variable.** The flag makes an old pip **refuse** rather
   than quietly do nothing, so the two together cannot fail quietly.

This is also why the ordering matters and is checked: the pip that
honours the flag has to be installed **before** the first build, or the
build runs with whatever pip the runner shipped.

### How CI applies it

* the **`test`** job installs the locked pip in a **first step** — from
  `build-constraints.lock`, with `--require-hashes` — and every step in
  it that installs a component then carries `--build-constraint`;
* the **`agent-runtime`** job sets `PIP_BUILD_CONSTRAINT` at the **step**
  level on the two steps that build wheels, because the job's own
  dependency install must not be constrained by it (the constraint
  belongs to the step that builds). Those two steps carry the flag too;
* the **pip upgrade** and the **gates' parser install** now come from
  the lock with `--require-hashes`.

`PIP_BUILD_CONSTRAINT` is set per job and per step rather than at the
workflow level because the **Scorecard API's verifier rejects a
top-level `env:`** ("workflow contains global env vars or defaults") —
the rule this repository's own `scripts/check-ci-workflow-contracts.py`
enforces.

### The gate

`scripts/check-build-constraints.py` is the executable form of CI-27:

```yaml
- name: CI build environments are locked
  run: python3 scripts/check-build-constraints.py
- name: CI build constraint gate can fail
  run: python3 scripts/check-build-constraints.py --self-test
```

It checks eight things:

1. every build requirement any component declares is covered by the lock,
   and the locked version satisfies the declared range;
2. every pin in the lock carries at least one `--hash=sha256:` line;
3. every locked version excludes the versions the recorded advisories
   affect;
4. **every CI step that installs a component has `PIP_BUILD_CONSTRAINT`
   set to the lock** — at the step or at the job level;
5. **every CI step that installs a component carries the
   `--build-constraint` flag** — because the environment variable alone
   is silently ignored by the pip CI actually starts with;
6. **every job that builds a component installs pip from the lock
   first** — the pip that honours the flag has to exist before the
   first build;
7. **every component's own declared build requirement excludes every
   recorded advisory** — CI-28's rule, below;
8. the gate reads **every** workflow in `.github/workflows/`, and every
   problem names the file it is in.

Rules 4 and 5 are the ones that matter most: a lock nothing applies is a
note, and a constraint an old pip ignores is a note written in a
mechanism that looks load-bearing.

### Failing-before evidence

The gate run against the tree at the slice-7 base commit (`de8c4b66`),
with the gate copied in and the workflow as it was:

```
$ python3 scripts/check-build-constraints.py
BUILD CONSTRAINT: the step 'Packaging smoke' in job 'test' installs a component
without setting PIP_BUILD_CONSTRAINT. ...
BUILD CONSTRAINT: the step 'Install' in job 'agent-runtime' installs pip without
naming the build-constraints lock. ...

11 build-constraint problem(s). A build environment that resolves its backend
from the index is not a locked build environment.
exit 1
```

Eight of the eleven were component installs without the constraint, two
were the pip upgrade and the gates' parser install, and one was the
runtime's own packaging smoke step.

### Teeth — six mutations, each one fires

Run on a **copy** under `~/w7tmp/`, so the shared tree was never mutated.
The copy holds the gate, the lock, the workflow and the six components'
`pyproject.toml` files, so the gate finds the same declarations it finds
in the real tree.

| Mutation | The gate said | Result |
|---|---|---|
| **T0** the unmutated copy (the control) | "every component's build environment is locked…" | **exit 0** |
| **T1** the `--build-constraint` flag removed from every install | "installs a component without the --build-constraint flag" | **10 problems, exit 1** |
| **T2** the `test` job's locked-pip step removed | "builds a component but never installs pip from the build-constraints lock" | **1 problem, exit 1** |
| **T3** the locked-pip step moved **after** the first build | "installs pip … at step 10 but builds a component at step 7" | **1 problem, exit 1** |
| **T4** the lock pins `setuptools==70.0.0` | one problem per advisory below 78.1.1 / 83.0.0 / 84.1.0 | **5 problems, exit 1** |
| **T5** the lock stops pinning `setuptools` | "no version of setuptools is pinned in the build-constraints lock" | **1 problem, exit 1** |
| **T6** the flag names a file that is not the lock | "passes --build-constraint without naming the build-constraints lock" | **10 problems, exit 1** |

The restored copy was re-run after each mutation and read **exit 0** —
the control is what makes the six failures mean something.

**A vacuity the teeth found.** The first run of the gate **in the scratch
copy** reported **green** — because the copy held only the gate and the
lock, so the gate found **no component** whose build requirements it could
read, and a check that checks nothing passes. The gate now says so
loudly: *"no component's build requirements could be read, so there was
nothing to check the lock against. A gate that checks nothing passes, and
a pass that means nothing is not a pass."* The scratch copy was completed
with the six `pyproject.toml` files before the teeth above were
measured, and the control (T0) was run on the completed copy to prove
the gate can read green there.

**A second vacuity the teeth found, in the gate's own classifier.**
When the `--build-constraint <path>` flag was added to the workflow, the
gate stopped recognising the component installs at all: the flag's
argument is the lock's *path*, so the line looked like a **lock install**
rather than a **component install**, and every component install became
invisible. The gate reported **zero problems** on a tree that had none.
Both classifiers now strip the `--build-constraint` argument before
deciding what a line installs, and the self-test has a case for each.

### That the fix works

The **whole `test` job install sequence**, replayed the way the workflow
now writes it — in a fresh venv that starts at the runner's pip 25.0.1,
upgrades to the locked pip 26.3.1, then installs the contract, the
evidence, the host (with its sibling), the durable-run component (with
three siblings) and the interop component (with two siblings), each with
`--build-constraint` — **every install exit 0**.

The **negative control**, the same install with a constraint naming an
impossible `setuptools==1.0`:

```
$ pip install --build-constraint poison.lock .
  ERROR: Cannot install setuptools>=61 because these package versions
  have conflicting dependencies.
  ERROR: ResolutionImpossible
  ERROR: Failed to build 'file:///...northstar-run-contract' when installing build dependencies
exit 1
```

The **runtime job's install sequence**, run the way the workflow runs it:
`pip install --require-hashes -r ../../build-constraints.lock` (exit 0,
4 packages) then `pip install --require-hashes -r requirements.lock` (exit
0, 30 packages), then the two build steps with the flag (exit 0 each)
and the console script reporting `northstar 0.1.0.dev0` from `/tmp`.

### What this slice did not do

It did not lock the components' **sibling** dependencies. Those are this
repository's own packages, installed by local path from the checkout;
there is no published version of them to pin, and their code is the code
in this tree.

It did not add a lock to the two sidecars or to `sdk-ts`, because the
evidence above says they install nothing. A `package-lock.json` for a
package with no dependencies would lock nothing and be a lie of a lock.

## CI-28 — The range was still open in the package's own contract

**The finding.** Slice 7 locked the build environment **in CI**. It left
the component's own declaration exactly as it was:

```toml
[build-system]
requires = ["setuptools>=61"]
```

That range still admits **nine** published setuptools advisories, and
nothing in the *package* excludes them. A consumer who installs the
component from an sdist, outside this repository's CI, gets whatever
backend the range admits. The exclusion lived in a CI setting — a
setting that is not the package's contract and does not travel with
it.

And the **published** artefacts had no lock at all. `.github/workflows/release.yml`
builds the six wheels that are attached to the GitHub Release, with

```yaml
python -m pip wheel --no-deps --wheel-dir dist "components/$component"
```

— no `--build-constraint`, no `PIP_BUILD_CONSTRAINT`, and no locked pip
installed first. The gate read **one** workflow (`test.yml`), so it never
saw that job. The wheels people download were built with whatever
backend the index offered that day.

### The pick, and why

**Narrow the declared range to `setuptools>=84.1.0` — a range, not a pin.**

*Why 84.1.0:* it is the fix version of the newest published setuptools
advisory (`GHSA-xmj3-9gf7-h52w`). It is the **narrowest** floor that
excludes every advisory in the table — a floor one notch lower
(`83.0.0`) admits `84.0.0`, and a floor at `83.0.0` excludes the
advisory that `84.0.0` falls under.

*Why a range and not `==`:* the declaration is the **component's**
contract with its build; the **lock** is CI's choice of a version
inside that contract. The gate already checks that the locked version
**satisfies** the declared range, and that every pin carries a hash.
An exact pin in six manifests would couple six packages to one CI lock
version, and every setuptools release would force six manifest edits
to keep a range that exists precisely so it does not have to.

### Failing-before, measured

The range is not just wide on paper. With the constraint permitting
`setuptools<84` — the range as it was — the build environment
**actually installed a backend below the newest fix**:

```
$ printf 'setuptools==83.0.0\n' > loose.txt
$ pip wheel --no-deps --wheel-dir dist-before --build-constraint loose.txt       "components/northstar-run-contract" -v
  Successfully installed setuptools-83.0.0
  Successfully built northstar-run-contract
exit 0
```

`setuptools>=61` admits **154** published versions, five of them below
the newest fix (`81.0.0`, `82.0.0`, `82.0.1`, `83.0.0`, `84.0.0`).

And the **gate did not catch the re-widening**. The pre-slice gate, run
on a copy whose `northstar-run-contract` declaration had been re-widened
back to `setuptools>=61`, read **green**:

```
$ python3 scripts/gate_before.py
every component's build environment is locked to a hashed version, and
every CI step that installs one applies the lock
exit 0
```

Every other rule was still satisfied — the lock still covered the
declaration, the pin still carried a hash, the CI steps still applied
the constraint — because **none of those rules looked at the
declaration itself**. A constraint that excludes a vulnerable backend,
applied by CI, and a package whose own manifest admits it, produce the
same green gate. That is the gap this slice closes.

### The fix

1. **All six `pyproject.toml` files** now declare
   `requires = ["setuptools>=84.1.0"]`, with the reasoning in the file
   next to the requirement.
2. **A new gate rule**, `declaration_problems()`: every component's
   **own** declared build requirement must have a lower bound at or
   above the fix of every recorded advisory. A range with no lower
   bound (`setuptools`), an upper bound (`setuptools<85`), or a floor
   below a fix is a problem.
3. **The release workflow** installs the locked pip first (from the
   hashed lock, with `--require-hashes`) and passes `--build-constraint`
   to `pip wheel`, and sets `PIP_BUILD_CONSTRAINT` at the **job** level.
4. **The gate reads every workflow** in `.github/workflows/`, not just
   `test.yml`, and every problem message names the file it is in.
5. **The classifier knows about `pip wheel`** and about shell
   **continuations**: the release job's wheel command is spread over two
   physical lines and names its component as `components/$component`,
   so a classifier that read physical lines and only knew the word
   "install" would have seen nothing in the workflow that builds the
   published artefacts.

### Teeth

Run on a **copy** under `~/w7tmp/s8`, holding the gate, the lock, the
workflows and the six components' `pyproject.toml` files.

| mutation | the gate said | result |
|---|---|---|
| **T0** the unmutated copy (the control) | "every component's build environment is locked…" | **exit 0** |
| **C1** `northstar-run-contract`'s declaration re-widened to `setuptools>=61` | one problem per advisory the floor admits | **9 problems, exit 1** |
| **C2** the `--build-constraint` flag removed from the release wheel build | "installs a component without the --build-constraint flag" | **1 problem, exit 1** |
| **C3** the release job's `PIP_BUILD_CONSTRAINT` removed | "installs a component without setting PIP_BUILD_CONSTRAINT" | **1 problem, exit 1** |

The **failing-before** control: the pre-slice gate, on the same
re-widened copy, read **exit 0**. The **passing-after**: the new gate,
on the same copy, read **9 problems, exit 1**. The copy was restored
and re-run after each mutation — **exit 0**.

### That the fix works

* The **release wheel build**, replayed the way the workflow now writes
  it — the locked pip installed from the hashed lock, then
  `pip wheel --no-deps --wheel-dir dist --build-constraint <lock>`
  — **exit 0**, wheel produced.
* The **same build with the old declaration and a `<84` constraint**
  — **exit 0**, with `setuptools-83.0.0` installed into the build
  environment. That is the failing-before, measured on the real build.
* The gate's **self-test**: **30 cases**, all passing — up from 19,
  with the new cases covering the declaration rule, the wheel build, the
  shell continuation, and the release workflow.

## CI-29 — The one job with no bound was the one that writes

**The finding.** The repository had a timeout guard, and the guard was
right about what it read. It was wrong about **what it read**.

`tests/ci_job_timeouts.py` held a detector whose `WORKFLOW` constant
pointed at one file:

```python
WORKFLOW = ROOT / ".github" / "workflows" / "test.yml"
```

So "every CI job declares a timeout" was enforced over the four jobs in
`test.yml` and over **nothing else**. Across the repository's six
workflows there are **eleven** jobs, and exactly one of them declared
no `timeout-minutes`:

| workflow | job | timeout |
|---|---|---|
| `clusterfuzzlite.yml` | `fuzz` | 10 |
| `codeql.yml` | `analyze` | 60 |
| **`release.yml`** | **`release`** | **none — the 360-minute default** |
| `scorecard.yml` | `analysis` | 15 |
| `scorecard.yml` | `floor` | 5 |
| `semgrep-trivy.yml` | `semgrep` | 20 |
| `semgrep-trivy.yml` | `trivy` | 20 |
| `test.yml` | `egress-sidecar` | 5 |
| `test.yml` | `test` | 30 |
| `test.yml` | `agent-runtime` | 45 |
| `test.yml` | `documentation` | 15 |

And the unbounded job is the one that **writes**: `release` is the only
job in the repository with `contents: write`, and it is the job that
creates the GitHub Release and attaches the six published wheels. A step
that hangs in it — a `pip wheel` that stalls on a dead index, a
`docbuild` that walks into a symlink loop — holds that grant open for
**six hours** before GitHub cancels the job and reports anything.

The design document for the rule said so itself, and the sentence was
the defect:

> **Every CI job in `.github/workflows/test.yml` declares a `timeout-minutes`.**

The rule was scoped to a file, and the scope was what let the gap
through. The rule now reads *every CI job in every workflow under
`.github/workflows/`*.

### Failing-before, measured

On a copy of the tree carrying the defect unchanged, the pre-slice guard
and the new one disagree about the same tree:

```
PRE-SLICE guard:
  jobs it sees: ['egress-sidecar', 'test', 'agent-runtime', 'documentation']
  jobs without a timeout: []
  -> the release job is INVISIBLE to it

NEW guard:
  workflows it sees: ['clusterfuzzlite.yml', 'codeql.yml', 'release.yml',
                      'scorecard.yml', 'semgrep-trivy.yml', 'test.yml']
  jobs without a timeout: ['release.yml:release']
```

The pre-slice guard is **not broken**: it answers its question correctly
about the file it reads. It is **scoped** to a file, and the gap it
leaves is exactly the gap the rule claims to close.

### The fix

1. **The release job declares `timeout-minutes: 15`.** The limit is set
   well above the job's measured workload and well below the 360-minute
   default, following the rule the repository already follows for the
   other ten jobs.

2. **The detector reads every workflow.** `workflow_paths()` globs
   `.github/workflows/*.yml` and `*.yaml`, and four new functions answer
   the rule's question about the repository rather than about one file:
   `all_job_names()`, `all_jobs_without_timeout()`,
   `all_jobs_with_nonsensical_timeout()` and `all_effective_timeout()`.
   Every report is keyed `"<workflow file>:<job>"`, because "a job
   declares no timeout" is not actionable without knowing which file
   the job is in.

3. **The rule's statement is corrected.** The design document's rule
   now says **every CI job in every workflow**, and the "what the
   workflow looked like" table grew a row for the release job.

4. **The cross-check against a real YAML parser is applied to every
   workflow**, not only to `test.yml`. The detector does not parse YAML
   — it uses its own indentation-aware reader — so the independent
   parser is what tells a working reader from a self-consistent one.
   One workflow is not enough to make that argument.

### The limit, and why 15

Measured on this host, the way the release workflow runs it: the locked
pip installed from the hashed lock (3.2 s), then the six wheels built
with `--build-constraint` (2.0 s to 3.9 s each, **14.7 s** in total),
plus the documentation verify (**7.6 s**). The job's whole workload is
therefore **under half a minute**, and 15 minutes leaves more than an
order of magnitude of headroom for a slower runner while still
bounding a hang.

### Teeth

Eleven mutations, each one in a **copy** under `~/w7tmp/`, each one
confirmed to fail the slice's suite.

**Six mutate the WORKFLOWS** — the defect class that matters here,
because the defect is a missing declaration in a file:

| mutation | result |
|---|---|
| **T0** the unmutated copy (the control) | **exit 0** |
| **T1** the release job's timeout removed | **exit 1** |
| **T2** the semgrep job's timeout removed | **exit 1** |
| **T3** the codeql job's timeout removed | **exit 1** |
| **T4** the release job's timeout made `0` | **exit 1** |
| **T5** the release job's timeout removed | **exit 1** |
| **T6** the release job's timeout moved onto a **step** | **exit 1** |

**Five mutate the DETECTOR**:

| mutation | result |
|---|---|
| **M1** the detector reads only `test.yml` again | **exit 1** |
| **M2** a job-level timeout read from anywhere in the job | **exit 1** |
| **M3** the `jobs:` region read as the whole file | **exit 1** |
| **M4** a nonsensical timeout accepted | **exit 1** |
| **M5** the workflow glob stops matching | **exit 1** |

M1 is the mutation that matters most: it is the pre-slice behaviour,
planted in the new detector, and the guard catches it.

The copy was restored after each mutation and re-run — **exit 0**.

### Crafted inputs, and empty input

The guard's own suite was extended with the cases that make a rule
hardened rather than merely working: a job whose only key is its own
name still counts as a job (and declares no timeout); a
`timeout-minutes: "30"` and a `timeout-minutes: soon` are **not** read
as declared bounds; and **empty input does not raise** — an empty
workflow, a comment-only workflow and the empty string all yield no
missing timeouts and no exception.

### The counts

The slice's suite: **24 passed / 17 subtests**, up from 14 / 4. The
repository's workflow-reading suites: **75 passed / 62 subtests**,
unchanged.

## The gate

`scripts/check-ci-action-pins.py` is the executable form of CI-2, CI-3 and
CI-4. It is a **CI step**, not a tool somebody remembers to run:

```yaml
- name: CI actions are pinned
  run: python3 scripts/check-ci-action-pins.py
- name: CI pin gate can fail
  run: python3 scripts/check-ci-action-pins.py --self-test
```

It checks three properties of every workflow:

1. every third-party `uses:` reference is pinned to a full 40-character
   commit SHA, and carries a version comment;
2. every container `image:` is pinned to a `sha256:` manifest digest;
3. every `actions/checkout` carries `persist-credentials: false`.

A commented-out step is not a reference, and a local action (`./...`) is not a
third-party action; both are excluded by the parser rather than by an
exception list, because an exception list is where a rule goes to die.

### Teeth

The check is written against crafted inputs, and each case is confirmed to
produce exactly the expected number of problems. The cases live **in the
gate itself**, as `scripts/check-ci-action-pins.py --self-test`, and that
self-test is a **CI step**. A gate whose teeth are run by hand is a gate
whose teeth stop being run.

| input | problems |
|---|---|
| `uses: actions/checkout@v4` | 1 |
| `uses: actions/checkout@main` | 1 |
| `uses: actions/checkout@<40 hex>` with no version comment | 1 |
| `uses: actions/checkout@11d5960 # v4.4.0` (abbreviated SHA) | 1 |
| `uses: ossf/scorecard-action@v2` (the CI-1 defect) | 1 |
| `image: semgrep/semgrep:latest` | 1 |
| `image: semgrep/semgrep` (no digest) | 1 |
| `uses: actions/checkout@<40 hex> # v4.4.0` | 0 |
| `image: semgrep/semgrep@sha256:<64 hex>` | 0 |
| a commented-out `uses:` step | 0 |
| `uses: ./.github/actions/local` | 0 |
| a checkout with no `persist-credentials` | 1 |
| a checkout with `persist-credentials: false` | 0 |
| a checkout with `persist-credentials: true` | 1 |
| `uses: owner/repo/actions/thing@v1` (four segments) | 1 |
| `uses: owner/repo/actions/thing@<40 hex> # v1` (four segments) | 0 |
| two unpinned actions | 2 |

**17 of 17.** Two of these cases failed on the first run and the code was
fixed, not the expectation: the parser did not allow a trailing comment on a
`uses:` line, so an abbreviated SHA was not recognised as a reference at all
and the check was silent about it. That is the failure mode this repository's
own audit is about — a check that cannot see the input measures nothing.

### Mutants

Three defects were planted in a copy of `.github/` and the gate was run
against each:

| mutant | gate |
|---|---|
| one action's SHA unpinned back to `@v5` | **1 problem, exit 1** |
| the container unpinned back to `:latest` | **2 problems, exit 1** |
| `persist-credentials: false` removed from one checkout | **3 problems, exit 1** |

The count rises by one with each defect, so each planted defect is
distinguishable and none of them hides behind another.

Three further mutants were planted **in the gate** and run against the
self-test, which is what found CI-15:

| mutant | self-test |
|---|---|
| the action-path pattern restored to three segments | **1 case fails, exit 1** |
| the "SHA with no version comment" rule made a no-op | **1 case fails, exit 1** |
| the local-workflow exclusion made to skip everything | **6 cases fail, exit 1** |

The unmutated self-test exits 0 with 12 cases.

## The second gate — the contract gate

The pin gate settles **where** a workflow points. It says nothing about
**what** the workflow asks for, and every defect in CI-16 through CI-24 is
a defect of the second kind: the workflow pointed at a real, pinned,
correct action and asked it for something the action does not have.

`scripts/check-ci-workflow-contracts.py` is that second gate. It is a **CI
step**, with its own self-test step beside it:

```yaml
- name: CI workflow contracts hold
  run: python3 scripts/check-ci-workflow-contracts.py
- name: CI workflow contract gate can fail
  run: python3 scripts/check-ci-workflow-contracts.py --self-test
```

It checks seven properties of every workflow:

1. **every action input a workflow passes is an input the action
   DECLARES.** The tables were read from each action's own `action.yml` at
   the pinned SHA, which is where the truth lives. An undeclared input is
   ignored, so it reads as a setting and does nothing.
2. **every input the action REQUIRES is passed.** A required input left
   out is a failure at run time, not a warning.
3. **every SARIF upload is in a job that grants `security-events:
   write`** — and a job-level `permissions:` block **REPLACES** the
   workflow-level one rather than adding to it, so the grant has to be
   where the job can see it.
4. **the scorecard job satisfies the Scorecard API's own verifier**: only
   `uses:` steps, no job-level `env`/`defaults`, no container or services,
   no workflow-level write permission, no `id-token: write` in any other
   job, and a runner label the verifier accepts.
5. **every step that invokes an interpreter finds that interpreter.** A
   `run:` step that shells out to `trivy` in a job that never installed it
   fails with exit 127 before it measures anything.
6. **no `semgrep ci --config` step carries `SEMGREP_APP_TOKEN`.** The
   refusal lives only in `ci.py`, so the rule is scoped to `semgrep ci`; a
   `semgrep scan` step is unaffected.
7. **every CodeQL analyze/upload pair names a file that can exist**: the
   `output` input is a directory, and the SARIF inside it is named after
   the **canonical** language id.

The gate parses the workflow files as YAML. A line-scanner would have to
re-implement indentation, block scalars and quoting to find a step's
`with:` block, and every one of those is a place where the scanner
answers a different question than the runner does. So it needs a parser,
and the parser is **pinned** (`pyyaml==6.0.3`) like every other input to
a gate — a parser that changes how it reads a file changes what the gate
says about that file.

### Teeth

The self-test lives in the gate and runs in CI. **22 of 22** cases pass.

### Mutants

Six defects were planted in a copy of `.github/` and the gate was run
against each. These are **real defects that were in the tree**, reverted
one at a time — not synthetic inputs:

| mutant | gate |
|---|---|
| `languages:` reverted to `language:` on `codeql-action/init` (CI-16) | **1 problem, exit 1** |
| `security-events: write` removed from the CodeQL job (CI-16's other half) | **1 problem, exit 1** |
| the Trivy install step removed (CI-20) | **1 problem, exit 1** |
| `SEMGREP_APP_TOKEN` restored to the `semgrep ci` step (CI-19) | **1 problem, exit 1** |
| `fuzz-seconds` reverted to `run-seconds` (CI-18) | **2 problems, exit 1** |
| `github-token` removed from `run_fuzzers` (CI-18's other half) | **1 problem, exit 1** |
| `results_file` reverted to `file` on `scorecard-action` (CI-22) | **2 problems, exit 1** |
| a `run:` step restored to the scorecard job (CI-21) | **1 problem, exit 1** |
| `codeql.yml` reverted to its pre-fix state wholesale (CI-17, CI-24) | **4 problems, exit 1** |

The unmutated tree is clean, so a green run is a measurement and not a
vacuous one.

One case failed on the first run of the extended self-test and the **code**
was fixed, not the expectation: the CodeQL rule required an `init` step to
know the language, so a workflow with only `analyze` and `upload-sarif`
was skipped — and a rule that is skipped measures nothing. The rule now
checks the output-directory fact independently of the language.

## The third gate — the dependency floor gate

The version of a Python package that lands on a host is decided by a lower
bound written in a requirements file. That bound **is** the supply-chain
surface for Python dependencies, and neither of the first two gates looks
at it.

`scripts/check-dependency-advisories.py` is that third gate:

```yaml
- name: CI dependency floors exclude known advisories
  run: python3 scripts/check-dependency-advisories.py
- name: CI dependency advisory gate can fail
  run: python3 scripts/check-dependency-advisories.py --self-test
```

For every dependency this repository declares — in the three
`requirements*.txt` files **and** in the `pyproject.toml` extras — the
declared floor must be at or above the version that fixes every advisory
recorded for that package.

The advisory table is **recorded in the gate**, not fetched at run time,
so the check runs offline. A check that needs the network to run is a
check that does not run in the pipeline.

The floors are compared with `packaging.version`, not as strings. A
string comparison says `1.9.0` is GREATER than `1.45.2`, which is false;
there is a self-test case for exactly that.

The four sibling components (`northstar-run-contract`, `northstar-host`,
`northstar-run-evidence`, `northstar-durable-run`) are declared by name
in the `bench` extra and are not on any index — the code that runs is the
code in this tree. They are listed in the gate by name rather than
skipped by a pattern, because a rule that skips by pattern is a rule that
skips by accident.

### Teeth

**10 of 10** self-test cases pass. The mutation: the three floors were
reverted to their pre-fix values in a copy of the tree, and the gate
reported **7 problems, exit 1** — one per declaration site (the
requirements files and the extras), for each advisory.

Since slice 6 the gate reads the **lock** as well as the floors, because
CI installs from the lock: **16 of 16** self-test cases pass, the six new
ones covering the lock's pins (a vulnerable pin, a pin at the first fix
that still misses the second advisory, a safe pin, a safe `pytest` pin, and
two cases proving that the marker and hash lines are not pins).

## The fourth gate — the lockfile drift gate

The third gate settles whether a version is SAFE. It does not settle
whether the lock still DESCRIBES the requirements. Those are different
questions, so they are different gates.

`scripts/check-lockfile-drift.py` is the fourth gate:

```yaml
- name: CI lockfile still describes the requirements
  run: python3 scripts/check-lockfile-drift.py
- name: CI lockfile drift gate can fail
  run: python3 scripts/check-lockfile-drift.py --self-test
```

It compares the lock against `requirements-lock.in` **in the tree**, and it
is therefore offline and deterministic. It does not re-resolve against an
index: re-resolving would make the verdict a function of what the index
offers today, which is the opposite of what a lockfile is for.

### Teeth

**6 of 6** self-test cases pass, and three mutations on a **copy** of the
tree each produced **1 problem, exit 1** — a stale pin, a requirement with
no pin, and a pin with no hash. The failing-before run against the
pre-slice-6 tree reported the absence of the input file and exited 1.
Full record in the CI-26 section above.

## Validation

```bash
# every workflow still parses, and the jobs are the same jobs
$ python3 -c "import yaml,pathlib; [yaml.safe_load(p.read_text()) for p in pathlib.Path('.github/workflows').glob('*.yml')]"
OK codeql.yml    ['analyze']
OK release.yml   ['release']
OK scorecard.yml ['analysis']
OK semgrep-trivy.yml ['semgrep', 'trivy']
OK test.yml      ['egress-sidecar', 'test', 'agent-runtime', 'documentation']

# the gate is green on the tree
$ python3 scripts/check-ci-action-pins.py
every third-party action is pinned to a commit SHA with a version comment,
and every container image is pinned to a digest

# the gate can fail
$ python3 scripts/check-ci-action-pins.py --self-test
ci-action-pin self-test: 12 case(s) passed

# the contract gate is green on the tree
$ python3 scripts/check-ci-workflow-contracts.py
every workflow's declared action inputs are the ones the actions declare,
every SARIF upload grants security-events: write, and the scorecard job
satisfies the Scorecard API's verifier

# the contract gate can fail
$ python3 scripts/check-ci-workflow-contracts.py --self-test
ci-workflow-contract self-test: 22 case(s) passed

# the dependency floor gate is green on the tree
$ python3 scripts/check-dependency-advisories.py
every declared dependency's floor, and every lock pin, excludes the
versions the recorded advisories affect

# the dependency floor gate can fail
$ python3 scripts/check-dependency-advisories.py --self-test
dependency-advisory self-test: 16 case(s) passed

# the lockfile drift gate is green on the tree
$ python3 scripts/check-lockfile-drift.py
the lockfile still describes the requirements it was compiled from, and
every pinned version carries a hash

# the lockfile drift gate can fail
$ python3 scripts/check-lockfile-drift.py --self-test
lockfile-drift self-test: 6 case(s) passed

# the build environments are locked
$ python3 scripts/check-build-constraints.py
every component's build environment is locked to a hashed version, and
every CI step that installs one applies the lock

# the build constraint gate can fail
$ python3 scripts/check-build-constraints.py --self-test
build-constraint self-test: 19 case(s) passed

# the build-constraint lock installs with every hash VERIFIED
$ pip install --require-hashes -r build-constraints.lock
exit 0, 4 packages installed

# the lock installs with every hash VERIFIED, and the runtime's own
# suites pass against the locked set
$ pip install --require-hashes -r requirements.lock
exit 0, 30 packages installed
$ python -m pytest -q tests/test_tracing.py tests/test_tool_input_schema.py
47 passed, 19 subtests passed

# every workflow lints clean (actionlint v1.7.7, shellcheck/pyflakes off)
$ for f in .github/workflows/*.yml; do actionlint -shellcheck= -pyflakes= "$f"; done
6 workflows, 0 problems

# the repository's own workflow-reading suites
$ python3 -m pytest -q tests/test_ci_installs_test_extras.py \
    tests/test_component_packaging_closure.py tests/test_egress_ci.py \
    tests/test_ci_job_timeouts.py tests/test_ci_compile_coverage.py \
    tests/test_install_smoke_coverage.py tests/test_bench_packaging.py \
    tests/test_release.py
75 passed, 62 subtests passed

# the CI-27 gate, in a fresh clone of the delivery bundle
$ python3 scripts/check-build-constraints.py
every component's build environment is locked to a hashed version, and
every CI step that installs one applies the lock
$ python3 scripts/check-build-constraints.py --self-test
build-constraint self-test: 19 case(s) passed

# the constraint BINDS: the same install with a poisoned constraint
$ pip install --quiet . --build-constraint poison.lock
  ERROR: ResolutionImpossible
  ERROR: Failed to build 'file:///...northstar-run-contract' when installing build dependencies
exit 1
```

The count is the one this tree produces at the commit this audit was
delivered in. `tests/test_duplicate_definitions.py` is another window's
file and its case count moves with that window's work, so it is left out
of the figure above rather than folded into it.

### The gates, in one table

| gate | settles | self-test cases |
|---|---|---|
| `scripts/check-ci-action-pins.py` | every action ref is a commit SHA, every container image a digest, every checkout drops its credentials | 12 |
| `scripts/check-ci-workflow-contracts.py` | every declared input is one the action declares, every SARIF upload grants `security-events: write`, the Scorecard job satisfies the Scorecard API's verifier | 22 |
| `scripts/check-dependency-advisories.py` | every declared dependency's floor **and every lock pin**, on **both surfaces** -- the runtime's requirement files and the packages CI installs from the index -- excludes the versions the recorded advisories affect | 24 |
| `scripts/check-lockfile-drift.py` | **every** lock still describes the requirements it was compiled from, every pin carries a hash, and the gate reads the pairs it claims to read | 12 |
| `scripts/check-build-constraints.py` | every component's build environment is locked to a hashed version, every CI step that installs one applies the lock **through the flag an old pip refuses**, the locked pip is installed before the first build, every component's **own declaration** excludes a backend with a known advisory, **no CI step installs from the index without a hashed lock**, **every lock path resolves inside the job's own working directory**, and the **advisory table covers every package the lock pins** | 46 |

### Verified in a fresh clone

Everything above was re-run in a **fresh clone of the delivery bundle**
(`git clone ~/w7tmp/b173-audit-ci.bundle`), not in the working tree that
produced the work. At that clone's HEAD (`b6cafbd4`): all **five** gates
green with their self-tests (12 / 22 / 16 / 6 / 19 cases), the
workflow-reading suites **75 passed / 62 subtests**,
`documentation build OK (fresh + links resolve)`, all six workflows parse,
and both install sequences replay clean from the runner's pip 25.0.1
through the locked pip 26.3.1.

**Three pre-existing failures are in other windows' files, and they are
the same failures before and after this slice's commit** (verified by
running each suite at `d54a4d6c` and at `9e07a15a` and diffing the
failing sets):

| failing test | owner |
|---|---|
| `tests/test_agent_text_rules.py::…::test_every_batch_commit_names_its_slice` | another window's commit `29b5f630` has a subject that does not start with `B173 ` |
| `tests/test_agent_text_rules.py::…::test_the_root_rule_checks_are_clean_on_this_tree` | the same commit, seen through the other check |
| `tests/test_duplicate_definitions.py::…::test_the_scan_sees_every_python_file_the_repository_tracks` | another window's `29b5f630` added `fuzz/` and `.clusterfuzzlite/`, which the scan does not read |
| `tests/test_duplicate_definitions.py::…::test_the_control_is_quiet_inside_a_real_repository` | the same |
| `tests/test_agent_text_measurements.py::…` (3 cases) | another window's `docs/design/agent-text-audit.md`, whose scope claim counts 23 files under `components/` where the diff touches 31 |

**Slice 6's** commit **added two** files under `components/` (the runtime's
lock and its input), so the count in that other window's report moved from
29 to 31 — the report's owner must re-derive it. **Slice 7 added no file
under `components/` at all**: `build-constraints.in` and
`build-constraints.lock` are at the repository **root**, because the build
environment is not the runtime's. The failing SET is unchanged: the same
eight cases fail before and after, verified by running the whole
`tests/` directory at the slice-7 base (`de8c4b66`) and at this HEAD and
diffing the two failing sets — **identical**.

## What was NOT changed, and why

* **No workflow trigger, job name, job set, step order or step semantics was
  changed** — *in slices 2 to 5*. Slice 6 replaced the runtime's
  `pip install --upgrade pip` with an install from the lock, and slice 7
  changed the install lines again (below). Every trigger (`push`,
  `pull_request`, `schedule`, `tag`, `branch_protection_rule`) is as it
  was, and so is the job set.
* **No job's step ORDER was changed in slices 2 to 5.** The lockfile gate
  steps were added to the `documentation` job, which already installs the
  `packaging` parser the gate needs; the `agent-runtime` job's `Install`
  step kept its place. The lockfile gate runs in `documentation`, not in
  `agent-runtime`, because `agent-runtime` is the job that installs the
  lock and a gate that runs after the thing it gates cannot stop it.
* **Slice 7 DID add a step and DID change install lines, and both are
  load-bearing.** The `test` job gained a first step that installs the
  locked pip, because the pip that honours `--build-constraint` has to
  exist before the first build — the runner's Python 3.12 ships pip
  25.0.1, and that pip ignores the constraint silently. The install
  lines in that job and in the runtime's two build steps gained the
  `--build-constraint` flag, because the environment variable alone is
  ignored by exactly that pip. The gate
  `scripts/check-build-constraints.py` settles both facts, so a future
  change that removes either is caught rather than assumed.
* **No dependency version was changed in slice 5.** The Python components'
  pins are in `requirements*.txt` and were not touched by that slice.
  **Slice 6 changed what CI INSTALLS**, not what the ranges say: the
  runtime's ranges are unchanged from slice 5, and the lock resolves them
  to exact versions.
* **Slice 7 did not change any component's declared dependency ranges
  either.** `setuptools>=61` was still what every component declared —
  that range is the COMPONENT's contract with its build, and narrowing
  it in six `pyproject.toml` files would be a semantic change to six
  packages. What changed is that the version installed into the build
  environment is now pinned, hashed and applied by CI. The same is true
  of `pip`: `pip install --upgrade pip` was replaced by an install from
  the lock, not by a narrower range somewhere else.
* **Slice 8 IS that narrowing, and it is deliberate.** Slice 7's own
  still-open list named it: *"setuptools>=61 is still what every
  component declares."* A CI constraint is not a package's contract —
  somebody who installs the component from a source distribution, with
  no CI around them, still gets whatever backend the range admits. The
  floor is now `84.1.0`, the fix for the newest published advisory, so
  the range admits **no** advisory at all. It stays a **range** and not
  a pin, because the lock is what pins the exact version; a pin in
  six manifests would couple six packages to one CI lock and make every
  setuptools release force six manifest edits. What it is NOT is a
  narrowing of any component's **runtime** dependency ranges: those are
  unchanged, and CI-26's lock still resolves them.
* **No component was given a lock it does not need.** The two sidecars
  and the TypeScript face have no lock, because the evidence above says
  they install nothing.
* **The `SEMGREP_APP_TOKEN` secret was REMOVED, not reshaped** (CI-19). It
  was passed to the Semgrep step as an environment variable, and the shape
  was correct — the *presence* was the defect. `semgrep ci` with `--config`
  exits 2 when the token is in the environment, so the secret made the scan
  fail before it ran anything. The step does not need the token: logged out
  with an explicit `--config`, `semgrep ci` runs the rules and exits 1 on a
  blocking finding, which is what the job wants.
* **No rule was added to the Semgrep ruleset and no baseline commit was
  bumped.** `BASELINE_COMMIT` stays at
  `d642b483d9948b0dd38dd35628149099c93001db`, the commit the ruleset was
  introduced on. It is bumped only when the recorded findings are fixed, so a
  new finding is never silently absorbed into a baseline bump.

## Remaining, honestly

| item | status | owner / blocker |
|---|---|---|
| CI-9 signed releases | open, finding only | a release-signing key and a release policy — not this window's to make |
| CI-9 branch protection | open, finding only | repository settings. Measured from this window: `GET /repos/FNY666/northstar-agent-os/rulesets` returns `[]` — **zero** rulesets. `GET .../branches/main/protection` returns **401**, so the branch's protection state is **not verifiable from here** and is not claimed either way |
| CI-9 the `SECURITY.md` claim | **corrected** | the recorded finding said the repository has "no `SECURITY.md` policy for the CI surface". `SECURITY.md` **does exist and is tracked**. The claim was false; the row now says so |
| The Scorecard **floor of 6.0** | untested | the workflow has never executed on GitHub, so the floor has never been measured against a real score. The floor is a claim the pipeline will test on its first run; if the first run fails, the floor is what gets reconsidered, not the gate |
| The CodeQL and Semgrep/Trivy workflows | untested | added by this audit line, never executed on GitHub. Their configuration is the part of a CI change that can only be validated by a run |
| **CI-36 — the semgrep ruleset step runs in a container now** | **fixed here, still untested on GitHub** | the step was moved from the bare runner into the **pinned** `semgrep/semgrep@sha256:6b9720fe...` image (the same one the `semgrep` job scans with), so the ruleset is checked against the semgrep that scans the repository. The gate reads the ruleset with `ruamel.yaml` (the image has no PyYAML), and the image is pulled on the runner, so the step needs the runner's Docker daemon -- available on the hosted runner, and the reason the step is **not** marked `container:` |
| **`tests/release_check.py` omits a released component** | **fixed** (CI-37) | the release check's `PACKAGED` tuple listed **five** components while `release.yml` publishes **six**: `northstar-run-evidence` was built and released and was **not** in the tuple, so nothing checked that component's version alignment. The set is now **derived** from the tree (`tests/release_components.py`), the check reads it, and `scripts/check-release-component-set.py` requires every site that publishes a wheel to agree with it |
| **The guard-reverting harness could pass on a suite that never ran** | **fixed** (CI-38) | `tools/verify_invariants.py` read a non-zero exit as "the mutation was caught", and a module that raises at import produces exactly that (exit 1, `unittest.loader._FailedTest`, no test executed). It also named a witness in a file its own pattern never collected (`test_plugin_install.py` against `test_plugin_manifest*`) and said so only in a note, and it took the baseline **last** over the **whole suite** -- which times out at 404 s against the inner `timeout=300`, so the baseline **always** failed to run. The run is now judged by what it **names** (a collection error is `ERRORED`, not a catch), an unreachable witness is a **failure** checked before any mutation runs, and the baseline is taken over **each guard's own pattern**, **first** |
| **The release gate was a second copy of the rule, and the weaker one** | **fixed** (CI-39) | the release workflow's readiness gate carried its own heredoc implementation of the release rule -- a **second, separately written** copy of what `tests/release_check.py` implements and CI runs on every push. It enumerated the six components **by hand** (so a seventh would be published and version-checked by nobody) and never checked the runtime's `_version.py` against the components' `pyproject.toml` versions (so a `_version.py` that disagreed passed the gate that guarded the release -- measured). The rule now has **one** implementation and **two** call sites, and `scripts/check-release-component-set.py` requires both to call it, requires the release one to pass a tag, and reports a workflow that carries a copy |
| **The advisory gate read a hand-written list of the requirement files CI installs** | **fixed** (CI-40) | `scripts/check-dependency-advisories.py` read **three** requirement files named by hand, while the file that decides **what CI installs** -- `requirements-lock.in` -- was read by a *different* gate and never tied to that list. So a requirement file CI installs but the list does not name was checked by **nobody**, and the lock's input's own bare requirements were not a declaration surface at all. Measured: a fourth requirement file carrying `opentelemetry-api>=1.20` (two recorded advisories), named by the lock's input, left the advisory gate printing "every declared dependency's floor ... excludes the versions the recorded advisories affect" and **exiting 0**; a bare `opentelemetry-api>=1.20` in the lock's input did the same. The requirement files are now **derived from the lock's input at call time**, the lock's input's own requirements are held to the same advisory table, and an absent requirement file the lock's input names is reported. The floor rule was also found to be written **three times** in the gate; it is now **one** rule with the wording as a parameter || **The advisory table named the packages DECLARED, and the lock pins the packages INSTALLED** | **fixed** (CI-41) | the advisory table named only the packages the repository **declares**, while the runtime's lock pins 29 packages CI **installs** -- so the packages the table did NOT name were exactly the packages nobody checked: `httpx2` (five advisories), `idna`, `anyio` and `h11` were pinned by the lock and in no table at all. Measured: with `httpx2==2.10.0` in the lock, the advisory gate printed its clearance line and **exiting 0**, and so did the drift gate and the build gate. Separately, a package name was normalised on **one side** of every comparison and not the other, so a lock that pins `opentelemetry_api` (pip indexes it as `opentelemetry-api`, PEP 503) was read as a DIFFERENT package and escaped every rule -- measured green in the runtime lock, the build lock and the build input. Third, a **version constraint on a sibling component** passed EVERY gate and CI FAILED, because the sibling is installed by local path at the tree's version `0.1.0.dev0`, which does not satisfy `>=0.1.0`. The table now names every package the two locks pin and a rule refuses a pin it does not name; both sides of every comparison are normalised, each by its own helper; a sibling constraint is checked against the version this tree declares; and the table is kept current by a **command** (`scripts/refresh-advisory-table.py`) rather than by hand |

| **The command that keeps the advisory table current could write a table the gate would still clear** | **fixed** (CI-42) | CI-41 shipped the advisory table's keeper as a **command**, `scripts/refresh-advisory-table.py`, and the command had three ways to write a table the gate clears. (1) A **degraded answer**: the OSV API answers `{}` for a package with no advisory AND `{}` for a package that does not exist -- byte-identical -- so a loss was indistinguishable from "no advisory"; the refresh wrote it, and the gate then reported `[]` for `httpx2==2.10.0` and **exited 0** on a pin below five fixes. (2) The **extras marker** is not part of a distribution's name -- pip installs `httpx2`, not `httpx2[http2]` -- so the gate's DECLARATION path stripped it and its LOCK path did not, and the refresh had a **third** copy of the rule: a lock pinning `httpx2[http2]==2.10.0` reported **nothing** while the same pin without the marker was reported three times. (3) A response that is **not an answer** was read as "no advisory", recording a lookup that never happened. An advisory may now leave the table only when the answer **explains** it (withdrawn, or `--accept-removal`), the name rule lives in the **gate** and the refresh takes it from there, and a non-answer is refused while the empty object `{}` is still read as the legitimate "no advisory" answer. Twelve mutants, all fire. **Recorded, not closed:** the advisory gate's table-coverage rule covers the **runtime** lock only; the build lock is covered by `scripts/check-build-constraints.py`, which has its own table and its own coverage rule, so no pin is unchecked -- but the two tables are maintained by two different rules |
| **The build gate checked only the FIRST declaration of each package** | **fixed** (CI-45) | The build gate holds a **declaration set** -- six components declare `setuptools`, so six declarations collapse into one list -- and the rule took `declarations[0]`, the **alphabetically first** component's specifier, and compared the lock's pinned version against **that one**, while the report named **all six** components. Two defects followed, in opposite directions: a **stricter** floor declared by a component other than the first was **invisible**, and a **looser** floor was **attributed to every component**, including the ones whose floor the lock *does* satisfy -- so the report quoted one component's specifier while naming six culprits, and a reader could not tell which declaration it was about. Measured: `northstar-run-contract` (the fifth of six) declaring `setuptools>=90.0.0` against a lock pinning `84.2.1` left **both** gates **exiting 0**; making `northstar-agent-interop` (the first) the strict one exited 1 with the false attribution intact. The declaration set is now a **parameter**, **every** declaration is compared against the lock's version, and the report names **each failing component with the specifier it declares**. Nine mutants, all fire |

| **The action-input table was hand-enumerated, and an action it did not name was governed by no rule** | **fixed** (CI-46) | `scripts/check-ci-workflow-contracts.py` holds `ACTION_INPUTS`: one row per third-party action, giving the inputs it declares and which are **required**, read from its own `action.yml` at the SHA the workflow pins. The table was **hand-enumerated**, and the rule that reads it said **nothing** about an action it did not know. The workflows used **thirteen** third-party actions and the table named **twelve** -- `actions/setup-node` was missing -- so a step setting `node-verison: '22'` on it left **every gate in the repository exiting 0**: the runner ignores an input the action does not declare, so the step installed the runner's default Node instead of 22 and the TypeScript face ran on the wrong version. Separately, the table's recorded read-at SHA was tied to nothing, so a workflow that moved to a different commit was checked against a table describing a **different version** of the action. The missing row is added, an action the table does not name is now **reported** (with the set derived from the workflows), and an action pinned at a SHA the table was not read at is **reported**. The gate's self-test grew 26 -> 31 and its coverage check now drives the gate's own entry point over a crafted tree. Nine mutants, all fire |

| **The release gate named the publishing sites, and its own patterns never matched them** | **fixed** (CI-47) | `scripts/check-release-component-set.py` held the three publishing sites in a hand-written table (`SITES`), each with a hand-written pattern that found that site's component list. **Two of the three patterns never matched their own sites**: the lists in `release.yml` and `install_smoke.sh` are written across two lines with a backslash between them, and `[^\n]*?` cannot cross a line boundary. A pattern that does not match falls back to "every component name the FILE mentions anywhere", so it could not see an **omission** -- a file that named the omitted component in a **comment** still yielded the whole set. Measured: `release.yml`'s wheel build changed to omit `northstar-agent-runtime`, with a comment naming it, left the gate **exiting 0** -- green on a release that would publish **five** wheels. Second: a fourth publishing site, added later, was checked by nothing -- a planted `examples/new_smoke.sh` left the gate **exiting 0**. The sites are now **derived** from the tree, each site's set is read from the **loop header whose body contains the command** (the bodies are **counted** to their `done`, not taken as "the nearest header above"), the tree's files are read **through git** with the tree required to be the **top** of its own repository, and a tree whose files **cannot be listed** is **reported**. The gate's self-test grew **11 -> 24** across four lists, each length **pinned** and the pin read from **outside** the gate. Sixteen mutants; fifteen fire, and the sixteenth (the pin) is checked externally by construction |
| **The `make release-check` promise in three documents** | **open, blocked** | `CONTRIBUTING.md`, `docs/current-status.md` and `docs/guides/packaging-and-ci.md` promise a `make release-check` target that **does not exist** (`make: *** No rule to make target 'release-check'`). The rule it would run exists -- `tests/release_check.py` -- and CI runs it on every push; the release workflow runs it with `--tag`. The promise is unfulfilled because the fix touches `Makefile`, and `Makefile` is **not** among the top-level areas W1's `diff_scope_drift` check names, nor is it named in W1's report scope claim -- so committing a Makefile edit adds exactly one new failing line to another window's report (measured, in a scratch clone, against the committed report). `CONTRIBUTING.md` is outside that map the same way. This needs W1's report to name the area, or a decision to route the promise to the command that already exists |
| **Dependency pinning** | **every component that installs in CI is locked** | the runtime's dependencies are compiled into a hashed lock and CI installs from it with `--require-hashes` (CI-26). The **build** environment of all six wheel components is compiled into `build-constraints.lock` and applied through the `--build-constraint` flag, with the locked pip installed first — the `PIP_BUILD_CONSTRAINT` variable alone is **silently ignored** by the pip CI starts with, so it is not the mechanism (CI-27). The **other** components — `northstar-egress-sidecar`, `northstar-codex-sidecar` — have **no lock**, and the TypeScript face (`sdk-ts`) has **no `package-lock.json`**, because the evidence says they install **nothing**: they have no `pyproject.toml` and no dependencies, and their CI steps are `py_compile` and `unittest`. A lock for a component that installs nothing would lock nothing. That evidence is now **enforced** for `sdk-ts` by CI-33: a gate refuses a declared dependency, a bare import, or a `package-lock.json` the CI step does not install from -- so "installs nothing" is a rule rather than a sentence in this table. For the six components that *do* ship wheels, the equivalent evidence is enforced by CI-32: it reads **every** component's `project.dependencies`, so a component that gains an index dependency is reported by a gate |
| **CI-34 — the TypeScript face is never type-checked** | open, finding only | `sdk-ts/tsconfig.json` carries `strict: true` and `package.json` declares a `typecheck` script (`tsc --noEmit`), but **no workflow runs it** and `typescript` is not a dependency -- so nothing type-checks the TypeScript sources today. Fixing it means adding `typescript` to `devDependencies`, which means a lockfile, which means the CI step must install from it -- and that would give up the "installs nothing" property CI-33 enforces. It needs a decision about which is worth more, not a mechanical fix |
| **Build-constraint refresh** | manual, by design | the lock is regenerated by `pip-compile --strip-extras --generate-hashes --allow-unsafe --output-file build-constraints.lock build-constraints.in` from the repository root, with pip-tools 7.7.0 and pip 26.3.1. `--allow-unsafe` is required: pip-compile refuses to pin `pip` and `setuptools` without it, and those are the two packages the lock exists for |
| **Lockfile refresh** | manual, by design | the lock is regenerated by `pip-compile --strip-extras --generate-hashes --output-file requirements.lock requirements-lock.in` from `components/northstar-agent-runtime/`, with pip-tools 7.7.0 and pip 26.3.1. A dependency updater that re-resolves on its own would move the lock without review, which is the freeze CI-6 fixed on the action side. The drift gate fails if the lock and the requirements disagree; it does not re-resolve, because a verdict that depends on what the index offers today is not a verdict about this tree |

That last row is the honest limit of this audit: **every workflow this audit
touched has not yet run on GitHub.** What was verified here is what could be
verified from this host — that the YAML parses, that every ref resolves
upstream, that the gate fires on every defect class it claims to catch, and
that the repository's own checks still pass. The first run on GitHub is
still a measurement this audit has not made.

### The repository checks, and one failure that is not this slice's

The audit line's own gate, the pin check, and the doc build all pass at
this commit. Three of the repository's own checks do **not** pass at this
commit, and the reason is a commit this audit did not author: `29b5f630`,
which added ClusterFuzzLite continuous fuzzing to the shared branch while
this slice was in flight.

| check | state | why |
|---|---|---|
| `tests/agent_text_rules.py` | red | `29b5f630`'s subject is `Add ClusterFuzzLite continuous fuzzing for run-contract parsers (60s code-change)`, which does not name the batch slice |
| `tests/agent_text_measurements.py` | red, three separate findings | `29b5f630` added two top-level directories (`.clusterfuzzlite/`, `fuzz/`) that the audit report's scope claim does not name; the report's suite count predates its test file; and the scope claim says 23 files under `components/` where the diff now touches **31**. The count moved from 23 to 29 on `a6e3f0f4` (which added `test_family_classification.py` and changed `test_pledge.py` and `tools/sandbox.py`), and from 29 to **31** on **this slice's** commit `9e07a15a`, which adds the lock and its input under `components/northstar-agent-runtime/` |
| `tests/test_duplicate_definitions.py` | red (2 cases) | `29b5f630` added `fuzz/fuzz_run_contract.py`, which is outside the scan's source directories, so a duplicate definition in it would be invisible |

The state before that commit is green: at `6a24ed2d` the text checks
report `OK` and the duplicate-definitions suite reports `18 passed`. This
slice's own commits add no new failure to any of the three — and the
scope-count drift is worth stating exactly, because it is the kind of
number a reader would otherwise attribute to the wrong commit. The count
under `components/` moved from 23 to 29 on `a6e3f0f4` and from 29 to 31 on
this slice's commit `9e07a15a`, which adds exactly two files there — the
lock and its input. **The failing SET is unchanged**: the same five cases
fail before this slice's commit and after it, which is the measurement
that matters, because a set diff finds what a count check cannot.

The two files this slice adds under `components/` are therefore a real
change to that other report's scope claim, and the claim's owner must
re-derive it. It is not fixed here: rewriting another window's report is
exactly the kind of shared-tree damage the batch rules forbid.

That is stated here rather than fixed here. It is another window's report
and another window's commits, and rewriting them is exactly the kind of
shared-tree damage the batch rules forbid. Whoever owns that commit has to
amend its subject, extend the scope claim, bring `fuzz/` inside the
duplicate-definition scan's source directories, and re-pin the scope
count; until then those checks are red for a reason that is recorded
rather than hidden.

The one thing this slice *did* do about that commit is CI-15: the pin gate
now covers its workflow, and its two ClusterFuzzLite actions were pinned.
A gate that only read the files its own author had edited would have
reported green over an unpinned action in the next workflow to land.
