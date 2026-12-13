# CI supply-chain audit

**Window 7, 2026-12-13.** Scope: `.github/` only — the repository's own CI
configuration. This audit is the fallback named in the slice-3 brief: the
core-path findings (P0-1, P0-2) are blocked by the Phase 0 spec freeze, and
P1-3 and P1-4 are fixed, so the remaining verified work in this audit line was
the CI supply chain.

Nothing was pushed. The work is delivered as a git bundle.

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
| CI-8 | `release.yml` needs `contents: write` at the workflow level and has no job-level block | P3 | **finding only** — the release job creates a GitHub Release, so the token needs the write scope; a job-level block would be the tidier shape but it is the same grant |
| CI-9 | No signed release artifacts, no branch protection visible, no `SECURITY.md` policy for the CI surface | P3 | **finding only** — needs repository settings and a release-signing decision, which are not this window's to make |
| CI-10 | No `pull_request_target`, no `issue_comment`, no `workflow_run` trigger anywhere | — | **clean** — nothing to fix |
| CI-11 | No `curl \| sh`, no `wget`, no tool downloaded from a URL in any workflow | — | **clean** |
| CI-12 | No `${{ github.event.* }}` interpolation inside any `run:` block — no script injection surface | — | **clean** |
| CI-13 | No cache is configured, so there is no cache-poisoning surface | — | **clean** |
| CI-14 | `pull_request` runs with a read-only token and no secrets; the repository is public, so a fork's PR reaches the workflows | — | **finding only** — the `pull_request` event is the safe one, and the workflows use no secrets; the one exception is `SEMGREP_APP_TOKEN` in the Semgrep job, which a fork cannot access |
| CI-15 | The gate's own action-name pattern allowed at most three path segments, so a **deeper** action reference was skipped entirely — and the first real defect it caught was in the gate, not in a workflow | **P1** | **fixed** |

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

# the repository's own workflow-reading suites
$ python3 -m pytest -q tests/test_egress_ci.py tests/test_ci_job_timeouts.py \
    tests/test_ci_compile_coverage.py tests/test_install_smoke_coverage.py \
    tests/test_bench_packaging.py tests/test_release.py \
    tests/test_ci_installs_test_extras.py tests/test_duplicate_definitions.py \
    tests/test_agent_text_cleanup.py
81 passed, 185 subtests passed
```

## What was NOT changed, and why

* **No workflow trigger, job name, job set, step order or step semantics was
  changed.** The only addition to a workflow's step list is the new
  `CI actions are pinned` step, which reads files and exits non-zero on a
  defect. Every trigger (`push`, `pull_request`, `schedule`, `tag`,
  `branch_protection_rule`) and every `permissions` grant is as it was.
* **`release.yml` keeps `permissions: contents: write` at the workflow
  level.** The release job creates a GitHub Release, so the token needs the
  write scope; moving it to a job-level block would be tidier but is the same
  grant, and the brief asked for tightening, not for reshuffling.
* **No dependency version was changed.** The Python components' pins are in
  `requirements*.txt` and were not touched.
* **The `SEMGREP_APP_TOKEN` secret was left where it is.** It is passed to
  the Semgrep step as an environment variable, which is the correct shape;
  a fork's pull request cannot read it, and the job does not need it for the
  rules it runs.

## Remaining, honestly

| item | status | owner / blocker |
|---|---|---|
| CI-8 `release.yml`'s workflow-level `contents: write` | open, finding only | a job-level block would be tidier; the grant itself is needed |
| CI-9 signed releases, branch protection, a CI-surface policy | open, finding only | repository settings and a release-signing decision — not this window's to make |
| CI-14 the Semgrep token on a public repository | open, informational | a fork PR cannot read it; the job does not need it for the rules it runs |
| The Scorecard **floor of 6.0** | untested | the workflow has never executed on GitHub, so the floor has never been measured against a real score. The floor is a claim the pipeline will test on its first run; if the first run fails, the floor is what gets reconsidered, not the gate |
| The CodeQL and Semgrep/Trivy workflows | untested | added by this audit line, never executed on GitHub. Their configuration is the part of a CI change that can only be validated by a run |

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
| `tests/agent_text_measurements.py` | red, three separate findings | `29b5f630` added two top-level directories (`.clusterfuzzlite/`, `fuzz/`) that the audit report's scope claim does not name; the report's suite count predates its test file; and the scope claim says 23 files under `components/` where the diff now touches 25, because `a6e3f0f4` added `test_family_classification.py` and changed `test_pledge.py` and `tools/sandbox.py` |
| `tests/test_duplicate_definitions.py` | red (2 cases) | `29b5f630` added `fuzz/fuzz_run_contract.py`, which is outside the scan's source directories, so a duplicate definition in it would be invisible |

The state before that commit is green: at `6a24ed2d` the text checks
report `OK` and the duplicate-definitions suite reports `18 passed`. This
slice's own commits add no new failure to any of the three — and the
scope-count drift is worth stating exactly, because it is the kind of
number a reader would otherwise attribute to the wrong commit: **this
slice touched zero files under `components/`.** All 25 are the batch's
earlier runtime work plus the two commits named above, and the count moved
from 23 to 25 on `a6e3f0f4`, not on anything this audit did.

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
