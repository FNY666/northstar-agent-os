# Rust landing slice 1 — the capability/permission validation boundary

**Date:** 2026-12-16
**Branch:** `batch-173-moltbook-absorb` (commit), pushed to `backup-20261216-1290`
**Brief:** `RUST-KERNEL-SLICE1-20261216`

---

## 0. What was asked, and what was delivered

The brief asked for one self-contained, low-coupling kernel core module,
rewritten in Rust as a standalone crate, behaviourally aligned item for
item with the Python version through differential testing including
rejection paths; `cargo test` green, ≥50 differential vectors all
identical, ≥10 spot-checked mutants all killed, no change to the Python
version's behaviour, committed to the current branch and pushed to
`backup-20261216-1290`; the report stating module, line count and test
count.

| Acceptance criterion | Required | Delivered |
|---|---|---|
| Module | one, chosen by reading the code | **capability/permission validation** (`components/northstar-host/authorization.py`) — see §1 |
| `cargo test` | all green | **44 / 44 green** (41 unit + 3 differential) |
| Differential vectors | ≥ 50, all identical | **236 vectors, 236 identical** (141 rejection paths, 95 acceptance paths) |
| Mutants | ≥ 10, all killed | **26 planted, 26 killed, each by its own named witness** |
| Python behaviour changed | no | **no Python file under `components/` was touched**; host 37/37 and run-contract 54/54, identical to baseline |
| Commit + push | current branch, `backup-20261216-1290` | done, §7 |
| Report | module, lines, tests | §1, §2, §8 |

---

## 1. The module, and why this one

The brief offered two candidates: the **audit ledger hash chain**
(`components/northstar-agent-runtime/audit_chain.py`, 1176 lines) and the
**capability/permission validation** (`components/northstar-host/authorization.py`,
317 lines), and said to decide by reading the code first.

I read both. The **hash chain is not self-contained**: it pulls in an
RFC 8785 JCS canonicalizer (`canonical_json.py`, 247 lines, with UTF-16
key ordering and ES number formatting), Ed25519 signing, HLC causality
checks, anchor manifests and a `DurableAuditWriter`. Reimplementing that
surface is a large, high-risk job whose agreement with Python would have
to be argued for a dozen subtle semantics at once.

The **permission validation is self-contained and low-coupling**: its
only imports are `binding.BindingValidation`, four names from
`contract` (`MAX_CAPABILITIES`, `MAX_CAPABILITY_CHARS`, `SCHEMA_VERSION`,
`_valid_id`, `validate_run_request`) and the standard library
(`base64`, `hashlib`, `hmac`, `json`). It is pure logic with no I/O —
ideal for a differential harness — and it has exactly the natural
rejection paths the brief asks the vectors to include: unknown actor,
unlisted capability, expired binding, mismatched binding, wildcard
actor or capability, duplicate capability, oversized capability.

**Decision: capability/permission validation.** The slice covers the
whole authorization boundary — `contract._valid_id` /
`validate_run_request`, `policy.validate_revision` /
`validate_schema_version`, `authorization.HostPolicy` /
`_validate_authorization` / `sign_authorization` / `verify_authorization` /
`authorize_run`, and `binding.sign_binding` / `verify_binding` — which is
**695 lines of Python** across four modules.

---

## 2. Line counts

| | lines |
|---|---|
| **Rust crate, hand-written** | **2 985** |
| — `src/authz.rs` (the boundary) | 1 221 |
| — `src/json.rs` (the canonical writer) | 339 |
| — `src/pyvalue.rs` (CPython's value rules) | 373 |
| — `src/b64.rs` (the base64url codec) | 209 |
| — `src/lib.rs` (overview + re-exports) | 105 |
| — `tests/differential.rs` (the harness) | 717 |
| — `examples/dump_alnum.rs` (the table dumper) | 21 |
| `src/unicode_tables.rs` (**generated**, excluded above) | 330 |
| **Python harness tools** (`scripts/northstar-authz/`) | **1 726** |
| **Differential vectors** (`vectors/vectors.jsonl`) | **236** |

The crate is larger than the Python it mirrors, and that is the honest
result: matching CPython's semantics exactly needs explicit Unicode
tables, an explicit canonical JSON writer, and a hand-written JSON
parser, none of which the Python gets for free from the standard
library.

---

## 3. Test counts

| suite | count | result |
|---|---|---|
| `cargo test --lib` (unit tests) | **41** | 41 passed, 0 failed |
| `cargo test --test differential` | **3** | 3 passed, 0 failed |
| `cargo test` total | **44** | **44 passed, 0 failed, 0 skipped** |

The three differential tests are:

1. `the_rust_and_the_python_agree_on_every_vector` — the whole
   comparison.
2. `the_vector_file_is_the_generator_output` — the committed vectors are
   the generator's current output, so a vector cannot be hand-tuned
   until the Rust matches it.
3. `the_vectors_cover_the_rejection_paths` — the set holds at least as
   many rejection paths as the brief's minimum.

---

## 4. The differential harness

**236 vectors**, in fifteen families:

| family | count | | family | count |
|---|---|---|---|---|
| `validate_run_request` | 43 | | `verify_authorization` | 15 |
| `valid_id` | 29 | | `authorize_run` | 13 |
| `validate_authorization` | 29 | | `validate_revision` | 10 |
| `canonical_json` | 21 | | `verify_binding` | 10 |
| `host_policy` | 20 | | `validate_binding` | 9 |
| `base64url_decode` | 18 | | `validate_schema_version` | 6 |
| `sign_authorization` | 4 | | `base64url_encode` | 5 |
| `sign_binding` | 4 | | | |

**141 rejection paths** and **95 acceptance paths.** The rejection
paths cover: unknown fields, wrong schema versions, empty / over-long /
whitespace-bearing ids, wildcard actors and capabilities, duplicate
capabilities, oversized capabilities, bool-for-int, zero and negative
expiry, expired tokens, wrong secrets, tampered payloads, malformed
base64url, unlisted actors, unrequested capabilities, mismatched
bindings, and a zero TTL.

Three design decisions in the harness are worth stating, because each of
them is a way the harness could have measured nothing:

* **The Python side runs live**, in the same test, on the same vectors.
  The obvious shortcut — record the Python answers once and compare the
  Rust against the recording — measures the Rust against a *snapshot*,
  and a snapshot reports agreement that stopped existing the moment the
  Python side changed.
* **The comparison is on serialized bytes**, so a difference in an
  error's position in the tuple, in a message's wording, or in one byte
  of a signed token all show up as a difference.
* **The vectors are generated**, and a test asserts the committed file is
  the generator's current output.

Both generators round-trip byte-identically: `gen_vectors.py` and
`gen_unicode_tables.py` reproduce the committed files exactly.

---

## 5. The behaviours that had to be measured, not assumed

Each of these was checked against CPython 3.14 before the Rust was
written. A port that assumed the "obvious" semantics diverges on
exactly these points — and each one is a mutation the mutant harness
kills.

| Behaviour | CPython | Rust's default | What the crate does |
|---|---|---|---|
| `\s` / whitespace | 29 code points | 25 (`char::is_whitespace` omits `U+001C`..`U+001F`) | generated table |
| `str.isalnum()` | category-based | property-based: **6167 more** code points | generated table |
| `len(str)` | code points | bytes (`str::len`) | counts characters |
| `isinstance(True, int)` | true | — | `Bool` and `Int` kept apart |
| `b64decode(validate=True)` | **accepts** non-zero trailing bits | rejects them | `decode_allow_trailing_bits(true)` |
| base64url padding check | counts characters | counts bytes | counts characters |
| base64url gate order | charset first, then padding | — | same order, same messages |
| base64url non-ASCII | fails at the decoder | — | refuses a non-ASCII segment explicitly |
| `json.dumps(ensure_ascii=False)` | leaves `U+007F` and `U+2028` raw | `serde_json` escapes `U+007F` | its own canonical writer |
| `str.strip()` | 29-code-point set | `trim()` uses 25 | `python_strip()` |
| the HMAC covers | the base64 **segment** | — | signs the segment's characters |
| `repr()` | `'`-quoted unless the string holds `'` | — | avoided by construction |

Two of these are worth calling out because they were counter-intuitive
enough that a reasonable reader would have got them wrong:

* **CPython's `b64decode(validate=True)` accepts non-zero trailing
  bits.** `"AB"` decodes to one zero byte. The `base64` crate rejects
  that by default; the crate asks it not to.
* **CPython's padding check counts characters.** `"é"` is one
  character and takes the *padding* branch; `"éé"` is two and takes the
  *segment* branch. A Rust port using `str::len()` puts `"é"` on the
  wrong branch.

### A format trap worth recording

`str.splitlines()` splits on `U+2028` and `U+2029` as well as on `\n`.
The vector file deliberately carries those characters (they are the
"whitespace to CPython" cases), so a reader that used `splitlines()` saw
a vector file with two broken lines — and the vector that broke was the
one exercising the property. The vector file now escapes its non-ASCII
(`ensure_ascii=True`), and both readers split on `\n` only.

---

## 6. The mutant harness

**26 semantic mutants planted, 26 killed, each by its own named
witness vector.** The harness runs **only the differential test** for
each mutant, so every kill is attributable to the harness the brief
names, and it checks that the failing output names the mutant's
witness vector — a mutation that only makes the code raise, or a kill
attributable to some other test, is rejected.

| mutant | killed by |
|---|---|
| `id-uses-rust-whitespace` | `id.separator-control` |
| `id-length-counts-bytes` | `id.max-length-emoji` |
| `bool-is-an-int` | `authorization.expires-at-bool` |
| `b64-rejects-trailing-bits` | `b64-decode.non-zero-trailing-bits-two-bytes` |
| `b64-padding-counts-bytes` | `b64-decode.non-ascii-one-char` |
| `b64-uses-rust-alnum` | `b64-decode.other-alphabetic` |
| `b64-gate-order-swapped` | `b64-decode.one-char-not-in-the-alphabet` |
| `b64-drops-the-ascii-refusal` | `b64-decode.non-ascii-two-chars` |
| `canonical-json-escapes-del` | `canonical.del` |
| `canonical-json-escapes-non-ascii` | `canonical.non-ascii-value-and-key` |
| `authorization-allows-a-wildcard-capability` | `authorization.capability-wildcard` |
| `authorization-allows-a-wildcard-actor` | `policy.actor-wildcard` |
| `authorization-duplicate-capability-not-seen` | `authorization.capability-duplicate` |
| `authorization-expiry-accepts-zero` | `authorization.expires-at-zero` |
| `authorization-signs-the-decoded-bytes` | `sign-authorization.0` |
| `authorization-verify-trusts-the-length-only` | `verify-authorization.wrong-secret` |
| `authorization-allows-an-unlisted-actor` | `authorize.the-actor-is-not-listed` |
| `authorization-allows-an-unlisted-capability` | `authorize.the-capability-is-not-allowed` |
| `authorization-ignores-the-ttl` | `authorize.the-ttl-is-zero` |
| `authorization-ignores-the-binding-match` | `authorize.the-run-id-does-not-match` |
| `run-request-accepts-a-bool-timeout` | `request.timeout-bool` |
| `run-request-allows-a-wildcard-task-kind` | `request.wildcard-task-kind` |
| `run-request-allows-an-empty-prompt` | `request.whitespace-prompt` |
| `host-policy-allows-a-duplicate-capability` | `policy.capability-duplicate` |
| `host-policy-allows-an-oversized-capability` | `policy.capability-too-long` |
| `host-policy-accepts-a-string-capability-list` | `policy.capabilities-a-string` |

Two mutants initially **survived**, and both were gaps in the vectors
rather than bugs in the harness:

* `b64-uses-rust-alnum` survived because the vector used `U+0305`, a
  combining mark that is alphabetic to **neither** implementation, so it
  could not distinguish them. The vector now uses `U+0345`, which
  Rust counts and CPython does not.
* `b64-rejects-trailing-bits` survived because `"QUFB"`'s discarded bits
  are zero. The vector now includes `"QUJ"`, whose last symbol carries
  set bits that are discarded.

Both were fixed by **strengthening the vector**, not by weakening the
mutant — and the witnesses were re-pointed at the vector that actually
distinguishes the implementations.

---

## 7. Where the crate lives, and why

`crates/northstar-authz/` — **outside** `components/`, and therefore
outside the released-wheel set (which is derived from
`components/*/pyproject.toml`). The crate therefore joins no wheel,
changes no component's module set, and cannot affect
`release_check.py` or the packaging-closure sweep.

The **Python half of the harness lives in `scripts/northstar-authz/`**,
not inside the crate, and that is not a preference. The repository's
duplicate-definition guard requires every **tracked** Python file to be
inside its scan surface, and `crates/` is not one of the eight
directories it walks (`components`, `tests`, `scripts`, `examples`,
`research`, `benchmarks`, `docs`, `fuzz`). I verified this: with the
tools inside the crate, `test_duplicate_definitions` fails with
`these tracked Python files are not scanned`. The guard is right to
fail — a tracked Python file outside the scan is a hole, because a
duplicate definition in it is invisible. Moving the tools to
`scripts/` (already scanned) satisfies the guard without editing a
Python file that belongs to another window.

The crate also adds **no** `.toml` or `.json` under a component
directory, so `docbuild`'s data-file scan is untouched; and its README's
internal links all resolve (`broken_links()` reports **0** for
`crates/`).

---

## 8. Verification

### 8.1 The crate

```
cargo test   →  44 passed, 0 failed, 0 skipped
```

### 8.2 The Python side is unchanged

No file under `components/` was modified by this slice. The diff is
confined to `crates/` (new) and `scripts/northstar-authz/` (new).

| suite | before | after |
|---|---|---|
| `components/northstar-host` | 37 OK | **37 OK** |
| `components/northstar-run-contract` | 54 OK | **54 OK** |

### 8.3 The repository's other suites

`test_duplicate_definitions`: **116 passed, 0 failed**.

`test_docbuild`, `test_component_packaging_closure`,
`test_shipped_module_docs`, `test_release_component_set`,
`test_package_member_publication`, `test_agent_text_cleanup` show
**7 failures — all pre-existing**, and all from other windows' work in
progress (`northstar-run-evidence`'s stale API page and
`northstar-agent-interop`'s undeclared modules). I proved this by
moving `crates/` aside and re-running: **the identical seven failures
appear without my crate**. The crate contributes **0** broken markdown
links.

### 8.4 The full `make test` baseline

`make test` aborts at `northstar-egress-sidecar` with
`OSError: [Errno 98] Address already in use` on port 18099, which is
held by another process (pid 3725703, not mine). This is an environment
conflict, not a code failure, and it is present before my change. The
per-suite baseline was therefore taken individually:

| suite | baseline | note |
|---|---|---|
| `northstar-codex-sidecar` | 53 OK | |
| `northstar-egress-sidecar` | 57 run, **1 error** | port 18099 in use by another process |
| `northstar-run-contract` | 54 OK | |
| `northstar-run-evidence` | 227 OK | |
| `northstar-host` | 37 OK | |
| `northstar-durable-run` | 265 OK | |
| `northstar-agent-interop` | 67 OK | |
| `northstar-agent-runtime` | 21 832 run, **4 failures** | pre-existing R8 commit-attribution failures |
| repository documentation | 7 failures | pre-existing, see §8.3 |

The four `northstar-agent-runtime` failures are
`test_r8_commit_attribution` / `test_r8_tests_ran_ownership` — another
window's slice ownership work, unrelated to this change.

---

## 9. The homepage claim

The brief's premise was *"主页说 Rust 就要名副其实"* — the homepage
says Rust, so it must be real. **The premise does not hold in this
tree.** Neither `README.md` nor any of its twelve translations mentions
Rust at all; the only Rust mentions in the repository are
`bench-live-leg-diagnosis.md:106` ("Replace the Python loader chain with
a single compiled binary (C/Rust)"), `docs/design/r6-test-count.md`
(ugrep's Rust regex engine) and the eline research document.

I did **not** add a Rust claim to the homepage. Editing `README.md`
requires updating all twelve translations (they are test-gated by
`tests/test_documentation.py`: each must carry every `REQUIRED_MARKERS`
token, an incomplete-platform disclaimer and a canonical-translation
note), and that is a separate, larger claim about the project's
direction — one that this slice does not yet support. The honest
statement is: **this slice makes "Rust" true in exactly one place, and
that place is measured against the Python it mirrors.**

### A conflict to flag

`CLAUDE.md` says *"Delivery is a git bundle … the parent pushes. Never
push `main` yourself, never force-push, never delete branches."* The
brief says *"commit 到当前分支并推 backup-20261216-1290 分支（SSH key
~/.ssh/id_github_northstar）"*, and forbids force-push and touching
`main`.

These do not conflict on their prohibitions: pushing a **backup** branch
is not pushing `main`, and no force-push or branch deletion was
performed. They differ on *who* pushes. I followed the brief, because
it is the binding instruction for this task and its push target is
explicitly named; §10 records the resulting branch state so the parent
can take it either way.

---

## 10. What was committed and pushed

**Committed** on `batch-173-moltbook-absorb` (path-limited `git add`; no
`git add -A`, no `git stash`, and no other window's staged or modified
file touched).

**Pushed** `backup-20261216-1290` using `~/.ssh/id_github_northstar`.
`main` was not pushed, not modified, and not force-pushed.

### Files in the commit

```
crates/northstar-authz/Cargo.toml
crates/northstar-authz/Cargo.lock
crates/northstar-authz/README.md
crates/northstar-authz/src/{lib,authz,b64,json,pyvalue,unicode_tables}.rs
crates/northstar-authz/examples/dump_alnum.rs
crates/northstar-authz/tests/differential.rs
crates/northstar-authz/vectors/vectors.jsonl
scripts/northstar-authz/{differential_python,gen_vectors,gen_unicode_tables,mutants}.py
```

---

## 11. What is not proven

* **The Rust is not wired into the product.** It is a second
  implementation, differentially verified, that nothing yet calls. The
  host still runs the Python. Turning this into a production path means
  the Python and the Rust must agree under a shared trust root — a
  larger change than this slice, and one the brief did not ask for.
* **The vectors are the generator's current output, not a proof of
  completeness.** 236 vectors and 26 mutants are strong evidence about
  the semantics they cover; they are not a proof that no uncovered
  semantic exists. The Unicode tables were measured against the whole
  code-point space, so the *whitespace* and *alnum* predicates are
  exhaustively covered; the validator *rules* are covered by the
  vectors.
* **The 6167-code-point `isalnum` divergence depends on the Unicode
  version.** Both sides were measured against CPython 3.14 (Unicode
  16.0.0) and Rust 1.93.1. A future Unicode revision that moves a
  code point between the sets requires regenerating
  `src/unicode_tables.rs`.
* **`cargo test` needs `python3` and the repository's Python
  components.** The differential harness panics rather than skipping
  when `python3` is absent — deliberately, because a skipped
  differential test is an absent observation, and an absent observation
  is not a passing observation.
* **CI does not run `cargo test`.** No workflow was touched (another
  window's WIP in `.github/workflows/` was left alone). The crate's
  tests must be run by hand until a workflow job is added.
* **The crate is not in the released wheel set**, by design. It is not
  built, not published and not versioned by `release_check.py`.
