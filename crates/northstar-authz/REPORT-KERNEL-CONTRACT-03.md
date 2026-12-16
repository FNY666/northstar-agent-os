# KERNEL-CONTRACT-03 — the three remainders, and one of them was wrong

**Marker:** `W10-KERNEL-CONTRACT3-20261217-0034`
**Branch:** `batch-173-moltbook-absorb`
**Date:** 2026-12-16

This slice closes the three remainders the CONTRACT-02 report named in
its own "What remains unproven" section, at the library/offline level
only:

* **(a)** `identifier_exhausted` — reached **by name**, or proved
  unreachable.
* **(b)** `grant_expired` — a fixture reaching it by name, or its
  removal/guarding, with the choice justified from the code.
* **(c)** a **host-adapter seam** proving accepted payloads carrying
  `contract_version` flow through the host reply surface end to end on
  **both** authorization surfaces, with unknown/absent version refused
  **by name at that seam**.

**One of the three was reported wrongly by the previous slice.**  The
CONTRACT-02 report called `grant_expired` "dead code in the host".  It
was not dead code — it was a **live divergence between the two host
surfaces**, and in a debug build of the Rust mirror it **panicked**.
That finding is corrected below, and the correction is the most
consequential thing in this slice.

---

## 0. The headline numbers

| | Cases | native-kernel | python-host | rust-authz |
|---|---|---|---|---|
| **Before** (CONTRACT-02) | 156 | 66 pass / 0 mismatch / 90 undecided | 90 pass / 0 mismatch / 66 undecided | 90 pass / 0 mismatch / 66 undecided |
| **After** (CONTRACT-03) | **167** | **69 pass / 0 mismatch / 98 undecided** | **98 pass / 0 mismatch / 69 undecided** | **98 pass / 0 mismatch / 69 undecided** |

**167 cases, 3 surfaces, 0 mismatches**, exit code 0.

The undecided count did not fall, and **should not have**: the eleven
new cases are the three seeded `identifier_exhausted` cases (native
kernel only) and the seven seam cases plus one TTL-overflow regression
case (host surfaces only).  Each new case is decided by exactly the
surface that owns the operation, and stays undecided on the others.
What changed is that **every code the contract's registry names is now
either exercised by a case or recorded as unreachable by construction** —
no registry row is dead prose.

---

## 1. What was delivered

### (a) `identifier_exhausted` — reached **by name**

First the reachability question, answered from the code rather than
assumed.  `identifier_exhausted` is produced at exactly three sites in
the kernel core, each an increment of a counter:

| Site | Counter | Bound |
|------|---------|-------|
| `CreateRootTask` | `next_task_id` | `MAX_TASKS = 64` tasks exist |
| `CreateTask` | `next_principal_id`, `next_task_id` | `MAX_PRINCIPALS = 64`, `MAX_TASKS = 64` |
| `SpawnChildTask` | `next_task_id` | `MAX_TASKS = 64` |
| `SendMessage` | `next_ipc_sequence` | `MAX_IPC_MESSAGES_PER_TASK = 8` × 64 tasks |

Each counter is gated by a `checked_add` on a `u32`/`u64` against a
**fixed-capacity table**, so in production the counters reach ≈65 and
≈512 respectively — never `u32::MAX`.  **In production the code is
unreachable.**  That is a real finding and it stands.

But "unreachable in production" is not the same as "dead".  The
contract's registry names the code, and a registry row that no case can
ever reach is exactly the kind of prose the contract exists to
eliminate.  So the code was reached — **through the kernel's own
`checked_add`**, in a **test-only construction**.

#### The seeded construction (§8.4 of the contract)

The kernel's counters are private fields and `TaskId`/`PrincipalId`
have private tuple fields, so an external caller cannot manufacture a
near-overflow state.  The adapter therefore injects a **test-only**
constructor into its **scratch copy** of the kernel core's source:

```rust
pub fn boot_with_identifiers(
    next_task_id: u32,
    next_principal_id: u32,
    next_ipc_sequence: u64,
) -> Self { ... }
```

Three properties matter and are all enforced by the code:

* **No production limit changed.**  `MAX_TASKS`, `MAX_PRINCIPALS`,
  `MAX_AUDIT_RECORDS` and `MAX_IPC_MESSAGES_PER_TASK` are untouched.
* **The kernel branch is never modified.**  The branch's source is
  read-only *input* to the adapter; the injection happens in the
  adapter's own scratch copy.  `git status` on the kernel tree is
  clean, and the injected constructor exists in exactly one place — a
  temporary file the adapter writes and then deletes.
* **A typo cannot silently seed nothing.**  A case names the counter by
  the kernel's **own field name**; the driver refuses an unknown name
  with a hard error, so a mistyped case would fail loudly rather than
  report the wrong refusal.

Three cases, one per counter, each producing the **kernel's own**
refusal out of `checked_add(...).ok_or(KernelError::IdentifierExhausted)`:

| Case | Counter seeded | Reached by |
|------|-----------------|------------|
| `kernel.identifier-exhausted-task-id` | `next_task_id = u32::MAX` | `CreateTask` |
| `kernel.identifier-exhausted-principal-id` | `next_principal_id = u32::MAX` | `CreateTask` |
| `kernel.identifier-exhausted-ipc-sequence` | `next_ipc_sequence = u64::MAX` | `SendMessage` between two running siblings |

The third one is not trivial to reach: the kernel refuses a message
from the root, requires the sender to be `Running`, requires the target
to be a **sibling** (same `parent_task`/`run_id`/`session_id`), and
refuses to send to the root.  The case creates two siblings under the
root with the same job/run/session triple, starts one so it is
`Running`, and sends from that one to the other.

**The refusal is the kernel's, not the harness's.**  A dedicated tooth
(`mutated-reason-code-kernel-identifier`) flips the kernel's
`IdentifierExhausted` arm to a different code and the runner catches it
**by name** against `kernel.identifier-exhausted-task-id` — so the case
is load-bearing, not vacuous.

### (b) `grant_expired` — the previous slice's finding was wrong

The CONTRACT-02 report wrote:

> "A third refusal in the registry, `grant_expired`, is dead code in the
> host.  `authorize_run` computes `expires_at = min(binding_expiry,
> now + ttl)` and refuses when `expires_at <= now`, but the earlier
> guard that refuses an expired binding fires first, so the computed
> grant can never already be expired."

**The reasoning about Python is correct; the conclusion about the code
was not.**  On the Python side the guard really is unreachable: Python
integers are unbounded, so `now + grant_ttl_seconds` cannot wrap, and
`binding_expires_at > now` is guaranteed by the earlier guard, so the
minimum is `> now`.

**The Rust mirror computed the same minimum with a WRAPPING `i64`
add**, and that made the guard reachable — and wrong:

* **Release build:** `now + grant_ttl_seconds` wraps to a negative
  expiry; the mirror answered `grant_expired` where the Python host
  **accepted**.  The two surfaces **diverged**.
* **Debug build:** the same add **panicked** — `attempt to add with
  overflow` at `crates/northstar-authz/src/authz.rs:752` and `:765`.
  The process died before it could answer at all.

So `grant_expired` was not dead code.  It was a **live divergence plus
a panic**, and the contract had been reporting a clean agreement
between the two host surfaces on the strength of a code path neither
surface could reach in the Python case and that *panicked* in the Rust
one.

#### The fix, and why removal came with it

Both hosts now compute the TTL horizon with a **saturating** add, and
the unreachable guard is **removed from both**:

* Python (`components/northstar-host/authorization.py`): unbounded
  integers already never wrap, so the guard was provably dead and is
  gone.  The comment records the proof.
* Rust (`crates/northstar-authz/src/authz.rs`): `now.saturating_add(
  grant_ttl_seconds)`.  The saturation is what makes the two surfaces
  agree — Python's unbounded sum and Rust's saturated sum have the same
  minimum against a `binding_expires_at` that is already `> now`.

The brief asked for a choice between "a fixture that reaches it by
name" and "remove/guard it", justified from the code.  **The code
justifies removal**, and the justification is not "it is dead": it is
"the guard cannot fire on either surface *after* the surfaces are made
to agree".  Removing the code without fixing the arithmetic would have
removed a divergence *symptom* and left the divergence — the Python
host would have accepted a run whose Rust mirror computed a different
expiry, and the two surfaces would still disagree, just silently.  **The
removal came with a fix, not instead of one.**

`grant_expired` is therefore **removed from the contract's registry**:
60 → **59 codes**.  A registry row that no surface can produce and no
case can name is prose, and the contract's rule is that prose a machine
can settle becomes a check.

The **regression case** that pins the new agreement:

`operation.authorize-run-ttl-overflow-is-capped-by-the-binding` — a
binding expiring at `9e18`, `now = 8e18`, `grant_ttl_seconds = 9e18`.
The Python host accepts (unbounded sum, minimum is the binding's
expiry).  The Rust mirror accepts (saturated sum, same minimum).  The
case fails if either surface wraps.

### (c) The seam — `host_admission`, on both host surfaces

Every other operation in the suite calls **one** of the host's
functions.  The seam calls the host's **chain**, end to end, with a
payload that carries a `contract_version`:

```
run request -> binding token -> verified binding -> authorized grant
             -> verified grant -> the reply surface
```

The contract's version rule is applied **at the seam, first**, because
a payload claiming a contract version this surface does not implement
must be refused **before any of its fields are read**.

Both host surfaces implement the seam, and they end at **their own**
reply surface:

* **`python-host`** ends at the host's own
  `host_audit.authorization_to_audit`, which turns the verified grant
  into a canonical `audit.ndjson/1` record.  This is the host's real
  reply surface, exercised offline end to end.
* **`rust-authz`** ends at the crate's reply boundary, the **verified
  grant** — which is exactly what the Python side's reply surface is
  built from.  The crate has **no** audit surface (`grep -c audit
  crates/northstar-authz/src/authz.rs` → 0); claiming it does would be
  a claim about a module that does not exist.

Six seam cases, green on both surfaces:

| Case | Expectation |
|------|-------------|
| `seam.host-admission.accepts-a-supported-version` | accept |
| `seam.host-admission-refuses-an-unknown-version` | `contract_version_unsupported` |
| `seam.host-admission-refuses-an-absent-version` | `contract_version_missing` |
| `seam.host-admission-refuses-a-malformed-version` | `contract_version_malformed` |
| `seam.host-admission-refuses-an-empty-version` | `contract_version_missing` |
| `seam.host-admission-refuses-a-binding-without-json-payload` | `json_invalid` |
| `seam.host-admission-refuses-a-binding-with-invalid-claims` | `schema_version_mismatch`, `id_invalid` ×2, `expires_at_not_integer` |

The last row is worth its own note: the seam calls the binding
**validator**, whose prose names each field, so the answer is a
four-code list, not the single `binding_claims_invalid` that
`authorize_run` would have produced.  **Both surfaces produced the
identical list.**  The case was originally authored expecting the
single code; measurement corrected the expectation, not the surfaces.

#### The seam is a seam, not a wiring

* `crates/northstar-authz` is **still not** the implementation the
  runtime runs.  The Python host is.
* Nothing is connected to the live host.
* No real external effect is enabled.  Every input is an offline
  fixture with a checked-in secret that grants nothing.
* The **q5 DO-NOT-ADMIT row is unchanged.**  (The brief says "q5" here,
  and the repository says "q5" — the CONTRACT-02 brief said "q4" and
  that was a mismatch.  This slice edited no row of
  `research_notes/keyword-pool-p0-dispatch-2026-12-15.md` either way.)

---

## 2. The runner's build profile was hiding a real defect

This slice found a **measurement** defect that had been masking a
**product** defect, and it is the most transferable finding here.

The Rust conformance surface was built in **debug** mode.  A debug
build has Rust's arithmetic overflow checks on, so the wrapping `i64`
add in the TTL computation **panicked** the surface process.  The
runner sees a dead process and reports a **surface failure**, not a
**named mismatch** — so the defect could not be caught by name, and a
tooth built to catch it was un-catchable.

The runner and the teeth harness now build the Rust surface with
`--release`, which is also the configuration that ships.  After the
change, the `grant-ttl-overflow-wraps` tooth is caught **by name**
against the exact case it targets, and reports the code the mutant
actually produces (`unmapped:authorization grant would be expired`).

**A debug build converts a wrong-answer bug into a process death, and
a runner that reports process death cannot name the bug.**  Any
conformance suite that exercises arithmetic must be built the way the
artefact is built.

---

## 3. Teeth

`scripts/kernel-contract/teeth.py` grew from 7 teeth to **12**.  The
five new ones target exactly the three mechanisms this slice claims to
have delivered:

| Tooth | Surface | Break | Caught by |
|-------|---------|-------|-----------|
| `mutated-reason-code-kernel-identifier` | `native-kernel` | `KernelError::IdentifierExhausted` maps to `task_table_full` | `native-kernel / kernel.identifier-exhausted-task-id` |
| `seam-accepted-unknown-version` | `python-host` | the seam's unknown-version refusal is switched off (`if False and version_codes:`) | `python-host / seam.host-admission-refuses-an-unknown-version` |
| `seam-mutated-reason-code` | `python-host` | the seam's `json_invalid` registration is renamed `token_malformed` | `python-host / seam.host-admission-refuses-a-binding-without-json-payload` |
| `seam-accepted-unknown-version-rust` | `rust-authz` | the Rust seam's unknown-version refusal is switched off (`if false && !version_codes.is_empty()`) | `rust-authz / seam.host-admission-refuses-an-unknown-version` |
| `grant-ttl-overflow-wraps` | `rust-authz` | `now.saturating_add(grant_ttl_seconds)` → `now + grant_ttl_seconds` | `rust-authz / operation.authorize-run-ttl-overflow-is-capped-by-the-binding` |

The brief asked for "mutate one reason code and accept one unknown
version at the seam".  **Both are delivered, and both are delivered
twice** — once per host surface, because a seam that only the Python
side implements would leave the Rust side's seam unmeasured.

The restore check is **MD5-based**: the harness records the digest of
the pristine file before the tooth and compares it with the digest
after the restore, then compares the working tree digest-by-digest
against the snapshot taken before any tooth ran.

```
12 teeth: 12 caught, 12 by name, 12 restored exactly, 12 green after restore
```

---

## 4. Verification

| Check | Result |
|-------|--------|
| `python3 scripts/kernel-contract/run_conformance.py scripts/kernel-contract/conformance.v1.jsonl` | **167 cases, 3 surfaces, 0 mismatches**, exit 0 |
| `python3 scripts/kernel-contract/teeth.py` | **12/12 caught by name, 12/12 restored md5-exact, 12/12 green after restore** |
| `cargo test --release` in `crates/northstar-authz` | **44 passed, 0 failed** (41 unit + 3 differential) |
| `python3 -m pytest components/northstar-host/tests/` | **37 passed** |
| `python3 -m pytest components/northstar-agent-interop/tests/` | **292 passed, 111 subtests** |
| `python3 -m pytest components/northstar-durable-run/tests/` | **265 passed, 300 subtests** |
| `python3 -m pytest components/northstar-run-contract/tests/` (from the component root) | **54 passed, 17 subtests** |
| `python3 -m pytest tests/test_duplicate_definitions.py` | **116 passed, 150 subtests** (identical to the CONTRACT-02 baseline) |

### The drift failures that are NOT mine

`tests/test_agent_text_measurements.py` reports **8 failures** in this
working tree.  They are **pre-existing**, and the proof is a
base-versus-tip diff in two fresh clones of the same bundle:

| Tree | Result |
|------|--------|
| base `c32fc4c8` (before this slice) | 8 failed, 94 passed, 42 subtests |
| tip `219c5b20` (this slice) | 8 failed, 94 passed, 42 subtests |

The **failure sets are identical** — same eight test names, same
sub-failures.  My commits add **zero** new failures.

The cause is visible in the tree, and it is not mine: four **untracked**
files under `tests/` (`finding_evidence_grading.py`,
`test_finding_evidence_grading.py`, `test_agent_text_enumeration.py`,
`test_agent_text_report_pins.py`) are another window's in-flight work.
The scan is a **filesystem** walk, not a `git ls-files` walk, so those
untracked files are counted, and the pinned scope claims in
`docs/design/agent-text-audit.md` (66 files, 55 files in `tests/`) are
now stale by two and by two.  **This slice did not touch any file
under `tests/`** and did not touch `docs/design/agent-text-audit.md`;
the stale pins belong to the window whose untracked files moved the
counts.
| vector file regenerates identically | 167 cases, same order, same content (`eeb0eeb7ae202c74ed0a90a24d726ff9`) |

The Rust differential suite's own
`the_vector_file_is_the_generator_output` test independently confirms
the regeneration property, and `the_rust_and_the_python_agree_on_every_vector`
confirms the two host surfaces still agree on **every** vector — which
is the property the `grant_expired` fix restored.

### Verified in a fresh clone, not in the working tree

`b173-kernel-contract-03.bundle` was verified (`git bundle verify`: the
bundle records a complete history) and cloned to `/tmp`, and the suite
was run **in the clone**:

```
surface native-kernel  69 pass, 0 mismatch, 98 undecided
surface python-host    98 pass, 0 mismatch, 69 undecided
surface rust-authz     98 pass, 0 mismatch, 69 undecided
167 case(s), 3 surface(s), 0 mismatch(es)
```

**One measurement detail worth recording.**  A single-branch clone does
not carry the kernel branch, so on the first run in the clone the
native-kernel surface answered **0 pass / 167 undecided** — honest, and
measuring nothing.  The adapter's documented fallback
(`NORTHSTAR_REPO_ROOT`) then found the kernel branch in the original
tree's object store, and the surface answered all 69 of its cases.  The
fallback **reads** the kernel branch; it never writes to it.

That is worth stating because the failure mode is quiet: a suite that
measures nothing looks exactly like a suite that passes, unless the
runner reports the undecided count — which it does, and which is why
the count is published in every table above.

---

## 5. What remains unproven

* **The crate is NOT wired into the live host.**  `crates/northstar-authz`
  is exercised only through its `examples/conformance.rs` adapter.  The
  Python host is still the one the runtime runs, and S2 remains a second
  implementation whose agreement is **measured**, not a replacement.
  The seam in (c) is a **seam**, by construction.
* **The kernel's pinned toolchain, target and cold-boot were not
  exercised.**  `rust-toolchain.toml` pins `1.97.1` and
  `x86_64-unknown-none`; this box's `rustc` is 1.93.1.  The core was
  compiled and driven through its own `dispatch`, which is a weaker
  check than the kernel's `verify.sh` as written.  **No QEMU cold-boot
  was run.**
* **`principal_table_full` remains unreachable by construction, and
  this slice did not refute that finding.**  `CreateTask` checks
  `task_count >= MAX_TASKS` **before** `principal_count >=
  MAX_PRINCIPALS`, and each `CreateTask` adds exactly one task and one
  principal, so the task table always fills first.  Measured: 63
  `CreateTask` calls end in `task_table_full`.  The CONTRACT-02
  finding **stands**.
* **`identifier_exhausted` is unreachable in production**, and that
  finding also stands.  It is reachable only through the harness's
  seeded construction (§8.4), which changes **no production limit** and
  **never modifies the kernel branch**.
* **The Hex DIVA OPEN row is still W10's and was untouched this
  slice.**
* **The q5 DO-NOT-ADMIT row is unchanged.**
* **No kernel merge was performed.**  `kernel/northstar-kernel-core`
  and `crates/northstar-authz` remain separate trees; the contract
  binds them through the shared vocabulary in §5, not through code.
* **`not_implemented` in the registry is a placeholder**, not a
  refusal — a surface that answers it is undecided, never a pass.
* **The undecided gap did not close and was not meant to.**  69 cases
  are undecided on the native kernel because they are host operations
  the kernel does not have; 69 are undecided on each host surface
  because they are kernel dispatches the host does not have.  The
  runner now names every one of them by its missing operation.

---

## 6. What would change the conclusion

* **If the kernel's source were removed from the object store**, the
  contract would drop to two surfaces and the 69 kernel cases would
  become undecided everywhere.  The suite re-derives the tip on every
  run (§1.3), so it would report a mismatch rather than a false pass —
  but the cases would need re-authoring.
* **If the seeded constructor were moved into the kernel branch**, the
  `identifier_exhausted` cases would no longer be "test-only" and the
  claim in (a) would have to be rewritten.  That is a change to the
  kernel, which this slice does not make.
* **If the Rust surface were rebuilt in debug mode**, the
  `grant-ttl-overflow-wraps` tooth would stop being catchable by name
  and the TTL-overflow regression case would stop being meaningful.  The
  `--release` build is load-bearing, not a convenience.
* **If `principal_table_full` were refuted** — by a dispatch sequence
  that fills the principal table first — the CONTRACT-02 finding would
  fall and the code would need a case of its own.  No such sequence was
  found, and the check order in the code says none exists.
* **If a tip moves again**, the 69 kernel cases against the core's
  shape would need re-authoring.
* **If the host's `handoff.py` guard were found to share the Rust
  wrapping bug**, the fix would need repeating there.  It does not
  share it: `handoff.py` takes the minimum over **four** terms
  including a caller-supplied `deadline_at` that can be in the past,
  so its guard **is** genuinely reachable, and it uses unbounded Python
  integers.  That module was read and **not touched** — it is outside
  this slice's scope, and changing it would be a change to another
  window's surface.
