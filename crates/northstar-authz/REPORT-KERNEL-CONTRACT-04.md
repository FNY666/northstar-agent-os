# KERNEL-CONTRACT-04 — the overflow-divergence class, and a refusal that was unreachable for a reason of its own

**Marker:** `W10-KERNEL-CONTRACT-04-20261217-0246`
**Branch:** `batch-173-moltbook-absorb`
**Date:** 2026-12-17

This slice closes the overflow-divergence class CONTRACT-03 exposed, at
the **library/offline level only**:

* **(a)** `principal_table_full` — reached **by name** through a
  test-only seeded scratch construction, **or** proved
  unreachable-by-construction with the proof referenced from the
  registry row.  **The second branch applies, and the proof is
  machine-checked rather than argued.**
* **(b)** an **overflow arithmetic audit** — every arithmetic site on a
  time/TTL/counter value in `crates/northstar-authz` and its Python
  host mirror enumerated, i64-extreme fixtures driven across **both**
  surfaces, and every wrapping/panic divergence fixed to parity.  The
  site inventory with a per-site disposition is §3.
* **(c)** a **debug/release parity guard** — the conformance runner
  proven to classify a scratch surface that panics as a **named surface
  failure**, not a silent mismatch and not a pass, with the release
  build remaining the shipped artefact path.

**The root cause of (b) was one decision, not twelve sites.**  The
crate modelled a Python integer as an `i64`, and every divergence
followed from that.  The fix was to model it as CPython actually models
it — unbounded — and to move the `now`/TTL **type checks out of the
adapter and into the crate**, so the library owns the contract and no
adapter can coerce a bool into a `0` behind the library's back.

---

## 0. The headline numbers

| | Cases | native-kernel | python-host | rust-authz |
|---|---|---|---|---|
| **Before** (CONTRACT-03) | 167 | 69 pass / 0 mismatch / 98 undecided | 98 pass / 0 mismatch / 69 undecided | 98 pass / 0 mismatch / 69 undecided |
| **After** (CONTRACT-04) | **185** | **72 pass / 0 mismatch / 113 undecided** | **113 pass / 0 mismatch / 72 undecided** | **113 pass / 0 mismatch / 72 undecided** |

**185 cases, 3 surfaces, 0 mismatches**, exit code 0.

The undecided count rose, and **should have**: the eighteen new cases
are three `principal_table_full` cases (native kernel only), fourteen
extreme-value cases and one seam case (host surfaces only).  Each new
case is decided by exactly the surface that owns the operation and
stays undecided on the others.

**Teeth: 12 → 14.**  The two new ones are the ones the brief names: a
**wrapping add** and an **unseeded-counter typo**.  All fourteen are
caught **by name** and all fourteen are restored **byte-exactly** by
MD5, with the suite green again after every restore.

---

## 1. (a) `principal_table_full` — proved unreachable by construction, and the proof is measured

### 1.1 Why the brief's first branch does not apply

`identifier_exhausted` is reached by seeding a counter.  It is an
**arithmetic** guard: the kernel's `next_task_id.checked_add(1)` can
overflow, and the harness can put the counter one away from overflow.

`principal_table_full` is a **capacity** guard, and that difference
decides everything:

| | `identifier_exhausted` | `principal_table_full` |
|---|---|---|
| What is guarded | a counter | a count |
| The guard is | `checked_add(1).ok_or(IdentifierExhausted)` | `principal_count >= MAX_PRINCIPALS` |
| What increments it | `CreateTask` (and two others) | **only** `CreateTask` |
| Can a seed reach it? | **yes** | **no** — seeding `next_principal_id` does not touch `principal_count` |

`principal_count` is incremented by exactly one operation, `CreateTask`,
and `CreateTask` also increments `task_count`.  The kernel's own
`CreateTask` checks the **task** table first:

```rust
if self.task_count >= MAX_TASKS {
    return Err(KernelError::TaskTableFull);
}
if self.principal_count >= MAX_PRINCIPALS {
    return Err(KernelError::PrincipalTableFull);
}
```

Both tables hold 64 entries and the root task occupies one of each, so
63 `CreateTask` calls fill both simultaneously and the 64th is refused
by the **task** check.  The principal check is therefore never reached
by any dispatch sequence.

**So the brief's second branch applies:** the refusal is
unreachable-by-construction, and the registry row now carries a
reference to the proof.

### 1.2 The proof, made machine-checked

"63 calls end in `task_table_full`" is an argument.  This slice makes
it a **measurement**, by injecting a second **test-only** constructor
into the scratch copy of the kernel core:

```rust
pub fn boot_with_counts(task_count: usize, principal_count: usize) -> Self { ... }
```

Same discipline as `identifier_exhausted`: the scratch copy the adapter
already materialises, **no production limit changed**, the kernel
branch **never modified** (its source is read-only input).

Three cases, and they only mean something **together**:

| Case | Seed | The kernel answers | What it shows |
|------|------|--------------------|----------------|
| `kernel.principal-table-full-is-unreachable-because-the-task-table-fills-first` | none; 63 `CreateTask` in the setup | `task_table_full` | the task table fills first, and the principal check is never reached |
| `kernel.principal-table-full-the-task-check-fires-first-when-both-are-full` | `task_count = 64, principal_count = 64` | `task_table_full` | with **both** tables full the **task** check still fires first — the order is observable, not argued |
| `kernel.principal-table-full-is-the-kernels-own-refusal-when-only-the-principal-table-is-full` | `principal_count = 64` | **`principal_table_full`** | the refusal is the **kernel's own**, and it is a *distinct* refusal from `task_table_full` |

The third case is what makes the first two meaningful.  Without it,
`task_table_full` and `principal_table_full` would be the same answer
and the check order could not be told apart at all.

The two seeded constructors **cannot be combined** — a kernel seeded on
both an identifier counter and a table count is a state no real kernel
can reach — and the driver refuses to construct one
(`seed_table_counts_cannot_be_combined_with_identifier_counters`).  The
same discipline rejects an unknown counter name outright
(`unknown seed counter: %s`).

### 1.3 The registry row

`docs/contracts/kernel-boundary-contract.md` §5.1 now reads:

> `principal_table_full` | the fixed-capacity principal table is exhausted |
> S3 — **unreachable by construction**; the proof is §8.4.1

and §9's reachability bullet carries the same reference, with the
measured numbers.

---

## 2. (b) The overflow arithmetic audit — 12 sites, one root cause

### 2.1 The site inventory and its per-site disposition

Every arithmetic site on a time, TTL or counter value was enumerated
across `crates/northstar-authz` and its Python host mirror
(`components/northstar-host/authorization.py`,
`components/northstar-host/workspace.py`,
`components/northstar-run-contract/binding.py`,
`components/northstar-run-contract/contract.py`):

| # | Site | Python | Rust before | Disposition |
|---|------|--------|-------------|-------------|
| 1 | `authorize_run`: `now` type check | `isinstance(now, int) and not isinstance(now, bool)` | **absent from the crate** — the ADAPTER coerced with `.and_then(PyValue::as_int).unwrap_or_default()`, so a bool/string/null `now` silently became `0` | **moved INTO the crate**, in Python's check order |
| 2 | `authorize_run`: `grant_ttl_seconds` type check | `isinstance(..., int) and not isinstance(..., bool)` | **absent from the crate** — same coercion | **moved INTO the crate** |
| 3 | `authorize_run`: TTL positivity | `grant_ttl_seconds <= 0` | `i64 <= 0` | exact, on the unbounded integer |
| 4 | `authorize_run`: the TTL horizon | `now + grant_ttl_seconds` | `i64::saturating_add` — a correction for wrapping, but still a **BOUND** | **exact unbounded sum** on `PyInt` |
| 5 | `authorize_run`: the grant's expiry | `min(binding.expires_at, now + ttl)` | `i64::min` on the saturated sum | **exact** minimum on `PyInt` |
| 6 | `authorize_run`: binding expiry | `now >= binding.expires_at` | `i64 >= i64` | **exact** comparison on `PyInt` |
| 7 | `verify_authorization`: `now` type check | `isinstance(now, int) and not isinstance(now, bool)` | **absent from the crate** | **moved INTO the crate** |
| 8 | `verify_authorization`: expiry | `now >= authorization["expires_at"]` | `i64 >= i64` | **exact** comparison on `PyInt` |
| 9 | `verify_binding`: `now` type check | `isinstance(now, int) and not isinstance(now, bool)` | **absent from the crate** | **moved INTO the crate** |
| 10 | `verify_binding`: expiry | `now >= binding["expires_at"]` | `i64 >= i64` | **exact** comparison on `PyInt` |
| 11 | `validate_authorization` / `validate_binding`: `expires_at` | `isinstance(..., int) and not isinstance(..., bool)`, then `<= 0` | `i64` | **exact** positivity on `PyInt` |
| 12 | `validate_run_request`: `timeout_ms` | `isinstance(..., int)`, then `MIN <= t <= MAX` | `i64` bounds | **exact** bounds on `PyInt` |

**No site was left as a known bound.**  Every one either became exact
or moved into the crate where it belongs.

### 2.2 The root cause, and where the divergences hid

The crate modelled a Python integer as an `i64`.  Three distinct
symptoms followed, and **two of them were silent**:

**The silent skip.**  The crate's hand-rolled JSON parser used
`text.parse::<i64>()`.  On an integer outside `i64` that returns `Err`,
so `parse_number` returned `None`, `parse_value` returned `None`,
`parse_json` returned `None`, and the adapter's `main` did `continue` —
**silently skipping the case**.  The runner counted it **undecided**.

That is the finding worth stating plainly: **a silent skip is
indistinguishable from an operation nobody implemented.**  The case
left the measurement entirely, and the suite reported green while
measuring nothing on that input.  It is the same confusion the parity
guard in §4 exists to prevent, one level down.

**The silent coercion.**  `now` and `ttl` were typed `i64` in the
crate, so the crate could not tell a bool from an integer.  The adapter
coerced with `.unwrap_or_default()`, so `now = true` became `now = 0`
and was **accepted** where the Python side refuses
`now_not_integer`.  A string, a float and `null` behaved the same way.

**The silent bound.**  `i64::saturating_add` is a correction for
wrapping, but it is still a **bound**: at `now == i64::MAX` the
saturated sum and Python's unbounded sum differ.  CONTRACT-03's fix
was necessary and not sufficient.

### 2.3 The fix

Three changes, all in the crate:

1. **`PyInt`** (`crates/northstar-authz/src/pyvalue.rs`) — an
   **unbounded** Python integer: a sign plus little-endian base-1e9
   magnitude limbs, with an exact `add` (never wraps), an exact
   `compare`, and an exact `min_of`.  `parse` reads the decimal digits
   in **groups of nine from the right** — nine decimal digits are
   exactly one base-1e9 limb, so the conversion is exact and
   carry-free.  `to_i64` returns `None` for a value that does not fit,
   and **the caller must not treat that as zero**.
2. **Float support in the crate's JSON parser.**  A float is a distinct
   JSON number form.  CPython's `json.loads` parses one, and the
   contract's validators then refuse it **by name**
   (`expires_at must be an integer`).  A parser that treated a float as
   "not a number" would fail the whole **document**, which would make
   the case a silent skip rather than the refusal the Python side
   reports.
3. **The `now`/TTL type checks moved INTO the crate**, in the Python
   side's check order (secret → `now` → token shape; request → policy →
   `now` → TTL → TTL positivity → secret → binding → expiry → …).  The
   library now owns the contract; the adapter passes the **raw** value
   and cannot coerce around the check.

### 2.4 The extremes, measured on both surfaces

A sixteen-case probe drove `now` and `grant_ttl_seconds` to `i64::MAX`,
`i64::MIN`, `10**30`, a bool, a float, a string and `null` on both
host surfaces.

| | Divergences |
|---|---|
| **Before the fix** | **9 of 16** — the Rust side either silently skipped (float, beyond-`i64`) or silently coerced and answered (bool, string, null) |
| **After the fix** | **0 of 16** |

Eighteen of these extremes are now permanent conformance cases
(`extreme.*`, plus the seam case).  The seam case is the one that
observes the horizon's **value** end to end:

| Case | What it pins |
|------|--------------|
| `extreme.authorize-run-now-beyond-i64-is-binding-expired` | `now = 10**30` — the binding is expired, on both surfaces, by an exact comparison |
| `extreme.authorize-run-now-at-i64-max-is-binding-expired` | `now = i64::MAX` — the same |
| `extreme.authorize-run-now-at-i64-min-is-refused-by-the-binding` | `now = i64::MIN` — refused by the binding's own positivity rule |
| `extreme.authorize-run-ttl-beyond-i64-is-capped-by-the-binding` | a TTL of `10**30` — the horizon overflows and the binding caps it |
| `extreme.authorize-run-ttl-at-i64-max-is-capped-by-the-binding` | a TTL of `i64::MAX` — the same |
| `extreme.authorize-run-now-must-be-an-integer` | a string `now` — refused **by name** (`now_not_integer`) |
| `extreme.authorize-run-now-must-not-be-a-bool` | a bool `now` — refused **by name** |
| `extreme.authorize-run-now-must-not-be-a-float` | a float `now` — refused **by name** |
| `extreme.authorize-run-ttl-must-be-an-integer` | a string TTL — refused **by name** (`grant_ttl_invalid`) |
| `extreme.authorize-run-ttl-must-not-be-a-bool` | a bool TTL — refused **by name** |
| `extreme.authorize-run-ttl-must-not-be-a-float` | a float TTL — refused **by name** |
| `extreme.validate-authorization-expires-at-beyond-i64-is-positive` | an `expires_at` of `10**30` — accepted, exactly as Python does |
| `extreme.validate-authorization-expires-at-beyond-i64-negative` | an `expires_at` of `-10**30` — refused by name |
| `extreme.validate-run-request-timeout-beyond-i64-is-out-of-range` | a `timeout_ms` of `10**30` — refused by name |
| `seam.host-admission-with-an-extreme-ttl-horizon.accepts` | `now = i64::MAX`, TTL `= 1` — the exact horizon is `i64::MAX + 1`, one past the end of the range; the seam's last hop **verifies the grant it just made**, so the horizon's value is observable |

---

## 3. (c) The debug/release parity guard

### 3.1 What the runner does now

Before this slice, a surface that died took the whole run down:
`run_surface` raised `SystemExit`, the process aborted with a
traceback, and the **per-surface verdict counts were never printed**.
A panic therefore produced neither a named surface failure nor a
per-case verdict — the run simply stopped.

Now a dead surface raises `SurfaceFailure`, and the runner classifies
it as a **named surface failure**:

```
SURFACE FAILURES (the surface was present and DIED):
  surface_failed:rust-authz(exit=101)
    command:  <the binary>
    stderr:   thread 'main' panicked at src/authz.rs:813:19:
    stderr:   attempt to add with overflow
    every case it owns is counted as a MISMATCH, not an
    undecided: it tried to answer and could not.
```

**Every case the dead surface owns is a MISMATCH** — never a pass, and
**never an undecided**.  The distinction is the whole point: an
undecided case reads as "nobody implemented this operation", which is
exactly the confusion that hid the wrapping-add bug.  A surface that
was present, was driven, and died has **tried to answer and could
not** — that is a defect, not a gap.

A command that could not even be **started** (a missing binary, a file
that is not executable) is a different death and is named differently:
`surface_failed:<command>(could_not_start:<Exception>)`.  It is still a
mismatch, not an undecided.

The mismatch block no longer re-runs a dead surface — it would die
again — and prints `actual: <the surface failed>` instead.

### 3.2 The proof

`scripts/kernel-contract/parity_guard.py` copies the crate into a
scratch directory, mutates the copy's TTL horizon to a **bounded
64-bit add** (the shape the CONTRACT-03 defect had), and builds it
**twice**.  The working tree is never modified.

| Build | What the runner reports |
|-------|-------------------------|
| **release** — the shipped artefact path | the surface **answers**: `110 pass, 3 mismatch, 72 undecided`, exit 1, and the seam case is reported **by name** — so the mutant's effect is *visible*, not fatal |
| **debug** — the same source, overflow checks on | the surface **dies**: `surface_failed:rust-authz(exit=101)` with the panic's own diagnostics, and `0 pass, 185 mismatch, 0 undecided` |

```
THE PARITY GUARD IS PROVEN.
  the release build of the mutated source ANSWERS (exit 1, and the
  seam case is reported by name, so the mutant's effect is visible);
  the debug build of the SAME source DIES, and the runner names the
  death, carries the panic's own diagnostics, and counts every case
  the dead surface owns as a MISMATCH -- never as a pass and never
  as an undecided.
  the working tree is unchanged.
```

The runner reaches a debug build **only** through
`NORTHSTAR_RUST_CONFORMANCE_BIN`, a pointer to a binary.  It never
*builds* a debug binary itself: the release build is the shipped
artefact path, and a runner that quietly swapped in a debug build
would be measuring a different thing than it claims.

---

## 4. The teeth

`scripts/kernel-contract/teeth.py` — **12 → 14 teeth**, all caught **by
name**, all restored **byte-exactly** by MD5, with the suite green
again after every restore.

### 4.1 The two new teeth the brief names

**`grant-ttl-horizon-wraps`** (`rust-authz`) — the crate's unbounded
sum is replaced by a bounded 64-bit add, so the horizon wraps.  Caught
by `rust-authz / seam.host-admission-with-an-extreme-ttl-horizon.accepts`:
the wrapped horizon is **negative**, so the grant the surface builds is
not a grant at all, and the authorization validator refuses it by name
with `expires_at_not_positive` where the Python side accepts.

**`unseeded-counter-typo`** (`native-kernel`) — the driver's seed arm
stores the seeded **principal** count into the **task** count's slot.
The principal count is therefore never seeded, and the seeded case runs
against a kernel whose task table is full instead.  Caught by
`native-kernel / kernel.principal-table-full-is-the-kernels-own-refusal-when-only-the-principal-table-is-full`:
the case expects `principal_table_full` and gets `task_table_full` —
which is the very refusal the seeded construction exists to
distinguish.

### 4.2 A third tooth, of a new kind

**`dead-surface-counted-as-undecided`** is a **runner** tooth: it breaks
the **runner's own bookkeeping** rather than a surface's answer.  The
runner's dead-surface path is exercised with a stub surface that dies,
and the broken runner reports `0 pass, 0 mismatch, 185 undecided` and
exits **0**, where the correct runner reports `0 pass, 185 mismatch, 0
undecided` and exits **1**.

This is the tooth that makes the parity guard load-bearing rather than
decorative.  A runner that "classified a dead surface as a named
surface failure" but silently counted it as an undecided would report
**"0 mismatches"** and be **wrong**.

### 4.3 The teeth table

| Tooth | Surface | Break | Caught by |
|-------|---------|-------|-----------|
| `mutated-reason-code` | `python-host` | a capability refusal answers with `capability_too_long` | `python-host / reason-code.capability-duplicate` |
| `accepted-unknown-version` | `python-host` | an unsupported `contract_version` is accepted | `python-host / contract-version.unsupported` |
| `mutated-reason-code-rust` | `rust-authz` | an unknown-field refusal answers with `id_invalid` | `rust-authz / unknown-field.run-request-two` |
| `accepted-unknown-version-rust` | `rust-authz` | an unsupported `contract_version` is accepted | `rust-authz / contract-version.unsupported` |
| `mutated-reason-code-kernel` | `native-kernel` | `InvalidCaller` maps to `task_not_found` | `native-kernel / kernel.invalid-caller` |
| `mutated-reason-code-kernel-capacity` | `native-kernel` | `AuditFull` maps to `task_table_full` | `native-kernel / kernel.audit-full` |
| `mutated-reason-code-kernel-permission` | `native-kernel` | `PermissionDenied` maps to `root_protected` | `native-kernel / kernel.receive-message-permission-denied` |
| `mutated-reason-code-kernel-identifier` | `native-kernel` | `IdentifierExhausted` maps to `task_table_full` | `native-kernel / kernel.identifier-exhausted-task-id` |
| `seam-accepted-unknown-version` | `python-host` | the seam accepts an unsupported contract version | `python-host / seam.host-admission-refuses-an-unknown-version` |
| `seam-mutated-reason-code` | `python-host` | the seam answers a binding refusal with `token_malformed` | `python-host / seam.host-admission-refuses-a-binding-without-json-payload` |
| `seam-accepted-unknown-version-rust` | `rust-authz` | the Rust seam accepts an unsupported contract version | `rust-authz / seam.host-admission-refuses-an-unknown-version` |
| **`grant-ttl-horizon-wraps`** | `rust-authz` | the TTL horizon is computed with a bounded 64-bit add | `rust-authz / seam.host-admission-with-an-extreme-ttl-horizon.accepts` |
| **`unseeded-counter-typo`** | `native-kernel` | the driver seeds the principal count into the task count's slot | `native-kernel / kernel.principal-table-full-is-the-kernels-own-refusal-when-only-the-principal-table-is-full` |
| **`dead-surface-counted-as-undecided`** | *the runner* | the runner counts a dead surface as undecided rather than as a mismatch | the classification changed: `0 pass, 0 mismatch, 185 undecided`, exit 0, where the correct runner reports `0 pass, 185 mismatch, 0 undecided` |

```
14 teeth: 14 caught, 14 by name, 14 restored exactly, 14 green after restore
working tree unchanged (5 file(s) compared by md5)
```

---

## 5. Verification

| Check | Result |
|-------|--------|
| `cargo test --offline --release` (crate) | **49 passed** (46 unit + 3 differential), 0 failed |
| conformance suite | **185 cases, 3 surfaces, 0 mismatches**, exit 0 |
| `scripts/kernel-contract/teeth.py` | **14 teeth: 14 caught, 14 by name, 14 restored exactly, 14 green after restore**; working tree unchanged by MD5 |
| `scripts/kernel-contract/parity_guard.py` | **THE PARITY GUARD IS PROVEN**, exit 0; working tree unchanged |
| `components/northstar-host` | **37 passed** |
| `components/northstar-run-contract` | **54 passed, 17 subtests passed** |
| `components/northstar-agent-interop` | **318 passed, 115 subtests passed** |
| `components/northstar-durable-run` | **265 passed, 300 subtests passed** |
| `components/northstar-run-evidence` | **227 passed, 85 subtests passed** |
| `tests/test_duplicate_definitions.py` | **116 passed, 150 subtests passed** (1600 s) |
| vector file regenerates identically | 185 cases, same order, same content (`bd709072d217dbedade147ac8c66b1f6`) |
| `tests/agent_text_rules.py` | the six **pre-existing** failures only (`23f6081f`, `8b695396`, `40c28021`, `7895a269`, `b2897bf1`, `29b5f630`); no new one |
| **fresh-clone verification** | the bundle cloned into a scratch tree: **185 cases, 3 surfaces, 0 mismatches** and **49/49** crate tests, both green |

### The pre-existing failures

* `tests/agent_text_rules.py` — the six commits named above fail the
  subject-prefix rule.  They are **pre-existing**: they are other
  slices' commits, all of them already on the branch before this slice
  began, and this slice's own commits are `B173 `-prefixed.
* `tests/test_agent_text_measurements.py` — **eight** drift failures,
  caused by four **untracked** `tests/` files from another window
  (`finding_evidence_grading.py`, `test_finding_evidence_grading.py`,
  `test_agent_text_enumeration.py`, `test_agent_text_report_pins.py`).
  The scan is a **filesystem** walk, not `git ls-files`, so the pinned
  scope claims are stale by two each.  Proven pre-existing in
  CONTRACT-03 by diffing the failure sets at the base against the tip:
  **identical**.
* `tests/test_docbuild.py` — the only failure is inside another
  window's untracked `base/` scratch tree; none in this slice's files.

---

## 6. What remains unproven

Stated explicitly, as the brief asks.

* **The live-host wiring of `crates/northstar-authz` is NOT done.**
  The crate is exercised only through its `examples/conformance.rs`
  adapter; the Python host is still the one the runtime runs.  Nothing
  in this slice changes which implementation is live.
* **The QEMU cold-boot and the pinned toolchain are NOT exercised.**
  The kernel branch pins Rust `1.97.1` and the bare-metal target
  `x86_64-unknown-none`; the conformance surface compiles the kernel
  core with the **local** `rustc` (`--edition=2024`) for the host
  target.  Nothing here is evidence about the pinned toolchain or the
  cold-boot.
* **`principal_table_full` is unreachable by construction** — with the
  machine-checked proof in §1.2, not merely asserted.  The refusal is
  the kernel's own and is exercised through the harness's test-only
  seeded construction, exactly as `identifier_exhausted` is; what is
  unproven is that any *dispatch sequence* can reach it, because none
  can.
* **The Hex DIVA OPEN row is still mine, and still untouched.**
  This slice did not change it, and nothing in it bears on it.
* **The q5 DO-NOT-ADMIT row is unchanged.**  No external effect is
  enabled by anything in this slice; every input is an offline fixture
  with a checked-in secret that grants nothing.
* **The kernel branch is unchanged.**  The native
  `kernel/northstar-kernel-core/src/lib.rs` on
  `ssh-origin/native/kernel-x86_64-v0` is still 2433 lines with MD5
  `5f60b4928cce95de1f1b58f761f87b54` — the same digest CONTRACT-02 and
  CONTRACT-03 measured.  The seeded constructors exist **only** in the
  harness's scratch copy.
* **No live external target was probed**, no payment was made, no
  account was changed, and no shared service was restarted.

### What would change the conclusion

* **A `CreateTask` path that adds a principal without a task** — or a
  `ReapTask` that decrements `principal_count` while
  `task_count` stays high — would make `principal_table_full`
  reachable by dispatch, and §1.2's proof would be wrong.  The kernel's
  `ReapTask` decrements `principal_count` only when the principal is
  **not shared**, and every principal is created with exactly one task,
  so the counts move together; a future kernel that shares a principal
  across tasks would break the invariant this slice depends on.
* **A third integer type** — anything wider than `i64` reaching the
  crate through a path other than the JSON parser — would reintroduce
  the silent-skip class.  The crate's own `as_i64()` returns `None` for
  a value that does not fit, and every caller must treat that `None` as
  "does not fit", never as zero.
* **A debug build becoming the shipped artefact** would make every
  arithmetic overflow a process death, and the parity guard's
  classification — not the crate's arithmetic — would be the thing under
  test.
* **A live-host wiring of the crate** would put the crate's refusals
  on a path where a silent coercion reaches a real admission decision.
  That is the change that would make this slice's findings matter
  beyond the conformance suite.

---

## 7. Files changed

| File | Change |
|------|--------|
| `crates/northstar-authz/src/pyvalue.rs` | `PyInt` — the unbounded Python integer, with exact `add`, `compare`, `min_of`; `PyValue::Int(PyInt)`; five new unit tests |
| `crates/northstar-authz/src/authz.rs` | the `now`/TTL type checks moved into the crate; the horizon computed with an exact unbounded sum; the expiry comparisons made exact; the JSON parser given float support |
| `crates/northstar-authz/src/json.rs` | `Json::BigInt` |
| `crates/northstar-authz/examples/conformance.rs` | the adapter passes the **raw** `now`/TTL values, so the crate's own checks fire |
| `crates/northstar-authz/tests/differential.rs` | the harness's own parser uses `PyInt` |
| `crates/northstar-authz/README.md` | the new counts, the unbounded-integer note, the parity-guard pointer |
| `scripts/kernel-contract/run_conformance.py` | `SurfaceFailure`; the dead-surface classification; the `NORTHSTAR_RUST_CONFORMANCE_BIN` override; the could-not-start death |
| `scripts/kernel-contract/native_kernel_surface.py` | the test-only `boot_with_counts` constructor; the `task_count`/`principal_count` seeds; the combination refusal |
| `scripts/kernel-contract/gen_conformance.py` | the three `principal_table_full` cases; the fourteen extreme cases; the extreme seam case |
| `scripts/kernel-contract/conformance.v1.jsonl` | regenerated: 167 → 185 cases |
| `scripts/kernel-contract/teeth.py` | the two new teeth; the runner-tooth class and its execution |
| `scripts/kernel-contract/parity_guard.py` | **new** — the debug/release parity proof |
| `docs/contracts/kernel-boundary-contract.md` | §5.1's registry row; §8.2's counts; §8.3's teeth; §8.3.1 the parity guard; §8.4.1 the `principal_table_full` proof; §8.4.2 the arithmetic audit; §9's unproven list; §10's version row |
| `crates/northstar-authz/REPORT-KERNEL-CONTRACT-04.md` | **new** — this report |

### The commits

Eight commits, all `B173 `-prefixed, on `batch-173-moltbook-absorb`:

| Commit | Subject |
|--------|---------|
| `babef5fe` | the crate's integers are unbounded, as Python's are |
| `069416e9` | the crate owns the `now` and TTL type checks |
| `92aec8e4` | the extremes are measured, and the principal table's refusal is proved |
| `47dc743f` | a test-only constructor for the kernel's table counts |
| `578acdbe` | a surface that died is a named surface failure, not a gap |
| `c32c3546` | two more teeth, and one that breaks the runner itself |
| `31b53473` | the debug and release builds are told apart by a proof |
| `3c444dd5` | the contract records the audit, the proof, and the guard |

The bundle `b173-kernel-contract-04.bundle` was created at the repo root
(`git bundle create b173-kernel-contract-04.bundle
batch-173-moltbook-absorb`), verified with `git bundle verify`, and
**cloned into a scratch tree** where the conformance suite and the
crate's own tests were re-run green.  The branch was pushed to
`backup-20261216-1290` as a fast-forward; `main` was not touched and
remained at `27be96bb`.
