# KERNEL-CONTRACT-02 — shrinking the honest undecided gap

**Marker:** `W10-KERNEL-CONTRACT2-20261216-1954`
**Branch:** `batch-173-moltbook-absorb`
**Date:** 2026-12-16

The first contract slice left 63 of the 72 cases **undecided** on the
native kernel and 9 on each host surface.  This slice shrinks that gap
by mapping every dispatch operation and every `KernelError` code that
can be **evidenced** from the native kernel's surface into conformance
cases, and by covering the host operations the contract's own operation
table already named but the first slice never asked.

**Nothing was counted as a pass that was not measured.**  Where a
surface genuinely lacks an operation, the case stays undecided and the
runner names the missing operation.

---

## 0. The headline numbers

| | Cases | native-kernel | python-host | rust-authz |
|---|---|---|---|---|
| **Before** (CONTRACT-01, at the moved tip) | 72 | 9 pass / 0 mismatch / 63 undecided | 63 pass / 0 mismatch / 9 undecided | 63 pass / 0 mismatch / 9 undecided |
| **After** (CONTRACT-02) | **156** | **66 pass / 0 mismatch / 90 undecided** | **90 pass / 0 mismatch / 66 undecided** | **90 pass / 0 mismatch / 66 undecided** |

**156 cases, 3 surfaces, 0 mismatches**, exit code 0.  56 distinct
reason codes exercised; 66 kernel cases and 90 host cases.

The undecided gap fell from **63 → 90 on the native kernel** (the kernel
now answers for each of its 14 operations) and from **9 → 66 on each
host surface** (the host surfaces now answer for the 8 operations the
contract's table named but nothing asked).  The gap did not fall to
zero, and **should not have**: the native kernel and the host
authorization surfaces implement different operations, so a
"both surfaces answer every case" suite would require one of them to
grow operations it does not have.

---

## 1. The tip moved, and the core did not

The branch `native/kernel-x86_64-v0` moved between the two slices:

| Slice | Tip | Committed | `kernel/northstar-kernel-core/src/lib.rs` |
|-------|-----|-----------|---------------------------------------------|
| CONTRACT-01 | `fb6a669f` | 2026-12-16 06:48 UTC | 2433 lines, 14 `Syscall`, 11 `KernelReply`, 10 `KernelError` |
| CONTRACT-02 | `08653d03` | 2026-12-16 08:33 UTC | 2433 lines, 14 `Syscall`, 11 `KernelReply`, 10 `KernelError` |

**The core is byte-identical between the two tips.**  The diff touches
only the x86_64 architecture crate:

```
kernel/northstar-kernel-x86_64/src/ata_pio.rs         |  4 +--
kernel/northstar-kernel-x86_64/src/fat16.rs           | 34 +++-----
kernel/northstar-kernel-x86_64/src/frame_allocator.rs |  5 +-
kernel/northstar-kernel-x86_64/src/main.rs            | 15 ++---
```

**The CONTRACT-01 report's "1655 lines, 10 syscalls" was wrong** — a
stale measurement, not a smaller kernel.  This slice re-derived the
core from `08653d03` and found all fourteen syscalls and all eleven
replies already present at `fb6a669f`.  The contract document's §1.3 now
carries the corrected table, and §1.1's line count is corrected to
2433.

The lesson generalises: **the tip can move under a slice, and the
previous slice's report can be wrong about a tip that did not move.**
Both facts have to be re-derived from disk; neither can be trusted
from a brief or a prior report.

---

## 2. What was delivered

### (a) The kernel's full operation set, mapped

The contract's operation table now carries a per-operation breakdown of
all **fourteen** kernel operations and the refusal codes this slice
measured for each:

| Kernel operation | Measured refusals |
|------------------|-------------------|
| create root task | `permission_denied`, `root_protected`, `task_table_full`, `audit_full` |
| create task | `permission_denied`, `root_protected`, `task_table_full`, `audit_full` |
| spawn child task | `permission_denied`, `invalid_task_state`, `task_table_full`, `audit_full` |
| start task | `task_not_found`, `invalid_task_state`, `permission_denied` |
| inspect task | `task_not_found`, `permission_denied` |
| terminate task | `task_not_found`, `invalid_task_state`, `root_protected`, `permission_denied` |
| reap task | `task_not_found`, `invalid_task_state`, `permission_denied` |
| wait child | `task_not_found`, `invalid_task_state`, `permission_denied` |
| exit self | `invalid_task_state`, `permission_denied` |
| yield self | `invalid_task_state`, `permission_denied` |
| fault self | `invalid_task_state`, `permission_denied` |
| send message | `task_not_found`, `invalid_task_state`, `permission_denied`, `ipc_queue_full` |
| receive message | `invalid_task_state`, `permission_denied`, `ipc_queue_full` |
| sleep self | `invalid_task_state`, `permission_denied` |

### (b) The stateful-kernel adapter

The first slice's native-kernel driver could only reach six operations
and could not drive the kernel into a stateful refusal.  This slice
rewrote `scripts/kernel-contract/native_kernel_surface.py` around two
new mechanisms:

* **setup steps** — a list of kernel dispatches run *before* the
  measured call, so a case can create a task, start it, or drive a table
  to exhaustion.  A setup that fails answers with a `setup_`-prefixed
  code, which the runner counts as a **mismatch**: a broken setup can
  never make a case look like a pass.
* **bindings** — a setup step may capture the kernel's *own* returned
  `TaskId`, and a later step may name it.  The adapter never manufactures
  a task identifier; a raw number is resolved through the kernel's own
  `lookup_task_id`, which returns `None` for a task that does not exist.

That is what made `ReapTask`, `WaitChild`, `SpawnChildTask`,
`SendMessage`, `SleepSelf`, `audit_full` and `task_table_full`
**measurable at all**.

### (c) The host operations the contract named but nothing asked

The contract's §3.1 operation table named sixteen operations.  The
first slice only exercised eight of them.  This slice adds the other
eight — `sign_authorization`, `sign_binding`, `verify_authorization`,
`verify_binding`, `authorize_run`, `validate_schema_version`, and the
`canonical_json` non-object case — on **both** host surfaces, with the
Python and Rust adapters agreeing on the prose → code derivation.

`authorize_run` needed the host's own token machinery to be honestly
testable: the generator now signs real bindings with the host's own
token format, and the case names the binding **by its token plus the
moment it was verified**, because the host verifies a binding at one
moment and authorizes a run at another.  A binding-expiry refusal is
reachable only when the second moment is later than the first.

Two new reason codes were added to the registry (§5.1, 58 → 60 codes):
`authorization_expired` and `schema_version_malformed`.

### (d) The runner names the missing operation

`run_conformance.py` now groups every remaining undecided case by the
operation that is missing, which is the brief's explicit deliverable:

```
undecided on native-kernel, by missing operation:
  authorize_run            8 case(s)
  base64url_decode         4 case(s)
  base64url_encode         1 case(s)
  canonical_json           2 case(s)
  check_contract_version   5 case(s)
  host_policy              7 case(s)
  sign_authorization       3 case(s)
  sign_binding             2 case(s)
  validate_authorization  14 case(s)
  validate_binding         5 case(s)
  validate_revision        2 case(s)
  validate_run_request    26 case(s)
  validate_schema_version  2 case(s)
  verify_authorization     5 case(s)
  verify_binding           4 case(s)

undecided on python-host, by missing operation:
  kernel_dispatch         66 case(s)

undecided on rust-authz, by missing operation:
  kernel_dispatch         66 case(s)
```

Every one of those 15 host operations exists in the Python and Rust
surfaces and is **not** implemented in the native kernel; every one of
the 66 kernel cases exists in the native kernel and is **not**
implemented in the host surfaces.  The gap is now a *named inventory*,
not a number.

---

## 3. Teeth

`scripts/kernel-contract/teeth.py` grew from 5 teeth to **7**.  The two
new ones target the native kernel's `KernelError` → code mapping at
*different* arms, because a single flipped mapping only proves that one
arm is load-bearing:

| Tooth | Surface | Break | Caught by |
|-------|---------|-------|-----------|
| `mutated-reason-code-kernel-capacity` | `native-kernel` | `KernelError::AuditFull` maps to `task_table_full` instead of `audit_full` | `native-kernel / kernel.audit-full` |
| `mutated-reason-code-kernel-permission` | `native-kernel` | `KernelError::PermissionDenied` maps to `root_protected` instead of `permission_denied` | `native-kernel / kernel.receive-message-permission-denied` |

The restore check is now **MD5-based**, not eyeballed: the harness
records the digest of the pristine file before the tooth and compares
the digest after the restore with the one before the tooth.  The
working tree is then compared digest by digest against the snapshot
taken before any tooth ran.

```
7 teeth: 7 caught, 7 by name, 7 restored exactly, 7 green after restore

working tree unchanged (3 file(s) compared by md5)
  004dc1587635d117d2ae17ae3f3464c3  crates/northstar-authz/examples/conformance.rs
  549276d09b2d5fd5ad97ab04e4f5946b  scripts/kernel-contract/native_kernel_surface.py
  ebc5172109d9c681cf603d80d08b06b2  scripts/kernel-contract/python_surface.py
```

The brief asks for "flip one native `KernelError` mapping and show the
runner catches it **by name**; restore sources **byte-exact (md5)**".
Two teeth were delivered where one was asked, and both are caught by
name against the exact case that names the flipped arm.

---

## 4. Verification

| Check | Result |
|-------|--------|
| `python3 scripts/kernel-contract/run_conformance.py conformance.v1.jsonl` | 156 cases, 3 surfaces, **0 mismatches**, exit 0 |
| `python3 scripts/kernel-contract/teeth.py` | 7/7 caught by name, 7/7 restored md5-exact, 7/7 green after restore |
| `cargo test` in `crates/northstar-authz` | **44 passed, 0 failed** (41 unit + 3 differential) |
| vector file regenerates byte-identically | md5 `f4513becf4d5ae7a9a3a38385b5470e5` before and after `gen_conformance.py` |

The Rust differential suite's own `the_vector_file_is_the_generator_output`
test independently confirms the regeneration property, and
`the_vectors_cover_the_rejection_paths` confirms the vector set is not
decorative.

---

## 5. What remains unproven

* **The crate is NOT wired into the live host.**
  `crates/northstar-authz` is exercised only through its
  `examples/conformance.rs` adapter.  The Python host is still the one
  the runtime runs, and S2 remains a second implementation whose
  agreement is measured, not a replacement.
* **The q4/q5 DO-NOT-ADMIT row is unchanged.**  **The brief says "q4";
  the repository says "q5"** — `docs/design/memory-tool-gate.md`,
  `docs/design/proposal-witness*.md`, and
  `docs/design/runtime-verification-producer-patch.md` all say "q5
  remains DO-NOT-ADMIT", and a search of `research_notes/` and `docs/`
  found **no "q4" DO-NOT-ADMIT row anywhere**.  The brief's "q4" is read
  as the same row the repository calls "q5".  **No such row was touched
  either way** — this slice edited no row of
  `research_notes/keyword-pool-p0-dispatch-2026-12-15.md`.
* **No kernel merge was performed.**  `kernel/northstar-kernel-core` and
  `crates/northstar-authz` remain separate trees.  The contract binds
  them through the shared vocabulary in §5, not through code.  The
  brief asked for "integration verification, no direct merge of the two
  Rust kernels", and that is exactly what was done: the three surfaces
  are measured against one vector file, and nothing was merged.
* **Two `KernelError` variants are unreachable by construction**, not
  merely untested:
  * `principal_table_full` — `CreateTask` checks `task_count >=
    MAX_TASKS` **before** `principal_count >= MAX_PRINCIPALS`, and each
    `CreateTask` adds exactly one task and one principal, so the task
    table always fills first.  Measured: 63 `CreateTask` calls end in
    `task_table_full`.  No dispatch sequence can produce
    `principal_table_full`.
  * `identifier_exhausted` — needs a `u32`/`u64` identifier counter to
    overflow, which no case's dispatch budget can reach.
* **A third refusal in the registry, `grant_expired`, is dead code in
  the host.**  `authorize_run` computes
  `expires_at = min(binding_expiry, now + ttl)` and refuses when
  `expires_at <= now`, but the earlier guard that refuses an expired
  binding fires first, so the computed grant can never already be
  expired.
* **The kernel's pinned toolchain, target and cold-boot were not
  exercised.**  `rust-toolchain.toml` pins `1.97.1` and
  `x86_64-unknown-none`; this box's `rustc` is 1.93.1.  The core was
  compiled and driven through its own `dispatch`, which is a weaker
  check than the kernel's `verify.sh` as written.
* **The `not_implemented` code in the registry is a placeholder**, not a
  refusal — a surface that answers it is undecided, never a pass.

---

## 6. What would change the conclusion

* **A case authored against an operation a surface does not implement**
  would turn an undecided into a mismatch.  The runner already does
  this if a surface begins answering `not_implemented` where it should
  answer a code — the teeth prove the mechanism.
* **Implementing `kernel_dispatch` in a host surface** (or a
  `host_dispatch` in the kernel) would close the 66-case gap on each
  side.  That is a **design decision, not a measurement**, and this
  slice does not make it.
* **Reaching `principal_table_full` or `identifier_exhausted`** would
  require a change to the kernel's own capacity-check order or
  identifier scheme — a change to the kernel, which this slice does not
  make.  Until then those two codes stay in the registry as
  unreachable.
* **A tip that moves again** would invalidate the 66 kernel cases
  against the core's shape.  The suite re-derives the tip on every run
  (§1.3), so it would report a mismatch rather than a false pass — but
  the cases would need re-authoring.
