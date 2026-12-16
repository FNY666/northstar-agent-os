# KERNEL-CONTRACT-01 — the kernel boundary contract

**Marker:** `W10-KERNEL-CONTRACT-01-20261216-1544`
**Branch:** `batch-173-moltbook-absorb`
**Date:** 2026-12-16

The advisor's ruling of 2026-12-16: the two Rust kernels are **not** merged
directly; first a unified contract plus a differential.  This slice
delivers that contract, the machine-readable conformance vectors, and a
runner that lets a future third surface be measured without merging code.

---

## 0. The headline finding

**The native x86_64 Rust kernel is NOT absent.**  The brief said to
contract only the two surfaces that could be evidenced "if the native
kernel's surface is present on disk; if absent, state so".  It **is**
present — as the remote branch `native/kernel-x86_64-v0` in this
repository's own object store, alongside 25 `northstar/kernel-*` branches
and `feat/deterministic-sandbox-kernel-prototype`.

So this slice contracts **three** surfaces, not two, and the third one is
measured rather than assumed.

Evidence that it is real:

* `kernel/northstar-kernel-core/src/lib.rs` — 1655 lines, `#![no_std]`,
  `#![deny(unsafe_code)]`.  A fixed-capacity principal/task/audit table, a
  `Capabilities` bitmask with a **private** tuple field, a `TaskId` with a
  **private** field, and the boundary
  `Kernel::dispatch(SyscallContext, Syscall) -> Result<KernelReply, KernelError>`.
* `kernel/northstar-kernel-x86_64/` — the architecture crate: `boot.S`,
  `boot_sector.S`, an ELF64 loader, page tables, a frame allocator, FAT16,
  ATA PIO, a keyboard driver, `main.rs`, QEMU cold-boot scripts.
* `kernel/northstar-kernel-core/verify.sh` — compiles the core with plain
  `rustc`, proves an external **safe** caller cannot forge a
  `SyscallContext`, and runs the in-crate unit tests.

Measured here, with the local toolchain (`rustc 1.93.1`):

```
rustc --edition=2024 --crate-type lib  kernel/northstar-kernel-core/src/lib.rs   -> exit 0
rustc --edition=2024 --test           kernel/northstar-kernel-core/src/lib.rs
  -> 16 passed; 0 failed
```

The kernel's own `rust-toolchain.toml` pins `1.97.1` and the
`x86_64-unknown-none` target.  That pinned toolchain, the QEMU cold-boot
and the kernel's `verify.sh` as-written were **not** exercised — the
brief's constraints forbid live external probing, and this box's `rustc`
is 1.93.1.

---

## 1. What was delivered

### (a) The contract document

`docs/contracts/kernel-boundary-contract.md` — 543 lines.

It names:

* **every boundary operation** (§3.1): 14 operations on the two
  authorization surfaces and one on the kernel, with input shape, output
  shape and refusal codes each;
* the **stable rejection reason codes** (§5.1): a 56-code registry, plus
  the kernel's ten `KernelError` codes mapped in §5.2;
* the **version field** (§2): `contract_version`, its accepted value, and
  the four distinct refusals for missing / empty / malformed / unsupported;
* the **unknown-version behaviour** (§6.1): refuse by name, never accept,
  never default, never coerce;
* the **unknown-field behaviour** (§6.2): refuse by name, list the
  offending field names, sorted;
* the **ordering rule** (§7): which of several codes is *first*, fixed so
  two surfaces agree on the code they raise.

### (b) The machine-readable conformance vectors

`scripts/kernel-contract/conformance.v1.jsonl` — **72 cases**, generated
by `scripts/kernel-contract/gen_conformance.py`, which reproduces the file
byte for byte.

| Kind | Cases |
|------|-------|
| `contract_version` | 5 (missing, empty, malformed, unsupported, supported) |
| `schema_version` | 4 (unknown, missing, correct, authorization-unknown) |
| `unknown_field` | 4 (one field, two fields, authorization, binding) |
| `malformed_shape` | 12 (4 shapes × 3 document kinds) |
| `reason_code` | 40 (one per registry code the surfaces can reach) |
| `operation` | 5 (acceptances) |
| `actor_derivation` | 2 |

63 cases target the host domain; 9 target the kernel.

### (c) The conformance runner

`scripts/kernel-contract/run_conformance.py` — 291 lines.

It runs **every** known surface over **every** case.  A surface that does
not implement an operation answers `not_implemented`, which is counted as
**undecided**, never as a pass.  The runner exits non-zero only on a
mismatch; undecided cases do not change the exit code.

The three surface adapters:

| Surface | Adapter | Lines |
|---------|---------|-------|
| `python-host` | `scripts/kernel-contract/python_surface.py` | 293 |
| `rust-authz` | `crates/northstar-authz/examples/conformance.rs` | 358 |
| `native-kernel` | `scripts/kernel-contract/native_kernel_surface.py` | 341 |

The native-kernel adapter materialises the kernel core's source from the
git object store, compiles it with `rustc`, and drives the kernel's own
`dispatch`.  It never modifies the kernel branch.

---

## 2. The measured result

```
$ python3 scripts/kernel-contract/run_conformance.py \
      scripts/kernel-contract/conformance.v1.jsonl

surface native-kernel  9 pass, 0 mismatch, 63 undecided
surface python-host    63 pass, 0 mismatch, 9 undecided
surface rust-authz     63 pass, 0 mismatch, 9 undecided

72 case(s), 3 surface(s), 0 mismatch(es)
```

The undecided counts are the point, not an embarrassment: the kernel
answers 9 of 72 because it implements one operation; the two
authorization surfaces answer 63 of 72 because they implement 63
operations and know nothing of the kernel's.

---

## 3. The teeth

`scripts/kernel-contract/teeth.py` — 331 lines.

Each tooth breaks **one** surface in a **scratch copy** of the tree, and
the runner must catch it **by name**: the specific case reported as a
mismatch, with the expected code shown.

| Tooth | Surface | Break | Caught by |
|-------|---------|-------|-----------|
| `mutated-reason-code` | `python-host` | a capability refusal answers `capability_too_long` instead of `capability_duplicate` | `python-host / reason-code.capability-duplicate` |
| `accepted-unknown-version` | `python-host` | an unsupported `contract_version` is accepted instead of refused | `python-host / contract-version.unsupported` |
| `mutated-reason-code-rust` | `rust-authz` | an unknown-field refusal answers `id_invalid` instead of `unknown_field` | `rust-authz / unknown-field.run-request-two` |
| `accepted-unknown-version-rust` | `rust-authz` | an unsupported `contract_version` is accepted instead of refused | `rust-authz / contract-version.unsupported` |
| `mutated-reason-code-kernel` | `native-kernel` | an invalid-caller refusal answers `task_not_found` instead of `invalid_caller` | `native-kernel / kernel.invalid-caller` |

```
5 teeth: 5 caught, 5 by name, 5 restored exactly, 5 green after restore
working tree unchanged (3 file(s) compared byte for byte)
```

The brief asked for two: "mutate one reason code / accept an unknown
version in a scratch copy and show the runner catches it by name".  Both
are there, in both the Python and the Rust surface, plus one on the
kernel.

---

## 4. What the implementation revealed

### 4.1 One prose, two codes

The host's policy builder **reuses** the contract's id rule and the
authorization validator's wildcard prose.  A wildcard actor is refused
with `wildcard actor_id is not permitted` — the id rule's message — so
the code is `id_wildcard`, not `policy_wildcard_actor`.  A wildcard
capability is refused with `wildcard capabilities are not permitted`,
which means `policy_wildcard_capability` in the policy builder and
`capabilities_wildcard` in the authorization validator.

The contract's mapping is therefore scoped **by operation**, not by prose
alone.  §5.3 records this rather than hiding it.

### 4.2 Two kernel expectations of mine were wrong

While writing the kernel cases I expected the root task to be able to
yield itself and to receive on an empty mailbox.  The runner caught both:
the root principal holds `TASK_YIELD_SELF` but the kernel refuses root a
yield (`root_protected`), and the root principal does **not** hold
`IPC_RECEIVE` (`permission_denied`).  The expectations were wrong; the
kernel's policy is right.  The cases were corrected to the measured
behaviour — the cases were fixed, not the kernel.

### 4.3 The kernel's `TaskId` is not externally constructible

`TaskId`'s field is private, so an external driver cannot manufacture
one.  The only public path is `Kernel::lookup_task_id(u32)`, which
resolves a raw number to an **existing** task and returns `None`
otherwise.  The driver uses it, and treats an unresolvable target as the
kernel's own `TaskNotFound` — the same contract code either way.

### 4.4 The Python surface's refusal prose is unchanged

The registry's codes are **derived** from the prose the Python surface
already produces; no message was altered and no Python behaviour changed.
The mapping is a table of (exact message → code), so if the Python side
rewords a message the case becomes a **mismatch**, not a silent pass.
That is the property that makes the suite a measurement.

---

## 4.5 A commit-history wrinkle, disclosed

While this slice was being pushed, another window amended the branch tip
to fix one of its own commits.  My `git commit --amend` on the tip
therefore **spliced this slice's file into that window's commit**
(`edf0dc89`, "B173 memory-tool-gate: restore the row's corrected
measurements").

That commit was already published, so unwinding it would have needed a
force-push — forbidden by the brief and by the repository's rules.  The
history was repaired the only way that was still sound:

* `40c28021` reverts this slice's file **out** of the amended commit, so
  the file's content at `edf0dc89` is not silently different from what
  that commit claims to contain;
* `8b695396` carries the file's **new** content in its own commit.

The tip's **tree** is correct — the file at the remote head is the
version this report describes, and a fresh clone of
`backup-20261216-1290` measures all three surfaces.  What remains is a
history artefact: one published commit's diff includes a file it did not
originate.  The alternative was a force-push of a shared branch, which
is the worse fault.

---

## 5. Line counts

| File | Lines |
|------|-------|
| `docs/contracts/kernel-boundary-contract.md` | 543 |
| `scripts/kernel-contract/gen_conformance.py` | 446 |
| `scripts/kernel-contract/native_kernel_surface.py` | 341 |
| `scripts/kernel-contract/teeth.py` | 331 |
| `scripts/kernel-contract/python_surface.py` | 293 |
| `scripts/kernel-contract/run_conformance.py` | 291 |
| `crates/northstar-authz/examples/conformance.rs` | 358 |
| `scripts/kernel-contract/conformance.v1.jsonl` | 72 cases |

One crate change: `northstar_authz::authz::parse_json` was made `pub`.
It is the **same** parser the crate's own differential test uses, so a
harness that goes through it cannot measure a different JSON dialect
than the crate does.  No behaviour changed.

---

## 6. Verification

| Check | Result |
|-------|--------|
| `cargo test` (the crate) | **44 passed, 0 failed** (41 unit + 3 differential) — unchanged by this slice |
| conformance suite | 72 cases, 3 surfaces, **0 mismatches** |
| teeth | **5/5 caught by name**, 5/5 restored byte-exactly, 5/5 green after restore |
| vector regeneration | byte-identical |
| `tests/test_duplicate_definitions.py` | **116 passed** — the new scripts live in `scripts/`, which is in the scan surface |
| host suite | **37 passed** |
| run-contract suite | **54 passed** |
| `docbuild.broken_links()` | **0** from this slice's files (the 364 it reports all come from other windows' `base/` scratch tree) |

---

## 7. What is NOT proven

* **The crate is still not wired into the live host.**  The Python host
  runs; `crates/northstar-authz` remains a second implementation whose
  agreement is measured, not a replacement.
* **The native kernel's QEMU cold-boot, its `1.97.1` toolchain, its
  `x86_64-unknown-none` target and its own `verify.sh` were not
  exercised.**  This slice compiled the core and drove its `dispatch`.
  That is a weaker check than the kernel's own.
* **The kernel's capacity refusals have no conformance case.**
  `task_table_full`, `principal_table_full`, `audit_full`,
  `identifier_exhausted` and `ipc_queue_full` are in the registry but are
  not exercised: reaching them needs a kernel driven to exhaustion.
  Their codes are therefore **unverified** — the mapping is mechanical
  (the `KernelError` variant name, lowercased), but nothing measured it.
* **The two authorization surfaces do not yet carry the
  `contract_version` field in the documents they accept.**  The contract
  specifies the field and the refusal rule; the surfaces implement the
  rule as an operation, but the payload field itself is the next slice.
* **The registry covers the codes the surfaces can reach**, not every
  refusal the Python code can produce.  A refusal with no registered code
  is reported as `unmapped:` and counted as a mismatch, so the suite
  cannot silently pass an uncovered refusal — but it also cannot
  enumerate them.
* **The q5 DO-NOT-ADMIT row is unchanged**, and the Hex DIVA OPEN row is
  still W10's and was untouched this slice.

---

## 8. What would change the conclusion

* If the native kernel's source were **removed** from the object store,
  the contract would drop to two surfaces and the kernel's 9 cases would
  become permanently undecided rather than passing.
* If the kernel branch were **merged into this branch**, the
  native-kernel adapter would read the source from the working tree
  instead of the object store; nothing else would change, but the
  measurement would become one of the tree rather than of a branch.
* If a **fourth surface** appeared, it would join by adding a case file
  and an adapter entry in `SURFACES` — no other surface's code changes.
  That is the property this slice exists to establish, and it is
  demonstrated only by the adapter's structure, not by a fourth
  implementation.
* If the Python host's messages were **reworded**, the suite would go
  red by name, which is the intended behaviour: the codes are the
  contract, the prose is not.
