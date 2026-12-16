# The Northstar kernel boundary contract

**Schema version:** `northstar.kernel.contract.v1`
**Status:** proposed, versioned, not yet implemented by the host.
**Surfaces bound by this document:** three (see §1).

This document defines ONE versioned contract that the Python host, the Rust
authorization crate, and the native x86_64 Rust kernel must all satisfy.  It
exists because the two Rust kernels are **not** merged directly: they are
bound through a shared, testable boundary so that agreement is *measured*
rather than assumed.

The contract has two halves:

* a **document** (this file) that names every boundary operation, its input
  and output shape, its stable rejection reason codes, and the behaviour for
  unknown versions and unknown fields;
* a **machine-readable conformance suite** (`contract/conformance.v1.jsonl`
  plus `scripts/kernel-contract/`) that every surface runs, so a fourth
  surface can be measured later without merging any code.

---

## 1. The three surfaces

The advisor's ruling named three surfaces.  Two were assumed present and one
was conditional.  Re-deriving from disk changes the picture, so here is what
is actually evidenced.

| # | Surface | Where it lives | Status |
|---|---------|----------------|--------|
| S1 | **Python host** | `components/northstar-host/authorization.py` + `components/northstar-run-contract/{contract,binding,policy}.py` | present, in this tree, **unchanged by this slice** |
| S2 | **Rust authorization crate** | `crates/northstar-authz/` (this repo, commit `b2897bf1`) | present, in this tree, **a second implementation, not wired into the live host** |
| S3 | **Native x86_64 Rust kernel** | `kernel/northstar-kernel-core/` + `kernel/northstar-kernel-x86_64/` | **present** — remote branch `native/kernel-x86_64-v0` (plus 25 `northstar/kernel-*` branches) in this repository's object store |

### 1.1 On S3's presence

The brief said to contract only the two surfaces that could be evidenced if
the native kernel's surface was absent.  **It is not absent.**  It is on
disk in this repository's object store, reachable without a network fetch
after the fetch this slice performed:

```
git fetch ssh-origin 'refs/heads/native/kernel-x86_64-v0:refs/remotes/ssh-origin/native/kernel-x86_64-v0'
```

Evidence that it is real and not a name:

* `kernel/northstar-kernel-core/src/lib.rs` is a **`no_std`,
  `#![deny(unsafe_code)]`** Rust control core: 1655 lines, a fixed-capacity
  principal/task/audit table, a `Capabilities` bitmask with a **private**
  tuple field, and a `Kernel::dispatch(SyscallContext, Syscall) ->
  Result<KernelReply, KernelError>` boundary.
* `kernel/northstar-kernel-x86_64/` is the architecture crate: `boot.S`,
  `boot_sector.S`, an ELF64 loader, page tables, a frame allocator, FAT16,
  ATA PIO, a keyboard driver, `main.rs`, and QEMU cold-boot scripts.
* `kernel/northstar-kernel-core/verify.sh` compiles the core with plain
  `rustc`, proves an external safe caller **cannot** forge a
  `SyscallContext`, and runs the in-crate unit tests.

**Measured in this slice** (local toolchain, `rustc 1.93.1`):

```
rustc --edition=2024 --crate-type lib kernel/northstar-kernel-core/src/lib.rs
  -> exit 0
rustc --edition=2024 --test  .../src/lib.rs && ./kernel-core-tests
  -> 16 passed; 0 failed
```

The core's own `rust-toolchain.toml` pins `1.97.1` with the
`x86_64-unknown-none` target; that pinned toolchain and the QEMU cold-boot
were **not** exercised here, because the brief's constraints forbid live
external probing and this box's `rustc` is 1.93.1.

### 1.2 What the three surfaces do and do not share

They do **not** implement the same operations.  S1/S2 decide *whether a run
may hold capabilities*; S3 decides *whether a task may act on another task*.
They share a boundary **vocabulary**, not a domain:

| Concern | S1 / S2 | S3 |
|---|---|---|
| Unit of decision | a run request + an actor | a task |
| Authority source | a signed binding + an explicit policy allowlist | a kernel-owned principal + a capability bitmask |
| Identity | string ids (`run_id`, `actor_id`) | `TaskId` / `PrincipalId` (newtype integers) |
| Refusal vocabulary | free-text `ValueError` messages | a closed `KernelError` enum |

So the contract is **not** "these three must return identical bytes".  It is:

1. a **shared reason-code registry** — every refusal on every surface maps
   to a stable, named code;
2. a **shared version field** with one defined unknown-version behaviour;
3. a **shared unknown-field rule**;
4. a **conformance harness** that runs the same cases against every surface
   and reports per-surface, per-code results.

§5 and §6 give the two structural rules that make the codes comparable at
all, because today they are not: the Python surface refuses with prose, and
the Rust surface refuses with prose *it copied from the Python*.  That copy
is a coincidence of implementation, not a contract.

---

## 2. The version field

Every contract-bearing document carries a `contract_version` field naming
the version of **this** contract it claims to satisfy.

```json
{"contract_version": "northstar.kernel.contract.v1", ...}
```

| Rule | Value |
|------|-------|
| Field name | `contract_version` |
| Type | string |
| Accepted values | exactly `"northstar.kernel.contract.v1"` |
| Unknown version | **refuse, by name** — reason code `contract_version_unsupported` |
| Missing version | **refuse, by name** — reason code `contract_version_missing` |
| Empty version | **refuse, by name** — reason code `contract_version_missing` |
| Non-string version | **refuse, by name** — reason code `contract_version_malformed` |

The version is **never** silently accepted, defaulted, or coerced.  A surface
that meets a future `v2` document must refuse it by name rather than guess.

### 2.1 Document-level schema versions are a different field

Each payload already carries its own schema version — `northstar.run.v1`,
`northstar.authorization.v1`, `northstar.policy.v1`.  Those are **payload**
versions; `contract_version` is the **boundary** version.  A surface must
refuse an unknown payload schema version too, and it does so today under
its own rule (§3.3).

---

## 3. The boundary operations

Every operation has: a name, an input shape, an output shape, and a set of
reason codes it may return.

### 3.1 Operation table

| Op | Surface | Input | Output (success) | Refusal codes |
|----|---------|-------|------------------|---------------|
| `validate_run_request` | S1, S2 | `object` | `Validation{ok, errors[]}` | `request_not_object`, `unknown_field`, `schema_version_mismatch`, `id_invalid`, `id_too_long`, `task_kind_not_permitted`, `prompt_invalid`, `prompt_too_long`, `timeout_not_integer`, `timeout_out_of_range`, `capabilities_not_list`, `capabilities_too_many`, `capability_not_string`, `capability_too_long`, `capability_duplicate` |
| `validate_authorization` | S1, S2 | `object` | tuple of error strings | as above + `authorization_not_object`, `capabilities_wildcard`, `id_wildcard` |
| `validate_binding` | S1, S2 | `object` | tuple of error strings | as above, binding field names |
| `validate_revision` | S1, S2 | `string` | tuple of error strings | `revision_not_string`, `revision_invalid`, `revision_too_long` |
| `validate_schema_version` | S1, S2 | `string` | tuple of error strings | `schema_version_mismatch` |
| `host_policy` | S1, S2 | `revision`, `actor→caps` map | `HostPolicy` | `policy_actor_capabilities_not_mapping`, `policy_wildcard_actor`, `policy_capabilities_not_iterable`, `policy_wildcard_capability`, `policy_duplicate_capability` |
| `base64url_decode` | S1, S2 | `string` | bytes | `base64url_segment_invalid`, `base64url_padding_invalid` |
| `base64url_encode` | S1, S2 | bytes | string | (none) |
| `canonical_json` | S1, S2 | `object` | bytes | `canonical_json_not_object` |
| `sign_authorization` | S1, S2 | authorization object, secret | `token` | any `validate_authorization` code + `secret_invalid` |
| `sign_binding` | S1, S2 | binding object, secret | `token` | any `validate_binding` code + `secret_invalid` |
| `verify_authorization` | S1, S2 | token, secret | claims | `token_malformed`, `signature_mismatch`, `authorization_not_object`, `json_invalid` |
| `verify_binding` | S1, S2 | token, secret | claims | `token_malformed`, `signature_mismatch`, `binding_not_object`, `json_invalid` |
| `authorize_run` | S1, S2 | run, binding, policy, now, ttl, secret | signed grant | `binding_required`, `binding_claims_invalid`, `binding_expired`, `binding_mismatch`, `actor_not_authorized`, `capability_not_authorized`, `grant_ttl_invalid`, `grant_expired` |
| `kernel_dispatch` | S3 | `SyscallContext`, `Syscall` | `KernelReply` | `invalid_caller`, `permission_denied`, `task_not_found`, `invalid_task_state`, `root_protected`, `task_table_full`, `principal_table_full`, `identifier_exhausted`, `audit_full`, `ipc_queue_full` |

### 3.2 Input and output shapes

**S1/S2 shapes.** A run request is a JSON object with exactly the fields
`schema_version`, `run_id`, `actor_id`, `workspace_id`, `task_kind`,
`prompt`, `timeout_ms`, `requested_capabilities`, `parent_run_id`.
An authorization is an object with exactly `schema_version`, `actor_id`,
`run_id`, `workspace_id`, `capabilities`, `policy_revision`, `expires_at`.
A binding is an object with the run-request shape plus `signature`.

**S3 shapes.** A `Syscall` is one of ten variants — `CreateTask`,
`StartTask`, `InspectTask`, `TerminateTask`, `ExitSelf`, `YieldSelf`,
`FaultSelf`, `SendMessage`, `ReceiveMessage`.  A `KernelReply` is one of
ten variants.  A `SyscallContext` is **not constructible by an untrusted
caller**: its only public constructor is `unsafe
from_arch_current_task(u32)`, and the crate-private
`from_kernel_current_task` is unreachable from outside the crate.  The
kernel's own `verify.sh` proves this by compiling an external safe caller
that tries to forge a context and asserting the compile fails.

That rule — *the actor identity is kernel-derived, never supplied by the
request* — is the contract's **§4 invariant** and is the one rule the Python
and Rust authorization surfaces must also honour (see §4.1).

### 3.3 Unknown schema version

A payload whose `schema_version` is not the one the surface implements is
refused with reason code `schema_version_mismatch`, **by name**.  The Python
surface's message today is `f"schema_version must {SCHEMA_VERSION}"`; the
contract requires the code, not that prose.

---

## 4. Invariants every surface must hold

### 4.1 The actor is derived, never supplied

S3 already enforces this: `SyscallContext` is minted by kernel scheduler
state, and the audit record's `actor_*` fields come from the task table, not
from syscall arguments.  S1/S2 must honour the same rule: a caller may not
assert its own actor identity in a request to gain authority.  The Python
surface honours it today by construction — the actor comes from the
*verified binding*, which is HMAC-authenticated, never from the request body
— and the Rust crate honours it because it mirrors that.  A contract
conformance case exists to keep it that way (§7, `actor-derivation`).

### 4.2 Failure is closed

A surface that cannot evaluate a case **must not** report it as a pass.  A
surface that does not implement an operation reports
`not_implemented` for it, and the runner counts that as **undecided**, not
as agreement.  This is the difference between "the three agree" and "the
three were both asked".

### 4.3 Refusal is by name

Every refusal carries a stable reason code.  Prose messages are
implementation detail and are explicitly **not** part of the contract; two
surfaces may word a refusal differently, provided the code matches.  This is
a deliberate change from slice 1, where the Python and Rust surfaces agreed
because the Rust copied the Python's exact strings — an agreement that
would break the moment either prose was reworded.

---

## 5. The reason-code registry

The registry is the contract's centre.  Codes are stable identifiers:

* lower snake case;
* `domain_qualifier` first, so `capability_duplicate` (authorization) and
  `policy_duplicate_capability` (host policy) never collide;
* a code's **meaning** never changes.  A new meaning is a new code.
* a code is **never** reused for a different refusal.

### 5.1 Registry (version 1)

| Code | Meaning | Surfaces |
|------|---------|----------|
| `contract_version_missing` | the `contract_version` field is absent or empty | all |
| `contract_version_malformed` | `contract_version` is present but not a string | all |
| `contract_version_unsupported` | `contract_version` names a version this surface does not implement | all |
| `schema_version_mismatch` | the payload's own schema version is not the implemented one | S1, S2 |
| `unknown_field` | the payload carries a field the contract does not define | S1, S2 |
| `not_implemented` | the surface does not implement this operation | all |
| `request_not_object` | a run request is not a JSON object | S1, S2 |
| `authorization_not_object` | an authorization document is not a JSON object | S1, S2 |
| `binding_not_object` | a binding document is not a JSON object | S1, S2 |
| `canonical_json_not_object` | canonical JSON was asked for a non-object | S1, S2 |
| `id_invalid` | an identifier is empty, non-string, or contains whitespace, `/` or `\` | S1, S2 |
| `id_too_long` | an identifier exceeds 128 code points | S1, S2 |
| `id_wildcard` | an identifier is the wildcard `*` where a concrete value is required | S1, S2 |
| `capability_not_string` | a capability entry is not a non-empty string | S1, S2 |
| `capability_too_long` | a capability entry exceeds 64 code points | S1, S2 |
| `capability_duplicate` | the same capability appears twice | S1, S2 |
| `capabilities_not_list` | `capabilities` is not a list | S1, S2 |
| `capabilities_too_many` | more than 16 capabilities | S1, S2 |
| `capabilities_wildcard` | a capability is the wildcard `*` | S1, S2 |
| `expires_at_not_integer` | `expires_at` is not an integer (a bool is not an integer) | S1, S2 |
| `expires_at_not_positive` | `expires_at` is not greater than zero | S1, S2 |
| `task_kind_not_permitted` | `task_kind` is not one of the four permitted kinds | S1, S2 |
| `prompt_invalid` | the prompt is absent, not a string, or blank | S1, S2 |
| `prompt_too_long` | the prompt exceeds 100000 code points | S1, S2 |
| `timeout_not_integer` | `timeout_ms` is not an integer (a bool is not an integer) | S1, S2 |
| `timeout_out_of_range` | `timeout_ms` is outside 1000..300000 | S1, S2 |
| `revision_not_string` | a policy revision is not a string | S1, S2 |
| `revision_invalid` | a policy revision breaks the id rule | S1, S2 |
| `revision_too_long` | a policy revision exceeds 128 code points | S1, S2 |
| `policy_actor_capabilities_not_mapping` | `actor_capabilities` is not a mapping | S1, S2 |
| `policy_wildcard_actor` | a policy names the wildcard actor `*` | S1, S2 |
| `policy_capabilities_not_iterable` | a policy actor's capabilities are not an iterable of names | S1, S2 |
| `policy_wildcard_capability` | a policy names the wildcard capability `*` | S1, S2 |
| `policy_duplicate_capability` | a policy actor lists the same capability twice | S1, S2 |
| `secret_invalid` | the HMAC secret is absent, empty, or not bytes | S1, S2 |
| `base64url_segment_invalid` | a base64url segment is empty or outside the permitted charset | S1, S2 |
| `base64url_padding_invalid` | a base64url segment has a length that no padding can fix | S1, S2 |
| `token_malformed` | a token is not `<payload>.<signature>` | S1, S2 |
| `signature_mismatch` | the HMAC does not verify | S1, S2 |
| `json_invalid` | a decoded payload is not valid JSON | S1, S2 |
| `binding_required` | an operation needs a verified binding and did not get one | S1, S2 |
| `binding_claims_invalid` | the verified binding's claims are malformed | S1, S2 |
| `binding_expired` | the binding's expiry is in the past | S1, S2 |
| `binding_mismatch` | the binding's run/actor/workspace does not match the run | S1, S2 |
| `actor_not_authorized` | the actor is absent from the policy allowlist | S1, S2 |
| `capability_not_authorized` | the actor may not hold a requested capability | S1, S2 |
| `grant_ttl_invalid` | the grant TTL is not a positive integer | S1, S2 |
| `grant_expired` | the computed grant would already be expired | S1, S2 |
| `invalid_caller` | the caller identity does not correspond to a live task | S3 |
| `permission_denied` | the caller's capabilities do not permit the operation | S3 |
| `task_not_found` | the target task does not exist | S3 |
| `invalid_task_state` | the target task is not in a state that allows the operation | S3 |
| `root_protected` | the operation targets the OS root task, which is protected | S3 |
| `task_table_full` | the fixed-capacity task table is exhausted | S3 |
| `principal_table_full` | the fixed-capacity principal table is exhausted | S3 |
| `identifier_exhausted` | the identifier space is exhausted | S3 |
| `audit_full` | the bounded audit ledger is exhausted; the kernel fails closed | S3 |
| `ipc_queue_full` | the target's mailbox is full | S3 |

### 5.2 The two vocabularies, side by side

S1/S2's codes are **derived from the prose they replace**; S3's codes are
**the `KernelError` variant names, lowercased**.  That is a deliberate,
mechanical mapping so the mapping is auditable:

| `KernelError` variant | contract code |
|---|---|
| `InvalidCaller` | `invalid_caller` |
| `PermissionDenied` | `permission_denied` |
| `TaskNotFound` | `task_not_found` |
| `InvalidTaskState` | `invalid_task_state` |
| `RootProtected` | `root_protected` |
| `TaskTableFull` | `task_table_full` |
| `PrincipalTableFull` | `principal_table_full` |
| `IdentifierExhausted` | `identifier_exhausted` |
| `AuditFull` | `audit_full` |
| `IpcQueueFull` | `ipc_queue_full` |

S3's `Outcome` enum is a *second*, coarser vocabulary used only in the audit
ledger (`Success`, `Denied`, `NotFound`, `InvalidState`, `RootProtected`,
`CapacityExceeded`, `IdentifierExhausted`, `QueueFull`, `Blocked`,
`InvalidCaller`).  It is **not** the contract vocabulary: it loses the
distinction between `TaskTableFull`, `PrincipalTableFull` and `AuditFull`,
all of which collapse to `CapacityExceeded`.  The contract requires the
finer `KernelError` at the refusal site, and permits the coarse `Outcome` in
the audit record.

### 5.3 One prose, two codes

The host's policy builder **reuses** the contract's id rule and the
authorization validator's wildcard prose:

* a wildcard actor is refused with `wildcard actor_id is not permitted`,
  which the id rule produced — so the code is `id_wildcard`, not
  `policy_wildcard_actor`.  The policy-specific code is registered for the
  case where a surface *does* raise it;
* a wildcard capability is refused with `wildcard capabilities are not
  permitted`, which in the policy builder means `policy_wildcard_capability`
  and in the authorization validator means `capabilities_wildcard`.

The same sentence therefore means a different refusal depending on which
operation produced it, and the contract's mapping is **scoped by
operation**, not by prose alone.  This is not a contradiction in the
registry; it is a fact about the host's implementation, and the contract
records it rather than hiding it.  A surface that wanted the finer code
would have to change its own behaviour, which this slice deliberately does
not do.

---

## 6. Unknown version and unknown field

### 6.1 Unknown version

**Refuse by name.**  Never silently accept, never default, never coerce.

* A missing or empty `contract_version` → `contract_version_missing`.
* A non-string `contract_version` → `contract_version_malformed`.
* A `contract_version` naming a version this surface does not implement →
  `contract_version_unsupported`.
* A payload `schema_version` that is not the implemented one →
  `schema_version_mismatch`.

S1/S2 **already** refuse an unknown payload schema version by name
(`schema_version must northstar.run.v1`); what they do not yet have is the
boundary `contract_version` field, and they do not yet emit codes rather
than prose.

S3 **already** refuses an unknown syscall variant by construction — it is a
Rust `enum`, so an unknown variant cannot be constructed at all.  The
contract's `contract_version` field gives a future wire form the same
property.

### 6.2 Unknown field

**Refuse by name.**  A payload carrying a field the contract does not define
is refused with `unknown_field`, listing the offending field names.

S1/S2 already refuse unknown fields for the run request
(`unknown request fields: ...`) and the authorization
(`unknown authorization fields: ...`).  The contract fixes the *code* to
`unknown_field` and requires the field names to be listed, sorted, so that
two surfaces listing the same unknown fields agree.

Note the ordering rule in §7: an unknown field and a version mismatch may
co-occur.  The contract fixes the order so the first reported code is
deterministic.

---

## 7. Ordering of reported codes

A validation may produce several codes at once.  The contract fixes the
order so that two surfaces agree on which code is *first*, which is the
code the Python surface raises.

| # | Check |
|---|------|
| 1 | the payload is an object |
| 2 | unknown fields (sorted by name) |
| 3 | schema version |
| 4 | the contract version |
| 5 | per-field shape checks, in the field order the contract lists them |
| 6 | cross-field checks (wildcards, duplicates, ranges) |

The Python surface's current order is: object → unknown fields → schema
version → per-field.  It matches this table already; the contract states it
so it cannot drift.

---

## 8. Conformance vectors and the runner

* **Schema:** `scripts/kernel-contract/conformance.v1.jsonl` — one JSON
  object per line, `ensure_ascii=True`, newline-separated, no other
  newline in a line.
* **Generator:** `scripts/kernel-contract/gen_conformance.py` — the file
  regenerates byte for byte.
* **Runner:** `scripts/kernel-contract/run_conformance.py` — runs the
  suite against every known surface and reports per-surface, per-code
  results.
* **Teeth:** `scripts/kernel-contract/teeth.py` — proves the suite can
  fail, by breaking each surface in a scratch copy.
* **Case kinds:** `contract_version`, `schema_version`, `unknown_field`,
  `malformed_shape`, `reason_code`, `operation`, `actor_derivation`.

A case is:

```json
{"id": "...", "kind": "...", "surface": "...", "op": "...",
 "input": {...}, "expect": {"kind": "refuse", "codes": ["..."]} }
```

`expect.kind` is one of `accept`, `refuse`, `not_implemented`.  A `refuse`
expectation names **one** code, or several in the contract's order.

### 8.1 Every surface is asked every case

A case's `surface` field names the surface it was **authored against**.
It is a hint for a human reader, not a filter: the runner runs **every**
known surface over **every** case, and a surface that does not implement
an operation answers `not_implemented`.

This matters because the two Python/Rust authorization surfaces implement
the same operations and must be asked the same questions, while the
native kernel implements one operation (`kernel_dispatch`) and must be
asked about the other 63 so that its `not_implemented` is *recorded*
rather than assumed.

The runner reports, per surface:

```
surface native-kernel  9 pass, 0 mismatch, 63 undecided
surface python-host    63 pass, 0 mismatch, 9 undecided
surface rust-authz     63 pass, 0 mismatch, 9 undecided
```

A surface that reports `not_implemented` is **undecided**, never a pass.
The runner exits non-zero if any case mismatches; the exit code is
independent of how many cases were undecided.

### 8.2 The three surfaces, measured

| Surface | Adapter | Cases answered | Undecided |
|---------|---------|----------------|-----------|
| `python-host` | `scripts/kernel-contract/python_surface.py` | 63 | 9 (the kernel's) |
| `rust-authz` | `crates/northstar-authz/examples/conformance.rs` | 63 | 9 (the kernel's) |
| `native-kernel` | `scripts/kernel-contract/native_kernel_surface.py` | 9 | 63 (the host's) |

The native-kernel adapter materialises the kernel core's source from the
git object store (`ssh-origin/native/kernel-x86_64-v0`), compiles it with
`rustc`, and drives the kernel's own `Kernel::dispatch`.  It never
modifies the kernel branch: the driver is generated into a scratch
directory, and the kernel's source is read-only input.

Two constraints the driver works within, both of them the kernel's own:

* `TaskId`'s field is **private**, so an external caller cannot
  manufacture one.  The driver resolves a raw number through the
  kernel's own `lookup_task_id`, which returns `None` for a task that
  does not exist.
* `SyscallContext`'s only public constructor is `unsafe
  from_arch_current_task`.  The kernel's own `verify.sh` proves an
  external **safe** caller cannot construct one; the driver is
  architecture glue, and it says so.

### 8.3 The teeth

`scripts/kernel-contract/teeth.py` breaks each surface in a **scratch
copy** of the tree and requires the runner to catch it **by name** — the
specific case, reported as a mismatch, with the expected code shown.

| Tooth | Surface | Break | Caught by |
|-------|---------|-------|-----------|
| `mutated-reason-code` | `python-host` | a capability refusal answers with `capability_too_long` instead of `capability_duplicate` | `python-host / reason-code.capability-duplicate` |
| `accepted-unknown-version` | `python-host` | an unsupported `contract_version` is accepted instead of refused | `python-host / contract-version.unsupported` |
| `mutated-reason-code-rust` | `rust-authz` | an unknown-field refusal answers with `id_invalid` instead of `unknown_field` | `rust-authz / unknown-field.run-request-two` |
| `accepted-unknown-version-rust` | `rust-authz` | an unsupported `contract_version` is accepted instead of refused | `rust-authz / contract-version.unsupported` |
| `mutated-reason-code-kernel` | `native-kernel` | an invalid-caller refusal answers with `task_not_found` instead of `invalid_caller` | `native-kernel / kernel.invalid-caller` |

After each tooth the source is restored and the suite is run again: the
restore is **byte-exact** and the suite is **green** again in all five
cases.  The working tree is compared byte for byte against a pristine
snapshot taken before any tooth ran.

The first two teeth are the ones the brief names.  The second one is the
failure a future version bump would introduce, and it is the one a suite
that only checked "did it refuse something?" would miss.

---

## 9. What this contract does NOT do

* It does **not** make S2 the live implementation.  The Python host still
  runs; `crates/northstar-authz` is a second implementation whose agreement
  is measured, not a replacement.
* It does **not** merge S3 with S1/S2.  S3 is a `no_std` kernel core with a
  different domain; it is bound through the shared vocabulary in §5, not
  through shared code.
* It does **not** pin the kernel's QEMU cold-boot, its `1.97.1` toolchain,
  or its `x86_64-unknown-none` target.  Those were not exercised here, and
  the kernel's own `verify.sh` was not run as-is — this slice compiled the
  core and drove its `dispatch`, which is a different and weaker check.
* It does **not** change any Python behaviour.  §5's codes are attached to
  prose that already exists; the prose stays, and the codes are derived
  from it.
* It does **not** give S1/S2 a `contract_version` field in their payloads.
  The contract *specifies* the field and the refusal rules; the two
  authorization surfaces implement the **rule** (as the
  `check_contract_version` operation) but do not yet carry the field in
  the documents they accept.  That is the next slice's work.
* It does **not** cover the kernel's *stateful* behaviour: only 9 of the
  kernel's refusal paths are exercised, and the capacity refusals
  (`task_table_full`, `principal_table_full`, `audit_full`,
  `identifier_exhausted`, `ipc_queue_full`) are in the registry but have
  **no conformance case**, because reaching them needs a kernel driven
  to exhaustion.

---

## 10. Version history

| Version | Change |
|---------|--------|
| `northstar.kernel.contract.v1` | initial: three surfaces, the reason-code registry, the version and unknown-field rules, the ordering rule, the conformance schema and runner |
