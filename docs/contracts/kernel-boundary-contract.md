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
  `#![deny(unsafe_code)]`** Rust control core: 2433 lines, a fixed-capacity
  principal/task/audit table, a `Capabilities` bitmask with a **private**
  tuple field, and a `Kernel::dispatch(SyscallContext, Syscall) ->
  Result<KernelReply, KernelError>` boundary.
* `kernel/northstar-kernel-x86_64/` is the architecture crate: `boot.S`,
  `boot_sector.S`, an ELF64 loader, page tables, a frame allocator, FAT16,
  ATA PIO, a keyboard driver, `main.rs`, and QEMU cold-boot scripts.
* `kernel/northstar-kernel-core/verify.sh` compiles the core with plain
  `rustc`, proves an external safe caller **cannot** forge a
  `SyscallContext`, and runs the in-crate unit tests.

### 1.3 The kernel branch tip moves

**The branch tip is not a constant, and a slice that reuses the previous
slice's numbers measures the wrong kernel.**  Between the two contract
slices it moved:

| Slice | Tip | Committed | `kernel/northstar-kernel-core/src/lib.rs` |
|-------|-----|-----------|---------------------------------------------|
| CONTRACT-01 | `fb6a669f` | 2026-12-16 06:48 UTC | 2433 lines, 14 `Syscall`, 11 `KernelReply`, 10 `KernelError` |
| CONTRACT-02 | `08653d03` | 2026-12-16 08:33 UTC | 2433 lines, 14 `Syscall`, 11 `KernelReply`, 10 `KernelError` |

**The core did not change between the two tips.**  The diff between them
touches only the x86_64 architecture crate:

```
kernel/northstar-kernel-x86_64/src/ata_pio.rs      |  4 +--
kernel/northstar-kernel-x86_64/src/fat16.rs        | 34 +++-------
kernel/northstar-kernel-x86_64/src/frame_allocator.rs |  5 +-
kernel/northstar-kernel-x86_64/src/main.rs         | 15 ++---
```

So the fourteen syscalls — `CreateRootTask`, `CreateTask`,
`SpawnChildTask`, `StartTask`, `InspectTask`, `TerminateTask`,
`ReapTask`, `WaitChild`, `ExitSelf`, `YieldSelf`, `FaultSelf`,
`SendMessage`, `ReceiveMessage`, `SleepSelf` — and the ten
`KernelError` variants were already present at the first tip.  The
CONTRACT-01 report's §1.1 line count of 1655 was a **stale
measurement** of a different file state; the corrected core line count
is **2433**, and the two tips agree on it.

The lesson is the one that matters for a measurement: **re-derive the
surface from the tip, and do not trust the previous slice's report
about the tip.**  This slice re-derived the core from `08653d03` and
read `apply()`'s arms for all fourteen operations; the cases in §8.2
are the result.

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
| `authorize_run` | S1, S2 | run, binding, policy, now, ttl, secret | signed grant | `binding_required`, `binding_claims_invalid`, `binding_expired`, `binding_mismatch`, `actor_not_authorized`, `capability_not_authorized`, `grant_ttl_invalid` |
| `host_admission` | S1, S2 | `contract_version` document, run, binding token, policy, now, ttl, secret | accepted at the reply surface | `contract_version_missing`, `contract_version_malformed`, `contract_version_unsupported`, plus every code the chain it drives can return |
| `kernel_dispatch` | S3 | `SyscallContext`, `Syscall` | `KernelReply` | `invalid_caller`, `permission_denied`, `task_not_found`, `invalid_task_state`, `root_protected`, `task_table_full`, `principal_table_full`, `identifier_exhausted`, `audit_full`, `ipc_queue_full` |

The `kernel_dispatch` row is one boundary operation covering fourteen
kernel operations; each is named separately in the conformance vectors
so that a refusal can be attributed to the operation that produced it:

| Kernel operation | Syscall variant | Refusal codes this slice measured |
|------------------|-----------------|--------------------------------|
| create root task | `CreateRootTask` | `permission_denied`, `root_protected`, `task_table_full`, `audit_full` |
| create task | `CreateTask` | `permission_denied`, `root_protected`, `task_table_full`, `audit_full` |
| spawn child task | `SpawnChildTask` | `permission_denied`, `invalid_task_state`, `task_table_full`, `audit_full` |
| start task | `StartTask` | `task_not_found`, `invalid_task_state`, `permission_denied` |
| inspect task | `InspectTask` | `task_not_found`, `permission_denied` |
| terminate task | `TerminateTask` | `task_not_found`, `invalid_task_state`, `root_protected`, `permission_denied` |
| reap task | `ReapTask` | `task_not_found`, `invalid_task_state`, `permission_denied` |
| wait child | `WaitChild` | `task_not_found`, `invalid_task_state`, `permission_denied` |
| exit self | `ExitSelf` | `invalid_task_state`, `permission_denied` |
| yield self | `YieldSelf` | `invalid_task_state`, `permission_denied` |
| fault self | `FaultSelf` | `invalid_task_state`, `permission_denied` |
| send message | `SendMessage` | `task_not_found`, `invalid_task_state`, `permission_denied`, `ipc_queue_full` |
| receive message | `ReceiveMessage` | `invalid_task_state`, `permission_denied`, `ipc_queue_full` |
| sleep self | `SleepSelf` | `invalid_task_state`, `permission_denied` |

Two `KernelError` variants are **not** in the measured column:
`principal_table_full` and `identifier_exhausted`.  §9 explains why
neither can be produced.

### 3.2 Input and output shapes

**S1/S2 shapes.** A run request is a JSON object with exactly the fields
`schema_version`, `run_id`, `actor_id`, `workspace_id`, `task_kind`,
`prompt`, `timeout_ms`, `requested_capabilities`, `parent_run_id`.
An authorization is an object with exactly `schema_version`, `actor_id`,
`run_id`, `workspace_id`, `capabilities`, `policy_revision`, `expires_at`.
A binding is an object with the run-request shape plus `signature`.

**The seam's shape.** The `host_admission` operation (§8.5) takes a
JSON object with exactly the fields `run`, `binding_token`,
`binding_secret`, `policy`, `now`, `grant_ttl_seconds`, `secret`,
`ts`, and — in the **document** — the payload's `contract_version`.
Its answer is either an acceptance (the grant was verified at the reply
surface) or a refusal by name, drawn from the registry.

**S3 shapes.** A `Syscall` is one of **fourteen** variants —
`CreateRootTask`, `CreateTask`, `SpawnChildTask`, `StartTask`,
`InspectTask`, `TerminateTask`, `ReapTask`, `WaitChild`, `ExitSelf`,
`YieldSelf`, `FaultSelf`, `SendMessage`, `ReceiveMessage`, `SleepSelf`.
A `KernelReply` is one of **eleven** variants — `TaskCreated`,
`TaskStarted`, `Task`, `TaskTerminated`, `TaskReaped`, `TaskExited`,
`TaskYielded`, `TaskFaulted`, `TaskBlocked`, `MessageSent`,
`MessageReceived`.  A `SyscallContext` is **not constructible by an untrusted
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
| `schema_version_malformed` | the payload's own schema version is present but not a string | S1, S2 |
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
| `authorization_expired` | the authorization's expiry is in the past | S1, S2 |
| `binding_mismatch` | the binding's run/actor/workspace does not match the run | S1, S2 |
| `actor_not_authorized` | the actor is absent from the policy allowlist | S1, S2 |
| `capability_not_authorized` | the actor may not hold a requested capability | S1, S2 |
| `grant_ttl_invalid` | the grant TTL is not a positive integer | S1, S2 |
| `invalid_caller` | the caller identity does not correspond to a live task | S3 |
| `permission_denied` | the caller's capabilities do not permit the operation | S3 |
| `task_not_found` | the target task does not exist | S3 |
| `invalid_task_state` | the target task is not in a state that allows the operation | S3 |
| `root_protected` | the operation targets the OS root task, which is protected | S3 |
| `task_table_full` | the fixed-capacity task table is exhausted | S3 |
| `principal_table_full` | the fixed-capacity principal table is exhausted | S3 — **unreachable by construction**; the proof is §8.4.1 |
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
asked about the other 90 so that its `not_implemented` is *recorded*
rather than assumed.

The runner reports, per surface:

```
surface native-kernel  69 pass, 0 mismatch, 98 undecided
surface python-host    98 pass, 0 mismatch, 69 undecided
surface rust-authz     98 pass, 0 mismatch, 69 undecided
```

It then reports **every remaining undecided case grouped by the missing
operation**, which is the form a reader can act on — the question is
never "what is undecided" but "which operation would have to exist for
these cases to be decided":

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

A surface that reports `not_implemented` is **undecided**, never a pass.
The runner exits non-zero if any case mismatches; the exit code is
independent of how many cases were undecided.

### 8.2 The three surfaces, measured

The vector file holds **185** cases: 72 authored against the native
kernel and 113 against the host surfaces.

| Surface | Adapter | Cases answered | Undecided |
|---------|---------|----------------|-----------|
| `python-host` | `scripts/kernel-contract/python_surface.py` | 113 | 72 (the kernel's) |
| `rust-authz` | `crates/northstar-authz/examples/conformance.rs` | 113 | 72 (the kernel's) |
| `native-kernel` | `scripts/kernel-contract/native_kernel_surface.py` | 72 | 113 (the host's) |

The native kernel now answers a case for **each of its fourteen
operations**, with an accept case and refusal cases per operation.  To
reach the stateful operations the adapter carries two mechanisms the
first slice lacked:

* a **setup** — a list of kernel dispatches run *before* the measured
  call, so a case can create a task, start it, or drive a table to
  exhaustion.  A setup that fails answers with a `setup_`-prefixed code,
  which the runner counts as a **mismatch**: a broken setup can never
  make a case look like a pass.
* a **binding** — a setup step may capture the kernel's *own* returned
  `TaskId`, and a later step may name it.  The adapter therefore never
  manufactures a task identifier; it uses the one the kernel issued.
  A raw number is resolved through the kernel's own `lookup_task_id`,
  which returns `None` for a task that does not exist.

### 8.5 The admission seam

Every other operation in the suite calls ONE of the host's functions.
The **seam** operation calls the host's *chain*, end to end, with a
payload that carries a `contract_version`:

```
run request -> binding token -> verified binding -> authorized grant
             -> verified grant -> the reply surface
```

The contract's version rule is applied **at the seam, first**, because a
payload that claims a contract version this surface does not implement
must be refused before any of its fields are read.  Both host surfaces
implement the seam:

* `python-host` drives the host's own chain and ends at the host's own
  reply surface — `host_audit.authorization_to_audit`, which turns the
  verified grant into a canonical audit record.
* `rust-authz` drives the crate's own chain and ends at the crate's
  reply boundary — the **verified grant**, which is what the Python
  side's reply surface is built from.  The crate has no audit surface;
  claiming it does would be a claim about a module that does not exist.

The seam is a **seam, not a wiring**.  Nothing is connected to the live
host, `crates/northstar-authz` is still not the implementation the
runtime runs, and no real external effect is enabled.  Every input is an
offline fixture with a checked-in secret that grants nothing.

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
| `mutated-reason-code-kernel-capacity` | `native-kernel` | the `AuditFull` variant maps to `task_table_full` instead of `audit_full` | `native-kernel / kernel.audit-full` |
| `mutated-reason-code-kernel-permission` | `native-kernel` | the `PermissionDenied` variant maps to `root_protected` instead of `permission_denied` | `native-kernel / kernel.receive-message-permission-denied` |
| `mutated-reason-code-kernel-identifier` | `native-kernel` | the `IdentifierExhausted` variant maps to `task_table_full` instead of `identifier_exhausted` | `native-kernel / kernel.identifier-exhausted-task-id` |
| `seam-accepted-unknown-version` | `python-host` | the host-admission SEAM accepts an unsupported contract version instead of refusing it by name | `python-host / seam.host-admission-refuses-an-unknown-version` |
| `seam-mutated-reason-code` | `python-host` | the host-admission SEAM answers a binding refusal with `token_malformed` instead of `json_invalid` | `python-host / seam.host-admission-refuses-a-binding-without-json-payload` |
| `seam-accepted-unknown-version-rust` | `rust-authz` | the Rust host-admission SEAM accepts an unsupported contract version instead of refusing it by name | `rust-authz / seam.host-admission-refuses-an-unknown-version` |
| `grant-ttl-horizon-wraps` | `rust-authz` | the grant's TTL horizon is computed with a bounded 64-bit add, so the grant it makes is not a grant and the seam refuses what the Python side accepts | `rust-authz / seam.host-admission-with-an-extreme-ttl-horizon.accepts` |
| `unseeded-counter-typo` | `native-kernel` | the driver stores the seeded PRINCIPAL count into the TASK count's slot, so the seeded case runs against an unseeded kernel and answers `task_table_full` | `native-kernel / kernel.principal-table-full-is-the-kernels-own-refusal-when-only-the-principal-table-is-full` |

And one **runner** tooth, which is a different kind of break: it breaks
the **runner's own bookkeeping** rather than a surface's answer, so it
proves that the suite's classification of a dead surface is itself
load-bearing.

| Runner tooth | Break | Caught by |
|--------------|-------|-----------|
| `dead-surface-counted-as-undecided` | the runner counts a surface that DIED as undecided rather than as a mismatch, so a dead surface is indistinguishable from an unimplemented operation | the classification changed: `0 pass, 0 mismatch, 185 undecided` and exit 0, where the correct runner reports `0 pass, 185 mismatch, 0 undecided` and exit 1 |

After each tooth the source is restored and the suite is run again.  The
restore is checked by **MD5 digest**, not by eye: the harness records the
digest of the pristine file before the tooth, applies the tooth, and
compares the digest after the restore with the one before the tooth.
The working tree is then compared digest by digest against the snapshot
taken before any tooth ran.

The fourteen teeth are **14/14 caught by name** (the runner names the exact
mismatched case and the expected code) and **14/14 restored
byte-exactly** (MD5 before == MD5 after), with the suite green again
after every restore.

The first two teeth are the ones the brief names.  The second one is the
failure a future version bump would introduce, and it is the one a suite
that only checked "did it refuse something?" would miss.  The four
kernel teeth are deliberately aimed at *different* `KernelError` arms,
because a single flipped mapping would only prove that one arm is
load-bearing.

**The Rust surface is built in RELEASE mode, and that is not a
detail.**  A debug build has overflow checks on, so an arithmetic
overflow PANICS the surface: the process dies before it can answer, and
the runner reports a **named surface failure** rather than a mismatch
against the case that should have caught it.  A release build is also
the configuration the crate ships in, so it is the one worth measuring.
§8.6 proves the parity guard rather than asserting it.

### 8.3.1 The debug/release parity guard

`scripts/kernel-contract/parity_guard.py` proves the claim the previous
paragraph makes.  It copies the crate into a scratch directory, mutates
the copy's TTL horizon to a **bounded 64-bit add** — the shape the
CONTRACT-03 defect had — and builds it **twice**: once in release, once
in debug.  The working tree is never modified.

The two runs must differ in exactly one way:

| Build | What the runner reports |
|-------|-------------------------|
| **release** (the shipped artefact path) | the surface **answers**: `110 pass, 3 mismatch, 72 undecided`, exit 1, and the seam case is reported **by name** — so the mutant's effect is *visible* rather than fatal |
| **debug** (the same source, overflow checks on) | the surface **dies**: `surface_failed:rust-authz(exit=101)`, carrying the panic's own diagnostics (`attempt to add with overflow`), and `0 pass, 185 mismatch, 0 undecided` |

The debug row is the one that matters.  Every case the dead surface owns
is counted as a **mismatch** — never as a pass, and **never as an
undecided**.  An undecided case reads as "nobody implemented this
operation", which is exactly the confusion that hid the wrapping-add
bug: a surface that dies on the overflow would have looked like a
surface that simply lacks the operation.  The runner's
`SurfaceFailure` carries the surface's own stderr, so the report names
the *cause* and not merely the fact of the death.

A command that could not even be **started** — a missing binary, a file
that is not executable — is a different death, and it is named
differently: `surface_failed:<command>(could_not_start:<Exception>)`.
It is still a mismatch, not an undecided.

The runner reaches a debug build only through
`NORTHSTAR_RUST_CONFORMANCE_BIN`, a pointer to a binary.  The runner
never *builds* a debug binary itself: the release build is the shipped
artefact path, and a runner that quietly swapped in a debug build would
be measuring a different thing than it claims.

### 8.4 The seeded construction

The kernel's three identifier counters are private fields, and every
increment is gated by a fixed-capacity table, so no dispatch sequence can
overflow them in production.  To exercise the kernel's own
`identifier_exhausted` refusal — and to prove the code is load-bearing
rather than dead — the adapter injects a **test-only** seeded constructor
into the **scratch copy** of the kernel core's source:

```rust
pub fn boot_with_identifiers(
    next_task_id: u32,
    next_principal_id: u32,
    next_ipc_sequence: u64,
) -> Self { ... }
```

The injection changes **no production limit** and the kernel branch is
**never modified** — the branch's source is read-only input, and the
scratch copy is the adapter's own scratch space.  A case names the
counter it wants seeded, by the kernel's **own field name**, and the
driver refuses a name the kernel does not have, so a typo cannot
silently seed nothing and make the case report the wrong refusal.

Three cases use it, one per counter, and each produces the kernel's own
`identifier_exhausted`:

| Case | Counter seeded | Reached by |
|------|-----------------|------------|
| `kernel.identifier-exhausted-task-id` | `next_task_id = u32::MAX` | `CreateTask` |
| `kernel.identifier-exhausted-principal-id` | `next_principal_id = u32::MAX` | `CreateTask` |
| `kernel.identifier-exhausted-ipc-sequence` | `next_ipc_sequence = u64::MAX` | `SendMessage` between two running siblings |

The refusal is the kernel's own: it comes out of the kernel's
`checked_add(...).ok_or(KernelError::IdentifierExhausted)`, not from the
harness.

#### 8.4.1 The table counts, and the `principal_table_full` proof

`principal_table_full` is a **different kind** of refusal from
`identifier_exhausted`, and the difference decides how it must be
proved.

* `identifier_exhausted` is an **arithmetic** guard on a counter, so a
  seeded counter reaches it.  The proof is "seed it and watch the
  kernel's own `checked_add` fire".
* `principal_table_full` is a **capacity** guard on a count.  The count
  is only ever incremented by the same operation that increments the
  task count, so **no counter reaches it** and no identifier seed can
  help.

So the harness injects a **second** test-only constructor, for the
kernel's two table counts:

```rust
pub fn boot_with_counts(task_count: usize, principal_count: usize) -> Self { ... }
```

and the proof is **the check ORDER, measured** — three cases, none of
which asserts the conclusion:

| Case | Seed | The kernel answers | What it shows |
|------|------|--------------------|----------------|
| `kernel.principal-table-full-is-unreachable-because-the-task-table-fills-first` | none; 63 `CreateTask` calls in the setup | `task_table_full` | the task table fills first, and the principal check is never reached |
| `kernel.principal-table-full-the-task-check-fires-first-when-both-are-full` | `task_count = 64, principal_count = 64` | `task_table_full` | with **both** tables full, the **task** check still fires first — the order is observable, not argued |
| `kernel.principal-table-full-is-the-kernels-own-refusal-when-only-the-principal-table-is-full` | `principal_count = 64` | `principal_table_full` | the refusal is the **kernel's own**, reached by the seeded construction, and it is a *distinct* refusal from `task_table_full` |

The third case is what makes the first two meaningful: without it,
`task_table_full` and `principal_table_full` would be the same answer
and the order could not be told apart.  The two constructors cannot be
combined — a kernel seeded on both an identifier counter and a table
count is a state no real kernel can reach, and the driver refuses to
construct one (`seed_table_counts_cannot_be_combined_with_identifier_counters`).

**The registry row** for `principal_table_full` (§5.1) carries the
reference to this proof, so a reader who finds the code in the registry
can find the measurement that says why it is unreachable.

### 8.4.2 The overflow arithmetic audit

Every arithmetic site on a time, TTL or counter value was enumerated
across `crates/northstar-authz` and its Python host mirror, and each
one was given a disposition.  The sites, and what each became:

| # | Site | Python | Rust before | Disposition |
|---|------|--------|-------------|-------------|
| 1 | `authorize_run`: `now` type check | `isinstance(now, int) and not isinstance(now, bool)` | **absent from the crate** — the ADAPTER coerced with `.unwrap_or_default()`, so a bool/string/null `now` silently became `0` | **moved INTO the crate**, so the library owns the contract and the adapter cannot coerce around it |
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

**The root cause was one decision, not twelve.**  The crate modelled a
Python integer as an `i64`, and every divergence above follows from
that.  The fix was to model it as CPython actually models it:
`PyInt`, an **unbounded** sign-and-magnitude integer (base-1e9 limbs),
with an exact `add`, an exact `compare`, and an exact `min_of`.  The
crate's own JSON parser now produces `PyInt` for an integer of **any**
width, and a **float** is parsed as a distinct JSON number form — so a
float payload is a value the validators refuse **by name**, not a
document-parse failure that makes the case a **silent skip**.

That last point was the original hiding place, and it is worth stating
plainly: before the fix, `text.parse::<i64>()` returned `Err` on an
integer outside `i64`, the parser returned `None`, the document failed
to parse, and the conformance adapter **skipped the case silently**.
The runner counted it **undecided** — indistinguishable from an
operation nobody implemented.  A silent skip is not a small defect: it
removes the case from the measurement entirely.

**The extremes are now measured, on both surfaces.**  Fourteen new cases
drive `now` and `grant_ttl_seconds` to `i64::MAX`, `i64::MIN`, `10**30`,
a bool, a float, a string and `null`, plus a seam case that observes the
horizon's **value** end to end.  Before the fix, **9 of 16** of the
extreme probes diverged between the two surfaces (the Rust side either
silently skipped or silently coerced).  After the fix, **all 16 agree**,
and the whole suite is **185 cases, 3 surfaces, 0 mismatches**.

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
* It does **not** reach two of the kernel's ten `KernelError` variants.
  This slice exercises **eight** of them — `invalid_caller`,
  `permission_denied`, `task_not_found`, `invalid_task_state`,
  `root_protected`, `audit_full`, `task_table_full`, `ipc_queue_full` —
  and the two that remain are unreachable **by construction**, not by
  omission:
  * `principal_table_full` — `CreateTask` checks `task_count >=
    MAX_TASKS` **before** `principal_count >= MAX_PRINCIPALS`, and each
    `CreateTask` adds exactly one task and one principal.  The task
    table therefore always fills first.  Measured: 63 `CreateTask`
    calls end in `task_table_full`; `principal_table_full` cannot be
    produced by any dispatch sequence.
    **This is now PROVEN, not argued, and the proof is in §8.4.1.**
    Because the refusal is a *capacity* check on a count rather than an
    *arithmetic* one, no identifier counter can reach it — so the
    proof is not a seed, it is the **check order**: with both tables at
    capacity the kernel still answers `task_table_full`, and with only
    the principal table at capacity the kernel's own
    `principal_table_full` comes out.  Two counters, one proof.
  * `identifier_exhausted` — the three counters it guards are bounded by
    the fixed-capacity tables, so no dispatch sequence can overflow them
    in production.  It **is** now exercised, through the harness's
    test-only seeded construction (§8.4), and the kernel's own
    `checked_add` produces the refusal.
* It does **not** carry a `grant_expired` refusal.  The grant's expiry is
  the earlier of the binding's expiry and the TTL horizon; the
  binding-expiry guard has already refused any binding that is not in
  the future, and the TTL horizon is `now + a positive TTL`, so their
  minimum is strictly greater than `now` and the computed grant can
  never already be expired.  The refusal was therefore removed from
  both hosts rather than left in the registry as an unreachable code.
  **The removal came with a fix, not instead of one**: the Rust mirror
  computed the horizon with a wrapping `i64` add, so on an overflowing
  input it refused where the Python side accepted — the two surfaces
  disagreed, and the Rust *debug* build panicked outright.  The horizon
  was first corrected with a saturating add, and CONTRACT-04 then
  corrected the saturating add too, because **a saturating add is
  still a bound**: at `now == i64::MAX` the saturated sum and Python's
  unbounded sum differ.  The horizon is now computed with an **exact
  unbounded** sum, and a conformance case pins the agreeing behaviour
  (§8.4.2).
* It does **not** wire `crates/northstar-authz` into the live host.  The
  Rust surface is exercised only through its `examples/conformance.rs`
  adapter; the Python host is still the one the runtime runs.
* It does **not** exercise the pinned toolchain.  The kernel branch
  pins Rust `1.97.1` and the target `x86_64-unknown-none`; the
  conformance surface compiles the kernel core with the **local**
  `rustc` (`--edition=2024`) for the host target.  The pinned
  toolchain, the bare-metal target, and the QEMU cold-boot are **not**
  exercised by this contract, and nothing here should be read as
  evidence about them.
* It does **not** prove the runner can drive a **live** host.  Every
  surface is driven offline, through an adapter, with fixtures.  The
  q5 DO-NOT-ADMIT row is unchanged (§9, below).
* It does **not** merge the two Rust kernels.  The native
  `kernel/northstar-kernel-core` and `crates/northstar-authz` remain
  separate trees; the contract binds them through the shared vocabulary
  in §5, not through code, and no merge was attempted in this slice.
* It does **not** change the q4/q5 DO-NOT-ADMIT row.  That row in
  `research_notes/keyword-pool-p0-dispatch-2026-12-15.md` and the
  `docs/design/` files is unchanged by this slice.  **The brief refers
  to "q4" but the repository says "q5"**; a search of the tree found no
  "q4" DO-NOT-ADMIT row, so the brief's "q4" is read as the same row the
  repo calls "q5" and **no such row was touched either way**.

---

## 10. Version history

| Version | Change |
|---------|--------|
| `northstar.kernel.contract.v1` | initial: three surfaces, the reason-code registry, the version and unknown-field rules, the ordering rule, the conformance schema and runner |
| `northstar.kernel.contract.v1` (CONTRACT-02) | 72 → 156 vectors: all 14 kernel operations with accept and refusal cases, the 8 host operations the operation table already named, two new registry codes (`authorization_expired`, `schema_version_malformed`), the stateful-kernel adapter (setup steps + kernel-issued identifiers), 5 → 7 teeth, and the per-operation grouping of undecided cases |
| `northstar.kernel.contract.v1` (CONTRACT-03) | 156 → 167 vectors: the kernel's `identifier_exhausted` exercised through a test-only seeded construction (§8.4), the `host_admission` seam on both host surfaces (§8.5), the removal of the unreachable `grant_expired` refusal **together with** the saturating-add fix that made the two surfaces agree, 7 → 12 teeth, and a release-mode Rust build so an arithmetic overflow is a mismatch rather than a panic |
| `northstar.kernel.contract.v1` (CONTRACT-04) | 167 → 185 vectors: the overflow-divergence class closed — the crate's integers are now **unbounded** (`PyInt`), the `now`/TTL type checks moved from the adapter **into the crate**, and fourteen extreme-value cases drive both host surfaces over `i64::MAX`, `i64::MIN`, `10**30`, a bool, a float, a string and `null` (§8.4.2); `principal_table_full` **proven** unreachable by construction through the measured check order (§8.4.1) rather than argued; a **debug/release parity guard** that classifies a dead surface as a named surface failure (§8.3.1); 12 → 14 teeth, the two new ones being a wrapping add and an unseeded-counter typo |
