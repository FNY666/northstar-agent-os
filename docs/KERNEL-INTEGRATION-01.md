# KERNEL-INTEGRATION-01 — minimal vertical slice

> Direction: minimal vertical slice only. This artifact does not merge branches,
> add a process ABI to the native kernel, or make business decisions.

## 1. Unified contract

The existing `northstar.kernel.process.v1` contract remains the sole process
contract. The new integration envelope is only a transport binding:

- `schema`: `northstar.kernel.integration.v1`
- `source_sha`: lowercase 40-hex source commit
- `request_sha`: `sha256:` over canonical JSON of `{schema: northstar.kernel.process.v1, process: ProcessSpec.as_dict()}`
- `process`: the existing `ProcessSpec` dictionary, with no extra policy fields

The response carries the same `source_sha` and `request_sha`, the observed
existing kernel state, and the same process object. Unknown fields are refused.
No prompt, routing, authorization, or business outcome is represented.

Implementation: `components/northstar-kernel/northstar_kernel/integration_contract.py`.

## 2. L1/L2 offline verification

L1 is the Python process-contract validator and `ProcessTable` path. L2 is the
existing `KernelService` path, exercised offline without spawning a process.
Both paths consume the same canonical request bytes and must emit the same
request SHA and process fields. The native Rust/QEMU kernel is separately
checked as its existing capability/agent contract; it has no process ABI in
this slice, so no process result is claimed for it.

## 3. Invariant mapping

| Unified invariant | L1 Python | L2 Python service/table | Native Rust/QEMU |
|---|---|---|---|
| exact schema and fields | `validate_request` | same shim before submit | not applicable: no process ABI |
| canonical request SHA | `request_sha` test | same SHA in shadow run | not applicable |
| source SHA binding | envelope validation | envelope validation | source build SHA is reported by harness only |
| process spec round-trip | `ProcessSpec` constructor | `KernelService.submit` | not mapped |
| state is one of queued/running/terminal | observation validator | table record | native agent state is a different contract |
| observation matches request | `adapt_record` | `shadow_submit` | not mapped |
| malformed/hash/state fault fails closed | fault-injection tests | callback is not called | native agent harness has independent fail markers |

The table is intentionally explicit about unverified boundaries rather than
silently treating the capability ABI as a process ABI.

### Verification counts

- Python kernel full suite: **79 run, 78 passed, 0 failed, 1 skipped** (`x32
  exists only on x86_64`).
- Integration contract suite: **5 passed, 0 failed, 0 skipped**.
- Rust `northstar-kernel-core` unit suite: **44 passed, 0 failed, 0 ignored**;
  doc-tests: **0 passed, 0 failed, 0 ignored**.
- Rust `cargo check` with `RUSTFLAGS=-D warnings`, target
  `x86_64-unknown-none`: **pass**.
- Existing agent-contract QEMU harness: **pass (exit 0)**; all required
  markers were present and the kernel debug-exit contract passed.
- `bash -n`, Python bytecode compilation, and `git diff --check`: **pass**.

An initial host-default `cargo check` without the repository target was also
attempted and failed because the sandbox host is AArch64 while that crate uses
x86_64-only registers and modules. It was not used as acceptance evidence; the
official `x86_64-unknown-none` target check above passed.

## 4. Same-SHA shadow dual-run

`test_l1_and_l2_shadow_paths_have_same_sha_and_observation` submits one request
with one source SHA through both `ProcessTable.add` and `KernelService.submit`.
The comparison is restricted to contract-controlled fields: source SHA, request
SHA, state, and canonical process object. Database PID allocation and timestamps
are not compared because they are observations, not contract identity.

## 5. Cross-layer fault injection

The offline slice injects only boundary faults: wrong integration schema, wrong
request hash, unknown field, invalid observation state, and source/request
identity drift. Each fault is rejected before the submit callback; no recovery,
policy fallback, or business decision is introduced.

The existing native harness is also run unchanged as a regression boundary. Its
capability/audit fault semantics remain owned by that contract and are not
reinterpreted here.

## 6. Zero-business-decision shim

`make_request`, `validate_request`, `adapt_record`, `validate_observation`, and
`shadow_submit` only canonicalize, validate, pass through, and map fields. The
shim has no allow/deny policy, capability evaluation, routing, prompt handling,
or result adjudication. The test asserts that emitted observations contain no
`policy` or `decision` field.

## Deliberate non-claims

- No whole-branch merge and no large integration were performed.
- No new Rust process ABI was invented.
- Same-SHA means the same canonical request and source binding across the two
  existing Python kernel entry paths; it is not a claim of two independent
  native kernels.
- Native QEMU evidence covers the pre-existing agent/capability contract only.
- True SMP/concurrent process scheduling, durable run leases, and business
  result semantics are outside this slice.
