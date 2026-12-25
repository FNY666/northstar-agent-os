# KERNEL-INTEGRATION-02 — Rust ↔ Northstar/Hex contract slice

## Scope

This slice adds a versioned, business-neutral envelope around the existing
Rust `KernelError`/`KernelReply` boundary. It does not add a syscall, change
ABI 22–29, merge branches, or decide authorization/routing/business outcomes.

## Unified contract

Contract name: `northstar.kernel.hex.v1`; version: `1`.

Request fields:

```json
{
  "version": 1,
  "request_id": "req-1",
  "operation": "query_contract",
  "payload": {"caller_task": 1},
  "payload_sha": "sha256:<64 lowercase hex>"
}
```

Response fields:

```json
{
  "version": 1,
  "request_id": "req-1",
  "ok": true,
  "result": {"...": "opaque adapter result"},
  "error": null
}
```

A failure response has `ok=false`, `result=null`, and one stable error code.
Rust provides the typed equivalent in `hex_contract.rs`; Python validates the
transport representation. The Rust mapping reuses the existing kernel error
semantics: `PermissionDenied`, `NotFound`, `InvalidState`, `CapacityExceeded`,
`InvalidCapability`, and `BudgetExceeded` remain distinct wire categories.

Transport-only fault codes are `killed`, `timed_out`, and `corrupt_response`.
They are not kernel authorization outcomes.

## Shadow dual-run

`shadow_dual_run` executes the primary path first, validates and returns its
response, then invokes the shadow path with the exact same request. A mismatch
or shadow exception is appended to the supplied diagnostic log and cannot alter
or replace the primary response.

## Fault injection

The test slice injects:

- kill: shadow raises `killed`; primary result is returned unchanged;
- timeout: shadow raises `timed_out`; primary result is returned unchanged;
- corrupt response: shadow returns an invalid correlation id; validation logs
  `corrupt_response`; primary result is returned unchanged.

## Deliberate boundary

The repository currently has no Rust process JSON ABI and no production Hex
transport endpoint. This slice therefore proves the typed Rust contract,
Python transport validator, non-invasive shadow mechanics, and fault semantics;
it does not claim a live Rust-to-network dispatch path.
