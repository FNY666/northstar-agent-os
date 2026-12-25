# KERNEL-INTEGRATION-04 Evidence

## Scope

Slice 4 extends the v1 shadow path beyond `ActionGateway` to two existing
real Northstar Unix-socket invocation paths:

1. `SidecarClient.execute_hex()` → the existing Codex sidecar JSON-lines
   request/response path.
2. `EgressClient.request_hex()` → the existing egress sidecar JSON-lines
   request/response path.

Both methods preserve their existing validation and primary execution. The v1
request is validated before `shadow_dual_run`; the primary callback invokes the
existing client method and the shadow receives the exact same v1 envelope.
Latency and other transport-only nondeterminism are excluded from the semantic
comparison projection.

## Durable alert loop

`hex_integration.HexAlertStore` is an append-only JSONL journal. A newly
observed `shadow_dual_run` mismatch is persisted with:

- `schema_version: northstar.kernel.hex.alert.v1`
- generated `alert_id`
- `occurred_at`
- invocation `path`
- `request_id`
- mismatch `kind`
- primary and shadow response projections

`HexAlertStore.readout()` re-reads and validates the journal and returns the
machine-readable status/readout object:

```json
{
  "schema_version": "northstar.kernel.hex.alert.v1",
  "alert_count": 1,
  "alerts": [
    {
      "path": "EgressClient.request_hex",
      "request_id": "egress-hex-001",
      "kind": "response_mismatch",
      "primary": {"http_status": 200},
      "shadow": {"http_status": 201}
    }
  ]
}
```

The actual record also contains the generated alert id, timestamp, full stable
primary/shadow projections, and the schema version above.

## Real path evidence

### Path 1: Sidecar

The test starts a real local Unix socket responder and calls the actual
`SidecarClient.execute_hex()` path.

Input:

```json
{
  "prompt": "real sidecar task",
  "request_id": "sidecar-hex-001"
}
```

Primary output projection:

```json
{
  "request_id": "sidecar-hex-001",
  "status": "ok",
  "text": "sidecar-primary",
  "error": "",
  "errors": [],
  "truncated": false,
  "wire_mode": "unchecked"
}
```

Shadow output projection: identical to the primary projection above.

Mismatch log: `[]`.

Alert record/readout: no journal file was created and
`readout().alert_count == 0`.

### Path 2: Egress

The test starts a real local Unix socket responder and calls the actual
`EgressClient.request_hex()` path.

Input:

```json
{
  "request_id": "egress-hex-001",
  "agent_id": "agent-1",
  "run_id": "run-1",
  "host": "example.test",
  "port": 443,
  "method": "GET",
  "path": "/task",
  "call_id": "call-1"
}
```

Primary output projection:

```json
{
  "request_id": "egress-hex-001",
  "status": "ok",
  "http_status": 200,
  "headers": {"content-type": "text/plain"},
  "body_b64": "aGVsbG8=",
  "truncated": false,
  "deny_code": "",
  "reason": "",
  "errors": []
}
```

Shadow output projection intentionally diverged only in `http_status`:

```json
{
  "request_id": "egress-hex-001",
  "status": "ok",
  "http_status": 201,
  "headers": {"content-type": "text/plain"},
  "body_b64": "aGVsbG8=",
  "truncated": false,
  "deny_code": "",
  "reason": "",
  "errors": []
}
```

Mismatch log: one record with
`request_id=egress-hex-001` and `kind=response_mismatch`.

Alert record/readout: one durable `northstar.kernel.hex.alert.v1` record with
`path=EgressClient.request_hex`; `readout().alert_count == 1`, and the
readout primary/shadow projections preserve HTTP 200 versus 201.

## Verification commands and results

The runtime full suite was run from the component directory, which is required
by existing tests that use component-relative fixtures.

| Command | Exit | Result |
|---|---:|---:|
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_*.py' -q` (from `components/northstar-agent-runtime`) | 0 | 19,791 passed, 0 failed, 25 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_module_layout -q` | 0 | 9 passed, 0 failed, 0 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_hex_invocation_paths.py' -v` | 0 | 2 passed, 0 failed, 0 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_sidecar_client.py' -q` | 0 | 42 passed, 0 failed, 0 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_egress_client.py' -q` | 0 | 15 passed, 0 failed, 0 skipped |
| `PYTHONPATH=components/northstar-agent-runtime:components/northstar-kernel python3 -m unittest discover -s components/northstar-kernel/tests -p 'test_hex_contract.py' -q` | 0 | 7 passed, 0 failed, 0 skipped |
| `python3 -m py_compile hex_integration.py sidecar_client.py egress_client.py tests/test_hex_invocation_paths.py` | 0 | compile passed |
| `git diff --check` | 0 | no whitespace errors |

The first attempted full-suite command from the repository root exited 1 due
to pre-existing relative-path assumptions in the runtime suite. It reported
13 errors and 6 failures from missing component-relative files, plus the
packaging failure for the new module. After adding `hex_integration` to
`pyproject.toml` and rerunning from the documented component directory, the
full authoritative result was 19,791 passed, 0 failed, 25 skipped.
