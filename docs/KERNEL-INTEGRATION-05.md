# KERNEL-INTEGRATION-05 Evidence

## Scope

Slice 5 connects the Slice 4 Hex mismatch journal to an operator/supervision
readout and implements the real-task handling flow:

```text
mismatch -> open alert -> operator-visible readout -> acknowledged -> resolved
```

The implementation continues to use the same append-only JSONL alert journal;
state transitions are additional immutable records, not in-place mutation and
not a second ledger.

## Supervision status surface

`HexAlertStore.readout()` returns machine-readable status suitable for polling:

- `alert_count`
- `latest_alert`
- `per_path` counts for `total`, `open`, `acknowledged`, and `resolved`
- `freshness.latest_occurred_at`
- `freshness.age_seconds`
- `freshness.state` (`none`, `fresh`, or `stale`)
- current alert projections in `alerts`

Freshness is computed against the caller-supplied `now` in tests or wall-clock
seconds in normal use; an alert age of at most 300 seconds is `fresh`.

## Real-task mismatch handling evidence

The test invokes the real `EgressClient.request_hex()` path through a real local
Unix socket. The primary sidecar response has `http_status=200`; the shadow
response intentionally has `http_status=201`.

Primary result returned to the caller:

```json
{
  "status": "ok",
  "http_status": 200,
  "body": "hello"
}
```

The primary result remains unchanged through every alert operation.

Initial operator-visible readout:

```json
{
  "alert_count": 1,
  "latest_alert": {"status": "open", "request_id": "egress-hex-001"},
  "per_path": {
    "EgressClient.request_hex": {
      "total": 1,
      "open": 1,
      "acknowledged": 0,
      "resolved": 0
    }
  },
  "freshness": {"state": "fresh"}
}
```

The test then performs:

1. `acknowledge(alert_id, operator_id="operator-1", note="reviewed")`
   - Appends one `state_transition` audit record.
   - New status: `acknowledged`.
2. `resolve(alert_id, operator_id="operator-1", note="shadow corrected")`
   - Appends one additional `state_transition` audit record.
   - New status: `resolved`.

Final readout:

```json
{
  "alert_count": 1,
  "latest_alert": {"status": "resolved", "request_id": "egress-hex-001"},
  "per_path": {
    "EgressClient.request_hex": {
      "total": 1,
      "open": 0,
      "acknowledged": 0,
      "resolved": 1
    }
  }
}
```

The journal contained exactly three records: the original `open` alert,
one `acknowledge` audit record, and one `resolve` audit record.

The Sidecar clean-run path was also exercised with a real Unix socket. It
returned matching primary/shadow output, created no journal, and exposed
`alert_count=0`.

Invalid state transitions are rejected by the store: only `open ->
acknowledged -> resolved` is accepted. Repeated acknowledgement or resolution
cannot create a second state transition.

## Verification commands and results

Commands ran from `components/northstar-agent-runtime` unless noted.

| Command | Exit | Result |
|---|---:|---:|
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_hex_invocation_paths.py' -v` | 0 | 2 passed, 0 failed, 0 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_sidecar_client.py' -q` | 0 | 42 passed, 0 failed, 0 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_egress_client.py' -q` | 0 | 15 passed, 0 failed, 0 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s ../northstar-kernel/tests -p 'test_hex_contract.py' -q` | 0 | 7 passed, 0 failed, 0 skipped |
| `PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_*.py' -q` | 0 | 19,791 passed, 0 failed, 25 skipped |
| `python3 -m py_compile hex_integration.py sidecar_client.py egress_client.py tests/test_hex_invocation_paths.py` | 0 | passed |
| `git diff --check` | 0 | passed |

The focused test proves both the transition sequence and that the primary
result remains `http_status=200` after mismatch recording, acknowledgement, and
resolution.
