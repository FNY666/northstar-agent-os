# KERNEL-INTEGRATION-06 — supervision status surface and third real path

Branch: `native/kernel-x86_64-v0`  
Base: `0d2995b2edb2fb3f359e483e9d5b72a96c528e24` (`feat: add hex supervision alert lifecycle`)

## Scope

This slice stays on the native branch only. Whole-branch merge remains denied and the big integration remains on hold. It adds a real dashboard-pollable supervision data surface for the existing Hex alert journal and expands the real shadow dual-run coverage by one path.

## Implementation

`HexAlertStore.write_status(path, generated_at, max_age_seconds)` publishes an atomic JSON status file using a same-directory temporary file, `fsync`, and `os.replace`. The file schema is `northstar.kernel.hex.supervision.v1` and has this shape:

```json
{
  "schema_version": "northstar.kernel.hex.supervision.v1",
  "generated_at": 100,
  "max_age_seconds": 300,
  "status": {
    "schema_version": "northstar.kernel.hex.alert.v1",
    "alert_count": 1,
    "latest_alert": {"status": "open"},
    "per_path": {"EgressClient.request_hex": {"total": 1, "open": 1, "acknowledged": 0, "resolved": 0}},
    "freshness": {"latest_occurred_at": 100, "age_seconds": 0, "state": "fresh"},
    "alerts": []
  }
}
```

`HexAlertStore.read_status()` validates the supervision schema and recomputes surface freshness from `generated_at` and `max_age_seconds`; it returns `fresh` when `age_seconds <= max_age_seconds` and `stale` otherwise. Alert freshness remains separately represented inside the nested alert readout.

The additional real path is `SidecarClient.probe_hex()`. Its primary callback invokes the existing `SidecarClient.probe()` operation, which performs the real AF_UNIX round trip. The shadow receives the same Hex v1 envelope. A mismatch is recorded under the distinct path label `SidecarClient.probe_hex`; the primary `SidecarResult` is returned unchanged.

## Required evidence

### 1. Real mismatch -> open alert in status file with freshness

`test_egress_real_socket_mismatch_becomes_alert_and_readout` starts a real AF_UNIX responder and runs `EgressClient.request_hex()` with primary `http_status=200` and shadow `http_status=201`. The result remains primary `http_status=200`; one `response_mismatch` is appended; `readout()` reports one open alert and one open alert under `EgressClient.request_hex`. The test writes a status file with `generated_at=100`, reads it at `now=401`, and verifies the nested status still contains the open alert while the surface freshness state is `stale`.

### 2. Stale readout detection

The same real mismatch test verifies:

```text
status.freshness.generated_at = 100
status.freshness.age_seconds = 301
status.freshness.max_age_seconds = 300
status.freshness.state = stale
```

This is computed by `read_status()`, not trusted from the file.

### 3. Clean run -> zero open alerts

`test_sidecar_real_socket_clean_run_has_no_alert` runs `SidecarClient.execute_hex()` against a real AF_UNIX responder with equal primary/shadow semantic output. No alert journal is created. The published status file has `alert_count=0`, `per_path={}`, and a `fresh` surface state.

### 4. Third real path

`test_sidecar_probe_hex_is_a_third_real_path` runs `SidecarClient.probe_hex()` through the real Unix socket. Primary output is `probe-primary`; the shadow returns `probe-shadow-different`; exactly one mismatch is logged and the durable readout identifies `SidecarClient.probe_hex` as the alert path. The returned primary text remains `probe-primary`.

## Tests and exit evidence

All commands below exited 0.

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_invocation_paths -v
Ran 3 tests ... OK

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_sidecar_client.py' -q
Ran 42 tests ... OK

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_egress_client.py' -q
Ran 15 tests ... OK

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s ../northstar-kernel/tests -p 'test_hex_contract.py' -q
Ran 7 tests ... OK

python3 -m py_compile hex_integration.py sidecar_client.py tests/test_hex_invocation_paths.py
git diff --check
exit 0
```

Full runtime suite, run from `components/northstar-agent-runtime`:

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_*.py' -q
Ran 19792 tests in 300.510s
OK (skipped=25)
```

Therefore the full runtime result is **19,792 passed, 0 failed, 25 skipped**. Existing ResourceWarning output from unrelated tests did not affect the zero exit status.

## Files changed

- `components/northstar-agent-runtime/hex_integration.py`
- `components/northstar-agent-runtime/sidecar_client.py`
- `components/northstar-agent-runtime/tests/test_hex_invocation_paths.py`
- `docs/KERNEL-INTEGRATION-06.md`
