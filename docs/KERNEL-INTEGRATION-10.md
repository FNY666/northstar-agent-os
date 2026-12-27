# KERNEL-INTEGRATION-10 — automatic supervision status publication

Branch: `native/kernel-x86_64-v0`  
Base: `ebb33c0bb8a4b2cd4cbb1800cdd10b6fb55a26a5` (`feat: extend rust hex shadow to egress`)

## Scope and rationale

No explicit post-Slice-9 roadmap document exists. The highest-value minimal next step was to remove the manual status-publication gap: a real mismatch previously required a caller to invoke `write_status()` after the Hex operation. This slice makes the supervision data surface live when a `HexAlertStore` is configured with `status_path`.

Whole-branch merge remains denied and the big integration remains on hold.

## Implementation

`HexAlertStore` remains backward compatible:

```python
HexAlertStore(alert_path)
```

continues to work unchanged. The new optional configuration is:

```python
HexAlertStore(
    alert_path,
    status_path=status_path,
    status_max_age_seconds=300,
)
```

Behavior:

1. Constructor validation rejects a non-positive or non-integer status TTL.
2. A configured store atomically publishes an initial supervision status with zero alerts.
3. Every appended alert or lifecycle transition automatically republishes the status file.
4. Status publication continues to use the existing temporary-file + `fsync` + `os.replace` path.
5. A status publication failure is isolated: it does not change the alert journal result and does not alter the primary Hex result.

## Real-path evidence

`test_hex_invocation_paths.py` now verifies automatic publication through real AF_UNIX paths:

- Clean Sidecar run creates a status file with schema `northstar.kernel.hex.supervision.v1`, `alert_count=0`, empty `per_path`, and fresh surface state without an explicit `write_status()` call.
- Real Egress mismatch (`http_status=200` primary versus `201` shadow) returns the unchanged primary result and automatically publishes one open alert in the status file.
- The test then rewrites `generated_at=100` to prove stale detection remains `stale` at `now=401`.
- Acknowledge and resolve transitions automatically update the live status file to `resolved`.
- Existing clean/mismatch/third-path behavior remains covered.

## Verification

Focused checks, all exit code 0:

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_invocation_paths -v
# 3 passed, 0 failed

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_sidecar_client.py' -q
# 42 passed, 0 failed

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_egress_client.py' -q
# 15 passed, 0 failed

PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s ../northstar-kernel/tests -p 'test_hex_contract.py' -q
# 7 passed, 0 failed

python3 -m py_compile hex_integration.py tests/test_hex_invocation_paths.py
git diff --check
# both passed
```

Full runtime suite, from `components/northstar-agent-runtime`:

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest discover -s tests -p 'test_*.py' -q
Ran 19794 tests in 312.234s
OK (skipped=25)
```

Final full-suite result: **19,794 passed, 0 failed, 25 skipped**.

## Files changed

- `components/northstar-agent-runtime/hex_integration.py`
- `components/northstar-agent-runtime/tests/test_hex_invocation_paths.py`
- `docs/KERNEL-INTEGRATION-10.md`
