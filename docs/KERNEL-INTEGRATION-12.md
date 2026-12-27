# KERNEL-INTEGRATION-12 — supervision readout contract hardening

Branch: `native/kernel-x86_64-v0`
Base: `fa28c6912d0f83648fa52e3e7767afcd4ef20f54` (`test: isolate hex supervision publication failures`)

## Scope and rationale

The supervision file is consumed by a dashboard poller. Before this slice, `read_status()` validated the outer supervision envelope and freshness fields, but did not reject a missing, wrong-schema, or structurally incomplete inner alert readout. This slice hardens that consumer contract without changing the publication format or primary Hex behavior.

Whole-branch merge remains denied and the big integration remains on hold.

## Implementation

`HexAlertStore.read_status()` now rejects a status file when:

- the nested readout is not an object or does not use `northstar.kernel.hex.alert.v1`;
- required readout fields are missing: `alert_count`, `latest_alert`, `per_path`, `freshness`, or `alerts`;
- `alert_count` is not a non-negative integer;
- `per_path` or `alerts` is not the expected collection type.

Freshness is still recomputed from the outer `generated_at` and `max_age_seconds`, and valid status files retain the same shape.

## Verification

All commands exited with code 0 from `components/northstar-agent-runtime`:

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_invocation_paths -q
# 5 passed, 0 failed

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

The new negative-control test starts from a valid, automatically published status file, removes a required inner field, and then replaces the inner schema version with an invalid value. Both cases are rejected with deterministic `ValueError` classifications.

The previously completed runtime full-suite evidence remains: **19,794 passed, 0 failed, 25 skipped**.

## Files changed

- `components/northstar-agent-runtime/hex_integration.py`
- `components/northstar-agent-runtime/tests/test_hex_invocation_paths.py`
- `docs/KERNEL-INTEGRATION-12.md`
