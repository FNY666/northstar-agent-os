# KERNEL-INTEGRATION-11 — supervision publication failure isolation

Branch: `native/kernel-x86_64-v0`
Base: `cc5a0839654d02aadf7db791cfff60de25fb0908` (`feat: auto-publish hex supervision status`)

## Scope and rationale

No explicit post-Slice-10 roadmap document exists. Slice 10 made supervision status publication automatic, and its implementation already isolates publication errors from the alert journal and primary Hex result. This slice adds real-path regression evidence for that safety boundary rather than expanding product behavior.

Whole-branch merge remains denied and the big integration remains on hold.

## Verification scenario

`test_egress_status_publication_failure_preserves_primary_and_alert` uses the real `EgressClient.request_hex()` AF_UNIX path with an injected `HexAlertStore.write_status()` `OSError`:

- the configured store tolerates the initial status publication failure;
- the primary Egress response remains `status=ok`, `http_status=200`;
- the shadow mismatch is still returned in `mismatch_log`;
- the alert journal still contains exactly one alert record;
- no partial status file is exposed.

This verifies that supervision publication is best effort and cannot alter the primary result or durable mismatch alert behavior.

## Verification

All commands exited with code 0 from `components/northstar-agent-runtime`:

```text
PYTHONPATH=.:../northstar-kernel python3 -m unittest tests.test_hex_invocation_paths -q
# 4 passed, 0 failed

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

The previously completed Slice 10 full runtime result remains: **19,794 passed, 0 failed, 25 skipped**. This slice changes only regression coverage and documentation; it does not alter runtime behavior.

## Files changed

- `components/northstar-agent-runtime/tests/test_hex_invocation_paths.py`
- `docs/KERNEL-INTEGRATION-11.md`
