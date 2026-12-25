# KERNEL-INTEGRATION-03 Evidence

## Scope

This slice wires the existing real `ActionGateway.execute()` tool path to the
unified `northstar.kernel.hex.v1` envelope. The existing registered executor
remains the primary operation after all existing authorization, capability,
allowlist, idempotency, timelock, and binary-pin checks. A caller may bind a
`kernel_shadow` callback; it receives the exact same validated envelope and
cannot replace the primary result. No business authorization or tool policy was
changed.

There is no literal repository symbol named `HexTool`; the selected real Hex
call point is the existing Northstar durable-run tool gateway, whose
`spec.executor(arguments)` is the actual registered-tool invocation.

## Real invocation evidence

The focused test uses a temporary real JSON file as the task input and reads it
from both paths:

```json
{"path": "/tmp/<test-temporary-directory>/real-input.json"}
```

The file contents used by the test are:

```json
{"task": "real", "value": 42}
```

The v1 request envelope contains `version: 1`, request id
`hex-call-001`, operation `workspace.read_file`, and payload fields
`task_id`, `run_id`, `actor_id`, `workspace_id`, and the exact `arguments`
object above. `payload_sha` is generated and validated by
`northstar.kernel.hex.v1`.

Primary output:

```json
{"text": "{\"task\": \"real\", \"value\": 42}"}
```

Shadow output:

```json
{"text": "{\"task\": \"real\", \"value\": 42}"}
```

The primary executor and shadow both performed a real file read against the
same task input. The mismatch log was exactly `[]` for the matching run.

A second real invocation used request id `hex-call-002` and an unavailable
shadow. The primary output remained:

```json
{"text": "primary-output"}
```

The recorded mismatch was structured with `kind: "corrupt_response"` and
`request_id: "hex-call-002"`; the shadow exception did not replace or mutate
the primary output.

## Verification commands and results

All commands were run from the repository root. Each command exited 0.

| Command | Exit | Result |
|---|---:|---:|
| `PYTHONPATH=. python3 -m unittest discover -s components/northstar-durable-run/tests -p 'test_kernel_hex_integration.py' -v` | 0 | 2 passed, 0 failed, 0 skipped |
| `PYTHONPATH=. python3 -m unittest discover -s components/northstar-durable-run/tests -p 'test_action_gateway.py' -q` | 0 | 23 passed, 0 failed, 0 skipped |
| `PYTHONPATH=. python3 -m unittest discover -s components/northstar-kernel/tests -p 'test_hex_contract.py' -q` | 0 | 7 passed, 0 failed, 0 skipped |
| `python3 -m py_compile components/northstar-durable-run/action_gateway.py components/northstar-durable-run/tests/test_kernel_hex_integration.py` | 0 | compile passed |
| `git diff --check` | 0 | no whitespace errors |

The initial compatibility check before the lazy-import fix had 2 focused
passes and then failed to import the standalone ActionGateway suite because the
kernel component was not on that suite's `PYTHONPATH`. The fix made the Hex
contract import lazy and only required when a shadow is bound; the final run
above is the authoritative result.

## Boundary

This slice proves the real Python durable-run tool invocation and the v1
transport/shadow behavior. It does not claim that the Python callback itself is
an x86_64 QEMU kernel syscall. The Rust contract remains type-checked and
tested in the prior slice; a native kernel FFI/boot invocation is outside this
minimal call-point adapter.
