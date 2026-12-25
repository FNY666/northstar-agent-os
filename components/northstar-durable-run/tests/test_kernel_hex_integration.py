import json
import sys
import tempfile
import unittest
from pathlib import Path

COMPONENT_ROOT = Path(__file__).resolve().parents[1]
KERNEL_ROOT = COMPONENT_ROOT.parent / "northstar-kernel"
HOST_ROOT = COMPONENT_ROOT.parent / "northstar-host"
CONTRACT_ROOT = COMPONENT_ROOT.parent / "northstar-run-contract"
sys.path.insert(0, str(COMPONENT_ROOT))
sys.path.insert(0, str(KERNEL_ROOT))
sys.path.insert(0, str(HOST_ROOT))
sys.path.insert(0, str(CONTRACT_ROOT))

from action_gateway import ActionGateway, ToolCall, ToolSpec, digest_arguments  # noqa: E402
from authorization import HostPolicy, authorize_run  # noqa: E402
from binding import sign_binding, verify_binding  # noqa: E402

AUTH_SECRET = b"hex-integration-auth"
BINDING_SECRET = b"hex-integration-binding"
APPROVAL_SECRET = b"hex-integration-approval"


def run_request():
    return {
        "schema_version": "northstar.run.v1",
        "run_id": "run-hex-001",
        "actor_id": "actor-hex-001",
        "workspace_id": "workspace-hex-001",
        "task_kind": "implementation",
        "prompt": "Read the real Hex integration fixture.",
        "timeout_ms": 10_000,
        "requested_capabilities": ["workspace:read"],
        "parent_run_id": None,
    }


def authorization_token(run):
    binding = {
        "schema_version": run["schema_version"],
        "run_id": run["run_id"],
        "actor_id": run["actor_id"],
        "workspace_id": run["workspace_id"],
        "expires_at": 2_000,
    }
    verified = verify_binding(
        sign_binding(binding, BINDING_SECRET), BINDING_SECRET, now=1_000
    )
    return authorize_run(
        run,
        verified,
        HostPolicy.from_mapping("policy-hex-1", {run["actor_id"]: ["workspace:read"]}),
        now=1_000,
        secret=AUTH_SECRET,
        grant_ttl_seconds=300,
    )


def call_for(run, arguments, key):
    return ToolCall.from_dict(
        {
            "schema_version": "northstar.tool-call.v1",
            "task_id": "task-hex-001",
            "thread_id": "thread-hex-001",
            "run_id": run["run_id"],
            "step_id": "hex-read",
            "actor_id": run["actor_id"],
            "workspace_id": run["workspace_id"],
            "trace_id": "trace-hex-001",
            "tool_name": "workspace.read_file",
            "resource_id": run["workspace_id"],
            "requested_scope": ["workspace:read"],
            "arguments_digest": digest_arguments(arguments),
            "idempotency_key": key,
            "deadline_at": 1_900,
        }
    )


class RealHexInvocationTests(unittest.TestCase):
    def test_real_executor_uses_v1_and_matching_kernel_shadow(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "real-input.json"
            target.write_text(json.dumps({"task": "real", "value": 42}), encoding="utf-8")
            real_input = {"path": str(target)}
            calls = []

            def read_real(arguments):
                calls.append(("primary", dict(arguments)))
                return {"text": target.read_text(encoding="utf-8")}

            def kernel_shadow(envelope):
                calls.append(("shadow", envelope["payload"]["arguments"]))
                path = envelope["payload"]["arguments"]["path"]
                return {"text": Path(path).read_text(encoding="utf-8")}

            mismatch_log = []
            gateway = ActionGateway(
                approval_secret=APPROVAL_SECRET,
                kernel_shadow=kernel_shadow,
                hex_mismatch_log=mismatch_log,
            )
            gateway.register(
                ToolSpec(
                    name="workspace.read_file",
                    required_capability="workspace:read",
                    required_scope="workspace:read",
                    resource_kind="workspace",
                    risk_level="low",
                    executor=read_real,
                )
            )
            run = run_request()
            result = gateway.execute(
                call_for(run, real_input, "hex-call-001"),
                real_input,
                authorization_token=authorization_token(run),
                authorization_secret=AUTH_SECRET,
                current_policy_revision="policy-hex-1",
                now=1_001,
                run=run,
            )

            self.assertEqual(result.output, {"text": target.read_text(encoding="utf-8")})
            self.assertEqual([kind for kind, _ in calls], ["primary", "shadow"])
            self.assertEqual(mismatch_log, [])
            self.assertEqual(calls[0][1], calls[1][1])

    def test_shadow_failure_preserves_real_primary_output_and_logs(self):
        real_input = {"path": "real-task-input"}
        primary_calls = []

        def read_real(arguments):
            primary_calls.append(arguments)
            return {"text": "primary-output"}

        def failing_shadow(_envelope):
            raise RuntimeError("kernel shadow unavailable")

        mismatch_log = []
        gateway = ActionGateway(
            approval_secret=APPROVAL_SECRET,
            kernel_shadow=failing_shadow,
            hex_mismatch_log=mismatch_log,
        )
        gateway.register(
            ToolSpec(
                name="workspace.read_file",
                required_capability="workspace:read",
                required_scope="workspace:read",
                resource_kind="workspace",
                risk_level="low",
                executor=read_real,
            )
        )
        run = run_request()
        result = gateway.execute(
            call_for(run, real_input, "hex-call-002"),
            real_input,
            authorization_token=authorization_token(run),
            authorization_secret=AUTH_SECRET,
            current_policy_revision="policy-hex-1",
            now=1_001,
            run=run,
        )

        self.assertEqual(result.output, {"text": "primary-output"})
        self.assertEqual(primary_calls, [real_input])
        self.assertEqual(mismatch_log[0]["kind"], "corrupt_response")
        self.assertEqual(mismatch_log[0]["request_id"], "hex-call-002")


if __name__ == "__main__":
    unittest.main()
