from __future__ import annotations

import copy
import json
import math
import random
import unittest

import support  # noqa: F401
from tools.deterministic_kernel import KernelState
from tools.kernel_snapshot import (
    SnapshotError,
    SnapshotCorrupt,
    build_snapshot,
    canonical_snapshot_bytes,
    canonical_state_bytes,
    snapshot_from_dict,
    state_digest,
    state_from_dict,
    state_to_dict,
)


_HEX = "0123456789abcdef"


def digest(ch: str) -> str:
    return "sha256:" + ch * 64


def valid_state(rng: random.Random, index: int) -> KernelState:
    n_steps = rng.randrange(0, 8)
    steps = {}
    plans = {}
    results = {}
    for step_number in range(n_steps):
        step_id = f"步骤-{index}-{step_number}-😀"
        status = rng.choice(("planned", "started", "completed", "failed"))
        steps[step_id] = status
        plans[step_id] = digest(_HEX[step_number % len(_HEX)])
        if status == "completed":
            results[step_id] = {
                "exit_code": 0,
                "nested": [index, step_number, {"unicode": "中文/é/\u2603"}],
                "empty": {},
            }
    return KernelState(
        run_id=f"run-{index}-边界",
        status=rng.choice(("running", "waiting", "finished")),
        sequence=rng.randrange(0, 10**9),
        steps=steps,
        completed_results=results,
        plan_digests=plans,
    )


def random_json_value(rng: random.Random, depth: int = 0):
    if depth >= 3:
        return rng.choice((None, True, False, 0, -1, "x", "中文"))
    choice = rng.randrange(8)
    if choice == 0:
        return None
    if choice == 1:
        return rng.choice((True, False))
    if choice == 2:
        return rng.randrange(-1000, 1000)
    if choice == 3:
        return rng.choice(("", "x", "中文", "line\ntext", "\u0000"))
    if choice == 4:
        return [random_json_value(rng, depth + 1) for _ in range(rng.randrange(4))]
    if choice == 5:
        return {
            str(rng.randrange(5)): random_json_value(rng, depth + 1)
            for _ in range(rng.randrange(4))
        }
    if choice == 6:
        return float("nan")
    return float("inf")


class KernelSnapshotFuzzTests(unittest.TestCase):
    def test_valid_state_round_trip_property(self):
        rng = random.Random(0x4E5354415253)
        for index in range(500):
            with self.subTest(index=index):
                state = valid_state(rng, index)
                raw = state_to_dict(state)
                restored = state_from_dict(raw)
                self.assertEqual(restored, state)
                self.assertEqual(canonical_state_bytes(restored), canonical_state_bytes(state))
                self.assertEqual(state_digest(restored), state_digest(state))

    def test_mapping_insertion_order_never_changes_digest(self):
        rng = random.Random(0xC0FFEE)
        for index in range(300):
            state = valid_state(rng, index)
            raw = state_to_dict(state)
            shuffled = copy.deepcopy(raw)
            for field in ("steps", "completed_results", "plan_digests"):
                items = list(shuffled[field].items())
                rng.shuffle(items)
                shuffled[field] = dict(items)
            self.assertEqual(
                canonical_state_bytes(state),
                canonical_state_bytes(state_from_dict(shuffled)),
            )

    def test_snapshot_mutation_fuzz_is_fail_closed(self):
        rng = random.Random(0x534E4150)
        for index in range(300):
            state = valid_state(rng, index)
            snapshot = build_snapshot(state.run_id, state, digest("a"))
            mutated = snapshot.as_dict()
            field = rng.choice((
                "schema", "run_id", "sequence", "last_event_digest",
                "state_digest", "snapshot_digest", "state",
            ))
            if field == "state":
                mutated["state"] = random_json_value(rng)
            elif field == "sequence":
                mutated[field] = rng.choice((-1, True, "1", rng.randrange(10**12)))
            elif field == "schema":
                mutated[field] = rng.choice((None, "", "future.snapshot.v9", 1))
            elif field in {"run_id", "last_event_digest", "state_digest", "snapshot_digest"}:
                mutated[field] = random_json_value(rng)
            try:
                parsed = snapshot_from_dict(mutated)
            except SnapshotError:
                continue
            except Exception as exc:  # parser must not leak an unclassified failure
                self.fail(f"unexpected {type(exc).__name__} at mutation {index}: {exc}")
            else:
                self.assertEqual(parsed.as_dict(), snapshot.as_dict())

    def test_arbitrary_json_state_inputs_never_escape_error_taxonomy(self):
        rng = random.Random(0x5354415445)
        for index in range(500):
            raw = random_json_value(rng)
            try:
                state_from_dict(raw)
            except SnapshotError:
                pass
            except Exception as exc:
                self.fail(f"unexpected {type(exc).__name__} for input {index}: {exc}")

    def test_boundary_json_values_are_rejected_without_digest_drift(self):
        state = KernelState(
            run_id="r",
            status="running",
            sequence=0,
            steps={},
            completed_results={},
            plan_digests={},
        )
        self.assertEqual(state_from_dict(state_to_dict(state)), state)
        for value in (math.nan, math.inf, -math.inf, object()):
            raw = state_to_dict(state)
            raw["completed_results"] = {"none": value}
            with self.subTest(value=repr(value)):
                with self.assertRaises(SnapshotCorrupt):
                    state_from_dict(raw)


if __name__ == "__main__":
    unittest.main()
