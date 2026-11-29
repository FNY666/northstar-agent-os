"""The build has to stub the wheel that crashed, and check that it worked.

Three defects lived here and none of them was caught by a test:

* the target handed to the stub was the helper package that puts the wheel
  back, so the crashing wheel was never stubbed and the image still crashed;
* a payload that failed was committed anyway, because the exit status of the
  container was never read;
* the verification imported the project under test as well, which under
  emulation takes minutes and hides the crash behind a timeout.

The tests below pin each of those down.
"""

from __future__ import annotations

import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import swe_bench_repair as repair  # noqa: E402
from scripts.swe_bench_stub import stub_payload, stub_plan  # noqa: E402


class _FakeContainer:
    """A container that records what was done to it."""

    def __init__(self, status: int = 0):
        self.status = status
        self.committed: dict[str, str] | None = None
        self.removed = False

    def wait(self, timeout: int | None = None):
        return {"StatusCode": self.status}

    def commit(self, repository: str, tag: str | None = None):
        self.committed = {"repository": repository, "tag": tag}
        return types.SimpleNamespace(id="committed")

    def remove(self, force: bool = False):
        self.removed = True


class _FakeImages:
    def __init__(self, client: _FakeClient):
        self.client = client
        self.removed: list[str] = []

    def get(self, name: str):
        if name in self.client.existing:
            return types.SimpleNamespace(id=name)
        raise KeyError(name)

    def remove(self, name: str, force: bool = False):
        self.removed.append(name)


class _FakeContainers:
    def __init__(self, client: _FakeClient):
        self.client = client
        self.commands: list[str] = []
        self.containers: list[_FakeContainer] = []

    def run(self, image: str, command: str, **kwargs):
        self.commands.append(command)
        if self.client.run_raises:
            raise RuntimeError("the interpreter crashed")
        container = _FakeContainer(status=self.client.run_status)
        self.containers.append(container)
        return container


class _FakeClient:
    def __init__(self, run_status: int = 0, run_raises: bool = False):
        self.existing: set[str] = set()
        self.run_status = run_status
        self.run_raises = run_raises
        self.api = types.SimpleNamespace(timeout=60)
        self.containers = _FakeContainers(self)
        self.images = _FakeImages(self)

    @property
    def built(self) -> list[_FakeContainer]:
        return self.containers.containers


class StubTargetTests(unittest.TestCase):
    def test_the_crashing_wheel_is_the_target_not_the_helper(self):
        """The helper comes first in the removal set, and is not the target."""
        removals = repair.removal_set(["pyarrow"])
        self.assertEqual(removals[0], "pyarrow-hotfix")

        client = _FakeClient()
        repair.build_derived_image(
            "sweb.eval.x86_64.pydata_1776_xarray-2905:latest",
            ["pyarrow"],
            client=client,
        )

        payload = client.containers.commands[0]
        self.assertIn("pyarrow/__init__.py", payload)
        self.assertIn("pyarrow_hotfix/__init__.py", payload)

    def test_the_stub_of_the_wheel_is_built_from_the_crashing_module(self):
        plan = stub_plan(package="pyarrow")
        payload = stub_payload(plan)
        self.assertIn("pyarrow/__init__.py", payload)


class ExitStatusTests(unittest.TestCase):
    def test_a_failed_payload_is_not_committed(self):
        client = _FakeClient(run_status=1)
        with self.assertRaises(RuntimeError) as caught:
            repair.build_derived_image(
                "sweb.eval.x86_64.pydata_1776_xarray-2905:latest",
                ["pyarrow"],
                client=client,
            )
        self.assertIn("failed with status 1", str(caught.exception))
        for container in client.built:
            self.assertIsNone(container.committed)

    def test_a_successful_payload_is_committed(self):
        client = _FakeClient(run_status=0)
        repair.build_derived_image(
            "sweb.eval.x86_64.pydata_1776_xarray-2905:latest",
            ["pyarrow"],
            client=client,
        )
        self.assertIsNotNone(client.built[0].committed)


class VerificationTests(unittest.TestCase):
    def test_the_verification_imports_the_package_that_wanted_the_wheel(self):
        """Importing the project under test takes minutes under emulation."""
        client = _FakeClient()
        repair.verify_derived_image(
            "sweb.eval.x86_64.pydata_1776_xarray-2905-latest-pyarrow-hotfix-pyarrow",
            client=client,
        )
        self.assertIn("import pandas", client.containers.commands[0])
        self.assertNotIn("xarray", client.containers.commands[0])

    def test_a_crash_in_the_verification_is_a_failure(self):
        client = _FakeClient(run_raises=True)
        self.assertFalse(
            repair.verify_derived_image("some-image", client=client)
        )


if __name__ == "__main__":
    unittest.main()
