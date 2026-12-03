"""The command has to reach the container as it was written.

The environment lives in a conda installation that a plain shell does not
put on the path, so the interpreter that has the packages is not the one
a plain shell finds. The payload therefore runs under a login shell.

The wrapping is worth a check of its own, because every layer of quoting
it goes through is a way for it to fail for a reason that has nothing to
do with the task: a payload that carries a quote of its own can break
out of the wrapping, and the container then runs something else.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import swe_bench_repair as repair  # noqa: E402


class ShellCommandTests(unittest.TestCase):
    def test_the_payload_runs_under_a_login_shell(self):
        command = repair.shell_command("pip uninstall -y pyarrow")
        self.assertIn("/bin/bash -lc", command)
        self.assertIn("pip uninstall -y pyarrow", command)

    def test_a_payload_with_a_quote_of_its_own_is_refused(self):
        with self.assertRaises(ValueError):
            repair.shell_command("echo 'quoted'")

    def test_the_removal_command_is_wrapped(self):
        removals = repair.removal_set(["pyarrow"])
        payload = "; ".join(f"pip uninstall -y {module} || true" for module in removals)
        command = repair.shell_command(payload)
        self.assertIn("pyarrow-hotfix", command)
        self.assertIn("pyarrow", command)


if __name__ == "__main__":
    unittest.main()
