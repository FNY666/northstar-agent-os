"""The module has to stay gone.

``pyarrow-hotfix`` is in the environment because pandas wants it. It
installs a working pyarrow when it is imported, so removing pyarrow alone
leaves an environment that puts the crashing module back on the next
import -- which is exactly what the derived image did.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import swe_bench_repair as repair  # noqa: E402


class RemovalSetTests(unittest.TestCase):
    def test_the_reinstaller_goes_with_the_module(self):
        self.assertEqual(repair.removal_set(["pyarrow"]), ["pyarrow-hotfix", "pyarrow"])

    def test_the_reinstaller_is_removed_first(self):
        removal = repair.removal_set(["pyarrow"])
        self.assertLess(
            removal.index("pyarrow-hotfix"),
            removal.index("pyarrow"),
            "the reinstaller has to go first, or it puts the module back",
        )

    def test_an_unrelated_module_is_left_alone(self):
        self.assertEqual(repair.removal_set(["someothermodule"]), ["someothermodule"])

    def test_the_same_module_is_not_removed_twice(self):
        removal = repair.removal_set(["pyarrow", "pyarrow"])
        self.assertEqual(len([m for m in removal if m == "pyarrow"]), 1)


if __name__ == "__main__":
    unittest.main()
