"""The repair has to name the module that actually crashed.

A crash under emulation names a long chain of files; the one that matters
is the last module under ``site-packages``. Picking the wrong one means
removing something harmless and leaving the crash in place.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import swe_bench_repair as repair  # noqa: E402


CRASH_OUTPUT = """
Fatal Python error: Segmentation fault

Current thread 0x00007f (most recent call first):
  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pyarrow/__init__.py", line 65 in <module>
  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pandas/compat/pyarrow.py", line 8 in <module>
  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pandas/compat/__init__.py", line 22 in <module>
  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pandas/__init__.py", line 22 in <module>
  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/_pytest/pathlib.py", line 565 in import_path
"""


class CrashReadingTests(unittest.TestCase):
    def test_the_first_module_in_the_stack_is_the_one_that_crashed(self):
        self.assertEqual(repair.crashing_module(CRASH_OUTPUT), "pyarrow")

    def test_a_stack_that_runs_outward_names_the_crashing_module(self):
        output = (
            '  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pyarrow/__init__.py", line 65 in <module>\n'
            '  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pandas/compat/pyarrow.py", line 8 in <module>\n'
            '  File "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages/pandas/__init__.py", line 22 in <module>\n'
            "Fatal Python error: Segmentation fault\n"
        )
        self.assertEqual(repair.crashing_module(output), "pyarrow")

    def test_output_without_a_crash_names_nothing(self):
        self.assertEqual(repair.crashing_module("collected 458 items\n"), "")

    def test_a_module_outside_site_packages_is_ignored(self):
        output = '  File "/testbed/xarray/core.py", line 3, in <module>\nFatal Python error: Segmentation fault\n'
        self.assertEqual(repair.crashing_module(output), "")


class RepairPlanTests(unittest.TestCase):
    def test_a_known_optional_module_is_removable(self):
        plan = repair.plan_repair(CRASH_OUTPUT)
        self.assertTrue(plan["removable"])
        self.assertIn("pyarrow", plan["action"])

    def test_an_unknown_module_is_not_removable(self):
        output = '  File "/usr/lib/python3.10/site-packages/mystery/thing.py", line 1, in <module>\nFatal Python error: Segmentation fault\n'
        plan = repair.plan_repair(output)
        self.assertFalse(plan["removable"])
        self.assertEqual(plan["action"], "")

    def test_the_derived_image_name_states_what_was_removed(self):
        name = repair.derived_image_name("sweb.eval.x86_64.pydata_1776_xarray-2905:latest", ["pyarrow"])
        self.assertIn("pyarrow", name)
        self.assertIn("xarray-2905", name)


if __name__ == "__main__":
    unittest.main()
