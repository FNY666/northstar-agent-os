from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import support  # noqa: F401
from tools.cgroup_v2_evidence import CgroupEvidenceError, collect_cgroup_v2_evidence


class CgroupV2EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "delegated"
        self.cg = self.root / "run-1"
        self.cg.mkdir(parents=True)
        self.write("memory.max", "536870912\n")
        self.write("pids.max", "128\n")
        self.write("cpu.max", "100000 100000\n")
        self.write("memory.events", "low 0\nhigh 1\nmax 0\n oom 0\n")
        self.write("memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n")
        self.write("pids.events", "max 0\n")
        self.write("cgroup.procs", "123\n456\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, value):
        (self.cg / name).write_text(value, encoding="ascii")

    def test_collects_bounded_limits_and_events(self):
        evidence = collect_cgroup_v2_evidence(self.cg, allowed_root=self.root)
        self.assertEqual(evidence.memory_max_bytes, 536870912)
        self.assertEqual(evidence.pids_max, 128)
        self.assertEqual(evidence.cpu_max_percent, 100)
        self.assertEqual(evidence.process_count, 2)
        self.assertEqual(evidence.memory_events["high"], 1)
        self.assertEqual(evidence.as_dict()["cgroup_enforced"], True)

    def test_max_limit_is_refused(self):
        self.write("memory.max", "max\n")
        with self.assertRaises(CgroupEvidenceError):
            collect_cgroup_v2_evidence(self.cg, allowed_root=self.root)

    def test_path_outside_delegated_root_is_refused(self):
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        for name in ("memory.max", "pids.max", "cpu.max", "memory.events", "memory.pressure", "pids.events", "cgroup.procs"):
            (outside / name).write_text("1\n", encoding="ascii")
        with self.assertRaises(CgroupEvidenceError):
            collect_cgroup_v2_evidence(outside, allowed_root=self.root)

    def test_malformed_process_file_is_refused(self):
        self.write("cgroup.procs", "123\nnot-a-pid\n")
        with self.assertRaises(CgroupEvidenceError):
            collect_cgroup_v2_evidence(self.cg, allowed_root=self.root)

    def test_cpu_max_unbounded_is_refused(self):
        self.write("cpu.max", "max 100000\n")
        with self.assertRaises(CgroupEvidenceError):
            collect_cgroup_v2_evidence(self.cg, allowed_root=self.root)

    def test_missing_control_file_is_refused(self):
        (self.cg / "memory.pressure").unlink()
        with self.assertRaises(CgroupEvidenceError):
            collect_cgroup_v2_evidence(self.cg, allowed_root=self.root)


if __name__ == "__main__":
    unittest.main()
