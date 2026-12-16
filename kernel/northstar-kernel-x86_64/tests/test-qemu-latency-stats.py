#!/usr/bin/env python3
"""Statistics regression tests; no VM is launched and no source is modified."""
import copy
import importlib.util
import json
import math
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("run-qemu-latency-baseline.py")
SPEC = importlib.util.spec_from_file_location("northstar_latency", MODULE_PATH)
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)


def valid_payload():
    return {
        "schema": benchmark.SCHEMA,
        "units": "seconds",
        "samples": [
            {"phase": benchmark.BOOT_PHASE, "seconds": 0.1},
            {"phase": "shell_write_validation", "seconds": 0.2},
            {"phase": benchmark.BOOT_PHASE, "seconds": 0.3},
            {"phase": "cold_persistent_readback", "seconds": 0.4},
            {"phase": benchmark.BOOT_PHASE, "seconds": 0.5},
            {"phase": "disk_full_empty_readback", "seconds": 0.6},
        ],
    }


class LatencyTests(unittest.TestCase):
    def test_nearest_rank_does_not_interpolate(self):
        values = list(range(1, 21))
        self.assertEqual(benchmark.percentile(values, 0.50), 10)
        self.assertEqual(benchmark.percentile(values, 0.95), 19)
        self.assertEqual(benchmark.percentile(values, 0.95), sorted(values)[math.ceil(0.95 * 20) - 1])

    def test_small_samples_clamp_to_order_statistics(self):
        for count in range(1, 20):
            values = list(range(1, count + 1))
            self.assertEqual(benchmark.percentile(values, 0.50), max(1, math.ceil(0.5 * count)))
            self.assertEqual(benchmark.percentile(values, 0.95), max(1, math.ceil(0.95 * count)))
        self.assertEqual(benchmark.percentile([42], 0.50), 42)
        self.assertEqual(benchmark.percentile([42], 0.95), 42)

    def test_percentiles_preserve_slow_outliers(self):
        values = [0.1] * 18 + [100, 101]
        self.assertEqual(benchmark.percentile(values, 0.50), 0.1)
        self.assertEqual(benchmark.percentile(values, 0.95), 100)

    def test_invalid_seconds(self):
        for value in (-1, 0, 180, 181, math.inf, -math.inf, math.nan, True, "1", None):
            with self.subTest(value=value):
                self.assertFalse(benchmark.finite_seconds(value))
        self.assertTrue(benchmark.finite_seconds(0.001))
        self.assertTrue(benchmark.finite_seconds(179.999))

    def test_valid_payload(self):
        self.assertEqual(len(benchmark.validated_records(1, valid_payload())), 6)

    def test_schema_or_units_change_rejected(self):
        for key, value in (("schema", 2), ("units", "ticks")):
            payload = valid_payload()
            payload[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                benchmark.validated_records(1, payload)

    def test_missing_duplicate_and_unknown_phases_rejected(self):
        for mutation in ("missing", "duplicate", "unknown"):
            payload = valid_payload()
            if mutation == "missing":
                payload["samples"].pop()
            elif mutation == "duplicate":
                payload["samples"][2]["phase"] = payload["samples"][1]["phase"]
            else:
                payload["samples"][0]["phase"] = "invented_metric"
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                benchmark.validated_records(1, payload)

    def test_nonfinite_and_extra_samples_rejected(self):
        for mutation in ("nan", "inf", "zero", "negative", "extra"):
            payload = valid_payload()
            if mutation == "extra":
                payload["samples"].append({"phase": benchmark.BOOT_PHASE, "seconds": 0.7})
            else:
                payload["samples"][0]["seconds"] = {"nan": math.nan, "inf": math.inf, "zero": 0, "negative": -1}[mutation]
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                benchmark.validated_records(1, payload)

    def test_validation_does_not_mutate_records(self):
        payload = valid_payload()
        before = copy.deepcopy(payload)
        benchmark.validated_records(1, payload)
        self.assertEqual(payload, before)
        json.dumps(payload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
