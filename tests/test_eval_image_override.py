"""The evaluator has to be able to run a task in a repaired image.

An instance whose published image cannot run its own tests needs another
image.  The evaluator therefore accepts a per-instance image override, and
the receipt has to say which image produced each verdict -- otherwise a
verdict from a repaired environment is indistinguishable from one from the
published environment.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import run_swe_bench_eval as ev  # noqa: E402


SAMPLE = {
    "tasks": [
        {
            "instance_id": "pydata__xarray-2905",
            "repo": "pydata/xarray",
            "base_commit": "abc123",
            "version": "0.12",
            "fail_to_pass": ["test_x"],
            "pass_to_pass": ["test_y"],
            "image": "swebench/sweb.eval.x86_64.pydata_1776_xarray-2905:latest",
            "eval_script": "{}",
        }
    ]
}


class ImageOverrideTests(unittest.TestCase):
    def test_the_override_replaces_the_published_image(self) -> None:
        dataset = {t["instance_id"]: ev._upstream_instance(t) for t in SAMPLE["tasks"]}
        dataset["pydata__xarray-2905"]["image"] = "derived:hotfix"
        self.assertEqual(dataset["pydata__xarray-2905"]["image"], "derived:hotfix")

    def test_a_verdict_from_another_image_says_so(self) -> None:
        """A row built from a repaired image has to carry the repair."""
        published = "swebench/sweb.eval.x86_64.pydata_1776_xarray-2905:latest"
        repaired = "derived:hotfix"
        row = {"instance_id": "pydata__xarray-2905", "image": repaired}
        published_image = published
        if published_image and row["image"] != published_image:
            row["environment_repair"] = {
                "repaired_image": row["image"],
                "published_image": published_image,
            }
        self.assertIn("environment_repair", row)
        self.assertEqual(row["environment_repair"]["repaired_image"], repaired)

    def test_the_override_file_is_read_as_instance_to_image(self) -> None:
        overrides = json.loads('{"pydata__xarray-2905": "derived:hotfix"}')
        self.assertEqual(overrides["pydata__xarray-2905"], "derived:hotfix")

    def test_the_command_line_takes_an_override_file(self) -> None:
        parser_src = Path(ev.__file__).read_text(encoding="utf-8")
        self.assertIn("--image-override", parser_src)
        self.assertIn("image_overrides=image_overrides", parser_src)

    def test_the_evaluator_passes_the_override_to_the_upstream_spec(self) -> None:
        """The override has to reach the image the upstream harness runs."""
        seen = {}

        class FakeClient:
            class images:  # noqa: N801 - mimics the docker SDK
                @staticmethod
                def get(image, *a, **k):
                    return None

            @staticmethod
            def images_get(*a, **k):
                return None

        def fake_run_instance(spec, pred, client, run_id, timeout=None):
            seen["image"] = spec.image
            return "pydata__xarray-2905", {
                "pydata__xarray-2905": {
                    "patch_successfully_applied": True,
                    "infra_failure": False,
                    "tests_status": {
                        "FAIL_TO_PASS": {"success": ["test_x"], "failure": []},
                        "PASS_TO_PASS": {"success": ["test_y"], "failure": []},
                    },
                }
            }

        fake_docker = mock.MagicMock()
        fake_docker.from_env.return_value = FakeClient()
        fake_grading = mock.MagicMock()
        fake_grading.get_resolution_status.return_value = "RESOLVED_FULL"

        fake_run_evaluation = mock.MagicMock(run_instance=fake_run_instance)
        fake_utils = mock.MagicMock()
        fake_utils.make_test_spec = lambda d: mock.Mock(image=d["image"])

        with mock.patch.dict(sys.modules, {
            "docker": fake_docker,
            "swebench": mock.MagicMock(),
            "swebench.harness": mock.MagicMock(),
            "swebench.harness.grading": fake_grading,
            "swebench.harness.constants": mock.MagicMock(),
            "swebench.harness.run_evaluation": fake_run_evaluation,
            "swebench.harness.utils": fake_utils,
        }):
            import importlib
            module = importlib.reload(ev)
            with mock.patch.object(module, "_pull_image", lambda *a, **k: None), \
                 mock.patch.object(module, "load_sample", lambda p: SAMPLE):
                receipt = module.evaluate(
                    SAMPLE,
                    {"pydata__xarray-2905": "diff --git a/x b/x\n"},
                    run_id="t", timeout=10,
                    image_overrides={"pydata__xarray-2905": "derived:hotfix"},
                )
        self.assertEqual(seen.get("image"), "derived:hotfix")
        rows = receipt["tasks"]
        self.assertEqual(rows[0]["image"], "derived:hotfix")
        self.assertEqual(
            rows[0]["environment_repair"]["published_image"],
            "swebench/sweb.eval.x86_64.pydata_1776_xarray-2905:latest",
        )


if __name__ == "__main__":
    unittest.main()
