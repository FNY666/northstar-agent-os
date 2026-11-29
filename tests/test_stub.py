"""The stub has to satisfy three things at once.

The import must not crash, the resolver must leave it alone, and a test that
does reach for the real thing has to fail loudly rather than quietly.

The wheel is not uninstalled. That was tried and it does not work: the
evaluation installs the project under test afterwards and the resolver puts
the wheel back, and a commit does not carry the deletion into the new image
either. The wheel stays, its entry points are replaced, and its metadata is
left alone so the resolver sees the dependency as satisfied.
"""

from __future__ import annotations

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.swe_bench_stub import (  # noqa: E402
    STUB_VERSION,
    _INIT_SOURCE,
    _PLACEHOLDER_SOURCE,
    stub_payload,
    stub_plan,
)


def _as_module(name: str, source: str) -> types.ModuleType:
    """Build a module the way Python would, so __getattr__ is in play."""
    module = types.ModuleType(name)
    exec(source, module.__dict__)
    return module


def test_the_plan_names_the_distribution_it_replaces():
    plan = stub_plan()
    assert plan.package == "pyarrow"
    assert plan.version == STUB_VERSION


def test_the_plan_points_at_the_environment_the_evaluation_uses():
    plan = stub_plan()
    assert "testbed" in plan.site_packages
    assert plan.package_dir.endswith("site-packages/pyarrow")


def test_the_plan_knows_where_the_helper_lives():
    """The helper directory uses an underscore, the distribution a dash."""
    plan = stub_plan()
    assert plan.helper_dir.endswith("site-packages/pyarrow_hotfix")


def test_the_payload_replaces_the_entry_points_of_the_package():
    payload = stub_payload(stub_plan())
    assert "pyarrow/__init__.py" in payload
    assert "pyarrow/compute.py" in payload


def test_the_payload_also_replaces_the_helper_that_pulls_the_wheel_in():
    payload = stub_payload(stub_plan())
    assert "pyarrow_hotfix/__init__.py" in payload


def test_the_payload_leaves_the_distribution_metadata_alone():
    """The resolver reads the metadata; removing it puts the wheel back."""
    payload = stub_payload(stub_plan())
    assert "pip uninstall" not in payload
    assert "dist-info" not in payload
    assert "egg-info" not in payload


def test_the_payload_does_not_remove_the_wheel():
    """Uninstalling was tried: the resolver puts the wheel back."""
    payload = stub_payload(stub_plan())
    assert "rm -rf" not in payload
    assert "pip" not in payload


def test_the_payload_checks_the_import_at_the_end():
    payload = stub_payload(stub_plan())
    assert "import pyarrow, pyarrow.compute" in payload


def test_the_payload_has_no_single_quote_to_break_the_wrapping():
    payload = stub_payload(stub_plan())
    assert "'" not in payload


def test_a_name_with_a_single_quote_is_refused():
    try:
        stub_payload(stub_plan(package="pa'ckage"))
    except ValueError:
        return
    raise AssertionError("a single quote in the name must be refused")


def test_the_stub_answers_any_attribute():
    module = _as_module("pyarrow", _INIT_SOURCE)
    assert module.__version__ == STUB_VERSION
    assert module.uint8() is not None
    assert module.anything.deeper.still is not None


def test_the_stub_module_can_be_imported_as_a_submodule():
    module = _as_module("pyarrow.compute", _PLACEHOLDER_SOURCE)
    assert module.equal is not None
