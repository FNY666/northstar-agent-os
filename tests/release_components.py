"""The set of components that ship a wheel, DERIVED from the tree.

The released set was enumerated by hand in five places -- the release
workflow's readiness gate, its wheel build, the install-smoke script,
``tests/release_check.py`` and ``tests/test_release.py`` -- and one of
those enumerations was already wrong: ``tests/release_check.py`` listed
**five** components while the release workflow published **six**.
``northstar-run-evidence`` was built, wheel-installed and published, and
no version check covered it.

A hand-written list is a claim, and a claim that is checked in one place
and not the other is a claim that has already gone stale.  So the set
lives here, once, and is DERIVED: a component that ships a wheel is a
component directory with a ``pyproject.toml`` that declares a build
system.  A component added later joins the released set without anyone
editing a list, and a component removed from the tree leaves the set.

Derivation is not a substitute for the gate that checks the sites agree.
It is the other half: this module says what the set IS, and
``scripts/check-release-component-set.py`` says that every site that
publishes a wheel agrees with it.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: The directory the components live in.
COMPONENT_DIR = ROOT / "components"


def components(root: Path | None = None) -> list[str]:
    """Every component that ships a wheel, DERIVED from the tree.

    A component ships a wheel when its directory carries a
    ``pyproject.toml``.  The two sidecars -- ``northstar-codex-sidecar``
    and ``northstar-egress-sidecar`` -- carry none: they are scripts,
    not distributions, and they are never built and never published.

    The list is sorted, so two sites that read it produce the same
    order and a difference between them is a real difference rather
    than a reordering.
    """
    base = COMPONENT_DIR if root is None else Path(root) / "components"
    if not base.is_dir():
        return []
    return sorted(
        path.parent.name for path in base.glob("*/pyproject.toml")
    )


def component_names(root: Path | None = None) -> set[str]:
    """The derived set, as a set."""
    return set(components(root))
