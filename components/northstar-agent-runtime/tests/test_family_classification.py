"""The runtime's numbered families are classified by what their modules ARE.

BACKGROUND (measured 2026-12-13)
--------------------------------
The runtime ships fifteen numbered families of sibling modules.  Thirteen of
them are **probe** series -- ``crypto_defense_01``, ``input_defense_07``,
``priv_esc_12`` and their siblings -- and two are **scratch-utility**
series: ``ba_01``..``ba_50`` (``ba_01`` is ``add_two``) and ``sm2_01``..
``sm2_30`` (``sm2_01`` is ``reverse_str``).

The documentation generator classified every one of the fifteen under a
single reason, ``numbered-probe-family``, so a reviewer asking "which
modules are probes?" was told about eighty string utilities.  The reason
itself was wrong for them, and the family's own declared reason was never
read by the derivation at all: it was decoration.

THE DISCRIMINATOR
-----------------
A probe module states the shape of the record it emits::

    SCHEMA_PIN = "northstar.crypto-defense-01.v1"

because a probe's output is consumed by something that checks it.  A
scratch generator states no schema: it is a utility, not a contract.

Measured over all fifteen families, the split is exact:

* every one of the thirteen probe families has a schema pin on **every**
  member -- 305 modules, no exceptions;
* the two scratch families have a schema pin on **none** of theirs -- 0 of
  50, and 0 of 30.

Not one probe family has a member without a pin, and not one scratch
family has a member with one.  So the property separates the two kinds
of family completely, and the classification is DERIVED from each module
rather than declared beside it.

WHAT THIS GUARD PINS
---------------------
1. A family's declared reason and the reason its members derive are the
   same -- the declaration cannot drift from the modules.
2. The derivation reads the MODULES: a family declared as scratch whose
   members are probes still derives the probe reason, and the other way
   round.
3. No ``ba_*`` or ``sm2_*`` member carries the probe reason.
4. A module that follows an existing pattern is classified WITHOUT anybody
   adding its name -- a planted ``ba_51`` is scratch, and a planted
   ``ba_52`` that declares a schema pin is a probe.

These live in the runtime component rather than in the repository's
``tests/test_exclusion_reasons.py`` because they are about the RUNTIME's
families, and because the generator they exercise
(``tests/docbuild.py``) is loaded here by file location, the way
``test_runtime_data_files.py`` already loads it.
"""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

COMPONENT = Path(__file__).resolve().parents[1]
RUNTIME = "northstar-agent-runtime"


def _load_docbuild():
    """Import the repository's ``tests/docbuild.py`` module.

    It lives at the repository root's ``tests/`` directory, which is not on
    this component's import path, so it is loaded by file location.  The
    module is registered in ``sys.modules`` first: ``dataclass`` resolves
    the decorated class's module by name, and a module that is not
    registered there raises at decoration time.
    """
    path = COMPONENT.parents[1] / "tests" / "docbuild.py"
    spec = importlib.util.spec_from_file_location("docbuild_under_test", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FamilyClassificationTests(unittest.TestCase):
    """The reason a family carries is the one its modules show."""

    @classmethod
    def setUpClass(cls):
        cls.docbuild = _load_docbuild()

    def test_a_family_s_reason_matches_what_its_members_show(self):
        # A family declares its reason AND derives it from its members.  The
        # two are held to each other here, so a family cannot be *declared* to
        # be a probe series while its modules are scratch utilities (or the
        # other way round).  This is the guard that makes the declared reason
        # meaningful rather than decorative.
        for family in self.docbuild.EXCLUSION_FAMILIES:
            with self.subTest(family=family.name):
                derived = self.docbuild.family_reason(RUNTIME, family)
                self.assertEqual(
                    family.reason,
                    derived,
                    f"family {family.name!r} declares {family.reason!r} but its "
                    f"members show {derived!r}",
                )

    def test_the_reason_is_read_from_the_members_not_from_the_declaration(self):
        # The derivation must read the MODULES.  Two synthetic families over
        # real files prove it: the same stem, declared with opposite reasons,
        # must still derive the same answer -- the one the members show.
        probe_family = self.docbuild.ExclusionFamily(
            "declared_scratch", "crypto_defense", 1, 30,
            self.docbuild.SCRATCH_FAMILY_REASON, "declared as scratch, members are probes.",
        )
        scratch_family = self.docbuild.ExclusionFamily(
            "declared_probe", "ba", 1, 50,
            self.docbuild.PROBE_FAMILY_REASON, "declared as a probe family, members are scratch.",
        )
        self.assertEqual(
            self.docbuild.PROBE_FAMILY_REASON,
            self.docbuild.family_reason(RUNTIME, probe_family),
            "a probe family's members must derive the probe reason whatever the declaration says",
        )
        self.assertEqual(
            self.docbuild.SCRATCH_FAMILY_REASON,
            self.docbuild.family_reason(RUNTIME, scratch_family),
            "a scratch family's members must derive the scratch reason whatever the declaration says",
        )
        # And the same, read module by module.
        self.assertEqual(
            self.docbuild.PROBE_FAMILY_REASON,
            self.docbuild.module_family_reason(RUNTIME, "crypto_defense_01"),
        )
        self.assertEqual(
            self.docbuild.SCRATCH_FAMILY_REASON,
            self.docbuild.module_family_reason(RUNTIME, "ba_01"),
        )

    def test_the_scratch_families_are_not_classified_as_probe_families(self):
        # The defect this guards: the two scratch-utility generators were
        # filed under the probe-family reason, so a reviewer checking "which
        # modules are probes?" was told about 80 utilities.
        for name in ("ba", "sm2"):
            family = self.docbuild.family_members(name)
            self.assertTrue(family, f"family {name!r} must exist")
            for member in family:
                with self.subTest(member=member):
                    kinds = self.docbuild.exclusion_reason_kinds(RUNTIME, member)
                    self.assertIn(
                        self.docbuild.SCRATCH_FAMILY_REASON,
                        kinds,
                        f"{member} is a scratch utility and must not be filed as a probe",
                    )
                    self.assertNotIn(
                        self.docbuild.PROBE_FAMILY_REASON,
                        kinds,
                        f"{member} is a scratch utility and must not carry the probe reason",
                    )

    def test_a_new_scratch_module_is_classified_by_its_members(self):
        # The property the slice exists to have: a module that follows an
        # existing pattern is classified WITHOUT anybody adding its name.
        # A planted ``ba_51`` is classified as scratch because it declares no
        # schema pin; a planted ``ba_52`` that DOES declare one is classified
        # as a probe, because the derivation reads the module.
        #
        # The tree is planted in a temporary directory rather than in the
        # repository, so the guard proves the rule without dirtying the tree
        # it guards.
        docbuild = self.docbuild
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            component = RUNTIME
            target = root / "components" / component
            target.mkdir(parents=True)
            (target / "ba_51.py").write_text(
                '"""ba_51: a scratch utility."""\n\n\ndef helper():\n    return 1\n',
                encoding="utf-8",
            )
            (target / "ba_52.py").write_text(
                '"""ba_52: a probe-shaped module."""\n\n'
                'SCHEMA_PIN = "northstar.ba-52.v1"\n\n\ndef helper():\n    return 1\n',
                encoding="utf-8",
            )
            # The family grows to cover the two new members, exactly as it
            # would when a generator produced another scratch module.
            grown = docbuild.ExclusionFamily(
                "ba", "ba", 51, 52, docbuild.SCRATCH_FAMILY_REASON, "planted family.",
            )
            original_root = docbuild.ROOT
            original_families = docbuild.EXCLUSION_FAMILIES
            try:
                docbuild.ROOT = root
                docbuild.EXCLUSION_FAMILIES = (grown,)
                self.assertEqual(
                    docbuild.SCRATCH_FAMILY_REASON,
                    docbuild.module_family_reason(component, "ba_51"),
                    "a scratch module with no schema pin must derive the scratch reason",
                )
                self.assertEqual(
                    docbuild.PROBE_FAMILY_REASON,
                    docbuild.module_family_reason(component, "ba_52"),
                    "a module that declares a schema pin is a probe, whatever the family says",
                )
                self.assertEqual(
                    docbuild.SCRATCH_FAMILY_REASON,
                    docbuild.exclusion_reason_kinds(component, "ba_51")[0],
                    "a new scratch module must be classified without being named",
                )
                self.assertEqual(
                    docbuild.PROBE_FAMILY_REASON,
                    docbuild.exclusion_reason_kinds(component, "ba_52")[0],
                    "a module that declares a schema pin is a probe, whatever the family says",
                )
                # The family whose members disagree has no single reason, and
                # says so rather than guessing.
                self.assertIsNone(
                    docbuild.family_reason(component, grown),
                    "a family whose members disagree must report no single reason",
                )
            finally:
                docbuild.ROOT = original_root
                docbuild.EXCLUSION_FAMILIES = original_families


if __name__ == "__main__":
    unittest.main()
