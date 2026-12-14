#!/usr/bin/env python3
"""Check that every rule in .semgrep/northstar-security.yml can FIRE.

A rule that cannot fire on a planted defect proves nothing: it passes the
scan whether the repository is sound or broken. Each rule therefore gets a
small file carrying the defect it is written to catch, and the rule must
report it.

The plants live here, not in the repository, and the scan runs over them in a
temporary directory. Nothing is written into the tree.

Run: python3 scripts/check-semgrep-rules-can-fire.py
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / ".semgrep" / "northstar-security.yml"
SEMGREP = shutil.which("semgrep") or "/tmp/auditvenv/bin/semgrep"

#: The external tools this gate needs to do its job.
#:
#: The gate PLANTS a defect per rule and asks semgrep whether the rule
#: reports it, so without the semgrep binary the gate can measure
#: nothing -- it cannot plant-and-check anything at all.
#:
#: The list is declared HERE, in the script that needs the tools, and
#: `scripts/check-ci-workflow-contracts.py` READS it.  A workflow that
#: runs this gate must make these tools available, and a requirement
#: written here is a requirement a machine can check -- which is the
#: only kind that does not go stale.
REQUIRED_TOOLS = ("semgrep",)

# rule id -> (plant source, the line the finding must land on)
PLANTS: dict[str, tuple[str, int | tuple[int, ...]]] = {
    # The rule fires on a control assigned the DISABLING STRING. Every
    # shape that has to be caught is planted, because a rule that covers
    # only some of its own shapes is a rule that measures part of what it
    # claims: a plain assignment, an annotated default, and the attribute
    # form (`self.x = 'off'`), which is what the AST form matched and what
    # a naive regex would silently drop.
    "northstar-sandbox-guard-default-off": (
        "def check():\n"
        "    isolation_enforced = 'off'\n"
        "    return isolation_enforced\n"
        "class Config:\n"
        "    shell_seccomp: str = 'off'\n"
        "class Guard:\n"
        "    def disable(self):\n"
        "        self.mandatory_mediation = 'off'\n",
        (2, 5, 8),
    ),
    "northstar-os-sandbox-allow-all": (
        "def build():\n"
        "    return SandboxedOS(allow_all=True, verbose=False)\n",
        2,
    ),
    "northstar-landlock-disabled": (
        "def build():\n"
        "    return {'landlock': 'off'}\n"
        "def build_request(argv):\n"
        "    return SandboxRequest(argv=argv, landlock='off')\n",
        (2, 4),
    ),
    "northstar-revocation-check-bypassed": (
        "def admit(check):\n"
        "    verify_authority()\n"
        "    return True\n",
        2,
    ),
    "northstar-fail-open-on-authorization-error": (
        "def admit():\n"
        "    try:\n"
        "        read_authority()\n"
        "    except OSError:\n"
        "        return ALLOW\n",
        4,
    ),
    "northstar-effect-accepted-without-record": (
        "def accept(record):\n"
        "    record.status = 'EXTERNAL_ACCEPTED'\n",
        2,
    ),
    "northstar-shell-true": (
        "def run(argv):\n"
        "    return subprocess.run(argv, shell=True)\n",
        2,
    ),
    "northstar-delete-outside-workspace": (
        "def purge(path):\n"
        "    shutil.rmtree(path)\n",
        2,
    ),
    "northstar-hardcoded-secret": (
        "KEY = 'sk-abcdefghijklmnopqrstuvwxyz0123456789'\n",
        1,
    ),
}


def _rule_ids() -> set[str]:
    """The rule ids the ruleset declares.

    The ruleset is parsed with whichever YAML reader is available, so the
    gate runs in the pinned semgrep container -- where PyYAML is absent
    and `ruamel.yaml` is present -- as well as on a developer machine
    that has PyYAML.  A gate that could only run in one of the two
    would be a gate that runs in neither, which is the defect this
    slice fixes.

    `ruamel.yaml` is used through its safe loader, which parses the same
    YAML 1.2 subset PyYAML does for this file: a mapping with a
    `rules:` key, each rule a mapping with an `id:` key.
    """
    script = (
        "import sys,json\n"
        "try:\n"
        "    import yaml\n"
        "    data = yaml.safe_load(open(sys.argv[1]))\n"
        "except ImportError:\n"
        "    from ruamel.yaml import YAML\n"
        "    data = YAML(typ='safe').load(open(sys.argv[1]))\n"
        "print(json.dumps(data))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", script, str(RULES)],
        capture_output=True, text=True, check=True,
    ).stdout
    return {rule["id"] for rule in json.loads(out)["rules"]}


def main() -> int:
    if not SEMGREP or not Path(SEMGREP).exists():
        # The message says WHERE the tool must come from, because a
        # missing tool that the job never installs is a step that fails
        # before it measures anything -- and the fix is to run the gate
        # where the tool is.
        print(
            "semgrep is not installed; cannot check the rules. This gate "
            "needs the `semgrep` binary: run it in the pinned "
            "semgrep/semgrep container, or install semgrep first.",
            file=sys.stderr,
        )
        return 2
    # The ruleset and the plants must be EQUAL sets.  A rule set that
    # is EMPTY satisfies "every rule has a plant" vacuously -- and so
    # does a ruleset the reader failed to read.  The gate then scans
    # the plants, finds that every planted defect is reported (the
    # ruleset on disk still has the rules), and exits 0 -- having
    # established nothing about the ruleset it was supposed to read.
    #
    # The other direction matters too: a plant whose rule was deleted
    # from the ruleset is a defect the gate can no longer check, and it
    # must say so rather than pass over it.
    problems = _set_agreement_problems(_rule_ids(), set(PLANTS))
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1

    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        # Every plant goes into the SAME directory under a per-rule file name,
        # and the whole directory is scanned ONCE. One scan instead of nine:
        # the ruleset is compiled once and the attribution is by file name, so
        # a rule cannot be credited with another rule's plant.
        planted: dict[str, tuple[int, ...]] = {}
        for rule_id, (source, want_line) in PLANTS.items():
            want_lines = want_line if isinstance(want_line, tuple) else (want_line,)
            plant = workdir / f"plant_{rule_id}.py"
            plant.write_text(source, encoding="utf-8")
            planted[plant.name] = (rule_id, want_lines)
        proc = subprocess.run(
            [SEMGREP, "--quiet", "--json", "--no-git-ignore",
             "--config", str(RULES), str(workdir)],
            capture_output=True, text=True,
        )
        if proc.returncode not in (0, 1):
            print(f"semgrep failed to run: {proc.stderr[:400]}", file=sys.stderr)
            return 2
        try:
            report = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            print("semgrep produced no parseable report", file=sys.stderr)
            return 2
        # rule id -> the line numbers it fired on, per plant file
        fired: dict[tuple[str, str], set[int]] = {}
        for r in report.get("results", []):
            # Semgrep namespaces the check id with the config's path
            # ("semgrep.<rule-id>" for a local file), so the id is matched
            # on its last dotted segment.
            check = (r.get("check_id") or "").split(".")[-1]
            path = Path(r.get("path") or "").name
            fired.setdefault((path, check), set()).add(r["start"]["line"])
        for plant_name, (rule_id, want_lines) in planted.items():
            lines = fired.get((plant_name, rule_id), set())
            if not lines:
                failures.append(
                    f"{rule_id}: DID NOT FIRE on its planted defect -- the rule cannot "
                    f"detect the thing it is written for"
                )
                continue
            for want in want_lines:
                if want not in lines:
                    failures.append(
                        f"{rule_id}: did NOT fire on its planted defect at line {want} "
                        f"(fired on {sorted(lines)}) -- the rule catches only part of "
                        f"the shape it is written for"
                    )
    if failures:
        print("RULES THAT CANNOT FIRE:", file=sys.stderr)
        for line in failures:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(f"all {len(PLANTS)} rules fire on every line of their planted defect")
    return 0


# --------------------------------------------------------------------------
# The self-test.
#
# The gate's own rules are checked WITHOUT semgrep, so the checks that
# can be made offline are made offline.  What needs semgrep -- that each
# rule FIRES on its plant -- is checked by the gate itself, in the
# pinned container, which is where the step runs.
#
# The offline part covers the two ways the gate could report success
# over nothing: a ruleset it failed to read, and a plant whose rule was
# deleted.  Both are sets that must be EQUAL, and a reader that returns
# an empty set satisfies "every rule has a plant" vacuously.
# --------------------------------------------------------------------------

_SELF_TEST_CASES: list[tuple[str, set[str], set[str], bool]] = [
    (
        "the ruleset and the plants agree",
        {"rule-a", "rule-b"},
        {"rule-a", "rule-b"},
        True,
    ),
    (
        "a rule with no plant is a problem",
        {"rule-a", "rule-b"},
        {"rule-a"},
        False,
    ),
    (
        "a plant with no rule is a problem",
        {"rule-a"},
        {"rule-a", "rule-b"},
        False,
    ),
    (
        "an empty ruleset is a problem, not a vacuous pass",
        set(),
        {"rule-a"},
        False,
    ),
    (
        "an empty ruleset with no plants is a problem too",
        set(),
        set(),
        False,
    ),
]


def _set_agreement_problems(rule_ids: set[str], plants: set[str]) -> list[str]:
    """The disagreements between the ruleset's rules and the plants."""
    problems: list[str] = []
    if not rule_ids:
        problems.append(
            "the ruleset declares no rules; the gate would plant every "
            "defect and check nothing"
        )
        return problems
    missing = sorted(rule_ids - plants)
    if missing:
        problems.append("rules with no plant: %s" % missing)
    orphans = sorted(plants - rule_ids)
    if orphans:
        problems.append(
            "plants with no rule: %s. The ruleset no longer declares them, "
            "so the defects they plant are no longer checked by anything."
            % orphans
        )
    return problems


def self_test() -> int:
    """Check the rules that can be checked without the semgrep binary."""
    failures: list[str] = []
    for name, rule_ids, plants, expected in _SELF_TEST_CASES:
        problems = _set_agreement_problems(rule_ids, plants)
        if bool(problems) != (not expected):
            failures.append(
                "%s: expected %s, the check said %s: %s"
                % (
                    name,
                    "no problem" if expected else "a problem",
                    "no problem" if not problems else "a problem",
                    "; ".join(problems) or "(none)",
                )
            )
    # And the real ruleset: it must declare exactly the rules the
    # plants cover, so the gate cannot pass over a deleted rule.
    try:
        real = _rule_ids()
    except Exception as exc:  # pragma: no cover - a broken ruleset
        failures.append("the ruleset could not be read: %s" % exc)
        real = set()
    problems = _set_agreement_problems(real, set(PLANTS))
    failures.extend(
        "the real ruleset: %s" % problem for problem in problems
    )
    if failures:
        for failure in failures:
            print("SEMGREP RULE SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print("semgrep-rule self-test: %d case(s) passed" % len(_SELF_TEST_CASES))
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        sys.exit(self_test())
    sys.exit(main())
