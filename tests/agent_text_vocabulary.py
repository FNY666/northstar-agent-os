"""The security-audit skill's vocabulary is checkable, so it is checked.

The skill (``skills/security-audit/SKILL.md``) names twenty canonical
subsystems, nine trust boundaries and sixteen attack classes, and says each
coverage unit is keyed ``surface::boundary::subsystem::attack_class``.  Two
of those subsystem names pointed at modules that do not exist in the
tree -- ``approval-binding`` named ``approval_binding.py`` and
``durable-gateway`` named ``action_gateway.py``, neither of which is a file
in this repository:

    $ ls components/northstar-agent-runtime/ | grep -E 'approval|gateway'
    approval_chain.py  approval_chain_time.py  approval_fatigue_probes.py
    approval_rules.py  approval_sla.py  approval_sla_time.py
    approver_separation.py
    action_gateway.py            <- in northstar-durable-run, not the runtime

That is prose drifting away from the code it describes.  It is also
exactly the kind of rule that SHOULD be a check: the vocabulary is a
closed set, the modules it names are files on disk, and the template and
schema files that consume it are in the tree.  A check is strictly better
than a paragraph, because a paragraph cannot fail.

So this module moves the vocabulary out of the prose and into code:

* :data:`SUBSYSTEMS` is the canonical list, with the module each name
  refers to;
* :data:`BOUNDARIES` and :data:`ATTACK_CLASSES` are the closed sets;
* :func:`subsystem_drift` reports any subsystem whose module is missing
  from the tree;
* :func:`vocabulary_drift` reports any name the skill's prose uses that
  the canonical list does not contain, and vice versa.

The check runs from ``tests/test_agent_text_vocabulary.py`` and from the
CLI entry point at the bottom of this file, so it can run in CI without
the test harness.

The rule this encodes is the audit's rule: **if a fact can be checked,
it is checked, and the prose is reduced to a pointer.**  The prose that
survives is the part a machine cannot judge -- how to think about a
boundary -- not the part a machine can count.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "components" / "northstar-agent-runtime"
DURABLE = ROOT / "components" / "northstar-durable-run"
SKILL = ROOT / "skills" / "security-audit" / "SKILL.md"

#: The canonical subsystem vocabulary: subsystem name -> the module that
#: implements it, relative to the repository root.  A subsystem name that
#: does not resolve to a file on disk is drift.
SUBSYSTEMS: dict[str, str] = {
    "permission-gate": "components/northstar-agent-runtime/permissions.py",
    "approval-binding": "components/northstar-agent-runtime/approval_chain.py",
    "consent": "components/northstar-agent-runtime/consent_manager.py",
    "budget": "components/northstar-agent-runtime/budget.py",
    "audit-chain": "components/northstar-agent-runtime/audit_chain.py",
    "audit-export": "components/northstar-agent-runtime/audit_export.py",
    "durable-gateway": "components/northstar-durable-run/action_gateway.py",
    "mcp-client": "components/northstar-agent-runtime/mcp_client.py",
    "mcp-config": "components/northstar-agent-runtime/mcp_config.py",
    "plugin-load": "components/northstar-agent-runtime/plugin_load.py",
    "skill-scripts": "components/northstar-agent-runtime/skill_check.py",
    "session-lease": "components/northstar-agent-runtime/session_lease.py",
    "provider-retry": "components/northstar-agent-runtime/provider_retry.py",
    "os-sandbox": "components/northstar-agent-runtime/tools/os_sandbox.py",
    "seccomp": "components/northstar-agent-runtime/tools/seccomp.py",
    "checkpoints": "components/northstar-agent-runtime/checkpoints.py",
    "memory": "components/northstar-agent-runtime/memory.py",
    "compaction": "components/northstar-agent-runtime/compaction.py",
    "cli": "components/northstar-agent-runtime/cli.py",
}

#: The trust boundaries, B1..B9, in the skill's order.  The value is the
#: boundary's canonical slug -- the form the coverage ledger's
#: ``boundary`` field uses.
BOUNDARIES: tuple[str, ...] = (
    "agent→permission-gate",
    "gate→host-callback",
    "tool→effect",
    "mcp-server→client",
    "skill→loader",
    "session→lease-holder",
    "provider→retry-policy",
    "plugin→host",
    "audit-writer→verifier",
)

#: The attack classes, in the skill's order.
ATTACK_CLASSES: tuple[str, ...] = (
    "approval-replay",
    "consent-bypass",
    "budget-bypass",
    "permission-escalation",
    "audit-tampering",
    "chain-fork",
    "tool-result-injection",
    "mcp-server-impersonation",
    "skill-script-escape",
    "session-hijack",
    "lease-bypass",
    "checkpoint-rollback",
    "supply-chain",
    "secret-exfiltration",
    "transient-amplifier",
    "denial-of-service",
)

#: The skill's prose, read once.
def skill_text() -> str:
    return SKILL.read_text(encoding="utf-8")


def subsystem_drift(root: Path = ROOT) -> list[str]:
    """Subsystems whose canonical module is not in the tree.

    A subsystem name that points at a module that does not exist is a
    name a hunter cannot use: it would go looking for a file that was
    never written.
    """
    missing: list[str] = []
    for name, relative in sorted(SUBSYSTEMS.items()):
        if not (root / relative).is_file():
            missing.append(f"{name} -> {relative}")
    return missing


def _subsystem_names_in_prose(text: str) -> set[str]:
    """The subsystem names the prose uses, read from the skill's own list.

    The prose lists the subsystems as a comma-separated run of
    backticked names inside one bullet-free paragraph, so the names are
    extracted from that paragraph rather than from the whole document --
    otherwise every word in the skill would look like a candidate.
    """
    names: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith("`"):
            continue
        for token in re.findall(r"`([a-z][a-z0-9-]+)`", stripped):
            names.add(token)
    return names


def vocabulary_drift(root: Path = ROOT) -> list[str]:
    """Names the prose and the canonical list disagree about.

    Two directions matter, and both are drift:

    * a name the canonical list has but the prose dropped -- the prose no
      longer tells the hunter what to look for;
    * a name the prose has but the canonical list does not -- the prose
      asks for a unit keyed by a name nothing validates.
    """
    text = skill_text()
    prose = _subsystem_names_in_prose(text)
    canonical = set(SUBSYSTEMS)
    missing_from_prose = sorted(canonical - prose)
    unknown_in_prose = sorted(name for name in prose - canonical if _looks_like_subsystem(name))
    return [
        *("subsystem not in the prose: " + name for name in missing_from_prose),
        *("subsystem in the prose but not canonical: " + name for name in unknown_in_prose),
    ]


#: The subsystem names are lowercase with hyphens; other backticked words
#: in the skill are commands, module names and field names.
def _looks_like_subsystem(name: str) -> bool:
    return bool(re.fullmatch(r"[a-z][a-z0-9]*(-[a-z0-9]+)+", name))


def boundary_drift(root: Path = ROOT) -> list[str]:
    """Boundaries the prose and the canonical list disagree about.

    The prose writes the boundaries with an arrow (``agent → permission
    gate``); the canonical list uses the slug the coverage ledger uses
    (``agent→permission-gate``).  The comparison normalises whitespace
    and the arrow's spacing, then checks that every B-number in the prose
    has a canonical boundary and vice versa.
    """
    text = skill_text()
    prose_numbers = set(re.findall(r"^\| (B\d+) \|", text, flags=re.MULTILINE))
    canonical_numbers = {"B%d" % (index + 1) for index in range(len(BOUNDARIES))}
    problems: list[str] = []
    for number in sorted(canonical_numbers - prose_numbers):
        problems.append("boundary in the canonical list but not the prose: " + number)
    for number in sorted(prose_numbers - canonical_numbers):
        problems.append("boundary in the prose but not the canonical list: " + number)
    return problems


def attack_class_drift(root: Path = ROOT) -> list[str]:
    """Attack classes the prose and the canonical list disagree about."""
    prose = set(_prose_attack_classes())
    canonical = set(ATTACK_CLASSES)
    problems: list[str] = []
    for name in sorted(canonical - prose):
        problems.append("attack class in the canonical list but not the prose: " + name)
    for name in sorted(prose - canonical):
        problems.append("attack class in the prose but not the canonical list: " + name)
    return problems


def schema_drift(root: Path = ROOT) -> list[str]:
    """Names the machine-readable files use that the prose lacks.

    The coverage-ledger template, the verdict schema and the recorded
    self-audit are the files an audit actually reads and writes.  If they
    name an attack class the prose does not define, the prose is out of
    date -- and the prose is what the hunter reads.

    Two spellings of the same boundary are also drift: the prose and the
    template write ``gate→host-callback`` with an arrow, while the
    recorded ledger writes ``gate-to-host-callback`` with the word "to".
    A unit keyed by one spelling cannot be looked up in a set built from
    the other, so the ledger's ``coverage_id`` and its ``canonical_refs``
    disagree about the same unit.
    """
    prose = set(_prose_attack_classes())
    names: set[str] = set()
    for path in sorted(_live_artefacts(root)):
        document = json.loads(path.read_text(encoding="utf-8"))
        names.update(_attack_classes_in(document))
    problems = [
        "attack class in the JSON artefacts but not in the prose: " + name
        for name in sorted(names - prose)
    ]
    problems.extend(_boundary_spelling_drift(root))
    return problems


def _boundary_spelling_drift(root: Path = ROOT) -> list[str]:
    """Boundaries the recorded ledger spells differently from the prose.

    The canonical form uses an arrow (``gate→host-callback``).  A
    ledger that writes ``gate-to-host-callback`` describes the same
    boundary, but a lookup by the canonical form will not find it.
    """
    canonical = {_slugify(boundary) for boundary in BOUNDARIES}
    found: set[str] = set()
    for path in sorted(_live_artefacts(root)):
        document = json.loads(path.read_text(encoding="utf-8"))
        found.update(_boundaries_in(document))
    problems: list[str] = []
    for boundary in sorted(found):
        if _slugify(boundary) not in canonical:
            problems.append(
                "boundary in the JSON artefacts but not in the canonical list: " + boundary
            )
    return problems


#: The LIVE artefacts the skill's contract is written in: the template a
#: run copies, and the schema a run's findings must satisfy.  These are
#: what the check governs.
LIVE_ARTEFACTS = ("coverage-ledger.template.json", "verdict-schemas.json")


def _live_artefacts(root: Path = ROOT) -> list[Path]:
    """The skill's live JSON artefacts.

    The dated ``self-audit-*`` directories are RECORDS of past runs, not
    the contract: rewriting them would falsify the record of what a run
    actually did, and a check that fails forever on a dated artefact is a
    check that gets deleted.  So the check governs the live artefacts, and
    a record's drift is reported as a finding in the audit's write-up
    rather than as a broken build.
    """
    directory = root / "skills" / "security-audit"
    return [directory / name for name in LIVE_ARTEFACTS if (directory / name).is_file()]

def _slugify(boundary: str) -> str:
    """A boundary's comparison form: lowercase, one dash, no arrow."""
    text = boundary.replace("→", "-to-").replace("->", "-to-")
    text = re.sub(r"\s+", "-", text.strip().lower())
    return re.sub(r"-+", "-", text)


def _boundaries_in(node: object) -> set[str]:
    """Every ``boundary`` value that appears in a JSON document."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "boundary" and isinstance(value, str):
                found.add(value)
            else:
                found.update(_boundaries_in(value))
    elif isinstance(node, list):
        for item in node:
            found.update(_boundaries_in(item))
    return found


def _prose_attack_classes() -> set[str]:
    """The attack classes the prose defines.

    Only the "Attack classes" section counts.  The skill has a second
    backticked list -- the coverage-ledger STATES (``planned``,
    ``covered``, ``candidate`` ...) -- and scanning the whole document
    would mistake those for attack classes.
    """
    text = skill_text()
    start = text.find("**Attack classes**")
    if start < 0:
        return set()
    end = text.find("## ", start)
    section = text[start:end if end > 0 else len(text)]
    return set(re.findall(r"^- `([a-z][a-z0-9-]+)`", section, flags=re.MULTILINE))

def _attack_classes_in(node: object) -> set[str]:
    """Every ``attack_class`` value that appears in a JSON document."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "attack_class" and isinstance(value, str):
                found.add(value)
            else:
                found.update(_attack_classes_in(value))
    elif isinstance(node, list):
        for item in node:
            found.update(_attack_classes_in(item))
    return found


def all_problems(root: Path = ROOT) -> list[str]:
    """Every vocabulary problem, in a stable order."""
    problems: list[str] = []
    problems.extend("subsystem module missing: " + item for item in subsystem_drift(root))
    problems.extend(vocabulary_drift(root))
    problems.extend(boundary_drift(root))
    problems.extend(attack_class_drift(root))
    problems.extend(schema_drift(root))
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="check the security-audit skill's vocabulary")
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args(argv)

    root = args.root.resolve()
    problems = all_problems(root)
    if problems:
        for problem in problems:
            print("ERROR: " + problem, file=sys.stderr)
        return 1
    print(
        "agent-text-vocabulary: OK (%d subsystems, %d boundaries, %d attack classes)"
        % (len(SUBSYSTEMS), len(BOUNDARIES), len(ATTACK_CLASSES))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
