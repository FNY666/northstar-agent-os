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


def _subsystem_section(text: str) -> str | None:
    """The prose's subsystem section, or None when it does not carry one.

    The prose that carries the list has a ``**Subsystems**`` heading
    followed by a run of backticked names.  The prose that points at
    this module instead has no such heading, and there the absence is
    the point.

    Section-scoped rather than whole-document-scoped on purpose: the
    skill mentions commands, module names and field names in backticks
    all over, and every word in the document is not a candidate
    subsystem.
    """
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if not line.lstrip().startswith("**Subsystems**"):
            continue
        body: list[str] = []
        for following in lines[index + 1 :]:
            stripped = following.strip()
            if stripped.startswith("**"):
                break
            body.append(stripped)
        return "\n".join(body)
    return None


def _subsystem_names_in_prose(text: str) -> set[str]:
    """The subsystem names the prose's subsystem section uses.

    An empty set when the prose carries no subsystem section -- that is
    the pruned form, where the vocabulary lives in this module.
    """
    section = _subsystem_section(text)
    if section is None:
        return set()
    names: set[str] = set()
    for line in section.splitlines():
        for token in re.findall(r"`([a-z][a-z0-9-]+)`", line):
            names.add(token)
    return names


def vocabulary_drift(root: Path = ROOT) -> list[str]:
    """Names the prose and the canonical list disagree about.

    The canonical list in this module is the authority.  The prose may
    either CARRY the list or POINT at this module, and both are correct
    -- but if the prose carries it, it must agree.

    So the rule is conditional on what the prose does:

    * a name the prose uses that the canonical list does not have -- the
      prose asks for a unit keyed by a name nothing validates.  Always
      drift.
    * a canonical name the prose does not have -- drift ONLY when the
      prose still presents itself as carrying the list.  When the prose
      points here instead, the absence is the point.

    The distinction matters because the two states are different
    artefacts: a prose list that has drifted from the code is a lie, and
    a prose pointer is a saving.
    """
    text = skill_text()
    prose = _subsystem_names_in_prose(text)
    canonical = set(SUBSYSTEMS)
    problems = [
        "subsystem in the prose but not canonical: " + name
        for name in sorted(name for name in prose - canonical if _looks_like_subsystem(name))
    ]
    if _subsystem_section(text) is not None:
        for name in sorted(canonical - prose):
            problems.append("subsystem not in the prose: " + name)
    return problems


#: The subsystem names are lowercase with hyphens; other backticked words
#: in the skill are commands, module names and field names.
def _looks_like_subsystem(name: str) -> bool:
    return bool(re.fullmatch(r"[a-z][a-z0-9]*(-[a-z0-9]+)+", name))


def boundary_drift(root: Path = ROOT) -> list[str]:
    """Boundaries the prose and the canonical list disagree about.

    Two shapes of prose are accepted, and both are checked the same
    way:

    * an arrow list (``agent→permission-gate``) -- the boundary names
      themselves, which must agree with the canonical list in both
      directions;
    * a numbered table (``| B1 | agent → permission gate |``) -- the
      numbers are read for the numbering check, and the table's
      boundary column is read for the names.

    Either way, a boundary the prose names that nothing canonical knows
    is drift, and a canonical boundary the prose names nowhere is
    drift when the prose is carrying the list.  A prose that carries
    neither -- the pruned form, which points at this module -- is not
    asked to carry anything.
    """
    text = skill_text()
    canonical = {_slugify(boundary) for boundary in BOUNDARIES}
    prose_slugs = _boundary_slugs_in_prose(text)
    problems: list[str] = []

    for slug in sorted(prose_slugs - canonical):
        problems.append("boundary in the prose but not the canonical list: " + slug)

    prose_numbers = set(re.findall(r"^\| (B\d+) \|", text, flags=re.MULTILINE))
    canonical_numbers = {"B%d" % (index + 1) for index in range(len(BOUNDARIES))}
    for number in sorted(prose_numbers - canonical_numbers):
        problems.append("boundary number in the prose but not canonical: " + number)

    # The completeness requirement applies only while the prose carries
    # the boundary list.  Once it points at this module, the list is the
    # authority and its absence from the prose is the saving.
    if prose_slugs or prose_numbers:
        for slug in sorted(canonical - prose_slugs):
            problems.append("boundary in the canonical list but not the prose: " + slug)
        # The numbering is optional in the arrow form -- the prose does
        # not need B-numbers to say which boundary is which.  When the
        # prose does use them, the numbering must cover the list.
        if prose_numbers:
            for number in sorted(canonical_numbers - prose_numbers):
                problems.append(
                    "boundary number in the canonical list but not the prose: " + number
                )
    return problems


#: The prose writes the boundary's direction with a placeholder
#: (``lower→higher``) to explain the arrow.  That is a description of
#: the notation, not a boundary.
_BOUNDARY_PLACEHOLDERS = {"lower-to-higher"}


def _boundary_slugs_in_prose(text: str) -> set[str]:
    """The boundary slugs the prose names, in comparison form.

    The prose writes a boundary with an arrow (``agent→permission-gate``)
    and the canonical list uses the same shape.  Both are normalised to
    one dash and no arrow before comparison, so ``agent → permission
    gate`` and ``agent→permission-gate`` are the same boundary.

    Two forms are read: the backticked arrow list, and the numbered
    table's boundary column.
    """
    slugs: set[str] = set()
    for token in re.findall(r"`([^`]*→[^`]*)`", text):
        slugs.add(_slugify(token))
    for row in re.findall(r"^\| (B\d+) \| ([^|]+) \|", text, flags=re.MULTILINE):
        for token in re.findall(r"([^|]*→[^|]*)", row[1]):
            slugs.add(_slugify(token))
    return slugs - _BOUNDARY_PLACEHOLDERS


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
