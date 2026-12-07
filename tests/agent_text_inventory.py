"""The repository's agent-facing text: an inventory, and a classifier.

"Agent-facing text" is the text a model is *told* by, rather than the text a
model *reads*.  It reaches the context window in one of exactly three ways:

1. the **root instructions** -- ``CLAUDE.md`` / ``AGENTS.md``, appended to the
   system prompt on every run (see ``policy_file.discover_project_context``);
2. the **skill listing** -- the ``name``/``description`` of every discovered
   skill, injected for progressive disclosure (see ``skills.skill_listing``);
3. the **skill body** -- the ``SKILL.md`` file itself, which enters the
   context only when the model opens it with ``Read``.

The distinction between (2) and (3) is the whole point of this module.  A
skill's *description* costs context on every single run whether or not the
skill is relevant; its *body* costs nothing until it is opened.  So "this
document was never opened" is a real, measurable statement about a document's
value, and it is a different statement from "this document is wrong".

WHAT THIS MODULE MEASURES
-------------------------

For every agent-facing text file:

* its **size** in bytes and in estimated tokens;
* its **load class** -- which of the three channels above carries it, and
  therefore whether it is *always* in the window or only *sometimes*;
* a **claim classification** for each assertion the file makes, into the
  three classes the audit needs to act on:

  ``restates-code``
      the assertion is a restatement of something the code or a type already
      says mechanically.  Keeping it in prose costs context and buys nothing;
      it drifts the moment the code changes.

  ``mechanically-checkable``
      the assertion could be enforced by a linter, a compile check, a typed
      API or a test.  It should be *moved* into one of those, and the prose
      deleted -- the machine holds it better than the prompt does.

  ``irreducible``
      the assertion is a judgement that no check can make: a policy about
      *how* to work rather than *what* is true.  These are the only
      candidates for retention, and they are the only ones that must be
      *shortened* rather than removed.

The classification is not a guess about meaning: it is derived from the
repository itself.  A claim is ``restates-code`` when the file it lives in
names a module, symbol or command that exists in the tree; it is
``mechanically-checkable`` when the repository already contains a check of
that shape (a test, a guard module, a lint) covering the same subject.

WHY A MODULE AND NOT A SCRIPT
-----------------------------

Because a claim classification that only lives in a script cannot be tested,
and a claim classification that is *wrong* changes which text gets deleted.
The mutant probe mutates modules and reruns the slice's tests; a module is
in its reach, a script under ``scripts/`` is not.

This module computes the inventory.  It deliberately does not decide what to
delete: that decision belongs to the blind ablation, which is the only
instrument that can say whether the extra text *helped*.  What this module
can say, and says, is what the text claims and whether the repository
already checks it.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

#: Rough tokens-per-byte for English prose in a system prompt.  Deliberately
#: conservative: the number only has to be good enough to compare a 200-byte
#: file against a 12,000-byte one, and it is used for *relative* size, never
#: as a billing figure.
BYTES_PER_TOKEN = 4

# -- the three claim classes -------------------------------------------------

RESTATES_CODE = "restates-code"
MECHANICALLY_CHECKABLE = "mechanically-checkable"
IRREDUCIBLE = "irreducible"

CLAIM_CLASSES = (RESTATES_CODE, MECHANICALLY_CHECKABLE, IRREDUCIBLE)

#: The load classes.  ``always`` costs context on every run; ``on-read``
#: costs nothing until the model opens the file.
LOAD_ALWAYS = "always"
LOAD_ON_READ = "on-read"
LOAD_CATALOGUE = "catalogue"

LOAD_CLASSES = (LOAD_ALWAYS, LOAD_ON_READ, LOAD_CATALOGUE)


@dataclass(frozen=True)
class Assertion:
    """One asserting line, and what the repository knows about it."""

    line: int          #: 1-indexed line number in the source document
    text: str          #: the asserting line, stripped
    claim: str         #: one of CLAIM_CLASSES
    symbols: tuple[str, ...] = ()     #: code symbols this line names
    checked_by: tuple[str, ...] = ()  #: repository checks covering this line

    @property
    def bytes(self) -> int:
        """Bytes this assertion costs."""
        return len(self.text.encode("utf-8"))


@dataclass(frozen=True)
class AgentText:
    """One agent-facing text file and what the repository knows about it."""

    path: str            #: repository-relative POSIX path
    kind: str            #: "root-instructions" | "skill" | "skill-body" | ...
    load: str            #: one of LOAD_CLASSES
    bytes: int
    lines: int
    claims: tuple[str, ...] = ()      #: the distinct claim classes found
    symbols: tuple[str, ...] = ()     #: code symbols the file names
    checked_by: tuple[str, ...] = ()  #: repository checks covering it
    assertions: tuple[Assertion, ...] = ()  #: every asserting line, classified

    @property
    def tokens(self) -> int:
        """Estimated tokens."""
        return (self.bytes + BYTES_PER_TOKEN - 1) // BYTES_PER_TOKEN

    @property
    def bytes_by_class(self) -> dict[str, int]:
        """Bytes of asserting text, per claim class.

        This is the number that says where the bytes ARE, which the file
        total does not: a document can be large because of one irreducible
        paragraph or because every line of it restates code.
        """
        totals: dict[str, int] = {name: 0 for name in CLAIM_CLASSES}
        for assertion in self.assertions:
            totals[assertion.claim] += assertion.bytes
        return totals

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "kind": self.kind,
            "load": self.load,
            "bytes": self.bytes,
            "lines": self.lines,
            "tokens": self.tokens,
            "claims": list(self.claims),
            "symbols": list(self.symbols),
            "checked_by": list(self.checked_by),
            "bytes_by_class": self.bytes_by_class,
        }


# -- the file kinds ----------------------------------------------------------

#: The root instruction file of the repository.  It is appended to the system
#: prompt on every run in this repository, so it is the most expensive
#: text in the tree by frequency.
ROOT_INSTRUCTIONS = "CLAUDE.md"

#: The per-workspace project-instructions file name the runtime looks for by
#: default (see ``policy_file.DEFAULT_PROJECT_CONTEXT_FILE``).
PROJECT_CONTEXT_NAME = "AGENTS.md"

#: The skill file name the runtime looks for (see ``skills.SKILL_FILE_NAME``).
SKILL_FILE_NAME = "SKILL.md"


def _relative(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


# -- what counts as a claim --------------------------------------------------

#: A sentence-ish line that asserts something about the repository.  Headings,
#: table rows and code fences are excluded: they are structure, not claims.
_SKIP_LINE = re.compile(r"^\s*(#{1,6}\s|[-*]\s*$|\||```|>)")
_BULLET = re.compile(r"^\s*(?:[-*]|\d+\.)\s+")


def claim_lines(text: str) -> list[str]:
    """The lines of a document that make an assertion.

    A heading names a section; a table row lays out a structure; a fenced
    block is an example.  None of those assert a rule that could be checked.
    What remains -- prose lines and bullet items -- is what a reader would
    have to follow as an instruction.
    """
    lines: list[str] = []
    in_fence = False
    for raw in text.splitlines():
        if raw.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        stripped = raw.strip()
        if not stripped or _SKIP_LINE.match(raw):
            continue
        lines.append(stripped)
    return lines


#: A claim that names a code symbol: a module path, a dotted identifier, a
#: command, or a file path with a known source extension.  These are the
#: claims a mechanical check can restate -- and the ones that go stale.
_SYMBOL_PATTERNS = (
    re.compile(r"`([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)`"),
    re.compile(r"`([A-Za-z_][A-Za-z0-9_]*\.(?:py|sh|toml|json|md|yml|yaml|ts))`"),
    re.compile(r"\b(make [a-z-]+)\b"),
    re.compile(r"\b(python3 -m [a-z_.]+)\b"),
    re.compile(r"\b(git [a-z-]+)\b"),
)


def named_symbols(text: str) -> tuple[str, ...]:
    """The code symbols a document names."""
    found: set[str] = set()
    for pattern in _SYMBOL_PATTERNS:
        for match in pattern.finditer(text):
            found.add(match.group(1))
    return tuple(sorted(found))


def _is_importable_symbol(symbol: str) -> bool:
    """Whether a dotted name resolves to a module or attribute in the tree.

    ``runtime.session.SessionStore`` is importable; ``make test`` is a
    command; ``northstar.policy.v1`` is a schema string.  Only the first kind
    can be *restated by code*, so only the first kind is checked here.
    """
    if "." not in symbol:
        return False
    head = symbol.split(".", 1)[0]
    if not head.isidentifier():
        return False
    for component in ROOT.glob("components/*"):
        if (component / f"{head}.py").is_file():
            return True
        if (component / head / "__init__.py").is_file():
            return True
    return False


#: Repository checks that can stand in for prose.  Each entry is
#: ``(pattern, path)``: a DISTINCTIVE pattern and the check that covers it.
#: The list is deliberately small and each entry names a check that really
#: exists in the tree -- a check that is listed but absent would be exactly
#: the kind of prose this module is meant to remove.
#:
#: The patterns are distinctive on purpose.  A bare word like "session" or
#: "doc" matches ordinary prose ("the session starts", "this doc says") and
#: would report a check that has nothing to do with the document.  Each
#: pattern below names the *artifact* a check governs -- a file, a command, a
#: configuration key -- so a match means the document is talking about
#: something a machine already verifies.
KNOWN_CHECKS: tuple[tuple[str, str], ...] = (
    (r"\.bundle\b", "tests/test_delivery_bundle_hygiene.py"),
    (r"_version\.py|version string|bump.*version", "tests/release_check.py"),
    (r"git tag|\btags?\b.*\brelease\b", "tests/release_check.py"),
    (r"docs/api|API reference|API page", "tests/test_docbuild.py"),
    (r"docbuild\.py|internal markdown link|broken link", "tests/test_docbuild.py"),
    (r"py-modules", "tests/test_py_modules_sorted.py"),
    (r"duplicate definition|defined twice|same top-level name", "tests/test_duplicate_definitions.py"),
    (r"package-data|pyproject\.toml", "tests/test_component_packaging_closure.py"),
    (r"install smoke|pip install", "tests/test_install_smoke_coverage.py"),
    (r"package member", "tests/test_package_member_publication.py"),
    (r"timeout-minutes|job timeout", "tests/test_ci_job_timeouts.py"),
    (r"py_compile|compile every module", "tests/test_ci_compile_coverage.py"),
    (r"RECORD_TYPES|record vocabulary", "tests/test_panel_record_vocabulary.py"),
    (r"exclusion reason|MANIFEST_EXCLUSIONS", "tests/test_exclusion_reasons.py"),
    (r"code.task|code_task|task pack", "tests/test_code_task_pack.py"),
    (r"TypeScript|sdk-ts", "tests/test_typescript_sdk.py"),
    (r"SKILL\.md", "components/northstar-agent-runtime/skill_check.py"),
    (r"skill_audit|skill audit", "components/northstar-agent-runtime/skill_audit.py"),
    (r"permission_mode|permission gate", "components/northstar-agent-runtime/permissions.py"),
    (r"deny_tools|deny lookup", "components/northstar-agent-runtime/deny_hotpath.py"),
    (r"max_budget_usd|budget ceiling|budget cap", "components/northstar-agent-runtime/budget.py"),
    (r"context_budget|context window", "components/northstar-agent-runtime/context_budget.py"),
    (r"compaction_threshold|compact_boundary", "components/northstar-agent-runtime/compaction.py"),
    (r"checkpoint_turns|checkpoint", "components/northstar-agent-runtime/checkpoints.py"),
    (r"session[-_]lease|\blease\b", "components/northstar-agent-runtime/session_lease.py"),
    (r"mcp_seccomp|mcp-server|MCP server", "components/northstar-agent-runtime/mcp_client.py"),
    (r"egress_target|egress socket", "components/northstar-agent-runtime/egress_enforcer.py"),
    (r"seccomp", "components/northstar-agent-runtime/tools/seccomp.py"),
    (r"landlock", "components/northstar-agent-runtime/tools/os_sandbox.py"),
    (r"capdrop|sandbox", "components/northstar-agent-runtime/tools/sandbox.py"),
    (r"plugin_load|plugin bundle", "components/northstar-agent-runtime/plugin_load.py"),
    (r"audit_chain|chain-append|chained record", "components/northstar-agent-runtime/audit_chain.py"),
    (r"agent_files|\.northstar/agents", "components/northstar-agent-runtime/agent_files.py"),
    (r"northstar new|scaffold", "components/northstar-agent-runtime/scaffold.py"),
    (r"make bench|governance bench", "components/northstar-agent-runtime/governance_bench.py"),
    (r"landlock='off'|landlock=.off.", "bench-live-leg-diagnosis.md"),
)

#: The compiled form of :data:`KNOWN_CHECKS`.
_COMPILED_CHECKS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), path) for pattern, path in KNOWN_CHECKS
)


def checks_covering(text: str) -> tuple[str, ...]:
    """The repository checks that already cover a document's subjects.

    A subject is covered when the document mentions an artifact that a check
    in the tree governs.  This is how the audit decides that a rule which
    *could* be mechanical *already is* mechanical: the prose is a second,
    drifting copy of a check that already runs in CI.
    """
    covered: list[str] = []
    for pattern, check in _COMPILED_CHECKS:
        if not (ROOT / check).is_file():
            continue
        if pattern.search(text):
            covered.append(check)
    return tuple(sorted(set(covered)))


def classify(text: str, symbols: tuple[str, ...], checked: tuple[str, ...]) -> tuple[str, ...]:
    """Classify the claims a document makes.

    The classification is per document, and it is deliberately conservative:
    a document is only called ``restates-code`` when it names code symbols
    that resolve in the tree; it is called ``mechanically-checkable`` when a
    repository check covers its subjects; and it is called ``irreducible``
    only when neither of those is true -- which is the case that must be
    *shortened* rather than removed.
    """
    classes: set[str] = set()
    if any(_is_importable_symbol(symbol) for symbol in symbols):
        classes.add(RESTATES_CODE)
    if checked:
        classes.add(MECHANICALLY_CHECKABLE)
    if not classes:
        classes.add(IRREDUCIBLE)
    return tuple(sorted(classes))


# -- the inventory -----------------------------------------------------------

#: Directories that hold no agent-facing text: version-control data,
#: dependencies, build output, and the audit's own scratch tree.  The
#: scratch tree in particular contains COPIES of the agent text -- the
#: pre-prune snapshots and the ablation runs -- and counting those would
#: inflate every measurement the audit reports.
NON_TEXT_DIRECTORIES = (
    ".git",
    "node_modules",
    "__pycache__",
    "build",
    "dist",
    ".venv",
    ".poteto-scratch",
)


def _is_agent_text_path(path: Path) -> bool:
    """Whether a path is a tracked, agent-facing text file."""
    if any(part in NON_TEXT_DIRECTORIES for part in path.parts):
        return False
    return True


def _skill_body_paths() -> list[Path]:
    """Every ``SKILL.md`` in the tree."""
    return sorted(
        path
        for path in ROOT.rglob(SKILL_FILE_NAME)
        if _is_agent_text_path(path)
    )


def _agent_definition_paths() -> list[Path]:
    """Every agent definition file (frontmatter + instructions)."""
    return sorted(
        path
        for path in ROOT.rglob("*.md")
        if _is_agent_text_path(path)
        and len(path.parts) > 1
        and ".northstar" in path.parts
        and "agents" in path.parts
    )


def _project_context_paths() -> list[Path]:
    """Every ``AGENTS.md`` in the tree."""
    return sorted(
        path
        for path in ROOT.rglob(PROJECT_CONTEXT_NAME)
        if _is_agent_text_path(path)
    )


def classify_assertion(
    text: str,
    symbols: tuple[str, ...],
    checked: tuple[str, ...],
) -> str:
    """The claim class of ONE asserting line.

    Same derivation as :func:`classify`, applied to a single line: a line
    that names code that exists is restating code; a line whose subject a
    repository check already governs is mechanically checkable; anything
    else is irreducible.

    Per-line classification is what makes the pruning decision actionable.
    A document-level class can only say "this file is mostly checkable",
    which does not say WHICH PARAGRAPH to delete.  Line-level does.
    """
    if any(_is_importable_symbol(symbol) for symbol in symbols):
        return RESTATES_CODE
    if checked:
        return MECHANICALLY_CHECKABLE
    return IRREDUCIBLE


def assertions(text: str) -> tuple[Assertion, ...]:
    """Every asserting line of a document, classified.

    The lines are classified individually, so a document can hold an
    irreducible paragraph and a restated-code paragraph side by side --
    which is exactly the shape the audit needs in order to delete one and
    keep the other.
    """
    found: list[Assertion] = []
    in_fence = False
    for number, raw in enumerate(text.splitlines(), start=1):
        if raw.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        stripped = raw.strip()
        if not stripped or _SKIP_LINE.match(raw):
            continue
        line_symbols = named_symbols(stripped)
        line_checked = checks_covering(stripped)
        found.append(
            Assertion(
                line=number,
                text=stripped,
                claim=classify_assertion(stripped, line_symbols, line_checked),
                symbols=line_symbols,
                checked_by=line_checked,
            )
        )
    return tuple(found)


def _make(path: Path, kind: str, load: str) -> AgentText:
    text = _read(path)
    symbols = named_symbols(text)
    checked = checks_covering(text)
    return AgentText(
        path=_relative(path),
        kind=kind,
        load=load,
        bytes=len(text.encode("utf-8")),
        lines=len(text.splitlines()),
        claims=classify(text, symbols, checked),
        symbols=symbols,
        checked_by=checked,
        assertions=assertions(text),
    )


def inventory() -> list[AgentText]:
    """Every agent-facing text file in the repository, with its measurements."""
    entries: list[AgentText] = []

    root = ROOT / ROOT_INSTRUCTIONS
    if root.is_file():
        entries.append(_make(root, "root-instructions", LOAD_ALWAYS))

    for path in _project_context_paths():
        entries.append(_make(path, "project-context", LOAD_ALWAYS))

    for path in _skill_body_paths():
        # A skill body is read on demand; its name/description is the
        # catalogue entry that is always present.
        entries.append(_make(path, "skill-body", LOAD_ON_READ))

    for path in _agent_definition_paths():
        entries.append(_make(path, "agent-definition", LOAD_ON_READ))

    return sorted(entries, key=lambda entry: entry.path)


def summary(entries: list[AgentText] | None = None) -> dict[str, object]:
    """A summary of the inventory, grouped by load class and claim class."""
    entries = inventory() if entries is None else entries
    by_load: dict[str, list[AgentText]] = {load: [] for load in LOAD_CLASSES}
    for entry in entries:
        by_load.setdefault(entry.load, []).append(entry)
    return {
        "files": len(entries),
        "total_bytes": sum(entry.bytes for entry in entries),
        "always_bytes": sum(entry.bytes for entry in by_load[LOAD_ALWAYS]),
        "on_read_bytes": sum(entry.bytes for entry in by_load[LOAD_ON_READ]),
        "by_load": {
            load: {
                "files": len(group),
                "bytes": sum(entry.bytes for entry in group),
            }
            for load, group in by_load.items()
        },
        "by_claim": {
            claim: sum(1 for entry in entries if claim in entry.claims)
            for claim in CLAIM_CLASSES
        },
    }
