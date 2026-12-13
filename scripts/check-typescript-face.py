#!/usr/bin/env python3
"""Check that the TypeScript face's CI step actually runs a suite.

THE DEFECT
----------
`.github/workflows/test.yml` runs the TypeScript face's suite like this:

    cd sdk-ts && node --test "test/*.test.ts"

`node --test` exits **0** when the glob matches nothing.  Measured on this
host, in a directory with an empty `test/`:

    # tests 0
    # pass 0
    # fail 0
    exit=0

So the step is green whether the tests exist, whether the glob matches
them, and whether the runner collects them at all.  A step that reports
success over nothing is not a check: it is a green light wired to
nothing.  The same is true of `python -m pytest`, which also exits 0 with
no tests collected.

This is the same shape as CI-29 (a timeout guard that read one file),
CI-30 (a drift gate that read one of two locks), CI-31 (an advisory gate
that read one surface) and CI-32 (an advisory gate that read one
component's manifest).  Each time, a gate was scoped to what its author
had edited.  Here the scope is not a file but a **collection**: the step
reports on the suite without ever establishing that there IS a suite.

THE SECOND DEFECT
------------------
The audit record says the TypeScript face "installs nothing" -- no
`package-lock.json`, no `npm install`, no registry contact -- because
every import in `src/` and `test/` is relative or `node:`-prefixed.
That is **true today**, and it was a **property of the source text**, read
by no gate.  A bare `import something` -- one line -- would make the face
depend on a package from the registry that no lock pins and no advisory
table names, and the pipeline would say nothing.

The face is `private: true` and is never published, so the exposure is
the CI runner and whoever installs it from the repository rather than from
a registry.  But the CI runner is exactly where an unpinned dependency
becomes a supply-chain surface, and the same reasoning that put a hashed
lock on the Python side (CI-26) and on the build side (CI-27) applies
here: a dependency resolved from the index is resolved to whatever the
index offers at that moment.

WHAT THIS CHECK DOES
--------------------
1. The TypeScript suite step must **establish that it collected
   tests**.  The step is required to assert a non-zero test count, so a
   glob that matches nothing fails the step instead of passing it.
2. The face must have **no dependencies**: `dependencies` and
   `devDependencies` must both be empty, and no source file may import a
   bare module.  A bare import is a package from a registry that no lock
   pins.
3. The face must not have a **lockfile it does not use**: a
   `package-lock.json` would be a promise of pinned installs that the CI
   step does not honour (`npm ci` needs one, and the step does not run
   it).

WHAT THIS CHECK DOES NOT DO
---------------------------
It does not run node, and it does not type-check.  The face's
`tsconfig.json` carries `strict: true` and the package declares a
`typecheck` script, but **no workflow runs it** and `typescript` is not
a dependency, so nothing type-checks the sources today.  That is
recorded as CI-34 rather than silently fixed here: making the face
type-checked means adding `typescript` to `devDependencies`, which means
a lockfile, which means the CI step must install from it -- a larger
change to the face's install model than this slice takes on.

Run: python3 scripts/check-typescript-face.py
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
SDK_TS = REPO / "components" / "northstar-agent-runtime" / "sdk-ts"

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is absent
    yaml = None  # type: ignore[assignment]


#: The directory the face lives in, relative to the repository root.
SDK_REL = "components/northstar-agent-runtime/sdk-ts"

#: The step that runs the face's suite, named by the substring that
#: identifies it.  A step is located by a MARKER rather than by a line
#: number, because a line number moves and a marker does not: the point
#: of the check is to follow the step, wherever it moves to.
_NODE_TEST_MARKER = "node --test"

#: An import statement in a TypeScript source.
#:
#: The `export ... from` form is included because it is the SAME
#: dependency: `export { x } from "pkg"` binds a name to a package's
#: module, and the package is still resolved from the registry at
#: runtime.  A check that reads only `import` misses it.
_IMPORT = re.compile(
    r"""^\s*(?:import|export)\s+(?:type\s+)?(?:[^"';]*?\s+from\s+)?"""
    r"""["'](?P<module>[^"']+)["']""",
    re.MULTILINE,
)

#: A dynamic import: `await import("thing")`.
_DYNAMIC_IMPORT = re.compile(r"""\bimport\(\s*["'](?P<module>[^"']+)["']\s*\)""")


class WorkflowError(Exception):
    """The workflow file could not be parsed as YAML."""


def load(path: Path) -> dict:
    """Parse one workflow file as YAML."""
    if yaml is None:
        raise WorkflowError("PyYAML is not installed")
    try:
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - malformed YAML
        raise WorkflowError(str(exc)) from exc
    if not isinstance(parsed, dict):
        raise WorkflowError("the workflow is not a mapping")
    return parsed


def _run_bodies(job: dict) -> list[str]:
    """Every `run:` body in a job, as one string per step."""
    bodies = []
    for step in job.get("steps") or []:
        if not isinstance(step, dict):
            continue
        run = step.get("run")
        if isinstance(run, str):
            bodies.append(run)
    return bodies


# --------------------------------------------------------------------------
# Rule 1: the suite step must establish that it collected tests.
# --------------------------------------------------------------------------

#: The assertion the step must make.  It is checked for PRESENCE, so a
#: step that keeps the assertion is fine wherever it moves to.
#:
#: The marker is the TAP summary line the step greps for: node's TAP
#: reporter prints `# tests N` and the step must insist that N is not
#: zero.  A step that greps for `# tests [1-9]` proves the suite was
#: collected; a step that does not prove it can be green over an empty
#: suite.
_COLLECTION_ASSERTION = "# tests"


def _node_test_steps(workflow: dict, path: Path) -> list[tuple[str, str]]:
    """The steps that run `node --test`, as ``(job name, body)``."""
    found = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for body in _run_bodies(job):
            if _NODE_TEST_MARKER in body:
                found.append((job_name, body))
    return found


def _collection_assertion_problems(
    workflow: dict, path: Path, marker: str = _NODE_TEST_MARKER
) -> list[str]:
    """Every problem with the suite step's proof that it ran tests."""
    problems: list[str] = []
    steps = _node_test_steps(workflow, path)
    if not steps:
        return problems
    for job_name, body in steps:
        if _COLLECTION_ASSERTION not in body:
            problems.append(
                "%s: job %r: the step that runs the TypeScript face's suite "
                "does not assert that it collected any test. `node "
                "--test` exits 0 when its glob matches nothing -- "
                "measured -- so the step reports success whether the suite "
                "exists, is collected, or runs. The step must assert a "
                "non-zero test count: run node's TAP reporter and insist "
                "the `# tests N` line has N > 0."
                % (path.name, job_name)
            )
    return problems


# --------------------------------------------------------------------------
# Rule 2: the face has no dependencies.
# --------------------------------------------------------------------------

#: A dependency NAME.  A scoped package is `@scope/name`.
_DEP_NAME = re.compile(r"^[A-Za-z0-9@._/-]+$")


def _package_json(manifest: Path) -> dict:
    """Read the face's `package.json`, or an empty mapping."""
    if not manifest.is_file():
        return {}
    try:
        parsed = json.loads(manifest.read_text(encoding="utf-8"))
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _declared_dependencies(manifest: dict) -> list[tuple[str, str]]:
    """Every declared dependency, as ``(section, name)``."""
    found: list[tuple[str, str]] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies",
                    "peerDependencies"):
        block = manifest.get(section)
        if not isinstance(block, dict):
            continue
        for name in block:
            found.append((section, name))
    return found


def _bare_imports(source: str) -> list[str]:
    """Every bare (non-relative, non-`node:`) module a source imports.

    A bare specifier is a package from a registry.  `node:`-prefixed
    ones are the runtime's own modules, and relative ones are the face's
    own files.
    """
    found = []
    for match in _IMPORT.finditer(source):
        module = match.group("module")
        if module.startswith(".") or module.startswith("node:"):
            continue
        found.append(module)
    for match in _DYNAMIC_IMPORT.finditer(source):
        module = match.group("module")
        if module.startswith(".") or module.startswith("node:"):
            continue
        found.append(module)
    return found


def _dependency_problems(
    manifest: dict, sources: dict[str, str], manifest_name: str = "package.json"
) -> list[str]:
    """Every problem with the face's dependencies."""
    problems: list[str] = []
    for section, name in _declared_dependencies(manifest):
        problems.append(
            "%s declares %r in %s. The TypeScript face is installed from "
            "the repository and never from a registry, so a declared "
            "dependency is a package resolved from the index by whoever "
            "installs it -- unpinned and unhashed, because the face has no "
            "lockfile and its CI step runs no install. A dependency here "
            "must be pinned by a lockfile, which means the CI step must "
            "install from it."
            % (manifest_name, name, section)
        )
    for path, source in sorted(sources.items()):
        for module in _bare_imports(source):
            problems.append(
                "%s imports %r. A bare specifier is a package from a "
                "registry: it is resolved to whatever the index offers at "
                "that moment, with no lock and no hash. The face's "
                "contract is that it installs nothing, and a bare import "
                "breaks that contract without anything saying so."
                % (path, module)
            )
    return problems


def _lockfile_problems(sdk_dir: Path) -> list[str]:
    """Every problem with a lockfile the face does not use."""
    problems: list[str] = []
    lock = sdk_dir / "package-lock.json"
    if lock.is_file():
        problems.append(
            "%s/package-lock.json exists, but no CI step installs from it: "
            "the suite step runs `node --test` with no `npm ci` and no "
            "`npm install`. A lockfile nobody installs from is a promise "
            "of pinned installs that nothing honours, and it is a "
            "half-built supply-chain control -- the file says the "
            "dependencies are pinned while the runner resolves them "
            "anyway." % SDK_REL
        )
    return problems


# --------------------------------------------------------------------------
# The gate.
# --------------------------------------------------------------------------


# --------------------------------------------------------------------------
# The surfaces must EXIST.
#
# A gate that reports its property over a surface that is NOT THERE has
# established nothing.  Measured, before this rule: with `sdk-ts/`
# deleted from the tree, this gate printed "the TypeScript face's suite
# step proves it collected tests, and the face installs nothing" and
# exited 0 -- over a face that no longer existed.  The same is true of
# the workflow: with `test.yml` deleted, the gate was green over a
# workflow that no longer ran the suite.
#
# So the face's directory and the workflow that runs it are REQUIRED.
# --------------------------------------------------------------------------


def _absent_surface_problems(
    sdk_dir: Path | None = None, workflow_path: Path | None = None
) -> list[str]:
    """Every governed surface that is not there.

    The surfaces are the REAL ones by default, and are read from the
    module globals so a coverage case can point them at a crafted tree.
    """
    found: list[str] = []
    if sdk_dir is None:
        sdk_dir = SDK_TS
    if workflow_path is None:
        workflow_path = WORKFLOWS / "test.yml"
    if not sdk_dir.is_dir():
        found.append(
            "%s does not exist. The gate cannot establish that the "
            "TypeScript face's suite step proves it collected tests, or "
            "that the face has no unchecked dependency, when the face "
            "itself is absent." % SDK_REL
        )
    elif not (sdk_dir / "package.json").is_file():
        found.append(
            "%s/package.json does not exist. The gate cannot establish "
            "that the face declares no dependency when the manifest that "
            "declares them is absent." % SDK_REL
        )
    if not workflow_path.is_file():
        found.append(
            "%s does not exist. The gate cannot establish that the "
            "TypeScript face's suite step proves it collected tests when "
            "the workflow that runs it is absent."
            % _relative(workflow_path)
        )
    return found


def _relative(path: Path) -> str:
    """A path, relative to the repository root."""
    try:
        return str(path.relative_to(REPO))
    except ValueError:
        return str(path)


def problems_for(
    workflow: dict | None = None,
    workflow_path: Path | None = None,
    manifest: dict | None = None,
    sources: dict[str, str] | None = None,
    sdk_dir: Path | None = None,
) -> list[str]:
    """Every problem with the TypeScript face and the step that runs it.

    The arguments are the INJECTION points: each defaults to the real
    tree, and the self-test passes a crafted tree in so that a rule can
    be driven with a known input.
    """
    problems: list[str] = []
    if workflow is None or workflow_path is None:
        if yaml is None:
            return problems
        candidates = (
            [WORKFLOWS / "test.yml"] if WORKFLOWS.is_dir() else []
        )
        for candidate in candidates:
            if not candidate.is_file():
                continue
            try:
                parsed = load(candidate)
            except WorkflowError as exc:
                problems.append("%s: cannot be parsed as YAML: %s"
                                % (candidate.name, exc))
                continue
            problems.extend(_collection_assertion_problems(parsed, candidate))
    else:
        problems.extend(_collection_assertion_problems(workflow, workflow_path))

    if manifest is None:
        manifest = _package_json(SDK_TS / "package.json")
    if sources is None:
        sources = _read_sources(SDK_TS)
    problems.extend(_dependency_problems(manifest, sources))
    if sdk_dir is None:
        sdk_dir = SDK_TS
    problems.extend(_lockfile_problems(sdk_dir))
    return problems


def _read_sources(sdk_dir: Path) -> dict[str, str]:
    """Every source file of the face, as ``path -> text``."""
    sources: dict[str, str] = {}
    if not sdk_dir.is_dir():
        return sources
    for path in sorted(sdk_dir.glob("**/*.ts")):
        try:
            sources["%s/%s" % (SDK_REL, path.relative_to(sdk_dir))] = path.read_text(
                encoding="utf-8"
            )
        except OSError:
            continue
    return sources


def all_problems() -> list[str]:
    """Every problem in the real tree.

    The absent-surface rule is applied HERE, and not inside
    `problems_for`, because the crafted self-test cases hand the gate
    their own manifest, sources and workflow -- and a rule that insists
    the REAL surfaces exist would fire on every one of them, saying
    nothing about the rule under test.
    """
    problems = problems_for()
    problems.extend(_absent_surface_problems())
    return problems


# --------------------------------------------------------------------------
# The self-test.
# --------------------------------------------------------------------------


_CLEAN_WORKFLOW = """
jobs:
  agent-runtime:
    steps:
      - name: TypeScript face tests
        run: |
          node --version
          cd sdk-ts && node --test --test-reporter=tap "test/*.test.ts" | tee /tmp/ts.tap
          grep -E '^# tests [1-9]' /tmp/ts.tap
"""

_VACUOUS_WORKFLOW = """
jobs:
  agent-runtime:
    steps:
      - name: TypeScript face tests
        run: |
          node --version
          cd sdk-ts && node --test "test/*.test.ts"
"""

_CLEAN_MANIFEST = {
    "name": "@northstar/agent-runtime",
    "private": True,
    "dependencies": {},
    "devDependencies": {},
}

#: The self-test cases: a name, the workflow, the manifest, the sources,
#: the number of problems that input must produce, and an optional
#: `package-lock.json` to plant in the face's directory.
#:
#: The lockfile is the last field because it is the only case that needs
#: a FILE on disk: the rule is about a file's existence, so a case for
#: it cannot be expressed as a string.
_SELF_TEST_CASES = [
    (
        "a suite step that asserts a test count is not a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/index.ts": 'import { a } from "./a.ts";\n'},
        0,
    ),
    (
        "a suite step that asserts nothing about the test count is a problem",
        _VACUOUS_WORKFLOW,
        _CLEAN_MANIFEST,
        {},
        1,
    ),
    (
        "a declared dependency is a problem",
        _CLEAN_WORKFLOW,
        {"dependencies": {"left-pad": "^1.0.0"}},
        {},
        1,
    ),
    (
        "a declared devDependency is a problem",
        _CLEAN_WORKFLOW,
        {"devDependencies": {"typescript": "^5.0.0"}},
        {},
        1,
    ),
    (
        "a bare import is a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/run.ts": 'import { Client } from "some-package";\n'},
        1,
    ),
    (
        "a bare dynamic import is a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/run.ts": 'const m = await import("some-package");\n'},
        1,
    ),
    (
        "a relative import is not a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/run.ts": 'import { a } from "./options.ts";\n'},
        0,
    ),
    (
        "a node: import is not a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/run.ts": 'import { readFileSync } from "node:fs";\n'},
        0,
    ),
    (
        "an import TYPE is not a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/run.ts": 'import type { X } from "./x.ts";\n'},
        0,
    ),
    (
        "a bare import inside a comment is not a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/run.ts": "// import { x } from 'some-package'\n"},
        0,
    ),
    (
        "a bare export-from is a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/index.ts": 'export { Client } from "some-package";\n'},
        1,
    ),
    (
        "a bare star export is a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/index.ts": 'export * from "some-package";\n'},
        1,
    ),
    (
        "an import inside a string literal is not a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {"src/run.ts": 'const s = \'import x from "some-package"\';\n'},
        0,
    ),
    (
        "a lockfile nobody installs from is a problem",
        _CLEAN_WORKFLOW,
        _CLEAN_MANIFEST,
        {},
        1,
        True,
    ),
]


def _self_test_problems(case) -> list[str]:
    """The problems one crafted case produces."""
    _, workflow_text, manifest, sources, expected = case[:5]
    plant_lock = len(case) > 5 and case[5]
    workflow = yaml.safe_load(workflow_text) if yaml is not None else {}
    path = Path("test.yml")
    if not plant_lock:
        return problems_for(
            workflow=workflow,
            workflow_path=path,
            manifest=manifest,
            sources=sources,
            sdk_dir=SDK_TS,
        )
    # The lockfile rule is about a FILE's existence, so the case plants
    # one in a scratch directory of its own.  The scratch directory is
    # NOT the repository's: a case that wrote into the tree would leave
    # a `package-lock.json` behind for the next case, and the next case
    # would then be reporting a file it did not plant.
    import shutil
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        sdk = Path(directory) / "sdk-ts"
        sdk.mkdir()
        (sdk / "package-lock.json").write_text('{"lockfileVersion": 3}\n')
        return problems_for(
            workflow=workflow,
            workflow_path=path,
            manifest=manifest,
            sources=sources,
            sdk_dir=sdk,
        )


#: How many times the coverage check has RUN in this process.
#:
#: The counter exists because a check on the checks has the same shape as
#: any other check: it can be switched off.  `self_test` asserts that
#: the coverage check ran, so removing the call is caught rather than
#: silently narrowing what the self-test covers.
_COVERAGE_CHECKS_RUN = 0

#: How many times the absent-surface coverage check has RUN in this
#: process.  Pinned for the same reason as the count above: a check on
#: the checks can be switched off too.
_ABSENT_CHECKS_RUN = 0


def _coverage_problems() -> list[str]:
    """The surfaces the gate must read, checked through its OWN entry point.

    The crafted cases call the rule functions DIRECTLY, so they can never
    see the CALLER stop calling them: a gate whose `problems_for` stopped
    reading the workflow still passes every crafted case, because every
    crafted case hands it the workflow.  That is the same shape as the
    CI-30 finding, and it is the shape that left the TypeScript suite
    step unguarded in the first place.

    So the coverage is checked by pointing the gate's OWN globals at a
    crafted tree and calling it with no arguments.
    """
    import shutil
    import tempfile

    global _COVERAGE_CHECKS_RUN
    global _ABSENT_CHECKS_RUN
    _COVERAGE_CHECKS_RUN += 1
    _ABSENT_CHECKS_RUN += 1

    found: list[str] = []
    saved = (WORKFLOWS, SDK_TS)
    try:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            workflows = base / "workflows"
            workflows.mkdir()
            # The workflow carries the VACUOUS step: `node --test` with
            # nothing that asserts a test count.
            (workflows / "test.yml").write_text(
                "jobs:\n"
                "  agent-runtime:\n"
                "    steps:\n"
                "      - name: TypeScript face tests\n"
                "        run: |\n"
                "          cd sdk-ts && node --test \"test/*.test.ts\"\n",
                encoding="utf-8",
            )
            sdk = base / "sdk-ts"
            sdk.mkdir()
            # The manifest declares a package from the registry.
            (sdk / "package.json").write_text(
                '{\n  "name": "@northstar/agent-runtime",\n'
                '  "private": true,\n'
                '  "dependencies": {"some-package": "^1.0.0"},\n'
                '  "devDependencies": {}\n}\n',
                encoding="utf-8",
            )
            # And a source imports a bare module.
            (sdk / "run.ts").write_text(
                'import { Client } from "some-other-package";\n',
                encoding="utf-8",
            )
            globals()["WORKFLOWS"] = workflows
            globals()["SDK_TS"] = sdk
            reported = all_problems()
    finally:
        globals()["WORKFLOWS"] = saved[0]
        globals()["SDK_TS"] = saved[1]

    expected = (
        ("does not assert that it collected any test",
         "the gate does not read the workflow, so a suite step that is "
         "green over an empty suite is not caught"),
        ("declares 'some-package' in dependencies",
         "the gate does not read the face's manifest"),
        ("imports 'some-other-package'",
         "the gate does not read the face's sources"),
    )
    for marker, complaint in expected:
        if not any(marker in problem for problem in reported):
            found.append(
                "the gate's own entry point reported no problem for %s. "
                "%s. (reported: %r)" % (marker, complaint, reported)
            )

    # And the ABSENT surface: with the face's directory gone, the gate
    # must not report that the face installs nothing -- it has
    # established nothing at all.
    saved = SDK_TS
    try:
        with tempfile.TemporaryDirectory() as directory:
            globals()["SDK_TS"] = Path(directory) / "not-here"
            absent = all_problems()
    finally:
        globals()["SDK_TS"] = saved
    if not any("does not exist" in problem for problem in absent):
        found.append(
            "the gate's own entry point reported no problem for a "
            "TypeScript face whose directory is absent. A gate that "
            "reports its property over a surface that is not there has "
            "established nothing -- measured: with `sdk-ts/` deleted, the "
            "gate printed that the face's suite step proves it collected "
            "tests, and exited 0. (reported: %r)" % (absent,)
        )
    # And the face PRESENT but its manifest ABSENT: a different hole,
    # and a different branch.  The face directory existing is not the
    # same surface as the manifest inside it existing.
    saved = SDK_TS
    try:
        with tempfile.TemporaryDirectory() as directory:
            bare = Path(directory) / "sdk-ts"
            bare.mkdir()
            globals()["SDK_TS"] = bare
            no_manifest = all_problems()
    finally:
        globals()["SDK_TS"] = saved
    if not any("package.json does not exist" in problem
               for problem in no_manifest):
        found.append(
            "the gate's own entry point reported no problem for a "
            "TypeScript face whose manifest is absent while its directory "
            "exists. The rule must reach both. (reported: %r)"
            % (no_manifest,)
        )

    # And the WORKFLOW absent: the face's suite step runs nowhere.
    saved = WORKFLOWS
    try:
        with tempfile.TemporaryDirectory() as directory:
            globals()["WORKFLOWS"] = Path(directory) / "no-workflows"
            no_workflow = all_problems()
    finally:
        globals()["WORKFLOWS"] = saved
    if not any("does not exist" in problem for problem in no_workflow):
        found.append(
            "the gate's own entry point reported no problem for a tree "
            "whose workflow that runs the TypeScript face's suite is "
            "absent. (reported: %r)" % (no_workflow,)
        )

    if _ABSENT_CHECKS_RUN != 1:
        found.append(
            "the gate's own coverage: the absent-surface coverage check "
            "ran %d time(s), not 1. A check on the checks can be switched "
            "off too, so the count is pinned." % _ABSENT_CHECKS_RUN
        )
    return found


def self_test() -> int:
    """Check that the rules fire on the defects they claim to catch."""
    failures: list[str] = []
    if yaml is None:
        print("TYPESCRIPT FACE SELF-TEST: PyYAML is not installed", file=sys.stderr)
        return 1
    for case in _SELF_TEST_CASES:
        name = case[0]
        expected = case[4]
        found = _self_test_problems(case)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), got %d: %r"
                % (name, expected, len(found), found)
            )
    for problem in _coverage_problems():
        failures.append("the gate's own coverage: %s" % problem)
    if _COVERAGE_CHECKS_RUN != 1:
        failures.append(
            "the gate's own coverage: the coverage check ran %d time(s), "
            "not 1. A check on the checks has the same shape as any other "
            "check -- it can be switched off -- so the count is pinned."
            % _COVERAGE_CHECKS_RUN
        )
    if failures:
        for failure in failures:
            print("TYPESCRIPT FACE SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed." % (len(failures), len(_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print("typescript-face self-test: %d case(s) passed" % len(_SELF_TEST_CASES))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
    found = all_problems()
    if found:
        for problem in found:
            print("TYPESCRIPT FACE: %s" % problem, file=sys.stderr)
        print(
            "\n%d typescript face problem(s). A suite step that reports "
            "success over an empty suite is a green light wired to "
            "nothing." % len(found),
            file=sys.stderr,
        )
        return 1
    print(
        "the TypeScript face's suite step proves it collected tests, and "
        "the face installs nothing"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
