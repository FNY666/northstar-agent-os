#!/usr/bin/env python3
"""Check that the workflows' CONTRACTS hold, not just their pins.

`scripts/check-ci-action-pins.py` answers one question: is every third-party
action pinned to a commit SHA.  This script answers a different set of
questions, all of them of the same shape -- "does this workflow say what it
appears to say?" -- and all of them are questions a pin check cannot answer,
because a workflow can be perfectly pinned and still never do the thing it
is written to do.

The questions:

1. **Does every step's `with:` block use inputs the action declares?**
   An action declares its inputs in its own `action.yml`.  An input it does
   not declare is not an error: GitHub passes it through and the action
   ignores it.  So `run-seconds: 60` on ClusterFuzzLite's `run_fuzzers`
   looked like a 60-second budget and was in fact the action's DEFAULT, 600
   seconds.  A silently ignored input is worse than a wrong one, because
   the file says one thing and the job does another.

2. **Does every required input the action declares actually get a value?**
   The other direction of the same defect.

3. **Does a workflow that uploads SARIF grant `security-events: write`?**
   `github/codeql-action/upload-sarif` says so itself, in its own
   `action.yml`: "The token must be the built-in GitHub Actions token, and
   the workflow must have the `security-events: write` permission."  Without
   the grant the upload is refused by the API with a 403, the action warns
   and then re-throws, and the step fails -- so the scan runs, measures, and
   the result is dropped.

4. **Does the scorecard job contain only `uses:` steps?**
   The Scorecard API verifies the workflow before it accepts published
   results.  Its verifier rejects any step in the scorecard job that is a
   `run:` step (`errEmptyStepUses`), and any job-level `env`/`defaults`,
   and a container or services, and a workflow-level write permission.

5. **Does every step that runs an interpreter find that interpreter?**
   A step that runs `trivy` on a runner that has no trivy fails with exit
   127 before it measures anything.

6. **Does a `semgrep ci --config` step carry the app token?**
   `semgrep ci` refuses to run when it is logged in AND given `--config`:
   it exits 2 before it scans anything.  The secret's presence was not
   coverage -- it was the failure.

7. **Does every CodeQL analyze/upload pair name a file that can exist?**
   The analyze step's `output` input is a DIRECTORY, and the SARIF inside
   it is named after the CANONICAL language id, not the alias.

The action input tables below were read from each action's own `action.yml`
at the pinned SHA, which is where the truth lives.  They are recorded here
rather than fetched at run time because the gate has to run offline, in CI,
on a repository whose whole point in this slice was not to depend on the
network for its own checks.

The tables are keyed by ``owner/repo`` -- not by SHA -- because an input
name is a property of the action, not of the commit, and the pin check
already proves that every reference resolves to a pinned SHA.  The SHA each
row was read at is recorded next to it, so a reviewer can check the table
against upstream and see which version it describes.

The one dependency is PyYAML, because the workflows are PARSED rather than
line-scanned.  A line-scanner would have to re-implement indentation, block
scalars and quoting to find a step's `with:` block, and every one of those
is a place where the scanner answers a different question than the runner
does.  The pin is `pyyaml==6.0.3`, the version the gate was developed and
self-tested against.  CI installs it from `build-constraints.lock`, which
carries the version AND the artefact's hash, so the parser this gate
reads the workflows with is verified on the way in -- and the lock also
carries `pip` and `setuptools`, so it is the lock for everything this
repository's CI installs from the index, not a requirements file of its
own.

Run: python3 scripts/check-ci-workflow-contracts.py
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - the gate's own dependency
    yaml = None

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"


# --------------------------------------------------------------------------
# The declared inputs of every third-party action this repository uses.
#
# ``owner/repo -> (sha the table was read at, {input: required})``
#
# Read from each action's own action.yml at that SHA.
# --------------------------------------------------------------------------
ACTION_INPUTS: dict[str, tuple[str, dict[str, bool]]] = {
    "actions/checkout": (
        "11d5960a326750d5838078e36cf38b85af677262",
        {
            "repository": False,
            "ref": False,
            "token": False,
            "ssh-key": False,
            "ssh-known-hosts": False,
            "ssh-strict": False,
            "ssh-user": False,
            "persist-credentials": False,
            "path": False,
            "clean": False,
            "filter": False,
            "sparse-checkout": False,
            "sparse-checkout-cone-mode": False,
            "fetch-depth": False,
            "fetch-tags": False,
            "show-progress": False,
            "lfs": False,
            "submodules": False,
            "set-safe-directory": False,
            "github-server-url": False,
        },
    ),
    "actions/setup-python": (
        "a26af69be951a213d495a4c3e4e4022e16d87065",
        {
            "python-version": False,
            "python-version-file": False,
            "architecture": False,
            "check-latest": False,
            "token": False,
            "cache": False,
            "cache-dependency-path": False,
            "update-environment": False,
            "allow-prereleases": False,
            "freethreaded": False,
        },
    ),
    "actions/setup-node": (
        "49933ea5288caeca8642d1e84afbd3f7d6820020",
        {
            "always-auth": False,
            "node-version": False,
            "node-version-file": False,
            "architecture": False,
            "check-latest": False,
            "registry-url": False,
            "scope": False,
            "token": False,
            "cache": False,
            "cache-dependency-path": False,
            "mirror": False,
            "mirror-token": False,
        },
    ),
    "actions/upload-artifact": (
        "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        {
            "name": False,
            "path": True,
            "if-no-files-found": False,
            "retention-days": False,
            "compression-level": False,
            "overwrite": False,
            "include-hidden-files": False,
            "archive": False,
            "artifact-id": False,
            "artifact-url": False,
            "artifact-digest": False,
        },
    ),
    "actions/download-artifact": (
        "9000827ccba6bdab643e8b6fd33ac0654aef8333",
        {
            "name": False,
            "path": False,
            "pattern": False,
            "merge-multiple": False,
            "github-token": False,
            "repository": False,
            "run-id": False,
            "artifact-ids": False,
            "skip-decompress": False,
            "digest": False,
        },
    ),
    "ossf/scorecard-action": (
        "23f22cd43608bae7a1f1fa2603d7314dee9538a5",
        {
            "results_file": True,
            "results_format": True,
            "repo_token": False,
            "publish_results": False,
            "file_mode": False,
            "fail_on_publish_error": False,
            "internal_publish_base_url": False,
            "internal_default_token": False,
        },
    ),
    "github/codeql-action/init": (
        "bd1677e6543e453c6fa94c1e3b3227af5a7d69d6",
        {
            "analysis-kinds": False,
            "build-mode": False,
            "check-run-id": False,
            "config": False,
            "config-file": False,
            "db-location": False,
            "debug": False,
            "debug-artifact-name": False,
            "debug-database-name": False,
            "dependency-caching": False,
            "external-repository-token": False,
            "job-status": False,
            "languages": False,
            "matrix": False,
            "packs": False,
            "quality-queries": False,
            "queries": False,
            "ram": False,
            "registries": False,
            "setup-python-dependencies": False,
            "source-root": False,
            "threads": False,
            "token": False,
            "tools": False,
            "trap-caching": False,
        },
    ),
    "github/codeql-action/autobuild": (
        "bd1677e6543e453c6fa94c1e3b3227af5a7d69d6",
        {"matrix": False, "token": False, "working-directory": False},
    ),
    "github/codeql-action/analyze": (
        "bd1677e6543e453c6fa94c1e3b3227af5a7d69d6",
        {
            "add-snippets": False,
            "category": False,
            "check_name": False,
            "checkout_path": False,
            "cleanup-level": False,
            "expect-error": False,
            "matrix": False,
            "output": False,
            "post-processed-sarif-path": False,
            "ram": False,
            "ref": False,
            "sha": False,
            "skip-queries": False,
            "threads": False,
            "token": False,
            "upload": False,
            "upload-database": False,
            "wait-for-processing": False,
        },
    ),
    "github/codeql-action/upload-sarif": (
        "bd1677e6543e453c6fa94c1e3b3227af5a7d69d6",
        {
            "category": False,
            "checkout_path": False,
            "matrix": False,
            "ref": False,
            "sarif_file": True,
            "sha": False,
            "token": False,
            "wait-for-processing": False,
        },
    ),
    "aquasecurity/setup-trivy": (
        "81e514348e19b6112ce2a7e3ecbafe19c1e1f567",
        {
            "version": False,
            "path": False,
            "cache": False,
            "token": False,
            "github-server-url": False,
        },
    ),
    "google/clusterfuzzlite/actions/build_fuzzers": (
        "884713a6c30a92e5e8544c39945cd7cb630abcd1",
        {
            "allowed-broken-targets-percentage": False,
            "bad-build-check": False,
            "dry-run": False,
            "github-token": False,
            "keep-unaffected-fuzz-targets": False,
            "language": False,
            "project-src-path": False,
            "sanitizer": False,
            "storage-repo": False,
            "storage-repo-branch": False,
            "storage-repo-branch-coverage": False,
            "upload-build": False,
        },
    ),
    "google/clusterfuzzlite/actions/run_fuzzers": (
        "884713a6c30a92e5e8544c39945cd7cb630abcd1",
        {
            "language": False,
            "fuzz-seconds": True,
            "dry-run": False,
            "sanitizer": False,
            "mode": False,
            "github-token": True,
            "storage-repo": False,
            "storage-repo-branch": False,
            "storage-repo-branch-coverage": False,
            "report-unreproducible-crashes": False,
            "minimize-crashes": False,
            "parallel-fuzzing": False,
            "output-sarif": False,
        },
    ),
}


#: The action that uploads SARIF to GitHub's code scanning, and the
#: permission its own action.yml names as required.
SARIF_UPLOADER = "github/codeql-action/upload-sarif"

#: The permission that permission is.
SARIF_PERMISSION = "security-events"

#: The action whose job the Scorecard API's verifier inspects.
SCORECARD_ACTION = "ossf/scorecard-action"

#: A `uses:` line, in a step, with the action and the ref.
_USES = re.compile(
    r"^(?P<indent>\s*)(?:-\s+)?uses:\s*"
    r"(?P<action>[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)"
    r"@(?P<ref>[^\s#]+)"
    r"\s*(?P<comment>#.*)?$"
)

#: A `run:` line, in a step.
_RUN = re.compile(r"^(?P<indent>\s*)(?:-\s+)?run:\s*(?P<body>.*)$")


class WorkflowError(Exception):
    """The workflow file could not be parsed as YAML."""


def load(path: Path) -> dict:
    """Parse one workflow file.

    YAML is parsed, not line-scanned: a rule that read the text would have
    to re-implement indentation, block scalars and quoting to find the
    `with:` block of a step, and every one of those is a place where a
    line-scanner would answer a different question than the runner does.
    """
    if yaml is None:
        raise WorkflowError("PyYAML is not installed")
    try:
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - malformed YAML
        raise WorkflowError(str(exc)) from exc
    if not isinstance(parsed, dict):
        raise WorkflowError("the workflow is not a mapping")
    return parsed


def steps_of(job: dict) -> list[dict]:
    """The steps of a job, as a list of mappings."""
    steps = job.get("steps") or []
    return [step for step in steps if isinstance(step, dict)]


def action_of(step: dict) -> str | None:
    """The `owner/repo` a step uses, or None if it does not use an action.

    A LOCAL reusable workflow (``./.github/workflows/x.yml``) has no
    upstream input table, so it is not looked up.
    """
    uses = step.get("uses")
    if not isinstance(uses, str):
        return None
    if "@" not in uses:
        return None
    name = uses.split("@", 1)[0]
    if name.startswith("."):
        return None
    return name


def granted_permissions(job: dict, workflow: dict) -> set[str]:
    """The scopes granted WRITE in a job.

    A job-level `permissions:` block REPLACES the workflow-level one
    rather than adding to it, so the job's own block is what counts when
    it has one.  This mirrors GitHub's own documented behaviour.
    """
    block = job.get("permissions")
    if block is None:
        block = workflow.get("permissions")
    if not isinstance(block, dict):
        # `permissions: read-all` / `write-all`, or absent.  `write-all`
        # grants every scope, so treat it as granting everything.
        if isinstance(block, str) and block.strip() == "write-all":
            return {"*"}
        return set()
    return {
        scope
        for scope, value in block.items()
        if isinstance(value, str) and value.strip() == "write"
    }


def input_problems(step: dict, action: str) -> list[str]:
    """The input problems in one step."""
    table = ACTION_INPUTS.get(action)
    if table is None:
        return []
    _sha, declared = table
    given = step.get("with")
    if not isinstance(given, dict):
        given = {}
    problems: list[str] = []
    for key in given:
        if key not in declared:
            problems.append(
                "sets %r, which %s does not declare as an input. An "
                "undeclared input is ignored, so this line does not do "
                "what it says." % (key, action)
            )
    for key, required in declared.items():
        if required and key not in given:
            problems.append(
                "does not set %r, which %s declares as REQUIRED" % (key, action)
            )
    return problems


def sarif_problems(workflow: dict, path: Path) -> list[str]:
    """Every SARIF upload that has no `security-events: write`."""
    problems: list[str] = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for index, step in enumerate(steps_of(job)):
            if action_of(step) != SARIF_UPLOADER:
                continue
            granted = granted_permissions(job, workflow)
            if SARIF_PERMISSION not in granted:
                problems.append(
                    "%s: job %r uploads SARIF with %s but does not grant "
                    "%s: write. The action's own action.yml says: \"The token "
                    "must be the built-in GitHub Actions token, and the "
                    "workflow must have the `security-events: write` "
                    "permission.\" Without it the upload is refused and the "
                    "step fails, so the scan's result is discarded."
                    % (path.name, job_name, SARIF_UPLOADER, SARIF_PERMISSION)
                )
            _ = index
    return problems


def scorecard_problems(workflow: dict, path: Path) -> list[str]:
    """The Scorecard API verifier's rules, applied to this workflow.

    The rules come from ossf/scorecard-infra's
    `api/app/server/verify_workflow.go` (moved there from
    ossf/scorecard-webapp on 2026-09-08; the rules are unchanged).
    """
    problems: list[str] = []
    scorecard_job = None
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        if any(action_of(step) == SCORECARD_ACTION for step in steps_of(job)):
            scorecard_job = (job_name, job)
            break
    if scorecard_job is None:
        return problems
    job_name, job = scorecard_job

    # The scorecard job must only have steps with `uses`.
    for step in steps_of(job):
        if step.get("run") is not None and action_of(step) is None:
            problems.append(
                "%s: the scorecard job %r has a `run:` step. The Scorecard "
                "API's verifier rejects it: \"scorecard job must only have "
                "steps with `uses`\" (errEmptyStepUses). The published "
                "results are then refused, and with fail_on_publish_error "
                "defaulting to false that refusal is only a warning -- so "
                "the repository silently stops appearing on the Scorecard "
                "dashboard." % (path.name, job_name)
            )

    # The scorecard job must not have env vars or defaults.
    if job.get("env"):
        problems.append(
            "%s: the scorecard job %r sets `env:`. The Scorecard API's "
            "verifier rejects it: \"scorecard job contains env vars\"."
            % (path.name, job_name)
        )
    if job.get("defaults"):
        problems.append(
            "%s: the scorecard job %r sets `defaults:`. The Scorecard API's "
            "verifier rejects it: \"scorecard job must not have defaults "
            "set\"." % (path.name, job_name)
        )

    # The scorecard job must not have a container or services.
    if job.get("container"):
        problems.append(
            "%s: the scorecard job %r sets `container:`. The Scorecard "
            "API's verifier rejects it: \"job contains container or "
            "service\"." % (path.name, job_name)
        )
    if job.get("services"):
        problems.append(
            "%s: the scorecard job %r sets `services:`. The Scorecard "
            "API's verifier rejects it: \"job contains container or "
            "service\"." % (path.name, job_name)
        )

    # No workflow-level permission may be `write`.
    workflow_perms = workflow.get("permissions")
    if isinstance(workflow_perms, dict):
        for scope, value in workflow_perms.items():
            if isinstance(value, str) and value.strip() == "write":
                problems.append(
                    "%s: the workflow-level permission %r is `write`. The "
                    "Scorecard API's verifier rejects a workflow-level "
                    "write permission: \"global perm is set to write\"."
                    % (path.name, scope)
                )
    if isinstance(workflow_perms, str) and workflow_perms.strip() == "write-all":
        problems.append(
            "%s: the workflow-level permission is `write-all`. The "
            "Scorecard API's verifier rejects it: \"global perm is set to "
            "write-all\"." % path.name
        )

    # The workflow must not have a top-level env or defaults.
    if workflow.get("env"):
        problems.append(
            "%s: the workflow sets a top-level `env:`. The Scorecard API's "
            "verifier rejects it: \"workflow contains global env vars or "
            "defaults\"." % path.name
        )
    if workflow.get("defaults"):
        problems.append(
            "%s: the workflow sets a top-level `defaults:`. The Scorecard "
            "API's verifier rejects it: \"workflow contains global env vars "
            "or defaults\"." % path.name
        )

    # No other job may have `id-token: write`.
    for other_name, other in (workflow.get("jobs") or {}).items():
        if other_name == job_name or not isinstance(other, dict):
            continue
        perms = other.get("permissions")
        if isinstance(perms, dict):
            token = perms.get("id-token")
            if isinstance(token, str) and token.strip() == "write":
                problems.append(
                    "%s: the job %r has `id-token: write`. The Scorecard "
                    "API's verifier rejects a non-scorecard job with "
                    "id-token: write." % (path.name, other_name)
                )

    # The runner label must be a supported GitHub-hosted Ubuntu label.
    runs_on = job.get("runs-on")
    labels = runs_on if isinstance(runs_on, list) else [runs_on]
    if len(labels) != 1:
        problems.append(
            "%s: the scorecard job %r must have exactly one runner label, "
            "and has %d." % (path.name, job_name, len(labels))
        )
    else:
        label = str(labels[0])
        if not re.match(r"^ubuntu-(latest|\d{2}\.\d{2})(-arm)?$", label):
            problems.append(
                "%s: the scorecard job %r runs on %r, which the Scorecard "
                "API's verifier does not accept. It accepts "
                "ubuntu-latest, ubuntu-NN.NN and their -arm variants."
                % (path.name, job_name, label)
            )
        elif not label.startswith("ubuntu-latest"):
            version = label.split("-")[1]
            if version < "22.04":
                problems.append(
                    "%s: the scorecard job %r runs on %r, which is older "
                    "than the minimum the Scorecard API's verifier accepts "
                    "(22.04)." % (path.name, job_name, label)
                )
    return problems


def _gate_tool_requirements() -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Every repository gate that declares the external tools it needs.

    The declaration lives in the gate's own source -- a script named
    `REQUIRED_TOOLS` listing the tools it shells out to -- so the
    requirement is read from where it is written rather than duplicated
    here.  A gate that needs `semgrep` and says so is a gate whose
    requirement a workflow can be checked against.
    """
    global _GATE_TOOL_REQUIREMENTS
    if _GATE_TOOL_REQUIREMENTS is not None:
        return _GATE_TOOL_REQUIREMENTS
    found: list[tuple[str, tuple[str, ...]]] = []
    scripts = sorted((REPO / "scripts").glob("*.py"))
    for script in scripts:
        try:
            tree = ast.parse(script.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        for node in tree.body:
            if not isinstance(node, ast.Assign):
                continue
            names = [
                target.id for target in node.targets
                if isinstance(target, ast.Name)
            ]
            if "REQUIRED_TOOLS" not in names:
                continue
            try:
                tools = ast.literal_eval(node.value)
            except ValueError:
                continue
            if isinstance(tools, (list, tuple)) and all(
                isinstance(tool, str) for tool in tools
            ):
                found.append((script.name, tuple(tools)))
    _GATE_TOOL_REQUIREMENTS = tuple(found)
    return _GATE_TOOL_REQUIREMENTS


#: The cached reading of the gates' declared tool requirements.
_GATE_TOOL_REQUIREMENTS: tuple[tuple[str, tuple[str, ...]], ...] | None = None

#: Container images that carry a tool the runner image does not.
#:
#: A step that runs a tool inside one of these images HAS the tool: the
#: image brings it.  The image is matched on its repository name, so a
#: pinned digest (`semgrep/semgrep@sha256:...`) is matched too -- the
#: digest is the pin, not a different image.
_CONTAINER_TOOLS: tuple[tuple[str, str], ...] = (
    ("semgrep/semgrep", "semgrep"),
)


def interpreter_problems(workflow: dict, path: Path) -> list[str]:
    """Every `run:` step that shells out to a tool the job never installs.

    A runner image is a FIXED list of tools.  `trivy` is not on it: the
    `actions/runner-images` Ubuntu 24.04 and 22.04 toolsets contain zero
    occurrences of "trivy".  So a step that runs `trivy` without an
    install step fails with exit 127 -- before it measures anything --
    and the job reads red for a reason that has nothing to do with the
    code it was scanning.
    """
    problems: list[str] = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        # A container brings its own tools; a job inside one is not
        # measured against the runner image.
        if job.get("container"):
            continue
        # A tool must be available AT the step that needs it.  The
        # availability is therefore carried forward step by step: a
        # setup action in step 3 provides its tool to step 3 and every
        # step after it, and NOT to step 2.
        #
        # That ordering matters.  A job-wide set would let a step that
        # runs a container image carrying the tool vouch for a step
        # BEFORE it -- so a job whose first step shells out to the tool
        # on the bare runner and whose later step runs the tool in a
        # container would read as covered, and the first step would
        # still fail.  The container brings the tool with it for THAT
        # step, and only for that step.
        available: set[str] = set()
        for step in steps_of(job):
            uses = step.get("uses")
            if isinstance(uses, str) and "setup-trivy" in uses:
                available.add("trivy")
            if isinstance(uses, str) and "setup-" in uses:
                for tool in ("trivy", "semgrep", "node", "python"):
                    if tool in uses:
                        available.add(tool)
            run = step.get("run")
            if not isinstance(run, str):
                continue
            # A `docker run` of an image that carries the tool brings it
            # with it -- the tool is present for THIS step, whatever the
            # runner image carries.
            here = set(available)
            for image, tool in _CONTAINER_TOOLS:
                if image in run:
                    here.add(tool)
            for tool in ("trivy",):
                if tool in here:
                    continue
                if re.search(r"(^|[\s;&|])%s(\s|$)" % re.escape(tool), run):
                    problems.append(
                        "%s: job %r runs %r but nothing in the job installs "
                        "it. The GitHub runner image does not carry it, so "
                        "the step fails with exit 127 before it measures "
                        "anything." % (path.name, job_name, tool)
                    )
            # And the tools a REPOSITORY GATE declares it needs.  A gate
            # that plants a defect and asks a tool whether the tool
            # reports it cannot measure anything without that tool, and
            # the gate says so in its own source -- so the requirement is
            # read from there rather than guessed from the step's text.
            for script, tools in _gate_tool_requirements():
                if script not in run:
                    continue
                for tool in tools:
                    if tool in here:
                        continue
                    problems.append(
                        "%s: job %r runs %r, which needs the %r tool, but "
                        "nothing in the job provides it AT THAT STEP. The "
                        "GitHub runner image does not carry %s, so the step "
                        "fails before it measures anything -- and a step "
                        "that fails before it measures anything is a step "
                        "that stops the job before the gates after it run."
                        % (path.name, job_name, script, tool, tool)
                    )
            # The container's tool does not survive the step: it was in
            # the image, and the image is gone.
            available = here - {
                tool for image, tool in _CONTAINER_TOOLS if image in run
            }
    return problems


#: `semgrep ci` refuses to run when it is logged in AND given `--config`.
#:
#: From cli/src/semgrep/commands/ci.py, v1.188.0 (the version in the
#: pinned image):
#:
#:     elif token and config:
#:       log.error("authenticated ci scans must use rules configured in the
#:                  app; remove the config flag or log out")
#:       sys.exit(FATAL_EXIT_CODE)          # 2
#:
#: `auth.get_token()` reads SEMGREP_APP_TOKEN from the environment, so
#: setting the secret on the step makes the job exit 2 BEFORE it scans
#: anything -- and a secret that is present but breaks the scan is worse
#: than no secret, because the workflow reads as "authenticated and
#: covered".
_SEMGREP_TOKEN = re.compile(r"SEMGREP_APP_TOKEN")


def semgrep_token_problems(workflow: dict, path: Path) -> list[str]:
    """Every `semgrep ci` step that carries the app token.

    The conflict is with `--config`, not with the token alone: a
    `semgrep ci` step that is logged in and given `--config` exits 2
    before it scans.  A `semgrep scan` step is unaffected -- the check
    lives only in ci.py -- so the rule is scoped to `semgrep ci`.
    """
    problems: list[str] = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in steps_of(job):
            run = step.get("run")
            if not isinstance(run, str):
                continue
            if not re.search(r"(^|[\s;&|])semgrep(\s+|$)", run):
                continue
            if not re.search(r"(^|[\s;&|])ci(\s|$)", run):
                continue
            if "--config" not in run:
                continue
            env = step.get("env")
            if not isinstance(env, dict):
                continue
            for key, value in env.items():
                if not isinstance(key, str) or not _SEMGREP_TOKEN.search(key):
                    continue
                problems.append(
                    "%s: job %r sets %s on a `semgrep ci --config` step. "
                    "semgrep ci refuses to run when it is logged in AND "
                    "given --config: it logs "
                    "'authenticated ci scans must use rules configured in "
                    "the app; remove the config flag or log out' and exits "
                    "2, so the job fails before it scans anything. A secret "
                    "that is present but breaks the scan is worse than no "
                    "secret, because the workflow reads as 'authenticated "
                    "and covered'." % (path.name, job_name, key)
                )
    return problems


#: The CodeQL languages whose SARIF file is named after the id, and the
#: ALIASES the action resolves to them.
#:
#: `analyze` writes `<outputDir>/<language>.sarif`, where `<language>` is
#: the CANONICAL id -- the action resolves the workflow's value through
#: the CodeQL CLI's alias table (`src/languages/builtin.json` maps
#: "javascript-typescript" to "javascript"), and the file is named after
#: the resolved id.  So a workflow that asks for the alias and then
#: uploads `<alias>.sarif` uploads a file that does not exist.
CODEQL_LANGUAGE_ALIASES = {
    "javascript": "javascript",
    "javascript-typescript": "javascript",
    "typescript": "javascript",
    "python": "python",
    "go": "go",
    "java": "java",
    "kotlin": "java",
    "cpp": "cpp",
    "csharp": "csharp",
    "ruby": "ruby",
    "rust": "rust",
    "swift": "swift",
    "csharp-decompiled": "csharp",
}


def _matrix_combinations(job: dict) -> list[dict]:
    """Every combination of matrix values a job expands into.

    A job with no matrix is one combination with no values.  A job with
    `matrix.include` is one combination per include entry.  A job with
    plain matrix axes is the product of the axes.
    """
    strategy = job.get("strategy")
    if not isinstance(strategy, dict):
        return [{}]
    matrix = strategy.get("matrix")
    if not isinstance(matrix, dict):
        return [{}]
    include = matrix.get("include")
    if isinstance(include, list) and include:
        combos = []
        for entry in include:
            combos.append(entry if isinstance(entry, dict) else {})
        return combos
    axes = {
        key: value
        for key, value in matrix.items()
        if key != "exclude" and isinstance(value, list)
    }
    if not axes:
        return [{}]
    combos = [{}]
    for key, values in axes.items():
        grown = []
        for combo in combos:
            for value in values:
                child = dict(combo)
                child[key] = value
                grown.append(child)
        combos = grown
    return combos


_MATRIX_REF = re.compile(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}")


def _substitute(template: str, combo: dict) -> list[str]:
    """Every string a matrix template expands to.

    A template that mentions no matrix key expands to itself.  A template
    that mentions one expands to one string per value that key takes in
    this combination.
    """
    refs = _MATRIX_REF.findall(template)
    if not refs:
        return [template]
    out = [template]
    for ref in refs:
        if ref not in combo:
            return []
        value = combo[ref]
        out = [item.replace("${{ matrix.%s }}" % ref, str(value)) for item in out]
    return out


def codeql_output_problems(workflow: dict, path: Path) -> list[str]:
    """Every CodeQL analyze/upload pair whose SARIF path cannot exist.

    Two separate facts are checked here, and both are about the FILE
    the upload step reads:

    1. `analyze`'s `output` input is a DIRECTORY, not a file name.
       The action does
       `const outputDir = actionsUtil.getRequiredInput("output")` and
       exports it as SARIF_RESULTS_OUTPUT_DIR, then writes
       `<outputDir>/<language>.sarif` into it.  So an `output` of
       "python-results.sarif" makes a DIRECTORY of that name, and an
       upload of "python-results.sarif/python-results.sarif" points at a
       file that was never written.

    2. The file is named after the CANONICAL language id, not the alias
       the workflow wrote.  "javascript-typescript" resolves to
       "javascript", so the file is "javascript.sarif".
    """
    problems: list[str] = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for combo in _matrix_combinations(job):
            output_dirs: list[str] = []
            languages: list[str] = []
            uploads: list[str] = []
            for step in steps_of(job):
                uses = step.get("uses")
                if not isinstance(uses, str):
                    continue
                given = step.get("with")
                if not isinstance(given, dict):
                    given = {}
                if uses.startswith("github/codeql-action/analyze@"):
                    out = given.get("output")
                    if isinstance(out, str):
                        output_dirs.extend(_substitute(out, combo))
                if uses.startswith("github/codeql-action/init@"):
                    lang = given.get("languages")
                    if isinstance(lang, str):
                        languages.extend(_substitute(lang, combo))
                if uses.startswith("github/codeql-action/upload-sarif@"):
                    sarif_file = given.get("sarif_file")
                    if isinstance(sarif_file, str):
                        uploads.extend(_substitute(sarif_file, combo))
            if not output_dirs or not uploads:
                continue
            for directory in output_dirs:
                if directory.endswith(".sarif"):
                    problems.append(
                        "%s: job %r sets the analyze step's `output` to %r, "
                        "which ends in .sarif. That input is a DIRECTORY, "
                        "not a file name: the action exports it as "
                        "SARIF_RESULTS_OUTPUT_DIR and writes "
                        "<outputDir>/<language>.sarif into it. A directory "
                        "named after a file is a path the upload step cannot "
                        "find." % (path.name, job_name, directory)
                    )
            for sarif_file in uploads:
                directory = None
                for candidate in output_dirs:
                    if sarif_file.startswith(candidate + "/"):
                        directory = candidate
                        break
                if directory is None:
                    problems.append(
                        "%s: job %r uploads %r, but the analyze step wrote "
                        "into %r. The upload path must be inside the "
                        "directory the analyze step was given, because the "
                        "SARIF file is written there as "
                        "<outputDir>/<language>.sarif."
                        % (
                            path.name,
                            job_name,
                            sarif_file,
                            ", ".join(repr(d) for d in output_dirs),
                        )
                    )
                    continue
                leaf = sarif_file[len(directory) + 1:]
                if not leaf.endswith(".sarif"):
                    continue
                stem = leaf[: -len(".sarif")]
                for asked in languages:
                    canonical = CODEQL_LANGUAGE_ALIASES.get(asked)
                    if canonical is None:
                        continue
                    if stem != canonical:
                        problems.append(
                            "%s: job %r uploads %r, but the analyze step "
                            "asked for the language %r, which the action "
                            "resolves to the canonical id %r. The SARIF file "
                            "is named after the RESOLVED id, so the file "
                            "that exists is %r."
                            % (
                                path.name,
                                job_name,
                                sarif_file,
                                asked,
                                canonical,
                                directory + "/" + canonical + ".sarif",
                            )
                        )
    return problems


# --------------------------------------------------------------------------
# The TABLE is derived from the tree's own actions, so it cannot silently
# stop covering one of them.
#
# The input table above is HAND-ENUMERATED: one row per third-party
# action, read from that action's own `action.yml` at the SHA the
# workflow pins.  That is the only way to know an action's inputs
# offline -- but a hand-enumerated list has the shape of every other
# hand-enumerated list in this audit: it covers what was there when it
# was written and nothing else.
#
# Measured, before this fix (2026-12-15): the workflows used THIRTEEN
# third-party actions and the table named TWELVE.  `actions/setup-node`
# was missing, and `input_problems` returns no problem for an action
# it does not know -- so a step that set a MISSPELLED input on
# `actions/setup-node` was read as clean by EVERY gate:
#
#     - uses: actions/setup-node@49933ea... # v4.4.0
#       with:
#         node-verison: '22'
#
# The runner ignores an input the action does not declare, so the step
# installed the runner's default Node instead of 22 -- and the gate
# printed its clearance line and exited 0.
#
# A table that names the actions the tree uses is a RULE.  A table that
# a human kept in step with the tree is a NOTE.
# --------------------------------------------------------------------------

#: The action's own `uses:` reference, split into the action's name and
#: the ref it is pinned at.
#:
#: A LOCAL reusable workflow (`./.github/workflows/x.yml`) has no
#: upstream action and no input table, and a `docker://` reference is a
#: container image rather than an action, so neither is looked up.
def action_reference(step: dict) -> tuple[str, str] | None:
    """The (action, ref) a step uses, or None if it does not use one.

    The ref is returned whatever it is -- a SHA, a tag, a branch.  The
    COVERAGE rule uses only the action's name, because a missing table
    row is a missing row whether the action is pinned by SHA or not;
    the SHA-agreement rule checks the ref's shape itself.
    """
    uses = step.get("uses")
    if not isinstance(uses, str):
        return None
    name, separator, ref = uses.partition("@")
    # The prefix guard comes FIRST, so it is reachable: a local
    # reusable workflow (`./.github/workflows/x.yml`) and a container
    # reference (`docker://image:tag`) carry no `@`, and a rule whose
    # guard is unreachable is a rule whose guard is untested.
    if name.startswith(".") or name.startswith("docker://"):
        return None
    if not separator:
        return None
    return name, ref


#: A full commit SHA: forty lowercase hex characters.
_SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")


def used_action_references(workflow: dict) -> dict[str, set[str]]:
    """Every third-party action the workflow uses, and the SHAs it pins.

    DERIVED from the workflow, so an action added to the tree later is
    covered without anyone editing the table.
    """
    found: dict[str, set[str]] = {}
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in steps_of(job):
            reference = action_reference(step)
            if reference is None:
                continue
            name, ref = reference
            found.setdefault(name, set()).add(ref)
    return found


def action_table_problems(workflow: dict, path: Path) -> list[str]:
    """Every action the workflow uses that the input table does not cover.

    An action the table does not name has NO input table, so every
    input rule is silent about it: a misspelled input is ignored by the
    runner and reported by nobody.
    """
    problems: list[str] = []
    for action in sorted(used_action_references(workflow)):
        if action in ACTION_INPUTS:
            continue
        problems.append(
            "%s: job uses %s, which the gate's action-input table does "
            "not name. The table records the inputs each action "
            "declares, so every input rule is SILENT about this action: "
            "an input the action does not declare is ignored by the "
            "runner, so a misspelled one would be reported by nobody. "
            "Add the action's row, read from its own action.yml at the "
            "SHA this workflow pins." % (path.name, action)
        )
    return problems


def action_sha_problems(workflow: dict, path: Path) -> list[str]:
    """Every action the workflow pins at a SHA the table does not describe.

    The table records the SHA it was READ AT next to each row.  That
    record is only worth anything if it is checked: a workflow that
    moves to a different commit is reading an action.yml the table has
    never seen, and the table's inputs -- and its REQUIRED inputs -- are
    then the inputs of a DIFFERENT version.
    """
    problems: list[str] = []
    for action, refs in sorted(used_action_references(workflow).items()):
        table = ACTION_INPUTS.get(action)
        if table is None:
            # The coverage rule reports this one.
            continue
        read_at, _declared = table
        for ref in sorted(refs):
            if ref == read_at:
                continue
            if not _SHA_PATTERN.match(ref):
                # A tag or a branch: the pin gate reports that, and a
                # table row cannot describe "whatever that ref is".
                continue
            problems.append(
                "%s: job pins %s at %s, but the gate's action-input table "
                "was read at %s. The table describes a DIFFERENT version "
                "of that action: its inputs -- and which of them are "
                "REQUIRED -- are the ones of the commit the table was "
                "read at, not the ones of the commit this workflow "
                "installs." % (path.name, action, ref, read_at)
            )
    return problems


def problems_for(path: Path) -> list[str]:
    """Every contract problem in one workflow."""
    try:
        workflow = load(path)
    except WorkflowError as exc:
        return ["%s: cannot be parsed as YAML: %s" % (path.name, exc)]
    problems: list[str] = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in steps_of(job):
            action = action_of(step)
            if action is None:
                continue
            for problem in input_problems(step, action):
                problems.append("%s: job %r: %s" % (path.name, job_name, problem))
    problems.extend(sarif_problems(workflow, path))
    problems.extend(scorecard_problems(workflow, path))
    problems.extend(interpreter_problems(workflow, path))
    problems.extend(semgrep_token_problems(workflow, path))
    problems.extend(codeql_output_problems(workflow, path))
    problems.extend(action_table_problems(workflow, path))
    problems.extend(action_sha_problems(workflow, path))
    return problems


def _absent_surface_problems() -> list[str]:
    """Every governed surface that is not there.

    Measured, before this rule: with `.github/workflows/` deleted from
    the tree, this gate printed "every workflow's declared action inputs
    are the ones the actions declare" and exited 0 -- over ZERO
    workflows.  Every contract in every workflow was then unverified, and
    nothing said so.

    A gate that reports its property over a surface that is NOT THERE has
    established nothing, so the workflows directory and at least one
    workflow in it are REQUIRED.
    """
    found: list[str] = []
    if not WORKFLOWS.is_dir():
        found.append(
            ".github/workflows does not exist. The gate cannot establish "
            "that every workflow's declared action inputs are the ones "
            "the actions declare when there are no workflows to read."
        )
        return found
    if not (sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))):
        found.append(
            ".github/workflows contains no workflow. The gate cannot "
            "establish that every workflow honours its contracts when "
            "there is no workflow to read."
        )
    return found


def all_problems() -> list[str]:
    """Every contract problem in every workflow."""
    problems = _absent_surface_problems()
    for path in sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml")):
        problems.extend(problems_for(path))
    return problems


# --------------------------------------------------------------------------
# The self-test.
#
# Each case is a crafted workflow and the number of problems it must
# produce.  A rule that stops firing, or a rule that starts firing on
# clean input, is caught here rather than by a real defect reaching the
# pipeline.
# --------------------------------------------------------------------------

_CLEAN_UPLOAD = """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - name: Upload
        uses: github/codeql-action/upload-sarif@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          sarif_file: results.sarif
"""

_CLEAN_SCORECARD = """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  analysis:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Run
        uses: ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5 # v2.6.0
        with:
          results_file: results.sarif
          results_format: sarif
"""

_SELF_TEST_CASES: list[tuple[str, str, int]] = [
    (
        "a clean SARIF upload with the right permission has no problems",
        _CLEAN_UPLOAD,
        0,
    ),
    (
        "a SARIF upload without security-events: write is a problem",
        _CLEAN_UPLOAD.replace(
            "      security-events: write\n", ""
        ),
        1,
    ),
    (
        "a job-level permissions block REPLACES the workflow-level one",
        # The job declares its own block, so the workflow-level grant does
        # not apply to it -- GitHub applies the workflow-level block first
        # and the job-level block second, and the job-level one REPLACES it.
        _CLEAN_UPLOAD.replace(
            "      security-events: write\n      contents: read\n",
            "      contents: read\n",
        ).replace(
            "permissions:\n  contents: read\n",
            "permissions:\n  security-events: write\n  contents: read\n",
        ),
        1,
    ),
    (
        "a workflow-level grant with no job-level block applies",
        _CLEAN_UPLOAD.replace(
            "    permissions:\n      security-events: write\n      contents: read\n",
            "",
        ).replace(
            "permissions:\n  contents: read\n",
            "permissions:\n  security-events: write\n  contents: read\n",
        ),
        0,
    ),
    (
        "an undeclared action input is a problem",
        _CLEAN_UPLOAD.replace(
            "          sarif_file: results.sarif\n",
            "          sarif_file: results.sarif\n          file: results.sarif\n",
        ),
        1,
    ),
    (
        "a missing required action input is a problem",
        _CLEAN_UPLOAD.replace("          sarif_file: results.sarif\n", ""),
        1,
    ),
    (
        "a clean scorecard workflow has no problems",
        _CLEAN_SCORECARD,
        0,
    ),
    (
        "a run: step in the scorecard job is a problem",
        _CLEAN_SCORECARD
        + "      - name: Floor\n        run: echo hi\n",
        1,
    ),
    (
        "a job-level env in the scorecard job is a problem",
        _CLEAN_SCORECARD.replace(
            "    steps:\n",
            "    env:\n      FOO: bar\n    steps:\n",
        ),
        1,
    ),
    (
        "a workflow-level write permission is a problem",
        _CLEAN_SCORECARD.replace(
            "permissions:\n  contents: read\n",
            "permissions:\n  contents: write\n",
        ),
        1,
    ),
    (
        "a run: step that runs trivy with no install is a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Scan
        run: trivy fs --format sarif --output out.sarif .
""",
        1,
    ),
    (
        "a run: step that runs a gate needing semgrep, with no semgrep, "
        "is a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  documentation:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Semgrep ruleset can fire
        run: python3 scripts/check-semgrep-rules-can-fire.py
""",
        1,
    ),
    (
        "a run: step that runs a gate needing semgrep inside the pinned "
        "semgrep container is clean",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  documentation:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Semgrep ruleset can fire
        run: |
          docker run --rm \\
            --volume "$GITHUB_WORKSPACE:/repo" \\
            --workdir /repo \\
            semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8 \\
            python3 scripts/check-semgrep-rules-can-fire.py
""",
        0,
    ),
    (
        "a container step that provides semgrep does not vouch for an "
        "EARLIER step that needs it on the bare runner",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  documentation:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Semgrep ruleset can fire
        run: python3 scripts/check-semgrep-rules-can-fire.py
      - name: Semgrep gate can fail
        run: |
          docker run --rm \
            --volume "$GITHUB_WORKSPACE:/repo" \
            --workdir /repo \
            semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8 \
            python3 scripts/check-semgrep-rules-can-fire.py --self-test
""",
        1,
    ),
    (
        "a container step that provides semgrep does not vouch for a "
        "LATER step that needs it on the bare runner",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  documentation:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Semgrep gate can fail
        run: |
          docker run --rm \
            --volume "$GITHUB_WORKSPACE:/repo" \
            --workdir /repo \
            semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8 \
            python3 scripts/check-semgrep-rules-can-fire.py --self-test
      - name: Semgrep ruleset can fire
        run: python3 scripts/check-semgrep-rules-can-fire.py
""",
        1,
    ),
    (
        "a run: step that runs trivy after setup-trivy is clean",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Install
        uses: aquasecurity/setup-trivy@81e514348e19b6112ce2a7e3ecbafe19c1e1f567 # v0.3.1
        with:
          version: v0.77.0
      - name: Scan
        run: trivy fs --format sarif --output out.sarif .
""",
        0,
    ),
    (
        "an undeclared run_fuzzers input is a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  fuzz:
    runs-on: ubuntu-latest
    steps:
      - uses: google/clusterfuzzlite/actions/run_fuzzers@884713a6c30a92e5e8544c39945cd7cb630abcd1 # v1
        with:
          language: python
          fuzz-seconds: 60
          github-token: ${{ secrets.GITHUB_TOKEN }}
          run-seconds: 60
""",
        1,
    ),
    (
        "a missing required run_fuzzers input is a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  fuzz:
    runs-on: ubuntu-latest
    steps:
      - uses: google/clusterfuzzlite/actions/run_fuzzers@884713a6c30a92e5e8544c39945cd7cb630abcd1 # v1
        with:
          language: python
          fuzz-seconds: 60
""",
        1,
    ),
    (
        "a local reusable workflow is not looked up",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  call:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/workflows/other.yml
        with:
          anything: goes
""",
        0,
    ),
    (
        "a semgrep ci step that carries the app token is a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Run Semgrep
        run: semgrep ci --config .semgrep/rules.yml
        env:
          SEMGREP_APP_TOKEN: ${{ secrets.SEMGREP_APP_TOKEN }}
""",
        1,
    ),
    (
        "a semgrep ci step with no token is not a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Run Semgrep
        run: semgrep ci --config .semgrep/rules.yml
        env:
          BASELINE_COMMIT: d642b483d9948b0dd38dd35628149099c93001db
""",
        0,
    ),
    (
        "a semgrep SCAN step that carries the app token is not a problem",
        # The refusal lives only in ci.py: `semgrep scan` has no such
        # check, so a token on a scan step is harmless.
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Run Semgrep
        run: semgrep scan --config .semgrep/rules.yml
        env:
          SEMGREP_APP_TOKEN: ${{ secrets.SEMGREP_APP_TOKEN }}
""",
        0,
    ),
    (
        "a semgrep ci step with the token but no --config is not a problem",
        # The conflict needs BOTH: logged in AND configured.
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - name: Run Semgrep
        run: semgrep ci
        env:
          SEMGREP_APP_TOKEN: ${{ secrets.SEMGREP_APP_TOKEN }}
""",
        0,
    ),
    (
        "a codeql analyze output that ends in .sarif is a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: github/codeql-action/analyze@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          output: python-results.sarif
      - uses: github/codeql-action/upload-sarif@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          sarif_file: python-results.sarif
""",
        2,
    ),
    (
        "a codeql upload of an alias-named sarif is a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: github/codeql-action/init@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          languages: javascript-typescript
      - uses: github/codeql-action/analyze@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          output: js-results
      - uses: github/codeql-action/upload-sarif@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          sarif_file: js-results/javascript-typescript.sarif
""",
        1,
    ),
    (
        "a codeql upload of the canonical sarif is not a problem",
        """\
name: T
on:
  push:
permissions:
  contents: read
jobs:
  analyze:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: github/codeql-action/init@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          languages: javascript
      - uses: github/codeql-action/analyze@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          output: js-results
      - uses: github/codeql-action/upload-sarif@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3.39.6
        with:
          sarif_file: js-results/javascript.sarif
""",
        0,
    ),
    (
        "an action the input table does not name is a problem",
        # The table records the inputs each action declares, so an
        # action it does not name is governed by NO input rule at all.
        # Measured, before this rule: `actions/setup-node` was missing
        # from the table, so a MISSPELLED input on it was reported by
        # no gate in the repository.
        _CLEAN_UPLOAD.replace(
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0",
            "      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0",
        ),
        1,
    ),
    (
        "a misspelled input on the action that was missing from the table is a problem",
        # The SAME typo, on the SAME action, with the action's row in
        # the table.  This is the case the coverage rule makes
        # reachable: before the row was added, `input_problems` said
        # nothing about this step, and the runner ignored the input.
        _CLEAN_UPLOAD.replace(
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n"
            "        with:\n"
            "          persist-credentials: false",
            "      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0\n"
            "        with:\n"
            "          node-verison: '22'",
        ),
        1,
    ),
    (
        "an action pinned at a SHA the table was not read at is a problem",
        # The table records the SHA it was read at.  That record is
        # only worth something if it is CHECKED: a workflow that moves
        # to a different commit is reading an action.yml the table has
        # never seen.
        _CLEAN_UPLOAD.replace(
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
            "actions/checkout@0000000000000000000000000000000000000000",
        ),
        1,
    ),
    (
        "an action pinned at the SHA the table was read at is clean",
        # The CONTROL for the rule above: the same action, at the SHA
        # the table describes.
        _CLEAN_UPLOAD,
        0,
    ),
    (
        "a LOCAL reusable workflow is not looked up in the table",
        # A local reusable workflow has no upstream action.yml and no
        # input table, so it is not a missing row.
        _CLEAN_UPLOAD.replace(
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0",
            "      - uses: ./.github/workflows/other.yml",
        ),
        0,
    ),
]


#: How many times the coverage check has RUN in this process.  A check on
#: the checks has the same shape as any other check -- it can be switched
#: off -- so the count is pinned.
_COVERAGE_CHECKS_RUN = 0


def _coverage_problems() -> list[str]:
    """The surfaces the gate must read, checked through its OWN entry point.

    The crafted cases call the rule functions DIRECTLY, so they can never
    see the CALLER stop calling them: a gate whose `all_problems` stopped
    reading the workflows still passes every crafted case, because every
    crafted case hands it the workflow.  That is the CI-30 finding, for
    the fifth time.

    So the coverage is checked by pointing the gate's OWN global at a
    crafted tree and calling it with no arguments.  The crafted tree here
    has NO workflows at all, which is the case this slice is about: a
    gate that reports "every workflow honours its contracts" over zero
    workflows has established nothing.
    """
    import tempfile

    global _COVERAGE_CHECKS_RUN
    _COVERAGE_CHECKS_RUN += 1

    found: list[str] = []
    saved = WORKFLOWS
    try:
        with tempfile.TemporaryDirectory() as directory:
            globals()["WORKFLOWS"] = Path(directory) / "workflows"
            reported = all_problems()
    finally:
        globals()["WORKFLOWS"] = saved

    if not any("does not exist" in problem for problem in reported):
        found.append(
            "the gate's own entry point reported no problem for a tree "
            "whose workflows directory is ABSENT. A gate that reports "
            "every workflow honours its contracts over zero workflows "
            "has established nothing -- measured: with "
            "`.github/workflows/` deleted, the gate printed that every "
            "workflow's action inputs are the ones the actions declare, "
            "and exited 0. (reported: %r)" % (reported,)
        )
    if _COVERAGE_CHECKS_RUN != 1:
        found.append(
            "the gate's own coverage: the coverage check ran %d time(s), "
            "not 1. A check on the checks can be switched off too, so the "
            "count is pinned." % _COVERAGE_CHECKS_RUN
        )

    # And the tool-requirement rule, through the gate's OWN entry point,
    # over a crafted tree: a workflow whose step runs a gate that needs
    # a tool the runner image does not carry.  A rule exercised only by
    # a crafted case cannot see the CALLER stop calling it -- which is
    # the defect this rule exists to catch, in the rule's own gate.
    saved = WORKFLOWS
    try:
        with tempfile.TemporaryDirectory() as directory:
            crafted = Path(directory) / "workflows"
            crafted.mkdir()
            (crafted / "t.yml").write_text(
                "name: T\n"
                "on:\n"
                "  push:\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  documentation:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Semgrep ruleset can fire\n"
                "        run: python3 scripts/check-semgrep-rules-can-fire.py\n",
                encoding="utf-8",
            )
            globals()["WORKFLOWS"] = crafted
            tool_reported = all_problems()
    finally:
        globals()["WORKFLOWS"] = saved
    if not any("needs the 'semgrep' tool" in problem
               for problem in tool_reported):
        found.append(
            "the gate's own entry point reported no problem for a workflow "
            "whose step runs a gate that needs the semgrep tool, with "
            "nothing in the job providing it. Measured: with the step as "
            "it stood, the documentation job failed at step 7 of 21 with "
            "exit 2, and every gate after it never ran. (reported: %r)"
            % (tool_reported,)
        )

    # And the ACTION-TABLE rules, through the gate's OWN entry point,
    # over a crafted tree.  A rule exercised only by a crafted case
    # cannot see the CALLER stop calling it -- which is exactly how the
    # CI-46 hole survived: `input_problems` said nothing about
    # `actions/setup-node`, and nothing said the table did not name it.
    saved = WORKFLOWS
    try:
        with tempfile.TemporaryDirectory() as directory:
            crafted = Path(directory) / "workflows"
            crafted.mkdir()
            (crafted / "t.yml").write_text(
                "name: T\n"
                "on:\n"
                "  push:\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  j:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                # An action the table does NOT name, so that ONLY the
                # coverage rule can report it: the input rule is silent
                # about an action it does not know, and the marker
                # below must not be satisfiable by any other rule.
                "      - uses: actions/cache@5a3ec84eff668545956fd18022155c47e93e2684 # v4.2.3\n"
                "      - uses: actions/checkout@0000000000000000000000000000000000000000 # v9.9.9\n",
                encoding="utf-8",
            )
            globals()["WORKFLOWS"] = crafted
            table_reported = all_problems()
    finally:
        globals()["WORKFLOWS"] = saved
    if not any("input table does not name" in problem
               for problem in table_reported):
        found.append(
            "the gate's own entry point reported no problem for a "
            "workflow that uses an action the input table does not name. "
            "Measured: `actions/setup-node` was missing from the table, "
            "so a MISSPELLED input on it was reported by no gate in the "
            "repository and the step installed the runner's default Node "
            "instead of the version it asked for. (reported: %r)"
            % (table_reported,)
        )
    if not any("was read at" in problem for problem in table_reported):
        found.append(
            "the gate's own entry point reported no problem for a "
            "workflow that pins an action at a SHA the input table was "
            "not read at. The table then describes a DIFFERENT version "
            "of that action, so its inputs -- and which of them are "
            "REQUIRED -- are the wrong ones. (reported: %r)"
            % (table_reported,)
        )
    return found


def self_test() -> int:
    """Check that the rules fire on the defects they claim to catch."""
    if yaml is None:
        print(
            "CI WORKFLOW CONTRACT SELF-TEST: PyYAML is not installed, so no "
            "case could be parsed and none of the rules could be exercised. "
            "A self-test that cannot parse its cases measures nothing.",
            file=sys.stderr,
        )
        return 1
    failures: list[str] = []
    for name, text, expected in _SELF_TEST_CASES:
        path = Path("self-test.yml")
        try:
            parsed = yaml.safe_load(text)
        except Exception as exc:
            failures.append("%s: the case does not parse: %s" % (name, exc))
            continue
        found = _problems_for_parsed(parsed, path)
        if len(found) != expected:
            failures.append(
                "%s: expected %d problem(s), the gate found %d: %s"
                % (name, expected, len(found), "; ".join(found) or "(none)")
            )
    failures.extend(_coverage_problems())
    if failures:
        for failure in failures:
            print("CI WORKFLOW CONTRACT SELF-TEST: %s" % failure, file=sys.stderr)
        print(
            "\n%d of %d self-test case(s) failed."
            % (len(failures), len(_SELF_TEST_CASES)),
            file=sys.stderr,
        )
        return 1
    print(
        "ci-workflow-contract self-test: %d case(s) passed"
        % len(_SELF_TEST_CASES)
    )
    return 0


def _problems_for_parsed(workflow: dict, path: Path) -> list[str]:
    """The problems in an already-parsed workflow."""
    problems: list[str] = []
    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in steps_of(job):
            action = action_of(step)
            if action is None:
                continue
            for problem in input_problems(step, action):
                problems.append("%s: job %r: %s" % (path.name, job_name, problem))
    problems.extend(sarif_problems(workflow, path))
    problems.extend(scorecard_problems(workflow, path))
    problems.extend(interpreter_problems(workflow, path))
    problems.extend(semgrep_token_problems(workflow, path))
    problems.extend(codeql_output_problems(workflow, path))
    problems.extend(action_table_problems(workflow, path))
    problems.extend(action_sha_problems(workflow, path))
    return problems


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()
    problems = all_problems()
    if problems:
        for problem in problems:
            print("CI WORKFLOW CONTRACT: %s" % problem, file=sys.stderr)
        print(
            "\n%d workflow contract problem(s). A pinned workflow that does "
            "not do what it says is still broken." % len(problems),
            file=sys.stderr,
        )
        return 1
    print(
        "every workflow's declared action inputs are the ones the actions "
        "declare, every SARIF upload grants security-events: write, and "
        "the scorecard job satisfies the Scorecard API's verifier"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
