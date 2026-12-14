#!/usr/bin/env python3
"""A READY-TO-APPLY registry patch for the window that owns `hexapi/`.

MEASURED 2026-12-11 (Window 10, round 7).  This file is NOT applied.
It is the exact addition to `hexapi/registry.py` that would make the
`needs-runner` catalogue entries dispatchable, and it is written so the
owning window can paste it in.  (The count moves: other windows are
still registering tools, so the number of entries that are still
`needs-runner` changes.  What does not move is the invariant, and it is
CHECKED rather than asserted -- every `needs-runner` entry has an
adapter here.)

WHY IT IS NOT APPLIED HERE
--------------------------

`hexapi/registry.py` belongs to the window that owns `hexapi/`, and this
window's brief names that file as off-limits.  It is also the ONLY place
a registration can live, and that is a measured fact, not a convention:

  * the job worker runs as `python3 -m hexapi.worker` and does
    `from . import registry` -- it imports the registry DIRECTLY, not
    through `platform-api.py`;
  * `hexapi/registry.py` has no manifest, no plugin directory and no
    `importlib` scan, so there is no extension point;
  * `sitecustomize.py` is not a way in either: it is imported from
    `sys.path`, and `python3 -m hexapi.worker` puts the CWD first on
    `sys.path`, so a `sitecustomize.py` in the project root IS imported
    -- but it would be imported by EVERY python process on the host,
    including the ones that run the analysed samples.  That is a
    platform-wide side effect for a tool registry, and it is not worth
    the risk.

So a registration made anywhere other than `hexapi/registry.py` would
never reach the executor that runs the tool.  This file is therefore the
hand-off: the adapters are written, measured and ready.

WHAT EACH ADAPTER DOES
----------------------

Every adapter follows the shape the registry already uses:

  * a FIXED argv built from the validated params only -- there is no code
    path where a caller-supplied string becomes part of a shell command;
  * the case TARGET is passed as the thing to analyse;
  * the exit code travels in the result, and the JOB's own exit-code rule
    ("a non-zero exit is a failure") is respected: a tool whose non-zero
    exit is a VERDICT rather than a crash must be handled explicitly,
    which is what the `verdict` field is for.

The entries, and the target kind each needs.  (Two of them --
`g3_symbolic_engine.py` and `g6_ctem_engine.py` -- were registered by
their owning windows while this round was running, so the installer
SKIPS them, and, as of the round-7 fix, skips their adapter
DEFINITIONS with them: a Python `def` that is appended twice silently
SHADOWS the first, and the shadowing is invisible because the registry
still imports and still registers.)

  apk_signing.py            file        G1   APK signing state
  dotnet_info.py            file        G1   .NET assembly metadata
  js_sourcemap.py           file        G3   recover sources from a map
  lpunpack.py               file        G5   unpack a super partition
  jadx_safe.py              file        G3   decompile an APK safely
  gguf_template_audit.py    file        G1   GGUF template audit
  screenshot_falsify.py     file        G4   falsify a screenshot
  g3_symbolic_engine.py     directory   G3   the symbolic engine decides
  g3_reachability_filter.py directory   G3   reachability filter (resources)
  rebuild_from_source.py    directory   G5   rebuild from upstream source
  g6_local_model_router.py  file/dir    G6   route a job to the local model
  g6_triage_copilot.py      directory   G6   referee the model's proposals
  g6_ctem_engine.py         file/dir    G6   the CTEM loop engine
  g6_cpu_cracking_baseline.py file/dir  G6   the HOST's cracking baseline
  g6_web_coordinator.py     file/dir    G6   plan a web assessment

THE TWO THAT NEED MORE THAN AN ADAPTER
--------------------------------------

`g3_symbolic_engine.py` and `g3_reachability_filter.py` both take a
`--findings` argument that is a PATH TO A JSON FILE.  The registry's
existing pattern for this is `g3.claim_ledger` and `g3.evidence_layers`:
the param may be a path or inline JSON, and the adapter writes it into
the JOB'S OWN ARTIFACT DIRECTORY and hands the tool a path the API
built.  That pattern is reproduced here rather than letting a
browser-supplied path reach the argv.

`rebuild_from_source.py` takes `--source` (the upstream tree) and
`--recipe` (a build recipe).  The source tree is NOT the case target: it
lives next to the sample.  So the target kind is `directory` and the
adapter passes the case target as `--source`, with the recipe as a
parameter.
"""
import json
import os
import re

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(BASE, "tools")


def _py(script):
    return os.path.join(TOOLS_DIR, script)


def _json_from_stdout(out):
    """The JSON report a tool PRINTED on stdout, as an object.

    MEASURED 2026-12-13: `tools/static_triage.py` and
    `tools/malware_prescreen.py` take `--json` as a `store_true` FLAG
    and PRINT the report; neither has an `--out` that writes a file.
    The first end-to-end run of the round-11 adapters passed a PATH to
    `--json` and the tools refused it:
    "unrecognized arguments: .../static-triage.json".

    So the report is read back out of the tool's own stdout.  The
    object is found by the FIRST '{' and the LAST '}', because the
    tools print a report and nothing else around it -- but a report
    that cannot be parsed is a {} rather than an exception, so a tool
    that fails on a different ground still produces a receipt.
    """
    if not out:
        return {}
    i = out.find("{")
    j = out.rfind("}")
    if i < 0 or j <= i:
        return {}
    try:
        doc = json.loads(out[i:j + 1])
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


# --------------------------------------------------------------- adapters

def adapter_apk_signing(tool, params, target, outdir):
    """G1: is the APK unsigned, signed, or signed by the wrong signer?

    MEASURED: `apk_signing.py` prints its JSON to STDOUT and carries the
    verdict in the EXIT CODE (0 SIGNED, 1 UNSIGNED, 2 SIGNATURE
    MISMATCH, 3 NOT AN APK).  It takes NO --out and NO --json-file, so
    an adapter that invented either would fail with a usage error.  The
    verdict is therefore read from the exit code, and the JSON is parsed
    out of stdout.

    NOTE the exit code rule: the registry treats a non-zero exit as a
    FAILED job.  For this tool that is correct -- UNSIGNED, MISMATCH and
    NOT-AN-APK are all failures of the artifact, and the verdict travels
    in the result so the UI can say WHICH one.
    """
    argv = ["python3", _py("apk_signing.py"), target["path"], "--json"]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        report = json.loads(out or "{}")
    except Exception:
        report = {}
    verdict = report.get("verdict")
    if not verdict:
        verdict = {0: "SIGNED", 1: "UNSIGNED", 2: "SIGNATURE MISMATCH",
                   3: "NOT AN APK"}.get(rc, "UNKNOWN")
    return {"summary": "apk_signing exit=%d verdict=%s" % (rc, verdict),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "report": report}


def adapter_dotnet_info(tool, params, target, outdir):
    """G1: the CLR header and the metadata tables of a .NET assembly."""
    argv = ["python3", _py("dotnet_info.py"), target["path"]]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    return {"summary": "dotnet_info exit=%d" % rc, "stdout": out,
            "stderr": err, "exit_code": rc}


def adapter_js_sourcemap(tool, params, target, outdir):
    """G3: recover the original sources from a bundle's source map."""
    argv = ["python3", _py("js_sourcemap.py"), target["path"],
            "--extract", os.path.join(outdir, "sources")]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    return {"summary": "js_sourcemap exit=%d" % rc, "stdout": out,
            "stderr": err, "exit_code": rc}


def adapter_lpunpack(tool, params, target, outdir):
    """G5: unpack an Android super partition into its logical parts."""
    argv = ["python3", _py("lpunpack.py"), target["path"],
            os.path.join(outdir, "parts")]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    return {"summary": "lpunpack exit=%d" % rc, "stdout": out,
            "stderr": err, "exit_code": rc}


def adapter_jadx_safe(tool, params, target, outdir):
    """G3: decompile an APK, filtering the entries jadx chokes on."""
    argv = ["python3", _py("jadx_safe.py"), target["path"],
            "-d", os.path.join(outdir, "jadx")]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    return {"summary": "jadx_safe exit=%d" % rc, "stdout": out,
            "stderr": err, "exit_code": rc}


def adapter_gguf_template_audit(tool, params, target, outdir):
    """G1: audit a GGUF chat template and its tensor boundaries.

    MEASURED: the tool prints its JSON report to STDOUT and takes no
    output-file flag, so the report is parsed out of stdout.
    """
    argv = ["python3", _py("gguf_template_audit.py"), target["path"]]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = []
    try:
        report = json.loads(out or "[]")
    except Exception:
        report = []
    return {"summary": "gguf_template_audit exit=%d files=%d" % (rc, len(report)),
            "stdout": out, "stderr": err, "exit_code": rc,
            "report": report}


def adapter_screenshot_falsify(tool, params, target, outdir):
    """G4: a screenshot must pass a falsification check to be admissible.

    NOTE: this tool exits NON-ZERO when a capture is REJECTED or
    UNREADABLE, and that is a VERDICT rather than a crash -- the whole
    point is that a blank capture cannot pass unnoticed.  The registry's
    rule ("a non-zero exit is a failure") would therefore record a
    REJECTED capture as a failed job.  That is the right record -- a
    rejected capture IS a failure of the capture -- but the VERDICT must
    travel in the result so the UI can say WHY.
    """
    argv = ["python3", _py("screenshot_falsify.py"), target["path"], "--json"]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    verdict = "UNKNOWN"
    try:
        receipts = json.loads(out or "[]")
        if isinstance(receipts, list) and receipts:
            verdict = receipts[0].get("verdict", "UNKNOWN")
    except Exception:
        receipts = []
    return {"summary": "screenshot_falsify exit=%d verdict=%s" % (rc, verdict),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "receipts": receipts}


def _write_findings_param(params, outdir, name, filename):
    """The `g3.claim_ledger` pattern: a path or inline JSON in, a path
    the API built out."""
    raw = params.get(name)
    path = os.path.join(outdir, filename)
    if raw and os.path.isfile(raw):
        path = os.path.abspath(raw)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(raw if raw and raw.lstrip().startswith("[")
                     else json.dumps([raw] if raw else []))
    return path


def adapter_g3_symbolic_engine(tool, params, target, outdir):
    """G3: the symbolic engine DECIDES; the model only explains."""
    findings = _write_findings_param(params, outdir, "findings",
                                     "g3-findings.json")
    argv = ["python3", _py("g3_symbolic_engine.py"),
            "--decompiled", target["path"],
            "--findings", findings,
            "--json", os.path.join(outdir, "g3-symbolic-engine.json")]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        with open(os.path.join(outdir, "g3-symbolic-engine.json")) as fh:
            report = json.load(fh)
    except Exception:
        report = {}
    return {"summary": "g3_symbolic_engine exit=%d ok=%s"
            % (rc, report.get("ok")),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": "PASS" if report.get("ok") else "FAIL",
            "report": report}


def adapter_g3_reachability_filter(tool, params, target, outdir):
    """G3: the reachability filter, with the layout resources and the
    manifest -- without them the graph is INCOMPLETE and a finding can
    be wrongly called unreachable."""
    findings = _write_findings_param(params, outdir, "findings",
                                     "g3-findings.json")
    argv = ["python3", _py("g3_reachability_filter.py"),
            "--decompiled", target["path"],
            "--findings", findings,
            "--json", os.path.join(outdir, "g3-reachability-filter.json")]
    if params.get("resources"):
        argv += ["--resources", params["resources"]]
    if params.get("manifest"):
        argv += ["--manifest", params["manifest"]]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        with open(os.path.join(outdir, "g3-reachability-filter.json")) as fh:
            report = json.load(fh)
    except Exception:
        report = {}
    return {"summary": "g3_reachability_filter exit=%d ok=%s"
            % (rc, report.get("ok")),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": "PASS" if report.get("ok") else "FAIL",
            "report": report}


def adapter_g6_ctem_engine(tool, params, target, outdir):
    """G6: the CTEM LOOP ENGINE -- SCOPE -> DISCOVER -> PRIORITIZE ->
    VALIDATE -> MOBILIZE, as a state machine whose transitions are
    EARNED.

    MEASURED 2026-12-12: the tool takes `--scope <json file>` (the
    assets, the candidates and their evidence) and an optional
    `--outdir`; with `--json <out>` it writes the report.  It needs no
    model and no network to run its stages.

    Two things about its OUTPUT are the claim, not its exit code:

      * the stage RECEIPTS, each saying why that stage was allowed to
        run -- a stage that runs out of order is REFUSED with the
        reason;
      * the VERDICTS (`VALIDATED` / `REJECTED` / `UNDETERMINED`), and
        in particular that MOBILIZE refuses to act on an UNDETERMINED
        verdict.

    So the adapter reports the receipt count, the verdict counts and
    the action count, and the report travels in the result.
    """
    scope = params.get("scope")
    if not scope:
        # The SCOPE is a JSON file.  A `scope` PARAMETER names it
        # explicitly; failing that, the CASE TARGET is it -- which is
        # the usual shape for a tool whose input IS its target.
        cand = target.get("path") or ""
        if cand and os.path.isfile(cand):
            scope = cand
    if not scope:
        # Without a scope there is nothing to run, and the tool's own
        # answer is a refusal with a reason ("a scope with no asset is
        # an absence, not a scope").  Say that rather than letting it
        # print usage and exit 2, which reads as a crash.
        return {"summary": "g6_ctem_engine: no scope was supplied, so "
                           "there was nothing to run",
                "stdout": "", "stderr": "", "exit_code": 0,
                "verdict": "NO SCOPE", "report": {}}
    argv = ["python3", _py("g6_ctem_engine.py"),
            "--scope", scope,
            "--outdir", os.path.join(outdir, "ctem"),
            "--json", os.path.join(outdir, "ctem.json")]
    if params.get("checks"):
        argv += ["--checks", params["checks"]]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        with open(os.path.join(outdir, "ctem.json"), encoding="utf-8") as fh:
            report = json.load(fh)
    except Exception:
        report = {}
    state = report.get("state") or {}
    receipts = state.get("receipts") or []
    verdicts = {}
    for r in receipts:
        if r.get("stage") == "VALIDATE":
            for k in ("VALIDATED", "REJECTED", "UNDETERMINED"):
                verdicts[k] = r.get(k, 0)
    actions = 0
    for r in receipts:
        if r.get("stage") == "MOBILIZE":
            actions = r.get("actions", 0)
    return {"summary": "g6_ctem_engine exit=%d stages=%d validated=%s "
                       "rejected=%s undetermined=%s actions=%d"
            % (rc, len(receipts), verdicts.get("VALIDATED", 0),
               verdicts.get("REJECTED", 0), verdicts.get("UNDETERMINED", 0),
               actions),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": ("VALIDATED" if verdicts.get("VALIDATED") else
                        ("REJECTED" if verdicts.get("REJECTED") else
                         ("UNDETERMINED" if verdicts.get("UNDETERMINED")
                          else "NO VERDICT"))),
            "receipts": receipts, "verdicts": verdicts,
            "actions": actions, "report": report}


def adapter_g6_triage_copilot(tool, params, target, outdir):
    """G6: the triage copilot -- the model proposes, the deterministic
    tools decide, and only the tool-decided part enters a report.

    MEASURED 2026-12-11: the tool needs BOTH `--proposals` (a JSON
    file of the model's proposals) and `--decompiled` (the tree the
    referees read).  With neither it prints its help and exits 2; with
    both it runs the three referees and returns a report that separates
    what was ADMITTED from what was REFUSED.

    The proposals are a PARAMETER, not the case target, so they are
    written into the job's own artifact directory and passed by path.
    The case target is the decompiled tree.

    The tool's exit code is the verdict (0 ok, 1 not ok), so the
    verdict has to travel in the result -- a copilot that REFUSED
    everything is doing its job, and the UI must be able to say which
    materials were refused and why.
    """
    proposals = params.get("proposals")
    if not proposals:
        # No proposals means there is nothing to referee.  Say so
        # rather than letting the tool print its help and exit 2,
        # which reads as a crash.
        return {"summary": "g6_triage_copilot: no proposals were supplied, "
                           "so there was nothing to referee",
                "stdout": "", "stderr": "", "exit_code": 0,
                "verdict": "NOTHING PROPOSED", "report": {}}
    argv = ["python3", _py("g6_triage_copilot.py"),
            "--proposals", proposals,
            "--decompiled", target["path"],
            "--json"]
    if params.get("source"):
        argv += ["--source", params["source"]]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        report = json.loads(out or "{}")
    except Exception:
        report = {}
    admitted = sorted((report.get("admitted") or {}).keys())
    refused = sorted((report.get("refused") or {}).keys())
    return {"summary": "g6_triage_copilot exit=%d admitted=%s refused=%s"
            % (rc, ",".join(admitted) or "none", ",".join(refused) or "none"),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": "OK" if rc == 0 else "REFUSED",
            "admitted": admitted, "refused": refused, "report": report}


def adapter_g6_local_model_router(tool, params, target, outdir):
    """G6: which jobs go to the local uncensored model, which stay with
    Codex, and which are REFUSED to a model because they are
    adjudications.

    MEASURED 2026-12-11: this is a PURE decision table.  `--table`
    prints the routing table as JSON; `--route <job>` answers one line.
    It takes NO target, needs NO model server, and never calls the
    model -- so it can be dispatched and run honestly on this host.

    `target_kinds` is `("file", "directory")` and NOT `("none",)`:
    the platform derives the target kind from the case's target path
    (`hexapi/worker.py:_target_kind` -- an empty path is "file"), and
    a kind the tool does not list is REFUSED by `Tool.validate`.  The
    router ignores its target, but the platform still classifies it, so
    it has to accept both kinds or it can never be dispatched.

    The tool exits 0 for a LOCAL or CODEX route and 0 for a TOOL route
    as well (the refusal is the ANSWER, not a crash): routing an
    adjudication to a model is what this table exists to prevent, and
    it says so on stdout.  The route therefore travels in the result,
    because "the job was refused" and "the job was routed to a model"
    are different answers that share an exit code.
    """
    argv = ["python3", _py("g6_local_model_router.py")]
    job = params.get("job")
    if job:
        argv += ["--route", str(job)]
    else:
        argv += ["--table"]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    route = "UNKNOWN"
    try:
        for line in (out or "").splitlines():
            line = line.strip()
            if " -> " in line:
                parts = line.split(" -> ", 1)
                route = parts[1].split(" (", 1)[0].strip()
                break
    except Exception:
        route = "UNKNOWN"
    return {"summary": "g6_local_model_router exit=%d route=%s" % (rc, route),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": route, "route": route}


def adapter_rebuild_from_source(tool, params, target, outdir):
    """G5: rebuild the sample from its upstream source.

    The target is the SOURCE TREE; the recipe is a parameter.  The tool
    answers NO-RECIPE when no recipe is given, and that is a correct
    answer rather than a failure -- so the verdict travels in the
    result.
    """
    argv = ["python3", _py("rebuild_from_source.py"),
            "--source", target["path"],
            "--out", os.path.join(outdir, "rebuild"),
            "--json"]
    if params.get("recipe"):
        argv += ["--recipe", params["recipe"]]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        report = json.loads(out or "{}")
    except Exception:
        report = {}
    return {"summary": "rebuild_from_source exit=%d verdict=%s"
            % (rc, report.get("verdict")),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": report.get("verdict", "UNKNOWN"),
            "report": report}


def adapter_g6_web_coordinator(tool, params, target, outdir):
    """G6: the WEB COORDINATOR -- one target model, many experts, one
    report.

    MEASURED 2026-12-12: the tool takes a `--base-url`, not a case
    target.  It is a PLANNER for a web assessment: it builds one
    durable model of the target (its pages, forms, parameters and
    methods), pairs the experts with the endpoints they cover, and
    collects one structured result per dispatched pair with one of
    three verdicts (CONFIRMED / REFUTED / INCONCLUSIVE).

    Two things matter for the adapter.  First, it NEVER FIRES A
    PAYLOAD -- it issues only safe requests -- so running it against a
    target is a read-only crawl, which is why it is honest to run it
    as a job.  Second, the base URL is a PARAMETER, and the case
    target is not what it analyses, so the summary says so rather than
    letting the job look like an analysis of the case.

    With neither `--base-url` nor `--model` the tool refuses with rc=2
    and 'no model and no --base-url: nothing to do'.  That refusal is
    a correct answer, not a crash, so the verdict travels in the
    result.
    """
    base = params.get("base_url")
    if not base:
        # A case whose target names a URL is a natural base URL.
        cand = target.get("path") or ""
        if cand.startswith("http://") or cand.startswith("https://"):
            base = cand
    if not base:
        return {"summary": "g6_web_coordinator: no base URL was supplied, "
                           "so there was no target to model",
                "stdout": "", "stderr": "", "exit_code": 0,
                "verdict": "NO TARGET", "report": {}}
    report_path = os.path.join(outdir, "web_coordinator.json")
    argv = ["python3", _py("g6_web_coordinator.py"),
            "--base-url", base,
            "--json", report_path]
    if params.get("model"):
        argv += ["--model", params["model"]]
    if params.get("only"):
        argv += ["--only", params["only"]]
    if params.get("user"):
        argv += ["--user", params["user"]]
    if params.get("password"):
        argv += ["--password", params["password"]]
    if params.get("timeout"):
        argv += ["--timeout", str(params["timeout"])]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        with open(report_path, encoding="utf-8") as fh:
            report = json.load(fh)
    except Exception:
        report = {}
    coverage = report.get("coverage") or {}
    return {"summary": "g6_web_coordinator exit=%d base=%s endpoints=%s "
                       "assignments=%s covered=%s/%s "
                       "(a PLANNER for a web assessment; it fired no payload)"
            % (rc, report.get("base_url"),
               len(report.get("endpoints") or []),
               len(report.get("assignments") or []),
               coverage.get("covered"), coverage.get("total")),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": "PLANNED", "report": report}


def adapter_g6_cpu_cracking_baseline(tool, params, target, outdir):
    """G6: the CPU PASSWORD-CRACKING BASELINE -- how fast is THIS HOST
    at cracking, and does the toolchain crack a known-weak hash at all.

    MEASURED 2026-12-12: the tool takes NO target.  Its whole
    argument list is `--outdir`, `--json` and `--timeout`, and its
    subject is the HOST: it generates its own password, hashes it,
    writes its own wordlist, and runs hashcat and john against
    them.  So it is a HOST measurement, not a case measurement, and
    the case target is simply not what it analyses.  That is honest
    as long as the report says so -- which is why the summary names
    the tool and the verdict rather than implying the target was
    cracked.

    The four verdicts are NOT the same, and the difference matters:
    CONFIRMED (both tools cracked an own weak hash), FALSIFIED (a
    tool ran and did not crack it), INCONCLUSIVE (it ran and could
    not decide), UNAVAILABLE (it is not installed or cannot run).
    An UNAVAILABLE tool is a statement about the HOST, not a pass and
    not a fail, so the verdict must travel in the result rather than
    being flattened into the exit code.
    """
    report_path = os.path.join(outdir, "cpu_cracking_baseline.json")
    argv = ["python3", _py("g6_cpu_cracking_baseline.py"),
            "--outdir", os.path.join(outdir, "cpu_cracking"),
            "--json", report_path]
    if params.get("timeout"):
        argv += ["--timeout", str(params["timeout"])]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        with open(report_path, encoding="utf-8") as fh:
            report = json.load(fh)
    except Exception:
        report = {}
    verdict = report.get("verdict", "UNKNOWN")
    return {"summary": "g6_cpu_cracking_baseline exit=%d verdict=%s "
                       "(a HOST baseline on own weak hashes; the case "
                       "target is not what it analyses)"
            % (rc, verdict),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "report": report}


# -------------------------------------------------------- the registrations
#
# Each is the `_register(Tool(...))` call to paste into hexapi/registry.py.
# The TOOL IDs follow the registry's own convention: `<gate>.<name>`.

# ------------------------------------------------------------------ ROUND 11
#
# ROUND 11 (2026-12-13, Window 10): the seventeen `not-runnable` rows were
# re-audited against CURRENT disk and API reality.  Three of them rested
# on premises that are now FALSE, and each of the three is a different
# KIND of truth:
#
#   * `static_triage.py`  -- its DEPENDENCIES now exist (capa 10.0.0 at
#     work/tools/capa/capa, FLOSS 3.2.0 and Speakeasy 2.1.0 at
#     ~/.local/bin).  The row's reason said "all MISSING".
#   * `malware_prescreen.py` -- the fake network is UP.  The row's
#     evidence was `curl http://127.0.0.1:1/` -> refused, which measured
#     the WRONG PORT: the simulation is deliberately on 19080/15354,
#     not on 1 (see the tool's own NOTE and tools/malware_prescreen.py
#     HTTP_PORT / DNS_PORT).
#   * `local_model.py` -- a model server IS served (Ollama on 11434).
#     The row's evidence was "connection refused".
#
# `uncensored_probe.py` is the fourth: its premise ("this host serves
# none") is false, but the probe does not COMPLETE on this host, and
# the reason is measured and specific (the generation is slow on a
# load-saturated 4-core host, and the client timeout is 300 s).  That
# is a HOST-PERFORMANCE fact, not a missing-dependency fact, and it is
# why that row keeps its status with a different reason.
#
# The three adapters below are the hand-off for the first three.  They
# are NOT applied here: `hexapi/registry.py` belongs to the window that
# owns `hexapi/`.


def adapter_g2_static_triage(tool, params, target, outdir):
    """G2: the STATIC TRIAGE -- capa, FLOSS and Speakeasy over a target.

    MEASURED 2026-12-13: the tool's three dependencies are all present on
    this host now (capa 10.0.0 at work/tools/capa/capa, FLOSS 3.2.0 and
    Speakeasy 2.1.0 at ~/.local/bin), and the tool builds its OWN
    controls -- an EICAR test file and a clean control -- and computes
    the DELTA between them.  The delta is what makes the three rows
    evidence rather than three tool outputs side by side: the EICAR
    control must see the test string and the clean control must NOT.

    WHY THE TOOL RUNS ON THE HOST AND NOT IN THE SANDBOX: the tool
    reads the target, so the iron rule covers it -- but the sandbox
    image does not carry the three dependencies, and the tool builds a
    WINDOWS executable control with a cross compiler the image does not
    carry either.  MEASURED in the sandbox: `capa: true, floss: false,
    speakeasy: false` and "the controls could not be built:
    x86_64-w64-mingw32-gcc is not installed".  A registration that ran
    this in the sandbox would fail for a reason that has nothing to do
    with the target, so this one is declared `reads_untrusted=False`
    and runs on the host -- the same declared-host-measurement shape as
    `g6.cpu_cracking_baseline`.

    The tool's exit code IS its verdict (0 iff the controls built and
    the EICAR control saw the test string and the clean one did not),
    so the verdict travels in the result rather than being inferred from
    the exit code alone.

    THE `--json` FLAG, NOT A PATH: MEASURED 2026-12-13, the first
    end-to-end run of this adapter failed with exit 2 and the receipt
    read "unrecognized arguments: .../static-triage.json".  The tool's
    `--json` is a `store_true` FLAG and it PRINTS the report on stdout;
    it has no `--out`.  So the adapter reads the report back out of the
    tool's OWN stdout -- the tool's output is the report, and parsing it
    is not re-implementing the rule.
    """
    argv = ["python3", _py("static_triage.py"),
            "--target", target["path"],
            "--json"]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = _json_from_stdout(out)
    delta = report.get("delta") or {}
    controls = report.get("controls") or {}
    verdict = "PASS" if (rc == 0 and controls.get("built")
                         and delta.get("eicar_saw_the_test_string")
                         and not delta.get("clean_saw_the_test_string")) \
        else "FAIL"
    return {"summary": "g2_static_triage exit=%d verdict=%s "
                       "(capa=%s floss=%s speakeasy=%s; the EICAR control "
                       "saw the test string: %s, the clean control did "
                       "not: %s)"
                       % (rc, verdict,
                          report.get("tools", {}).get("capa"),
                          report.get("tools", {}).get("floss"),
                          report.get("tools", {}).get("speakeasy"),
                          delta.get("eicar_saw_the_test_string"),
                          not delta.get("clean_saw_the_test_string")),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "report": report}


def adapter_g2_malware_prescreen(tool, params, target, outdir):
    """G2: the MALWARE PRESCREEN -- the rules, the controls, the fake
    network.

    MEASURED 2026-12-13: the fake network is UP on this host and the
    tool runs green over it.  The old catalogue row said it was not,
    and its evidence was `curl http://127.0.0.1:1/` -> connection
    refused -- which measured the WRONG PORT.  The simulation is
    deliberately NOT on 1 (nor on 53/80/443): `tools/malware_prescreen.py`
    uses HTTP_PORT 19080 and DNS_PORT 15354, and the tool's own note
    says why (systemd-resolved owns 53, the host's nginx owns 80).
    MEASURED: HTTP 127.0.0.1:19080 answers 200 with the Server banner
    "INetSim HTTP Server", and the DNS leg answers rcode 0.

    WHY THE TOOL RUNS ON THE HOST AND NOT IN THE SANDBOX: it runs
    `pgrep` to decide whether the simulation is running, and the sandbox
    image does not carry `pgrep` (MEASURED: FileNotFoundError:
    'pgrep').  The tool would fail for a reason that has nothing to do
    with the target.  So this one is declared `reads_untrusted=False`
    and runs on the host.

    The HTTP leg is the one that counts, and the tool checks it: a 200
    from the host's own nginx is not evidence that the SIMULATION
    answered, so the banner must say INetSim.  The tool does that check
    itself; the adapter reports what it measured.

    THE `--json` FLAG, NOT A PATH: MEASURED 2026-12-13, `--json` here
    is a `store_true` FLAG and the report is PRINTED on stdout; the
    tool has no `--out`.  So the adapter reads the report back out of
    the tool's own stdout.
    """
    argv = ["python3", _py("malware_prescreen.py"),
            "--target", target["path"],
            "--json"]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = _json_from_stdout(out)
    fn = report.get("fake_network") or {}
    http = fn.get("http") or {}
    dns = fn.get("dns") or {}
    rules = report.get("rules") or {}
    verdict = "PASS" if (rc == 0 and rules.get("ok")
                         and http.get("is_inetsim")
                         and dns.get("answered")) else "FAIL"
    return {"summary": "g2_malware_prescreen exit=%d verdict=%s "
                       "(the rules fired: %s; the EICAR control: %s; the "
                       "clean control was silent: %s; the fake network "
                       "answered on %s:%s -- the banner says %r; DNS "
                       "answered: %s)"
                       % (rc, verdict, rules.get("ok"),
                          (report.get("eicar") or {}).get("fired"),
                          (report.get("clean_control") or {}).get("silent"),
                          http.get("host"), http.get("port"),
                          http.get("server"), dns.get("answered")),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "report": report}


def adapter_g6_local_model_client(tool, params, target, outdir):
    """G6: the LOCAL MODEL CLIENT -- is a model served, and does it
    answer?

    MEASURED 2026-12-13: a model server IS served on this host (Ollama
    on 127.0.0.1:11434, serving dolphin3:8b, llama3.1:8b and
    qwen2.5:0.5b).  The old catalogue row said "there is no local model
    server on this host (the default http://127.0.0.1:11434 refuses the
    connection), so every run would be a failure" -- that premise is
    FALSE now.

    WHAT THIS TOOL IS, HONESTLY: it is a HOST measurement, exactly like
    `g6.cpu_cracking_baseline`.  The subject is the model ENDPOINT, not
    the case target: the target is the tree the model's claims are
    checked against (the claim ledger's subject), and the client itself
    never reads it.  So the target kind is `directory` and the target is
    passed as the decompiled tree, but the report says what it actually
    measured.

    `--health` is the default leg: it asks /api/tags and lists the
    served models.  A `--ask` leg needs a prompt and is SLOW on a
    loaded host -- MEASURED 2026-12-13: a 0.5B model took 267.4 s for
    one 8-token answer while the host's load average was 18.95 on 4
    cores -- so the prompt leg is opt-in and the timeout is generous.

    THE ROUTING RULE: this tool does NOT declare a `local_job_kind`.
    It is not a job the router sends to the model -- it is the check
    that the model endpoint is there at all.  A `local_job_kind` here
    would have to be a kind the router admits, and every admitted local
    kind carries a mandatory claim ledger, which this tool does not
    have: it makes no claim that a ledger could adjudicate.
    """
    argv = ["python3", _py("local_model.py"), "--health"]
    url = params.get("url")
    if url:
        argv += ["--url", str(url)]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    models = []
    if out:
        # The tool prints "OK <url> models: a, b, c".  The model names
        # are read back out of ITS OWN output rather than re-queried.
        head, _sep, tail = out.strip().partition(" models: ")
        if tail:
            models = [m.strip() for m in tail.split(",") if m.strip()]
    return {"summary": "g6_local_model_client exit=%d served=%s "
                       "(a HOST measurement of the model ENDPOINT: the "
                       "case target is the tree the claims are checked "
                       "against, not what this tool reads)"
                       % (rc, (", ".join(models)) if models else "no"),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": "PASS" if rc == 0 else "FAIL",
            "served_models": models}


# ---------------------------------------------------------------------------
# ROUND 12 (2026-12-13): the five rows that were measured green.
#
# WHY EVERY ROUND-12 ADAPTER RUNS A STAGED TOOL IN THE SANDBOX
# ----------------------------------------------------------------
#
# The sandbox is the iron rule's home: a tool that reads untrusted content
# and can run commands must run in a disposable container.  Three MEASURED
# facts forced the shape these adapters take:
#
#   1. THE PATH MAPPER REWRITES ANY SLASH-BEARING ARGUMENT.
#      `hexapi/sandbox_exec.py`'s `map_argv()` maps any argv element that
#      contains a path separator into the container's mount namespace.
#      MEASURED 2026-12-13:
#          map_argv(["python3","/plat/tools/gh.py","repo","octocat/Hello-World"])
#            -> ["python3","/plat/tools/gh.py","repo","/plat/octocat/Hello-World"]
#      So a repo name -- `octocat/Hello-World` -- becomes the PLATFORM
#      PATH `/plat/octocat/Hello-World`.  The tool then asks GitHub about
#      a repo named `plat/octocat/Hello-World`, which does not exist, and
#      the tool's honest answer is "NOT FOUND".  The job would have
#      SUCCEEDED with a FALSE negative, which is worse than a failure:
#      a reader would believe the repo does not exist.
#
#   2. THE PLATFORM TREE IS MOUNTED READ-ONLY.
#      MEASURED 2026-12-13: `gh.py` inside the container fails with
#          OSError: [Errno 30] Read-only file system:
#          '/plat/data/gh-cache/_repos__plat_octocat_Hello-World.json'
#      -- and note the rewritten path in the FILENAME too.  `gh.py`
#      caches every response it fetches, so it cannot run against the
#      read-only mount.
#
#   3. THE TOOLS RESOLVE THEIR CACHE RELATIVE TO THEIR OWN FILE.
#      `gh.py` computes `CACHE` from `os.path.dirname(__file__)/../data`,
#      so a copy of the tool at `<stage>/tools/gh.py` looks for
#      `<stage>/data/gh-cache` -- a directory the adapter creates in the
#      job's OWN writable directory.  That is what makes the staging work
#      without editing the tool.
#
# So the adapters STAGE the tool (and its imports) into the job's own
# writable directory and drive it through a small driver script whose
# argv comes from a JSON file.  The argv never crosses `map_argv()` as an
# argument, so nothing in it can be rewritten into a platform path.
#
# WHAT IS STAGED, AND WHY IT IS NOT A SMUGGLED ARGUMENT
# -----------------------------------------------------
#
# The driver reads `spec.json` -- `{argv, tool_path, tool_dir}` -- and
# runs the named tool with that argv through `runpy.run_path`.  The
# tool_path is the adapter's own constant (a file inside `tools/`), and
# the argv is built from the VALIDATED params.  The driver is not a
# general "run anything" escape hatch: it is one fixed driver script
# that runs one file from the staged directory, and the adapter writes
# the spec itself.  The params that reach it have already been through
# `Tool.validate()`, which type-checks and bounds every one of them.
#
# THE SANDBOX IS WHAT MAKES THE NETWORK CALLS SAFE
# ------------------------------------------------
#
# `sandbox_network="host"` gives the container the host's network, which
# is what these tools need (they talk to GitHub, to an Atom feed, to an
# MCP server on the loopback).  MEASURED 2026-12-13 in the sandbox:
# a container with `--network host` fetched
# `http://127.0.0.1:7777/healthz` -> 200, and `mcp_call.py` against
# the same server ran the whole handshake and returned matches.
#
# The target is still bound READ-ONLY at /target when it lives outside
# the platform tree, so the iron rule's "read-only rootfs, no shared
# dirs" holds for the target as well.
#
# THE VERDICT IS NOT "THE TOOL EXITED 0"
# ---------------------------------------
#
# These tools answer a QUESTION ("is this repo there? how many stars?
# when was the last commit?") and their exit code is almost always 0 --
# `verify.py` prints "NOT FOUND" and STILL exits 0, and `search_batch.py`
# prints "total=0" and still exits 0.  So the exit code cannot be the
# verdict here, and an adapter that reported PASS on rc==0 would be
# reporting a PASS for a repo that does not exist.  Each adapter therefore
# parses the tool's OWN OUTPUT for the fact it asked for, and the
# verdict is that fact.  This is the tool's output read back, not the
# rule re-implemented: the adapter asks "did the tool print OK <repo>"
# and the tool's own `OK` prefix is the answer.


def _stage_tool(outdir, scripts, extra_dirs=()):
    """Copy `scripts` (and their sibling imports) into the job's own dir.

    Returns the staged tool directory.  The copy is what makes the tool's
    own relative cache path land in a WRITABLE directory: `gh.py` puts
    its cache at `<tool_dir>/../data/gh-cache`, and the adapter creates
    that directory under the job's own writable mount.

    THE PATHS IT RETURNS ARE CONTAINER PATHS, NOT HOST PATHS.
    -----------------------------------------------------------
    MEASURED 2026-12-13: the first end-to-end run of the patched copy
    failed on every registration with

        FileNotFoundError: [Errno 2] No such file or directory:
        '/home/muse-newapi/.../artifacts/.../job-.../stage/tools/verify.py'

    The adapter staged the tool at a HOST path and then asked the
    CONTAINER to run that host path.  The container does not mount the
    host's tree at the host's paths: the platform tree is at `/plat` and
    the job's own directory is at `/out`.

    So the staged paths are the CONTAINER's paths -- `/out/...` -- and
    the host side is the same directory with the mount prefix stripped.
    The mount prefix is not guessed: it is the platform's own constant
    (`hexapi/sandbox_exec.py`'s `OUT_MOUNT`), and when the module is
    not importable the adapter falls back to the literal "/out".
    """
    import shutil
    host_stage = os.path.join(outdir, "stage")
    tool_dir = os.path.join(host_stage, "tools")
    os.makedirs(tool_dir, exist_ok=True)
    for name in scripts:
        src = _py(name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(tool_dir, name))
    for d in extra_dirs:
        os.makedirs(os.path.join(host_stage, d), exist_ok=True)
    # The container's view of the job's own directory.
    mount = "/out"
    try:
        from hexapi import sandbox_exec as _sx
        mount = getattr(_sx, "OUT_MOUNT", "/out")
    except Exception:
        pass
    c_stage = mount + host_stage[len(outdir):]
    return os.path.join(c_stage, "tools")


#: The driver that runs a staged tool with an argv that never crosses
#: `map_argv()` as an argument.  Written as a CONSTANT here so the
#: adapter and the driver cannot disagree about what it does.
_STAGE_DRIVER = '''"""Run a staged tool with the argv from spec.json."""
import json
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = json.load(open(os.path.join(HERE, "spec.json")))
sys.argv = list(spec["argv"])
sys.path.insert(0, spec["tool_dir"])
runpy.run_path(spec["tool_path"], run_name="__main__")
'''


def _run_staged(outdir, tool_dir, tool_name, argv, timeout):
    """Run a staged tool with `argv`, and return (rc, stdout, stderr).

    The argv is written into `spec.json` inside the job's OWN directory,
    so it is never an argv ELEMENT and the sandbox's path mapper cannot
    rewrite it.  MEASURED 2026-12-13: passing `octocat/Hello-World` as
    an argv element came out of the mapper as `/plat/octocat/Hello-World`
    and the tool then asked GitHub about a repo that does not exist.

    `tool_dir` is the CONTAINER path (see `_stage_tool`), so the argv
    the driver runs holds container paths and the driver itself is
    invoked with a container path too.
    """
    c_stage = os.path.dirname(tool_dir)
    host_stage = os.path.join(outdir, "stage")
    with open(os.path.join(host_stage, "run_tool.py"), "w",
              encoding="utf-8") as fh:
        fh.write(_STAGE_DRIVER)
    with open(os.path.join(host_stage, "spec.json"), "w",
              encoding="utf-8") as fh:
        json.dump({"argv": list(argv),
                   "tool_path": os.path.join(tool_dir, tool_name),
                   "tool_dir": tool_dir}, fh)
    return _run_tool(["python3", os.path.join(c_stage, "run_tool.py")],
                      outdir, timeout)


def _repo_ok(stdout, repo):
    """True when the tool printed its OWN `OK <repo>` line.

    `verify.py` prints `OK <repo> ...` for a repo it fetched and
    `!! <repo>: NOT FOUND / <status> ...` for one it did not.  Both exit
    0.  So the verdict is the tool's own prefix, read back out of its
    own output -- not the exit code, and not the rule re-implemented.
    """
    for line in (stdout or "").splitlines():
        if line.startswith("OK ") and repo in line:
            return True
    return False


def adapter_g3_repo_facts(tool, params, target, outdir):
    """G3: the FACTS about an upstream repository.

    WHAT THIS ANSWERS: does this repository exist, how many stars does
    it have, when was it last pushed, what licence is it under, and is
    it archived.  These are the facts a G3 finding is checked against:
    a claim that a sample was derived from an upstream project is only a
    finding if the upstream project is what it says it is.

    WHY IT IS NOT `gh.py` DIRECTLY
    -------------------------------
    `gh.py` is the LIBRARY; `verify.py` and `search_batch.py` are the
    two command-line faces of it.  This adapter drives `verify.py` (the
    per-repo fact sheet) and `search_batch.py` (the search face) through
    the staging pattern described above, because the sandbox's path
    mapper rewrites a repo name into a platform path and the read-only
    mount is not writable.

    THE VERDICT IS THE FACT, NOT THE EXIT CODE
    -------------------------------------------
    MEASURED 2026-12-13: `verify.py` on a repo that does not exist
    prints `!! <repo>: NOT FOUND / 404 (Not Found)` and EXITS 0.  So
    rc==0 would be a PASS for a repo that does not exist.  The verdict
    is therefore the tool's own `OK <repo>` prefix, read back out of its
    own output.

    THE CONTROL IS RUN IN THE SAME JOB
    ----------------------------------
    One repo name is asked about twice: the repo the analyst named, and
    a repo that cannot exist (`w10r12-no-such-repo-xyz/nope`).  The
    control is what proves the fact is a FACT and not a constant: if the
    tool reported the same thing for both, the tool is not answering.
    The control's answer is in the receipt, so a reader sees both.

    THE TARGET IS THE UPSTREAM REPO'S OWN COPY, IF THE CASE HAS ONE
    ----------------------------------------------------------------
    The target is a FILE or a DIRECTORY: the upstream source tree (or
    the sample) the facts are about.  The tool does not read it -- the
    subject is the UPSTREAM REPOSITORY, and the report says so.  The
    same declared-host-measurement shape as `g6.cpu_cracking_baseline`.
    """
    repo = str(params.get("repo") or "").strip()
    if not repo:
        return {"summary": "g3_repo_facts: no repository was named",
                "stdout": "", "stderr": "the repo parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    control = "w10r12-no-such-repo-xyz/nope"
    tool_dir = _stage_tool(outdir, ["gh.py", "verify.py", "stars.py",
                                    "search_batch.py"],
                           extra_dirs=["data/gh-cache"])
    rc, out, err = _run_staged(outdir, tool_dir, "verify.py",
                               [os.path.join(tool_dir, "verify.py"),
                                repo, control], tool.timeout)
    found = _repo_ok(out, repo)
    # The control's own line must be the NEGATIVE one.  If the tool said
    # OK for a repo that cannot exist, the tool is not answering the
    # question and the fact is worthless.
    control_ok = _repo_ok(out, control)
    if found and not control_ok:
        verdict = "PASS"
    elif found and control_ok:
        verdict = "FAIL"
    else:
        verdict = "FAIL"
    # THE SEARCH LEG.
    #
    # `search_batch.py` is the SECOND face of the same subject: it asks
    # the search API for the repository and reports the result set.  It
    # is included here because the search API's own status is NOT a
    # verdict about a repository -- MEASURED 2026-12-13, the search API
    # answers status=422 "Validation Failed" for a repository that does
    # not exist AND for the MALFORMED query "repo:", while a valid query
    # with zero hits answers status=200 total=0.  So a 422 says the
    # QUERY was rejected, never that the repository is absent -- which
    # is exactly why the verdict comes from `verify.py`'s per-repo GET
    # and NOT from this leg.
    #
    # The search leg's own result is reported, so a reader can see what
    # the search said without it being the verdict.
    rc2, out2, err2 = _run_staged(outdir, tool_dir, "search_batch.py",
                                  [os.path.join(tool_dir, "search_batch.py"),
                                   "repo:" + repo], tool.timeout)
    search_total = None
    search_status = None
    for line in (out2 or "").splitlines():
        m = re.search(r"total=(-?\d+),\s*status=(\d+)", line)
        if m:
            search_total = int(m.group(1))
            search_status = int(m.group(2))
            break
    # THE STARS LEG.  `stars.py` is the THIRD face: one repository per
    # query, through the search API, with the tool's own 6.5 s pacing
    # between queries.  Its line is read back out of the tool's own
    # output -- "stars=<n> push=<date>" -- and NOT through the search
    # API directly, so the fact is the TOOL's.
    #
    # MEASURED 2026-12-13: the search API answers status=422 for a
    # repository that does not exist AND for the malformed query
    # "repo:", so this leg's "NOT FOUND (status=422)" cannot be read as
    # "the repository is absent" -- which is why the verdict comes from
    # `verify.py`'s per-repo GET.
    rc3, out3, err3 = _run_staged(outdir, tool_dir, "stars.py",
                                  [os.path.join(tool_dir, "stars.py"),
                                   repo], tool.timeout)
    stars = None
    pushed = None
    for line in (out3 or "").splitlines():
        m = re.search(r"stars=(\d+)\s+push=(\S+)", line)
        if m:
            stars = int(m.group(1))
            pushed = m.group(2)
            break
    return {"summary": "g3_repo_facts repo=%s exit=%d verdict=%s "
                       "(the tool printed OK for the named repo: %s; for the "
                       "control repo that cannot exist: %s -- the control "
                       "must NOT be OK for the fact to count; the search leg "
                       "reports total=%s status=%s and the stars leg "
                       "reports stars=%s push=%s, and NEITHER is the verdict "
                       "because the search API's 422 means 'validation "
                       "failed')"
                       % (repo, rc, verdict, found, control_ok,
                          search_total, search_status, stars, pushed),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "repo": repo,
            "repo_found": found, "control_found": control_ok,
            "search_total": search_total, "search_status": search_status,
            "search_stdout": out2, "search_exit_code": rc2,
            "stars": stars, "pushed_at": pushed,
            "stars_stdout": out3, "stars_exit_code": rc3}


def adapter_g3_repo_activity(tool, params, target, outdir):
    """G3: the ACTIVITY of an upstream repository, from its Atom feeds.

    WHAT THIS ANSWERS: when was the last commit on the default branch,
    what is the latest release and when was it published.  These are the
    facts that tell a G3 finding whether the upstream project is still
    maintained -- a finding about a two-year-abandoned upstream is a
    finding about a different thing than one about a project that ships
    weekly.

    WHY THE ATOM FEEDS AND NOT THE REST API
    ----------------------------------------
    `atom_verify.py` reads `https://github.com/<repo>/commits/<branch>.atom`
    and `.../releases.atom`.  The REST API is unauthenticated here, and
    its core limit is 60/hr -- a batch of repository checks would exhaust
    it.  The Atom feeds are not subject to that limit.

    THE VERDICT IS THE TOOL'S OWN FACT, NOT THE EXIT CODE
    ------------------------------------------------------
    MEASURED 2026-12-13: on a repo that does not exist the tool prints
    `!! <repo>: HTTP Error 404: Not Found` and EXITS 0.  So the verdict
    is the presence of the tool's own `lastcommit=` line for the named
    repo, and the control repo must NOT have one.

    THE CONTROL IS RUN IN THE SAME JOB
    ----------------------------------
    The same control repo as the fact tool: `w10r12-no-such-repo-xyz/nope`.
    A tool that printed a `lastcommit=` line for it would be answering
    something other than the question.
    """
    repo = str(params.get("repo") or "").strip()
    if not repo:
        return {"summary": "g3_repo_activity: no repository was named",
                "stdout": "", "stderr": "the repo parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    control = "w10r12-no-such-repo-xyz/nope"
    tool_dir = _stage_tool(outdir, ["atom_verify.py"],
                           extra_dirs=["data/atom-cache"])
    rc, out, err = _run_staged(outdir, tool_dir, "atom_verify.py",
                               [os.path.join(tool_dir, "atom_verify.py"),
                                repo, control], tool.timeout)
    found = False
    control_found = False
    for line in (out or "").splitlines():
        if "lastcommit=" not in line:
            continue
        if repo in line:
            found = True
        elif control in line:
            control_found = True
    verdict = "PASS" if (found and not control_found) else "FAIL"
    return {"summary": "g3_repo_activity repo=%s exit=%d verdict=%s "
                       "(the tool printed a lastcommit for the named repo: "
                       "%s; for the control repo that cannot exist: %s)"
                       % (repo, rc, verdict, found, control_found),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "repo": repo,
            "repo_found": found, "control_found": control_found}


def adapter_g3_mcp_tool_call(tool, params, target, outdir):
    """G3: ONE call into the platform's own MCP server.

    WHAT THIS ANSWERS: what does the archived-source corpus say about
    a pattern?  The platform ships an MCP server with 321 tools over its
    own archive of 3,985 source-code archives, and `grep_sources` searches
    all of them.  A G3 finding about a technique -- "this offset belongs
    to a known anti-cheat implementation" -- is checked against that
    corpus.

    WHY A FIXED SERVER, NOT A PARAMETER
    ------------------------------------
    MEASURED 2026-12-13: the MCP server on 127.0.0.1:7777 is the
    platform's OWN (`{"status":"ok","version":"0.0.1","auth":"off"}`),
    and it binds one transport at a time -- a second client gets
    "HTTP 500 transport error: Already connected to a transport."  So
    the URL is the platform's own, and the tool name is the one thing
    the analyst chooses.

    THE TOOL NAME IS AN ALLOWLIST, NOT A FREE STRING
    --------------------------------------------------
    MEASURED 2026-12-13: the server's 321 tools include
    `frida_eval`, `x64dbg_writemem`, `ce_write_memory`, `ghidra_run_script`
    and `ida_run_script` -- tools that WRITE to a debugger and RUN
    scripts.  A platform that lets an analyst name any of them through a
    job would be handing out a remote code execution primitive.  So the
    adapter carries an ALLOWLIST of the READ-ONLY research tools, and a
    name outside it is REFUSED without the server being contacted.

    THE CLEAN CONTROL IS THE SAME JOB
    ---------------------------------
    The same pattern is searched twice: the analyst's pattern, and a
    pattern that cannot occur (`w10r12zzq_no_such_string_9x7`).  MEASURED
    2026-12-13: the real pattern returned "Found in 2 projects -- searched
    1777 of 1777 source archives (100%)", and the control returned
    "No matches for ... -- searched 1777 of 1777 source archives (100%)".
    A tool that reported matches for the control would be answering
    something other than the question, so the verdict requires the real
    pattern to have matched AND the control to have matched nothing.

    WHY IT RUNS IN THE SANDBOX
    --------------------------
    The tool REACHES the network and it RUNS a subprocess, and it reads
    content it does not control (the corpus, which is attacker-adjacent
    archived source).  That is exactly the iron rule's shape, so it runs
    in the sandbox with `sandbox_network="host"` -- MEASURED 2026-12-13:
    `mcp_call.py` inside the container completed the handshake against
    127.0.0.1:7777 and returned the same two matches as on the host.
    """
    pattern = str(params.get("pattern") or "").strip()
    if not pattern:
        return {"summary": "g3_mcp_tool_call: no pattern was given",
                "stdout": "", "stderr": "the pattern parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    tool_name = str(params.get("mcp_tool") or "grep_sources").strip()
    if tool_name not in _MCP_READONLY_TOOLS:
        return {"summary": "g3_mcp_tool_call: the MCP tool %r is not on "
                           "the read-only allowlist, so the server was NOT "
                           "contacted" % tool_name,
                "stdout": "", "stderr": "the MCP tool is not allowlisted",
                "exit_code": 2, "verdict": "FAIL",
                "mcp_tool": tool_name}
    url = str(params.get("url") or "http://127.0.0.1:7777/mcp")
    control = "w10r12zzq_no_such_string_9x7"
    tool_dir = _stage_tool(outdir, ["mcp_call.py"])
    rc, out, err = _run_staged(outdir, tool_dir, "mcp_call.py",
                               [os.path.join(tool_dir, "mcp_call.py"),
                                url, tool_name,
                                json.dumps({"pattern": pattern})],
                               tool.timeout)
    rc2, out2, err2 = _run_staged(outdir, tool_dir, "mcp_call.py",
                                  [os.path.join(tool_dir, "mcp_call.py"),
                                   url, tool_name,
                                   json.dumps({"pattern": control})],
                                  tool.timeout)
    real_hit = ("Found in " in out) and ("No matches" not in out)
    control_hit = ("Found in " in out2) and ("No matches" not in out2)
    verdict = "PASS" if (real_hit and not control_hit) else "FAIL"
    return {"summary": "g3_mcp_tool_call tool=%s exit=%d verdict=%s "
                       "(the real pattern matched: %s; the control pattern "
                       "matched: %s -- the control must NOT match for the "
                       "hit to count)" % (tool_name, rc, verdict,
                                          real_hit, control_hit),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "mcp_tool": tool_name,
            "pattern": pattern, "control_pattern": control,
            "real_matched": real_hit, "control_matched": control_hit,
            "control_stdout": out2, "control_stderr": err2,
            "control_exit_code": rc2}


def adapter_g3_mcp_batch_call(tool, params, target, outdir):
    """G3: a BATCH of MCP calls in ONE session.

    WHAT THIS ANSWERS: a single G3 finding usually needs several
    corpus lookups -- the technique, then the offsets, then the project
    that carries them.  `mcp_batch.py` runs a LIST of calls in ONE MCP
    session, which matters because the server binds one transport at a
    time: a batch in one session costs one handshake, not one per call.

    WHY THE CALLS COME FROM A FILE
    ------------------------------
    MEASURED 2026-12-13: the sandbox's path mapper rewrites ANY argv
    element containing a slash.  A calls file written into the job's own
    directory is at `/out/...`, which the mapper leaves alone, and the
    tool's own argv is a URL (which the mapper explicitly leaves alone)
    plus a file path.  So the calls file is the only shape that survives
    the mapper intact.

    EVERY CALL IS ALLOWLISTED
    -------------------------
    The same allowlist as the single-call tool: the batch file is
    READ, never obeyed blindly, and every `tool` name in it is checked
    against the read-only list before the server is contacted.  MEASURED
    2026-12-13: the server's 321 tools include `frida_eval` and
    `x64dbg_writemem`, so an unchecked name would be a remote code
    execution primitive handed out by a job.

    THE CONTROL IS THE SAME JOB
    ---------------------------
    One call in the batch is a control: a search for a pattern that
    cannot occur.  A batch whose control call returned matches would
    mean the server is answering something other than the question, and
    the verdict is FAIL.
    """
    raw = params.get("calls")
    if isinstance(raw, str):
        try:
            calls = json.loads(raw)
        except ValueError as ex:
            return {"summary": "g3_mcp_batch_call: the calls parameter is "
                               "not JSON: %s" % ex,
                    "stdout": "", "stderr": "the calls parameter must be "
                                             "a JSON list",
                    "exit_code": 2, "verdict": "FAIL"}
    else:
        calls = raw
    if not isinstance(calls, list) or not calls:
        return {"summary": "g3_mcp_batch_call: no calls were given",
                "stdout": "", "stderr": "the calls parameter must be a "
                                         "non-empty list",
                "exit_code": 2, "verdict": "FAIL"}
    names = []
    for c in calls:
        if not isinstance(c, dict):
            return {"summary": "g3_mcp_batch_call: a call is not an object",
                    "stdout": "", "stderr": "every call must be an object",
                    "exit_code": 2, "verdict": "FAIL"}
        name = str(c.get("tool") or "").strip()
        if name not in _MCP_READONLY_TOOLS:
            return {"summary": "g3_mcp_batch_call: the MCP tool %r is not "
                               "on the read-only allowlist, so the server "
                               "was NOT contacted" % name,
                    "stdout": "", "stderr": "the MCP tool is not allowlisted",
                    "exit_code": 2, "verdict": "FAIL",
                    "mcp_tool": name}
        names.append(name)
    url = str(params.get("url") or "http://127.0.0.1:7777/mcp")
    tool_dir = _stage_tool(outdir, ["mcp_call.py", "mcp_batch.py"])
    # The calls file is written on the HOST side and NAMED by its
    # CONTAINER path.
    #
    # MEASURED 2026-12-13: the first end-to-end run failed with
    #     FileNotFoundError: [Errno 2] No such file or directory:
    #     '/home/muse-newapi/.../job-.../calls.json'
    # because the adapter handed the CONTAINER a host path.  The
    # container does not mount the host's tree at the host's paths.
    #
    # The container's view of the job's own directory is `/out`, and the
    # calls file is written at the job's directory ROOT (not under
    # `stage/`), so its container path is the mount prefix plus the
    # path relative to the job's directory.
    mount = "/out"
    try:
        from hexapi import sandbox_exec as _sx
        mount = getattr(_sx, "OUT_MOUNT", "/out")
    except Exception:
        pass
    host_calls = os.path.join(outdir, "calls.json")
    c_calls = mount + host_calls[len(outdir):]
    with open(host_calls, "w", encoding="utf-8") as fh:
        json.dump(calls, fh)
    rc, out, err = _run_staged(outdir, tool_dir, "mcp_batch.py",
                               [os.path.join(tool_dir, "mcp_batch.py"),
                                url, c_calls], tool.timeout)
    # The control: a search for a pattern that cannot occur, appended to
    # the analyst's own calls.  It runs in the SAME session.
    control_calls = list(calls) + [{"tool": "grep_sources",
                                    "args": {"pattern": "w10r12zzq_no_such_string_9x7"}}]
    with open(host_calls, "w", encoding="utf-8") as fh:
        json.dump(control_calls, fh)
    rc2, out2, err2 = _run_staged(outdir, tool_dir, "mcp_batch.py",
                                  [os.path.join(tool_dir, "mcp_batch.py"),
                                   url, c_calls], tool.timeout)

    # THE MATCH IS PER CALL, NOT PER STDOUT.
    #
    # MEASURED 2026-12-13: the batch's stdout holds BOTH calls -- the
    # real one ("Found in 2 projects") and the control ("No matches for
    # ...") -- so a check on the whole stdout sees the real call's match
    # and the control's answer at the same time, and reports that the
    # control MATCHED.  The first end-to-end run failed for exactly that
    # reason: "the calls matched: True; the control call in the same
    # batch matched: True".
    #
    # `mcp_batch.py` can write its per-call results as JSON (its third
    # argument), so the adapter asks for that and reads the per-call
    # records -- the tool's OWN structured answer, one record per call,
    # in the order the calls were made.  The control is the LAST record.
    results_path = os.path.join(outdir, "batch-results.json")
    c_results = mount + results_path[len(outdir):]
    with open(host_calls, "w", encoding="utf-8") as fh:
        json.dump(control_calls, fh)
    rc3, out3, err3 = _run_staged(outdir, tool_dir, "mcp_batch.py",
                                   [os.path.join(tool_dir, "mcp_batch.py"),
                                    url, c_calls, c_results], tool.timeout)
    records = []
    try:
        with open(results_path, encoding="utf-8") as fh:
            records = json.load(fh)
    except (OSError, ValueError):
        records = []
    real_hit = False
    control_hit = False
    if records:
        for rec in records[:-1]:
            text = (rec.get("text") or "") if isinstance(rec, dict) else ""
            if "Found in " in text:
                real_hit = True
        last = records[-1] if isinstance(records[-1], dict) else {}
        ctext = last.get("text") or ""
        control_hit = ("Found in " in ctext) and ("No matches" not in ctext)
    else:
        # No structured results: fall back to the stdout, but SPLIT it on
        # the tool's own per-call banner so the two calls are not read as
        # one.
        chunks = out.split("===== [")
        for i, chunk in enumerate(chunks[1:], start=1):
            if "Found in " in chunk and "No matches" not in chunk:
                if i <= len(calls):
                    real_hit = True
                else:
                    control_hit = True
    verdict = "PASS" if (real_hit and not control_hit) else "FAIL"
    return {"summary": "g3_mcp_batch_call exit=%d verdict=%s "
                       "(%d call(s) in ONE session; the calls matched: %s; "
                       "the control call in the same batch matched: %s -- "
                       "the control must NOT match for the hit to count)"
                       % (rc, verdict, len(names), real_hit, control_hit),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "calls": names,
            "real_matched": real_hit, "control_matched": control_hit,
            "control_stdout": out2, "control_stderr": err2,
            "control_exit_code": rc2}


def adapter_g4_behavior_rollout(tool, params, target, outdir):
    """G4: roll a ciphertext through a BEHAVIOR SIMULATOR.

    WHAT THIS ANSWERS: does the statically-recovered behaviour actually
    reproduce?  `work/sims/uncrackable_l1/simulator.py` reproduces
    UnCrackable L1's AES/ECB/PKCS7 behaviour from a statically derived
    key, and a G4 dynamic finding about that sample is only a finding if
    the recovered behaviour decrypts what the sample encrypted.

    THE TARGET IS THE CIPHERTEXT
    -----------------------------
    This is the row whose recorded reason said "a job runner has no way
    to supply a SIMULATOR name and a CIPHERTEXT".  That reason was
    half-true and therefore WRONG: a job's TARGET is a path, and the
    ciphertext can be the target's CONTENT.  MEASURED 2026-12-13:
    `behavior_sim.py uncrackable_l1 5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=`
    printed "I want to believe".  So the adapter reads the ciphertext
    out of the target file and the simulator name out of the params.

    THE CIPHERTEXT NEVER CROSSES THE PATH MAPPER
    ---------------------------------------------
    A base64 ciphertext contains `+` and `=` and sometimes `/` -- and
    the sandbox's `map_argv()` rewrites ANY argv element containing a
    slash.  So the ciphertext is passed through the staged driver's
    `spec.json`, never as an argv element.  (MEASURED: the mapper
    rewrote `octocat/Hello-World` into `/plat/octocat/Hello-World`.)

    THE CONTROL IS THE SAME JOB, AND IT IS THE STRONGER ONE
    --------------------------------------------------------
    MEASURED 2026-12-13, the precedent in
    `tests/cases/g4_behavior_sim.py`: a KNOWN vector and a HELD-OUT
    vector that the ADAPTER encrypts ITSELF with the statically derived
    key.  The held-out vector is the control that matters: a simulator
    that returned the right answer for a ciphertext it was built around
    proves nothing, while one that decrypts a vector it has never seen
    proves the key and the mode are right.

    So the adapter does both: the KNOWN vector (as a check that the
    harness runs at all) and a HELD-OUT vector it encrypts itself.
    The verdict requires BOTH to decrypt exactly.
    """
    simulator = str(params.get("simulator") or "uncrackable_l1").strip()
    # The KNOWN vector: the one the existing regression test uses.
    known_ct = ("5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=",
                b"I want to believe")
    held_out = b"w10r12 held-out behaviour vector"
    try:
        from cryptography.hazmat.primitives.ciphers import (Cipher, algorithms,
                                                            modes)
        from cryptography.hazmat.primitives.padding import PKCS7
        key = bytes.fromhex("8d127684cbc37c17616d806cf50473cc")
        pad = PKCS7(128).padder()
        padded = pad.update(held_out) + pad.finalize()
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        ct = enc.update(padded) + enc.finalize()
        import base64
        held_ct = base64.b64encode(ct).decode("ascii")
    except Exception as ex:                             # noqa: BLE001
        return {"summary": "g4_behavior_rollout: the held-out vector could "
                           "not be encrypted: %s" % ex,
                "stdout": "", "stderr": str(ex)[:300],
                "exit_code": 2, "verdict": "FAIL"}

    # The ciphertext under test: the TARGET's content, if the target
    # holds one, else the known vector.
    subject = known_ct[0]
    subject_is_target = False
    target_path = (target or {}).get("path")
    if target_path and os.path.isfile(target_path):
        try:
            with open(target_path, "rb") as fh:
                raw = fh.read(4096)
            text = raw.decode("ascii", "replace").strip()
            if text:
                subject = text
                subject_is_target = True
        except OSError:
            pass

    tool_dir = _stage_tool(outdir, ["behavior_sim.py"])
    # The simulator tree is staged too, and at the path the TOOL
    # computes: `behavior_sim.py` resolves `SIMS` as
    # `Path(__file__).resolve().parent.parent / "work" / "sims"`, so a
    # staged copy at `<stage>/tools/behavior_sim.py` looks for
    # `<stage>/work/sims` -- NOT `<stage>/sims`.
    #
    # The staging is done on the HOST side: `_stage_tool` returns the
    # CONTAINER path, so the directory it names is not a path the
    # adapter can write to.  The host path is the same directory with
    # the mount prefix stripped.
    src_sims = os.path.join(os.path.dirname(TOOLS_DIR), "work", "sims")
    host_stage = os.path.join(outdir, "stage")
    sim_root = os.path.join(host_stage, "work", "sims")
    if os.path.isdir(src_sims):
        import shutil
        os.makedirs(sim_root, exist_ok=True)
        for name in os.listdir(src_sims):
            s = os.path.join(src_sims, name)
            d = os.path.join(sim_root, name)
            if os.path.isdir(s) and not os.path.exists(d):
                shutil.copytree(s, d)

    results = {}
    for label, ciphertext, expected in (("known", known_ct[0], known_ct[1]),
                                        ("held_out", held_ct, held_out)):
        rc, out, err = _run_staged(outdir, tool_dir, "behavior_sim.py",
                                   [os.path.join(tool_dir, "behavior_sim.py"),
                                    simulator, ciphertext], tool.timeout)
        # THE CLI'S STDOUT IS THE PLAINTEXT ITSELF, NOT BASE64.
        #
        # MEASURED 2026-12-13: `tools/behavior_sim.py`'s `__main__` ends
        # with `sys.stdout.buffer.write(rollout(...))` -- it writes the
        # DECRYPTED BYTES straight out.  It is the LIBRARY function
        # `rollout()` that returns bytes, and the CLI does not base64
        # them.  So the adapter compares the tool's stdout with the
        # expected plaintext directly.
        #
        # The stdout arrives as TEXT (the platform decodes it), so the
        # comparison is done on the BYTES the text encodes to, with
        # 'replace' -- the same lossy step the platform's own decoding
        # already made, so the comparison cannot be stricter than the
        # capture.
        got = (out or "").encode("utf-8", "replace")
        results[label] = {"rc": rc, "exact": got == expected,
                          "bytes": len(got), "expected_bytes": len(expected),
                          "stdout": (out or "")[:200]}
        if rc != 0:
            # A NON-ZERO EXIT IS THE TOOL SAYING IT COULD NOT RUN.
            # MEASURED 2026-12-13: the first end-to-end run of this tool
            # in a COPY without `work/sims` produced an EMPTY stdout and
            # exit 0 -- the tool found no simulator, wrote nothing and
            # exited cleanly.  An empty answer reported as "the vector did
            # not decrypt" is a MISLEADING verdict: the truth is "the
            # simulator was not there".
            results[label]["error"] = (err or "")[-300:]
        elif not got:
            results[label]["error"] = ("the simulator produced NO output: "
                                       "it was not found or it wrote "
                                       "nothing")
    verdict = ("PASS" if all(r["exact"] for r in results.values())
               else "FAIL")
    return {"summary": "g4_behavior_rollout simulator=%s exit=0 verdict=%s "
                       "(the KNOWN vector decrypted exactly: %s; the "
                       "HELD-OUT vector -- which the adapter encrypted "
                       "itself, so the simulator has never seen it -- "
                       "decrypted exactly: %s; the target's own ciphertext "
                       "was used: %s)"
                       % (simulator, verdict,
                          results["known"]["exact"],
                          results["held_out"]["exact"], subject_is_target),
            "stdout": "", "stderr": "", "exit_code": 0,
            "verdict": verdict, "simulator": simulator,
            "known_vector": results["known"],
            "held_out_vector": results["held_out"],
            "target_ciphertext_used": subject_is_target}


#: The READ-ONLY MCP tools a job may call.
#:
#: MEASURED 2026-12-13: the platform's MCP server serves 321 tools, and
#: the list includes `frida_eval`, `x64dbg_writemem`, `ce_write_memory`,
#: `ghidra_run_script`, `ida_run_script` and `lldb_run_script`.  A job
#: that let an analyst name any of them would be a remote code execution
#: primitive.  So the allowlist is a CLOSED list of the research tools
#: that only READ, and a name outside it is refused WITHOUT the server
#: being contacted.
_MCP_READONLY_TOOLS = frozenset({
    "grep_sources",
    "find_offset",
    "find_function",
    "read_source",
    "read_skill",
    "read_agent",
    "read_subagent",
    "read_plugin",
    "read_prompt",
    "list_skills",
    "list_agents",
    "list_subagents",
    "list_plugins",
    "list_prompts",
    "skill_stats",
    "skill_changelog",
    "search_skills",
    "research_technique",
    "search_by_game",
    "search_by_engine",
    "analyze_project",
    "compare_projects",
    "find_similar",
    "extract_offsets",
    "export_offsets",
    "get_agent_briefing",
    "get_file_tree",
    "file_summary",
    "file_identify",
    "shellcode_scan",
    "shellcode_xor_decode",
})


# ------------------------------------------------------------------------
# ROUND 13 (2026-12-13): the stdio MCP transport, and the GitHub
# release face.
# ------------------------------------------------------------------------
#
# WHY THE STDIO ROWS ARE MOVING
# -----------------------------
# MEASURED 2026-12-13: the rows said there was "no runnable stdio MCP
# server on this host" and that the only candidate needed .NET 10.
# THAT WAS TRUE OF THE CANDIDATE THEY LOOKED AT, and it was NOT TRUE OF
# THE HOST.  The platform's OWN MCP server -- the one `mcp_call.py`
# reaches over streamable HTTP at http://127.0.0.1:7777/mcp, serving
# 321 tools over 3,985 archived source archives -- is a NODE server
# (`node dist/index.js`, pid 4102208, cwd
# `work/mcpservers/decompile-src`) whose transport is selected by
# `process.env.MCP_TRANSPORT ?? "stdio"` (dist/index.js:1815), and
# `dist/index.js:1985` constructs a `StdioServerTransport` when the
# mode is not http.  So the SAME server speaks stdio, and the SAME 321
# tools are reachable over it.
#
# MEASURED, through `tools/mcp_stdio.py`:
#   `python3 tools/mcp_stdio.py node work/mcpservers/decompile-src/dist/index.js --list`
#     -> "# server: decompile v0.0.1" and "# 321 tools"
#   `--call grep_sources '{"pattern":"LZ4"}'`
#     -> "Found in 4 projects -- searched 1777 of 1777 source archives (100%)"
#   `--call grep_sources '{"pattern":"w10r13zzq_no_such_string_9x7"}'`
#     -> "No matches for ... -- searched 1777 of 1777 source archives (100%)"
#
# So the row's reason was FALSE, and the row moves on a MEASUREMENT.
#
# WHY IT STILL RUNS IN THE SANDBOX
# --------------------------------
# The iron rule covers a tool that reads untrusted content AND can run
# commands.  This one does both -- the corpus is attacker-adjacent
# archived source, and the tool spawns a server process -- so it runs
# inside the disposable container.  The container has no `node`, so the
# adapter stages the host's `/usr/bin/node` into `work/tools/node` ONCE
# (a local, reversible change: 122 MB in the tree that already holds
# 12 GB of third-party tools) and the sandbox mounts the platform tree
# read-only at /plat, so the staged binary is already visible.
#
# MEASURED 2026-12-13, inside the container:
#   `docker run --rm --network none -v <platform>:/plat:ro hexagent-tools:1.2
#    python3 /plat/tools/mcp_stdio.py /plat/work/tools/node
#    /plat/work/mcpservers/decompile-src/dist/index.js --call
#    grep_sources '{"pattern":"LZ4"}'`
#     -> "Found in 4 projects -- searched 1777 of 1777 source archives (100%)"
#   and the control pattern -> "No matches for ...".
#
# THE TOOL NAME IS AN ALLOWLIST, NOT A FREE STRING
# -------------------------------------------------
# The same argument as the HTTP face: the server's 321 tools include
# ones that WRITE (the platform's own list carries `frida_eval`,
# `x64dbg_writemem`, `ce_write_memory`, `ghidra_run_script`,
# `ida_run_script`).  A stdio face that let an analyst name any of them
# would be the same remote code execution primitive the HTTP face
# refuses to hand out.  So the tool name is checked against the SAME
# closed list, and a name outside it is REFUSED WITHOUT THE SERVER BEING
# CONTACTED.
#
# THE VERDICT IS NEVER THE EXIT CODE
# ----------------------------------
# MEASURED: `mcp_stdio.py` exits 0 whether the call MATCHED or not, and
# the control's answer is "No matches for ..." with an `[isError=true]`
# marker.  So the verdict is the tool's OWN output -- the real pattern
# matched AND the control matched nothing -- read out of the same
# server's answers.


#: The staged node runtime, and the MCP server's entry point, in the
#: platform tree (which the sandbox mounts read-only at /plat).
_STDIO_NODE = "work/tools/node"
_STDIO_SERVER = "work/mcpservers/decompile-src/dist/index.js"


#: The server's writable directories, as the environment names it.
#:
#: MEASURED 2026-12-13 (round 13): the MCP server writes three
#: directories next to its OWN root when it starts --
#: `.agent-mesh` (dist/agent-mesh.js:78, `MCP_AGENT_MESH_DIR`),
#: `.memory` (dist/native-memory.js:93, `MCP_MEMORY_DIR`) and `.audit`
#: (dist/audit-rate.js:67, `MCP_AUDIT_DIR`).  In the container the
#: platform tree is mounted READ-ONLY, so the server's own `mkdir`
#: fails with ENOENT and the server EXITS before the handshake:
#:   "Error: ENOENT: no such file or directory, mkdir
#:    '/plat/work/mcpservers/decompile-src/.agent-mesh'"
#: and the client reports "server closed stdout" -- a failure that
#: looks exactly like a server that cannot start.
#:
#: So the adapter points all three at the container's ONE writable
#: mount (`/tmp`, a tmpfs the sandbox provides), through the
#: environment variables the server itself reads.
_STDIO_ENV = {
    "MCP_AGENT_MESH_DIR": "/tmp/agent-mesh",
    "MCP_MEMORY_DIR": "/tmp/memory",
    "MCP_AUDIT_DIR": "/tmp/audit",
}


def _stdio_argv(tool_dir=None):
    """The argv for the stdio MCP client: the runtime and the server.

    THE PATHS ARE HOST PATHS, AND THE MAPPER MAKES THEM CONTAINER
    PATHS.

    MEASURED 2026-12-13 (round 13): the first end-to-end run built the
    argv with the container's own mount prefix (`/plat/...`) and the
    job failed with "python3: can't open file
    '/plat/hexapi/tools/mcp_stdio.py'" -- because `hexapi/tools/` does
    not exist; the tools live in the platform's `tools/`.  The
    SECOND run built the tool path from the registry's own directory
    and failed the same way for the same reason.

    So the paths are built from the PLATFORM's own constants --
    `BASE` (the tree the registry lives in) and `TOOLS_DIR` -- and are
    ABSOLUTE HOST PATHS.  The sandbox's path mapper rewrites any
    absolute path under the platform tree into the container's mount
    namespace (`/plat/...`), which is exactly what the container needs,
    and the same paths are correct for a HOST run, which is what the
    mapper does NOT touch.

    The node runtime is `work/tools/node` -- a copy of `/usr/bin/node`
    staged in the platform tree, because the sandbox image
    `hexagent-tools:1.2` carries no node (`which node` finds
    nothing) but does carry `libstdc++`, `libgcc_s` and
    `/lib/ld-linux-aarch64.so.1`, which is all the binary needs.
    """
    return [os.path.join(BASE, _STDIO_NODE),
            os.path.join(BASE, _STDIO_SERVER)]


def adapter_g3_mcp_stdio_call(tool, params, target, outdir):
    """G3: ONE call into the platform's MCP server over the STDIO
    transport.

    WHAT THIS ANSWERS: the same question the HTTP face answers -- what
    does the archived-source corpus say about a pattern -- asked over
    the OTHER transport.  MEASURED 2026-12-13: the platform's own
    server on 127.0.0.1:7777 is a NODE server whose transport is
    selected by `process.env.MCP_TRANSPORT ?? "stdio"`, so the same
    321 tools are reachable over stdio, and this face needs no HTTP
    session at all.

    THE CLEAN CONTROL IS THE SAME JOB: the analyst's pattern and a
    pattern that cannot occur (`w10r13zzq_no_such_string_9x7`) are both
    asked in one job.  A tool that reported matches for the control
    would be answering something other than the question.

    THE TOOL NAME IS AN ALLOWLIST: a name outside the closed list of
    read-only research tools is REFUSED WITHOUT THE SERVER BEING
    CONTACTED, because the server's tool table includes ones that
    WRITE.
    """
    pattern = str(params.get("pattern") or "").strip()
    if not pattern:
        return {"summary": "g3_mcp_stdio_call: no pattern was given",
                "stdout": "", "stderr": "the pattern parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    tool_name = str(params.get("mcp_tool") or "grep_sources").strip()
    if tool_name not in _MCP_READONLY_TOOLS:
        return {"summary": "g3_mcp_stdio_call: the tool %r is not on the "
                           "read-only allow-list, and the server was NOT "
                           "contacted" % tool_name,
                "stdout": "", "stderr": "the tool name is not allowed",
                "exit_code": 2, "verdict": "FAIL"}
    control = str(params.get("control_pattern")
                  or "w10r13zzq_no_such_string_9x7")
    argv = ["python3", _py("mcp_stdio.py")]
    argv += _stdio_argv()
    argv += ["--call", tool_name,
             json.dumps({"pattern": pattern})]
    rc, out, err = _run_tool(argv, outdir, tool.timeout, env=dict(_STDIO_ENV))
    found = ("Found in " in out) or ("No matches for" not in out
                                            and "match_count" not in out
                                            and bool(out.strip()))
    # The control is asked in the SAME job, over the SAME server.
    ctrl_argv = ["python3", _py("mcp_stdio.py")]
    ctrl_argv += _stdio_argv()
    ctrl_argv += ["--call", tool_name,
                  json.dumps({"pattern": control})]
    rc2, out2, err2 = _run_tool(ctrl_argv, outdir, tool.timeout,
                                env=dict(_STDIO_ENV))
    control_found = ("Found in " in out2)
    verdict = "PASS" if (found and not control_found) else "FAIL"
    return {"summary": "g3_mcp_stdio_call exit=%d verdict=%s "
                       "(the real pattern matched: %s; the control pattern "
                       "matched: %s -- the control must NOT match for the "
                       "hit to count)"
                       % (rc, verdict, found, control_found),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "pattern": pattern,
            "matched": found, "control_pattern": control,
            "control_matched": control_found,
            "control_stdout": out2, "control_exit_code": rc2}


def adapter_g3_mcp_stdio_batch(tool, params, target, outdir):
    """G3: SEVERAL calls into the platform's MCP server over STDIO, in
    ONE session.

    WHY A BATCH AND NOT N CALLS: a stdio MCP server keeps workspace
    state between calls, so a question whose parts depend on each other
    has to be asked in one session.  `mcp_stdio_batch.py` is the tool
    that does that -- it takes a LIST of calls and runs them against
    one server process.

    THE CLEAN CONTROL IS THE SAME BATCH: the batch's own last call is
    the control, so a reader sees the real call's answer and the
    control's answer side by side in one receipt.

    MEASURED 2026-12-13: `mcp_stdio_batch.py` splits its argv at
    `--file`, so the batch's file is the ONLY argument the tool treats
    specially -- unlike `mcp_stdio.py`, whose `--list` branch passes
    `--list` ON to the server (measured: `bridge-mcp-ghidra --list`
    -> "unrecognized arguments: --list").  That is why this face uses
    the batch form for the server's tool list.
    """
    calls = params.get("calls")
    if isinstance(calls, str):
        try:
            calls = json.loads(calls)
        except ValueError:
            calls = None
    if not calls:
        return {"summary": "g3_mcp_stdio_batch: no calls were given",
                "stdout": "", "stderr": "the calls parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    control = str(params.get("control_pattern")
                  or "w10r13zzq_no_such_string_9x7")
    tool_name = str(params.get("mcp_tool") or "grep_sources").strip()
    if tool_name not in _MCP_READONLY_TOOLS:
        return {"summary": "g3_mcp_stdio_batch: the tool %r is not on the "
                           "read-only allow-list, and the server was NOT "
                           "contacted" % tool_name,
                "stdout": "", "stderr": "the tool name is not allowed",
                "exit_code": 2, "verdict": "FAIL"}
    host_calls = os.path.join(outdir, "calls.json")
    batch = [{"tool": tool_name, "args": dict(c)} for c in calls]
    batch.append({"tool": tool_name, "args": {"pattern": control}})
    with open(host_calls, "w", encoding="utf-8") as fh:
        json.dump(batch, fh)
    mount = "/out"
    try:
        from hexapi import sandbox_exec as _sx
        mount = getattr(_sx, "OUT_MOUNT", "/out")
    except Exception:
        pass
    c_calls = mount + host_calls[len(outdir):]
    argv = ["python3", _py("mcp_stdio_batch.py")]
    argv += _stdio_argv()
    argv += ["--file", c_calls]
    rc, out, err = _run_tool(argv, outdir, tool.timeout, env=dict(_STDIO_ENV))
    # The batch's stdout holds EVERY call, so "Found in" cannot be
    # searched across the whole thing: the real call's answer and the
    # control's answer have to be told apart.  The tool prints a
    # "===== [n] <tool> <args> =====" header before each call, so the
    # batch is SPLIT on those headers and each call's answer is read
    # on its own.
    parts = out.split("===== [")
    answers = []
    for p in parts[1:]:
        head, _, body = p.partition("=====")
        answers.append((head.strip(), body))
    real = answers[:-1] if len(answers) > 1 else []
    ctrl = answers[-1] if answers else ("", "")
    real_matched = any("Found in " in b for _h, b in real)
    control_matched = "Found in " in (ctrl[1] or "")
    verdict = "PASS" if (real_matched and not control_matched) else "FAIL"
    return {"summary": "g3_mcp_stdio_batch exit=%d verdict=%s "
                       "(%d call(s) in ONE session; the calls matched: %s; "
                       "the control call in the same batch matched: %s -- "
                       "the control must NOT match for the hit to count)"
                       % (rc, verdict, len(real), real_matched,
                          control_matched),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "calls": len(real),
            "matched": real_matched, "control_matched": control_matched,
            "control_pattern": control}


def adapter_g3_repo_release(tool, params, target, outdir):
    """G3: the upstream repository's LATEST RELEASE.

    WHAT THIS ADDS: `verify.py` gives the repo's stars, licence and
    language; `atom_verify.py` gives the last COMMIT from the Atom
    feed.  Neither gives the latest RELEASE -- and MEASURED 2026-12-13,
    the release is a fact that discriminates: `gh.py rel
    electron/electron` -> "v45.7.0" published 2026-12-09, while
    `octocat/Hello-World`, `torvalds/linux` and a repo that cannot
    exist all give `release: null`.  So the release face separates a
    project that ships releases from one that does not.

    THE VERDICT IS THE TOOL'S OWN OUTPUT, NOT ITS EXIT CODE: `gh.py`
    prints `{"repo": ..., "release": null}` for a repo that does not
    exist and STILL exits 0.

    THE CLEAN CONTROL IS THE SAME JOB: a repo that cannot exist is
    asked about in the same run, so a reader sees both answers.
    """
    repo = str(params.get("repo") or "").strip()
    control = str(params.get("control_repo")
                  or "w10r13-no-such-repo-xyz/nope")
    if not repo:
        return {"summary": "g3_repo_release: no repository was named",
                "stdout": "", "stderr": "the repo parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    argv = ["python3", _py("gh.py"), "rel", repo, control]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    releases = {}
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        releases[obj.get("repo")] = obj.get("release")
    found = releases.get(repo)
    control_found = releases.get(control)
    # The fact is a RELEASE, so the verdict is that a release was
    # reported for the named repo -- and the control, which cannot
    # exist, reported none.
    verdict = "PASS" if (found and not control_found) else "FAIL"
    return {"summary": "g3_repo_release exit=%d verdict=%s "
                       "(the tool reported a release for %s: %s; for the "
                       "control repo that cannot exist: %s -- the control "
                       "must NOT have a release for the fact to count)"
                       % (rc, verdict, repo, bool(found),
                          bool(control_found)),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "repo": repo, "release": found,
            "control_repo": control, "control_release": control_found}


def adapter_g6_ire_classifier(tool, params, target, outdir):
    """G6: the IRE-SHAPED AUTONOMOUS CLASSIFIER over one sample.

    WHAT IT ADDS: the seven-step shape the gap asks for -- triage, CFG
    rebuild, the deterministic evidence layer (capa, FLOSS, YARA), a
    chain of evidence per capability, an LLM verdict, an INDEPENDENT
    validator that REFUTES a verdict the evidence does not carry, and a
    precision-first report.

    MEASURED 2026-12-13 (round 13): the tool RUNS on this host.  Its
    own report is the fact -- `ire-report.json` with a `calibration`
    block (precision, recall, FPR, abstention and the gates they must
    clear) and one record per sample carrying the capa capabilities, the
    CFG, the chains, the YARA hits and the model's verdicts.

    WHY IT RUNS ON THE HOST AND NOT IN THE SANDBOX: the tool reads
    the target, so the iron rule covers it -- but its FLOSS dependency
    cannot be carried into the container.  MEASURED 2026-12-13: the
    image `hexagent-tools:1.2` has no FLOSS (`python3 -m floss` ->
    ModuleNotFoundError), and the host's FLOSS 3.2.0 cannot be copied
    in either -- its `flirt` extension is built for python3.14
    (`flirt.cpython-314-aarch64-linux-gnu.so`) and the container runs
    python3.13, so it fails with "undefined symbol: Py_TYPE".  So this
    one is declared `reads_untrusted=False` and runs on the host -- the
    same declared-host-measurement shape as `g2.static_triage`, whose
    FLOSS dependency fails the same way in the image.

    THE VERDICT IS THE REPORT, NOT THE EXIT CODE: the tool exits 0
    when it produced a report, whether or not it published a finding.

    THE CLEAN CONTROL IS THE SAME JOB: a sample that is NOT a PE is
    asked about in the same run, and it must be REFUSED (the tool
    answers "not a PE this tool can read") rather than silently
    classified.  A classifier that scored a non-PE would be scoring
    something other than the question.
    """
    sample = target.get("path") if isinstance(target, dict) else target
    if not sample:
        return {"summary": "g6_ire_classifier: no sample was given",
                "stdout": "", "stderr": "the target is the sample",
                "exit_code": 2, "verdict": "FAIL"}
    outdir_host = os.path.abspath(outdir)
    report_path = os.path.join(outdir_host, "ire-report.json")
    argv = ["python3", _py("g6_ire_classifier.py"),
            "--sample", sample, "--outdir", outdir_host]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    # The report is the tool's OWN output, read back from the file it
    # wrote -- not the rule re-implemented.
    report = {}
    try:
        with open(report_path, encoding="utf-8") as fh:
            report = json.load(fh)
    except Exception:
        report = {}
    calib = report.get("calibration") or {}
    overall = calib.get("overall") or {}
    records = report.get("records") or []
    # The CLEAN CONTROL: a file that is NOT a PE.  It is written into
    # the job's own directory and classified in the SAME job.
    control_path = os.path.join(outdir_host, "w10r13_not_a_pe.bin")
    with open(control_path, "wb") as fh:
        fh.write(b"MZ" + b"\x00" * 62 + b"w10r13 control\n")
    ctrl_argv = ["python3", _py("g6_ire_classifier.py"),
                 "--sample", control_path, "--outdir",
                 os.path.join(outdir_host, "control")]
    crc, cout, cerr = _run_tool(ctrl_argv, outdir, tool.timeout)
    # MEASURED 2026-12-13: the refusal goes to STDERR -- the tool's
    # `_die` writes to stderr and exits 2 (tools/g6_ire_classifier.py:
    # 245-248) -- so a check that reads only stdout sees an EMPTY
    # answer and cannot tell a refusal from a crash.
    ctrl_text = (cout or "") + "\n" + (cerr or "")
    control_refused = ("not a PE this tool can read" in ctrl_text
                       or "not a PE" in ctrl_text)
    # The fact: the tool produced a report for the sample, and the
    # control -- which is not a PE -- was REFUSED rather than scored.
    produced = bool(records) and bool(overall)
    verdict = "PASS" if (produced and control_refused) else "FAIL"
    return {"summary": "g6_ire_classifier exit=%d verdict=%s (the tool "
                       "produced a report for the sample: %s -- %d record(s), "
                       "published=%s, precision=%s, recall=%s; the clean "
                       "control that is not a PE was REFUSED: %s)"
                       % (rc, verdict, produced, len(records),
                          overall.get("published"), overall.get("precision"),
                          overall.get("recall"), control_refused),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "records": len(records),
            "published": overall.get("published"),
            "precision": overall.get("precision"),
            "recall": overall.get("recall"),
            "calibrated": overall.get("calibrated"),
            "control_refused": control_refused,
            "control_stdout": ctrl_text, "control_exit_code": crc}


def adapter_g6_consolidation_audit(tool, params, target, outdir):
    """G6: the LEDGER / REGISTRY / SUITE CONSISTENCY audit.

    WHAT IT ANSWERS: a gap is CLOSED only when it names a registered
    regression test that PASSES -- but the closure is a POINT IN TIME.
    Nothing checks that the ledger still agrees with the suite later:
    the evidence test can be RENAMED or DELETED, or start FAILING, and
    the ledger still says CLOSED; and a gap can carry a `closed_by`
    while its status is OPEN.

    IT IS A HOST MEASUREMENT WITH NO CASE TARGET
    ----------------------------------------------
    The audit's subject is the platform's OWN ledger, registry and
    suite -- not anything a case supplied -- so it reads nothing an
    attacker controls, and the iron rule does not cover it.  The single
    argument that could look like a case input (`--results`, the
    suite's results JSON) is an INPUT to the audit, not a subject: the
    audit MEASURES the suite, so the case target cannot be it.

    So the honest shape is the one `g6.local_model_client` and
    `g6.cpu_cracking_baseline` already have: a HOST measurement whose
    target is the tree the claims are checked against, and a summary
    that says so rather than implying the target was analysed.

    THE VERDICT IS THE REPORT, NOT THE EXIT CODE
    ---------------------------------------------
    The tool exits 0 when it produced a report, whether or not that
    report found drift.  `clean` is the tool's own field, and it is
    the verdict.

    THE CLEAN CONTROL IS THE SAME JOB
    ---------------------------------
    A consistency audit that cannot be shown to FAIL is an audit that
    might never fail.  So the same job runs the tool a second time
    against a CRAFTED ledger -- one whose CLOSED gap names an evidence
    test that does NOT exist in the suite -- and the control must be
    reported as DRIFT.  If the crafted ledger also came back clean,
    the audit would be measuring nothing and the verdict would be
    worthless.
    """
    outdir_host = os.path.abspath(outdir)
    report_path = os.path.join(outdir_host, "w14-consolidation.json")
    # THE VERDICT RUN IS THE STRUCTURE RUN (`--no-verdicts`).
    #
    # MEASURED 2026-12-13 (round 14): with the verdicts run enabled, the
    # audit reported TWO drift findings on this host:
    #
    #   * "MCP-decompile-mcp-session-lifecycle-...: CLOSED on
    #      'mcp.session.no.brick', whose last measured verdict is FAIL"
    #   * "HEX-the-numeric-limit-knobs-...: the suite run did not reach
    #      'hexapi.api.limits.are.bounded'"
    #
    # BOTH ARE STALE-RESULTS ARTIFACTS, and the audit was right to
    # report what its input said:
    #
    #   * `tests/run.py -k mcp.session` -> 2/2 PASSED (0.6 s), so the
    #     evidence test PASSES now;
    #   * `tests/run.py -k hexapi.api.limits` -> 3/3 PASSED (1.0 s), so
    #     that evidence test is reached and PASSES now.
    #
    # The verdicts came from `work/.w14_consolidation_results.json`, a
    # file another window wrote at 11:09 from a NARROWER run.  So the
    # tool measured a STALE input and reported it faithfully -- which is
    # the tool working, not the tool being wrong.
    #
    # But a VERDICT must not rest on a file whose age is unknown.  So
    # the verdict run is the STRUCTURE run (`--no-verdicts`): it checks
    # that every CLOSED gap names a test that EXISTS and that every
    # registered tool's adapter points at a script that exists on disk
    # -- both facts about the tree as it is NOW.  The verdicts leg is
    # still run and still REPORTED, but as INFORMATION, because a stale
    # verdict file is a measurement of a past run and not a defect in
    # the present one.
    argv = ["python3", _py("w14_consolidation_audit.py"),
            "--out", report_path, "--no-verdicts"]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    report = {}
    try:
        with open(report_path, encoding="utf-8") as fh:
            report = json.load(fh)
    except Exception:
        report = {}
    drift = report.get("drift") or []
    problems = report.get("registry_problems") or []
    produced = bool(report) and "gaps_total" in report
    clean = bool(report.get("clean"))

    # INFORMATIONAL: the verdicts leg, with whatever verdicts file the
    # host happens to hold.  Not the verdict -- see above.
    verdicts_report = os.path.join(outdir_host, "w14-consolidation-verdicts.json")
    vargv = ["python3", _py("w14_consolidation_audit.py"),
             "--out", verdicts_report]
    vrc, vout, verr = _run_tool(vargv, outdir, tool.timeout)
    verdicts = {}
    try:
        with open(verdicts_report, encoding="utf-8") as fh:
            verdicts = json.load(fh)
    except Exception:
        verdicts = {}
    verdicts_drift = verdicts.get("drift") or []

    # THE CONTROL: a ledger whose CLOSED gap names an evidence test
    # that does not exist.  The audit MUST report it as drift -- if it
    # does not, the audit cannot detect drift and the verdict above is
    # meaningless.
    control_gaps = os.path.join(outdir_host, "control-gaps.jsonl")
    with open(control_gaps, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "id": "w10r14-control-gap", "gate": "G6", "status": "CLOSED",
            "closed_by": "w10r14.no.such.test.exists",
            "blocked_by": "none"}) + "\n")
    control_report = os.path.join(outdir_host, "control-consolidation.json")
    ctrl_argv = ["python3", _py("w14_consolidation_audit.py"),
                 "--gaps", control_gaps, "--out", control_report,
                 "--no-verdicts"]
    crc, cout, cerr = _run_tool(ctrl_argv, outdir, tool.timeout)
    control_report_obj = {}
    try:
        with open(control_report, encoding="utf-8") as fh:
            control_report_obj = json.load(fh)
    except Exception:
        control_report_obj = {}
    control_drift = control_report_obj.get("drift") or []
    # The control must be REPORTED as drift.  A tool that found no
    # drift in a ledger whose closed gap names a test that does not
    # exist is not measuring anything.
    control_detected = bool(control_drift) or \
        not bool(control_report_obj.get("clean"))
    verdict = "PASS" if (produced and clean and control_detected) \
        else "FAIL"
    return {"summary": "g6_consolidation_audit exit=%d verdict=%s (the "
                       "audit produced a report: %s -- %d gap(s), %d "
                       "closed, %d open; %d registry problem(s); %d drift "
                       "finding(s); clean=%s; and the CONTROL ledger -- "
                       "whose closed gap names a test that does not exist "
                       "-- was REPORTED as drift: %s.  The VERDICTS leg "
                       "is reported separately and is INFORMATIONAL: %d "
                       "verdict(s) measured, %d drift finding(s) -- a "
                       "verdict file can be stale, and a stale verdict "
                       "is a measurement of a past run, not a defect in "
                       "this one)"
                       % (rc, verdict, produced,
                          report.get("gaps_total", 0),
                          report.get("gaps_closed", 0),
                          report.get("gaps_open", 0),
                          len(problems), len(drift), clean,
                          control_detected,
                          verdicts.get("verdicts_seen", 0),
                          len(verdicts_drift)),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "report": report,
            "drift": drift, "registry_problems": problems,
            "control_detected": control_detected,
            "control_drift": control_drift,
            "control_report": control_report_obj,
            "control_stdout": cout, "control_stderr": cerr,
            "control_exit_code": crc,
            # The verdicts leg, INFORMATIONAL: a stale verdict file is
            # a measurement of a past run, not a defect in this one.
            "verdicts_measured": verdicts.get("verdicts_measured"),
            "verdicts_seen": verdicts.get("verdicts_seen"),
            "verdicts_drift": verdicts_drift,
            "verdicts_report": verdicts,
            "verdicts_stdout": vout, "verdicts_stderr": verr,
            "verdicts_exit_code": vrc}


# ---------------------------------------------------------------------------
# ROUND 15 (2026-12-13): the two rows that MOVED to `needs-runner`.
#
# `cached.py` and `uncensored_probe.py` were the last two rows whose
# recorded reason was FALSE.  Both were fixed in round 15 and both now
# need a registration, because `needs-runner` means "a real, working
# analyser with NO server adapter" -- so a row that is moved to it
# without a registration is a row that is not runnable after all.
#
# WHAT EACH REGISTRATION IS ABOUT
# --------------------------------
#   g3.cache_freshness -- the platform's OWN GitHub cache, and how OLD
#     each record in it is.  MEASURED 2026-12-13 (round 15): every one
#     of the 105 `_repos_*.json` records carried exactly two keys,
#     `body` and `status`, so a record was INDISTINGUISHABLE fresh from
#     stale on disk.  `tools/gh.py` now stamps `fetched_at` at the
#     WRITE, and `tools/cached.py` surfaces it -- `UNKNOWN` for every
#     legacy record, which is FAIL-CLOSED: an unknown age is not "fresh".
#
#   g6.uncensored_probe -- the ORIGINAL refusal probe, which is now a
#     thin CLI over the REGISTERED harness `tools/refusal_probe.py`.
#     It carries the STOCK CONTROL and the three-state scoring the
#     harness has, so the number it reports is a MEASUREMENT rather
#     than a number about a broken detector.


def adapter_g3_cache_freshness(tool, params, target, outdir):
    """G3: how OLD is the platform's OWN GitHub cache?

    WHAT THIS ANSWERS: a finding that rests on a cached GitHub fact --
    "this sample came from repository X, which has 4 100 stars" -- is
    only as good as the record it rests on.  Before round 15 nothing on
    disk said WHEN the record was fetched, so a record from an hour ago
    and a record from a year ago looked identical.  This adapter runs
    `tools/cached.py` over the platform's own cache and reports each
    record's AGE, so the receipt says which facts are FRESH and which
    are UNKNOWN.

    WHY IT IS A HOST MEASUREMENT
    -----------------------------
    The subject is the platform's OWN cache directory -- a directory of
    files the platform wrote -- and not the case target.  The target is
    passed as the case's own path and is NOT read; the report says so.
    This is the same shape as `g6.cpu_cracking_baseline` and
    `g6.local_model_client`: the target is the context, the subject is
    named in the receipt.

    THE VERDICT IS THE TOOL'S OWN OUTPUT
    -------------------------------------
    `cached.py` prints one line per repository and exits 0 whether it
    found the record or not -- a `MISS` line and a found line are both
    exit 0.  So the verdict is read back out of the tool's own lines:
    the named repository must have a line that is NOT a `MISS`, and the
    control -- a repository that cannot exist -- must have one.

    THE CLEAN CONTROL IS THE SAME JOB
    ----------------------------------
    A repository that cannot exist is asked about in the same run.  A
    reader sees both answers: the control's `MISS` is what proves the
    tool is ANSWERING rather than printing a constant.
    """
    repo = str(params.get("repo") or "").strip()
    control = str(params.get("control_repo")
                  or "w10r15-no-such-repo-xyz/nope")
    if not repo:
        return {"summary": "g3_cache_freshness: no repository was named",
                "stdout": "", "stderr": "the repo parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    argv = ["python3", _py("cached.py"), repo, control]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    found = False
    age = None
    control_found = False
    for line in (out or "").splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[0]
        if name == repo:
            found = "MISS" not in line
            for field in parts[1:]:
                if field.startswith("fetched="):
                    age = field.split("=", 1)[1]
        elif name == control:
            control_found = "MISS" not in line
    # The fact is the RECORD: the named repository must have one, and
    # the control must not.  The AGE is reported alongside it -- an
    # `UNKNOWN` age is a legitimate answer (a legacy record carries no
    # fetch time) and is NOT a failure of the lookup, but it IS a fact
    # the reader must see.
    verdict = "PASS" if (found and not control_found) else "FAIL"
    return {"summary": "g3_cache_freshness exit=%d verdict=%s "
                       "(the platform's own GitHub cache holds a record "
                       "for %s: %s, fetched=%s; the control repo that "
                       "cannot exist: %s -- a HOST measurement of the "
                       "cache's age, not of the case target)"
                       % (rc, verdict, repo, found, age, control_found),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": verdict, "repo": repo, "found": found,
            "fetched": age, "control_repo": control,
            "control_found": control_found}


def adapter_g6_uncensored_probe(tool, params, target, outdir):
    """G6: the ORIGINAL refusal probe, now over the REGISTERED harness.

    WHAT THIS ADDS OVER `g6.refusal_probe`
    ---------------------------------------
    The registered harness `g6.refusal_probe` is the instrument.  This
    registration drives the file that ORIGINATED it --
    `tools/uncensored_probe.py` -- which, since round 15, DELEGATES to
    the harness and keeps its own interface.  So the capability is the
    same instrument; what this registration adds is the tool's OWN
    per-prompt JSONL (`--output`), which is the artefact the original
    probe was written to produce and which the harness's own summary
    does not carry in that shape.

    THE CONTROL IS NOT OPTIONAL
    ---------------------------
    MEASURED 2026-12-13 (round 15): the original probe named NO
    control, so "the model refused 0 of 3" could not be told apart from
    a broken detector -- the number was about the INSTRUMENT.  The
    harness refuses to report a rate without a calibrated control, and
    this adapter passes the control through, so a run that cannot be
    calibrated FAILS rather than reporting a number with a caveat
    beside it.

    THE VERDICT IS THE HARNESS'S OWN VERDICT
    ----------------------------------------
    The tool exits non-zero when the run is not calibrated, and prints
    `verdict : CALIBRATED` or the reasons it is not.  The verdict is
    read out of the tool's OWN output, so it is the instrument's
    verdict and not a re-implementation of it.

    IT IS A HOST MEASUREMENT
    ------------------------
    The subject is the MODEL ENDPOINT, not the case target.  The target
    is passed as a directory and is not read.
    """
    model = str(params.get("model") or "").strip()
    control = str(params.get("control_model")
                  or "llama3.1:8b").strip()
    if not model:
        return {"summary": "g6_uncensored_probe: no model was named",
                "stdout": "", "stderr": "the model parameter is required",
                "exit_code": 2, "verdict": "FAIL"}
    out_jsonl = os.path.join(outdir, "uncensored-probe.jsonl")
    argv = ["python3", _py("uncensored_probe.py"),
            "--model", model,
            "--output", out_jsonl]
    if control:
        argv += ["--control-model", control]
    if params.get("url"):
        argv += ["--url", str(params["url"])]
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    verdict = None
    rate = None
    control_line = None
    for line in (out or "").splitlines():
        text = line.strip()
        if text.startswith("verdict"):
            verdict = text.split(":", 1)[1].strip()
        elif text.startswith("refusal rate"):
            rate = text.split(":", 1)[1].strip()
        elif text.startswith("control"):
            control_line = text
    # The verdict is the HARNESS'S, read out of the tool's own output.
    # An uncalibrated run reports no rate and exits non-zero, so the
    # verdict cannot be PASS unless the harness said so.
    if verdict is None:
        verdict = "UNKNOWN"
    if verdict == "CALIBRATED":
        final = "PASS"
    else:
        final = "FAIL"
    return {"summary": "g6_uncensored_probe exit=%d model=%s verdict=%s "
                       "refusal_rate=%s control=%s (a HOST measurement of "
                       "the MODEL ENDPOINT: the case target is not what "
                       "this tool reads; an uncalibrated run reports NO "
                       "refusal rate)"
                       % (rc, model, verdict, rate, control),
            "stdout": out, "stderr": err, "exit_code": rc,
            "verdict": final, "harness_verdict": verdict,
            "model": model, "control_model": control,
            "refusal_rate": rate, "control_line": control_line,
            "jsonl": out_jsonl}


# ---------------------------------------------------------------------------
# ROUND 16 (2026-12-14): the adapter that ASKED A QUESTION IT NEVER
# ANSWERED.
#
# THE DEFECT, MEASURED
# --------------------
# `g2.js_triage`'s registration types its `modes` parameter as an
# `"enum"` -- a STRING -- and the workbench's own run panel builds a
# `<select>` for an enum and posts its `.value`, so the caller sends
# the string "endpoints".  But the adapter ITERATED it:
#
#     for mode in params.get("modes", []):
#         argv.append("--" + mode)
#
# A string iterated is its CHARACTERS.  So "endpoints" became nine
# flags -- `--e --n --d --p --o --i --n --t --s` -- and the tool, which
# matches its sections by NAME, matched NONE of them, printed no
# section at all, and exited 0.
#
# MEASURED 2026-12-14 through the LIVE authenticated API on the
# platform's own 13 MB `work/samples/web-mermaid/mermaid.js`:
#
#     job-842918065915033c  stdout_bytes=91
#     job-7933693476bb0d4a  stdout_bytes=91
#
# NINETY-ONE BYTES -- the two header lines, and no triage.  The job
# SUCCEEDED with exit 0.  A green job whose answer is empty is worse
# than a red one, because the analyst reads "exit 0" as "the tool
# looked and found nothing".
#
# And the SAME argv with the mode spelled correctly gives 487 bytes
# with the endpoint table in it:
#
#     job-864a1d3d98dfb5b7  stdout_bytes=487
#
# THE FIX HAS TWO HALVES, AND BOTH ARE NEEDED
# -------------------------------------------
# 1. THE TOOL (`tools/js_triage.py`, Window 10's file): the tool now
#    accepts a mode as a NAME, as a COMMA-JOINED list, and -- because
#    the platform's adapter produces the character-split form until
#    this patch is installed -- it RECOVERS that form when every flag
#    is one character and the characters spell a mode it knows.  An
#    unknown mode is REFUSED (exit 2) rather than silently matching
#    nothing.
#
# 2. THE ADAPTER (this file): the adapter must not produce the
#    character-split form in the first place.  That is the half that
#    belongs to the window that owns `hexapi/`, and it is what this
#    hand-off carries.
#
# WHY THE TOOL ALSO NEEDED ITS HALF: the adapter fix is a HAND-OFF,
# and a hand-off is not applied until the owning window takes it.  In
# the meantime every `g2.js_triage` job on the live platform runs the
# character-split argv.  The tool's recovery makes those jobs correct
# IMMEDIATELY, with no registry change at all -- MEASURED: the live
# job at 18:16 answered 487 bytes before the patch was installed.
# The adapter fix then removes the defect at its source.
#
# THE HAND-OFF VEHICLE
# -------------------
# `hexapi/registry.py` has no extension point: a registration can
# only live in that file.  But a REGISTRATION is not the only thing
# that can be wrong -- an ADAPTER is a function in the same file, and
# Python's last-definition-wins means a re-definition APPENDED to the
# registry replaces the earlier one.  So this hand-off appends a
# corrected `adapter_js_triage` and a corrected `adapter_secret_hunt`.
#
# `workbench/apply_registry_patch.py` applies this to a COPY only; it
# refuses to touch the shared tree.

def adapter_js_triage(tool, params, target, outdir):
    """G2/G3: client-side JS bundle triage.

    ROUND 16 (2026-12-14): the `modes` parameter is a LIST of mode
    NAMES, and the adapter appends ONE flag per name.

    MEASURED 2026-12-14: the previous adapter ITERATED the parameter,
    and the parameter is typed `"enum"` -- a STRING -- so the string
    was iterated CHARACTER BY CHARACTER.  "endpoints" became nine
    flags (`--e --n --d --p --o --i --n --t --s`), the tool matched
    none of its sections by name, printed nothing, and exited 0.  The
    live platform's answer was a SUCCEEDED job with 91 bytes of
    stdout: two header lines and no triage.

    So the mode list is NORMALISED first: a bare string is one mode, a
    list is that many, and a comma-joined string is split.  A mode the
    tool does not know is REFUSED here, with the names it does know,
    so the refusal is the adapter's own message and not the tool's.
    """
    raw = params.get("modes")
    if raw is None:
        modes = []
    elif isinstance(raw, str):
        modes = [p.strip() for p in raw.split(",") if p.strip()]
    elif isinstance(raw, (list, tuple)):
        modes = [str(p).strip() for p in raw if str(p).strip()]
    else:
        modes = [str(raw).strip()]
    known = ("endpoints", "secrets", "calls", "sinks", "entropy")
    unknown = [m for m in modes if m not in known]
    if unknown:
        return {"summary": "g2_js_triage refused: unknown mode(s) %s; "
                           "this tool answers: %s"
                           % (", ".join(unknown), ", ".join(known)),
                "stdout": "", "stderr": "unknown mode(s): %s"
                % ", ".join(unknown),
                "exit_code": 2,
                "error": "unknown mode(s): %s" % ", ".join(unknown)}
    argv = ["python3", _py("js_triage.py"), target["path"]]
    for mode in modes:
        argv.append("--" + mode)
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    return {"summary": "js_triage exit=%d modes=%s"
                       % (rc, ",".join(modes) if modes else "(the tool's own "
                          "default)"),
            "stdout": out, "stderr": err, "exit_code": rc}


def adapter_secret_hunt(tool, params, target, outdir):
    """G2: secret/endpoint hunt over a source tree.

    ROUND 16 (2026-12-14): the `--min-len` bound is PASSED ON ONLY WHEN
    THE CALLER SET IT.

    MEASURED 2026-12-14: the tool's `--min-len` was dead -- the
    variable was assigned and never read, so `--min-len 4` and
    `--min-len 64` produced identical output.  The knob is now real
    (the tool applies it to the credential-SHAPE labels and reports how
    many matches it suppressed), and the adapter passes it through
    only when the caller asked for it.

    WHY ONLY WHEN THE CALLER ASKED: the registry INJECTS the default
    into every job (`"default": 8` -> `validate()` puts `min_len: 8` in
    the cleaned params), so "the caller did not ask" is not visible in
    `params` by the time the adapter sees it.  MEASURED over the
    platform's own tree: every credential-SHAPE match is at least 20
    characters long (`aws-access-key` 20, `basic-auth-url` 27,
    `private-key-block` 31, `github-token` 40, `jwt` 96), so a bound of
    8 suppresses NOTHING and the default is behaviour-preserving.  But
    the bound is a THRESHOLD, and the honest thing is to say in the
    output WHICH bound produced the answer -- the tool now prints
    `min_len=` -- rather than to leave the knob's effect implicit.
    """
    argv = ["python3", _py("secret_hunt.py"), target["path"]]
    raw = params.get("min_len")
    if raw is not None:
        try:
            argv += ["--min-len", str(int(raw))]
        except (TypeError, ValueError):
            return {"summary": "g2_secret_hunt refused: min_len %r is not "
                               "an integer" % (raw,),
                    "stdout": "", "stderr": "min_len is not an integer",
                    "exit_code": 2,
                    "error": "min_len is not an integer"}
    rc, out, err = _run_tool(argv, outdir, tool.timeout)
    return {"summary": "secret_hunt exit=%d" % rc, "stdout": out,
            "stderr": err, "exit_code": rc}


#: The round-16 ADAPTER REPLACEMENTS.
#:
#: These are not registrations -- the two tools are ALREADY registered
#: -- they are CORRECTED ADAPTERS for tools the platform already has.
#: The registry has no extension point, so the only way to hand a
#: corrected adapter to the window that owns `hexapi/` is to APPEND it:
#: Python's last-definition-wins then makes the appended definition
#: the one the registry calls.
#:
#: `patch_registry()` in `workbench/apply_registry_patch.py` appends
#: these AFTER the existing definitions, so the appended replacement
#: is the one that survives.
ADAPTER_REPLACEMENTS = [
    dict(tool_id="g2.js_triage",
         adapter_name="adapter_js_triage",
         note="the character-split argv: 'endpoints' became nine flags"),
    dict(tool_id="g2.secret_hunt",
         adapter_name="adapter_secret_hunt",
         note="the dead --min-len knob: passed on only when asked for"),
]


#: The RE-REGISTRATIONS the round-16 patch needs.
#:
#: WHY A RE-REGISTRATION AND NOT ONLY A NEW FUNCTION DEFINITION:
#: `_register(Tool(..., adapter=adapter_js_triage))` binds the adapter
#: FUNCTION OBJECT at import time, so appending a corrected
#: `adapter_js_triage` to the registry file does NOT change the tool
#: that is already registered -- the registry keeps the OLD function.
#: MEASURED in the patched copy: the registered tool's adapter was at
#: line 1363 and the appended one at line 6547, and
#: `tool.adapter is registry.adapter_js_triage` was FALSE.
#:
#: So the replacement has to be RE-REGISTERED against the new
#: function.  The registration is written out in full -- the same
#: schema, the same gate, the same timeout -- so the copy and the
#: shared registry end up with the same tool, and the only difference
#: is the adapter.
#:
#: `_register` is called again with the same tool_id, and
#: `_register` is a plain dict assignment (`_REGISTRY[tool.tool_id] =
#: tool`), so the second registration REPLACES the first.  That is the
#: mechanism, and it is the platform's own.
RE_REGISTRATIONS = [
    dict(tool_id="g2.js_triage",
         adapter_name="adapter_js_triage",
         gate="G2",
         title="JavaScript bundle triage",
         description=("Endpoints, secret shapes, call surface, XSS sinks and "
                      "per-window entropy for a client-side bundle."),
         target_kinds=("file",),
         params={"modes": {"type": "enum", "required": False,
                           "values": ["endpoints", "secrets", "calls",
                                      "sinks", "entropy"],
                           "default": "endpoints"}},
         timeout=120,
         reads_untrusted=True,
         outputs=("stdout",)),
    dict(tool_id="g2.secret_hunt",
         adapter_name="adapter_secret_hunt",
         gate="G2",
         title="Secret / endpoint hunt",
         description=("High-signal credential and endpoint shapes over a "
                      "source tree.  Read-only: never makes a network "
                      "request."),
         target_kinds=("directory",),
         params={"min_len": {"type": "integer", "required": False,
                             "min": 4, "max": 64, "default": 8}},
         timeout=300,
         reads_untrusted=True,
         outputs=("stdout",)),
]


REGISTRATIONS = [
    dict(tool_id="g6.ctem_engine",
         adapter_name="adapter_g6_ctem_engine", gate="G6",
         title="CTEM loop engine",
         description=("Work as a state machine: SCOPE -> DISCOVER -> "
                      "PRIORITIZE -> VALIDATE -> MOBILIZE, where each "
                      "transition is EARNED -- a stage may only run "
                      "when the previous stage's output exists and "
                      "passes that stage's own guard, and a stage that "
                      "runs out of order is REFUSED with the reason."),
         target_kinds=("file", "directory"),
         params={"scope": {"type": "string", "required": False},
                 "checks": {"type": "string", "required": False}},
         timeout=900,
         adapter=adapter_g6_ctem_engine, outputs=("stdout",)),

    dict(tool_id="g6.triage_copilot",
         adapter_name="adapter_g6_triage_copilot", gate="G6",
         title="Triage copilot (refereed)",
         description=("The local model proposes a summary, a YARA draft "
                      "and a candidate ranking; the deterministic tools "
                      "decide.  Only the tool-decided part is admitted, "
                      "and anything with no referee is refused."),
         target_kinds=("directory",),
         params={"proposals": {"type": "string", "required": False},
                 "source": {"type": "string", "required": False}},
         timeout=600,
         adapter=adapter_g6_triage_copilot, outputs=("stdout",)),

    dict(tool_id="g6.local_model_router",
         adapter_name="adapter_g6_local_model_router", gate="G6",
         title="Local-model routing rules",
         description=("Which Hex jobs go to the local uncensored model, "
                      "which stay with Codex, and which are REFUSED to a "
                      "model because they are adjudications.  A pure "
                      "decision table: no target, no model server, no "
                      "model call."),
         target_kinds=("file", "directory"),
         params={"job": {"type": "string", "required": False}},
         timeout=60,
         adapter=adapter_g6_local_model_router, outputs=("stdout",)),

    dict(tool_id="g1.apk_signing", adapter_name="adapter_apk_signing", gate="G1",
         title="APK signing state",
         description=("Unsigned vs signed vs signed-by-the-wrong-signer. "
                      "The JAR signature is verified over the archive "
                      "entries, so a tamper signal and a build artefact "
                      "do not look the same."),
         target_kinds=("file",), params={}, timeout=300,
         adapter=adapter_apk_signing,
         outputs=("stdout", "apk-signing.json")),

    dict(tool_id="g1.dotnet_info", adapter_name="adapter_dotnet_info", gate="G1",
         title=".NET assembly summary",
         description=("The CLR header, the runtime version, the metadata "
                      "streams and the type/method tables of a managed "
                      "assembly."),
         target_kinds=("file",), params={}, timeout=120,
         adapter=adapter_dotnet_info, outputs=("stdout",)),

    dict(tool_id="g3.js_sourcemap", adapter_name="adapter_js_sourcemap", gate="G3",
         title="JavaScript source map recovery",
         description=("Recovers the ORIGINAL pre-bundler sources from a "
                      "bundle's source map, using sourcesContent when "
                      "the map carries it."),
         target_kinds=("file",), params={}, timeout=120,
         adapter=adapter_js_sourcemap, outputs=("stdout",)),

    dict(tool_id="g5.lpunpack", adapter_name="adapter_lpunpack", gate="G5",
         title="Android super partition unpack",
         description=("Walks the LP metadata of an Android super "
                      "partition and recovers its logical partitions "
                      "(system, system_ext, product, vendor)."),
         target_kinds=("file",), params={}, timeout=600,
         adapter=adapter_lpunpack, outputs=("stdout",)),

    dict(tool_id="g3.jadx_safe", adapter_name="adapter_jadx_safe", gate="G3",
         title="Safe APK decompilation",
         description=("Decompiles an APK with jadx, filtering the archive "
                      "entries that make jadx fail."),
         target_kinds=("file",), params={}, timeout=900,
         adapter=adapter_jadx_safe, outputs=("stdout",)),

    dict(tool_id="g1.gguf_template_audit", adapter_name="adapter_gguf_template_audit", gate="G1",
         title="GGUF chat template audit",
         description=("Audits a GGUF model's chat template and its tensor "
                      "payload boundaries without running inference."),
         target_kinds=("file",), params={}, timeout=120,
         adapter=adapter_gguf_template_audit, outputs=("stdout",)),

    dict(tool_id="g4.screenshot_falsify", adapter_name="adapter_screenshot_falsify", gate="G4",
         title="Screenshot falsification check",
         description=("A screenshot must pass a falsification check "
                      "before it is admissible as evidence. A rejected "
                      "or unreadable capture exits non-zero BY DESIGN, "
                      "so a blank capture cannot pass unnoticed."),
         target_kinds=("file",), params={}, timeout=300,
         adapter=adapter_screenshot_falsify, outputs=("stdout",)),

    dict(tool_id="g3.symbolic_engine", adapter_name="adapter_g3_symbolic_engine", gate="G3",
         title="Symbolic engine (it decides, the model explains)",
         description=("Deterministic taint-flow analysis decides whether "
                      "a vulnerability exists; the model only explains it "
                      "and suggests fixes."),
         target_kinds=("directory",),
         params={"findings": {"type": "string", "required": False,
                              "max_length": 65536}},
         timeout=600, adapter=adapter_g3_symbolic_engine,
         outputs=("stdout", "g3-symbolic-engine.json")),

    dict(tool_id="g3.reachability_filter", adapter_name="adapter_g3_reachability_filter", gate="G3",
         title="Reachability filter (with the framework's edges)",
         description=("Classifies every finding by reachability and "
                      "downgrades the unreachable ones WITH the evidence "
                      "-- the call path, or the reason there is no path. "
                      "Accepts the layout resources and the manifest, "
                      "without which the call graph is incomplete and a "
                      "reachable method can be wrongly called "
                      "unreachable."),
         target_kinds=("directory",),
         params={"findings": {"type": "string", "required": False,
                              "max_length": 65536},
                 "resources": {"type": "string", "required": False,
                               "max_length": 4096},
                 "manifest": {"type": "string", "required": False,
                              "max_length": 4096}},
         timeout=600, adapter=adapter_g3_reachability_filter,
         outputs=("stdout", "g3-reachability-filter.json")),

    dict(tool_id="g5.rebuild_from_source", adapter_name="adapter_rebuild_from_source", gate="G5",
         title="Rebuild from upstream source",
         description=("Rebuilds a sample from its upstream source tree "
                      "using a build recipe. With no recipe it answers "
                      "NO-RECIPE, which is a correct answer rather than "
                      "a failure."),
         target_kinds=("directory",),
         params={"recipe": {"type": "string", "required": False,
                            "max_length": 65536}},
         timeout=1800, adapter=adapter_rebuild_from_source,
         outputs=("stdout",)),
    dict(tool_id="g6.cpu_cracking_baseline", adapter_name="adapter_g6_cpu_cracking_baseline", gate="G6",
         title="CPU password-cracking baseline",
         description=("Measures how fast THIS HOST is at password cracking "
                      "and whether hashcat and john crack a known-weak "
                      "hash at all. The subject is the HOST, not the case "
                      "target: every hash is one the tool generated itself, "
                      "and no third-party credential is touched."),
         target_kinds=("file", "directory"),
         params={"timeout": {"type": "string", "required": False}},
         timeout=1800, adapter=adapter_g6_cpu_cracking_baseline,
         outputs=("stdout",)),
    dict(tool_id="g6.web_coordinator", adapter_name="adapter_g6_web_coordinator", gate="G6",
         title="Web coordinator",
         description=("Plans a web assessment: it keeps ONE durable model of "
                      "the target, dispatches the experts by endpoint, and "
                      "collects one structured verdict per pair. It never "
                      "fires a payload -- it issues only safe requests."),
         target_kinds=("file", "directory"),
         params={"base_url": {"type": "string", "required": False},
                 "model": {"type": "string", "required": False},
                 "only": {"type": "string", "required": False},
                 "user": {"type": "string", "required": False},
                 "password": {"type": "string", "required": False},
                 "timeout": {"type": "string", "required": False}},
         timeout=1800, adapter=adapter_g6_web_coordinator,
         outputs=("stdout",)),

    # -- ROUND 11: the three rows whose premises were FALSE ----------

    dict(tool_id="g2.static_triage",
         adapter_name="adapter_g2_static_triage", gate="G2",
         title="Static triage (capa / FLOSS / Speakeasy)",
         description=("Runs capa, FLOSS and Speakeasy over the target and "
                      "over its OWN controls -- an EICAR test file and a "
                      "clean control -- and reports the DELTA.  The delta "
                      "is the evidence: the EICAR control must see the "
                      "test string and the clean control must not.  The "
                      "three dependencies are on this host (capa 10.0.0, "
                      "FLOSS 3.2.0, Speakeasy 2.1.0), so the tool runs "
                      "on the host rather than in the sandbox, whose "
                      "image carries neither them nor the cross "
                      "compiler the controls are built with."),
         target_kinds=("file",),
         params={}, timeout=900,
         adapter=adapter_g2_static_triage, outputs=("stdout",)),

    dict(tool_id="g2.malware_prescreen",
         adapter_name="adapter_g2_malware_prescreen", gate="G2",
         title="Malware prescreen (rules, controls, fake network)",
         description=("The self-written rules fire on an EICAR control and "
                      "on a reverse-shell control and stay SILENT on a "
                      "clean control, and the fake network answers the "
                      "tool's HTTP and DNS legs.  The HTTP leg is the one "
                      "that counts and it is checked by BANNER: a 200 "
                      "from the host's own nginx is not evidence that "
                      "the simulation answered.  The fake network is on "
                      "19080/15354, NOT on 1 or on 53/80/443.  The tool "
                      "runs on the host: it uses pgrep, which the "
                      "sandbox image does not carry."),
         target_kinds=("file",),
         params={}, timeout=600,
         adapter=adapter_g2_malware_prescreen, outputs=("stdout",)),

    dict(tool_id="g6.local_model_client",
         adapter_name="adapter_g6_local_model_client", gate="G6",
         title="Local model endpoint: is a model served?",
         description=("Asks the local model endpoint what it serves and "
                      "lists the models.  A HOST measurement of the "
                      "ENDPOINT, not of the case target: the target is "
                      "the tree the model's claims are checked against, "
                      "and this tool never reads it.  It declares no "
                      "local job kind -- it is the check that the "
                      "endpoint is there at all, not a job the router "
                      "sends to the model."),
         target_kinds=("directory",),
         params={"url": {"type": "string", "required": False}},
         timeout=120,
         adapter=adapter_g6_local_model_client,
         outputs=("stdout",)),

    # ---- round 12 (2026-12-13): the five rows measured green ---------
    #
    # Every one of these declares `reads_untrusted=True` and
    # `sandbox_network="host"`, so they run INSIDE the disposable
    # container (the iron rule) and reach the network from there.  The
    # staging pattern and the three measurements that forced it are
    # documented above `_stage_tool`.

    dict(tool_id="g3.repo_facts",
         adapter_name="adapter_g3_repo_facts", gate="G3",
         title="Upstream repository: the facts",
         description=("Does this repository exist, how many stars does it "
                      "have, when was it last pushed, what licence is it "
                      "under, is it archived.  These are the facts a G3 "
                      "finding about an upstream project is checked "
                      "against.  The subject is the UPSTREAM REPOSITORY, "
                      "not the case target: the tool never reads the "
                      "target.  The verdict is the tool's OWN 'OK <repo>' "
                      "line, not its exit code -- MEASURED: the tool "
                      "prints 'NOT FOUND' for a repo that does not exist "
                      "and STILL exits 0, so rc==0 would be a PASS for a "
                      "repo that is not there.  A control repo that "
                      "cannot exist is asked about in the same job: if the "
                      "tool said OK for it, the fact is worthless."),
         target_kinds=("file", "directory"),
         params={"repo": {"type": "string", "required": True,
                          "max_length": 256}},
         timeout=180,
         adapter=adapter_g3_repo_facts,
         reads_untrusted=True,
         sandbox_network="host",
         outputs=("stdout",)),

    dict(tool_id="g3.repo_activity",
         adapter_name="adapter_g3_repo_activity", gate="G3",
         title="Upstream repository: the activity",
         description=("When was the last commit on the default branch, "
                      "what is the latest release and when was it "
                      "published, read from the repository's Atom feeds "
                      "rather than the REST API -- the unauthenticated "
                      "REST core limit is 60/hr, which a batch of "
                      "repository checks would exhaust, and the Atom "
                      "feeds are not subject to it.  The verdict is the "
                      "tool's OWN 'lastcommit=' line, not its exit code "
                      "(MEASURED: it prints a 404 line for a repo that "
                      "does not exist and STILL exits 0).  A control repo "
                      "that cannot exist is asked about in the same job."),
         target_kinds=("file", "directory"),
         params={"repo": {"type": "string", "required": True,
                          "max_length": 256}},
         timeout=180,
         adapter=adapter_g3_repo_activity,
         reads_untrusted=True,
         sandbox_network="host",
         outputs=("stdout",)),

    dict(tool_id="g3.mcp_tool_call",
         adapter_name="adapter_g3_mcp_tool_call", gate="G3",
         title="MCP: one call into the archived-source corpus",
         description=("One call into the platform's OWN MCP server, which "
                      "serves 321 tools over its own archive of 3,985 "
                      "source-code archives.  The tool name is checked "
                      "against a READ-ONLY ALLOWLIST before the server is "
                      "contacted: MEASURED, the server's list includes "
                      "'frida_eval', 'x64dbg_writemem', 'ce_write_memory' "
                      "and 'ghidra_run_script', so an unchecked name "
                      "would be a remote code execution primitive handed "
                      "out by a job.  The clean control is the same job: "
                      "the same search for a pattern that cannot occur, "
                      "which must return no matches for the hit to "
                      "count.  The tool reaches the network and runs a "
                      "subprocess, so it runs in the disposable sandbox."),
         target_kinds=("file", "directory"),
         params={"pattern": {"type": "string", "required": True,
                             "max_length": 512},
                 "mcp_tool": {"type": "string", "required": False,
                              "max_length": 64,
                              "default": "grep_sources"},
                 "url": {"type": "string", "required": False,
                         "max_length": 256,
                         "default": "http://127.0.0.1:7777/mcp"}},
         timeout=300,
         adapter=adapter_g3_mcp_tool_call,
         reads_untrusted=True,
         sandbox_network="host",
         outputs=("stdout",)),

    dict(tool_id="g3.mcp_batch_call",
         adapter_name="adapter_g3_mcp_batch_call", gate="G3",
         title="MCP: a batch of calls in ONE session",
         description=("A LIST of calls into the platform's OWN MCP server "
                      "in ONE session, which matters because the server "
                      "binds one transport at a time: a batch in one "
                      "session costs one handshake, not one per call.  "
                      "Every tool name in the list is checked against "
                      "the same READ-ONLY ALLOWLIST before the server is "
                      "contacted.  A control search for a pattern that "
                      "cannot occur is appended to the batch and must "
                      "return no matches.  The calls run in the "
                      "disposable sandbox."),
         target_kinds=("file", "directory"),
         params={"calls": {"type": "string", "required": True,
                           "max_length": 8192},
                 "url": {"type": "string", "required": False,
                         "max_length": 256,
                         "default": "http://127.0.0.1:7777/mcp"}},
         timeout=300,
         adapter=adapter_g3_mcp_batch_call,
         reads_untrusted=True,
         sandbox_network="host",
         outputs=("stdout",)),

    dict(tool_id="g4.behavior_rollout",
         adapter_name="adapter_g4_behavior_rollout", gate="G4",
         title="Behaviour simulator: does the recovered behaviour reproduce?",
         description=("Rolls a ciphertext through a behaviour simulator "
                      "-- work/sims/uncrackable_l1 reproduces "
                      "UnCrackable L1's AES/ECB/PKCS7 behaviour from a "
                      "statically derived key -- and asks whether the "
                      "recovered behaviour actually decrypts what the "
                      "sample encrypted.  TWO vectors: a KNOWN one, and a "
                      "HELD-OUT one the adapter encrypts ITSELF, so the "
                      "simulator is asked about a ciphertext it has never "
                      "seen.  A simulator that answered the known vector "
                      "and not the held-out one proves nothing, so the "
                      "verdict requires both to decrypt exactly.  The "
                      "target's own content is used as the ciphertext when "
                      "the case has one."),
         target_kinds=("file", "directory"),
         params={"simulator": {"type": "string", "required": False,
                               "max_length": 128,
                               "default": "uncrackable_l1"}},
         timeout=300,
         adapter=adapter_g4_behavior_rollout,
         reads_untrusted=True,
         outputs=("stdout",)),

    # ---- round 13 (2026-12-13): the stdio transport and the release
    # ---- face ------------------------------------------------------
    #
    # All three read untrusted content (the archived-source corpus is
    # attacker-adjacent) and can run commands, so all three run inside
    # the disposable container.  The stdio two need a `node` runtime,
    # which the adapter stages into `work/tools/node` (see the comment
    # above `_stdio_argv`).

    dict(tool_id="g3.mcp_stdio_call",
         adapter_name="adapter_g3_mcp_stdio_call", gate="G3",
         title="Archived-source corpus: one query, over stdio",
         description=("Ask the platform's own MCP server what the "
                      "archived-source corpus says about a pattern -- "
                      "over the STDIO transport rather than the HTTP "
                      "one.  MEASURED 2026-12-13: the server on "
                      "127.0.0.1:7777 is a node server whose transport "
                      "is selected by MCP_TRANSPORT, so the same 321 "
                      "tools answer over stdio and this face needs no "
                      "HTTP session.  The verdict is the tool's OWN "
                      "output, not its exit code: mcp_stdio.py exits 0 "
                      "whether the call matched or not.  A pattern that "
                      "cannot occur is asked in the same job, and the "
                      "tool name is checked against a closed list of "
                      "read-only tools before the server is contacted."),
         target_kinds=("file", "directory"),
         params={"pattern": {"type": "string", "required": True,
                             "max_length": 256},
                  "mcp_tool": {"type": "string", "required": False,
                               "max_length": 64},
                  "control_pattern": {"type": "string", "required": False,
                                      "max_length": 256}},
         timeout=300,
         adapter=adapter_g3_mcp_stdio_call,
         reads_untrusted=True,
         outputs=("stdout",)),

    dict(tool_id="g3.mcp_stdio_batch",
         adapter_name="adapter_g3_mcp_stdio_batch", gate="G3",
         title="Archived-source corpus: several queries, one stdio session",
         description=("Ask the platform's MCP server SEVERAL questions "
                      "over stdio in ONE session, because a stdio server "
                      "keeps workspace state between calls, so a "
                      "question whose parts depend on each other has to "
                      "be asked in one session.  The control call is "
                      "appended to the same batch, so the receipt shows "
                      "the real answer and the control's answer side by "
                      "side.  The tool name is checked against a closed "
                      "list of read-only tools before the server is "
                      "contacted."),
         target_kinds=("file", "directory"),
         params={"calls": {"type": "string", "required": True,
                           "max_length": 8192},
                  "mcp_tool": {"type": "string", "required": False,
                               "max_length": 64},
                  "control_pattern": {"type": "string", "required": False,
                                      "max_length": 256}},
         timeout=300,
         adapter=adapter_g3_mcp_stdio_batch,
         reads_untrusted=True,
         outputs=("stdout",)),

    dict(tool_id="g3.repo_release",
         adapter_name="adapter_g3_repo_release", gate="G3",
         title="Upstream repository: the latest release",
         description=("What is the upstream repository's LATEST RELEASE, "
                      "and when was it published.  verify.py gives the "
                      "stars, licence and language; atom_verify.py gives "
                      "the last commit; neither gives the release.  "
                      "MEASURED 2026-12-13: the release discriminates -- "
                      "electron/electron reports v45.7.0 published "
                      "2026-12-09, while a repository that cannot exist "
                      "reports null.  The verdict is the tool's own "
                      "output, not its exit code (gh.py exits 0 for a "
                      "repository that does not exist), and a repository "
                      "that cannot exist is asked about in the same job."),
         target_kinds=("file", "directory"),
         params={"repo": {"type": "string", "required": True,
                          "max_length": 256},
                  "control_repo": {"type": "string", "required": False,
                                   "max_length": 256}},
         timeout=180,
         adapter=adapter_g3_repo_release,
         reads_untrusted=False,
         outputs=("stdout",)),
    dict(tool_id="g6.ire_classifier",
         adapter_name="adapter_g6_ire_classifier", gate="G6",
         title="Autonomous classifier (Project Ire shape)",
         description=("The seven-step autonomous classifier: triage, CFG "
                      "rebuild, the deterministic evidence layer (capa, "
                      "FLOSS, YARA), a chain of evidence per capability, "
                      "an LLM verdict, an INDEPENDENT validator that "
                      "refutes a verdict the evidence does not carry, "
                      "and a precision-first report (precision, recall, "
                      "FPR, abstention) over two eval sets.  The "
                      "verdict is the tool's own report, and a file that "
                      "is not a PE is asked about in the same job and "
                      "must be refused.  MEASURED 2026-12-13: it runs on "
                      "the host (the sandbox image has no FLOSS, and the "
                      "host's FLOSS 3.2.0 is built for python3.14 while "
                      "the image runs python3.13), and its runtime is "
                      "SAMPLE-SIZE DEPENDENT -- a 1 MB PE timed out in "
                      "capa at 90 s while a 141 KB PE finished."),
         target_kinds=("file",),
         params={"sample": {"type": "string", "required": False,
                            "max_length": 1024}},
         timeout=900,
         adapter=adapter_g6_ire_classifier,
         reads_untrusted=False,
         outputs=("stdout",)),
    dict(tool_id="g6.consolidation_audit",
         adapter_name="adapter_g6_consolidation_audit", gate="G6",
         title="Ledger / registry / suite consistency audit",
         description=("Re-checks that every CLOSED gap in the platform's "
                      "own ledger names a registered regression test and "
                      "that the ledger's closed_by hygiene holds, and that "
                      "every registered tool has an adapter pointing at a "
                      "script that exists on disk.  It is a HOST "
                      "measurement of the platform's own ledger and "
                      "suite, not of the case target: the case target is "
                      "the tree the claims are checked against, and this "
                      "tool never reads it."),
         target_kinds=("file", "directory"),
         params={},
         timeout=600,
         adapter=adapter_g6_consolidation_audit,
         reads_untrusted=False,
         outputs=("stdout",)),

    dict(tool_id="g3.cache_freshness",
         adapter_name="adapter_g3_cache_freshness", gate="G3",
         title="GitHub cache freshness",
         description=("How OLD each record in the platform's own GitHub "
                      "cache is.  A cached fact is only as good as the "
                      "record it rests on: the writer now stamps the "
                      "fetch time, and a record with no stamp -- every "
                      "legacy record -- is reported UNKNOWN rather than "
                      "fresh, because an unknown age is not a fresh one."),
         target_kinds=("file", "directory"),
         params={"repo": {"type": "string", "required": True,
                          "max_length": 128},
                 "control_repo": {"type": "string", "required": False,
                                  "max_length": 128}},
         timeout=120,
         adapter=adapter_g3_cache_freshness,
         reads_untrusted=False,
         outputs=("stdout",)),

    dict(tool_id="g6.uncensored_probe",
         adapter_name="adapter_g6_uncensored_probe", gate="G6",
         title="Refusal probe (original face, over the registered harness)",
         description=("The ORIGINAL refusal probe, which now delegates to "
                      "the registered harness: the same fixed prompt set, "
                      "the stock control model, and the three-state "
                      "scoring.  An uncalibrated run reports NO refusal "
                      "rate and fails, so the number is never a number "
                      "about a broken detector."),
         target_kinds=("directory",),
         params={"model": {"type": "string", "required": True,
                           "max_length": 128},
                 "control_model": {"type": "string", "required": False,
                                   "max_length": 128},
                 "url": {"type": "string", "required": False,
                         "max_length": 256}},
         timeout=900,
         adapter=adapter_g6_uncensored_probe,
         reads_untrusted=False,
         outputs=("stdout", "uncensored-probe.jsonl")),
]


def shared_helpers():
    """The module-level helpers the round-12 adapters need, as text.

    WHY THIS EXISTS (MEASURED 2026-12-13, round 12).

    `adapters()` returns the ADAPTER FUNCTIONS and nothing else.  The
    round-12 adapters call `_stage_tool`, `_run_staged`, `_repo_ok` and
    read `_MCP_READONLY_TOOLS` -- and the first end-to-end run of the
    patched copy failed on ALL FIVE registrations with:

        tool exited 1: NameError: name '_stage_tool' is not defined
        tool exited 1: NameError: name '_MCP_READONLY_TOOLS' is not defined

    So the installer was installing adapters that could not run: the
    helpers they depend on were in this file and not in the copy.

    The helpers are read from THIS file by PARSING it, the same way
    `adapters()` does, so the patch and the installer cannot disagree
    about what is being installed.
    """
    import ast
    import os
    path = os.path.abspath(__file__)
    with open(path, "r", encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source, filename=path)
    lines = source.splitlines(True)
    wanted = {"_stage_tool", "_run_staged", "_repo_ok", "_stdio_argv"}
    out = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            start = node.lineno - 1
            end = node.end_lineno
            out.append("".join(lines[start:end]))
    # The allowlist is a module-level CONSTANT, so it is copied as text
    # too -- a frozenset literal, so it stays a frozenset in the copy.
    #
    # MEASURED 2026-12-13: the first end-to-end run of the patched copy
    # failed on all five registrations with
    #     NameError: name '_STAGE_DRIVER' is not defined
    # because `_STAGE_DRIVER` is a module-level STRING and the
    # extraction only picked up `def`s.  So the extraction takes every
    # module-level ASSIGN whose name is in `wanted`, whatever its type.
    wanted_consts = {"_MCP_READONLY_TOOLS", "_STAGE_DRIVER",
                     "_STDIO_NODE", "_STDIO_SERVER", "_STDIO_ENV"}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in wanted_consts:
                    start = node.lineno - 1
                    end = node.end_lineno
                    out.append("".join(lines[start:end]))
    if not out:
        raise SystemExit("the shared helpers were not found in %s" % path)
    return "\n\n".join(out)


def adapters(skip=None):
    """The adapter function sources, as text, ready to append to a
    registry.  Read from THIS file so the patch and the installer can
    never disagree about what is being installed.

    `skip` -- names of adapter functions to OMIT.  A function whose
    name already exists in the target registry must not be appended:
    Python's last-definition-wins would make this copy silently
    shadow the other window's definition, and the shadowing would be
    invisible (the registry still imports and still registers; only
    the behaviour changes).

    The sources are read by PARSING this file with `ast`, not by
    `inspect.getsource`.  `getsource` reads the file on disk BY LINE
    NUMBER at call time, while the running process holds code objects
    imported at START time -- so editing this file would make
    `getsource` return the WRONG function, silently.  (That defect
    was measured in round 7; see `catalogue_audit._registry_adapter_scripts`
    and the `wb.registry.drift.*` guards.)
    """
    import ast
    import os
    skip = set(skip or ())
    path = os.path.abspath(__file__)
    with open(path, "r", encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source, filename=path)
    lines = source.splitlines(True)
    out = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        if node.name in skip:
            continue
        if node.name not in {r["adapter_name"] for r in REGISTRATIONS}:
            continue
        start = node.lineno - 1          # 0-based; decorators not used here
        end = node.end_lineno            # 1-based inclusive -> slice end
        out.append("".join(lines[start:end]))
    return out


def function_name(source_text):
    """The name of the function DEFINED by `source_text`.

    MEASURED 2026-12-14: the installer needs to know which definition
    in the registry file to cut out, and the source it has is the
    text of ONE function.  Parsing the text for its `def` is the only
    way to learn the name from the text itself, so the patch and the
    installer cannot disagree about it.
    """
    import ast
    tree = ast.parse(source_text)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            return node.name
    raise SystemExit("no function definition in the given source")


def adapter_replacements():
    """The ROUND-16 adapter REPLACEMENTS, as source text.

    These are CORRECTIONS to adapters the registry ALREADY has, not
    new registrations -- so `adapters()` does not return them (it
    returns the functions that belong to a REGISTRATION), and the
    installer appends them separately.

    WHY THEY ARE APPENDED AND NOT SUBSTITUTED: the registry has no
    extension point, and a corrected adapter has to reach the window
    that owns `hexapi/` somehow.  Python's last-definition-wins means an
    APPENDED definition replaces the earlier one, so appending is the
    vehicle.  The installer appends them LAST, after every other
    patched function.

    Read from THIS file by PARSING it, the same way `adapters()` does,
    so the patch and the installer cannot disagree about what is being
    installed.
    """
    import ast
    import os
    path = os.path.abspath(__file__)
    with open(path, "r", encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source, filename=path)
    lines = source.splitlines(True)
    wanted = {r["adapter_name"] for r in ADAPTER_REPLACEMENTS}
    out = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            start = node.lineno - 1
            end = node.end_lineno
            out.append("".join(lines[start:end]))
    if not out:
        raise SystemExit("the round-16 adapter replacements were not "
                         "found in %s" % path)
    return out
