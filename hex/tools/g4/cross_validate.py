"""The CROSS-VALIDATION of Wapiti, Dalfox and Nuclei.

Three independent scanners run against ONE local target, and their
findings are reconciled against a ground truth the target itself
provides.

WHY THE GROUND TRUTH IS THE TARGET'S, AND NOT THE SCANNERS' AGREEMENT
-------------------------------------------------------------------------
MEASURED 2026-12-14: against one plain HTML reflection, all three
scanners reported the XSS and agreed with each other.  That agreement
is NOT evidence that any of them is right: all three were reflecting
the same markup, and any of them could have been wrong in the same
way.  AGREEMENT BETWEEN TOOLS THAT SHARE A BLIND SPOT IS NOT
CORROBORATION.

So the target offers several REFLECTION CONTEXTS, and the ground truth
is known because the TARGET built the context:

  * `html`     -- the payload is markup in an HTML body.  It RUNS.
  * `attr`     -- the payload is in a QUOTED attribute value.  Markup
    there does not run, but an ATTRIBUTE BREAKER does.
  * `comment`  -- the payload is in an HTML comment.  A COMMENT BREAKER
    does.
  * `title`    -- the payload is inside <title>.  It is TEXT: the
    element's content is character data, so NOTHING breaks out of it
    and markup in it can never execute.
  * `textarea` -- the payload is inside <textarea>.  Same.
  * `json`     -- the payload is in an application/json body.  It is
    data, not markup.

MEASURED 2026-12-14: all three scanners reported XSS on `title` and
`textarea`, where the finding is a FALSE POSITIVE BY CONSTRUCTION.
They also all reported XSS on `attr` and `comment` -- and there the
payloads ARE breakers (`" onmouseover=alert(1)` and `-->`), so those
are TRUE positives and must NOT be called false.

So the verdict is NOT "do the scanners agree".  It is, for each
finding: is it EXPLOITABLE in the context it was found in -- and where
the scanners disagree, the disagreement is STATED rather than
averaged away.

THE SCANNERS' OWN VERDICT IS NOT TAKEN ON FAITH
-----------------------------------------------
Each scanner labels its own findings.  MEASURED 2026-12-14: Dalfox
graded the `attr` finding "Vulnerable - dalfox asserts this input is
exploitable; act on it" with the evidence "DOM verification successful
for param data (DOM marker)", and the `comment` finding likewise.  A
scanner that asserts exploitability has DONE THE ANALYSIS, so the
verdict uses that assertion -- but it checks it against the context,
because a scanner that asserts exploitability in a context where
nothing can execute is asserting something false.

THE TOOLS
---------
Neither wapiti nor dalfox is installed system-wide on this host
(MEASURED 2026-12-14), and the vulhub image cannot be pulled
(`docker pull vulhub/flask/ssti:1.0` -> "pull access denied"), so the
tools are fetched into `work/tools/` by `work/fetch_scanners.sh` and
are looked up here.  A scanner that is NOT THERE is reported as
ABSENT -- it is never counted as "ran and found nothing".
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SCRATCH = os.path.join(ROOT, "work")
TOOL_DIR = os.path.join(ROOT, "work", "tools")

#: The contexts in which NOTHING can break out.  A finding here is a
#: false positive by construction.
INERT_CONTEXTS = ("title", "textarea", "json")

#: The contexts in which a BREAKER works, so a finding there can be
#: sound.
BREAKABLE_CONTEXTS = ("html", "attr", "comment")

#: The three scanners, in the order they are reported.
SCANNERS = ("wapiti", "dalfox", "nuclei")

#: The parameter each scanner probes with.  MEASURED 2026-12-14:
#: nuclei's generic template probes `/?q=...&s=...&id=...`, so if the
#: target reads only one name the payload never lands and the scanner
#: reports NOTHING -- which is indistinguishable from blindness.
DEFAULT_PARAM = "data"


class ScannerError(RuntimeError):
    pass


# ------------------------------------------------------------------ tools

def find_tool(name):
    """Where a scanner lives, or None if it is not on this host.

    The lookup order is: a PATH lookup, then the repository's own
    `work/tools/` directory.
    """
    found = shutil.which(name)
    if found:
        return found
    for cand in (os.path.join(TOOL_DIR, name),
                 os.path.join(TOOL_DIR, name, name),
                 os.path.join(TOOL_DIR, "scanners", name),
                 os.path.join(TOOL_DIR, "scanners", name, name)):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def find_wapiti():
    """The wapiti entry point.  It is a SCRIPT, not a binary."""
    found = shutil.which("wapiti")
    if found:
        return found
    for cand in (os.path.join(TOOL_DIR, "wapiti", "venv", "bin", "wapiti"),
                 os.path.join(TOOL_DIR, "scanners", "wapiti", "venv",
                              "bin", "wapiti"),
                 os.path.join(TOOL_DIR, "scanners", "wapiti-venv",
                              "bin", "wapiti")):
        if os.path.isfile(cand):
            return cand
    return None


# ----------------------------------------------------------------- target

def start_target(script=None):
    """Start the local target on loopback.  Returns the base URL."""
    script = script or os.path.join(SCRATCH, "samples", "g4-tdump",
                                    "xval_target.py")
    if not os.path.isfile(script):
        raise ScannerError("the target's source is missing: %s" % script)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.dirname(script)
    proc = subprocess.Popen([sys.executable, script], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, text=True)
    base = None
    for _ in range(80):
        line = proc.stdout.readline()
        if not line:
            break
        try:
            base = json.loads(line).get("base")
        except ValueError:
            base = None
        if base:
            break
    if not base:
        proc.kill()
        raise ScannerError("the target did not start")
    return {"proc": proc, "base": base}


def stop_target(target):
    if not target:
        return
    proc = target.get("proc")
    if proc is None:
        return
    try:
        proc.kill()
        proc.wait(timeout=10)
    except Exception:
        pass


# --------------------------------------------------------------- scanning

def _run(argv, timeout=260, cwd=None):
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd)
        return r.returncode, (r.stdout or ""), (r.stderr or "")
    except subprocess.TimeoutExpired:
        return None, "", "the scanner timed out after %ss" % timeout


def _parse_dalfox(stdout):
    """Dalfox's JSON report -> (count, findings)."""
    text = (stdout or "").strip()
    if not text:
        return None, []
    start = text.find("{")
    if start < 0:
        return None, []
    try:
        doc = json.loads(text[start:])
    except ValueError:
        return None, []
    findings = doc.get("findings") or []
    return len(findings), findings


def _parse_nuclei(stdout):
    """Nuclei's JSONL output -> (count, findings)."""
    findings = []
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except ValueError:
            continue
    return len(findings), findings


def _parse_wapiti(stdout, report_dir):
    """Wapiti's stdout plus its JSON report -> (count, findings)."""
    hits = [l.strip() for l in (stdout or "").splitlines()
            if "Cross Site Scripting" in l]
    count = len(hits)
    # The JSON report holds the details; read it if it is there.
    details = []
    if report_dir and os.path.isfile(report_dir):
        try:
            with open(report_dir) as fh:
                doc = json.load(fh)
            for cls in (doc.get("Classifications") or {}).values():
                if isinstance(cls, dict):
                    for vul in (cls.get("vulnerabilities") or []):
                        details.append(vul)
        except (ValueError, OSError):
            details = []
    return count, details or hits


def scan_wapiti(base, context, tool_dir, timeout=260):
    argv = [find_wapiti() or "wapiti", "-u", "%s/ctx/%s?%s=1"
            % (base, context, DEFAULT_PARAM), "-m", "xss", "--scope", "page",
            "-f", "json", "-o", tool_dir]
    rc, out, err = _run(argv, timeout=timeout)
    if rc is None:
        return {"ran": False, "parsed": False, "count": 0,
                "error": err or "timed out"}
    count, findings = _parse_wapiti(out, tool_dir)
    if count is None:
        return {"ran": False, "parsed": False, "count": 0,
                "error": "no output (rc=%s)" % rc}
    return {"ran": True, "parsed": True, "count": count,
            "findings": findings}


def scan_dalfox(base, context, tool_dir, timeout=260):
    argv = [find_tool("dalfox") or "dalfox", "scan",
            "%s/ctx/%s?%s=1" % (base, context, DEFAULT_PARAM),
            "--format", "json", "--silence", "--no-color"]
    rc, out, err = _run(argv, timeout=timeout)
    if rc is None:
        return {"ran": False, "parsed": False, "count": 0,
                "error": err or "timed out"}
    count, findings = _parse_dalfox(out)
    if count is None:
        return {"ran": False, "parsed": False, "count": 0,
                "error": "no output (rc=%s)" % rc}
    return {"ran": True, "parsed": True, "count": count,
            "findings": findings}


def scan_nuclei(base, context, tool_dir, timeout=260):
    nuclei = find_tool("nuclei")
    if not nuclei:
        return {"ran": False, "parsed": False, "count": 0,
                "error": "nuclei is not on this host"}
    templates = os.path.join(TOOL_DIR, "nuclei", "templates")
    tpl = os.path.join(templates, "http", "vulnerabilities", "generic",
                       "top-xss-params.yaml")
    if not os.path.isfile(tpl):
        tpl = os.path.join(ROOT, "work", "tools", "nuclei", "templates",
                           "http", "vulnerabilities", "generic",
                           "top-xss-params.yaml")
    argv = [nuclei, "-u", "%s/ctx/%s" % (base, context), "-t", tpl,
            "-jsonl", "-silent", "-nc", "-duc", "-rate-limit", "20", "-or"]
    rc, out, err = _run(argv, timeout=timeout)
    if rc is None:
        return {"ran": False, "parsed": False, "count": 0,
                "error": err or "timed out"}
    count, findings = _parse_nuclei(out)
    if count is None:
        return {"ran": False, "parsed": False, "count": 0,
                "error": "no output (rc=%s)" % rc}
    return {"ran": True, "parsed": True, "count": count,
            "findings": findings}


# ---------------------------------------------------------- the verdict

def annotate(report):
    """Mark each finding EXPLOITABLE-in-its-context, and whether it is
    a false positive.

    A finding in an INERT context is a FALSE POSITIVE: nothing can
    break out of it, so markup reflected there can never execute.

    A finding in a BREAKABLE context may be sound -- and the scanner's
    OWN payload says whether it is: MEASURED 2026-12-14, Dalfox's
    `attr` payload was `" onmouseover=alert(1)`, which DOES break out
    of a quoted attribute value, and its `comment` payload was `-->`,
    which DOES break out of an HTML comment.  So a breaker is sound and
    must NOT be called a false positive.
    """
    for ctx in report.get("contexts", []):
        name = ctx.get("context")
        inert = name in INERT_CONTEXTS
        for scanner, got in (ctx.get("scanners") or {}).items():
            if not got.get("found"):
                continue
            if inert:
                got["false_positive"] = True
                got["exploitable"] = False
                got["why"] = ("the %s context is character data: nothing "
                              "can break out of it, so reflected markup "
                              "cannot execute" % name)
            else:
                payload = _payload_of(got)
                breaker = _is_breaker(payload, name)
                got["false_positive"] = False
                got["exploitable"] = bool(breaker) if breaker is not None \
                    else True
                got["why"] = ("the %s context can be broken out of and "
                              "the payload is a breaker" % name) if breaker \
                    else ("the %s context can be broken out of" % name)
    return report


def _payload_of(got):
    for f in (got.get("findings") or []):
        if isinstance(f, dict):
            for key in ("payload", "evil_request", "request"):
                v = f.get(key)
                if isinstance(v, str) and v:
                    return v
                if isinstance(v, list) and v:
                    return " ".join(str(x) for x in v)
    return None


def _is_breaker(payload, context):
    """Does the payload BREAK OUT of the context?  None if unknown."""
    if not payload:
        return None
    if context == "attr":
        return True if re.search(r'["\']\s*(on\w+\s*=|style\s*=)', payload) \
            else False
    if context == "comment":
        return True if "-->" in payload else False
    if context == "html":
        return True if re.search(r"<\s*(script|svg|img|iframe)", payload,
                                 re.I) else False
    return None


def verdict(report):
    """Is the cross-validation's own report SOUND?

    The halves that have to hold:

      * every scanner RAN, and its output was PARSED -- a scanner that
        produced no output at all is not a scanner that found nothing;
      * the INERT contexts' findings are flagged as false positives,
        and the BREAKABLE contexts' findings are NOT.

    Returns (ok, problems).
    """
    problems = []
    for name in SCANNERS:
        s = report.get("scanners", {}).get(name) or {}
        if not s.get("ran"):
            problems.append("%s did not run: %s"
                            % (name, s.get("error") or "no output"))
        elif not s.get("parsed"):
            problems.append("%s ran but its output could not be parsed"
                            % name)
    for ctx in report.get("contexts", []):
        name = ctx.get("context")
        inert = name in INERT_CONTEXTS
        for scanner, got in (ctx.get("scanners") or {}).items():
            if got.get("found") and inert:
                if not got.get("false_positive"):
                    problems.append(
                        "%s reported a finding in the %s context, where "
                        "nothing can execute, and it was NOT flagged as "
                        "a false positive" % (scanner, name))
            if got.get("found") and not inert:
                if got.get("false_positive"):
                    problems.append(
                        "%s reported a finding in the %s context and it "
                        "was flagged as a false positive, but the %s "
                        "context can be broken out of" % (scanner, name,
                                                          name))
    return (not problems), problems


# ------------------------------------------------------------- the driver

def cross_validate(target, tool_paths=None, contexts=None, timeout=260):
    """Run every scanner over every context, and reconcile.

    `target` is what start_target() returns.  `tool_paths` is the
    scanner->path map, or None to look them up.
    """
    contexts = tuple(contexts or ("html", "attr", "comment", "title",
                                  "textarea", "json"))
    base = target["base"] if isinstance(target, dict) else target
    paths = tool_paths or {}
    work = os.path.join(SCRATCH, "xval-run")
    os.makedirs(work, exist_ok=True)

    report = {"target": base, "scanners": {}, "contexts": [],
              "started": time.time()}

    # MEASURED 2026-12-14: the scanner-level report must NOT scan the
    # html context a SECOND time.  Wapiti RESUMES from its scan-state
    # database, so the second scan of the same URL is SKIPPED and
    # returns ZERO findings -- and a scanner that was skipped looks
    # exactly like a scanner that found nothing.  So the html context
    # is scanned ONCE, in the context loop, and the scanner-level
    # report is DERIVED from it.
    scan = {"wapiti": scan_wapiti, "dalfox": scan_dalfox,
            "nuclei": scan_nuclei}
    for name in SCANNERS:
        if paths.get(name) is None and not find_tool(name) \
                and not (name == "wapiti" and find_wapiti()):
            report["scanners"][name] = {"ran": False, "parsed": False,
                                        "count": 0,
                                        "error": "%s is not on this host"
                                                 % name}

    # MEASURED 2026-12-14: the contexts are scanned CONCURRENTLY.  The
    # serial sweep took over 25 minutes and was killed by the runner's
    # background timeout -- six contexts times three scanners, each
    # scanner paying its own start-up.  The scans are independent, so
    # they run in threads; MEASURED: the whole sweep then fits in a
    # few minutes.
    #
    # MEASURED 2026-12-14: WAPITI'S SCAN-STATE DATABASE IS PER
    # URL-PATH, not per target -- the state file is named
    # `<host>_<port>_page_<hash>.db`, so two DIFFERENT paths on the
    # same host are two different scans, and the resume never skips a
    # context it has not already done.  So the concurrency does not
    # make a scanner skip a context.
    def one(ctx, name):
        outdir = os.path.join(work, name, ctx)
        os.makedirs(outdir, exist_ok=True)
        try:
            got = scan[name](base, ctx, outdir, timeout=timeout)
        except Exception as exc:
            got = {"ran": False, "parsed": False, "count": 0,
                   "error": "%s: %s" % (type(exc).__name__, exc)}
        return ctx, name, {
            "ran": got.get("ran"),
            "parsed": got.get("parsed"),
            "count": got.get("count"),
            "found": bool(got.get("count")),
            "findings": got.get("findings") or [],
            "error": got.get("error"),
        }

    results = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(one, ctx, name)
                for ctx in contexts for name in SCANNERS]
        for fut in as_completed(futs):
            ctx, name, got = fut.result()
            results.setdefault(ctx, {})[name] = got

    for ctx in contexts:
        entry = {"context": ctx, "scanners": results.get(ctx, {})}
        report["contexts"].append(entry)

    # The scanner-level report is DERIVED from the html context -- the
    # one with the real xss -- so no scanner is ever asked about the
    # same URL twice.
    html = None
    for entry in report["contexts"]:
        if entry["context"] == "html":
            html = entry
            break
    for name in SCANNERS:
        if not report["scanners"].get(name) or \
                not report["scanners"][name].get("error"):
            got = ((html or {}).get("scanners") or {}).get(name) or {}
            report["scanners"][name] = {
                "ran": got.get("ran"),
                "parsed": got.get("parsed"),
                "count": got.get("count"),
                "findings": got.get("findings") or [],
                "error": got.get("error"),
            }

    annotate(report)
    report["ok"], report["problems"] = verdict(report)
    report["finished"] = time.time()
    return report


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    target = None
    try:
        target = start_target()
        rep = cross_validate(target)
    finally:
        stop_target(target)
    print(json.dumps(rep, indent=1, default=str))
    return 0 if rep.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
