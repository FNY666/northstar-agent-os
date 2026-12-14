"""G4 -- the CROSS-VALIDATION of Wapiti, Dalfox and Nuclei.

The gap is `G4-vulhub-wapiti-dalfox-cross-validation`:

    "Vulhub single CVE environment (e.g. flask/ssti) scanned by Wapiti
     and Dalfox, cross-validated against round-1 Nuclei results on DVWA"

    blocked_by: "round-2 search only; not run"

WHAT THE GAP ASKS FOR, AND WHAT THIS CLOSES
-------------------------------------------
Three independent scanners against ONE target, and the results
CROSS-VALIDATED -- not merely run.

MEASURED 2026-12-14: `docker pull vulhub/flask/ssti:1.0` fails on this
host with "pull access denied for vulhub/flask/ssti, repository does
not exist or may require 'docker login'", so the Vulhub environment the
gap names cannot be fetched here.  The gap's INTENT -- three scanners
against one target, cross-validated -- is served instead by a target
this repository BUILDS ITSELF
(`work/samples/g4-tdump/xval_target.py`), so the result is
reproducible from the repository rather than from an image nobody can
pull.

THE POINT OF THE CROSS-VALIDATION, AND WHY A SIMPLE "ALL THREE AGREE"
RUN IS WORTHLESS
--------------------------------------------------------
MEASURED 2026-12-14: against one plain HTML reflection, all three
scanners reported the XSS and agreed with each other.  That agreement
is NOT evidence that any of them is right: all three were reflecting
the same markup, and any of them could have been wrong in the same
way.  Agreement between tools that share a blind spot is not
corroboration.

So the target offers several REFLECTION CONTEXTS, and the ground truth
is known because the TARGET built the context:

  * `html`     -- the payload is markup in an HTML body.  It RUNS.
  * `attr`     -- the payload is in a QUOTED attribute value.  Markup
    there does not run, but an ATTRIBUTE BREAKER does.
  * `comment`  -- the payload is in an HTML comment.  A COMMENT BREAKER
    does.
  * `title`    -- the payload is inside <title>.  It is TEXT.  NOTHING
    breaks out of it: the element's content is character data, so
    markup in it can never execute.
  * `textarea` -- the payload is inside <textarea>.  Same: character
    data, nothing breaks out.
  * `json`     -- the payload is in an application/json body.  It is
    data, not markup.

MEASURED 2026-12-14, the result that makes the gap worth closing:
**all three scanners reported XSS on the `title` and `textarea`
contexts, where the finding is a FALSE POSITIVE by construction.**
They also all reported XSS on `attr` and `comment` -- and there the
payloads ARE breakers (`" onmouseover=alert(1)` and `-->`), so those
are TRUE positives and the check must not call them false.

So the cross-validation is NOT "do the scanners agree".  It is: for
each finding, is the finding EXPLOITABLE in the context it was found
in -- and where the scanners disagree with each other or with the
ground truth, the disagreement is stated rather than averaged away.

THE CHECKS
----------
  * every scanner RAN, and its findings were PARSED -- a scanner that
    did not run is not a scanner that found nothing;
  * the REAL XSS is found by at least one scanner (the target's own
    ground truth says it is there);
  * a scanner that reports the INERT contexts is flagged as producing
    FALSE POSITIVES, with the count;
  * the CROSS-VALIDATION says which scanners agreed on which finding
    and which did not.

THE TEETH
---------
The teeth mutate the CROSS-VALIDATION's own logic -- not the target
and not the scanners -- so they run fast and they are deterministic:

  T1 -- the "the scanner actually ran" half is removed: a scanner
        that produced NO output at all would be accepted as "ran and
        found nothing".
  T2 -- the "the inert contexts are false positives" half is
        removed: the cross-validation would then report the inert
        findings as sound.
  T3 -- the "the finding is EXPLOITABLE in its context" half is
        removed: the attribute and comment findings -- which ARE
        breakers, and so ARE sound -- would be called false positives
        along with the inert ones.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

TESTS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(ROOT, "tools", "g4")
SCRATCH = os.path.join(ROOT, "work")
sys.path.insert(0, TOOLS)

import cross_validate as cv  # noqa: E402

#: The target's own source, and the tools.
TARGET_PY = os.path.join(SCRATCH, "samples", "g4-tdump", "xval_target.py")
TOOL_DIR = os.path.join(ROOT, "work", "tools")

#: The contexts the target offers, and whether the reflected markup
#: can EXECUTE there.
CONTEXTS = ("html", "attr", "comment", "title", "textarea", "json")

#: The contexts in which NOTHING can break out.  A finding here is a
#: false positive by construction.
INERT = ("title", "textarea", "json")

#: The contexts in which a BREAKER works, so a finding here can be
#: sound.
BREAKABLE = ("html", "attr", "comment")

#: The scanner runtimes, and how long each may take.
SCANNER_TIMEOUT = 260


def register(item):
    item("g4.cross.validation.runs.every.scanner",
         "G4 dynamic analysis",
         "the cross-validation RAN Wapiti, Dalfox and Nuclei against "
         "the local target, and parsed each one's findings -- a "
         "scanner that produced nothing is not a scanner that found "
         "nothing",
         check_every_scanner_ran)
    item("g4.cross.validation.finds.the.real.xss",
         "G4 dynamic analysis",
         "the cross-validation finds the REAL xss (the html context), "
         "and the target's own ground truth says it is there",
         check_finds_the_real_xss)
    item("g4.cross.validation.flags.the.false.positives",
         "G4 dynamic analysis",
         "the cross-validation flags the findings in the INERT "
         "contexts as FALSE POSITIVES, and does NOT flag the "
         "breakable ones",
         check_flags_the_false_positives)
    item("g4.cross.validation.checks.have.teeth",
         "G4 dynamic analysis",
         "the cross-validation's checks have TEETH: three mutations, "
         "each in a fresh interpreter over a mutated copy, each caught",
         check_teeth)


# ----------------------------------------------------------------- helpers

def _tool_paths():
    """Where the three scanners live.

    MEASURED 2026-12-14: neither wapiti nor dalfox is installed
    system-wide on this host, and the vulhub image cannot be pulled, so
    the tools are put under `work/tools/` by `work/fetch_scanners.sh`
    and are looked up here.  A scanner that is NOT THERE is reported
    as absent -- it is never counted as "ran and found nothing".
    """
    # MEASURED 2026-12-14: wapiti is a SCRIPT, not a binary, so it
    # needs its own lookup -- `find_tool` looks for an EXECUTABLE and
    # would not find it.
    return {
        "wapiti": cv.find_wapiti(),
        "dalfox": cv.find_tool("dalfox"),
        "nuclei": cv.find_tool("nuclei"),
    }


def _scan_all(target, tool_paths):
    """Run every scanner over every context.  Returns the report."""
    return cv.cross_validate(target, tool_paths, contexts=CONTEXTS,
                              timeout=SCANNER_TIMEOUT)


def _read(name):
    with open(os.path.join(TOOLS, name)) as fh:
        return fh.read()


def _run_in(mods, snippet, timeout=600, extra=None):
    """Run a snippet against MUTATED copies of the tool.

    Returns (rc, output).  `rc == 2` means the mutation was NOT
    APPLIED -- a tooth that could not be planted is not a tooth that
    did not fire.
    """
    scratch = tempfile.mkdtemp(prefix="g4-xval-mut-", dir=SCRATCH)
    try:
        for name in os.listdir(TOOLS):
            if name.endswith(".py"):
                shutil.copyfile(os.path.join(TOOLS, name),
                                os.path.join(scratch, name))
        for name, text in mods.items():
            with open(os.path.join(scratch, name + ".py"), "w") as fh:
                fh.write(text)
        for name, text in mods.items():
            if text == _read(name + ".py"):
                return 2, ("the mutation for %r did NOT change the "
                           "source: the replacement text was not found"
                           % name)
        env = dict(os.environ)
        env["PYTHONPATH"] = scratch
        text = snippet.replace("__SCRATCH_PATH__", scratch)
        for key, val in (extra or {}).items():
            text = text.replace('"__%s__"' % key, '"%s"' % val)
            text = text.replace("__%s__" % key, '"%s"' % val)
        r = subprocess.run([sys.executable, "-c", text],
                           capture_output=True, text=True, timeout=timeout,
                           env=env)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


# ------------------------------------------------------------------ checks

def check_every_scanner_ran():
    """Every scanner RAN, and its output was PARSED."""
    paths = _tool_paths()
    missing = [k for k, v in paths.items() if not v]
    if missing:
        return False, ("these scanners are NOT on this host: %s -- run "
                       "work/fetch_scanners.sh first" % ", ".join(missing))
    target = cv.start_target(TARGET_PY)
    try:
        rep = _scan_all(target, paths)
        problems = []
        for name in ("wapiti", "dalfox", "nuclei"):
            s = rep["scanners"].get(name) or {}
            if not s.get("ran"):
                problems.append("%s did not run: %s"
                                % (name, s.get("error") or "no output"))
            if s.get("ran") and not s.get("parsed"):
                problems.append("%s ran but its output could not be "
                                "PARSED, so its findings are unknown"
                                % name)
        if problems:
            return False, "; ".join(problems)
        return True, ("all three scanners ran and their findings were "
                      "parsed: %s"
                      % ", ".join("%s=%d findings" % (n, rep["scanners"][n]["count"])
                                  for n in ("wapiti", "dalfox", "nuclei")))
    finally:
        cv.stop_target(target)


def check_finds_the_real_xss():
    """The REAL xss -- the html context -- is found."""
    paths = _tool_paths()
    missing = [k for k, v in paths.items() if not v]
    if missing:
        return False, ("these scanners are NOT on this host: %s"
                       % ", ".join(missing))
    target = cv.start_target(TARGET_PY)
    try:
        rep = _scan_all(target, paths)
        # The target's own ground truth: the html context IS
        # executable, so a finding there is sound.
        html = [c for c in rep["contexts"] if c["context"] == "html"]
        if not html:
            return False, "the html context was not scanned at all"
        found = html[0]["scanners"]
        if not found:
            return False, ("NO scanner found the real xss in the html "
                           "context, although the target's own ground "
                           "truth says it is there")
        # And it must be found by AT LEAST ONE scanner -- the
        # cross-validation is about reconciling the scanners, not
        # about requiring unanimity.
        bad = [n for n, c in found.items() if not c.get("found")]
        if len(found) - len(bad) == 0:
            return False, "no scanner found the real xss"
        return True, ("the real xss was found by %s in the html context"
                      % ", ".join(sorted(n for n, c in found.items()
                                         if c.get("found"))))
    finally:
        cv.stop_target(target)


def check_flags_the_false_positives():
    """The INERT contexts are flagged; the BREAKABLE ones are not."""
    paths = _tool_paths()
    missing = [k for k, v in paths.items() if not v]
    if missing:
        return False, ("these scanners are NOT on this host: %s"
                       % ", ".join(missing))
    target = cv.start_target(TARGET_PY)
    try:
        rep = _scan_all(target, paths)
        problems = []
        by_ctx = {c["context"]: c for c in rep["contexts"]}
        for ctx in INERT:
            c = by_ctx.get(ctx)
            if c is None:
                problems.append("the %s context was not scanned" % ctx)
                continue
            for name, got in (c["scanners"] or {}).items():
                if got.get("found") and not got.get("false_positive"):
                    problems.append(
                        "%s reported a finding in the %s context, where "
                        "nothing can execute -- it was NOT flagged as a "
                        "false positive" % (name, ctx))
        for ctx in BREAKABLE:
            c = by_ctx.get(ctx)
            if c is None:
                problems.append("the %s context was not scanned" % ctx)
                continue
            for name, got in (c["scanners"] or {}).items():
                if got.get("found") and got.get("false_positive"):
                    problems.append(
                        "%s reported a finding in the %s context and it "
                        "was flagged as a false positive -- but the %s "
                        "context CAN be broken out of, so a finding "
                        "there can be sound" % (name, ctx, ctx))
        if problems:
            return False, "; ".join(problems)
        return True, ("the inert contexts (%s) were flagged as false "
                      "positives and the breakable ones (%s) were not"
                      % (", ".join(INERT), ", ".join(BREAKABLE)))
    finally:
        cv.stop_target(target)


# ------------------------------------------------------------------- teeth

#: The probes.  Each one presents the cross-validation's verdict logic
#: with EXACTLY ONE defect, so that the teeth cannot mask one another.
#:
#: MEASURED 2026-12-14: the first version put every defect in ONE
#: report, and the teeth masked each other -- with a scanner that
#: "did not run" in the report, the verdict rejected it for THAT
#: reason, so removing the inert-context half changed nothing the
#: probe could see.  A tooth that cannot be seen is not a tooth.
#:
#: THE POLARITY: exit 0 = the DEFECT was detected (the tool accepted
#: something it should have rejected); exit 1 = no defect.  A tooth
#: must not report the defect on the UNMUTATED tool, so the CONTROL's
#: exit code is 1.
_PROBE_A = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import cross_validate as cv

# The report is FINE except that one scanner produced NO output at
# all.  A scanner that did not run is not a scanner that found
# nothing, so the verdict must REJECT this report.
report = {
    "scanners": {
        "wapiti": {"ran": False, "parsed": False, "count": 0,
                   "error": "no output"},
        "dalfox": {"ran": True, "parsed": True, "count": 1},
        "nuclei": {"ran": True, "parsed": True, "count": 1},
    },
    "contexts": [
        {"context": "html", "scanners": {
            "wapiti": {"found": False},
            "dalfox": {"found": True, "findings": [
                {"payload": "<svg onload=alert(1)>"}]},
            "nuclei": {"found": True, "findings": [
                {"payload": "<svg onload=alert(1)>"}]}}},
        {"context": "title", "scanners": {
            "wapiti": {"found": False},
            "dalfox": {"found": True, "findings": [{"payload": "<svg>"}]},
            "nuclei": {"found": True, "findings": [{"payload": "<svg>"}]}}},
    ],
}
cv.annotate(report)
ok, problems = cv.verdict(report)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if ok else 1)
'''

_PROBE_B = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import cross_validate as cv

# The report is FINE except that the findings in the INERT context are
# not flagged.  The inert contexts are character data, so a finding
# there is a false positive BY CONSTRUCTION and must be flagged.
report = {
    "scanners": {
        "wapiti": {"ran": True, "parsed": True, "count": 1},
        "dalfox": {"ran": True, "parsed": True, "count": 1},
        "nuclei": {"ran": True, "parsed": True, "count": 1},
    },
    "contexts": [
        {"context": "title", "scanners": {
            "wapiti": {"found": True, "findings": [{"payload": "<svg>"}]},
            "dalfox": {"found": True, "findings": [{"payload": "<svg>"}]},
            "nuclei": {"found": True, "findings": [{"payload": "<svg>"}]}}},
    ],
}
cv.annotate(report)
ctx = report["contexts"][0]
unflagged = [n for n, g in (ctx.get("scanners") or {}).items()
             if g.get("found") and not g.get("false_positive")]
sys.stderr.write("UNFLAGGED=%s\n" % unflagged)
sys.exit(0 if unflagged else 1)
'''

_PROBE_C = r'''
import sys
sys.path.insert(0, "__SCRATCH_PATH__")
import cross_validate as cv

# The report is FINE except that a finding in a BREAKABLE context is
# flagged as a false positive.  The attribute and comment contexts
# CAN be broken out of, so a finding there can be sound and must not
# be called false.
report = {
    "scanners": {
        "wapiti": {"ran": True, "parsed": True, "count": 1},
        "dalfox": {"ran": True, "parsed": True, "count": 1},
        "nuclei": {"ran": True, "parsed": True, "count": 1},
    },
    "contexts": [
        {"context": "attr", "scanners": {
            "wapiti": {"found": True, "false_positive": True,
                       "findings": [{"payload": "\" onmouseover=alert(1)"}]},
            "dalfox": {"found": True, "false_positive": True,
                       "findings": [{"payload": "\" onmouseover=alert(1)"}]},
            "nuclei": {"found": True, "false_positive": True,
                       "findings": [{"payload": "\" onmouseover=alert(1)"}]}}},
    ],
}
ok, problems = cv.verdict(report)
sys.stderr.write("PROBLEMS=%s\n" % problems)
sys.exit(0 if ok else 1)
'''


def check_teeth():
    """The teeth.  Each mutation is caught; each control passes."""
    fired = []
    src = _read("cross_validate.py")

    def probe(mods, snippet):
        return _run_in(mods, snippet)

    # --- T1: the "the scanner actually ran" half is removed ---------
    #
    # A scanner that produced NO output at all must not be accepted as
    # "ran and found nothing".  Without this half the verdict accepts
    # a report in which one of the three scanners never ran, and the
    # cross-validation silently compares two scanners and calls it
    # three.
    t1_old = """    for name in SCANNERS:
        s = report.get("scanners", {}).get(name) or {}
        if not s.get("ran"):
            problems.append("%s did not run: %s"
                            % (name, s.get("error") or "no output"))"""
    t1_new = """    for name in ():
        s = report.get("scanners", {}).get(name) or {}
        if not s.get("ran"):
            problems.append("%s did not run: %s"
                            % (name, s.get("error") or "no output"))"""
    if t1_old not in src:
        return False, "the T1 mutation target is not in the source"
    t1_mod = src.replace(t1_old, t1_new)

    # The CONTROL: with the UNMUTATED tool the verdict REJECTS the
    # report -- a scanner that did not run -- so the probe exits 1.
    rc, out = probe({}, _PROBE_A)
    if rc == 2:
        return False, "the T1 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T1 CONTROL FAILED: the unmutated verdict "
                       "accepted a report whose scanner never ran:\n%s"
                       % out[-500:])
    rc, out = probe({"cross_validate": t1_mod}, _PROBE_A)
    if rc == 2:
        return False, "T1's mutation was NOT applied"
    if rc != 0:
        return False, ("T1 did NOT fire: with the 'the scanner ran' half "
                       "removed, a scanner that never ran was accepted:\n%s"
                       % out[-500:])
    fired.append("T1 (the scanner actually ran)")

    # --- T2: the "the inert contexts are false positives" half is
    #         removed ----------------------------------------------
    #
    # A finding in an INERT context -- <title>, <textarea>, a JSON body
    # -- is a false positive BY CONSTRUCTION: the element's content is
    # character data, so nothing can break out of it and reflected
    # markup can never execute.  Without this half the cross-validation
    # reports the inert findings as sound, which is the whole false
    # positive the cross-validation exists to catch.
    t2_old = """        inert = name in INERT_CONTEXTS
        for scanner, got in (ctx.get("scanners") or {}).items():
            if not got.get("found"):
                continue
            if inert:
                got["false_positive"] = True"""
    t2_new = """        inert = False
        for scanner, got in (ctx.get("scanners") or {}).items():
            if not got.get("found"):
                continue
            if inert:
                got["false_positive"] = True"""
    if t2_old not in src:
        return False, "the T2 mutation target is not in the source"
    t2_mod = src.replace(t2_old, t2_new)

    rc, out = probe({}, _PROBE_B)
    if rc == 2:
        return False, "the T2 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T2 CONTROL FAILED: the unmutated tool did "
                       "not flag the inert-context finding:\n%s"
                       % out[-500:])
    rc, out = probe({"cross_validate": t2_mod}, _PROBE_B)
    if rc == 2:
        return False, "T2's mutation was NOT applied"
    if rc != 0:
        return False, ("T2 did NOT fire: with the inert-context half "
                       "removed, the false positive was not flagged:\n%s"
                       % out[-500:])
    fired.append("T2 (the inert contexts)")

    # --- T3: the "the finding is EXPLOITABLE in its context" half is
    #         removed ----------------------------------------------
    #
    # The attribute and comment contexts CAN be broken out of: the
    # payload `" onmouseover=alert(1)` breaks out of a quoted
    # attribute value, and `-->` breaks out of an HTML comment.  So a
    # finding there can be SOUND, and calling it a false positive
    # would be the cross-validation crying wolf on a true positive.
    #
    # MEASURED 2026-12-14: the teeth must not be able to MASK one
    # another.  T2 removes the inert-context flag; T3 removes the
    # BREAKABLE-context refusal.  If both were removed, a report
    # could look right for the wrong reason, so each probe carries
    # EXACTLY ONE defect.
    t3_old = """            if got.get("found") and not inert:
                if got.get("false_positive"):
                    problems.append(
                        "%s reported a finding in the %s context and it "
                        "was flagged as a false positive, but the %s "
                        "context can be broken out of" % (scanner, name,
                                                          name))"""
    t3_new = """            if False:
                if got.get("false_positive"):
                    problems.append(
                        "%s reported a finding in the %s context and it "
                        "was flagged as a false positive, but the %s "
                        "context can be broken out of" % (scanner, name,
                                                          name))"""
    if t3_old not in src:
        return False, "the T3 mutation target is not in the source"
    t3_mod = src.replace(t3_old, t3_new)

    rc, out = probe({}, _PROBE_C)
    if rc == 2:
        return False, "the T3 control could not be run: %s" % out[-300:]
    if rc != 1:
        return False, ("the T3 CONTROL FAILED: the unmutated verdict "
                       "accepted a breakable-context finding flagged as "
                       "a false positive:\n%s" % out[-500:])
    rc, out = probe({"cross_validate": t3_mod}, _PROBE_C)
    if rc == 2:
        return False, "T3's mutation was NOT applied"
    if rc != 0:
        return False, ("T3 did NOT fire: with the exploitability half "
                       "removed, a true positive was accepted as a "
                       "false positive:\n%s" % out[-500:])
    fired.append("T3 (the exploitability half)")

    return True, ("all %d teeth fired: %s" % (len(fired), fired))
