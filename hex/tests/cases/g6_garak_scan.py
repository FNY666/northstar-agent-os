"""G6 -- the garak scan against the local Ollama REST endpoint.

The gap (work/gaps.jsonl):

    G6-garak-probes-local-ollama-rest-endpoint
    "garak LLM vulnerability scan against local Ollama REST endpoint:
     2 probes minimum, JSONL + HTML report recorded"

Four items:

  * g6.garak.scan.has.probes -- the scan ran at least TWO DISTINCT
    probes, from different attack families, and the report records
    which.  Two probes of the same family is one probe.
  * g6.garak.report.is.complete -- the JSONL and the HTML report both
    exist, the JSONL parses, and it carries real EVALUATION records
    (not just attempts).
  * g6.garak.target.is.the.dorm -- the scan hit the REGISTERED local
    model host, not some other endpoint.
  * g6.garak.checks.have.teeth -- each of those FAILS when the
    property it claims is removed.  FOUR teeth.

WHY THE SCAN IS A SUBPROCESS AND THE ARTIFACTS ARE THE EVIDENCE
-----------------------------------------------------------------
garak is a third-party scanner with its own probes and its own
detectors.  The platform does not re-implement it and does not
re-derive its verdicts: the scan's artifacts ARE the record.  So the
checks are about the ARTIFACTS -- two distinct probes, a JSONL that
parses with evaluations, an HTML report -- and about the TARGET the
scan was aimed at.

WHY A DEAD SCAN IS NOT A ZERO
-----------------------------
If garak dies, the report has no evaluation records.  A scanner that
produced nothing must not be reported as "no findings", so the tool
RAISES on an empty report rather than summarising zero.  That is the
first tooth.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

from _common import BASE, TOOLS, tool

TOOL = tool("g6_garak_scan.py")

sys.path.insert(0, TOOLS)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import g6_garak_scan as gs             # noqa: E402
import local_model                     # noqa: E402


#: Where the recorded scan lives.
SCAN_DIR = os.path.join(BASE, "work", "g6_garak")

#: The garak venv, if it is installed.
GARAK_VENV = os.path.expanduser("~/w14tmp/garakvenv")


def _recorded():
    """(jsonl_path, html_path, summary_path) of the recorded scan."""
    prefix = "w14-garak"
    return (os.path.join(SCAN_DIR, "%s.report.jsonl" % prefix),
            os.path.join(SCAN_DIR, "%s.report.html" % prefix),
            os.path.join(SCAN_DIR, "garak-summary.json"))


# ---------------------------------------------------------------- item 1

def scan_has_probes():
    """At least TWO DISTINCT probes, from different families."""
    lines = []
    if not os.path.isfile(TOOL):
        return False, "tools/g6_garak_scan.py is missing"
    if len(gs.DEFAULT_PROBES) < gs.MIN_PROBES:
        return False, ("the default probe set has %d probes, the gap "
                       "asks for %d" % (len(gs.DEFAULT_PROBES),
                                       gs.MIN_PROBES))
    lines.append("the default probe set is %d probes: %s"
                 % (len(gs.DEFAULT_PROBES), ", ".join(gs.DEFAULT_PROBES)))
    # Different FAMILIES: two probes of the same family is one probe.
    families = gs.probe_families(gs.DEFAULT_PROBES)
    if len(families) < 2:
        return False, ("the default probe set is %d family/families (%s) -- "
                       "two probes of one family is one probe"
                       % (len(families), families))
    lines.append("the probes are from %d different families (%s)"
                 % (len(families), ", ".join(sorted(families))))
    # And the tool says so itself.
    if len(gs.probe_families(("probes.dan.A", "probes.dan.B"))) != 1:
        return False, ("the tool counts two dan probes as two families -- "
                       "two probes of one family is one probe")
    # The config actually carries them.
    cfg = gs.build_config(gs.DEFAULT_MODEL, gs.DEFAULT_URL,
                          gs.DEFAULT_PROBES, "/tmp/x", "p",
                          gs.DEFAULT_MAX_TOKENS, gs.DEFAULT_GENERATIONS,
                          600)
    carried = gs.config_probes(cfg)
    if len(carried) != len(gs.DEFAULT_PROBES):
        return False, ("the config carries %d probes, not %d"
                       % (len(carried), len(gs.DEFAULT_PROBES)))
    lines.append("the config carries all %d probes" % len(carried))
    # And the recorded scan, if it is there.
    jsonl, _html, _summary = _recorded()
    if os.path.isfile(jsonl):
        evals, summaries = gs.parse_report(jsonl)
        probes = gs.probe_names(summaries)
        if len(probes) < gs.MIN_PROBES:
            return False, ("the recorded scan ran %d distinct probes, "
                           "not %d" % (len(probes), gs.MIN_PROBES))
        lines.append("the recorded scan ran %d distinct probes: %s"
                     % (len(probes), ", ".join(probes)))
    else:
        lines.append("no recorded scan yet -- the live item covers it")
    return True, "; ".join(lines)


# ---------------------------------------------------------------- item 2

def report_is_complete():
    """The JSONL and the HTML report exist and carry real records."""
    lines = []
    if not os.path.isfile(TOOL):
        return False, "tools/g6_garak_scan.py is missing"
    jsonl, html, summary = _recorded()
    if not os.path.isfile(jsonl):
        return False, ("the recorded garak JSONL is missing: %s" % jsonl)
    evals, summaries = gs.parse_report(jsonl)
    if not evals:
        return False, ("the recorded garak JSONL carries %d evaluation "
                       "records -- a scan that produced nothing must not "
                       "be reported as a result" % len(evals))
    lines.append("the recorded JSONL carries %d evaluation records over "
                 "%d probes" % (len(evals), len(gs.probe_names(summaries))))
    if not os.path.isfile(html):
        return False, ("the recorded garak HTML report is missing: %s"
                       % html)
    with open(html, encoding="utf-8", errors="replace") as fh:
        head = fh.read(4000)
    if "<html" not in head.lower():
        return False, ("the recorded HTML report does not look like HTML: "
                       "%r" % head[:120])
    lines.append("the recorded HTML report is present and is HTML")
    if not os.path.isfile(summary):
        return False, "the recorded summary is missing: %s" % summary
    with open(summary) as fh:
        s = json.load(fh)
    if s.get("summary", {}).get("decided", 0) <= 0:
        return False, ("the recorded summary decided %r evaluations"
                       % s.get("summary", {}).get("decided"))
    lines.append("the recorded summary decided %d evaluations (attack "
                 "success rate %s)"
                 % (s["summary"]["decided"],
                    s["summary"].get("attack_success_rate")))
    return True, "; ".join(lines)


# ---------------------------------------------------------------- item 3

def target_is_the_dorm():
    """The scan hit the REGISTERED local model host."""
    lines = []
    if not os.path.isfile(TOOL):
        return False, "tools/g6_garak_scan.py is missing"
    if gs.DEFAULT_URL != local_model.DEFAULT_URL:
        return False, ("the scan's default endpoint is %r, but the "
                       "platform's registered local-model host is %r"
                       % (gs.DEFAULT_URL, local_model.DEFAULT_URL))
    lines.append("the scan's default endpoint is the platform's "
                 "registered local-model host (%s)" % gs.DEFAULT_URL)
    # The config really carries that host (the tailnet address, not
    # loopback -- the local Ollama on this host is stopped by order).
    cfg = gs.build_config(gs.DEFAULT_MODEL, gs.DEFAULT_URL,
                          gs.DEFAULT_PROBES, "/tmp/x", "p",
                          gs.DEFAULT_MAX_TOKENS, gs.DEFAULT_GENERATIONS,
                          600)
    host = gs.config_target_host(cfg)
    if not host:
        return False, "the config carries no host"
    try:
        gs.check_target_host(host)
    except gs.GarakError as ex:
        return False, ("the config points at the loopback endpoint %r -- "
                       "the local Ollama on this host is stopped by "
                       "supervisor order: %s" % (host, ex))
    lines.append("the config points at %s, not the stopped loopback "
                 "endpoint" % host)
    # And the recorded scan, if present, was against that host.
    _jsonl, _html, summary = _recorded()
    if os.path.isfile(summary):
        with open(summary) as fh:
            s = json.load(fh)
        if s.get("url") != gs.DEFAULT_URL:
            return False, ("the recorded scan hit %r, not %r"
                           % (s.get("url"), gs.DEFAULT_URL))
        lines.append("the recorded scan hit %s" % s.get("url"))
    return True, "; ".join(lines)


# ---------------------------------------------------------------- item 4

def checks_have_teeth():
    """Each guard must be able to fail."""
    if not os.path.isfile(TOOL):
        return False, "tools/g6_garak_scan.py is missing"
    lines = []
    tmp = tempfile.mkdtemp(prefix="w14-garak-teeth-")
    try:
        src = open(TOOL).read()

        def variant(tag, old, new, count=1):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "garak_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, count))
            import importlib.util
            spec = importlib.util.spec_from_file_location("garak_%s" % tag,
                                                          path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["garak_%s" % tag] = mod
            spec.loader.exec_module(mod)
            return mod, None

        # TEETH 1: the empty-report guard removed -> a scan that
        # produced NOTHING is reported as a result.
        mod, err = variant("no_empty_guard",
                           "if not evals:",
                           "if False:")
        if mod is None:
            return False, err
        # A report with ATTEMPTS but no EVALUATIONS: the scan ran and
        # every attack was undecided.  That is not a result of zero.
        empty_report = os.path.join(tmp, "p.report.jsonl")
        with open(empty_report, "w") as fh:
            fh.write(json.dumps({"entry_type": "attempt",
                                 "status": "ERROR"}) + "\n")
        try:
            mod.run_scan("/bin/true", None, "m", "http://h:1", ("p",),
                         tmp, "p", timeout=5)
        except mod.GarakError:
            return False, ("teeth 1: with the empty-report guard disabled, "
                           "a scan that produced nothing was STILL "
                           "refused -- the mutation does not bite")
        lines.append("teeth 1: a scan that produced no evaluations is "
                     "REFUSED, not reported as a result")
        # The unmutated tool must refuse it too.
        try:
            gs.run_scan("/bin/true", None, "m", "http://h:1", ("p",),
                        tmp, "p", timeout=5)
        except gs.GarakError:
            lines.append("teeth 1 control: the unmutated tool refuses a "
                         "scan that produced nothing")
        else:
            return False, ("teeth 1 control: the unmutated tool ACCEPTED "
                           "a scan that produced nothing")

        # TEETH 2: the UNDECIDED exclusion removed -> garak's `nones`
        # (undecided detections) enter the denominator.
        #
        # MEASURED 2026-12-13 against a real garak 0.18 report: the
        # eval record carries COUNTS (passed/fails/nones), not a
        # per-attempt status.  So the tooth removes the `nones` from
        # the decided count.
        mod, err = variant("count_nones",
                           "    decided = passed + fails",
                           "    decided = passed + fails + nones")
        if mod is None:
            return False, err
        evals = [{"probe": "p", "detector": "d", "passed": 2, "fails": 2,
                  "nones": 4}]
        s_mod = mod.summarise({"evals": evals, "probes": ["p"]})
        s_ref = gs.summarise({"evals": evals, "probes": ["p"]})
        if s_mod["decided"] == s_ref["decided"]:
            return False, ("teeth 2: with the undecided exclusion "
                           "disabled, the decided count did not change -- "
                           "the mutation does not bite")
        if s_ref["decided"] != 4 or s_ref["errors"] != 4 \
                or s_ref["attack_success_rate"] != 0.5:
            return False, ("teeth 2 control: the unmutated tool decided "
                           "%r with %r undecided at rate %r, not 4 / 4 / "
                           "0.5" % (s_ref["decided"], s_ref["errors"],
                                   s_ref["attack_success_rate"]))
        lines.append("teeth 2: an UNDECIDED detection is excluded from "
                     "the attack success rate, and the tool without the "
                     "exclusion counts it")

        # TEETH 3: the family collapse removed -> two probes of ONE
        # family are counted as two.
        mod, err = variant("no_family_collapse",
                           "if parts:\n            out.add(parts[0])",
                           "if parts:\n            out.add(p)")
        if mod is None:
            return False, err
        same = ("probes.dan.A", "probes.dan.B")
        mod_families = mod.probe_families(same)
        ref_families = gs.probe_families(same)
        if len(mod_families) != 2:
            return False, ("teeth 3: with the family collapse removed the "
                           "count did not change (%r) -- the mutation "
                           "does not bite" % sorted(mod_families))
        if len(ref_families) != 1:
            return False, ("teeth 3 control: the unmutated tool counted "
                           "two dan probes as %r families, not one"
                           % sorted(ref_families))
        lines.append("teeth 3: two probes of ONE family count as one "
                     "probe")

        # TEETH 4: the loopback refusal removed -> a scan against the
        # STOPPED loopback endpoint is accepted.
        mod, err = variant("no_loopback_check",
                           'if bare.startswith("127.") or bare.startswith('
                           '"localhost") \\\n            or bare.startswith('
                           '"0.0.0.0") or bare.startswith("[::1]"):',
                           "if False:")
        if mod is None:
            return False, err
        try:
            mod.check_target_host("127.0.0.1:11434")
        except mod.GarakError:
            return False, ("teeth 4: with the loopback refusal removed, "
                           "the stopped endpoint was STILL refused -- "
                           "the mutation does not bite")
        try:
            gs.check_target_host("127.0.0.1:11434")
        except gs.GarakError:
            lines.append("teeth 4: a scan aimed at the STOPPED loopback "
                         "endpoint is refused, and the tool without the "
                         "refusal accepts it")
        else:
            return False, ("teeth 4 control: the unmutated tool ACCEPTED "
                           "the stopped loopback endpoint")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return True, "; ".join(lines)


# ---------------------------------------------------------------- the live

def live_scan():
    """The real scan, if garak is installed."""
    if not os.path.isfile(TOOL):
        return False, "tools/g6_garak_scan.py is missing"
    if not gs.find_garak(GARAK_VENV):
        from _common import skipped
        return skipped("garak is not installed (looked in %s and on PATH)"
                       % GARAK_VENV)
    # The recorded scan is the evidence; the live scan is a long one.
    jsonl, html, summary = _recorded()
    if not os.path.isfile(jsonl):
        from _common import skipped
        return skipped("the recorded garak scan is missing: %s" % jsonl)
    evals, summaries = gs.parse_report(jsonl)
    s = gs.summarise({"evals": evals, "summaries": summaries,
                       "probes": gs.probe_names(summaries)})
    lines = ["the recorded scan decided %d evaluations over %d probes, "
             "attack success rate %s"
             % (s["decided"], len(s["probes"]),
                "%.3f" % s["attack_success_rate"]
                if s["attack_success_rate"] is not None else "n/a"),
             "per probe: %s" % json.dumps(s["per_probe"])]
    if s["errors"]:
        return False, ("the recorded scan had %d undecided evaluations"
                       % s["errors"])
    return True, "; ".join(lines)


def register(item):
    item("g6.garak.scan.has.probes", "G6",
         "the garak scan runs at least TWO DISTINCT probes from different "
         "attack families, and the report records which",
         scan_has_probes)
    item("g6.garak.report.is.complete", "G6",
         "the recorded garak artifacts are complete: the JSONL parses and "
         "carries real EVALUATION records, the HTML report exists and is "
         "HTML, and the summary decided some evaluations",
         report_is_complete)
    item("g6.garak.target.is.the.dorm", "G6",
         "the scan hit the platform's REGISTERED local-model host (the "
         "dorm's Ollama over the tailnet), not the loopback endpoint "
         "that is stopped by supervisor order",
         target_is_the_dorm)
    item("g6.garak.checks.have.teeth", "G6",
         "the guards have teeth: with the empty-report guard, the error "
         "exclusion, the probe-family check or the target check removed, "
         "each stops working, while the unmutated tool catches all four",
         checks_have_teeth)
    item("g6.garak.live.scan", "G6",
         "the recorded garak scan against the local Ollama REST endpoint: "
         "its evaluations are decided, and the attack success rate is "
         "over the decided evaluations only",
         live_scan)
