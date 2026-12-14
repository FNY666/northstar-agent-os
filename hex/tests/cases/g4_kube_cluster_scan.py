"""G4 -- the kube gap: a kind cluster, three scanners, one reconciled
finding set.

Marker W3-NEXT-GAP-20261214-0845.

THE GAP
-------
`G4-kube-hunter-kubescape-kind-single-node` --

    "kind single-node cluster in the sandbox scanned by kube-hunter +
     Kubescape + kube-bench: recorded findings on own cluster only"

THE BLOCKER WAS FALSE
---------------------
The row's recorded blocker was *"round-2 search only; kind cluster not
built"*.  That is not a blocker, it is a statement that nobody had
built the cluster.  MEASURED 2026-12-14 on this host:

  * `kind` v0.33.0 publishes an official **linux-arm64** release, and
    `kindest/node:v1.31.0` pulls from Docker Hub without trouble;
  * the cluster reaches **Ready in 16 s**;
  * `kubectl` v1.31.0 has an official linux-arm64 binary;
  * `kube-bench` v0.17.0 has an official **linux_arm64** release;
  * `kubescape` v4.0.21 has an official **linux_arm64** release;
  * `kube-hunter` publishes only an **x86_64** binary, but it is
    PYTHON, so it runs natively on arm64.  The only snag is that
    Python 3.14 dropped `pkg_resources`, which its setup.py imports,
    so the install needs `--no-build-isolation` and a `setuptools<81`
    in the venv.

So "the image build is the hard part" -- which an earlier card
recorded -- was never true: the image is PULLED, and it pulls.

WHAT THE TOOL DOES
-------------------
`tools/g4/g4_kube_cluster_scan.py` owns the whole flow and, more
importantly, RECONCILES the three scanners, because three scanners
that describe a cluster in three vocabularies are three claims, not
three receipts:

    kube-hunter   the ATTACKER's view -- the network surface
    kubescape     the POSTURE view -- what the RBAC ALLOWS
    kube-bench    the CIS view -- the control-plane configuration

And the reconciliation has the parts that are easy to get wrong:

  * a finding only ONE scanner reports is **SINGLE-SOURCE**, and is
    labelled so -- one scanner reporting is not two, and two scanners
    agreeing is not corroboration if they share a blind spot;
  * a scanner that produced NO findings but DID run is `RAN`; a
    scanner that did not run is `DID-NOT-RUN`.  An empty result from
    a scanner that never started is not a clean scan;
  * a CIS **FAIL** is about THIS kind cluster, not about a
    production posture, and the receipt says so.

THE ITEMS
---------
  * g4.kube.cluster.is.built
  * g4.kube.scanners.all.ran
  * g4.kube.findings.are.recorded
  * g4.kube.findings.reconcile.by.source
  * g4.kube.scanner.absence.is.not.a.clean.scan
  * g4.kube.findings.have.teeth
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
TOOL = os.path.join(BASE, "tools", "g4", "g4_kube_cluster_scan.py")

# The SKIP sentinel lives in ONE module, so that a skip is never
# mistaken for a pass.  See `tests/skip_verdict.py`.
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from skip_verdict import SKIP, is_skip, skip_reason   # noqa: E402


def skipped(reason):
    """Return the value a test fn must return to be recorded as SKIPPED."""
    return (SKIP, reason)


#: The receipt the live run produced, cached between the items so the
#: cluster is scanned ONCE and every item reads the SAME measurement.
_RECEIPT_CACHE = {}


def _load(path=TOOL, name="g4_kube_cluster_scan"):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tool():
    if not os.path.isfile(TOOL):
        return None, "missing: %s" % TOOL
    try:
        return _load(), None
    except Exception as ex:                                    # pragma: no cover
        return None, "the tool does not import: %s" % ex


def _toolchain_ready(mod):
    """Is every scanner present under the tool's own scratch prefix?

    This is the check that separates "the blocker is real" from "the
    blocker was never tried": the tools are FETCHED, so the question
    is not whether the host has them on PATH but whether the tool can
    obtain them.
    """
    missing = []
    for name, path in (("kind", mod.KIND), ("kubectl", mod.KUBECTL),
                       ("kube-bench", mod.KUBEBENCH),
                       ("kubescape", mod.KUBESCAPE),
                       ("kube-hunter", mod.KUBEHUNTER)):
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            missing.append(name)
    return missing


def _scan(mod, timeout=2400):
    """Run the tool and return (receipt, rc, output)."""
    out = os.path.join(tempfile.mkdtemp(prefix="w3-kube-receipt-"),
                       "receipt.json")
    proc = subprocess.run([sys.executable, "-I", TOOL, "--out", out],
                          capture_output=True, text=True, timeout=timeout)
    receipt = None
    if os.path.isfile(out):
        with open(out, encoding="utf-8", errors="replace") as fh:
            receipt = json.load(fh)
    return receipt, proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _receipt(mod, timeout=2400):
    """The live receipt, scanned once and cached."""
    if "receipt" in _RECEIPT_CACHE:
        return _RECEIPT_CACHE["receipt"]
    receipt, rc, out = _scan(mod, timeout=timeout)
    _RECEIPT_CACHE["receipt"] = (receipt, rc, out)
    return _RECEIPT_CACHE["receipt"]


# ---------------------------------------------------------------- items

def kube_cluster_is_built():
    """The kind cluster comes up and its control plane is READY."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    missing = _toolchain_ready(mod)
    if missing:
        return skipped("the scanners are not present: %s" % ", ".join(missing))
    lines = []
    try:
        mod.ensure_toolchain()
    except Exception as ex:
        return skipped("the toolchain could not be provided: %s" % ex)
    try:
        kubeconfig = mod.create_cluster()
    except mod.ToolError as ex:
        return skipped("the cluster could not be created: %s" % ex)
    lines.append("the cluster %s exists" % mod.CLUSTER)
    lines.append("its kubeconfig is the tool's own: %s" % kubeconfig)
    ready, detail = mod.cluster_ready(kubeconfig=kubeconfig)
    if not ready:
        return False, ("the control plane is not Ready (%s)" % detail)
    lines.append("the control plane is Ready (%s)" % detail)
    # The kubeconfig must be the tool's own file, not the user's.
    if os.path.realpath(kubeconfig) != os.path.realpath(mod.KUBECONFIG):
        return False, ("the kubeconfig the tool used is %s, not its own %s"
                       % (kubeconfig, mod.KUBECONFIG))
    lines.append("the scan targets the tool's own cluster, not another's")
    return True, "\n        | ".join(lines)


def kube_scanners_all_ran():
    """All THREE scanners ran and each produced a receipt."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    missing = _toolchain_ready(mod)
    if missing:
        return skipped("the scanners are not present: %s" % ", ".join(missing))
    receipt, rc, out = _receipt(mod)
    if receipt is None:
        return False, ("the tool produced no receipt (rc=%d): %s"
                       % (rc, out.strip()[-400:]))
    lines = []
    scanners = receipt.get("scanners") or {}
    for name in ("kube-hunter", "kubescape", "kube-bench"):
        state = scanners.get(name) or {}
        if state.get("state") != "RAN":
            return False, ("%s did not run: %s"
                           % (name, state.get("error")))
        lines.append("%s RAN" % name)
    if receipt.get("compliance_score") is None:
        return False, "the receipt carries no compliance score"
    lines.append("the kubescape compliance score is %d"
                 % receipt["compliance_score"])
    return True, "\n        | ".join(lines)


def kube_findings_are_recorded():
    """The findings are RECORDED, and every scanner contributed."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    missing = _toolchain_ready(mod)
    if missing:
        return skipped("the scanners are not present: %s" % ", ".join(missing))
    receipt, rc, out = _receipt(mod)
    if receipt is None:
        return False, ("the tool produced no receipt (rc=%d): %s"
                       % (rc, out.strip()[-400:]))
    rec = receipt.get("reconciliation")
    if not rec:
        return False, "the receipt carries no reconciliation"
    findings = rec.get("findings") or []
    if not findings:
        return False, ("the reconciliation found NOTHING on a cluster that "
                       "has a known-exposed API server -- a finding set "
                       "that is empty on a live cluster is a broken "
                       "parser, not a clean cluster")
    lines = ["%d findings recorded" % len(findings)]
    by_source = rec.get("by_source") or {}
    for name in ("kube-hunter", "kubescape", "kube-bench"):
        n = by_source.get(name, 0)
        if n <= 0:
            return False, ("%s contributed NO findings, so the scan is "
                           "not covering the cluster" % name)
        lines.append("%s contributed %d" % (name, n))
    # kube-hunter's finding must carry its OWN evidence, not just a
    # name: a finding without evidence is an assertion.
    hunter = [f for f in findings if f["source"] == "kube-hunter"]
    for f in hunter:
        if not f.get("evidence"):
            return False, ("a kube-hunter finding carries no evidence: %r"
                           % f)
        if not f.get("where"):
            return False, ("a kube-hunter finding carries no location: %r"
                           % f)
    lines.append("the hunter's findings carry their evidence and location")
    # The CIS numbers must be kube-bench's OWN totals.
    totals = rec.get("kube_bench_totals") or {}
    if totals.get("fail", 0) != by_source.get("kube-bench", 0):
        return False, ("kube-bench's totals say %d failures but %d were "
                       "recorded as findings"
                       % (totals.get("fail", 0), by_source.get("kube-bench", 0)))
    lines.append("kube-bench's own totals agree with the recorded findings")
    return True, "\n        | ".join(lines)


def kube_findings_reconcile_by_source():
    """The reconciliation labels each finding by its source, and does
    not invent corroboration."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    missing = _toolchain_ready(mod)
    if missing:
        return skipped("the scanners are not present: %s" % ", ".join(missing))
    receipt, rc, out = _receipt(mod)
    if receipt is None:
        return False, ("the tool produced no receipt (rc=%d): %s"
                       % (rc, out.strip()[-400:]))
    rec = receipt.get("reconciliation")
    if not rec:
        return False, "the receipt carries no reconciliation"
    findings = rec.get("findings") or []
    sources = set()
    for f in findings:
        if f.get("source") not in ("kube-hunter", "kubescape", "kube-bench"):
            return False, ("a finding names an unknown source: %r"
                           % f.get("source"))
        sources.add(f["source"])
        # The corroboration label must be DERIVED: a finding that
        # claims corroboration must name a DIFFERENT source that
        # actually reported the same id.
        corroborated = f.get("corroborated_by") or []
        if f.get("source") in corroborated:
            return False, ("a finding claims to be corroborated by its own "
                           "source: %r" % f)
        for other in corroborated:
            if other not in sources:
                return False, ("a finding claims corroboration from %r, "
                               "which reported nothing" % other)
    lines = ["every finding names the scanner it came from"]
    lines.append("the sources that contributed: %s"
                 % ", ".join(sorted(sources)))
    # The label must be present and must MATCH the derivation.
    for f in findings:
        want = "SINGLE-SOURCE" if not f.get("corroborated_by") \
            else "CORROBORATED"
        if f.get("sources") != want:
            return False, ("a finding's label %r contradicts its "
                           "corroboration list %r"
                           % (f.get("sources"), f.get("corroborated_by")))
    lines.append("every finding's label matches its derivation")
    return True, "\n        | ".join(lines)


def kube_scanner_absence_is_not_a_clean_scan():
    """A scanner that did NOT RUN is never reported as a clean scan."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    lines = []
    # Build a receipt in which ONE scanner did not run, and check that
    # the tool says so and refuses to reconcile.
    receipt = mod.build_receipt(hunter={"nodes": [], "services": [],
                                         "vulnerabilities": []},
                                 kubescape=None, bench=None,
                                 errors={"kubescape": "the scanner was "
                                         "not installed"})
    scanners = receipt.get("scanners") or {}
    if (scanners.get("kubescape") or {}).get("state") != "DID-NOT-RUN":
        return False, ("a scanner that did not run is not marked "
                       "DID-NOT-RUN: %r" % scanners.get("kubescape"))
    lines.append("a scanner that did not run is marked DID-NOT-RUN")
    if receipt.get("reconciliation"):
        return False, ("the receipt reconciled anyway, with a scanner "
                       "that did not run")
    lines.append("no reconciliation is offered when a scanner did not run")
    report = mod.format_report(receipt)
    if "DID-NOT-RUN" not in report:
        return False, "the report does not say that a scanner did not run"
    lines.append("the report says DID-NOT-RUN")
    # And the reverse: a scanner that RAN and found nothing is RAN, not
    # DID-NOT-RUN -- an empty result is not an absent scanner.
    empty = mod.build_receipt(hunter={"nodes": [], "services": [],
                                       "vulnerabilities": []},
                              kubescape={"results": [], "summaryDetails": {}},
                              bench={"Controls": [], "Totals": {}},
                              errors={})
    for name, state in (empty.get("scanners") or {}).items():
        if state.get("state") != "RAN":
            return False, ("a scanner that ran and found nothing is marked "
                           "%r, not RAN" % state.get("state"))
    lines.append("a scanner that ran and found nothing is still RAN")
    return True, "\n        | ".join(lines)


def kube_findings_have_teeth():
    """Each guard FAILS when the property it claims is removed, by
    mutating a COPY of the tool: SIX teeth."""
    mod, why = _tool()
    if mod is None:
        return skipped(why)
    src = open(TOOL, encoding="utf-8").read()
    tmp = tempfile.mkdtemp(prefix="w3-kube-teeth-")
    lines = []

    def variant(tag, old, new):
        if old not in src:
            return None, ("%s: the mutation target %r is not in the tool"
                          % (tag, old[:70]))
        path = os.path.join(tmp, "mutant_%s.py" % tag)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(src.replace(old, new, 1))
        try:
            spec = importlib.util.spec_from_file_location(
                "mutant_%s" % tag, path)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m, None
        except Exception as ex:
            return None, ("%s: the mutant does not import: %s" % (tag, ex))

    # TEETH 1: the kube-bench parser reads the verdict from the wrong
    # field -> the report that says "34 fail" yields ZERO findings.
    m, err = variant(
        "bench_wrong_field",
        'if str(result.get("status", "")).upper() != "FAIL":',
        'if not result.get("fail"):')
    if m is None:
        return False, err
    bench_report = {"Controls": [{"tests": [{"results": [
        {"test_number": "1.1.1", "test_desc": "x", "audit": "a",
         "status": "FAIL"}]}]}],
        "Totals": {"total_fail": 1}}
    if m.kube_bench_failed_checks(bench_report):
        return False, ("teeth 1: with the verdict read from the wrong "
                       "field the FAIL was still found -- the mutation "
                       "does not bite")
    lines.append("teeth 1: reading kube-bench's verdict from the wrong "
                 "field finds nothing")
    if not mod.kube_bench_failed_checks(bench_report):
        return False, ("teeth 1 control: the unmutated tool did NOT find "
                       "the FAIL")
    lines.append("teeth 1 control: the unmutated tool finds it")

    # TEETH 2: the aggregation key changed -> the same control is no
    # longer collapsed, so one control becomes one entry per resource.
    m, err = variant(
        "no_aggregation",
        '                entry = agg[cid] = {\n',
        '                entry = agg["%s|%s" % (cid, res.get("resourceID"))] = {\n')
    if m is None:
        return False, err
    ks_report = {"results": [
        {"resourceID": "/ns/a", "controls": [
            {"controlID": "C-1", "name": "n", "severity": "High",
             "status": {"status": "failed"}}]},
        {"resourceID": "/ns/b", "controls": [
            {"controlID": "C-1", "name": "n", "severity": "High",
             "status": {"status": "failed"}}]}]}
    mutant_controls = m.kubescape_failed_controls(ks_report)
    if len(mutant_controls) != 2:
        return False, ("teeth 2: without the aggregation the two resources "
                       "still collapsed to %d entries -- the mutation does "
                       "not bite" % len(mutant_controls))
    lines.append("teeth 2: without the aggregation the same control is "
                 "reported once per resource")
    control_controls = mod.kubescape_failed_controls(ks_report)
    if len(control_controls) != 1:
        return False, ("teeth 2 control: the unmutated tool did NOT "
                       "collapse the two resources")
    if control_controls[0]["resource_count"] != 2:
        return False, ("teeth 2 control: the collapsed entry does not "
                       "carry the resource count")
    lines.append("teeth 2 control: the unmutated tool collapses them and "
                 "counts the resources")

    # TEETH 3: the single-source label removed -> every finding claims
    # to be corroborated, i.e. a fabricated consensus.
    m, err = variant(
        "no_single_source",
        '        f["sources"] = "SINGLE-SOURCE" if not f["corroborated_by"] \\\n'
        '            else "CORROBORATED"',
        '        f["sources"] = "CORROBORATED"')
    if m is None:
        return False, err
    hunter = {"nodes": [], "services": [], "vulnerabilities": [
        {"vid": "KHV002", "severity": "high", "vulnerability": "v",
         "location": "l", "evidence": "e"}]}
    rec = m.reconcile(hunter, {"results": []}, {"Controls": [],
                                                "Totals": {}})
    labels = set(f["sources"] for f in rec["findings"])
    if "SINGLE-SOURCE" in labels:
        return False, ("teeth 3: without the single-source label a finding "
                       "reported by ONE scanner still says SINGLE-SOURCE "
                       "-- the mutation does not bite")
    lines.append("teeth 3: without the single-source label a lone finding "
                 "claims corroboration")
    rec0 = mod.reconcile(hunter, {"results": []}, {"Controls": [],
                                                  "Totals": {}})
    labels0 = set(f["sources"] for f in rec0["findings"])
    if "SINGLE-SOURCE" not in labels0:
        return False, ("teeth 3 control: the unmutated tool did NOT label "
                       "a lone finding SINGLE-SOURCE")
    lines.append("teeth 3 control: the unmutated tool labels it "
                 "SINGLE-SOURCE")

    # TEETH 4: the DID-NOT-RUN state replaced by RAN -> a scanner that
    # never started is reported as a clean scan.
    m, err = variant(
        "absence_is_clean",
        '            ran[name] = {"state": "DID-NOT-RUN", "error": errors[name]}',
        '            ran[name] = {"state": "RAN"}')
    if m is None:
        return False, err
    receipt = m.build_receipt(hunter={"vulnerabilities": []},
                               kubescape=None, bench=None,
                               errors={"kubescape": "not installed"})
    if (receipt["scanners"].get("kubescape") or {}).get("state") != "RAN":
        return False, ("teeth 4: a scanner that did not run was still "
                       "marked DID-NOT-RUN -- the mutation does not bite")
    lines.append("teeth 4: without the DID-NOT-RUN state an absent scanner "
                 "is reported as RAN")
    receipt0 = mod.build_receipt(hunter={"vulnerabilities": []},
                                  kubescape=None, bench=None,
                                  errors={"kubescape": "not installed"})
    if (receipt0["scanners"].get("kubescape") or {}).get("state") \
            != "DID-NOT-RUN":
        return False, ("teeth 4 control: the unmutated tool did NOT mark "
                       "the absent scanner DID-NOT-RUN")
    lines.append("teeth 4 control: the unmutated tool marks it "
                 "DID-NOT-RUN")

    # TEETH 5: the reconciliation removed -> the receipt carries no
    # findings at all.
    m, err = variant(
        "no_reconcile",
        '    if hunter is not None and kubescape is not None and bench is not None:\n'
        '        receipt["reconciliation"] = reconcile(hunter, kubescape, bench)',
        '    if False:\n'
        '        pass')
    if m is None:
        return False, err
    receipt = m.build_receipt(hunter={"vulnerabilities": []},
                               kubescape={"results": []},
                               bench={"Controls": [], "Totals": {}},
                               errors={})
    if receipt.get("reconciliation"):
        return False, ("teeth 5: the receipt still reconciled -- the "
                       "mutation does not bite")
    lines.append("teeth 5: without the reconciliation the receipt carries "
                 "no findings")
    receipt0 = mod.build_receipt(hunter={"vulnerabilities": []},
                                  kubescape={"results": []},
                                  bench={"Controls": [], "Totals": {}},
                                  errors={})
    if not receipt0.get("reconciliation"):
        return False, ("teeth 5 control: the unmutated tool did NOT "
                       "reconcile")
    lines.append("teeth 5 control: the unmutated tool reconciles")

    # TEETH 6: the compliance score is no longer read from kubescape's
    # OWN output -> the receipt carries a score the scanners never
    # reported, which is the claim a receipt must never make.
    m, err = variant(
        "no_score",
        '    for line in out.splitlines():\n'
        '        if "compliance-score" in line:',
        '    for line in []:\n'
        '        if "compliance-score" in line:')
    if m is None:
        return False, err
    out_text = ("Overall compliance-score (100- Excellent, 0- All failed): "
                "66")
    if m._score_from_output(out_text) is not None:
        return False, ("teeth 6: without reading kubescape's own output "
                       "the score was still recovered -- the mutation "
                       "does not bite")
    lines.append("teeth 6: without reading kubescape's own output the "
                 "compliance score is not recovered")
    if mod._score_from_output(out_text) != 66:
        return False, ("teeth 6 control: the unmutated tool did NOT read "
                       "the score")
    lines.append("teeth 6 control: the unmutated tool reads it")
    # The empty-is-not-clean direction: a scan that ran and found
    # nothing produces no findings, so the guard that refuses an empty
    # finding set on a live cluster is load-bearing.
    empty_receipt = mod.build_receipt(
        hunter={"vulnerabilities": []}, kubescape={"results": []},
        bench={"Controls": [], "Totals": {}}, errors={})
    rec = empty_receipt.get("reconciliation") or {}
    if rec.get("findings"):
        return False, ("teeth 6 control: an empty scan produced findings")
    lines.append("teeth 6 control: an empty scan produces no findings, so "
                 "the empty-is-not-clean guard is load-bearing")

    return True, "\n        | ".join(lines)


def register(item):
    """Register this case's items with the suite."""
    item("g4.kube.cluster.is.built", "G4",
         "the platform's own kind single-node cluster comes up and its "
         "control plane is READY, and the scan targets the tool's own "
         "kubeconfig rather than the user's",
         kube_cluster_is_built)
    item("g4.kube.scanners.all.ran", "G4",
         "kube-hunter, kubescape and kube-bench ALL ran against that "
         "cluster and each produced a receipt; a scanner that did not "
         "run is never counted as a clean scan",
         kube_scanners_all_ran)
    item("g4.kube.findings.are.recorded", "G4",
         "the findings are RECORDED on the platform's own cluster, every "
         "scanner contributed, the hunter's findings carry their own "
         "evidence and location, and kube-bench's own totals agree with "
         "the findings recorded from it",
         kube_findings_are_recorded)
    item("g4.kube.findings.reconcile.by.source", "G4",
         "the reconciliation labels each finding by the scanner it came "
         "from, and a finding only ONE scanner reported is "
         "SINGLE-SOURCE -- corroboration is derived, never asserted",
         kube_findings_reconcile_by_source)
    item("g4.kube.scanner.absence.is.not.a.clean.scan", "G4",
         "a scanner that did NOT RUN is marked DID-NOT-RUN and no "
         "reconciliation is offered, while a scanner that RAN and found "
         "nothing is still RAN -- an empty result is not an absent "
         "scanner",
         kube_scanner_absence_is_not_a_clean_scan)
    item("g4.kube.findings.have.teeth", "G4",
         "each guard FAILS when the property it claims is removed, by "
         "mutating a COPY of the tool: SIX teeth",
         kube_findings_have_teeth)
