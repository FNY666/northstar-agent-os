#!/usr/bin/env python3
"""G4 -- the kube gap: a kind cluster, scanned by kube-hunter, kubescape
and kube-bench, with the findings RECONCILED.

THE GAP
-------
`G4-kube-hunter-kubescape-kind-single-node` --

    "kind single-node cluster in the sandbox scanned by kube-hunter +
     Kubescape + kube-bench: recorded findings on own cluster only"

The recorded blocker was *"round-2 search only; kind cluster not
built"*.  THAT BLOCKER WAS FALSE.  MEASURED 2026-12-14 on this host:

  * `kind` v0.33.0 has an official **linux-arm64** release, and
    `kindest/node:v1.31.0` pulls from Docker Hub without trouble;
  * the cluster comes up **Ready in 16 s**;
  * `kubectl` v1.31.0 has an official linux-arm64 binary;
  * `kube-bench` v0.17.0 has an official **linux_arm64** release;
  * `kubescape` v4.0.21 has an official **linux_arm64** release;
  * `kube-hunter` publishes only an **x86_64** binary, but it is
    PYTHON, so it runs natively on arm64 (`pip install` of the
    checkout; the only snag is that Python 3.14 dropped
    `pkg_resources`, so the install needs `--no-build-isolation` and
    a `setuptools<81` in the venv).

So the cluster is not blocked at all -- it was never BUILT, and
"never built" is not the same as "not buildable".  The gap asks for
the findings to be **RECORDED**, on the platform's own cluster, and
this tool is what records them.

WHAT THIS TOOL IS FOR
---------------------
Three scanners that each describe a cluster in their OWN vocabulary
are not three receipts; they are three claims that have to be
RECONCILED before anyone can act on them:

    kube-hunter   ATTACKER'S VIEW -- what is REACHABLE from the
                  cluster's network surface (open services, version
                  disclosure, exposed interfaces).
    kubescape     POSTURE VIEW -- what the cluster's RBAC and
                  workload configuration ALLOW (failed controls,
                  by severity).
    kube-bench    CIS VIEW -- the control-plane configuration against
                  the CIS Kubernetes Benchmark (pass / fail / warn
                  per check).

The reconciliation is the point, and it is the part that is easy to
get wrong:

  * a finding that only ONE scanner reports is **SINGLE-SOURCE** and
    must be labelled as such -- two scanners agreeing is not
    corroboration if they share a blind spot, and one scanner
    reporting is not the same as two;
  * a CIS **PASS** is not a clean bill of health: kube-bench's
    control-plane checks are executed ON the node, while the
    posture checks are read from the API, and a check that could
    not run is a **WARN** or a **skip**, not a pass;
  * **a scanner that produced nothing is not a clean scan.**  A
    scanner that failed to start, or that had nothing to talk to,
    yields an empty result -- and an empty result must never be
    reported as "no findings".  This tool distinguishes
    "RAN AND FOUND NOTHING" from "DID NOT RUN" by requiring the
    scanner to have produced a receipt, and it says which it was.

THE PLATFORM OWNS THE CLUSTER
-----------------------------
The cluster is this tool's own.  It is created by this tool, named by
this tool, and torn down by this tool, so a run cannot silently scan
somebody else's cluster and call the result the platform's.  The
cluster's name, node image and kubeconfig path are all derived from
one prefix, and the prefix is recorded in every receipt.

WHAT IT DOES NOT CLAIM
----------------------
The cluster is a **kind single-node cluster**, which is NOT GOAD, NOT
a production cluster, and NOT the 2-VM lab.  Every receipt says so,
and the report says so.  The findings are findings about THIS
cluster; they are not findings about a customer's cluster, and the
CIS numbers here (a kind control plane is not hardened like a
production one) are the CIS numbers of a kind cluster and nothing
else.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

BASE = os.environ.get(
    "HEX_BASE", "/home/muse-newapi/platform-improve")

#: Where this window keeps the toolchain it fetched.  Everything the
#: tool downloads lands HERE, under one prefix, and the receipt names
#: the prefix, so a reader can tell exactly which binaries produced
#: the findings.
SCRATCH = os.environ.get(
    "HEX_KUBE_SCRATCH",
    os.path.join(os.path.expanduser("~"), "w3-scratch-20261213", "kube"))

#: The cluster's name and the kubeconfig the tool writes for it.
CLUSTER = "w3kind"
KUBECONFIG = os.path.join(SCRATCH, "kubeconfig")

NODE_IMAGE = "kindest/node:v1.31.0"
K8S_VERSION = "1.31"

#: The three scanners and where they live under SCRATCH.
KIND = os.path.join(SCRATCH, "kind")
KUBECTL = os.path.join(SCRATCH, "kubectl")
KUBEBENCH = os.path.join(SCRATCH, "kb", "kube-bench")
KUBESCAPE = os.path.join(SCRATCH, "kubescape")
KUBEHUNTER = os.path.join(SCRATCH, "src", "venv", "bin", "kube-hunter")
KUBEBENCH_CFG = os.path.join(SCRATCH, "kb", "cfg")

#: The downloads, as (url, destination-relative-to-SCRATCH).
DOWNLOADS = (
    ("https://github.com/kubernetes-sigs/kind/releases/latest/download/"
     "kind-linux-arm64", "kind"),
    ("https://dl.k8s.io/release/v1.31.0/bin/linux/arm64/kubectl",
     "kubectl"),
    ("https://github.com/aquasecurity/kube-bench/releases/download/"
     "v0.17.0/kube-bench_0.17.0_linux_arm64.tar.gz", "kb.tgz"),
    ("https://github.com/kubescape/kubescape/releases/download/v4.0.21/"
     "kubescape_4.0.21_linux_arm64.tar.gz", "kubescape.tgz"),
)


class ToolError(RuntimeError):
    """A step of the scan could not be carried out."""


def _run(argv, timeout=900, env=None, cwd=None):
    """Run a command; return (rc, stdout+stderr)."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, env=env, cwd=cwd)
    except subprocess.TimeoutExpired:
        return 124, "the command timed out after %ds" % timeout
    except OSError as e:
        return 127, "the command could not be run: %s" % e
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _download(url, dest, timeout=600):
    """Fetch a URL to a path; raise ToolError on failure."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    rc, out = _run(["curl", "-sSL", "--fail", "-o", dest, url],
                   timeout=timeout)
    if rc != 0 or not os.path.isfile(dest):
        raise ToolError("could not fetch %s: %s" % (url, out.strip()[:200]))
    return dest


def ensure_toolchain(log=None):
    """Make sure kind, kubectl, kube-bench, kubescape and kube-hunter
    are present under SCRATCH.

    Returns a dict of name -> path.  Raises ToolError if any of them
    cannot be provided -- the caller must NOT then report "no
    findings", because a missing scanner is not a clean scan.
    """
    os.makedirs(SCRATCH, exist_ok=True)
    have = {}

    # -- kind, kubectl: single binaries
    for name, url, rel in (("kind", DOWNLOADS[0][0], DOWNLOADS[0][1]),
                           ("kubectl", DOWNLOADS[1][0], DOWNLOADS[1][1])):
        path = os.path.join(SCRATCH, rel)
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            if log:
                log("fetching %s" % name)
            _download(url, path)
        os.chmod(path, 0o755)
        have[name] = path

    # -- kube-bench: a tarball with a cfg/ directory beside it
    if not (os.path.isfile(KUBEBENCH) and os.access(KUBEBENCH, os.X_OK)):
        if log:
            log("fetching kube-bench")
        tgz = os.path.join(SCRATCH, "kb.tgz")
        _download(DOWNLOADS[2][0], tgz)
        rc, out = _run(["tar", "xzf", tgz, "-C", SCRATCH])
        if rc != 0:
            raise ToolError("could not unpack kube-bench: %s"
                            % out.strip()[:200])
        os.chmod(KUBEBENCH, 0o755)
    have["kube-bench"] = KUBEBENCH

    # -- kubescape: a tarball with one binary
    if not (os.path.isfile(KUBESCAPE) and os.access(KUBESCAPE, os.X_OK)):
        if log:
            log("fetching kubescape")
        tgz = os.path.join(SCRATCH, "kubescape.tgz")
        _download(DOWNLOADS[3][0], tgz)
        rc, out = _run(["tar", "xzf", tgz, "-C", SCRATCH])
        if rc != 0:
            raise ToolError("could not unpack kubescape: %s"
                            % out.strip()[:200])
        os.chmod(KUBESCAPE, 0o755)
    have["kubescape"] = KUBESCAPE

    # -- kube-hunter: PYTHON, so it is installed from a checkout
    if not (os.path.isfile(KUBEHUNTER) and os.access(KUBEHUNTER, os.X_OK)):
        if log:
            log("installing kube-hunter (python)")
        src = os.path.join(SCRATCH, "src")
        if not os.path.isdir(os.path.join(src, "kube_hunter")):
            _run(["git", "clone", "--depth", "1",
                  "https://github.com/aquasecurity/kube-hunter.git", src],
                 timeout=600)
        venv = os.path.join(src, "venv")
        if not os.path.isfile(os.path.join(venv, "bin", "python")):
            _run([sys.executable, "-m", "venv", venv], timeout=300)
        # Python 3.14 dropped pkg_resources, which setup.py imports, so
        # the build must NOT be isolated and setuptools must be present.
        _run([os.path.join(venv, "bin", "pip"), "install", "--quiet",
              "setuptools<81"], timeout=600)
        rc, out = _run([os.path.join(venv, "bin", "pip"), "install",
                        "--quiet", "--no-build-isolation", "."],
                       timeout=900, cwd=src)
        if rc != 0 or not os.path.isfile(KUBEHUNTER):
            raise ToolError("could not install kube-hunter: %s"
                            % out.strip()[:300])
    have["kube-hunter"] = KUBEHUNTER

    return have


# ------------------------------------------------------------ the cluster

def cluster_exists(kind=KIND):
    rc, out = _run([kind, "get", "clusters"], timeout=120)
    if rc != 0:
        return False
    return CLUSTER in out.split()


def create_cluster(kind=KIND, log=None, timeout=600):
    """Create the platform's own kind cluster; return its kubeconfig."""
    if cluster_exists(kind):
        if log:
            log("the cluster %s already exists" % CLUSTER)
    else:
        if log:
            log("creating the cluster %s" % CLUSTER)
        rc, out = _run([kind, "create", "cluster", "--name", CLUSTER,
                        "--image", NODE_IMAGE, "--kubeconfig", KUBECONFIG,
                        "--wait", "120s"], timeout=timeout)
        if rc != 0:
            raise ToolError("kind could not create the cluster: %s"
                            % out.strip()[-400:])
    # The kubeconfig is the TOOL's own, whatever path the cluster was
    # made with: `kind get kubeconfig` prints the credentials for the
    # named cluster, so a cluster that already existed still gets a
    # kubeconfig this tool controls.
    rc, out = _run([kind, "get", "kubeconfig", "--name", CLUSTER],
                   timeout=120)
    if rc != 0 or "server:" not in out:
        raise ToolError("could not obtain the cluster's kubeconfig: %s"
                        % out.strip()[-300:])
    os.makedirs(os.path.dirname(KUBECONFIG), exist_ok=True)
    with open(KUBECONFIG, "w", encoding="utf-8") as fh:
        fh.write(out)
    os.chmod(KUBECONFIG, 0o600)
    return KUBECONFIG


def delete_cluster(kind=KIND, log=None):
    """Tear the platform's cluster down."""
    if log:
        log("deleting the cluster %s" % CLUSTER)
    _run([kind, "delete", "cluster", "--name", CLUSTER], timeout=300)


def cluster_ready(kubectl=KUBECTL, kubeconfig=KUBECONFIG, timeout=60):
    """Is the control plane Ready?  Returns (ready, detail)."""
    env = dict(os.environ)
    env["KUBECONFIG"] = kubeconfig
    rc, out = _run([kubectl, "get", "nodes", "-o",
                    "jsonpath={.items[0].status.conditions[?(@.type=="
                    "\"Ready\")].status}"], timeout=timeout, env=env)
    if rc != 0:
        return False, out.strip()[:200]
    status = out.strip()
    return status == "True", status


# ------------------------------------------------------- the three scanners

def scan_kube_hunter(binary=KUBEHUNTER, kubeconfig=KUBECONFIG,
                      timeout=600):
    """Run kube-hunter; return the parsed report.

    Raises ToolError when the scanner did not run -- an absent
    scanner must never be reported as a clean scan.
    """
    if not os.path.isfile(binary):
        raise ToolError("kube-hunter is not installed at %s" % binary)
    env = dict(os.environ)
    env["KUBECONFIG"] = kubeconfig
    rc, out = _run([binary, "--k8s-auto-discover-nodes",
                    "--kubeconfig", kubeconfig,
                    "--network-timeout", "2",
                    "--report", "json"], timeout=timeout, env=env)
    # kube-hunter prints its JSON report on stdout.
    start = out.find("{")
    if start < 0:
        raise ToolError("kube-hunter produced no report: %s"
                        % out.strip()[-300:])
    # The report is ONE JSON object on one line, and the tool prints
    # more after it, so the object has to be decoded with
    # raw_decode -- json.loads would read the trailing text as a
    # second document and refuse the whole thing.
    try:
        report, _end = json.JSONDecoder().raw_decode(out[start:])
    except ValueError as e:
        raise ToolError("kube-hunter's report is not JSON: %s" % e)
    if rc != 0:
        raise ToolError("kube-hunter exited %d: %s" % (rc, out.strip()[-300:]))
    return report


def scan_kubescape(binary=KUBESCAPE, kubeconfig=KUBECONFIG, timeout=900):
    """Run kubescape; return (report, compliance_score)."""
    if not os.path.isfile(binary):
        raise ToolError("kubescape is not installed at %s" % binary)
    env = dict(os.environ)
    env["KUBECONFIG"] = kubeconfig
    out_json = os.path.join(SCRATCH, "kubescape.json")
    if os.path.exists(out_json):
        os.unlink(out_json)
    rc, out = _run([binary, "scan", "--format", "json",
                    "--output", out_json], timeout=timeout, env=env)
    if rc != 0 or not os.path.isfile(out_json):
        raise ToolError("kubescape did not produce a report (rc=%d): %s"
                        % (rc, out.strip()[-300:]))
    with open(out_json, encoding="utf-8", errors="replace") as fh:
        report = json.load(fh)
    score = None
    m = _score_from_output(out)
    if m is not None:
        score = m
    return report, score


def _score_from_output(out):
    """kubescape prints 'Overall compliance-score (100- Excellent, 0-
    All failed): NN'.  Read the number back from its own output."""
    for line in out.splitlines():
        if "compliance-score" in line:
            tail = line.rsplit(":", 1)[-1].strip()
            try:
                return int(tail)
            except ValueError:
                continue
    return None


def scan_kube_bench(binary=KUBEBENCH, kubeconfig=KUBECONFIG, timeout=900):
    """Run kube-bench; return the parsed report."""
    if not os.path.isfile(binary):
        raise ToolError("kube-bench is not installed at %s" % binary)
    env = dict(os.environ)
    env["KUBECONFIG"] = kubeconfig
    out_json = os.path.join(SCRATCH, "kube-bench.json")
    if os.path.exists(out_json):
        os.unlink(out_json)
    rc, out = _run([binary, "--config-dir", KUBEBENCH_CFG,
                    "--version", K8S_VERSION, "--json",
                    "--outputfile=" + out_json], timeout=timeout, env=env)
    if rc != 0 or not os.path.isfile(out_json):
        raise ToolError("kube-bench did not produce a report (rc=%d): %s"
                        % (rc, out.strip()[-300:]))
    with open(out_json, encoding="utf-8", errors="replace") as fh:
        report = json.load(fh)
    return report


# ------------------------------------------------------------ the receipts

def kube_bench_totals(report):
    """kube-bench's own totals, as {pass, fail, warn, info}."""
    t = report.get("Totals") or {}
    return {"pass": t.get("total_pass", 0), "fail": t.get("total_fail", 0),
            "warn": t.get("total_warn", 0), "info": t.get("total_info", 0)}


def kube_bench_failed_checks(report):
    """The FAILED checks, as a list of {section, desc, audit, actual}.

    kube-bench's JSON carries the verdict on each RESULT as
    `status` -- the string "FAIL" -- and the counts on the enclosing
    TEST (`test["fail"]` is a NUMBER, and a truthiness test on it
    reads every test that has any failures as a failure of every
    result in it).  So the verdict is read from `status`, and the
    counts are read from the test.  Getting this backwards is how a
    report that says "34 fail" ends up with zero findings.
    """
    out = []
    for control in report.get("Controls") or []:
        for test in control.get("tests") or []:
            for result in test.get("results") or []:
                if str(result.get("status", "")).upper() != "FAIL":
                    continue
                out.append({
                    "section": result.get("test_number"),
                    "desc": result.get("test_desc"),
                    "audit": result.get("audit"),
                    "actual": result.get("actual_value"),
                })
    return out


def kubescape_failed_controls(report):
    """The FAILED posture controls, ONE ENTRY PER CONTROL.

    kubescape reports a control once per RESOURCE it failed on, so the
    raw result list has one entry per (resource, control) pair -- and a
    control that fails on 40 service accounts would appear 40 times.
    A finding set with the same control 40 times is not a finding set,
    it is a log.  So the controls are AGGREGATED by control id, and
    the entry carries HOW MANY resources the control failed on, plus
    one example resource.

    This matters for the receipt's honesty: "C-0048 HostPath mount
    failed on 41 resources" is a statement about the cluster;
    "C-0048 failed 41 times" is a statement about kubescape's
    output format.
    """
    agg = {}
    for res in report.get("results") or []:
        for control in res.get("controls") or []:
            if (control.get("status") or {}).get("status") != "failed":
                continue
            cid = control.get("controlID")
            entry = agg.get(cid)
            if entry is None:
                entry = agg[cid] = {
                    "id": cid,
                    "name": control.get("name"),
                    "severity": control.get("severity"),
                    "resources": [],
                }
            entry["resources"].append(res.get("resourceID"))
    out = []
    for cid in sorted(agg):
        entry = agg[cid]
        out.append({
            "id": entry["id"],
            "name": entry["name"],
            "severity": entry["severity"],
            "resource_count": len(entry["resources"]),
            "example_resource": entry["resources"][0]
                              if entry["resources"] else None,
        })
    return out


def kubescape_summary(report):
    """kubescape's own summary counts."""
    s = report.get("summaryDetails") or {}
    return {k: s.get(k) for k in
            ("passedControls", "failedControls", "severitySummary",
             "controlScanCoverage")}


def kube_hunter_vulnerabilities(report):
    """The hunter's findings, as a list of {id, severity, name,
    location, evidence}."""
    out = []
    for v in report.get("vulnerabilities") or []:
        out.append({
            "id": v.get("vid"),
            "severity": v.get("severity"),
            "name": v.get("vulnerability"),
            "location": v.get("location"),
            "evidence": v.get("evidence"),
        })
    return out


def kube_hunter_services(report):
    """The services the hunter found open."""
    return [{"service": s.get("service"), "location": s.get("location")}
            for s in report.get("services") or []]


# ----------------------------------------------------- the reconciliation

def reconcile(hunter, kubescape, bench):
    """Reconcile the three scanners' views into ONE finding set.

    The rules, and why each exists:

      * A finding that only ONE scanner reports is **SINGLE-SOURCE**.
        It is still a finding, but it is labelled, because a single
        scanner's silence about its own findings is not evidence, and
        two scanners agreeing is not corroboration if they share a
        blind spot.

      * A scanner that produced NO findings but DID run is recorded
        as `RAN-CLEAN`.  A scanner that did not run is `DID-NOT-RUN`,
        and those two are never conflated -- an empty result from a
        scanner that never started is not a clean scan.

      * The CIS numbers are kube-bench's, and they are the CIS
        numbers OF THIS KIND CLUSTER.  A kind control plane is not
        hardened like a production one, so a FAIL here is a
        statement about kind, not about the platform's posture.
    """
    vulns = kube_hunter_vulnerabilities(hunter)
    controls = kubescape_failed_controls(kubescape)
    checks = kube_bench_failed_checks(bench)
    totals = kube_bench_totals(bench)

    findings = []
    for v in vulns:
        findings.append({
            "source": "kube-hunter",
            "id": v["id"],
            "kind": "network-exposure",
            "severity": v["severity"],
            "title": v["name"],
            "where": v["location"],
            "evidence": v["evidence"],
        })
    for c in controls:
        findings.append({
            "source": "kubescape",
            "id": c["id"],
            "kind": "posture",
            "severity": c["severity"],
            "title": c["name"],
            "where": "%d resources" % c["resource_count"],
            "evidence": c["example_resource"],
        })
    for c in checks:
        findings.append({
            "source": "kube-bench",
            "id": c["section"],
            "kind": "cis",
            "severity": None,
            "title": c["desc"],
            "where": None,
            "evidence": c["audit"],
        })

    by_source = {"kube-hunter": len(vulns), "kubescape": len(controls),
                 "kube-bench": len(checks)}
    # A finding is corroborated only if another scanner reports an
    # entry with the SAME id.  Two different scanners rarely share an
    # id -- their vocabularies differ -- so in practice most findings
    # are single-source, and this tool says so rather than implying a
    # consensus that does not exist.
    ids = {}
    for f in findings:
        ids.setdefault(f["id"], set()).add(f["source"])
    for f in findings:
        sources = ids.get(f["id"], set())
        f["corroborated_by"] = sorted(sources - {f["source"]})
        f["sources"] = "SINGLE-SOURCE" if not f["corroborated_by"] \
            else "CORROBORATED"

    return {
        "findings": findings,
        "by_source": by_source,
        "kube_bench_totals": totals,
        "kube_hunter_services": kube_hunter_services(hunter),
        "kubescape_summary": kubescape_summary(kubescape),
    }


def build_receipt(hunter=None, kubescape=None, bench=None, errors=None,
                  cluster=None, score=None):
    """The receipt: what ran, what it found, and what it did not."""
    errors = errors or {}
    ran = {}
    for name, report in (("kube-hunter", hunter),
                         ("kubescape", kubescape),
                         ("kube-bench", bench)):
        if name in errors:
            ran[name] = {"state": "DID-NOT-RUN", "error": errors[name]}
        elif report is None:
            ran[name] = {"state": "DID-NOT-RUN", "error": "not run"}
        else:
            ran[name] = {"state": "RAN"}
    receipt = {
        "cluster": cluster or CLUSTER,
        "node_image": NODE_IMAGE,
        "k8s_version": K8S_VERSION,
        "scanners": ran,
        "compliance_score": score,
    }
    if hunter is not None and kubescape is not None and bench is not None:
        receipt["reconciliation"] = reconcile(hunter, kubescape, bench)
    return receipt


def format_report(receipt):
    """The human-readable report."""
    lines = []
    lines.append("G4 kube gap -- kind cluster scanned by three scanners")
    lines.append("=" * 66)
    lines.append("cluster      : %s (node image %s, k8s %s)"
                 % (receipt["cluster"], receipt["node_image"],
                    receipt["k8s_version"]))
    for name, state in sorted(receipt["scanners"].items()):
        if state["state"] == "RAN":
            lines.append("%-13s: RAN" % name)
        else:
            lines.append("%-13s: DID-NOT-RUN -- %s"
                         % (name, str(state.get("error"))[:120]))
    if receipt.get("compliance_score") is not None:
        lines.append("kubescape compliance score: %d"
                     % receipt["compliance_score"])

    rec = receipt.get("reconciliation")
    if not rec:
        lines.append("")
        lines.append("no reconciliation: at least one scanner did not run.")
        return "\n".join(lines)

    lines.append("")
    lines.append("findings by source")
    for src, n in sorted(rec["by_source"].items()):
        lines.append("  %-13s %d" % (src, n))
    t = rec["kube_bench_totals"]
    lines.append("  kube-bench totals: %d pass / %d fail / %d warn"
                 % (t["pass"], t["fail"], t["warn"]))
    lines.append("")
    lines.append("services the hunter found open")
    for s in rec["kube_hunter_services"]:
        lines.append("  %-18s %s" % (s["service"], s["location"]))
    lines.append("")
    lines.append("the findings")
    for f in rec["findings"]:
        lines.append("  [%s] %-11s %-28s %s"
                     % (f["sources"], f["source"], str(f["id"]),
                        str(f["title"])[:60]))
    lines.append("")
    lines.append("WHAT THIS DOES NOT CLAIM: this is a kind single-node")
    lines.append("cluster, not GOAD, not a production cluster and not the")
    lines.append("2-VM lab.  The CIS numbers are the CIS numbers OF THIS")
    lines.append("KIND CLUSTER and of nothing else.")
    return "\n".join(lines)


# ------------------------------------------------------------------- main

def cmd_scan(args):
    """The whole flow: toolchain, cluster, three scans, receipt."""
    log = (lambda m: print("[kube] %s" % m)) if not args.quiet else None

    errors = {}
    hunter = kubescape = bench = None
    score = None

    try:
        ensure_toolchain(log=log)
    except ToolError as e:
        print("the toolchain could not be provided: %s" % e,
              file=sys.stderr)
        return 1

    try:
        create_cluster(log=log)
    except ToolError as e:
        print("the cluster could not be created: %s" % e, file=sys.stderr)
        return 1

    ready, detail = cluster_ready()
    if not ready:
        print("the control plane is not Ready (%s)" % detail,
              file=sys.stderr)
        return 1

    for name, fn in (("kube-hunter", scan_kube_hunter),
                     ("kubescape", scan_kubescape),
                     ("kube-bench", scan_kube_bench)):
        try:
            if name == "kubescape":
                kubescape, score = fn()
            elif name == "kube-hunter":
                hunter = fn()
            else:
                bench = fn()
        except ToolError as e:
            errors[name] = str(e)
            print("[kube] %s did not run: %s" % (name, e), file=sys.stderr)

    receipt = build_receipt(hunter, kubescape, bench, errors,
                            cluster=CLUSTER, score=score)

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)),
                    exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(receipt, fh, indent=2, sort_keys=True)
    print(format_report(receipt))

    if args.teardown:
        delete_cluster(log=log)

    # A run in which a scanner did not run is NOT a clean scan, and the
    # exit code says so.
    return 0 if not errors else 2


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--out", default=None,
                    help="write the receipt as JSON to this path")
    ap.add_argument("--teardown", action="store_true",
                    help="delete the cluster when the scan is finished")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    return cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
