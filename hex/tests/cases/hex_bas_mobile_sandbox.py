"""HEX -- BAS + MOBILE + SANDBOX teeth (slices 15-17)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import bas_playbook as bp        # noqa: E402
import mobile_pipeline as mp     # noqa: E402
import sandbox_detonation as sd  # noqa: E402


def _pb():
    return {"id": "pb-1", "title": "probe", "version": "1",
            "source": "hex-original", "technique": "T1059.001",
            "steps": [
                {"id": "s1", "action": "benign probe",
                 "expected_detection": "edr alert",
                 "safety": "reversible", "critical": True},
                {"id": "s2", "action": "risky probe",
                 "expected_detection": "edr block",
                 "safety": "destructive", "critical": True}]}


def _obs(result, content):
    return {"result": result, "evidence_content": content,
            "evidence_hash": hashlib.sha256(
                content.encode()).hexdigest()}


def bas_teeth():
    lib = bp.PlaybookLibrary()
    ok = lib.add(_pb())["status"] == "added"
    # same id+version, different content: rejected, no silent overwrite
    changed = _pb()
    changed["title"] = "tampered"
    ok = ok and lib.add(changed)["status"] == "rejected"
    # destructive step without approval, and out-of-scope target
    ok = ok and lib.plan("pb-1", "1", "host-a", ["host-a"])["status"] \
        == "rejected"
    ok = ok and lib.plan("pb-1", "1", "host-b", ["host-a"],
                         approval_ref="ap-1")["status"] == "rejected"
    ok = ok and lib.plan("pb-1", "1", "host-a", ["host-a"],
                         approval_ref="ap-1")["status"] == "planned"
    good = {"s1": _obs("detected", "alert-1"),
            "s2": _obs("blocked", "block-2")}
    out = bp.evaluate(_pb(), good, "exec-a", "eval-b")
    ok = ok and out["verdict"] == "protected" \
        and out["coverage"]["ratio"] == 1.0
    # executor grading own work cannot yield protected
    ok = ok and bp.evaluate(_pb(), good, "same", "same")["verdict"] \
        == "inconclusive"
    # missed critical step, forged evidence, skipped stays in denominator
    missed = {"s1": _obs("missed", "nothing"),
              "s2": _obs("blocked", "block-2")}
    ok = ok and bp.evaluate(_pb(), missed, "a", "b")["verdict"] == "missed"
    forged = {"s1": {"result": "blocked", "evidence_content": "x",
                     "evidence_hash": "0" * 64},
              "s2": _obs("blocked", "block-2")}
    ok = ok and bp.evaluate(_pb(), forged, "a", "b")["verdict"] \
        == "inconclusive"
    skipped = bp.evaluate(_pb(), {"s1": _obs("detected", "alert-1")},
                          "a", "b",
                          skipped={"s2": {"reason": "maintenance",
                                          "approved_by": "lead"}})
    ok = ok and skipped["coverage"]["total"] == 2 \
        and skipped["coverage"]["covered"] == 1 \
        and skipped["verdict"] == "inconclusive"
    return ok, "verdict=%s" % out["verdict"]


MANIFEST = """<manifest package="com.example.app">
<uses-permission android:name="android.permission.READ_SMS"/>
<uses-permission android:name="android.permission.INTERNET"/>
<application android:debuggable="true"
             android:usesCleartextTraffic="true">
<activity android:name=".Main" android:exported="true"/>
<activity android:name=".Internal" android:exported="false"/>
<service android:name=".Sync" android:exported="true"
         android:permission="com.example.GUARD"/>
<receiver android:name=".Boot"/>
</application></manifest>"""


def mobile_teeth():
    manifest = mp.parse_manifest(MANIFEST)
    out = mp.triage(manifest)
    issues = {(f["anchor"], f["issue"]) for f in out["findings"]}
    ok = ("application", "debuggable build") in issues
    ok = ok and any("exported activity" in i for _, i in issues)
    ok = ok and not any(a == ".Internal" for a, _ in issues)
    ok = ok and not any(a == ".Sync" for a, _ in issues)  # guarded
    ok = ok and any(a == ".Boot" for a, _ in issues)      # unknown != safe
    ok = ok and out["dangerous_permissions"] == \
        ["android.permission.READ_SMS"]
    ok = ok and out["denominator"] == 4 + 2 + 1
    cov = mp.coverage(manifest, {"application": "checked",
                                 "not-an-anchor": "checked"})
    ok = ok and cov["covered"] == 1 and cov["total"] == 7
    try:
        mp.parse_manifest("<html>not a manifest</html>")
        ok = False
    except ValueError:
        pass
    return ok, "findings=%d denominator=%d" % (
        len(out["findings"]), out["denominator"])


def sandbox_teeth():
    sample = b"MZ" + b"\x00" * 32
    digest = hashlib.sha256(sample).hexdigest()
    ok = sd.intake(sample, "0" * 64, "lab")["status"] == "rejected"
    accepted = sd.intake(sample, digest, "lab")
    ok = ok and accepted["status"] == "accepted" \
        and accepted["kind"] == "pe"
    full = {k: True for k in sd.ISOLATION_REQUIRED}
    ok = ok and sd.detonation_plan(accepted, {}, 60)["status"] == "refused"
    plan = sd.detonation_plan(accepted, full, 60)
    ok = ok and plan["status"] == "planned" \
        and plan["executes_here"] is False
    baseline = [{"kind": "process", "detail": "explorer.exe"}]
    noisy = baseline + [{"kind": "network", "detail": "203.0.113.9:4444"}]
    ok = ok and sd.verdict(baseline, noisy, True, True, True,
                           "sub-a", "eval-b")["verdict"] == "suspicious"
    # no new behaviour but telemetry incomplete: never "clean"
    ok = ok and sd.verdict(baseline, baseline, False, True, True,
                           "sub-a", "eval-b")["verdict"] == "inconclusive"
    ok = ok and sd.verdict(baseline, baseline, True, True, True,
                           "same", "same")["verdict"] == "inconclusive"
    ok = ok and sd.verdict(baseline, baseline, True, True, True,
                           "sub-a", "eval-b")["verdict"] == "clean"
    return ok, "plan=%s" % plan["status"]


def register(item):
    item("hex.bas.playbook.teeth", "HEX BAS playbook",
         "provenance+hash library, approval for destructive steps, "
         "protected needs evidence and a different evaluator, "
         "skipped stays in denominator", bas_teeth)
    item("hex.mobile.pipeline.teeth", "HEX mobile pipeline",
         "manifest triage anchors findings, unknown exported is not "
         "safe, denominator from components+permissions, malformed "
         "fails closed", mobile_teeth)
    item("hex.sandbox.detonation.teeth", "HEX sandbox detonation",
         "hash-bound intake, isolation checklist gates the plan, "
         "clean needs full telemetry and a different evaluator",
         sandbox_teeth)
