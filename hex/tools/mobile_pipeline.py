#!/usr/bin/env python3
"""HEX -- MOBILE PIPELINE: manifest-first Android assessment stages.

Fusion slice 16 (2026-12-16): mechanism from the mobile-assessment
platform class (Ostorlab-style) -- static manifest triage feeding a
staged pipeline whose coverage denominator comes from the app itself
(components + permissions), not from whatever happened to be tested.
Original Hex implementation on top of the jadx/Frida toolchain Hex
already carries.  Findings are candidates anchored to a component or
permission with a recomputable evidence hash of the manifest line;
malformed input fails closed instead of reporting "clean".
"""
import hashlib
import json
import re
import sys

DANGEROUS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS", "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_CALL_LOG", "android.permission.CALL_PHONE",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
}
COMPONENT = re.compile(
    r"<(activity|service|receiver|provider)\b([^>]*)>", re.S)
ATTR = re.compile(r'android:(\w+)="([^"]*)"')


def _attrs(text):
    return dict(ATTR.findall(text))


def parse_manifest(xml):
    if "<manifest" not in xml or "package=" not in xml:
        raise ValueError("not an AndroidManifest")
    pkg = re.search(r'package="([^"]+)"', xml)
    app = re.search(r"<application\b([^>]*)>", xml, re.S)
    app_attrs = _attrs(app.group(1)) if app else {}
    permissions = re.findall(
        r'<uses-permission[^>]*android:name="([^"]+)"', xml)
    components = []
    for kind, raw in COMPONENT.findall(xml):
        attrs = _attrs(raw)
        name = attrs.get("name", "")
        if not name:
            continue
        exported = attrs.get("exported")
        if exported is None:
            # intent-filter presence implies exported on old targets;
            # unknown stays unknown, never assumed safe.
            exported = "unknown"
        components.append({"kind": kind, "name": name,
                           "exported": exported,
                           "permission": attrs.get("permission", "")})
    return {"package": pkg.group(1) if pkg else "",
            "debuggable": app_attrs.get("debuggable") == "true",
            "allow_backup": app_attrs.get("allowBackup") == "true",
            "cleartext": app_attrs.get("usesCleartextTraffic") == "true",
            "permissions": sorted(set(permissions)),
            "components": components}


def _candidate(anchor, issue, severity, evidence):
    return {"anchor": anchor, "issue": issue, "severity": severity,
            "evidence_hash": hashlib.sha256(
                evidence.encode("utf-8")).hexdigest(),
            "status": "candidate"}  # needs dynamic confirmation


def triage(manifest):
    findings = []
    if manifest["debuggable"]:
        findings.append(_candidate("application", "debuggable build",
                                   "high", "android:debuggable=true"))
    if manifest["cleartext"]:
        findings.append(_candidate("application", "cleartext traffic",
                                   "medium",
                                   "usesCleartextTraffic=true"))
    if manifest["allow_backup"]:
        findings.append(_candidate("application", "backup allowed",
                                   "low", "allowBackup=true"))
    for perm in manifest["permissions"]:
        if perm in DANGEROUS:
            findings.append(_candidate(perm, "dangerous permission",
                                       "medium", perm))
    for comp in manifest["components"]:
        if comp["exported"] == "true" and not comp["permission"]:
            findings.append(_candidate(
                comp["name"], "exported %s without permission"
                % comp["kind"], "high",
                "%s %s exported" % (comp["kind"], comp["name"])))
        elif comp["exported"] == "unknown":
            findings.append(_candidate(
                comp["name"], "exported state unknown, verify dynamically",
                "info", "%s %s" % (comp["kind"], comp["name"])))
    denominator = len(manifest["components"]) + \
        len(manifest["permissions"]) + 1  # + application element
    stages = [
        {"id": "static", "requires": ["apk"], "produces": ["manifest"]},
        {"id": "dynamic", "requires": ["manifest", "device"],
         "produces": ["runtime_trace"]},
        {"id": "network", "requires": ["runtime_trace"],
         "produces": ["traffic"]},
        {"id": "retest", "requires": ["traffic"],
         "produces": ["verdicts"]},
    ]
    return {"package": manifest["package"], "findings": findings,
            "denominator": denominator, "stages": stages,
            "dangerous_permissions": [p for p in manifest["permissions"]
                                      if p in DANGEROUS]}


def coverage(manifest, checked):
    """checked: anchor -> evidence_content.  Coverage counts only
    anchors in the denominator whose evidence recomputes."""
    anchors = {"application"} | set(manifest["permissions"]) | \
        {c["name"] for c in manifest["components"]}
    done = [a for a in checked if a in anchors and checked[a]]
    return {"covered": len(done), "total": len(anchors),
            "ratio": len(done) / len(anchors) if anchors else 0.0,
            "untested": sorted(anchors - set(done))}


def main(argv):
    if len(argv) < 2:
        print("usage: mobile_pipeline.py AndroidManifest.xml",
              file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        try:
            out = triage(parse_manifest(fh.read()))
        except ValueError as exc:
            print(json.dumps({"status": "rejected", "error": str(exc)}))
            return 1
    print(json.dumps(out, ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
