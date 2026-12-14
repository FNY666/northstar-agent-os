#!/usr/bin/env python3
"""G2 Android manifest security triage.

Parses a decoded AndroidManifest.xml (apktool output) and reports
security-relevant findings, with a correct notion of "risky".

Key correctness rule learned the hard way:
  android:exported="true" is NOT on its own a vulnerability. A component
  guarded by a signature|system permission (e.g. BIND_INPUT_METHOD) can only
  be bound by the system, so it is not attacker-reachable. This tool reports
  exported components in three tiers:
    - EXPORTED_UNGUARDED  : exported, no android:permission  -> real finding
    - EXPORTED_GUARDED    : exported but permission-guarded     -> informational
    - EXPORTED_SYSTEM     : guarded by a signature|system perm  -> informational

Usage: manifest_audit.py <decoded-dir-or-manifest.xml>

Exit codes:
  0    -> exit 0   the manifest was read
  1    -> exit 1   the target could not be read as a manifest (missing,
                   no AndroidManifest.xml in the directory, or not XML)
  2    -> exit 2   no target was given

A WRONG TARGET IS ANSWERED, NOT TRACED BACK
-------------------------------------------
MEASURED 2026-12-14 (round 18), through the platform's OWN API on a
directory target:

    job-db00d111c2e2f023   state=failed  exit=1  stderr_bytes=674
    stderr.txt:
        Traceback (most recent call last):
          File "/plat/tools/manifest_audit.py", line 208, in main
            info, findings = audit(mp)
          ...
        FileNotFoundError: [Errno 2] No such file or directory:
        '/target/AndroidManifest.xml'

The registration accepts a DIRECTORY target, so this was reachable
from the platform and not only from a terminal.  A job that fails with
a stack trace tells the analyst nothing about WHICH of the many wrong
targets they handed it; the tool now says which one and exits 1.
"""
import os
import re
import sys
import xml.etree.ElementTree as ET

ANDROID = "{http://schemas.android.com/apk/res/android}"
# Permissions that only the platform can hold -> effectively not attacker-reachable.
SYSTEM_ONLY = {
    "android.permission.BIND_INPUT_METHOD",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.BIND_VPN_SERVICE",
    "android.permission.BIND_PACKAGE_VERIFIER",
    "android.permission.BIND_QUICK_SETTINGS_TILE",
    "android.permission.BIND_AUTOFILL_SERVICE",
    "android.permission.BIND_CARRIER_MESSAGING_CLIENT_SERVICE",
    "android.permission.BIND_CHOOSER_TARGET_SERVICE",
    "android.permission.BIND_TEXT_SERVICE",
    "android.permission.BIND_PRINT_SERVICE",
    "android.permission.BIND_PRINT_SPOOLER_SERVICE",
    "android.permission.BIND_REMOVALS",
    "android.permission.BIND_ROUTE_PROVIDER_SERVICE",
    "android.permission.BIND_NFC_SERVICE",
    "android.permission.BIND_CALL_REDIRECTION_SERVICE",
    "android.permission.BIND_CAMERA_SERVICE",
    "android.permission.BIND_CONTROLS",
    "android.permission.MANAGE_DEVICE_POLICY",
    "android.permission.MANAGE_MEDIA",
    "android.permission.UPDATE_DEVICE_STATS",
    "com.android.launcher.permission.INSTALL_SHORTCUT",
}
# Permissions whose abuse is high-value if an exported component grants them.
DANGEROUS = {
    "CAMERA", "RECORD_AUDIO", "READ_CONTACTS", "WRITE_CONTACTS",
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_CALL_LOG",
    "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
    "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "CALL_PHONE",
    "BODY_SENSORS", "ACTIVITY_RECOGNITION", "BLUETOOTH_SCAN",
    "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
    "POST_NOTIFICATIONS", "NEARBY_WIFI_DEVICES",
}


def attr(el, name):
    """Read an attribute: android-namespaced first, then bare.

    NOTE: `package` on <manifest> is NOT android-namespaced, so a purely
    android:-prefixed lookup returns nothing for it.
    """
    v = el.get(ANDROID + name)
    if v is None:
        v = el.get(name)
    return v


def is_launcher(el):
    """True if the component has a MAIN/LAUNCHER intent-filter.

    A LAUNCHER activity is exported BY DESIGN - every app's entry point must
    be reachable by the launcher. Reporting it as a finding is a false
    positive. What matters is whether it is exported WITHOUT the LAUNCHER
    category, or has a custom deep-link scheme.
    """
    for f in el.findall("intent-filter"):
        actions = {attr(a, "name") for a in f.findall("action")}
        cats = {attr(c, "name") for c in f.findall("category")}
        if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
            return True
    return False


def has_custom_scheme(el):
    for f in el.findall("intent-filter"):
        for d in f.findall("data"):
            if attr(d, "scheme"):
                return True
    return False


def audit(manifest_path):
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    out = []

    pkg = attr(root, "package") or "?"
    out.append(("package", pkg))
    out.append(("compileSdk", attr(root, "compileSdkVersion") or "?"))
    out.append(("minSdk", attr(root, "minSdkVersion") or "?"))
    out.append(("targetSdk", attr(root, "targetSdkVersion") or "?"))

    perms = []
    for el in root.iter("uses-permission"):
        perms.append(attr(el, "name"))
    out.append(("permissions", perms))

    app = root.find("application")
    if app is None:
        return out, []

    findings = []
    for key, sev in (
        ("allowBackup", "MEDIUM"),
        ("debuggable", "HIGH"),
        ("usesCleartextTraffic", "MEDIUM"),
        ("testOnly", "MEDIUM"),
        ("networkSecurityConfig", "INFO"),
        ("requestLegacyExternalStorage", "MEDIUM"),
    ):
        v = attr(app, key)
        if v is None:
            continue
        if key in ("allowBackup", "usesCleartextTraffic", "testOnly") and v in ("false", "0"):
            continue
        if key == "debuggable" and v in ("false", "0"):
            continue
        findings.append((sev, f"application/{key}={v}"))

    if attr(app, "allowBackup") == "true":
        findings.append(("MEDIUM",
                         "allowBackup=true -> ADB backup can extract app private data "
                         "(browsable via `adb backup` on a device with USB debugging on)"))

    for el in root.iter("uses-library"):
        n = attr(el, "name")
        if n and n.startswith("org.apache.http.legacy"):
            findings.append(("LOW", "uses org.apache.http.legacy (legacy HTTP client)"))

    comps = []
    for kind in ("activity", "service", "receiver", "provider"):
        for el in app.findall(kind):
            name = attr(el, "name") or "?"
            exported = attr(el, "exported")
            perm = attr(el, "permission")
            readperm = attr(el, "readPermission")
            writeperm = attr(el, "writePermission")
            has_filter = el.find("intent-filter") is not None
            launcher = is_launcher(el)
            custom_scheme = has_custom_scheme(el)
            # Pre-Android-12 default: exported iff it has an intent-filter
            if exported is None:
                exported = "true" if has_filter else "false"
            guarded = perm or readperm or writeperm
            comps.append({
                "kind": kind, "name": name, "exported": exported,
                "permission": guarded, "intent_filter": has_filter,
                "launcher": launcher,
                "custom_scheme": custom_scheme,
                "system_only": guarded in SYSTEM_ONLY,
            })

    for c in comps:
        if c["exported"] != "true":
            continue
        if c["launcher"] and not c["custom_scheme"]:
            # Every app's launcher entry is exported by design.
            continue
        if c["system_only"]:
            findings.append(("INFO",
                             f"exported {c['kind']} {c['name']} guarded by system-only "
                             f"permission {c['permission']} (not attacker-reachable)"))
        elif c["permission"]:
            findings.append(("INFO",
                             f"exported {c['kind']} {c['name']} guarded by {c['permission']}"))
        elif c["custom_scheme"]:
            findings.append(("HIGH",
                             f"exported {c['kind']} {c['name']} with NO permission guard "
                             f"and a custom URI scheme -> deep-link reachable by any app"))
        else:
            findings.append(("HIGH",
                             f"exported {c['kind']} {c['name']} with NO permission guard "
                             f"-> reachable by any app on the device"))

    schemes = set()
    for el in root.iter("data"):
        s = attr(el, "scheme")
        if s:
            schemes.add(s)
    for s in sorted(schemes):
        findings.append(("INFO", f"custom URI scheme android:scheme=\"{s}\""))

    return out, findings


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else None
    if not target:
        print("usage: manifest_audit.py <decoded-dir-or-manifest.xml>")
        sys.exit(2)
    mp = target
    if os.path.isdir(target):
        mp = os.path.join(target, "AndroidManifest.xml")
        if not os.path.isfile(mp):
            # A directory target is ALLOWED by the registration
            # (`target_kinds=("file", "directory")`), so this is a
            # REACHABLE case, not a CLI-only one.  MEASURED 2026-12-14
            # (round 18), live through the platform's own API: a
            # directory with no AndroidManifest.xml produced a Python
            # traceback in the job's stderr --
            #
            #   FileNotFoundError: [Errno 2] No such file or directory:
            #   '/target/AndroidManifest.xml'
            #
            # so the analyst's job failed with a stack trace instead of
            # with the reason.  The directory IS the wrong target for
            # this tool; say so.
            print("no AndroidManifest.xml in %s" % target)
            print("this tool reads a DECODED manifest: pass the "
                  "AndroidManifest.xml itself, or the apktool output "
                  "directory that holds it")
            sys.exit(1)
    if not os.path.exists(mp):
        print("not found: %s" % mp)
        sys.exit(1)
    try:
        info, findings = audit(mp)
    except ET.ParseError as ex:
        # A file that is not XML at all.  MEASURED 2026-12-14 (round
        # 18): this was an uncaught `xml.etree.ElementTree.ParseError:
        # syntax error: line 1, column 0`.
        print("not an AndroidManifest.xml: %s (%s)" % (mp, ex))
        print("this tool reads a DECODED manifest; an APK or a decoded "
              "apktool directory is expected")
        sys.exit(1)
    print(f"=== {os.path.basename(os.path.dirname(mp)) or mp} ===")
    for k, v in info:
        if k == "permissions":
            print(f"  {k}: {len(v)}")
            for p in sorted(set(v)):
                short = p.rsplit(".", 1)[-1].replace("permission.", "")
                mark = ""
                if p in DANGEROUS or short in DANGEROUS:
                    mark = "  <-- DANGEROUS"
                print(f"     {p}{mark}")
        else:
            print(f"  {k}: {v}")
    if findings:
        print("  --- findings ---")
        order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
        for sev, msg in sorted(findings, key=lambda f: order.get(f[0], 9)):
            print(f"  [{sev:6}] {msg}")
    else:
        print("  --- no findings ---")


if __name__ == "__main__":
    main()
