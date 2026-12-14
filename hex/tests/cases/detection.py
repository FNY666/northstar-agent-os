"""G6 / detection -- YARA rules and the APKiD rule set.

Round 4 added XopProtector rules because APKiD has none.  Two things are
worth locking in here:

  1. the APKiD rule set is still present and still parses (734 distinct
     rules across 24 files was the measured count);
  2. the XopProtector rules FIRE on the protected artefact and are SILENT
     on the unprotected control.

The negative control is the half that matters.  A detection rule that
fires on everything is not a detection rule.
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, expect, run, sample, work

RULES_ROOT = work("tools", "apkid-rules-tree")
SCAN = work("apk_yara_scan.py")
YARA = "/usr/bin/yara"

XOP_PROTECTED = sample("round4", "xopprotector", "newpipe-xop.apk")
XOP_CONTROL = sample("round4", "xopprotector", "newpipe-unprotected.apk")

XOP_APK_RULE = os.path.join(RULES_ROOT, "apk", "xopprotector_round4.yara")


def register(item):
    item("yara.apkid.ruleset", "G6 detection",
         "the APKiD rule tree is present and every .yara file parses",
         apkid_ruleset)
    item("yara.xop.protected", "G6 detection",
         "the XopProtector APK rule FIRES on the protected APK",
         xop_fires)
    item("yara.xop.control", "G6 detection",
         "the XopProtector APK rule is SILENT on the unprotected control",
         xop_silent)


def _count_rules():
    n = 0
    files = 0
    for root, ds, fs in os.walk(RULES_ROOT):
        for f in fs:
            if not f.endswith(".yara"):
                continue
            p = os.path.join(root, f)
            files += 1
            for line in open(p, errors="replace"):
                s = line.strip()
                if s.startswith("rule ") and ":" in s:
                    n += 1
    return n, files


def apkid_ruleset():
    n, files = _count_rules()
    lines = ["rule tree: %s" % RULES_ROOT,
             "yara files: %d   rule declarations: %d" % (files, n)]
    if files == 0:
        lines.append("VIOLATION: no rule files found")
        return False, "\n".join(lines)
    # every file must parse
    bad = []
    for root, ds, fs in os.walk(RULES_ROOT):
        for f in sorted(fs):
            if not f.endswith(".yara"):
                continue
            p = os.path.join(root, f)
            r = subprocess.run([YARA, "-w", p, os.devnull],
                               capture_output=True, text=True, timeout=180,
                               cwd=RULES_ROOT)
            if r.returncode != 0:
                bad.append("%s: %s" % (os.path.relpath(p, RULES_ROOT),
                                        (r.stderr or "").strip()[:160]))
    lines.append("files that failed to parse: %d" % len(bad))
    lines.extend(bad[:10])
    return (not bad and n >= 700), "\n".join(lines)


def _scan_apk(path):
    r = subprocess.run([YARA, "-s", "-w", XOP_APK_RULE, os.path.abspath(path)],
                       capture_output=True, text=True, timeout=1800,
                       cwd=RULES_ROOT)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def xop_fires():
    if not os.path.exists(XOP_PROTECTED):
        return False, "missing sample: %s" % XOP_PROTECTED
    rc, out = _scan_apk(XOP_PROTECTED)
    lines = ["$ yara -s xopprotector_round4.yara %s" % XOP_PROTECTED,
             "rc=%d" % rc, "--- output ---"] + out.strip().split("\n")[:40]
    fired = "xopprotector_apk" in out
    lines.append("xopprotector_apk fired: %s" % fired)
    return fired, "\n".join(lines)


def xop_silent():
    if not os.path.exists(XOP_CONTROL):
        return False, "missing control: %s" % XOP_CONTROL
    rc, out = _scan_apk(XOP_CONTROL)
    lines = ["$ yara -s xopprotector_round4.yara %s" % XOP_CONTROL,
             "rc=%d" % rc, "--- output ---"] + out.strip().split("\n")[:40]
    fired = "xopprotector_apk" in out
    lines.append("xopprotector_apk fired on the CONTROL: %s" % fired)
    if fired:
        lines.append("VIOLATION: the rule fires on the unprotected control")
        return False, "\n".join(lines)
    return True, "\n".join(lines)
