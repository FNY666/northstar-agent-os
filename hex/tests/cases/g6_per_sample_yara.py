"""G6 per-sample generated YARA: real sample/control discrimination."""
import json
import os
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOOL = os.path.join(BASE, "work", "tools", "g4", "g4_yara_gen.py")
SAMPLES = os.path.join(BASE, "work", "samples", "round4")
PAIRS = [
    (os.path.join(SAMPLES, "uncrackable", "UnCrackable-Level1.apk"),
     os.path.join(SAMPLES, "diva", "diva-android", "diva.apk")),
    (os.path.join(SAMPLES, "diva", "diva-android", "diva.apk"),
     os.path.join(SAMPLES, "uncrackable", "UnCrackable-Level1.apk")),
]

def register(item):
    item("g6.per_sample_yara.real_samples", "G6 detection",
         "generated YARA rules fire on each of two real samples and stay silent on the other",
         verify)

def verify():
    rows = []
    for sample, control in PAIRS:
        if not (os.path.isfile(sample) and os.path.isfile(control)):
            return False, "required real samples are missing"
        p = subprocess.run([sys.executable, TOOL, "--json", sample, "--control", control],
                           capture_output=True, text=True, timeout=600)
        if p.returncode:
            return False, "generator failed: " + p.stderr[-1000:]
        rep = json.loads(p.stdout)
        if not rep.get("gate_passed"):
            return False, "sample/control gate failed for " + os.path.basename(sample)
        sample_targets = sum(bool(v) for v in rep["fired_on_sample"].values())
        control_hits = sum(len(v) for v in rep["fired_on_controls"].values())
        rows.append("%s: %d matching target(s), %d control hits, %d anchors" %
                    (os.path.basename(sample), sample_targets, control_hits, len(rep["anchors"])))
    return True, "\n".join(rows)
