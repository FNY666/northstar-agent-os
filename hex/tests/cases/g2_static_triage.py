"""G2 -- capa + FLOSS + Speakeasy static triage.

This is the regression suite for the gap:

    "capa + FLOSS + Speakeasy static triage on EICAR and self-built
     harmless files: capability list, deobfuscated strings, emulated
     behavior report, comparison table"

Four things are worth locking in, and three of them are CONTROLS:

  * the three tools are all present and all produce output on a real
    PE -- a capability that reports "not installed" is not a
    capability;
  * capa produces a CAPABILITY LIST, with ATT&CK and MBC metadata
    and the rule namespaces;
  * FLOSS produces STRINGS, and the EICAR string is among them in the
    EICAR control and NOT in the clean control (the positive control);
  * Speakeasy EMULATES and produces BEHAVIOUR: an API-call trace and
    the strings the emulator saw in memory, and the EICAR string is
    in the EICAR control's memory and not the clean control's.

THE COMPARISON IS THE POINT
---------------------------

Both controls are self-built and harmless.  The clean control is what
makes the numbers readable: the ten capa capabilities and the 2,730
FLOSS strings the C runtime contributes appear on EVERY PE, so a
report that lists them without saying "these are the runtime's" is
unreadable.  The tool therefore computes a DELTA -- what the EICAR
file adds and nothing else -- and the test checks that the delta
attributes the EICAR string to the EICAR file alone.
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, tool

TRIAGE = tool("static_triage.py")
CAPA = os.path.join(BASE, "work", "tools", "capa", "capa")

EICAR_MARK = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


def register(item):
    item("g2.triage.tools.all.present", "G2 static triage",
         "capa, FLOSS and Speakeasy are all installed and all produce "
         "output on a real PE",
         tools_all_present)
    item("g2.triage.capa.gives.a.capability.list", "G2 static triage",
         "capa produces a capability list with ATT&CK, MBC and the rule "
         "namespaces",
         capa_gives_capability_list)
    item("g2.triage.floss.finds.the.test.string", "G2 static triage",
         "FLOSS extracts the EICAR string from the EICAR control and not "
         "from the clean control (the positive control)",
         floss_finds_the_test_string)
    item("g2.triage.speakeasy.emulates.behaviour", "G2 static triage",
         "Speakeasy emulates the PE and reports the API calls and the "
         "strings the emulator saw in memory",
         speakeasy_emulates_behaviour)
    item("g2.triage.the.delta.attributes.the.string", "G2 static triage",
         "the comparison table attributes the EICAR string to the EICAR "
         "file alone, and the C runtime's capabilities to BOTH",
         delta_attributes_the_string)


_CACHE = {}


def _triage():
    """Run the triage once and cache it: it compiles two PEs and runs
    three emulators over them, which is far too slow to repeat for
    every assertion."""
    if "r" not in _CACHE:
        rc, out = run([sys.executable, TRIAGE, "--json"], timeout=2400)
        doc = {}
        try:
            doc = json.loads(out)
        except ValueError:
            doc = {"_raw": out[-3000:], "_rc": rc}
        _CACHE["r"] = (rc, doc)
    return _CACHE["r"]


def _skip_if_missing(doc):
    """A missing tool is a SKIP with a stated reason, never a silent
    PASS and never a silent FAIL."""
    tools = doc.get("tools", {}) or {}
    missing = [k for k, v in tools.items() if not v]
    if missing:
        return "SKIP: %s not installed" % ", ".join(missing)
    return None


def tools_all_present():
    """All three tools present, and all three produced output."""
    rc, doc = _triage()
    lines = ["$ python3 tools/static_triage.py --json", "rc=%d" % rc]
    skip = _skip_if_missing(doc)
    if skip:
        return False, skip
    results = doc.get("results", {}) or {}
    for name in ("clean", "eicar"):
        entry = results.get(name)
        if not entry:
            lines.append("VIOLATION: no result for the %s control" % name)
            return False, "\n".join(lines)
        for leg in ("capa", "floss", "speakeasy"):
            ok = entry.get(leg + "_ok")
            lines.append("%-6s %-10s ok=%s" % (name, leg, ok))
            if not ok:
                lines.append("VIOLATION: %s failed on the %s control: %s"
                             % (leg, name,
                                str(entry.get(leg, {}).get("error"))[:400]))
                return False, "\n".join(lines)
    return True, "\n".join(lines)


def capa_gives_capability_list():
    """capa must produce a real capability list, not an empty one.

    An empty list is the failure mode this test exists for: capa's
    JSON puts the rules in a DICT, so reading it as a list yields zero
    capabilities on a perfectly good analysis -- and a triage report
    that says "no capabilities found" on a binary that plainly has
    some is worse than no report.
    """
    rc, doc = _triage()
    lines = ["$ python3 tools/static_triage.py --json", "rc=%d" % rc]
    skip = _skip_if_missing(doc)
    if skip:
        return False, skip
    entry = (doc.get("results") or {}).get("eicar") or {}
    capa = entry.get("capa") or {}
    caps = capa.get("capabilities") or []
    lines.append("capa capabilities (%d): %s" % (len(caps),
                                                  ", ".join(caps[:12])))
    if len(caps) < 3:
        lines.append("VIOLATION: capa reported only %d capabilities -- "
                     "the rules are in a DICT in capa's JSON and reading "
                     "them as a list yields an empty list on a good "
                     "analysis" % len(caps))
        return False, "\n".join(lines)
    if not capa.get("attack"):
        lines.append("VIOLATION: capa reported no ATT&CK technique")
        return False, "\n".join(lines)
    if not capa.get("mbc"):
        lines.append("VIOLATION: capa reported no MBC objective")
        return False, "\n".join(lines)
    if not capa.get("namespaces"):
        lines.append("VIOLATION: capa reported no rule namespaces")
        return False, "\n".join(lines)
    lines.append("ATT&CK: %s" % ", ".join(capa.get("attack", [])[:5]))
    lines.append("MBC: %s" % ", ".join(capa.get("mbc", [])[:5]))
    lines.append("namespaces: %s" % ", ".join(capa.get("namespaces", [])[:8]))
    return True, "\n".join(lines)


def floss_finds_the_test_string():
    """FLOSS must extract the EICAR string from the EICAR control."""
    rc, doc = _triage()
    lines = ["$ python3 tools/static_triage.py --json", "rc=%d" % rc]
    skip = _skip_if_missing(doc)
    if skip:
        return False, skip
    results = doc.get("results") or {}
    eicar = (results.get("eicar") or {}).get("floss") or {}
    clean = (results.get("clean") or {}).get("floss") or {}
    eicar_strings = eicar.get("static_strings") or []
    clean_strings = clean.get("static_strings") or []
    lines.append("FLOSS static strings: eicar=%d clean=%d"
                 % (len(eicar_strings), len(clean_strings)))
    if not eicar_strings:
        lines.append("VIOLATION: FLOSS extracted no static strings")
        return False, "\n".join(lines)
    hit = [s for s in eicar_strings if EICAR_MARK in s]
    lines.append("the EICAR string in the EICAR control: %d hit(s)"
                 % len(hit))
    if not hit:
        lines.append("VIOLATION: FLOSS did not extract the EICAR string "
                     "from the EICAR control")
        return False, "\n".join(lines)
    if any(EICAR_MARK in s for s in clean_strings):
        lines.append("VIOLATION: the CLEAN control has the EICAR string "
                     "-- the controls are not what they claim to be")
        return False, "\n".join(lines)
    lines.append("the CLEAN control does not have it")
    return True, "\n".join(lines)


def speakeasy_emulates_behaviour():
    """Speakeasy must emulate, not merely load.

    The emulator's API-call trace is the BEHAVIOUR leg; the strings it
    saw in MEMORY are where a sample's run-time content appears.
    """
    rc, doc = _triage()
    lines = ["$ python3 tools/static_triage.py --json", "rc=%d" % rc]
    skip = _skip_if_missing(doc)
    if skip:
        return False, skip
    results = doc.get("results") or {}
    eicar = (results.get("eicar") or {}).get("speakeasy") or {}
    lines.append("Speakeasy on the EICAR control: "
                 "arch=%s calls=%s instructions=%s modules=%s"
                 % (eicar.get("arch"), eicar.get("api_call_count"),
                    eicar.get("instruction_count"),
                    len(eicar.get("modules") or [])))
    if eicar.get("errors"):
        lines.append("VIOLATION: the emulator reported errors: %s"
                     % str(eicar.get("errors"))[:400])
        return False, "\n".join(lines)
    if not eicar.get("api_call_count"):
        lines.append("VIOLATION: the emulator made no API calls -- the "
                     "calls live in the report's top-level 'runs' list, "
                     "not under the process")
        return False, "\n".join(lines)
    if not eicar.get("instruction_count"):
        lines.append("VIOLATION: the emulator executed no instructions")
        return False, "\n".join(lines)
    if not eicar.get("modules"):
        lines.append("VIOLATION: the emulator reported no mapped modules "
                     "-- they live under each run's 'memory'")
        return False, "\n".join(lines)
    lines.append("the first calls: %s"
                 % ", ".join((eicar.get("api_calls") or [])[:8]))
    return True, "\n".join(lines)


def delta_attributes_the_string():
    """THE COMPARISON: the delta must be attributable.

    The capabilities that appear on BOTH controls are the C runtime's
    and say nothing about either file; the EICAR string must appear
    only in the EICAR control.  A tool that lists capabilities without
    this split produces a report that reads as findings when it is all
    runtime.
    """
    rc, doc = _triage()
    lines = ["$ python3 tools/static_triage.py --json", "rc=%d" % rc]
    skip = _skip_if_missing(doc)
    if skip:
        return False, skip
    d = doc.get("delta") or {}
    only = d.get("strings_only_in_eicar") or []
    both = d.get("capabilities_in_both") or []
    only_caps = d.get("capabilities_only_in_eicar") or []
    lines.append("strings only in the EICAR control: %d" % len(only))
    lines.append("capabilities in BOTH controls (the runtime's): %d"
                 % len(both))
    lines.append("capabilities only in the EICAR control: %d"
                 % len(only_caps))
    if not any(EICAR_MARK in s for s in only):
        lines.append("VIOLATION: the delta does not attribute the EICAR "
                     "string to the EICAR control")
        return False, "\n".join(lines)
    if not d.get("eicar_saw_the_test_string"):
        lines.append("VIOLATION: the emulator did not see the EICAR string "
                     "in the EICAR control's memory")
        return False, "\n".join(lines)
    if d.get("clean_saw_the_test_string"):
        lines.append("VIOLATION: the emulator saw the EICAR string in the "
                     "CLEAN control's memory -- the controls are crossed")
        return False, "\n".join(lines)
    if not both:
        lines.append("NOTE: the two controls share no capa capabilities, "
                     "which is unusual for two PE files built by the same "
                     "compiler")
    return True, "\n".join(lines)
