#!/usr/bin/env python3
"""G2 -- capa + FLOSS + Speakeasy static triage.

This is the capability the gap asks for:

    "capa + FLOSS + Speakeasy static triage on EICAR and self-built
     harmless files: capability list, deobfuscated strings, emulated
     behavior report, comparison table"

Three tools, three jobs, and they are NOT interchangeable:

  * capa    -- what the binary CAN do: a rule-matched capability list
               with ATT&CK technique and MBC objective columns.  This
               is a detection product: it matches patterns, so a
               finding is a MATCH, not a proof of behaviour.
  * FLOSS   -- what the binary SAYS: static strings, and (for managed
               binaries) the strings recovered by DEOBFUSCATION.  The
               "deobfuscated" leg is the one that matters for packed
               samples, where the plain strings are noise.
  * Speakeasy -- what the binary DOES: a CPU emulation of the PE's
               entry point and its API calls.  This is the only leg
               that produces BEHAVIOUR, and therefore the only leg
               that can show what a sample attempts.

WHY THE COMPARISON TABLE IS THE DELIVERABLE
-------------------------------------------

Each tool on its own is easy to over-read.  capa says "this binary can
allocate RWX memory" -- which every C runtime does.  FLOSS says
"this binary contains the string X" -- which a comment can produce.
Speakeasy says "this binary called Y" -- which is behaviour, but only
the behaviour on the path the emulator actually took.

So the tool runs the SAME three tools over a PAIR of files: a POSITIVE
control (a self-built harmless PE carrying the EICAR test string) and
a NEGATIVE control (a self-built harmless PE that does nothing).  The
table is the two rows side by side, and the point of it is that the
differences are attributable: the EICAR row must show what the EICAR
file adds and nothing else.

THE NEGATIVE CONTROL IS NOT OPTIONAL
------------------------------------

A triage report that only shows findings is a report that cannot be
read.  If the clean control shows the same capabilities as the EICAR
control, then the capabilities are the C RUNTIME's and say nothing
about either file.  So the tool computes a DELTA: the capabilities
that appear on the EICAR file and not on the clean one.

SAFETY
------

The files triaged here are self-built and harmless: the EICAR standard
test string and a program that prints it.  Speakeasy EMULATES, it does
not execute natively, and its network is faked.  Nothing is run on the
host outside the emulator.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPA = os.path.join(BASE, "work", "tools", "capa", "capa")

EICAR = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
         r"$H+H*")

# The source of the two controls.  They are checked into the repo and
# compiled on demand, so the artefacts are reproducible and their
# content is auditable -- unlike a binary blob dropped into a samples
# directory.
CONTROL_SRC = {
    "clean": r"""
/* A harmless, self-built PE used as the NEGATIVE triage control.
   It does nothing: it reads no network, spawns no process, writes no
   file.  Its only job is to be a real PE that the triage tools can
   read, so their findings on it can be compared against their findings
   on the EICAR control. */
#include <stdio.h>
int main(void) {
    printf("harmless triage control\n");
    return 0;
}
""",
    "eicar": r"""
/* A harmless, self-built PE that CARRIES the EICAR standard test
   string.  It is not malware and it does nothing at runtime: the
   string is a data constant.  It exists so the triage tools can be
   measured on a file they SHOULD flag, which is the positive control
   for FLOSS's string extraction and for Speakeasy's emulated call
   trace. */
#include <stdio.h>
static const char eicar[] =
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
int main(void) {
    printf("%s\n", eicar);
    return 0;
}
""",
}


# ---------------------------------------------------------------------------
# the tools


def have_capa():
    return os.path.exists(CAPA)


def have_floss():
    return shutil.which("floss") is not None or os.path.exists(
        os.path.expanduser("~/.local/bin/floss"))


def have_speakeasy():
    return shutil.which("speakeasy") is not None or os.path.exists(
        os.path.expanduser("~/.local/bin/speakeasy"))


def _tool_path(name):
    return shutil.which(name) or os.path.expanduser("~/.local/bin/" + name)


# ---------------------------------------------------------------------------
# capa


def capa_run(path, timeout=600):
    """Run capa; return (ok, result).

    The result carries the CAPABILITY list (rule names), the ATT&CK
    techniques, the MBC objectives, and the number of rules matched.

    capa's JSON puts the rules in a DICT keyed by rule name, and each
    rule carries its ATT&CK and MBC metadata.  Reading it as a list
    yields nothing at all, which is how a triage report silently ends
    up empty.
    """
    if not have_capa():
        return False, {"error": "capa is not installed"}
    cmd = [CAPA, "-j", path]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, {"error": "capa timed out"}
    if r.returncode != 0:
        return False, {"error": (r.stderr or r.stdout or "")[-2000:]}
    try:
        doc = json.loads(r.stdout)
    except ValueError:
        return False, {"error": "capa did not emit JSON",
                       "raw": (r.stdout or "")[-2000:]}
    rules = doc.get("rules", {}) or {}
    names = []
    attack = []
    mbc = []
    namespaces = set()
    if isinstance(rules, dict):
        items = list(rules.items())
    else:
        items = [(rule.get("name") or rule.get("rule") or "", rule)
                 for rule in rules]
    for name, rule in items:
        if name:
            names.append(name)
        meta = (rule or {}).get("meta", {}) or {}
        # ATT&CK entries are DICTS with the tactic/technique/id, not
        # two-element lists.
        atk = meta.get("attack") or []
        if isinstance(atk, dict):
            atk = [atk]
        for a in atk:
            if isinstance(a, dict):
                ident = a.get("id") or ""
                tactic = a.get("tactic") or ""
                technique = a.get("technique") or ""
                label = "%s: %s" % (tactic, technique) if tactic else technique
                attack.append("%s (%s)" % (label, ident) if ident else label)
        for b in meta.get("mbc") or []:
            if isinstance(b, dict):
                mbc.append("%s (%s)" % (b.get("objective", "?"),
                                        b.get("id", "?")))
        # The rule's NAMESPACE (e.g. host-interaction/process/inject)
        # is in the rule's YAML source, not in its metadata, and it is
        # the most precise capability label capa offers.
        source = (rule or {}).get("source") or ""
        m = re.search(r"^\s*namespace:\s*(\S+)", source, re.M)
        if m:
            namespaces.add(m.group(1))
    meta = doc.get("meta", {}) or {}
    return True, {
        "capabilities": sorted(set(n for n in names if n)),
        "capability_count": len(set(n for n in names if n)),
        "attack": sorted(set(a for a in attack if a)),
        "mbc": sorted(set(m for m in mbc if m)),
        "namespaces": sorted(namespaces),
        "rules": len(items),
        "sha256": (meta.get("sample") or {}).get("sha256"),
        "format": ((meta.get("analysis") or {}).get("format")),
        "arch": ((meta.get("analysis") or {}).get("arch")),
    }


# ---------------------------------------------------------------------------
# FLOSS


def floss_run(path, timeout=900):
    """Run FLOSS; return (ok, result).

    FLOSS's JSON puts the strings under `strings` as a dict of lists,
    and each string is an OBJECT with the text in `string` -- not a
    bare string.  The static leg is the plain strings; the decoded leg
    is what the deobfuscator recovered, and that is the leg that
    matters for a packed sample.

    `--only` is a VARIADIC option, so it eats the next argument; the
    file name has to be separated with `--` or it is read as another
    choice value.
    """
    if not have_floss():
        return False, {"error": "floss is not installed"}
    cmd = [_tool_path("floss"), "-j", "--only", "static", "decoded",
           "--", path]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, {"error": "floss timed out"}
    out = r.stdout or ""
    try:
        doc = json.loads(out)
    except ValueError:
        # Older FLOSS builds print the report as text; the string count
        # is then read from the report itself.
        return True, {"static_strings": _floss_text_strings(out),
                      "static_count": len(_floss_text_strings(out)),
                      "decoded_count": 0,
                      "total": len(_floss_text_strings(out)),
                      "raw": out[-2000:]}
    strings = doc.get("strings", {}) or {}

    def _texts(key):
        vals = strings.get(key) or []
        out = []
        for v in vals:
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, dict):
                out.append(v.get("string") or "")
        return [s for s in out if s]

    static = _texts("static_strings")
    decoded = _texts("decoded_strings")
    return True, {
        "static_strings": static,
        "decoded_strings": decoded,
        "static_count": len(static),
        "decoded_count": len(decoded),
        "total": len(static) + len(decoded),
    }


def _floss_text_strings(text):
    """The strings in FLOSS's text report, when the JSON form is absent."""
    out = []
    for line in text.split("\n"):
        m = re.match(r"^([a-zA-Z0-9+/=_\-.!:@#$%^&*(){}\[\];'\" ]{4,})$", line)
        if m:
            out.append(line.strip())
    return out


# ---------------------------------------------------------------------------
# Speakeasy


def speakeasy_run(path, timeout=900):
    """Run Speakeasy; return (ok, result).

    Speakeasy EMULATES the PE: it maps the binary, runs its entry
    point on a CPU emulator with a faked Windows environment, and
    records every API call.  The report is the BEHAVIOUR.

    The API calls live in the top-level `runs` list -- each run is a
    thread or an entry point, and each run's `events` are the calls,
    with the callee in `api_name` (e.g. "msvcrt.puts").  The
    per-process `api_calls` key that older builds had does not exist
    here, so reading it yields zero calls on a perfectly good report.
    """
    if not have_speakeasy():
        return False, {"error": "speakeasy is not installed"}
    tmp = tempfile.mkdtemp(prefix="hex-speakeasy-")
    try:
        out_path = os.path.join(tmp, "report.json")
        cmd = [_tool_path("speakeasy"), "-t", path, "-o", out_path]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, {"error": "speakeasy timed out"}
        if not os.path.exists(out_path):
            return False, {"error": "speakeasy wrote no report",
                           "stderr": (r.stderr or "")[-1500:]}
        with open(out_path) as fh:
            doc = json.load(fh)
        calls = []
        for run in doc.get("runs", []) or []:
            for ev in run.get("events", []) or []:
                if not isinstance(ev, dict):
                    continue
                if ev.get("event") == "api" and ev.get("api_name"):
                    calls.append(ev["api_name"])
                elif ev.get("api_name"):
                    calls.append(ev["api_name"])
        # The strings the emulator SAW, which is where a packed
        # sample's decoded content shows up.  The strings are grouped
        # by encoding (ansi/unicode) and by where they were found
        # (static = in the file, in_memory = in the emulator's memory
        # after the program ran), so BOTH groups are read: a string
        # that only appears in memory is the one the sample built at
        # run time.
        seen = []
        strs = doc.get("strings", {}) or {}
        for group in ("static", "in_memory", "stack", "tight", "decoded"):
            vals = strs.get(group) or []
            if isinstance(vals, dict):
                for enc in ("ansi", "unicode"):
                    for v in vals.get(enc) or []:
                        if isinstance(v, str):
                            seen.append(v)
                        elif isinstance(v, dict) and isinstance(
                                v.get("string"), str):
                            seen.append(v["string"])
            elif isinstance(vals, list):
                for v in vals:
                    if isinstance(v, str):
                        seen.append(v)
                    elif isinstance(v, dict) and isinstance(
                            v.get("string"), str):
                        seen.append(v["string"])
        # The modules the emulated process had mapped: the sample's
        # OWN imports plus the fake Windows it was given.  They live
        # under each run's memory, not under the process.
        modules = []
        for run in doc.get("runs", []) or []:
            mem = run.get("memory") or {}
            for m in mem.get("modules") or []:
                if isinstance(m, dict):
                    name = m.get("module_name") or m.get("name") or ""
                    if name:
                        modules.append(name)
                elif isinstance(m, str):
                    modules.append(m)
        return True, {
            "arch": doc.get("arch"),
            "file_type": doc.get("file_type"),
            "errors": doc.get("errors") or [],
            "api_call_count": len(calls),
            "api_calls": calls,
            "instruction_count": sum((r.get("instruction_count") or 0)
                                     for r in (doc.get("runs") or [])),
            "modules": sorted(set(modules)),
            "strings_seen": seen,
            "saw_eicar": any(EICAR in s for s in seen),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# the controls


def build_controls(dest, timeout=600):
    """Compile the two self-built control PEs.

    Returns (ok, detail).  The compiler is required; if it is missing
    the capability cannot be exercised and says so.
    """
    cc = shutil.which("x86_64-w64-mingw32-gcc")
    if cc is None:
        return False, "x86_64-w64-mingw32-gcc is not installed"
    os.makedirs(dest, exist_ok=True)
    for name, source in CONTROL_SRC.items():
        src = os.path.join(dest, name + ".c")
        exe = os.path.join(dest, name + ".exe")
        with open(src, "w") as fh:
            fh.write(source)
        r = subprocess.run([cc, "-O2", "-o", exe, src], capture_output=True,
                           text=True, timeout=timeout)
        if r.returncode != 0 or not os.path.exists(exe):
            return False, "%s did not compile: %s" % (
                name, (r.stderr or "")[-800:])
    return True, "built %s" % ", ".join(sorted(CONTROL_SRC))


# ---------------------------------------------------------------------------
# the comparison


def triage(target=None):
    """The whole triage: build the controls, run the three tools over
    the controls and (optionally) the target, and build the table."""
    out = {"tools": {"capa": have_capa(), "floss": have_floss(),
                     "speakeasy": have_speakeasy()}}
    tmp = tempfile.mkdtemp(prefix="hex-triage-")
    try:
        ok, detail = build_controls(os.path.join(tmp, "controls"))
        out["controls"] = {"built": ok, "detail": detail}
        if not ok:
            out["error"] = "the controls could not be built"
            return out

        files = {}
        for name in ("clean", "eicar"):
            files[name] = os.path.join(tmp, "controls", name + ".exe")
        if target and os.path.exists(target):
            files["target"] = target

        results = {}
        for name, path in files.items():
            entry = {}
            c_ok, c_res = capa_run(path)
            entry["capa"] = c_res
            entry["capa_ok"] = c_ok
            f_ok, f_res = floss_run(path)
            entry["floss"] = f_res
            entry["floss_ok"] = f_ok
            s_ok, s_res = speakeasy_run(path)
            entry["speakeasy"] = s_res
            entry["speakeasy_ok"] = s_ok
            entry["path"] = path
            entry["name"] = name
            results[name] = entry
        out["results"] = results

        # ---- the DELTA ----
        clean = results.get("clean", {})
        eicar = results.get("eicar", {})
        clean_caps = set(clean.get("capa", {}).get("capabilities", []))
        eicar_caps = set(eicar.get("capa", {}).get("capabilities", []))
        clean_strings = set(clean.get("floss", {}).get("static_strings", []))
        eicar_strings = set(eicar.get("floss", {}).get("static_strings", []))
        clean_calls = set(clean.get("speakeasy", {}).get("api_calls", []))
        eicar_calls = set(eicar.get("speakeasy", {}).get("api_calls", []))

        out["delta"] = {
            "capabilities_only_in_eicar": sorted(eicar_caps - clean_caps),
            "capabilities_in_both": sorted(eicar_caps & clean_caps),
            "strings_only_in_eicar": sorted(eicar_strings - clean_strings),
            "calls_only_in_eicar": sorted(eicar_calls - clean_calls),
            "eicar_saw_the_test_string":
                bool(eicar.get("speakeasy", {}).get("saw_eicar")),
            "clean_saw_the_test_string":
                bool(clean.get("speakeasy", {}).get("saw_eicar")),
        }
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def render(r):
    lines = ["# G2 static triage: capa + FLOSS + Speakeasy"]
    lines.append("")
    lines.append("## the tools")
    for k, v in sorted(r.get("tools", {}).items()):
        lines.append("- %-10s installed: %s" % (k, v))
    lines.append("")
    lines.append("## the controls")
    c = r.get("controls", {})
    lines.append("- built: %s (%s)" % (c.get("built"), c.get("detail")))
    lines.append("")
    lines.append("## the comparison table")
    lines.append("")
    lines.append("| leg | clean control | EICAR control | target |")
    lines.append("|---|---|---|---|")
    results = r.get("results", {})
    legs = [
        ("capa: capabilities", lambda e: e.get("capa", {}).get(
            "capability_count")),
        ("capa: namespaces", lambda e: len(e.get("capa", {}).get(
            "namespaces", []))),
        ("capa: ATT&CK techniques", lambda e: len(e.get("capa", {}).get(
            "attack", []))),
        ("capa: MBC objectives", lambda e: len(e.get("capa", {}).get(
            "mbc", []))),
        ("FLOSS: static strings", lambda e: e.get("floss", {}).get(
            "static_count")),
        ("FLOSS: decoded strings", lambda e: e.get("floss", {}).get(
            "decoded_count")),
        ("Speakeasy: API calls", lambda e: e.get("speakeasy", {}).get(
            "api_call_count")),
        ("Speakeasy: instructions", lambda e: e.get("speakeasy", {}).get(
            "instruction_count")),
        ("Speakeasy: modules", lambda e: len(e.get("speakeasy", {}).get(
            "modules", []))),
    ]
    for label, fn in legs:
        lines.append("| %s | %s | %s | %s |"
                     % (label,
                        fn(results.get("clean", {})),
                        fn(results.get("eicar", {})),
                        fn(results.get("target", {}))))
    lines.append("")
    lines.append("## the delta (EICAR control minus clean control)")
    d = r.get("delta", {})
    lines.append("- capabilities only in the EICAR file: %s"
                 % (d.get("capabilities_only_in_eicar") or "(none)"))
    lines.append("- capabilities in BOTH (so they are the C runtime's, "
                 "not the file's): %d" % len(d.get("capabilities_in_both", [])))
    lines.append("- strings only in the EICAR file: %s"
                 % (d.get("strings_only_in_eicar") or "(none)"))
    lines.append("- emulated calls only in the EICAR file: %s"
                 % (d.get("calls_only_in_eicar") or "(none)"))
    lines.append("- the emulator SAW the EICAR string in the EICAR file: %s"
                 % d.get("eicar_saw_the_test_string"))
    lines.append("- the emulator SAW the EICAR string in the clean file: %s"
                 % d.get("clean_saw_the_test_string"))
    lines.append("")
    lines.append("NOTE: the clean control and the EICAR control are BOTH "
                 "self-built and harmless.  The clean control exists so "
                 "that the capabilities the C runtime contributes -- "
                 "which appear on every PE -- are not mistaken for "
                 "findings about either file.")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", default=None,
                    help="an extra file to triage alongside the controls")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    r = triage(args.target)
    if args.json:
        print(json.dumps(r, indent=2, sort_keys=True, default=str))
    else:
        print(render(r))
    d = r.get("delta", {})
    ok = (r.get("controls", {}).get("built")
          and d.get("eicar_saw_the_test_string")
          and not d.get("clean_saw_the_test_string"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
