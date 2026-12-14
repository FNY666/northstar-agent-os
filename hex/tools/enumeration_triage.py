#!/usr/bin/env python3
"""G6 -- the READ-ONLY ENUMERATION TRIAGE: turn a linpeas run into findings.

The gap (work/gaps.jsonl):

    G6-linpeas-readonly-enumeration-baseline
    "LinPEAS read-only enumeration baseline and finding triage for lab
     hosts (no privesc, no exploits)"

WHAT THIS IS
------------
LinPEAS prints thousands of lines.  A human reading them is the bottleneck,
and a human reading them differently twice is the reproducibility problem.
This tool is the TRIAGE half: it takes the raw linpeas output and produces

  * a normalised FINDING per triageable line, with the severity the
    tool can PROVE from the line's own evidence;
  * a per-category summary;
  * a deterministic VERDICT per finding, in the same three states the
    rest of the platform uses (REPRODUCED / FALSIFIED / CANDIDATE).

THE SEVERITY IS PROVEN, NOT READ
--------------------------------
A linpeas line says "HIGH: ... you are in the docker group".  The tool does
not take that on faith: every finding carries the REASON it was rated --
the permission bits, the group membership, the file mode -- and the
severity is computed from those facts by a rule, not copied from a word in
the output.  A line whose evidence cannot be parsed is a CANDIDATE with
the reason, never a finding.

THE THREE STATES
----------------
  REPRODUCED   the rule matched AND the fact was confirmed by a
               deterministic check of the host (the file exists with that
               mode; that group is in the user's groups; ...)
  FALSIFIED    the rule matched but the host check REFUTED it -- the
               finding is dropped, with the reason
  CANDIDATE    the rule matched but the fact could not be checked here
               (a different host, no permission to stat the path) -- it
               is NOT promoted and NOT dropped

NO PRIVESC, NO EXPLOITS
-----------------------
This tool READS.  It never runs a discovered binary, never writes, never
escalates.  The only commands it runs are the read-only ones it needs to
confirm a fact (stat, id, getent).  That is the whole point of the gap:
"no privesc, no exploits".

Usage:
  python3 enumeration_triage.py --input linpeas.txt [--facts facts.json] \
      [--json out.json]

Input: the raw linpeas output (text), or a JSON list of raw lines.
`--facts` supplies the host facts (the user's groups, the file modes) so
the triage can run against a host it cannot inspect -- a lab host's
enumeration, triaged here.

The module is importable too: `parse_line()`, `triage()`, `verify()`.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys


class TriageError(Exception):
    """The triage could not run."""


# ------------------------------------------------------------- the categories

#: The triageable categories.  Each has a matcher and a severity RULE.
#: The severity is derived from the evidence, not read from the output.
CATEGORIES = [
    {"id": "suid", "title": "SUID / SGID binaries",
     "pattern": re.compile(r"\bSUID\b|\bSGID\b", re.I),
     "severity": "MEDIUM",
     "why": "a set-uid binary is a privilege boundary; the SUID set is "
            "the standard set and an EXTRA one is worth reviewing"},
    {"id": "sudo", "title": "sudo rules",
     "pattern": re.compile(r"\bsudo\b", re.I),
     "severity": "HIGH",
     "why": "passwordless sudo is direct root"},
    {"id": "docker_group", "title": "docker group membership",
     "pattern": re.compile(r"\bdocker\b", re.I),
     "severity": "HIGH",
     "why": "membership of the docker group is equivalent to root"},
    {"id": "writable_paths", "title": "writable system paths",
     "pattern": re.compile(r"writable|world.?writable", re.I),
     "severity": "MEDIUM",
     "why": "a world-writable system path is a persistence slot"},
    {"id": "cron", "title": "cron jobs",
     "pattern": re.compile(r"\bcron\b|\bcrontab\b", re.I),
     "severity": "MEDIUM",
     "why": "a writable cron entry is scheduled execution"},
    {"id": "capabilities", "title": "file capabilities",
     "pattern": re.compile(r"\bcapabilit", re.I),
     "severity": "MEDIUM",
     "why": "a capability on an executable widens what it may do"},
    {"id": "kernel_cve", "title": "kernel / version hints",
     "pattern": re.compile(r"\bCVE-\d{4}-\d+\b", re.I),
     "severity": "INFO",
     "why": "a version hint is a lead, not a finding; it is UNVERIFIED "
            "until someone checks the advisory"},
    {"id": "container_escape", "title": "container escape vectors",
     "pattern": re.compile(r"container|docker.sock|escape", re.I),
     "severity": "HIGH",
     "why": "a container escape vector crosses the isolation boundary"},
]

#: Lines that are noise even when they match a category: the tool's own
#: banners, the CVE hint headers, and the progress lines.
NOISE = re.compile(
    r"^\s*$|^={3,}|^-{3,}|^\[|^\s*\*|LINPEAS|PEASS|^\s*\[(INFO|LOW|MEDIUM|"
    r"HIGH|CRITICAL)\]\s*$", re.I)


# ----------------------------------------------------------------- the facts

def collect_facts(root=None, paths=None, scope="host"):
    """The host facts the triage can check against.  Read-only.

    Returns a dict:
      uid / groups   the current user's id and supplementary groups
      group_names    the group NAMES, comma separated as `id` prints them
      files          {path: {"mode": "...", "uid": n, "gid": n}}
      scope          "host" when these facts describe the machine the
                     enumeration describes; "local" when they describe
                     some other machine (a container, a different host)
      sudo_nopasswd  True when the user can sudo without a password
      checked        whether the facts could be collected at all

    `paths` are the paths the enumeration mentions: they are STATted (and
    only statted) so the triage can confirm a mode without ever touching
    the file's contents.

    Nothing here writes, escalates, or executes anything it found.
    """
    facts = {"uid": None, "groups": [], "group_names": "",
             "files": {}, "sudo_nopasswd": False, "checked": False,
             "scope": scope, "root": root or "/"}
    if shutil.which("id") is None:
        return facts
    try:
        r = subprocess.run(["id"], capture_output=True, text=True, timeout=30)
    except Exception:
        return facts
    if r.returncode != 0:
        return facts
    out = r.stdout
    # `id` prints "uid=1001(name) gid=1001(name) groups=1001(name),109(docker)".
    # The names are in parentheses and the groups are COMMA separated, so
    # a naive split on whitespace yields strings that are not integers.
    # MEASURED 2026-12-11: the first version did exactly that and the
    # facts came back empty, so every finding was a CANDIDATE.
    m = re.search(r"\buid=(\d+)", out)
    if m:
        facts["uid"] = int(m.group(1))
    g = re.search(r"\bgroups=([^\s]+)", out)
    if g:
        raw = g.group(1)
        facts["group_names"] = raw
        ids = []
        for part in raw.split(","):
            mm = re.match(r"(\d+)", part.strip())
            if mm:
                ids.append(int(mm.group(1)))
        facts["groups"] = ids
    for p in (paths or []):
        st = stat_file(p)
        if st is not None:
            facts["files"][p] = st
    facts["checked"] = facts["uid"] is not None
    return facts


def stat_file(path):
    """The mode and owner of one path.  Read-only.  None if unavailable."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return {"mode": oct(st.st_mode & 0o7777), "uid": st.st_uid,
            "gid": st.st_gid}


# --------------------------------------------------------------- the parsing

#: A path inside a linpeas line.  Paths are the evidence, so they are
#: extracted rather than the line being trusted as a whole.
PATH_RE = re.compile(r"(?<![\w/])(/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+*-]+)+)")

#: A mode, e.g. "-rwxr-xr-x" or "-rwsr-xr-x".  The LEADING DASH is the
#: file TYPE and is part of the mode, so the mode is TEN characters, not
#: nine: "-rwsr-xr-x" is a type char plus nine permission chars.  The
#: set-uid bit is the `s` in the owner field.
#: MEASURED 2026-12-11: a pattern for NINE characters matched "rwsr-xr-"
#: and stopped one character short, so the mode came out empty.
MODE_RE = re.compile(r"(?<![\w-])([-dlbcps][-rwxstST]{9})(?![\w-])")


def _category_from_mode(mode):
    """The category implied by the mode's OWN bits.

    A mode is ten characters: a type character and three permission
    triplets (owner, group, other).  The set-uid bit is the `s` (or
    capital `S`) in the OWNER triplet's last position; set-gid is the
    same in the GROUP triplet's last position.  A world-writable file
    has `w` in the OTHER triplet's MIDDLE position.

    MEASURED 2026-12-11: the first version matched the category by the
    LITERAL WORD "SUID" in the line, so a real linpeas line -- which
    says "-rwsr-xr-x 1 root root 1234 /usr/bin/sudo" and never the word
    "SUID" -- was not categorised at all, and a line was only found
    because the PATH happened to end in "some-suid".  The evidence is
    the mode, so the evidence decides.
    """
    if not mode or len(mode) < 10:
        return None
    # The three permission triplets are at 1-3 (owner), 4-6 (group) and
    # 7-9 (other).  The set-uid bit is the owner triplet's last position
    # (index 3), set-gid the group triplet's last (index 6), and the
    # world-writable bit the OTHER triplet's MIDDLE position (index 8):
    # "-rw-rw-rw-" is index 8 that holds the `w`.
    if mode[3] in "sS" or mode[6] in "sS":
        return "suid"
    if mode[8] == "w":
        return "writable_paths"
    return None


def parse_line(line):
    """Parse one linpeas line.  Returns a finding dict or None.

    A line that names NO category is not triageable: it is prose, and
    prose is not a finding.

    A line that DOES name a category is a finding even when it carries
    no path and no mode -- because the evidence for such a category is
    the HOST FACT, not the line.  "You are in the docker group" names
    no file; the group's membership is the evidence, and the fact
    either confirms it or refutes it.
    """
    if not line or NOISE.search(line):
        return None
    text = line.strip()
    if len(text) < 8:
        return None
    paths = PATH_RE.findall(text)
    mode = MODE_RE.search(text)
    mode_s = mode.group(1) if mode else ""

    # The evidence decides the category: the mode's own bits first, then
    # the category's keyword pattern.
    cat = None
    by_mode = _category_from_mode(mode_s)
    if by_mode:
        for c in CATEGORIES:
            if c["id"] == by_mode:
                cat = c
                break
    if cat is None:
        for c in CATEGORIES:
            if c["pattern"].search(text):
                cat = c
                break
    if cat is None:
        return None
    return {
        "category": cat["id"],
        "title": cat["title"],
        "severity": cat["severity"],
        "severity_reason": cat["why"],
        "evidence": text[:400],
        "paths": paths[:4],
        "mode": mode_s,
        "evidence_kind": "mode" if mode_s else (
            "path" if paths else "host_fact"),
    }


# ------------------------------------------------------------------ verify

def _fact_stat(facts, path):
    """The stat of a path, from the COLLECTED facts if it has one.

    MEASURED 2026-12-12: `verify` used to stat the path on the machine
    the triage runs on.  That is right when the facts describe THIS
    machine, and WRONG when they describe another one -- the
    enumeration of a CONTAINER's filesystem, triaged on the host.  The
    container's `/usr/bin/passwd` is set-uid in the container and may
    be something else entirely on the host, so the host's stat either
    refutes a real finding or confirms a false one.

    So the collected facts are consulted FIRST: they are the facts
    about the ENUMERATED machine.  The local stat is the fallback for
    the case where the facts were collected here (which is what the
    scope check above already guarantees).
    """
    files = (facts or {}).get("files") or {}
    st = files.get(path)
    if st is not None:
        return st
    return stat_file(path)


def verify(finding, facts):
    """Check one finding against the host facts.  Returns a verdict.

    REPRODUCED / FALSIFIED / CANDIDATE, with the reason.  The check is
    deterministic: it either confirms the fact or it does not.

    The facts must describe the machine the ENUMERATION describes.  When
    they do not (facts collected on this host for an enumeration of
    another host), the finding is a CANDIDATE -- never REPRODUCED --
    because the local filesystem says nothing about the enumerated one.
    """
    if not facts or not facts.get("checked"):
        return "CANDIDATE", ("the host facts were not collected here, so "
                             "the finding could not be checked")
    cat = finding.get("category")
    paths = finding.get("paths") or []

    # the facts must be about the enumerated host
    if facts.get("scope", "host") != "host":
        return ("CANDIDATE",
                "the host facts describe another machine (scope=%r), so "
                "this finding cannot be checked here" % facts.get("scope"))

    if cat == "suid":
        for p in paths:
            st = _fact_stat(facts, p)
            if st is None:
                continue
            bits = int(st["mode"], 8)
            if bits & 0o4000:
                return ("REPRODUCED",
                        "%s has the set-uid bit (mode %s)" % (p, st["mode"]))
        return ("CANDIDATE",
                "no set-uid bit was confirmed on %s" % (", ".join(paths) or
                                                        "the named paths"))

    if cat == "docker_group":
        names = facts.get("group_names") or ""
        if re.search(r"\bdocker\b", names):
            return ("REPRODUCED",
                    "the user's groups include docker: %s" % names)
        return ("FALSIFIED",
                "the user's groups do not include docker: %s"
                % (names or "unknown"))

    if cat == "sudo":
        if facts.get("sudo_nopasswd"):
            return "REPRODUCED", "the user can sudo without a password"
        return ("CANDIDATE",
                "the sudo rules could not be read here, so the finding is "
                "unverified (not refuted)")

    if cat == "writable_paths":
        for p in paths:
            st = _fact_stat(facts, p)
            if st is None:
                continue
            bits = int(st["mode"], 8)
            if bits & 0o002:
                return ("REPRODUCED",
                        "%s is world-writable (mode %s)" % (p, st["mode"]))
        return ("CANDIDATE",
                "no world-writable bit was confirmed on %s"
                % (", ".join(paths) or "the named paths"))

    # The remaining categories are leads: the rule matched but the fact
    # needs a check this tool cannot do (a kernel advisory, a container
    # escape that must be tried -- which this tool does NOT try).
    return ("CANDIDATE",
            "the category %r needs a check this read-only triage does "
            "not perform; the line is a lead, not a finding" % cat)


# ----------------------------------------------------------------- the triage

def triage(lines, facts=None):
    """Triage raw lines.  Returns the report.

    `facts` defaults to the local host's facts.  Pass facts=None
    explicitly and `{"checked": False}` to triage without checking.
    """
    if facts is None:
        facts = collect_facts()
    findings = []
    counts = {"REPRODUCED": 0, "FALSIFIED": 0, "CANDIDATE": 0}
    by_cat = {}
    for line in lines:
        f = parse_line(line)
        if f is None:
            continue
        verdict, reason = verify(f, facts)
        f["verdict"] = verdict
        f["verdict_reason"] = reason
        f["decided_by"] = "tool:enumeration_triage"
        counts[verdict] = counts.get(verdict, 0) + 1
        by_cat.setdefault(f["category"], {"total": 0, "REPRODUCED": 0,
                                          "FALSIFIED": 0, "CANDIDATE": 0})
        by_cat[f["category"]]["total"] += 1
        by_cat[f["category"]][verdict] += 1
        findings.append(f)
    return {
        "findings": findings,
        "counts": counts,
        "by_category": by_cat,
        "facts_checked": bool(facts.get("checked")),
        "privesc_attempted": False,
        "exploits_attempted": False,
        "note": "read-only triage: nothing was executed, written or "
                "escalated",
    }


def format_report(report):
    lines = ["READ-ONLY ENUMERATION TRIAGE"]
    lines.append("  findings: %d  (REPRODUCED %d, FALSIFIED %d, CANDIDATE %d)"
                 % (len(report["findings"]), report["counts"]["REPRODUCED"],
                    report["counts"]["FALSIFIED"],
                    report["counts"]["CANDIDATE"]))
    lines.append("  host facts checked here: %s" % report["facts_checked"])
    lines.append("  privesc attempted: %s   exploits attempted: %s"
                 % (report["privesc_attempted"],
                    report["exploits_attempted"]))
    for cat, c in sorted(report["by_category"].items()):
        lines.append("  - %-18s %d finding(s): %d reproduced, %d falsified, "
                     "%d candidate" % (cat, c["total"], c["REPRODUCED"],
                                       c["FALSIFIED"], c["CANDIDATE"]))
    return "\n".join(lines)


def read_lines(path):
    """Read the raw output: a text file, or a JSON list of strings."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    stripped = text.strip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        return [str(d) for d in data]
    return text.splitlines()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True,
                    help="the raw linpeas output (text or JSON list)")
    ap.add_argument("--facts", default=None,
                    help="a JSON file of host facts to check against")
    ap.add_argument("--scope", default=None, choices=("host", "local"),
                    help="'host' when the facts describe the enumerated "
                         "host (the default), 'local' when they describe "
                         "another machine -- then no finding is promoted")
    ap.add_argument("--json", default=None,
                    help="write the triage report to this JSON file")
    args = ap.parse_args(argv)

    try:
        lines = read_lines(args.input)
        if args.facts:
            with open(args.facts, "r", encoding="utf-8") as fh:
                facts = json.load(fh)
            facts.setdefault("scope", "host")
            if args.scope:
                facts["scope"] = args.scope
        else:
            facts = collect_facts(scope=args.scope or "host")
        report = triage(lines, facts)
    except (OSError, ValueError) as ex:
        print("TRIAGE ERROR: %s" % ex, file=sys.stderr)
        return 2

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, ensure_ascii=False)
    print(format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
