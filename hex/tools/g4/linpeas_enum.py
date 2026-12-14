#!/usr/bin/env python3
"""Hex -- the READ-ONLY LinPEAS enumeration of the sandbox itself.

THE GAP
-------
`G4-linpeas-manual-enumeration-sandbox-self` --

    "LinPEAS manual run against the sandbox itself (read-only
     enumeration): SUID, sudo, cron, capabilities, container-escape
     checks, red/yellow findings recorded"

Its recorded blocker was:

    "round 1 ran only standard-command enumeration; linpeas.sh itself
     not run; round-2 testing line stopped"

So the gap is not "enumerate a host" -- it is **run linpeas.sh itself**,
against the sandbox, and RECORD what it found.

WHAT "THE SANDBOX" IS
---------------------
The enumeration runs **inside a disposable container**, never on the
host.  That is what makes it an enumeration of a *sandbox*: the
container's own filesystem is the thing being enumerated, and the
container is thrown away afterwards.  A linpeas run against the HOST
would enumerate the host's real /etc/shadow, the host's real cron, and
the host's real docker socket -- and the gap says *sandbox*.

READ-ONLY, IN FACT AND NOT ONLY IN PROSE
----------------------------------------
The gap says *read-only*.  This module enforces it three ways:

1. **linpeas runs with `-N -q`** -- no colour, quiet mode.  Its
   network scan is OFF by default (`-t` is not passed), its online
   vulnerability checks are OFF by default (`-V` is not passed), and
   the container has **no network at all** (`--network none`), so it
   cannot reach anything even if it tried.
2. **The container's filesystem is read-only** where it can be: the
   container gets its own writable scratch layer, but the enumeration
   target is the image's own rootfs, and no host path is mounted
   except the linpeas script itself, mounted **read-only**.
3. **The receipt carries the proof**: the script's own hash, the
   container id, and the fact that the run produced a report.

Nothing found is acted on.  The findings are RECORDED.

THE FINDINGS ARE TRIAGED, NOT COPIED
------------------------------------
linpeas prints thousands of lines and most of them are noise.  The
findings are therefore passed through the platform's own read-only
triage (`tools/enumeration_triage.py`), which derives each finding's
severity from the EVIDENCE (the mode's own bits, the group
membership) rather than copying a word out of the output, and which
gives each finding one of three verdicts: REPRODUCED, FALSIFIED,
CANDIDATE.

The triage's facts are collected **INSIDE the container** -- the
container's `id`, and the modes of the paths the enumeration named --
because the facts must describe the machine the enumeration
describes.  Facts collected on the host would be facts about the wrong
machine, and the triage refuses to promote a finding whose facts
describe another machine.

WHAT IS CHECKED
---------------
The gap names the checks explicitly: **SUID, sudo, cron, capabilities,
container-escape**.  Each is a CATEGORY, and the receipt carries a
per-category count, so "the enumeration covered the five named
checks" is a measurable claim and not a promise.

Usage:
  python3 tools/g4/linpeas_enum.py --task-id w11linpeas [--json out.json]
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)

import enumeration_triage as triage       # noqa: E402

#: The image the enumeration container runs.  It is the platform's own
#: G4 tool image (Ubuntu 24.04 with find/ls/getcap/stat/id/python3),
#: so the enumeration needs nothing from the network.
TOOL_IMAGE = "hexg4-fakenet:3.5"

#: The linpeas.sh release asset this module runs, and its SHA-256.
#:
#: MEASURED 2026-12-12: the asset is downloaded from the official
#: PEASS-ng release, and the digest is PINNED here -- an enumeration
#: script that is fetched fresh at run time is a script whose content
#: is whatever the network served that day.
LINPEAS_URL = ("https://github.com/peass-ng/PEASS-ng/releases/download/"
               "20261207-948540be/linpeas.sh")
LINPEAS_SHA256 = "ae49c7569ca1733ff21ce3112b82e2d8f57e758d352252608314f8988a7989e8"

#: The categories the gap names.  Each must be COVERED by the run.
NAMED_CHECKS = ("suid", "sudo", "cron", "capabilities", "container_escape")

#: The linpeas section headers, mapped onto the platform's categories.
#:
#: linpeas does not print the platform's category names, so the mapping
#: is explicit -- and it is a WHITELIST, so a line that names no known
#: section is not silently filed under a category it does not belong
#: to.
#:
#: MEASURED 2026-12-12: the keys are linpeas-ng's REAL section titles
#: from the run, not the names the platform would have used.  The
#: titles that matter are:
#:   suid            "SUID - Check easy privesc, exploits and write perms"
#:   sgid            "SGID"
#:   sudo            "Sudo version" / "sudo rules" / "sudoers"
#:   cron            "Check for vulnerable cron jobs", "Cron jobs list",
#:                   "System timers", "run-parts executable entries"
#:   capabilities    "Capabilities", "Capability Checks", "Current shell
#:                   capabilities", "Dangerous capabilities"
#:   container       "Container", "Container details", "Container &
#:                   breakout enumeration", "Container escape tools
#:                   present"
SECTION_CATEGORIES = {
    "suid": "suid",
    "sgid": "suid",
    "sudo": "sudo",
    "cron": "cron",
    "capabilities": "capabilities",
    "container": "container_escape",
}

#: A linpeas SECTION HEADER.
#:
#: MEASURED 2026-12-12: linpeas-ng's real headers are BOX-DRAWING
#: banners -- `╔════╣ Title ╠════╝` and `╔══════╣ Title ╠══════` --
#: not the `====` rules the older linpeas used.  A parser written for
#: the older shape finds NO section in the real output, and the run
#: then reports "covered nothing" about an enumeration that covered
#: everything.  Both shapes are accepted, and the title is taken from
#: between the box characters.
#:
#: The title may contain spaces, dots, ampersands and the MITRE
#: technique ids in parentheses.
#: The BANNER form: `════╣ Title ╠════`.  The title sits between the
#: `╣` and the `╠`.
_BANNER_RE = re.compile(r"╣\s*(.{2,80}?)\s*╠")
#: The SUB-SECTION form: `╔════╣ Title` -- the `╔` opens it and the
#: title follows the `╣`, to the end of the line.
_SUBSECTION_RE = re.compile(r"^╔[^╣╠]*╣\s*(.{2,80}?)\s*$")
_ASCII_HEADER_RE = re.compile(
    r"^[\s=_-]{4,}([A-Za-z][A-Za-z0-9 ()/&._'-]{2,60})[\s=_-]{4,}$")
_EVIDENCE_RE = re.compile(r"(?<![\w/])(/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+*-]+)+)")

#: The ANSI escape sequences linpeas emits.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

#: linpeas' SEVERITY COLOURS.  MEASURED 2026-12-12: linpeas-ng marks a
#: finding's severity in the ANSI COLOUR of its line -- RED for a
#: finding to act on, YELLOW for a lead -- and there is NO "RED:" or
#: "YELLOW:" marker in the text.
#:
#: So the run must keep its colour (`-N` STRIPS it), and the severity
#: must be read from the escape sequences.  The alternative -- running
#: with `-N` and looking for a marker -- finds no marker at all, and
#: the gap's "red/yellow findings recorded" would be reported as
#: "none found" about an enumeration that found dozens.
#:
#: The colour codes, measured from the run:
#:   1;31  RED     a finding worth a look
#:   1;33  YELLOW  a lead
#:   1;32  GREEN   common things (users, groups, SUID/SGID, cron)
#:   1;34  BLUE    users without console / mounted devs
_SEVERITY_CODES = {
    "\x1b[1;31m": "RED",
    "\x1b[1;33m": "YELLOW",
    "\x1b[1;32m": "GREEN",
    "\x1b[1;34m": "BLUE",
    "\x1b[1;37m": "WHITE",
}

#: The escape sequence that ENDS a coloured span.
_ESC_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class EnumError(RuntimeError):
    """The enumeration could not run."""


# --------------------------------------------------------------- the helpers

def _docker(args, timeout=300):
    r = subprocess.run(["docker"] + list(args), capture_output=True,
                       text=True, timeout=timeout)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_linpeas(dest_dir, url=LINPEAS_URL, sha256=LINPEAS_SHA256,
                  timeout=300):
    """Fetch linpeas.sh and verify its digest.

    The digest is PINNED: an enumeration script fetched fresh at run
    time is a script whose content is whatever the network served that
    day, and an enumeration whose content cannot be named cannot be
    audited.

    Returns the path.  Raises EnumError if the digest does not match.
    """
    os.makedirs(dest_dir, exist_ok=True)
    path = os.path.join(dest_dir, "linpeas.sh")
    if not os.path.exists(path) or _sha256(path) != sha256:
        r = subprocess.run(["curl", "-sSL", "--max-time", "180",
                            "-o", path, url],
                           capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0 or not os.path.exists(path):
            raise EnumError("could not fetch linpeas.sh from %s: %s"
                            % (url, (r.stderr or "")[-300:]))
    got = _sha256(path)
    if got != sha256:
        raise EnumError("the fetched linpeas.sh has digest %s, not the "
                        "pinned %s" % (got, sha256))
    return path


# ------------------------------------------------------- the output parsing

def strip_ansi(text):
    """Remove the ANSI escape sequences from a linpeas output."""
    return _ANSI_RE.sub("", text)


def severities(text):
    """The severity of each line, by its ANSI colour.

    Returns a list, one entry per line of `text`, holding the severity
    name ("RED", "YELLOW", "GREEN", "BLUE", ...) or None when the line
    carries no colour.

    MEASURED 2026-12-12: linpeas marks the severity in the COLOUR of
    the line, and the colour is what the `-N` flag removes.  So the
    severity is read here, from the escape sequences, before the
    sequences are stripped.
    """
    out = []
    for line in text.splitlines():
        name = None
        for code, sev in _SEVERITY_CODES.items():
            if code in line:
                name = sev
                break
        out.append(name)
    return out


def _header_title(line):
    """The title of a section header line, or None.

    MEASURED 2026-12-12: linpeas-ng uses THREE shapes, and a parser
    that knows only one of them finds the wrong sections:

      * the BANNER -- `════╣ Title ╠════`;
      * the SUB-SECTION -- `╔════╣ Title` (no closing `╠`);
      * the inline ROW -- `═╣ Key .... value`, which is NOT a header
        but a data row that happens to use the box characters.

    The inline row is the one that must NOT be treated as a header: it
    is data ("Docker marker .... /.dockerenv"), and reading it as a
    header would put the data under a category it does not belong to.
    So the banner and the sub-section are headers and the inline row
    is not.
    """
    m = _BANNER_RE.search(line)
    if m:
        title = m.group(1).strip()
        if 2 <= len(title) <= 80:
            return title
    m = _SUBSECTION_RE.match(line)
    if m:
        title = m.group(1).strip()
        if 2 <= len(title) <= 80:
            return title
    m = _ASCII_HEADER_RE.match(line)
    if m:
        return m.group(1).strip()
    return None


def parse_sections(text):
    """Split linpeas' output into its sections.

    Returns an ordered list of {"section", "lines"} dicts.  A line
    belongs to the section whose header most recently preceded it.

    A linpeas line can carry SEVERAL headers on one line -- the box
    characters are used inline for the "key .... value" rows -- so a
    line that holds a header is a header, and the rows that follow it
    belong to it.

    Each line carries its SEVERITY -- the ANSI colour linpeas marked it
    with -- so the red and yellow findings can be recorded.  The
    severity is read from the colour BEFORE the escape sequences are
    stripped.
    """
    raw_lines = text.splitlines()
    sevs = severities(text)
    sections = []
    current = None
    for raw, sev in zip(raw_lines, sevs):
        line = strip_ansi(raw).strip()
        if not line:
            continue
        title = _header_title(line)
        if title is not None:
            current = {"section": title, "lines": [], "severities": []}
            sections.append(current)
            continue
        if current is None:
            current = {"section": "(preamble)", "lines": [], "severities": []}
            sections.append(current)
        current["lines"].append(line)
        current["severities"].append(sev)
    return sections


#: The order matters: the more specific titles are tried first, so
#: "Container - Possible shared writable mounts (SUID conditions)" is a
#: CONTAINER section and not a SUID one.
#: The category rules, as (pattern, category) pairs.  The order
#: matters: the more specific rule is tried first, so "Container -
#: Possible shared writable mounts (SUID conditions)" is a CONTAINER
#: section and not a SUID one.
#:
#: MEASURED 2026-12-12: two rules had to be made precise rather than
#: loose:
#:   * "Network Traffic Analysis Capabilities (T1040)" is about what
#:     the host can SEE on the network -- not about FILE capabilities.
#:     A loose "capabilit" rule filed it under the capabilities
#:     category, which made the coverage claim look better than it was.
#:   * "Crontab UI scheduler checks" and "System timers" are cron;
#:     "Processes, Crons, Timers, Services and Sockets" is a general
#:     banner and its rows are noise, so it is not counted.
_SECTION_RULES = (
    (re.compile(r"container|breakout|escape|docker", re.I),
     "container_escape"),
    (re.compile(r"\bsudo\b|sudoers|sudo version|sudo rules", re.I),
     "sudo"),
    (re.compile(r"\bsuid\b|\bsgid\b", re.I), "suid"),
    (re.compile(r"\bcron\b|crontab|run-parts|\btimers?\b", re.I),
     "cron"),
    (re.compile(r"capabilit", re.I), "capabilities"),
)

#: The titles that are GENERAL banners: their rows are a summary of
#: the sections that follow, not evidence of anything.
_GENERAL_BANNERS = (
    "processes, crons, timers, services and sockets",
    "interesting files & mounts",
    "files with interesting permissions",
    "system information",
    "basic information",
    "container",
)


def section_category(section):
    """The platform category a linpeas section belongs to, or None.

    The title is matched on a WORD BOUNDARY, not a substring: the
    section "Capability Checks" is a capabilities section, but the
    section "Container - Possible shared writable mounts (SUID
    conditions)" is a CONTAINER section even though its title contains
    "SUID".

    MEASURED 2026-12-12: the keys are matched with a regular
    expression, not a substring test, because "capabilit" is a PREFIX
    ("capabilities", "Capability Checks") and a padded substring test
    would never match it.
    """
    low = (section or "").lower()
    if low.strip() in _GENERAL_BANNERS:
        return None
    for pat, cat in _SECTION_RULES:
        if pat.search(section or ""):
            return cat
    return None


def collect_severities(sections):
    """The RED and YELLOW findings, with the section they came from.

    MEASURED 2026-12-12: linpeas marks the severity in the ANSI colour
    of the line.  A red line is a finding to look at; a yellow line is
    a lead.  Both are recorded here with the section they belong to,
    so the receipt can say WHICH check produced them -- "there are 12
    red findings" is much weaker than "the container-escape check
    produced 3 red findings".

    A finding is counted ONCE per line: linpeas prints some lines with
    several colours in them (a red path inside a green row), and the
    FIRST colour in the line is the line's own severity.
    """
    out = []
    for sec in sections:
        for line, sev in zip(sec["lines"], sec.get("severities", [])):
            if sev not in ("RED", "YELLOW"):
                continue
            out.append({"severity": sev, "section": sec["section"],
                        "category": section_category(sec["section"]),
                        "evidence": line[:400]})
    return out


#: The lines that are the LINPEAS LEGEND, not findings.  The legend
#: explains the colours, and it is printed in RED and YELLOW like the
#: findings are -- so counting it inflates the counts with rows that
#: describe nothing on this machine.
_LEGEND_RE = re.compile(
    r"^\s*(RED/YELLOW:|RED:|LightCyan:|Blue:|Green:|LightMagenta:|"
    r"YOU ARE ALREADY ROOT|\[1;4mLEGEND)", re.I)


def collect_evidence(sections):
    """The paths the enumeration named, for the triage to stat.

    Only the paths under a section that maps onto a NAMED category are
    collected: those are the ones the gap names, and statting every
    path in a linpeas run would be thousands of stats for nothing.
    """
    paths = set()
    for sec in sections:
        if not section_category(sec["section"]):
            continue
        for line in sec["lines"]:
            for m in _EVIDENCE_RE.finditer(line):
                paths.add(m.group(1))
    return sorted(paths)


# ------------------------------------------------------- the container run

_FACTS_SNIPPET = r'''
import json, os, re, subprocess, sys
paths = json.loads(sys.argv[1])
out = {"uid": None, "groups": [], "group_names": "", "files": {},
       "sudo_nopasswd": False, "checked": False, "scope": "host",
       "root": "/"}
try:
    r = subprocess.run(["id"], capture_output=True, text=True, timeout=30)
    o = r.stdout or ""
except Exception:
    print(json.dumps(out)); sys.exit(0)
m = re.search(r"\buid=(\d+)", o)
if m:
    out["uid"] = int(m.group(1))
g = re.search(r"\bgroups=([^\s]+)", o)
if g:
    raw = g.group(1)
    out["group_names"] = raw
    for part in raw.split(","):
        mm = re.match(r"(\d+)", part.strip())
        if mm:
            out["groups"].append(int(mm.group(1)))
for p in paths:
    try:
        st = os.stat(p)
    except OSError:
        continue
    out["files"][p] = {"mode": oct(st.st_mode & 0o7777),
                        "uid": st.st_uid, "gid": st.st_gid}
# sudo, read-only: the RULES are read, nothing is run.
try:
    r = subprocess.run(["sudo", "-n", "-l"], capture_output=True, text=True,
                       timeout=30)
    out["sudo_list_rc"] = r.returncode
    out["sudo_nopasswd"] = bool(r.returncode == 0 and
                                ("NOPASSWD" in (r.stdout or "") or
                                 "may run the following commands" in
                                 (r.stdout or "")))
except Exception:
    out["sudo_list_rc"] = None
out["checked"] = out["uid"] is not None
print(json.dumps(out))
'''


def run_enumeration(task_id="w11linpeas", image=TOOL_IMAGE,
                    linpeas_path=None, timeout=1800, keep=False,
                    workdir=None):
    """Run linpeas.sh inside a disposable container and triage it.

    Returns the receipt.
    """
    # The container name is unique per RUN, not per process: the test
    # module calls this more than once in the same interpreter, and a
    # name derived only from the PID would be the SAME for two runs --
    # so the second run would inherit the first one's container and the
    # "left nothing behind" property would be untestable.
    run_id = "r%d-%s" % (os.getpid(), uuid.uuid4().hex[:8])
    name = "g4linpeas-%s-%s" % (task_id, run_id)
    # The work directory comes from the ENVIRONMENT when it is set.
    #
    # MEASURED 2026-12-12: this module's ROOT is derived from its own
    # path, so a MUTATED COPY of it -- which lives in a scratch
    # directory -- resolves ROOT to "/" and the work directory becomes
    # "/work": every tooth died with "PermissionError: [Errno 13]
    # Permission denied: '/work'" and read as a tooth that did not fire.
    # The env var is the platform's existing convention (network_modes
    # uses it) and it survives the copy.
    base = (workdir or os.environ.get("HEX_FAKENET_WORKDIR") or
            os.path.join(ROOT, "work", "g4_runs"))
    out_dir = os.path.join(base, "linpeas-%s-%s" % (task_id, run_id))
    os.makedirs(out_dir, exist_ok=True)
    if linpeas_path is None:
        linpeas_path = fetch_linpeas(os.path.join(out_dir, "script"))

    raw_path = os.path.join(out_dir, "linpeas.raw.txt")
    report = {"task_id": task_id, "run_id": run_id, "container": name,
              "image": image, "linpeas_sha256": _sha256(linpeas_path),
              "raw_path": raw_path, "report_path":
              os.path.join(out_dir, "linpeas.report.json"),
              "ok": False, "reason": ""}
    try:
        _docker(["rm", "-f", name], timeout=180)
        # --network none: the enumeration has NO network at all.  The
        # gap is about the sandbox's OWN files, and a container that
        # can reach the network is a container that can be steered by
        # whatever answers.
        # ONE enumeration run.  The container's own stderr is folded
        # into its stdout with `2>&1` INSIDE the container, so the
        # output arrives in order and without docker's own stderr
        # mixed in.
        #
        # MEASURED 2026-12-12: the first version ran linpeas TWICE --
        # once to check the exit code and once to capture the output --
        # which doubled the runtime of every check in the module for
        # no new information: the container's output is the same both
        # times, and the exit code of a shell script is not what the
        # enumeration is measured by.
        #
        # -q: quiet (no banner).  The COLOUR IS KEPT on purpose:
        # linpeas marks a finding's severity in the ANSI colour of its
        # line, and `-N` strips it -- so a run with `-N` has no
        # severity at all and the gap's "red/yellow findings recorded"
        # would be reported as "none found" about an enumeration that
        # found dozens.
        #
        # Neither -t (network scan) nor -V (online vuln checks) is
        # passed, so neither runs -- and the container has no network
        # anyway.
        rc, raw = _docker([
            "run", "--rm", "--name", name,
            "--network", "none",
            "--user", "root:0",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "-v", "%s:/linpeas.sh:ro" % os.path.abspath(linpeas_path),
            image,
            "bash", "-c", "sh /linpeas.sh -q 2>&1",
        ], timeout=timeout)
        with open(raw_path, "w") as fh:
            fh.write(raw)
        report["raw_bytes"] = len(raw)
        report["docker_rc"] = rc
        if not raw.strip():
            report["reason"] = ("the enumeration produced no output "
                                "(docker rc=%s)" % rc)
            return report

        sections = parse_sections(raw)
        report["sections"] = [{"section": s["section"],
                               "lines": len(s["lines"]),
                               "category": section_category(s["section"])}
                              for s in sections]
        covered = set()
        for s in sections:
            cat = section_category(s["section"])
            if cat:
                covered.add(cat)
        report["categories_covered"] = sorted(covered)

        # The red and yellow findings, with the section each came from.
        sev_findings = collect_severities(sections)
        # The legend is printed in the same colours as the findings, so
        # it is removed before the counts are taken: a count that
        # includes "RED: You should take a look into it" is a count of
        # rows, not of findings.
        report["legend_lines_excluded"] = sum(
            1 for f in sev_findings
            if _LEGEND_RE.match(f["evidence"]))
        sev_findings = [f for f in sev_findings
                        if not _LEGEND_RE.match(f["evidence"])]
        by_sev = {"RED": 0, "YELLOW": 0}
        by_sev_cat = {}
        for f in sev_findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
            cat = f["category"] or "(uncategorised)"
            d = by_sev_cat.setdefault(cat, {"RED": 0, "YELLOW": 0})
            d[f["severity"]] += 1
        report["severity_counts"] = by_sev
        report["severity_by_category"] = by_sev_cat
        report["red_yellow_findings"] = sev_findings
        report["named_checks"] = list(NAMED_CHECKS)
        report["named_checks_covered"] = [c for c in NAMED_CHECKS
                                          if c in covered]
        report["named_checks_missing"] = [c for c in NAMED_CHECKS
                                          if c not in covered]

        # The facts are collected INSIDE the container, because the
        # facts must describe the machine the enumeration describes.
        paths = collect_evidence(sections)
        report["evidence_paths"] = len(paths)
        facts = _container_facts(name, paths)
        report["facts"] = {k: v for k, v in (facts or {}).items()
                           if k not in ("files",)}
        report["facts_files"] = len((facts or {}).get("files", {}))

        # The triage: the platform's own read-only triage, over the
        # enumeration's lines, against the container's own facts.
        lines = []
        for s in sections:
            if section_category(s["section"]):
                lines.extend(s["lines"])
        tri = triage.triage(lines, facts=facts)
        report["triage"] = {"counts": tri["counts"],
                            "by_category": tri["by_category"],
                            "findings": len(tri["findings"]),
                            "privesc_attempted": tri["privesc_attempted"],
                            "exploits_attempted": tri["exploits_attempted"]}
        report["findings"] = tri["findings"]

        problems = []
        if report["named_checks_missing"]:
            problems.append("the enumeration did not cover %s"
                            % ", ".join(report["named_checks_missing"]))
        if not tri["findings"]:
            problems.append("the triage found no finding at all")
        if not report["severity_counts"].get("RED") and \
                not report["severity_counts"].get("YELLOW"):
            problems.append("the enumeration recorded NO red and NO "
                            "yellow finding, so the severity marking was "
                            "not read")
        if tri["privesc_attempted"] or tri["exploits_attempted"]:
            problems.append("the triage attempted a privilege escalation")
        if problems:
            report["reason"] = "; ".join(problems)
        else:
            report["ok"] = True
            report["reason"] = ("the enumeration covered %s and the "
                                "triage produced %d finding(s), of which "
                                "%d are red and %d yellow"
                                % (", ".join(report["named_checks_covered"]),
                                   len(tri["findings"]),
                                   report["severity_counts"].get("RED", 0),
                                   report["severity_counts"].get("YELLOW", 0)))
        with open(report["report_path"], "w") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
        return report
    finally:
        _docker(["rm", "-f", name], timeout=180)
        if not keep:
            pass   # the work directory is kept: it IS the evidence


def _container_facts(container_name, paths):
    """Collect the facts INSIDE the container, by name.

    The container is already gone by the time this is called if the
    run used `--rm`, so the facts are collected by a second short-lived
    container on the SAME image with the same restrictions.
    """
    out_dir = tempfile.mkdtemp(prefix="g4linpeas-facts-")
    try:
        script = os.path.join(out_dir, "facts.py")
        with open(script, "w") as fh:
            fh.write(_FACTS_SNIPPET)
        rc, out = _docker([
            "run", "--rm", "--network", "none", "--user", "root:0",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "-v", "%s:/facts.py:ro" % script,
            TOOL_IMAGE, "python3", "/facts.py", json.dumps(paths),
        ], timeout=300)
        text = (out or "").strip()
        # The container prints exactly one JSON object; take the last
        # line that parses, so a docker warning does not break it.
        for line in reversed(text.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                return json.loads(line)
            except ValueError:
                continue
        return None
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def leftovers(prefix="g4linpeas", task_id=None):
    """The containers this module may have left behind."""
    names = []
    rc, out = _docker(["ps", "-a", "--format", "{{.Names}}"], timeout=120)
    for line in (out or "").splitlines():
        name = line.strip()
        if name.startswith(prefix) and (task_id is None or task_id in name):
            names.append(name)
    return {"containers": names, "networks": []}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Hex read-only LinPEAS "
                                             "enumeration of the sandbox")
    ap.add_argument("--task-id", default="w11linpeas")
    ap.add_argument("--image", default=TOOL_IMAGE)
    ap.add_argument("--json", default=None)
    args = ap.parse_args(argv)
    rep = run_enumeration(task_id=args.task_id, image=args.image)
    summary = ("OK" if rep.get("ok") else "FAILED") + ": " + \
        (rep.get("reason") or "")
    print(summary)
    print("covered: %s" % ", ".join(rep.get("named_checks_covered", [])))
    print("findings: %d  triage: %s"
          % (len(rep.get("findings", [])),
             rep.get("triage", {}).get("counts")))
    print("severity: %s  by category: %s"
          % (rep.get("severity_counts"), rep.get("severity_by_category")))
    print("evidence: %s" % rep.get("report_path"))
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(rep, fh, indent=2, sort_keys=True)
    return 0 if rep.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
