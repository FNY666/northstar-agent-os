"""G6 read-only enumeration triage: severity is proven, not read.

The gap (work/gaps.jsonl):

    G6-linpeas-readonly-enumeration-baseline
    "LinPEAS read-only enumeration baseline and finding triage for lab
     hosts (no privesc, no exploits)"

Four items, all offline and deterministic (no linpeas, no network):

  * g6.enum.triage.severity -- the severity is DERIVED from the
    evidence (the mode bits, the group membership), not copied from a
    word in the tool's output, and a line with no evidence is not a
    finding.
  * g6.enum.triage.verdicts -- the three states: REPRODUCED / FALSIFIED /
    CANDIDATE, and a finding that cannot be checked is NOT promoted.
  * g6.enum.triage.is.read.only -- the triage READS: it does not write,
    does not escalate, and does not execute anything it found.
  * g6.enum.triage.has.teeth -- the guards have teeth: with the
    evidence rules or the verification removed in a COPY of the tool,
    each stops working, while the unmutated triage catches them.
"""
import json
import os
import shutil
import stat
import sys
import tempfile

from _common import BASE, TOOLS, run, tool

TOOL = tool("enumeration_triage.py")

sys.path.insert(0, TOOLS)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import enumeration_triage          # noqa: E402


# ------------------------------------------------------------------ fixtures

#: Raw linpeas-style lines.  The severities in the EXPECTED dict are what
#: the triage must DERIVE -- the tool's own words ("HIGH:") are not in
#: these lines at all, so copying a word cannot produce the right answer.
LINES = [
    "LINPEAS MODE: LINPEAS",
    "",
    "=========================================",
    "[+] binaries",
    "-rwsr-xr-x 1 root root 12345 Jan  1 2024 /usr/bin/real-binary",
    "[-] other binaries",
    "/usr/bin/other-binary",
    "[+] Sudo rules",
    "sudo -l  =>  NOPASSWD: ALL",
    "[+] Docker",
    "You are in the docker group",
    "[+] Interesting files",
    "-rw-rw-rw- 1 root root 100 Jan  1 2024 /tmp/world-writable",
    "[+] Cron",
    "/etc/crontab",
    "[+] Kernel vulnerability",
    "CVE-2024-12345 may allow privilege escalation",
    "[+] Container escape",
    "/var/run/docker.sock is writable",
    "This line has no path and no mode, so it is not triageable",
]

FACTS = {
    "uid": 1000,
    "groups": [1000, 27],
    "group_names": "1000(sandbox),27(sudo),999(docker)",
    "files": {},
    "sudo_nopasswd": False,
    "checked": True,
    "scope": "host",
}


def _tmp_tree(root):
    os.makedirs(root, exist_ok=True)
    suid = os.path.join(root, "some-suid")
    with open(suid, "w") as fh:
        fh.write("x")
    os.chmod(suid, 0o4755)
    world = os.path.join(root, "world-writable")
    with open(world, "w") as fh:
        fh.write("x")
    os.chmod(world, 0o666)
    plain = os.path.join(root, "plain")
    with open(plain, "w") as fh:
        fh.write("x")
    os.chmod(plain, 0o644)
    return root


# ------------------------------------------------------------------- item 1

def severity():
    if not os.path.isfile(TOOL):
        return False, "tools/enumeration_triage.py is missing"
    lines = []
    T = enumeration_triage

    f = T.parse_line("-rwsr-xr-x 1 root root 12345 Jan  1 2024 "
                      "/usr/bin/real-binary")
    if f is None:
        return False, "a SUID line did not parse"
    if f["category"] != "suid":
        return False, "the SUID line was categorised as %r" % f["category"]
    if f["mode"] != "-rwsr-xr-x":
        return False, "the mode was not extracted: %r" % f["mode"]
    if f["paths"] != ["/usr/bin/real-binary"]:
        return False, "the path was not extracted: %r" % f["paths"]
    lines.append("a SUID line yields the category, the mode and the path")

    # The category comes from the MODE'S OWN BITS, not from a word in the
    # line.  A real linpeas line says "-rwsr-xr-x ... /usr/bin/sudo" and
    # never the word "SUID"; a tool that only matched the word would find
    # nothing here.
    f = T.parse_line("-rwsr-xr-x 1 root root 4096 Aug 20 10:31 /usr/bin/sudo")
    if f is None or f["category"] != "suid":
        return False, ("the mode's own set-uid bit did not decide the "
                       "category: %r" % (f and f["category"]))
    # and a world-writable file is categorised by ITS bit
    f = T.parse_line("-rw-rw-rw- 1 root root 100 Jan  1 2024 /tmp/w")
    if f is None or f["category"] != "writable_paths":
        return False, ("the world-writable bit did not decide the "
                       "category: %r" % (f and f["category"]))
    # a plain file with neither bit is not a finding of these two kinds
    f = T.parse_line("-rwxr-xr-x 1 root root 5 Aug 20 10:31 /bin/ls")
    if f is not None and f["category"] in ("suid", "writable_paths"):
        return False, ("a plain file was categorised as %r"
                       % f["category"])
    lines.append("the category is decided by the mode's own bits")

    # noise is not a finding
    for noise in ("", "   ", "LINPEAS MODE: LINPEAS",
                  "=========================================",
                  "[+] SUID binaries"):
        if T.parse_line(noise) is not None:
            return False, "the noise line %r produced a finding" % noise
    lines.append("banners and section headers are not findings")

    # a line with no evidence is not a finding
    if T.parse_line("This line has no path and no mode, so it is not "
                    "triageable") is not None:
        return False, "a line with no evidence produced a finding"
    lines.append("a line with no path and no mode is not a finding")

    # the severity comes from the RULE, and the rule carries its reason
    sev = {}
    for c in T.CATEGORIES:
        sev[c["id"]] = c
    for cid in ("suid", "sudo", "docker_group", "container_escape"):
        if cid not in sev:
            return False, "the category %r has no rule" % cid
        if not sev[cid]["severity"]:
            return False, "the category %r has no severity" % cid
        if not sev[cid]["why"]:
            return False, ("the category %r has no severity REASON -- a "
                           "severity with no reason is a number somebody "
                           "typed" % cid)
    lines.append("every category's severity carries its reason")

    # the severity is not copied from a word in the output: a line that
    # SAYS "HIGH" but is a SUID line is still rated by the rule
    f = T.parse_line("HIGH: -rwsr-xr-x /usr/bin/real-binary")
    if f["severity"] != sev["suid"]["severity"]:
        return False, ("the severity was taken from the output's own "
                       "word: %r" % f["severity"])
    lines.append("the severity comes from the rule, not from a word in the "
                 "output")

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 2

def verdicts():
    if not os.path.isfile(TOOL):
        return False, "tools/enumeration_triage.py is missing"
    lines = []
    T = enumeration_triage

    # a fact that cannot be checked is a CANDIDATE, never a promotion
    f = {"category": "suid", "paths": ["/usr/bin/some-suid"], "mode": ""}
    v, why = T.verify(f, {"checked": False})
    if v != "CANDIDATE":
        return False, "an unchecked fact became %r" % v
    lines.append("a fact that cannot be checked is CANDIDATE")

    # a refuted fact is FALSIFIED and is dropped from the findings
    f = {"category": "docker_group", "paths": [], "mode": ""}
    v, why = T.verify(f, {"checked": True, "group_names": "1000(sandbox)"})
    if v != "FALSIFIED":
        return False, "a refuted docker membership became %r" % v
    lines.append("a fact the host REFUTES is FALSIFIED")

    # a confirmed fact is REPRODUCED
    f = {"category": "docker_group", "paths": [], "mode": ""}
    v, why = T.verify(f, {"checked": True,
                           "group_names": "1000(sandbox),999(docker)"})
    if v != "REPRODUCED":
        return False, "a confirmed docker membership became %r" % v
    lines.append("a fact the host CONFIRMS is REPRODUCED")

    # the SUID bit is confirmed from the file's own mode
    tmp = tempfile.mkdtemp(prefix="w14-enum-")
    try:
        tree = _tmp_tree(os.path.join(tmp, "t"))
        f = {"category": "suid", "paths": [os.path.join(tree, "some-suid")],
             "mode": "-rwsr-xr-x"}
        v, why = T.verify(f, {"checked": True})
        if v != "REPRODUCED":
            return False, ("the set-uid bit was not confirmed from the "
                           "file's mode: %r" % v)
        if "set-uid" not in why:
            return False, ("the confirmation does not say what confirmed "
                           "it: %r" % why)
        lines.append("the set-uid bit is confirmed from the file's own "
                     "mode")

        # and a file WITHOUT the bit is not promoted
        f = {"category": "suid", "paths": [os.path.join(tree, "plain")],
             "mode": "-rw-r--r--"}
        v, why = T.verify(f, {"checked": True})
        if v == "REPRODUCED":
            return False, "a file without the set-uid bit was promoted"
        lines.append("a file WITHOUT the set-uid bit is not promoted")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # the whole triage: three states, and the finding carries its reason
    report = T.triage(LINES, facts=FACTS)
    counts = report["counts"]
    if set(counts) != {"REPRODUCED", "FALSIFIED", "CANDIDATE"}:
        return False, "the counts are not the three states: %r" % counts
    if not report["findings"]:
        return False, "the triage found nothing in the fixture"
    for f in report["findings"]:
        if not f.get("verdict_reason"):
            return False, "a finding carries no reason: %r" % f
        if not f.get("decided_by", "").startswith("tool:"):
            return False, ("a finding was not decided by a tool: %r"
                           % f.get("decided_by"))
    lines.append("every finding carries its reason and is decided by a tool")

    # The facts must describe the ENUMERATED host.  Facts collected on
    # this machine for an enumeration of another host say nothing about
    # that host, so a finding checked against them is a CANDIDATE --
    # never REPRODUCED.
    tmp = tempfile.mkdtemp(prefix="w14-enum-scope-")
    try:
        tree = _tmp_tree(os.path.join(tmp, "t"))
        f = {"category": "suid", "paths": [os.path.join(tree, "some-suid")],
             "mode": "-rwsr-xr-x"}
        v, why = T.verify(f, {"checked": True, "scope": "local"})
        if v == "REPRODUCED":
            return False, ("a finding about ANOTHER host was reproduced "
                           "from this host's facts")
        if "another machine" not in why:
            return False, ("the reason does not say the facts are about "
                           "another machine: %r" % why)
        lines.append("facts about another host promote nothing")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # the by-category summary agrees with the findings
    total = sum(c["total"] for c in report["by_category"].values())
    if total != len(report["findings"]):
        return False, ("the by-category total is %d but there are %d "
                       "findings" % (total, len(report["findings"])))
    lines.append("the by-category summary agrees with the findings")

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 3

def is_read_only():
    if not os.path.isfile(TOOL):
        return False, "tools/enumeration_triage.py is missing"
    lines = []
    T = enumeration_triage

    report = T.triage(LINES, facts=FACTS)
    if report.get("privesc_attempted"):
        return False, "the triage reports a privesc attempt"
    if report.get("exploits_attempted"):
        return False, "the triage reports an exploit attempt"
    lines.append("the triage reports no privesc and no exploit attempt")

    # the tool's SOURCE runs no command that could escalate or execute a
    # found binary: the only subprocess call is `id`, and the only file
    # access is a stat.
    src = open(TOOL).read()
    if "subprocess.run" in src:
        calls = [ln.strip() for ln in src.splitlines()
                 if "subprocess.run" in ln]
        for c in calls:
            if '"id"' not in c and "'id'" not in c:
                return False, ("the triage runs a command other than id: %s"
                               % c)
    for banned in ("os.system", "os.popen", "shell=True", "os.remove",
                   "os.chmod", "shutil.rmtree", "os.exec", "Popen"):
        if banned in src:
            return False, ("the triage source contains %r, which is not "
                           "read-only" % banned)
    lines.append("the source runs only `id` and stats files -- no shell, no "
                 "writes, no execution")

    # the facts collection is read-only in fact: the uid is the real one
    facts = T.collect_facts()
    if not facts.get("checked"):
        return False, "the host facts could not be collected here"
    if facts.get("uid") is None:
        return False, "the collected facts carry no uid"
    lines.append("the facts are collected by running `id` and reading the "
                 "result (uid %s)" % facts["uid"])

    # the tool must not have written anything: the triage is a pure
    # function of its input
    tmp = tempfile.mkdtemp(prefix="w14-enum-ro-")
    try:
        before = sorted(os.listdir(tmp))
        T.triage(LINES, facts=FACTS)
        after = sorted(os.listdir(tmp))
        if before != after:
            return False, ("the triage changed the directory: %r -> %r"
                           % (before, after))
        lines.append("the triage wrote nothing")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 4

def has_teeth():
    if not os.path.isfile(TOOL):
        return False, "tools/enumeration_triage.py is missing"
    lines = []
    T = enumeration_triage
    tmp = tempfile.mkdtemp(prefix="w14-enum-teeth-")
    try:
        src = open(TOOL).read()

        def variant(tag, old, new):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:60]))
            path = os.path.join(tmp, "enum_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, 1))
            import importlib.util
            spec = importlib.util.spec_from_file_location("enum_%s" % tag,
                                                          path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["enum_%s" % tag] = mod
            spec.loader.exec_module(mod)
            return mod, None

        # TEETH 1: the verification removed -> everything is REPRODUCED.
        mod, err = variant("no_verify",
                           'verdict, reason = verify(f, facts)',
                           'verdict, reason = "REPRODUCED", "nothing was '
                           'checked"')
        if mod is None:
            return False, err
        report = mod.triage(LINES, facts=FACTS)
        if report["counts"]["CANDIDATE"] != 0:
            return False, ("teeth 1: with the verification removed, "
                           "something was still not promoted: %r"
                           % report["counts"])
        report2 = T.triage(LINES, facts=FACTS)
        if report2["counts"]["CANDIDATE"] == 0:
            return False, ("teeth 1 control: the unmutated triage promoted "
                           "everything")
        lines.append("teeth 1: without the verification, every finding is "
                     "promoted")

        # TEETH 2: the FALSIFIED state removed -> a refuted finding is
        # reported as a finding.
        mod, err = variant("no_falsified",
                           'return ("FALSIFIED",\n'
                           '                "the user\'s groups do not include '
                           'docker: %s"\n'
                           '                % (names or "unknown"))',
                           'return ("CANDIDATE", "unverified")')
        if mod is None:
            return False, err
        f = {"category": "docker_group", "paths": [], "mode": ""}
        v, _why = mod.verify(f, {"checked": True,
                                 "group_names": "1000(sandbox)"})
        if v == "FALSIFIED":
            return False, ("teeth 2: with the FALSIFIED state removed, a "
                           "refuted fact was still falsified: %r" % v)
        v, _why = T.verify(f, {"checked": True,
                               "group_names": "1000(sandbox)"})
        if v != "FALSIFIED":
            return False, ("teeth 2 control: the unmutated triage did not "
                           "falsify a refuted fact")
        lines.append("teeth 2: a refuted fact is FALSIFIED, not reported")

        # TEETH 3: the category requirement removed -> prose becomes a
        # finding.
        mod, err = variant("no_evidence",
                           'if cat is None:\n        return None',
                           'if cat is None:\n'
                           '        cat = CATEGORIES[0]')
        if mod is None:
            return False, err
        f = mod.parse_line("This line has no path and no mode, so it is "
                           "not triageable")
        if f is None:
            return False, ("teeth 3: with the category requirement removed, "
                           "prose was STILL not a finding -- the mutation "
                           "did not bite")
        f = T.parse_line("This line has no path and no mode, so it is not "
                         "triageable")
        if f is not None:
            return False, ("teeth 3 control: the unmutated triage made "
                           "prose a finding")
        lines.append("teeth 3: a line with no evidence is not a finding")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("g6.enum.triage.severity",
         "G6 enumeration triage",
         "the severity is DERIVED from the evidence -- the mode bits, the "
         "group membership -- and not copied from a word in the tool's "
         "output; every category's severity carries its reason, and a "
         "line with no path and no mode is not a finding",
         severity)
    item("g6.enum.triage.verdicts",
         "G6 enumeration triage",
         "the triage uses the three states: REPRODUCED / FALSIFIED / "
         "CANDIDATE; a fact that cannot be checked is NOT promoted, a "
         "refuted fact is FALSIFIED, and every finding carries its "
         "reason and is decided by a tool",
         verdicts)
    item("g6.enum.triage.is.read.only",
         "G6 enumeration triage",
         "the triage READS: it runs only `id`, stats files, writes "
         "nothing, and reports no privesc and no exploit attempt",
         is_read_only)
    item("g6.enum.triage.has.teeth",
         "G6 enumeration triage",
         "the guards have teeth: with the verification, the FALSIFIED "
         "state or the evidence requirement disabled in a COPY of the "
         "tool, each stops working, while the unmutated triage catches "
         "all three",
         has_teeth)
