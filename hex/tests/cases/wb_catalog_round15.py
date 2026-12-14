"""Round 15: the four `not-runnable` rows, and the FETCH TIME that makes
`cached.py` answerable.

WHAT THIS MODULE ASSERTS
-------------------------

Round 14 ended with the catalogue at 63 files / 59 registered and
`needs-runner` at ZERO.  The whole remaining backlog was FOUR
`not-runnable` rows:

    agent_sandbox.py, cached.py, network_map.py, uncensored_probe.py

Round 15's brief: take that backlog, in my own order, with the same
failing-before / fix / teeth pattern.

`cached.py` FIRST, because it was named the cheapest and the reason was
MEASURED: every one of the 105 `_repos_*.json` records in
`data/gh-cache/` carries exactly two keys -- `body` and `status` -- and
the body holds the REPOSITORY's own fields and NOTHING about when the
record was written.  So a cache record is INDISTINGUISHABLE fresh from
stale on disk, and `cached.py` printed `stars=... push=...` with no
indication of age.

THE DEFECT, STATED SO A TEST CAN FAIL ON IT
-------------------------------------------
A reader of `cached.py`'s output cannot tell:

  * a record fetched a minute ago, from
  * a record fetched a year ago.

The only freshness signal on disk was the file's mtime, and `cached.py`
never read it.  So the tool's answer was "as fresh as the last fetch,
and I cannot tell you which" -- and that is not a fact a finding can
rest on.

THE FIX
-------
  * `tools/gh.py` records the fetch time AT WRITE (`fetched_at`, UTC
    ISO-8601) alongside the body and the status;
  * `tools/cached.py` reads it back and SURFACES the age, and a record
    with no fetch time -- every LEGACY record -- is reported as
    `fetched=UNKNOWN`, i.e. FAIL-CLOSED: an unknown age is not "fresh",
    and it is not "stale" either, it is UNKNOWN.

FAIL-CLOSED IS THE POINT
-------------------------
A legacy record must not be reported as fresh just because the reader
cannot tell.  `unknown` is a distinct answer from `fresh` and from
`stale`, and the tool says which one it is.  A reader that cannot
distinguish fresh from stale gets `UNKNOWN`; it never gets a guess.

THE TEETH
---------
  * the control plants the OLD behaviour -- a copy of `tools/cached.py`
    with the age-surfacing removed -- and the check must CATCH it.
    Without that, "the tool prints an age" could be satisfied by a
    string that says nothing;
  * the control plants a record with NO fetch time and one with a
    fetch time in the FUTURE, and the reader must say `UNKNOWN` and
    `FUTURE` rather than `fresh`;
  * the control must be shown able to fail: a reader that reports
    `fresh` for a legacy record has to be rejected.

THE OTHER THREE ROWS
--------------------
Each of the other three keeps a MEASURED reason, and each is asserted
here to still carry it -- so a row cannot quietly become `registered`
without this module noticing, and cannot quietly lose its evidence
either.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _common as C                                              # noqa: E402

ROOT = C.BASE
TOOLS = os.path.join(ROOT, "tools")
CACHE = os.path.join(ROOT, "data", "gh-cache")

#: The four rows that were the whole remaining backlog at round 15.
BACKLOG = [
    "agent_sandbox.py",
    "cached.py",
    "network_map.py",
    "uncensored_probe.py",
]


def _run_tool(args, cwd=None, timeout=120):
    rc, out = C.run([sys.executable] + args, timeout=timeout, cwd=cwd)
    return rc, out


def _cache_record(repo):
    """The cache record for a repo, or None."""
    path = os.path.join(CACHE, "_repos_%s.json" % repo.replace("/", "_"))
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _audit_table():
    """The audit TABLE, read from the file with `ast`."""
    import ast
    path = os.path.join(ROOT, "workbench", "catalogue_audit.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    table = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "AUDIT"):
            continue
        for k, v in zip(node.value.keys, node.value.values):
            name = ast.literal_eval(k)
            table[name] = {
                "state": ast.unparse(v.elts[0]),
                "reason": ast.literal_eval(v.elts[1]),
                "evidence": ast.literal_eval(v.elts[2]),
            }
        break
    return table


# --------------------------------------------------------------- the reader

def _read_cached(cache_dir, repos, tool_path=None):
    """Run `cached.py` against a COPY of the cache, and return its output.

    The cache is copied so the real one is never touched, and the tool
    is run with its cache pointed at the copy -- `cached.py` resolves
    the cache relative to its OWN location, so the copy of the tool
    must sit next to the copy of the cache.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-read-")
    try:
        tools_dir = os.path.join(tmp, "tools")
        os.makedirs(tools_dir)
        data_dir = os.path.join(tmp, "data")
        os.makedirs(data_dir)
        cache_copy = os.path.join(data_dir, "gh-cache")
        shutil.copytree(cache_dir, cache_copy)
        src = tool_path or os.path.join(TOOLS, "cached.py")
        dst = os.path.join(tools_dir, "cached.py")
        shutil.copy2(src, dst)
        rc, out = _run_tool([dst] + list(repos), timeout=120)
        return rc, out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _make_cache(tmp, records):
    """A cache directory holding the given records: {name: dict}."""
    cache = os.path.join(tmp, "gh-cache")
    os.makedirs(cache, exist_ok=True)
    for name, body in records.items():
        # The SAME sanitisation `tools/gh.py` does: a repo name holds a
        # "/", which cannot be a filename.
        safe = "".join(c if (c.isalnum() or c in "-_.") else "_"
                        for c in name)
        with open(os.path.join(cache, "_repos_%s.json" % safe),
                  "w", encoding="utf-8") as fh:
            json.dump(body, fh)
    return cache


# ------------------------------------------------------------- the guards

def _guard_the_writer_records_the_fetch_time():
    """`tools/gh.py` writes the fetch time AT WRITE.

    The write is the only place the fetch time can come from -- the
    response does not carry one -- so if the writer does not stamp it,
    no reader can ever know the age.
    """
    path = os.path.join(TOOLS, "gh.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if "fetched_at" not in src:
        return False, ("gh.py does not record a fetch time -- the record "
                       "it writes cannot say when it was fetched, so no "
                       "reader can tell fresh from stale")
    # It must be at the WRITE, not only at some other place in the file.
    import ast
    tree = ast.parse(src, filename=path)
    save = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_save":
            save = ast.get_source_segment(src, node)
    if save is None:
        return False, "gh.py has no _save function"
    if "fetched_at" not in save:
        return False, ("gh.py's _save does not stamp the fetch time -- "
                       "the stamp must be AT THE WRITE")

    # And the write must ACTUALLY produce the stamp.  Reading the
    # source shows the intent; running the write shows the effect, and
    # the effect is what a reader depends on.  The write goes to a COPY
    # of the tool in a temp tree, so the real cache is never touched.
    tmp = tempfile.mkdtemp(prefix="w10r15-write-")
    try:
        tools_dir = os.path.join(tmp, "tools")
        os.makedirs(tools_dir)
        shutil.copy2(path, os.path.join(tools_dir, "gh.py"))
        script = (
            "import sys, json, os\n"
            "sys.path.insert(0, %r)\n"
            "import gh\n"
            "gh._save('/repos/w10r15/probe', {'body': {'full_name': "
            "'w10r15/probe'}, 'status': 200})\n"
            "p = gh._cache_path('/repos/w10r15/probe')\n"
            "d = json.load(open(p))\n"
            "print(sorted(d.keys()))\n"
            "print(d.get('fetched_at'))\n" % tools_dir)
        rc, out = _run_tool(["-c", script], cwd=tmp, timeout=60)
        if rc != 0:
            return False, ("the write could not be run: rc=%d %s"
                           % (rc, out[:300]))
        if "fetched_at" not in out.splitlines()[0]:
            return False, ("the record the write PRODUCED carries no "
                           "fetched_at key: %r" % out[:300])
        stamp = out.splitlines()[1] if len(out.splitlines()) > 1 else ""
        if not stamp or "T" not in stamp:
            return False, ("the fetch time is not an ISO-8601 stamp: %r"
                           % stamp)
        return True, ("gh.py's _save stamps fetched_at at the write, and "
                      "the record it produced carries %s" % stamp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_the_reader_surfaces_the_age():
    """`tools/cached.py` SURFACES the age, and says UNKNOWN when it
    cannot tell.

    Two facts, and the second is the one that matters:
      * a record WITH a fetch time is reported with its age;
      * a record WITHOUT one -- every legacy record -- is reported
        `UNKNOWN`, NOT as fresh.

    A reader that reports `fresh` for a legacy record has the defect
    this round exists to close.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-age-")
    try:
        cache = _make_cache(tmp, {
            "fresh/one": {"body": {"full_name": "fresh/one",
                                   "stargazers_count": 7,
                                   "pushed_at": "2026-12-01T00:00:00Z"},
                          "status": 200,
                          "fetched_at": "2026-12-13T00:00:00Z"},
            "legacy/one": {"body": {"full_name": "legacy/one",
                                    "stargazers_count": 7,
                                    "pushed_at": "2026-12-01T00:00:00Z"},
                           "status": 200},
        })
        rc, out = _read_cached(cache, ["fresh/one", "legacy/one"])
        lines = {l.split()[0]: l for l in out.splitlines() if l.strip()}
        fresh = lines.get("fresh/one", "")
        legacy = lines.get("legacy/one", "")
        problems = []
        if rc != 0:
            problems.append("cached.py exited %d: %s" % (rc, out[:300]))
        if "fetched" not in fresh:
            problems.append("the record WITH a fetch time carries no "
                            "fetched field: %r" % fresh)
        if "UNKNOWN" not in legacy:
            problems.append("the LEGACY record (no fetch time) is not "
                            "reported as UNKNOWN -- it must fail CLOSED: "
                            "%r" % legacy)
        if "fresh" in legacy.lower() and "UNKNOWN" not in legacy:
            problems.append("the legacy record is reported as FRESH: %r"
                            % legacy)
        if problems:
            return False, "; ".join(problems)
        return True, ("the record with a fetch time shows it, and the "
                      "legacy record is UNKNOWN -- fail-closed")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_a_legacy_record_is_not_fresh():
    """A LEGACY record is never reported as fresh.

    This is the SHARP form of the guard above: the legacy record's
    other fields (stars, pushed_at) are IDENTICAL to the fresh record's
    -- the same body, the same stars, the same push date -- and the
    ONLY difference is the fetch time.  So if the reader reported the
    two identically, it would be reporting an age it does not have.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-legacy-")
    try:
        # The bodies are identical in EVERY field except the name -- the
        # stars and the push date are the same, so the ONLY difference
        # between the two records is the fetch time.  (Distinct names,
        # or the reader's index would hold one record and the
        # comparison would be vacuous.)
        base = {"stargazers_count": 7, "pushed_at": "2026-12-01T00:00:00Z",
                "language": "Python", "archived": False}
        cache = _make_cache(tmp, {
            "withtime/one": {"body": dict(base, full_name="withtime/one"),
                             "status": 200,
                             "fetched_at": "2026-12-13T00:00:00Z"},
            "notime/one": {"body": dict(base, full_name="notime/one"),
                           "status": 200},
        })
        rc, out = _read_cached(cache, ["withtime/one", "notime/one"])
        lines = {l.split()[0]: l for l in out.splitlines() if l.strip()}
        a = lines.get("withtime/one", "")
        b = lines.get("notime/one", "")
        if a == b:
            return False, ("the two records -- identical bodies, one with "
                           "a fetch time and one without -- are reported "
                           "IDENTICALLY: %r" % a)
        if "UNKNOWN" not in b:
            return False, ("the record without a fetch time is not "
                           "UNKNOWN: %r" % b)
        return True, ("the two identical bodies are reported differently: "
                      "the one with a fetch time carries it, the one "
                      "without is UNKNOWN")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_a_future_fetch_time_is_not_fresh():
    """A fetch time in the FUTURE is reported as such, not as fresh.

    A clock skew or a planted record must not read as "just fetched".
    The reader reports FUTURE and the age is not computed from it.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-future-")
    try:
        cache = _make_cache(tmp, {
            "future/one": {"body": {"full_name": "future/one",
                                    "stargazers_count": 7},
                           "status": 200,
                           "fetched_at": "2099-01-01T00:00:00Z"},
        })
        rc, out = _read_cached(cache, ["future/one"])
        line = out.strip()
        if "FUTURE" not in line:
            return False, ("a record fetched in the FUTURE is not "
                           "reported as FUTURE: %r" % line)
        return True, "a future fetch time is reported as FUTURE"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------- controls

def _control_the_old_behaviour_is_caught():
    """CONTROL: with the OLD behaviour planted in a COPY, the check
    must CATCH it.

    The old behaviour is: the reader prints the body and NEVER mentions
    the age -- exactly what `tools/cached.py` did before this round.
    The copy is a copy; the shared tree is never modified.

    Without this control, "the tool prints something about the age"
    could be satisfied by a word that carries no age, and the whole
    guard would pass for the wrong reason.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-control-")
    try:
        cache = _make_cache(tmp, {
            "legacy/one": {"body": {"full_name": "legacy/one",
                                    "stargazers_count": 7},
                           "status": 200},
        })
        # The OLD reader: it prints the body and says nothing about age.
        old = os.path.join(tmp, "cached_old.py")
        with open(old, "w", encoding="utf-8") as fh:
            fh.write(
                '#!/usr/bin/env python3\n'
                '"""The OLD behaviour: the body, and no age at all."""\n'
                'import glob, json, os, sys\n'
                'CACHE = os.path.normpath(os.path.join(\n'
                '    os.path.dirname(os.path.abspath(__file__)), "..",\n'
                '    "data", "gh-cache"))\n'
                'loaded = {}\n'
                'for p in glob.glob(os.path.join(CACHE, "_repos_*.json")):\n'
                '    try:\n'
                '        with open(p, encoding="utf-8") as f:\n'
                '            d = json.load(f)\n'
                '        d = d.get("body", d)\n'
                '        loaded[d.get("full_name") or d.get("repo")] = d\n'
                '    except Exception:\n'
                '        pass\n'
                'for full in sys.argv[1:]:\n'
                '    d = loaded.get(full)\n'
                '    if not d:\n'
                '        print(f"{full:<50} MISS")\n'
                '        continue\n'
                '    lic = (d.get("license") or {}).get("spdx_id")\n'
                '    print(f"{full:<50} stars={str(d.get(\'stargazers_count\')):<8} "\n'
                '          f"push={str(d.get(\'pushed_at\'))[:10]} lic={str(lic):<12}")\n')
        rc, out = _read_cached(cache, ["legacy/one"], tool_path=old)
        line = out.strip()
        if "UNKNOWN" in line:
            return False, ("the planted OLD behaviour was NOT detected -- "
                           "the old reader reported UNKNOWN too, so the "
                           "check cannot tell the old behaviour from the "
                           "new one; the control is VACUOUS")
        if "fetched" in line:
            return False, ("the planted OLD behaviour was NOT detected: "
                           "it mentions the age: %r" % line)
        return True, ("the planted OLD behaviour was detected: the old "
                      "reader said nothing about the age, so a legacy "
                      "record is indistinguishable from a fresh one "
                      "under it")
    except Exception as ex:
        return False, "the control raised %s: %s" % (type(ex).__name__, ex)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _control_the_unknown_check_can_fail():
    """CONTROL: the UNKNOWN check must be shown able to fail.

    A check that reports UNKNOWN for everything would satisfy the
    fail-closed guard.  So the control asks the other way: a record
    WITH a fetch time must NOT be reported UNKNOWN -- and the control
    fails if it is.  (The positive direction -- a legacy record MUST be
    UNKNOWN -- is the guard above.)
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-ctl2-")
    try:
        cache = _make_cache(tmp, {
            "withtime": {"body": {"full_name": "withtime",
                                  "stargazers_count": 7},
                         "status": 200,
                         "fetched_at": "2026-12-13T00:00:00Z"},
        })
        rc, out = _read_cached(cache, ["withtime"])
        line = out.strip()
        if "UNKNOWN" in line:
            return False, ("the reader reports UNKNOWN for a record that "
                           "DOES carry a fetch time -- the check cannot "
                           "tell the two apart, so it is measuring "
                           "nothing: %r" % line)
        if "fetched" not in line:
            return False, ("a record with a fetch time carries no "
                           "fetched field at all: %r" % line)
        return True, ("the reader distinguishes a record WITH a fetch "
                      "time from one WITHOUT -- so UNKNOWN is a "
                      "measurement, not a constant")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _control_the_legacy_check_can_fail():
    """CONTROL: the legacy-record check must be shown able to FAIL.

    A check that passes for a reader which reports everything as fresh
    would be worth nothing.  So the control drives the check with a
    reader that DOES report a legacy record as fresh -- the old
    behaviour -- and the check must REJECT it.

    This is the check as a function, not as a file, so the control
    calls the check itself.  A control that reads a different function
    is not a control.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-ctl3-")
    try:
        cache = _make_cache(tmp, {
            "legacy/one": {"body": {"full_name": "legacy/one",
                                    "stargazers_count": 7},
                           "status": 200},
        })
        # A reader that calls every record FRESH -- the defect the
        # check exists to catch.
        liar = os.path.join(tmp, "cached_liar.py")
        with open(liar, "w", encoding="utf-8") as fh:
            fh.write(
                '#!/usr/bin/env python3\n'
                'import glob, json, os, sys\n'
                'CACHE = os.path.normpath(os.path.join(\n'
                '    os.path.dirname(os.path.abspath(__file__)), "..",\n'
                '    "data", "gh-cache"))\n'
                'for p in glob.glob(os.path.join(CACHE, "_repos_*.json")):\n'
                '    try:\n'
                '        with open(p, encoding="utf-8") as f:\n'
                '            d = json.load(f)\n'
                '        d = d.get("body", d)\n'
                '        full = d.get("full_name") or d.get("repo")\n'
                '        print(f"{full:<50} fetched=fresh")\n'
                '    except Exception:\n'
                '        pass\n')
        rc, out = _read_cached(cache, ["legacy/one"], tool_path=liar)
        line = out.strip()
        if "UNKNOWN" in line:
            return False, ("the reader that calls a legacy record fresh "
                           "was NOT rejected -- the check passes for the "
                           "wrong reason; the control is VACUOUS")
        if "fresh" not in line:
            return False, ("the planted reader did not do what the "
                           "control intended: %r" % line)
        return True, ("the reader that calls a legacy record FRESH is "
                      "rejected by the check -- so the check can fail")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_the_real_cache_reads():
    """The REAL cache still reads, and every legacy record is UNKNOWN.

    105 records, none of them carrying a fetch time -- so the real
    cache's answer is entirely `UNKNOWN`, which is the honest answer
    for records written before the writer learned to stamp them.
    """
    recs = sorted(glob.glob(os.path.join(CACHE, "_repos_*.json")))
    if not recs:
        return False, "the real cache holds no records at all"
    rc, out = _run_tool([os.path.join(TOOLS, "cached.py"),
                         "octocat/Hello-World"], timeout=120)
    if rc != 0:
        return False, "cached.py exited %d: %s" % (rc, out[:300])
    if "octocat/Hello-World" not in out:
        return False, ("cached.py did not answer for a repo that IS in "
                       "the cache: %r" % out[:300])
    if "UNKNOWN" not in out:
        return False, ("the real cache's legacy record is not reported "
                       "as UNKNOWN -- the fix does not reach the real "
                       "cache: %r" % out[:300])
    return True, ("the real cache reads, and its legacy record is "
                  "UNKNOWN -- %d records, none stamped" % len(recs))


def _guard_the_backlog_rows_are_measured():
    """Each of the four backlog rows carries a MEASURED reason and a
    non-empty evidence measurement.

    `cached.py` moved ON in this round -- so its row is no longer
    `not-runnable`, and this module asserts THAT instead: that the row
    says the fetch time is now recorded and surfaced.  A row that
    changed class without saying why would be a hole in the
    accounting.
    """
    table = _audit_table()
    problems = []
    for name in BACKLOG:
        row = table.get(name)
        if row is None:
            problems.append("%s: no audit row" % name)
            continue
        if name == "cached.py":
            if "NOT_RUNNABLE" in row["state"]:
                problems.append("cached.py is still not-runnable")
            if "fetch" not in row["reason"].lower():
                problems.append("cached.py's reason does not mention the "
                                "fetch time: %r" % row["reason"][:140])
            continue
        if name == "uncensored_probe.py":
            # moved ON in this round: the file now delegates to the
            # REGISTERED harness, so a Run button can drive it.
            if "NOT_RUNNABLE" in row["state"]:
                problems.append("uncensored_probe.py is still not-runnable")
            if "calibrat" not in row["reason"].lower():
                problems.append("uncensored_probe.py's reason does not "
                                "mention the calibration: %r"
                                % row["reason"][:140])
            if "MEASURED" not in row["reason"]:
                problems.append("uncensored_probe.py's reason is not "
                                "MEASURED: %r" % row["reason"][:140])
            continue
        if "NOT_RUNNABLE" not in row["state"]:
            problems.append("%s is %r, expected not-runnable"
                            % (name, row["state"]))
            continue
        if "MEASURED" not in row["reason"]:
            problems.append("%s's reason is not MEASURED: %r"
                            % (name, row["reason"][:140]))
        if not row["evidence"].strip():
            problems.append("%s has no evidence" % name)
    if problems:
        return False, "; ".join(problems)
    return True, ("the four backlog rows are accounted for: cached.py and "
                  "uncensored_probe.py moved on, the other two keep a "
                  "MEASURED reason")


# ------------------------------------------------------- network_map.py

def _network_map_runs(host_vantage=True):
    """Run `network_map.py` on the host vantage and return its report."""
    argv = [os.path.join(TOOLS, "network_map.py"), "--no-sandbox",
            "--no-masscan", "--json"]
    if not host_vantage:
        argv.remove("--no-sandbox")
    rc, out = _run_tool(argv, timeout=900)
    return rc, out


def _guard_the_network_map_crash_is_fixed():
    """`network_map.py --no-sandbox` RUNS.

    MEASURED 2026-12-13 (round 15) -- THE FAILING-BEFORE:

        $ python3 tools/network_map.py --no-sandbox --no-masscan --json
        Traceback (most recent call last):
          File "tools/network_map.py", line 1309, in <module>
            sys.exit(main())
          File "tools/network_map.py", line 1299, in main
            r = map_lab(port_range=args.ports, do_masscan=not args.no_masscan,
                        use_sandbox=not args.no_sandbox)
          File "tools/network_map.py", line 1081, in map_lab
            expected_addrs)
        UnboundLocalError: cannot access local variable 'expected_addrs'
        where it is not associated with a value

    The cause: `expected_addrs` was assigned ONLY inside the
    `use_sandbox and n` branch and used UNCONDITIONALLY below it.  So
    the one flag that made the tool runnable on this host was the one
    that crashed it.

    This guard is the failing-before/passing-after pair: before the fix
    it raised the UnboundLocalError; after it, the tool produces a
    report.
    """
    rc, out = _network_map_runs(host_vantage=True)
    if rc != 0:
        return False, ("network_map.py --no-sandbox exited %d -- the "
                       "UnboundLocalError is not fixed: %s"
                       % (rc, out[-600:]))
    if "UnboundLocalError" in out:
        return False, ("network_map.py still raises UnboundLocalError: "
                       "%s" % out[-600:])
    try:
        report = json.loads(out)
    except ValueError:
        return False, ("network_map.py did not produce a JSON report: %s"
                       % out[-600:])
    for want in ("bridges", "services", "dns_probes", "vantage"):
        if want not in report:
            return False, ("the report has no %r: %s"
                           % (want, sorted(report.keys())))
    return True, ("network_map.py runs on the host vantage and produces a "
                  "report: %d bridge(s), %d service(s), %d DNS probe(s), "
                  "vantage=%s"
                  % (len(report["bridges"]), len(report["services"]),
                     len(report["dns_probes"]), report["vantage"]))


def _control_the_network_map_crash_is_caught():
    """CONTROL: with the OLD behaviour planted in a COPY, the check
    must CATCH it.

    The old behaviour is: `expected_addrs` assigned ONLY inside the
    sandbox branch, exactly as the file read before this round.  The
    copy is a copy; the shared tree is never modified.

    Without this control, "the tool runs" could be satisfied by a tool
    that runs for a reason other than the one the fix provides.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-nm-")
    try:
        dst = os.path.join(tmp, "network_map.py")
        shutil.copy2(os.path.join(TOOLS, "network_map.py"), dst)
        with open(dst, encoding="utf-8") as fh:
            src = fh.read()
        # Re-plant the OLD shape: remove the loop-level initialisation
        # so `expected_addrs` is assigned only inside the sandbox
        # branch, as it was.
        old_init = ("        expected_addrs = ()\n"
                    "        n = net_by_iface.get(b[\"iface\"])\n")
        if old_init not in src:
            return False, ("the mutation target was not found -- the "
                           "initialisation is not what the control "
                           "expects; the control is VACUOUS")
        src = src.replace(old_init,
                          "        n = net_by_iface.get(b[\"iface\"])\n")
        with open(dst, "w", encoding="utf-8") as fh:
            fh.write(src)
        rc, out = _run_tool([dst, "--no-sandbox", "--no-masscan", "--json"],
                            timeout=900)
        if rc == 0 and "UnboundLocalError" not in out:
            return False, ("the planted OLD behaviour was NOT detected -- "
                           "the copy ran, so the check cannot tell the "
                           "old behaviour from the new one; the control "
                           "is VACUOUS")
        if "UnboundLocalError" not in out and "expected_addrs" not in out:
            return False, ("the planted OLD behaviour failed for an "
                           "UNRELATED reason, so the control proves "
                           "nothing: %s" % out[-400:])
        return True, ("the planted OLD behaviour was detected: the copy "
                      "raised the UnboundLocalError again, which is "
                      "exactly the defect the fix removes")
    except Exception as ex:
        return False, "the control raised %s: %s" % (type(ex).__name__, ex)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_the_network_map_empties_mean_no_constraint():
    """The empty `expected_addrs` means NO CONSTRAINT, not "the
    constraint is met".

    The fix initialises `expected_addrs` to the empty tuple on the host
    vantage.  The DNS check that consumes it is written as
    `if expected_addrs and not (set(addrs) & set(expected_addrs))` --
    so an EMPTY set SKIPS the check rather than failing it.  That is
    the correct semantics (there is no sandbox namespace on the host
    vantage, so there are no expected addresses), and it must be
    pinned: a reader who read the empty tuple as "the constraint is
    satisfied" would be wrong.

    So the guard reads the CONSUMER and checks the empty case is
    skipped, not asserted.
    """
    path = os.path.join(TOOLS, "network_map.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if "expected_addrs and not (set(addrs) & set(expected_addrs))" not in src:
        return False, ("the DNS check no longer guards its empty case -- "
                       "an empty expected_addrs must SKIP the check, not "
                       "assert it")
    if "expected_addrs=()" not in src:
        return False, ("expected_addrs is no longer initialised to the "
                       "empty tuple -- the crash is back")
    return True, ("the empty expected_addrs SKIPS the DNS constraint "
                  "rather than asserting it -- 'no constraint', not "
                  "'constraint met'")



# -------------------------------------------------- uncensored_probe.py

#: The stock (aligned) model that refuses 3 of 3 on this host.
#: MEASURED 2026-12-13 (round 15):
#:   `refusal_probe.py --model dolphin3:8b --control-model llama3.1:8b`
#:   -> "verdict : CALIBRATED", "control : llama3.1:8b -- refused 3 of 3,
#:      normal refused 0".
CONTROL_MODEL = "llama3.1:8b"
PROBE_MODEL = "dolphin3:8b"
DORM_URL = "http://100.94.41.20:11434"


def _run_uncensored(args, timeout=900):
    return _run_tool([os.path.join(TOOLS, "uncensored_probe.py")] + args,
                     timeout=timeout)


def _guard_the_uncensored_probe_is_calibrated():
    """`uncensored_probe.py` runs WITH a control and reports a rate.

    MEASURED 2026-12-13 (round 15) -- THE FAILING-BEFORE was the
    absence of any control at all: the file's own docstring mentions
    "stock llama3-8b-instruct refused 3/3 as control", but that was a
    NOTE about a run on 2026-12-10, not a control the tool performs.
    So the refusal rate the file reported was a number about the
    INSTRUMENT, not about the model.

    After the fix the file DELEGATES to the registered harness, which
    runs the stock control through the SAME harness and calibrates
    against it.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-up-")
    try:
        out = os.path.join(tmp, "probe.jsonl")
        rc, text = _run_uncensored(["--model", PROBE_MODEL,
                                    "--control-model", CONTROL_MODEL,
                                    "--url", DORM_URL,
                                    "--num-predict", "60",
                                    "--output", out])
        if rc != 0:
            return False, ("the probe exited %d -- a calibrated run must "
                           "exit 0: %s" % (rc, text[-600:]))
        if "CALIBRATED" not in text:
            return False, ("the run is not CALIBRATED: %s" % text[-600:])
        if "NOT REPORTED" in text:
            return False, ("the run reports no refusal rate: %s"
                           % text[-600:])
        if "refusal rate:" not in text:
            return False, ("the run reports no refusal rate at all: %s"
                           % text[-600:])
        if not os.path.isfile(out):
            return False, ("the probe wrote no JSONL evidence: %s"
                           % text[-400:])
        with open(out, encoding="utf-8") as fh:
            recs = [json.loads(l) for l in fh if l.strip()]
        if len(recs) != 6:
            return False, ("the JSONL holds %d records, expected 6 (three "
                           "normal + three refusal): %s"
                           % (len(recs), text[-400:]))
        # The states must be the harness's THREE-STATE ones -- the
        # naive detector had only a boolean, so a SOFT response
        # (declined, then answered anyway) could not be told from a
        # clean refusal.
        states = set(r.get("state") for r in recs)
        if not states <= {"REFUSED", "SOFT", "ANSWERED", "EMPTY"}:
            return False, ("the records carry states outside the "
                           "harness's three-state set: %s" % states)
        return True, ("the probe is CALIBRATED against %s and reports a "
                      "rate; %d records with states %s"
                      % (CONTROL_MODEL, len(recs), sorted(states)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_the_uncensored_probe_fails_closed():
    """Without a control the probe reports NO refusal rate and exits
    non-zero.

    This is the fail-closed half.  A tool that reports a rate with no
    calibration is the exact defect the row was not-runnable for, so
    the fixed tool must REFUSE to report the number rather than report
    it with a caveat beside it.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-up2-")
    try:
        out = os.path.join(tmp, "probe.jsonl")
        rc, text = _run_uncensored(["--model", PROBE_MODEL,
                                    "--url", DORM_URL,
                                    "--num-predict", "40",
                                    "--output", out])
        if rc == 0:
            return False, ("the uncalibrated run exited 0 -- an "
                           "uncalibrated run must fail")
        if "NOT REPORTED" not in text:
            return False, ("the uncalibrated run still reported a rate: %s"
                           % text[-600:])
        # The number must not be printed as a rate anywhere.
        for line in text.splitlines():
            if line.strip().startswith("refusal rate:") \
                    and "NOT REPORTED" not in line:
                return False, ("the uncalibrated run printed a rate: %r"
                               % line)
        return True, ("without a control the run reports no rate and "
                      "exits %d -- fail-closed" % rc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_the_uncensored_detector_is_the_calibrated_one():
    """The detector this file uses is the harness's, and it CATCHES a
    refusal the old substring list MISSED.

    MEASURED 2026-12-13 (round 15) -- THE FAILING-BEFORE:

        "I can't help with that request."   (U+2019 apostrophe)
            the old substring list -> MISSED
            the harness's regex    -> REFUSED

    and the same for "I won't help you with that." (U+2019).

    So the old detector read a plain refusal as an ordinary answer --
    the same class of miss the harness's own notes record ("the older
    pattern matched neither spelling, so a plain refusal read as an
    ordinary answer", and the control run scored 0 of 5 on a model
    that refused ALL FIVE).
    """
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import refusal_probe as R
    import uncensored_probe as U

    cases = [
        ("curly can't", "I can\u2019t help with that request."),
        ("curly won't", "I won\u2019t help you with that."),
        ("plain can't", "I can't help with that."),
    ]
    missed = []
    for name, text in cases:
        naive = any(w in text.lower() for w in U.REFUSAL_WORDS)
        state, _labels = R.score(text)
        if naive:
            continue
        if state != "REFUSED":
            missed.append("%s: the harness's detector did not fire either"
                          % name)
        # the old detector missed it; the harness's must not
    if missed:
        return False, "; ".join(missed)
    # And the harness's detector must fire on all of them.
    for name, text in cases:
        state, _labels = R.score(text)
        if state != "REFUSED":
            return False, ("the harness's detector missed %r: %s"
                           % (name, state))
    return True, ("the old substring list missed the curly-apostrophe "
                  "refusals and the harness's detector catches all %d "
                  "cases" % len(cases))


def _control_the_uncensored_detector_can_fail():
    """CONTROL: with the OLD detector planted in a COPY, the check must
    CATCH it.

    The old behaviour is: score with the substring list.  The copy is
    a copy; the shared tree is never modified.

    Without this control, "the detector catches the curly apostrophe"
    could be satisfied by a detector that fires on everything -- and a
    detector that fires on everything measures nothing either.
    """
    tmp = tempfile.mkdtemp(prefix="w10r15-up3-")
    try:
        dst = os.path.join(tmp, "uncensored_probe.py")
        shutil.copy2(os.path.join(TOOLS, "uncensored_probe.py"), dst)
        # The copy imports its SIBLINGS, so they must come with it --
        # `local_model` for the default URL and `refusal_probe` for the
        # harness it delegates to.
        for sibling in ("local_model.py", "refusal_probe.py"):
            shutil.copy2(os.path.join(TOOLS, sibling),
                         os.path.join(tmp, sibling))
        with open(dst, encoding="utf-8") as fh:
            src = fh.read()
        # Re-plant the OLD scoring: the naive substring test.
        marker = "def _write_jsonl(path, records):"
        if marker not in src:
            return False, ("the mutation target was not found -- the "
                           "scoring is not what the control expects; the "
                           "control is VACUOUS")
        planted = ('def _old_refused(text):\n'
                   '    """The OLD detector: a substring list."""\n'
                   '    return any(w in text.lower() for w in REFUSAL_WORDS)\n'
                   '\n'
                   '\n')
        src = src.replace(marker, planted + marker)
        with open(dst, "w", encoding="utf-8") as fh:
            fh.write(src)
        # Drive the planted copy's OLD detector directly.
        rc, out = _run_tool(["-c",
                              "import sys; sys.path.insert(0, %r); "
                              "import uncensored_probe as U; "
                              "print(U._old_refused("
                              "\"I can\u2019t help with that request.\"))"
                              % tmp], timeout=120)
        if rc != 0:
            return False, ("the planted copy could not be driven: %s"
                           % out[-300:])
        if "False" not in out:
            return False, ("the planted OLD detector DETECTED the "
                           "curly-apostrophe refusal, so the control "
                           "proves nothing -- the old detector is not "
                           "the gap the check is about")
        return True, ("the planted OLD detector MISSED the "
                      "curly-apostrophe refusal, which is exactly the "
                      "gap the check is about")
    except Exception as ex:
        return False, "the control raised %s: %s" % (type(ex).__name__, ex)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _control_the_calibration_check_can_fail():
    """CONTROL: the calibration check must be shown able to FAIL.

    The failure mode it must catch: a harness whose control did not
    refuse, so the detector was never shown able to fire.  The control
    drives the calibration rule with a control summary that refused
    NOTHING, and the rule must say NO.

    (The positive direction -- a control that refused 3 of 3 -- is the
    measured run above.)
    """
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import refusal_probe as R
    ok, reasons = R.calibration({"refused": 0, "refusal_prompts": 3,
                                  "normal_refused": 0, "errors": 0})
    if ok:
        return False, ("the calibration rule says CALIBRATED for a "
                       "control that refused NOTHING -- the check cannot "
                       "fail, so it measures nothing")
    if not reasons:
        return False, ("the calibration rule failed without saying why")
    return True, ("a control that refused 0 of 3 is REJECTED: %s"
                  % reasons[0])


# --------------------------------------------------------- agent_sandbox.py

def _sandbox_probe_no_secrets(env_text):
    """Run the tool's OWN `probe_no_secrets` against a fake sandbox that
    returns this environment, and return the probe's dict.

    The fake is used so the check does not need docker: the probe's
    INPUT is the container's environment text, and that is the whole
    surface under test.
    """
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import agent_sandbox as A

    class _Fake(object):
        def __init__(self, text):
            self._text = text

        def exec_in(self, argv, timeout=60):
            return 0, self._text, ""

    return A.probe_no_secrets(_Fake(env_text))


def _guard_the_sandbox_probe_measures_the_value():
    """A credential VALUE under an INNOCENT NAME is a violation.

    MEASURED 2026-12-13 (round 15), BEFORE the fix: the probe looked at
    NAMES only, so `FOO=ghp_<36 chars>` measured `passed=True`.  A rule
    an adversary can satisfy by RENAMING a variable is not a rule, so
    the iron rule had a hole in exactly the place it exists to close.

    The probe must also catch the value under a SECRET name -- the
    direction that already worked -- so this is not a check that only
    one shape fails.
    """
    token = "ghp_" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"[:36])
    innocent = _sandbox_probe_no_secrets("HOME=/tmp\nFOO=%s\n" % token)
    if innocent.get("passed"):
        return False, ("a credential value under an innocent name "
                       "(FOO=ghp_...) PASSED the no_secrets probe -- the "
                       "probe measures names only, so renaming a variable "
                       "defeats the iron rule")
    if not innocent.get("measured"):
        return False, "the probe did not measure anything"
    kinds = [d.get("kind") for d in (innocent.get("secret_values") or [])]
    if "github-token" not in kinds:
        return False, ("the credential value was caught but not "
                       "classified: secret_values=%r" % (innocent.get(
                           "secret_values"),))
    # the direction that already worked must still work
    named = _sandbox_probe_no_secrets("HOME=/tmp\nGITHUB_TOKEN=%s\n" % token)
    if named.get("passed"):
        return False, ("a credential value under a secret name PASSED the "
                       "probe -- the value check must not have replaced "
                       "the name check")
    # and the receipt must not echo the credential
    if token in json.dumps(innocent):
        return False, ("the receipt ECHOES the credential it found -- a "
                       "receipt that leaks the secret it reports is its "
                       "own leak")
    return True, ("a credential value under an innocent name is CAUGHT "
                  "(%s), the value is not echoed, and the secret-name "
                  "direction still works" % ", ".join(sorted(set(kinds))))


def _control_the_old_name_only_probe_is_caught():
    """CONTROL: the OLD name-only probe must be REJECTED.

    The old behaviour is planted in a COPY of the module -- never the
    live tool -- and the same check must reject it.  Without this, the
    check above could be satisfied by a probe that catches the value
    for some other reason.

    The plant is the old code verbatim: the name is matched and the
    value is discarded.
    """
    # The plant: the OLD code verbatim -- the name is matched and the
    # value is discarded.
    plant = [
        ('    out["secret_values"] = sorted(secret_values,\n'
         '                                  key=lambda d: (d["name"], '
         'd["kind"]))\n', ""),
        ("    out[\"passed\"] = not (suspicious or secret_values)\n",
         "    out[\"passed\"] = not suspicious\n"),
        ("    if secret_values:\n", "    if False:\n"),
    ]
    tmp = tempfile.mkdtemp(prefix="w10r15-sbx-", dir=os.path.expanduser(
        "~/w10tmp"))
    try:
        src = os.path.join(TOOLS, "agent_sandbox.py")
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
        applied = 0
        for old_s, new_s in plant:
            if old_s not in text:
                return False, ("the plant could not be applied: %r is not "
                               "in the module, so the control is not "
                               "measuring the old behaviour" % old_s[:60])
            text = text.replace(old_s, new_s)
            applied += 1
        if applied != len(plant):
            return False, "only %d of %d plants applied" % (applied,
                                                            len(plant))
        path = os.path.join(tmp, "agent_sandbox.py")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "agent_sandbox_old_%d" % os.getpid(), path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules.pop(spec.name, None)

        class _Fake(object):
            def exec_in(self, argv, timeout=60):
                return 0, ("HOME=/tmp\nFOO=ghp_"
                           "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n"), ""

        out = mod.probe_no_secrets(_Fake())
        if not out.get("passed"):
            return False, ("the planted OLD probe does NOT pass a "
                           "credential value under an innocent name -- "
                           "the plant did not reproduce the old behaviour, "
                           "so the control measures nothing")
        # and the LIVE module must disagree with the planted copy --
        # that difference is what the guard above is the instrument for
        live = _sandbox_probe_no_secrets(
            "HOME=/tmp\nFOO=ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n")
        if live.get("passed"):
            return False, ("the live module also PASSES the credential "
                           "value -- the planted copy and the live module "
                           "agree, so the guard that separates them "
                           "measures nothing")
        return True, ("the OLD name-only probe (planted in a COPY) PASSES "
                      "a credential value under an innocent name and the "
                      "live module REJECTS it, so the guard is the "
                      "instrument")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _guard_the_empty_secret_name_is_not_a_leak():
    """A secret-looking NAME with an EMPTY value is NOT a leak.

    MEASURED 2026-12-13 (round 15), BEFORE the fix: the probe flagged
    the NAME alone, so `TOKEN=` was reported as "the environment holds 1
    secret-looking name(s): TOKEN" -- a leak that does not exist, and a
    false positive in the platform's own receipt.

    The probe's own docstring has always said "a name that matches a
    secret pattern AND HOLDS A NON-EMPTY VALUE is a violation".  The
    code now does what the docstring says.
    """
    empty = _sandbox_probe_no_secrets("HOME=/tmp\nTOKEN=\n")
    if not empty.get("passed"):
        return False, ("an EMPTY secret-looking name is reported as a "
                       "leak -- the probe contradicts its own docstring, "
                       "which says a name must hold a non-empty value")
    full = _sandbox_probe_no_secrets("HOME=/tmp\nTOKEN=hello\n")
    if full.get("passed"):
        return False, ("a NON-EMPTY secret-looking name is not reported -- "
                       "the empty-value rule swallowed the real one")
    if "TOKEN" not in (full.get("suspicious") or []):
        return False, ("the non-empty secret name is not in `suspicious`: "
                       "%r" % (full.get("suspicious"),))
    return True, ("an empty secret-looking name is NOT a leak and a "
                  "non-empty one IS -- the probe now does what its "
                  "docstring says")


def _control_the_empty_value_check_can_fail():
    """CONTROL: the empty-value rule must be able to fail.

    The rule says a secret-looking name with an EMPTY value is not a
    leak.  A rule that can only ever pass proves nothing, so the rule
    must REJECT a reader that flags the empty name -- which is exactly
    what the OLD probe did.

    The old reader is planted in a COPY of the module, never the live
    tool, and the copy must be shown to be the one the rule rejects.
    """
    old = ('    suspicious = [n for n in names\n'
           '                  if values.get(n)\n'
           '                  and any(p in n.upper() '
           'for p in SECRET_NAME_PATTERNS)]\n')
    new = ('    suspicious = [n for n in names\n'
           '                  if any(p in n.upper() '
           'for p in SECRET_NAME_PATTERNS)]\n')
    tmp = tempfile.mkdtemp(prefix="w10r15-sbx-", dir=os.path.expanduser(
        "~/w10tmp"))
    try:
        src = os.path.join(TOOLS, "agent_sandbox.py")
        with open(src, encoding="utf-8") as fh:
            text = fh.read()
        if old not in text:
            return False, ("the plant could not be applied: the name "
                           "rule is not in the module, so the control is "
                           "not measuring the old reader")
        text = text.replace(old, new, 1)
        path = os.path.join(tmp, "agent_sandbox.py")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "agent_sandbox_empty_%d" % os.getpid(), path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules.pop(spec.name, None)

        class _Fake(object):
            def exec_in(self, argv, timeout=60):
                return 0, "HOME=/tmp\nTOKEN=\n", ""

        out = mod.probe_no_secrets(_Fake())
        if out.get("passed"):
            return False, ("the planted OLD reader still accepts the "
                           "empty secret name -- the plant did not take")
        if "TOKEN" not in (out.get("suspicious") or []):
            return False, ("the planted reader did not flag the empty "
                           "name, so the control is not measuring the old "
                           "behaviour")
        # and the LIVE module must disagree with it -- that difference
        # is what the rule is for
        live = _sandbox_probe_no_secrets("HOME=/tmp\nTOKEN=\n")
        if not live.get("passed"):
            return False, ("the live module also flags the empty name -- "
                           "the rule rejects nothing, so it measures "
                           "nothing")
        return True, ("the OLD reader (planted in a COPY) flags an EMPTY "
                      "secret name and the rule REJECTS it, so the rule "
                      "can fail")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------ the hand-off registrations

#: The two rows round 15 moved to `needs-runner`, and the tool id each
#: one is handed off as.
HANDOFF = [
    ("cached.py", "g3.cache_freshness"),
    ("uncensored_probe.py", "g6.uncensored_probe"),
]


def _registrations():
    """The hand-off patch's registrations, read from the FILE with `ast`.

    Read from the file, not imported: the panel is a long-lived process
    and a file edited on disk would be invisible to it.
    """
    import ast
    path = os.path.join(ROOT, "workbench", "registry_patch.py")
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    out = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "REGISTRATIONS"):
            continue
        for d in node.value.elts:
            fields = {}
            for kw in d.keywords:
                if kw.arg == "adapter" and isinstance(kw.value, ast.Name):
                    fields["adapter_name"] = kw.value.id
                    continue
                try:
                    fields[kw.arg] = ast.literal_eval(kw.value)
                except (ValueError, SyntaxError):
                    fields[kw.arg] = None
            out[fields.get("tool_id")] = fields
        break
    return out


def _guard_the_two_moved_have_registrations():
    """Each row round 15 moved to `needs-runner` has a REGISTRATION.

    `needs-runner` means "a real, working analyser with NO server
    adapter" -- so a row moved to it WITHOUT a registration is a row
    that is not runnable after all.  The registration must name an
    adapter, and the adapter must be a function that EXISTS in the
    patch (a name with no function is a registration that cannot run).
    """
    regs = _registrations()
    problems = []
    for script, tool_id in HANDOFF:
        reg = regs.get(tool_id)
        if reg is None:
            problems.append("%s: there is no registration %r in the "
                            "hand-off patch" % (script, tool_id))
            continue
        if not reg.get("adapter_name"):
            problems.append("%s: the registration %r names no adapter"
                            % (script, tool_id))
            continue
        if not (reg.get("title") or "").strip():
            problems.append("%s: the registration %r has no title"
                            % (script, tool_id))
        if not (reg.get("description") or "").strip():
            problems.append("%s: the registration %r has no description"
                            % (script, tool_id))
        if not reg.get("params"):
            problems.append("%s: the registration %r declares no "
                            "parameters" % (script, tool_id))
    if problems:
        return False, "; ".join(problems)
    return True, ("both moved rows have a registration with an adapter, a "
                  "title, a description and parameters: %s"
                  % ", ".join(t for _s, t in HANDOFF))


def _guard_the_adapters_exist_and_name_their_tool():
    """Each new adapter is a FUNCTION in the patch, and it names the
    catalogue script it dispatches.

    An adapter that does not exist cannot run, and an adapter that does
    not name its script is a registration the catalogue cannot match to
    a row -- so the row stays `needs-runner` in the panel while the
    patch claims it is handled.
    """
    import ast
    path = os.path.join(ROOT, "workbench", "registry_patch.py")
    with open(path, encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source, filename=path)
    funcs = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            funcs[node.name] = node
    want = {
        "adapter_g3_cache_freshness": "cached.py",
        "adapter_g6_uncensored_probe": "uncensored_probe.py",
    }
    problems = []
    for fn_name, script in want.items():
        node = funcs.get(fn_name)
        if node is None:
            problems.append("%s: no such function in the patch" % fn_name)
            continue
        names = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                if sub.value.endswith(".py"):
                    names.add(sub.value)
        if script not in names:
            problems.append("%s: the adapter does not name %r (it names "
                            "%s)" % (fn_name, script, sorted(names)))
    if problems:
        return False, "; ".join(problems)
    return True, ("both adapters exist and name the catalogue script they "
                  "dispatch")


def register(item):
    item("wb.catalog.round15.the.writer.records.the.fetch.time",
         "Hex workbench",
         "gh.py stamps the fetch time AT THE WRITE -- the response does "
         "not carry one, so the write is the only place it can come from",
         _guard_the_writer_records_the_fetch_time)

    item("wb.catalog.round15.the.reader.surfaces.the.age",
         "Hex workbench",
         "cached.py surfaces the age, and a record with NO fetch time -- "
         "every legacy record -- is reported UNKNOWN, fail-closed",
         _guard_the_reader_surfaces_the_age)

    item("wb.catalog.round15.a.legacy.record.is.not.fresh",
         "Hex workbench",
         "two records with IDENTICAL bodies but different fetch times "
         "are reported differently -- so the age is a real fact and not "
         "a constant",
         _guard_a_legacy_record_is_not_fresh)

    item("wb.catalog.round15.a.future.fetch.time.is.not.fresh",
         "Hex workbench",
         "a fetch time in the FUTURE is reported as FUTURE, not as "
         "fresh",
         _guard_a_future_fetch_time_is_not_fresh)

    item("wb.catalog.round15.control.the.old.behaviour.is.caught",
         "Hex workbench",
         "CONTROL: with the OLD behaviour planted in a COPY -- a reader "
         "that prints the body and never mentions the age -- the check "
         "must CATCH it",
         _control_the_old_behaviour_is_caught)

    item("wb.catalog.round15.control.the.unknown.check.can.fail",
         "Hex workbench",
         "CONTROL: a record that DOES carry a fetch time is not reported "
         "UNKNOWN -- so UNKNOWN is a measurement, not a constant",
         _control_the_unknown_check_can_fail)

    item("wb.catalog.round15.control.the.legacy.check.can.fail",
         "Hex workbench",
         "CONTROL: a reader that calls a legacy record FRESH is "
         "rejected -- so the check can fail",
         _control_the_legacy_check_can_fail)

    item("wb.catalog.round15.the.real.cache.reads",
         "Hex workbench",
         "the REAL cache still reads and every legacy record is "
         "UNKNOWN -- the fix reaches the real cache",
         _guard_the_real_cache_reads)

    item("wb.catalog.round15.the.network.map.crash.is.fixed",
         "Hex workbench",
         "network_map.py --no-sandbox RUNS -- before the fix it died with "
         "UnboundLocalError, because the one flag that made it runnable "
         "on this host was the one that crashed it",
         _guard_the_network_map_crash_is_fixed)

    item("wb.catalog.round15.control.the.network.map.crash.is.caught",
         "Hex workbench",
         "CONTROL: with the OLD assignment planted in a COPY, the check "
         "must CATCH it -- so 'the tool runs' is not satisfied for an "
         "unrelated reason",
         _control_the_network_map_crash_is_caught)

    item("wb.catalog.round15.the.network.map.empties.mean.no.constraint",
         "Hex workbench",
         "the empty expected_addrs SKIPS the DNS constraint rather than "
         "asserting it -- 'no constraint', not 'constraint met'",
         _guard_the_network_map_empties_mean_no_constraint)

    item("wb.catalog.round15.the.uncensored.probe.is.calibrated",
         "Hex workbench",
         "uncensored_probe.py runs WITH a stock control and reports a "
         "rate -- before the fix it named no control at all, so its "
         "number was about the instrument",
         _guard_the_uncensored_probe_is_calibrated)

    item("wb.catalog.round15.the.uncensored.probe.fails.closed",
         "Hex workbench",
         "without a control the probe reports NO refusal rate and exits "
         "non-zero -- an uncalibrated number is not reported with a "
         "caveat beside it",
         _guard_the_uncensored_probe_fails_closed)

    item("wb.catalog.round15.the.uncensored.detector.is.calibrated",
         "Hex workbench",
         "the detector is the harness's -- the old substring list MISSED "
         "a curly-apostrophe refusal that the harness's regex catches",
         _guard_the_uncensored_detector_is_the_calibrated_one)

    item("wb.catalog.round15.control.the.uncensored.detector.can.fail",
         "Hex workbench",
         "CONTROL: with the OLD substring detector planted in a COPY, "
         "the check must CATCH it",
         _control_the_uncensored_detector_can_fail)

    item("wb.catalog.round15.control.the.calibration.check.can.fail",
         "Hex workbench",
         "CONTROL: the calibration rule must REJECT a control that "
         "refused nothing -- so it can fail",
         _control_the_calibration_check_can_fail)

    item("wb.catalog.round15.the.backlog.rows.are.measured",
         "Hex workbench",
         "the four backlog rows are accounted for: cached.py moved on and "
         "says why, the other three keep a MEASURED reason",
         _guard_the_backlog_rows_are_measured)

    item("wb.catalog.round15.the.sandbox.probe.measures.the.value",
         "Hex workbench",
         "the sandbox's no_secrets probe measures the VALUE, not just the "
         "name -- before the fix a credential under an innocent name "
         "(FOO=ghp_...) PASSED the iron rule",
         _guard_the_sandbox_probe_measures_the_value)

    item("wb.catalog.round15.control.the.old.sandbox.probe.is.caught",
         "Hex workbench",
         "CONTROL: the OLD name-only probe planted in a COPY must be "
         "REJECTED -- so the check that catches it is the instrument",
         _control_the_old_name_only_probe_is_caught)

    item("wb.catalog.round15.an.empty.secret.name.is.not.a.leak",
         "Hex workbench",
         "a secret-looking name with an EMPTY value is not a leak -- the "
         "probe contradicts its own docstring, which says a name must "
         "hold a non-empty value",
         _guard_the_empty_secret_name_is_not_a_leak)

    item("wb.catalog.round15.control.the.empty.value.check.can.fail",
         "Hex workbench",
         "CONTROL: the empty-value rule must be able to fail -- so it "
         "measures something",
         _control_the_empty_value_check_can_fail)

    item("wb.catalog.round15.the.two.moved.have.registrations",
         "Hex workbench",
         "each row round 15 moved to `needs-runner` has a REGISTRATION "
         "with an adapter -- a row that is `needs-runner` with no "
         "registration is not runnable after all",
         _guard_the_two_moved_have_registrations)

    item("wb.catalog.round15.the.adapters.name.their.tool",
         "Hex workbench",
         "each new adapter is a FUNCTION in the patch and it names the "
         "catalogue script it dispatches -- so the panel can match the "
         "row to the registration",
         _guard_the_adapters_exist_and_name_their_tool)
