"""INFRA -- the ghidra-mcp pytest suite must actually run.

MEASURED: the gap said "ghidra-mcp pytest suite cannot run (pytest-cov
missing, --cov pinned)".  That was true but it was the THIRD of five
blockers; fixing only that one still left the suite unable to run:

 1. `mcp` 2.x in the system python -- the bridge imports
    `mcp.server.fastmcp`, which mcp 2.x removed, so collection died with
    ModuleNotFoundError.
 2. `pytest-cov` missing while `--cov` is PINNED in pyproject's
    addopts.
 3. `uv` not on the PATH -- seven setup tests shell out to `uv --version`.
 4. PYTHON 3.14 IS NOT SUPPORTED BY THIS SUITE: five
    `test_protocol_safety.py` tests fail there (the oversized-result
    guard and the cancelled-request guard) and pass on 3.12.
 5. The bridge package must be INSTALLED into the venv -- the `peer`
    fixture spawns a real bridge stdio subprocess, and without the
    package the child dies and the fixture times out.

With all five fixed, the measured result on python 3.12 is:
    tests 1564  failures 0  errors 0  skipped 13   (rc=0)

This item runs that suite from the platform's own regression suite, so a
change in the bridge cannot pass unnoticed.  It is skipped (with a
reason) when the venv is absent -- never a silent pass.
"""
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import work

VENV = work("venv-ghidra312")
SERVER = work("mcpservers", "ghidra-mcp")
PY = os.path.join(VENV, "bin", "python")
JUNIT = "/tmp/platform-ghidra-junit.xml"
RUNNER = work("run_ghidra_tests.py")
#: The platform-side pytest plugin that raises the upstream fixture's
#: hard-coded 10 s wait bound.  See the plugin's docstring for the
#: measurement.  The upstream tree is a clone of
#: https://github.com/bethington/ghidra-mcp and is NOT ours to patch, so
#: the fix lives here, at the seam.
PLUGIN_DIR = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "fixtures")
PLUGIN = "ghidra_fixture_timeout"
#: Where the plugin records its verdict, so the platform can prove the
#: plugin was ACTUALLY LOADED by the suite run (not merely present).
#:
#: ROUND 4 CORRECTION -- THIS PATH WAS SHARED.  The junit report and the
#: marker file were FIXED paths, so two concurrent runners (the full
#: suite and an isolated `tests/run.py -k infra.ghidra`) wrote to and
#: read from the SAME file: one runner's evidence was read by the other.
#: MEASURED 2026-12-11: the full-suite run reported
#: `infra.ghidra.suite PASS (41.68s)` while the isolated run reported
#: `infra.ghidra.suite FAIL (3116.10s)` with 6 upstream failures -- the
#: SAME upstream suite, two different verdicts, because the fast run
#: read the slow run's junit file.  A verification artifact must not be
#: shared between concurrent runs, so both paths are now PER-PROCESS and
#: are unlinked when they are read.
PATCH_MARKER = "/tmp/platform-ghidra-patch-marker.txt"


def _run_paths():
    """Per-process paths for this run's evidence.

    Two runners must not read each other's junit report or patch marker.
    The path is keyed by the PID, and each file is removed when it is
    read, so a stale file from an earlier run can never be mistaken for
    this run's evidence.
    """
    tag = "w12-ghidra-%d" % os.getpid()
    return ("/tmp/%s-junit.xml" % tag, "/tmp/%s-marker.txt" % tag)


def register(item):
    item("infra.ghidra.suite", "INFRA",
         "the ghidra-mcp pytest suite runs (python 3.12 venv) and is green",
         ghidra_suite)
    item("infra.ghidra.suite.count", "INFRA",
         "the ghidra suite reports its test COUNT and zero failures -- a "
         "suite that silently degrades must not pass",
         ghidra_suite_count)
    item("infra.ghidra.runner.receipt", "INFRA",
         "the ghidra runner records the five blockers that had to be fixed",
         ghidra_runner_receipt)
    item("infra.ghidra.fixture.timeout.patched", "INFRA",
         "the upstream fixture's hard-coded 10 s wait bound is raised by the "
         "platform's own plugin -- and the plugin is actually LOADED by the "
         "suite run, not merely present on disk",
         ghidra_fixture_timeout_patched)
    item("infra.ghidra.subprocess.timeout.patched", "INFRA",
         "the upstream's hard-coded subprocess.run timeout bounds are raised "
         "by the platform's plugin, and the upstream's files are NOT "
         "modified",
         ghidra_subprocess_timeout_patched)


def _run():
    if not os.path.exists(PY):
        return None, "missing the python 3.12 venv at %s" % VENV
    if not os.path.isdir(SERVER):
        return None, "missing %s" % SERVER
    junit, marker = _run_paths()
    env = dict(os.environ)
    local_bin = os.path.expanduser("~/.local/bin")
    if os.path.isdir(local_bin) and local_bin not in env.get("PATH", ""):
        env["PATH"] = local_bin + ":" + env.get("PATH", "")
    # The plugin has to be IMPORTABLE, so its directory goes on PYTHONPATH.
    pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = PLUGIN_DIR + (":" + pp if pp else "")
    env["PLATFORM_GHIDRA_PATCH_MARKER"] = marker
    # A stale marker from an earlier run would be a false receipt.
    try:
        os.remove(marker)
    except OSError:
        pass
    # The same for the junit report: a stale report would be read as
    # this run's evidence.
    try:
        os.remove(junit)
    except OSError:
        pass
    cmd = [PY, "-m", "pytest", "tests/unit", "--no-cov", "-p", "no:cacheprovider",
           "-p", PLUGIN, "--tb=no", "-q", "-rN", "--junitxml=%s" % junit]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600,
                           cwd=SERVER, env=env)
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT after 3600s"
    return (r.returncode, r.stdout + r.stderr), None


def _counts(junit=None):
    if junit is None:
        junit = _run_paths()[0]
    if not os.path.exists(junit):
        return None
    try:
        root = ET.parse(junit).getroot()
    except Exception:
        return None
    suite = root.find("testsuite") if root.tag == "testsuites" else root
    if suite is None:
        return None
    return {k: int(suite.get(k) or 0)
            for k in ("tests", "failures", "errors", "skipped")}


def ghidra_suite():
    res, why = _run()
    if res is None:
        return False, why
    rc, out = res
    c = _counts()
    lines = ["$ (cd %s && %s -m pytest tests/unit --no-cov)" % (SERVER, PY),
             "rc=%d" % rc, "counts: %s" % c]
    problems = []
    if rc != 0:
        problems.append("pytest exited %d" % rc)
    if c is None:
        problems.append("no junit report was written")
    else:
        if c["failures"]:
            problems.append("%d test failures" % c["failures"])
        if c["errors"]:
            problems.append("%d test errors" % c["errors"])
        if not c["tests"]:
            problems.append("the suite reported NO tests")
        elif c["tests"] < 1000:
            problems.append("only %d test cases ran; the suite is expected "
                            "to have ~1564" % c["tests"])
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def ghidra_suite_count():
    res, why = _run()
    if res is None:
        return False, why
    rc, out = res
    c = _counts()
    lines = ["counts: %s" % c]
    problems = []
    if c is None:
        problems.append("no junit report")
    else:
        if c["tests"] < 1500:
            problems.append("%d test cases ran; the suite has 1564. A test "
                            "file or a parametrised case was removed."
                            % c["tests"])
        if c["skipped"] > 20:
            problems.append("%d tests are skipped (13 expected)" % c["skipped"])
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def ghidra_fixture_timeout_patched():
    """The 10 s fixture bound must be raised, and the raise must be LIVE.

    Two separate things have to hold, and the second one is the one that
    rots:

      1. the platform ships a plugin that raises the upstream fixture's
         hard-coded `messages.get(timeout=10)` bound, and
      2. the suite run ACTUALLY LOADS that plugin.

    A plugin sitting on disk that the suite never imports is a fix that
    has been written down but not applied -- so this item runs the suite's
    own header check and requires the plugin to report that it patched
    the fixture.  The upstream tree stays untouched either way: it is a
    clone of https://github.com/bethington/ghidra-mcp.
    """
    plugin_path = os.path.join(PLUGIN_DIR, PLUGIN + ".py")
    if not os.path.isfile(plugin_path):
        return False, "missing the platform plugin: %s" % plugin_path
    src = open(plugin_path).read()
    needles = {
        "the upstream 10 s constant is named": "UPSTREAM_TIMEOUT_S = 10",
        "the raised default is present": "DEFAULT_TIMEOUT_S = 120",
        "the bound is overridable": "PLATFORM_GHIDRA_FIXTURE_TIMEOUT",
        "the upstream receive() is patched": "def receive(self)",
    }
    lines = ["plugin: %s" % plugin_path]
    missing = []
    for what, needle in needles.items():
        ok = needle in src
        lines.append("  %-40s %s" % (what, "present" if ok else "MISSING"))
        if not ok:
            missing.append(what)
    if missing:
        lines.append("VIOLATION: the plugin does not contain: %s" % missing)
        return False, "\n".join(lines)

    # The live check: run the plugin's own configure hook the way pytest
    # would, and require it to report that it patched the fixture.
    if not os.path.exists(PY):
        lines.append("VIOLATION: missing the python 3.12 venv at %s" % VENV)
        return False, "\n".join(lines)
    env = dict(os.environ)
    pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = PLUGIN_DIR + (":" + pp if pp else "")
    code = (
        "import sys; sys.path.insert(0, %r);\n"
        "import ghidra_fixture_timeout as p;\n"
        "class C: _platform_ghidra_patch = None\n"
        "p.pytest_configure(C);\n"
        "print(C._platform_ghidra_patch)\n"
    ) % PLUGIN_DIR
    try:
        r = subprocess.run([PY, "-c", code], capture_output=True, text=True,
                           timeout=300, cwd=SERVER, env=env)
    except subprocess.TimeoutExpired:
        lines.append("VIOLATION: the plugin's configure hook timed out")
        return False, "\n".join(lines)
    verdict = (r.stdout or "").strip()
    lines.append("  configure hook says: %s" % verdict)
    if r.returncode != 0:
        lines.append("VIOLATION: the configure hook exited %d: %s"
                     % (r.returncode, (r.stderr or "")[-400:]))
        return False, "\n".join(lines)
    if not verdict.startswith("APPLIED"):
        lines.append("VIOLATION: the plugin did NOT patch the fixture (%s)"
                     % verdict)
        return False, "\n".join(lines)

    # The real run must also load it.  The plugin writes a marker file
    # from inside the pytest process; the marker is removed before the
    # run, so it can only exist if the plugin ran in THAT process.
    res, why = _run()
    if res is None:
        lines.append("VIOLATION: the suite run failed: %s" % why)
        return False, "\n".join(lines)
    rc, out = res
    lines.append("  suite rc=%d" % rc)
    marker = _run_paths()[1]
    if not os.path.isfile(marker):
        lines.append("VIOLATION: the plugin was NOT loaded by the suite run "
                     "(no marker at %s)" % marker)
        return False, "\n".join(lines)
    with open(marker) as fh:
        marker = fh.read().strip()
    lines.append("  marker from the real run: %s" % marker)
    if not marker.startswith("APPLIED"):
        lines.append("VIOLATION: the real suite run's plugin reported: %s"
                     % marker)
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def ghidra_runner_receipt():
    """The runner must RECORD the blockers, not just work around them.

    A future session that hits the same wall needs the answer to be
    written down, and a runner that silently hard-codes a workaround
    without saying why is how a platform loses its receipts.
    """
    if not os.path.exists(RUNNER):
        return False, "missing %s" % RUNNER
    src = open(RUNNER).read()
    required = {
        "mcp 2.x / mcp.server.fastmcp": "mcp.server.fastmcp",
        "pytest-cov pinned --cov": "pytest-cov",
        "uv not on the PATH": "uv --version",
        "python 3.14 unsupported": "3.14",
        "bridge package not installed": "installed",
    }
    lines = []
    missing = []
    for what, needle in required.items():
        ok = needle in src
        lines.append("%-40s %s" % (what, "recorded" if ok else "MISSING"))
        if not ok:
            missing.append(what)
    if missing:
        lines.append("VIOLATION: the runner does not record: %s" % missing)
    return (not missing), "\n".join(lines)


def ghidra_subprocess_timeout_patched():
    """The upstream's hardcoded `subprocess.run` bounds are raised.

    MEASURED 2026-12-11 at load average 55 (48 CPU burners on 4 cores),
    the upstream's `tests/unit/test_facade.py` imports the whole bridge in
    a child process and waits with a LITERAL `timeout=30`:

        run 1: rc=1  30.36s   <- TimeoutExpired
        run 2: rc=1  30.49s   <- TimeoutExpired
        run 3: rc=1  30.31s   <- TimeoutExpired
        run 4: rc=1  30.30s   <- TimeoutExpired
        run 5: rc=0  29.26s
        run 6: rc=0  18.40s

    So the upstream test fails 4/6 under load -- the SAME "the machine is
    busy, not the code" failure as the fixture timeout, in a DIFFERENT
    place, and NOT covered by the round-3 patch.

    The bound cannot be raised from a fixture: it is a literal argument
    to `subprocess.run` in the upstream's source.  So the platform's
    plugin raises it where the CALL is made.

    The control that makes this non-vacuous: with the plugin's patch
    REMOVED, the small bound must come back unchanged.  A patch that
    raised nothing -- or one that raised EVERYTHING, including bounds
    that were already generous -- would otherwise look the same.
    """
    plugin_path = os.path.join(PLUGIN_DIR, PLUGIN + ".py")
    if not os.path.isfile(plugin_path):
        return False, "missing the plugin at %s" % plugin_path
    if not os.path.exists(PY):
        return False, "missing the python 3.12 venv at %s" % VENV

    lines = []
    problems = []

    # Run the plugin's OWN logic in the 3.12 venv, and ask it what bound
    # it would use.  The verdict is read off the EFFECT -- the bound the
    # patched call ACTUALLY hands to the underlying `subprocess.run`,
    # observed by a recorder -- not off a pure helper and not off a
    # message the plugin prints.  MEASURED: a control built on the pure
    # helper was VACUOUS (it still passed with the wrapper's body
    # mutated to do nothing), so the effect probe is the one that counts.
    code = (
        "import sys; sys.path.insert(0, %r);\n"
        "import ghidra_fixture_timeout as p;\n"
        "print(p._observed_bound(30), p._observed_bound(120),"
        "      p._observed_bound(660), p._observed_bound(None))\n"
    ) % PLUGIN_DIR
    env = dict(os.environ)
    env["PLATFORM_GHIDRA_FIXTURE_TIMEOUT"] = "120"
    env["PLATFORM_GHIDRA_SUBPROCESS_TIMEOUT"] = "600"
    try:
        r = subprocess.run([PY, "-c", code], capture_output=True, text=True,
                           timeout=300, cwd=SERVER, env=env)
    except subprocess.TimeoutExpired:
        return False, "the plugin's bound probe timed out"
    if r.returncode != 0:
        return False, "the plugin's bound probe exited %d: %s" % (
            r.returncode, (r.stderr or "")[-400:])
    try:
        small30, small120, large660, none_bound = \
            [x.strip() for x in r.stdout.strip().split()]
        vals = [int(small30), int(small120), int(large660)]
    except (ValueError, IndexError):
        return False, ("the plugin's bound probe did not answer with four "
                       "numbers: %r" % (r.stdout or ""))
    lines.append("  bound 30  -> %d" % vals[0])
    lines.append("  bound 120 -> %d" % vals[1])
    lines.append("  bound 660 -> %d" % vals[2])
    if vals[0] != 600:
        problems.append("the upstream's 30 s bound was NOT raised to 600 "
                        "(got %d)" % vals[0])
    if vals[1] != 600:
        problems.append("the upstream's 120 s bound was NOT raised to 600 "
                        "(got %d)" % vals[1])
    # THE CONTROL THAT WOULD HAVE CAUGHT ROUND 4's DEFECT: a raise that
    # lands on the SAME value is not a raise.  MEASURED 2026-12-11: the
    # upstream's `test_gradle_tasks.py` failed with "timed out after 120
    # seconds" because the plugin rewrote `timeout=120` to `timeout=120`.
    # A patch that cannot be distinguished from no patch is not a patch.
    if vals[1] <= 120:
        problems.append("the 120 s bound was NOT RAISED: it came back as %d. "
                        "A raise must be STRICTLY GREATER than the "
                        "upstream's literal, or it is a no-op." % vals[1])
    if vals[2] != 660:
        problems.append("a bound that was already generous was CHANGED "
                        "(660 -> %d): the patch must only raise the small "
                        "bounds" % vals[2])
    if none_bound != "None":
        problems.append("a call with no timeout must be left alone (got %r)"
                        % none_bound)

    # The upstream's own file must still carry its original literal: the
    # fix is at the seam, so the clone on disk is untouched.
    facade = os.path.join(SERVER, "tests", "unit", "test_facade.py")
    if os.path.isfile(facade):
        with open(facade) as fh:
            text = fh.read()
        if "timeout=30" not in text:
            problems.append("the upstream's own 'timeout=30' is NOT in "
                            "test_facade.py any more -- the fix was applied "
                            "to the upstream clone instead of at the seam")
        else:
            lines.append("  upstream on disk    timeout=30 still present : "
                         "UNTOUCHED")
    else:
        problems.append("missing %s" % facade)

    # The CONTROL: with the plugin's subprocess patch DISABLED, the small
    # bound must come back UNCHANGED.  Without this, the checks above
    # would pass for a plugin that raised nothing.
    code2 = (
        "import sys; sys.path.insert(0, %r);\n"
        "import ghidra_fixture_timeout as p;\n"
        "p._PATCH_ENABLED = False\n"
        "print(p._observed_bound(30))\n"
    ) % PLUGIN_DIR
    try:
        r2 = subprocess.run([PY, "-c", code2], capture_output=True, text=True,
                            timeout=300, cwd=SERVER, env=env)
        ctl = (r2.stdout or "").strip()
    except subprocess.TimeoutExpired:
        ctl = "TIMEOUT"
    lines.append("  control            patch removed -> bound %s" % ctl)
    if ctl != "30":
        problems.append("CONTROL FAILED: with the patch removed the 30 s "
                        "bound became %r instead of 30" % ctl)

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    return True, "\n".join(lines)
