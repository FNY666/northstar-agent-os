"""INFRA -- the platform must run the decompile server's OWN test suite.

MEASURED: the decompile MCP server ships `node --test tests/*.test.mjs`
with **143 tests**, and they all pass.  But the platform's own regression
suite never ran them, so a change in `src/` could break the server and
the platform would stay green.  That is the failure mode this item closes.

The suite is run with `node --test` on the built output, exactly as the
server's own `npm test` script does, and the platform asserts on the
REPORTED counts -- not on the exit code alone, because `node --test` can
exit 0 with skipped tests, and a suite that silently degrades to "0 tests"
is a suite that has stopped testing anything.

The item is skipped (with a reason, never a silent pass) when node or the
server tree is absent.

THE SCAN BUDGET.  The server bounds every source scan with
`MCP_SCAN_BUDGET_MS` (default 25_000), and `tests/archive-scan.test.mjs`
asserts that a full-coverage scan reports `searched N of N source archives
(100%)`.  That is a WALL-CLOCK assertion about the machine, not about the
code: the "a miss covers everything" scan decompresses all 1777 archives
in the skills DB and took **18.1 s unloaded** on this host, so the default
25 s budget has only a 1.4x margin -- and a loaded machine (load average
22-33 was measured here) blows straight through it.  Measured: with the
default budget the file passes 3/3 UNLOADED and fails 2/3 UNDER LOAD; with
`MCP_SCAN_BUDGET_MS=120000` it passes 3/3 in BOTH.

The server's own documented remedy is to raise that variable, so the
platform raises it here rather than editing the upstream checkout (which
is a clone of https://github.com/1llu50ry/Decompile and is not ours to
patch).  `withServer` spreads `...process.env` into the spawned server,
so setting it on the `node --test` invocation is enough.  The upstream
file that would otherwise have to be edited stays untouched.
"""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, have, need, run, work

SERVER = work("mcpservers", "decompile-src")
TESTS = os.path.join(SERVER, "tests")

#: The scan budget the platform runs the suite under.  The server's own
#: default is 25_000 ms, which is not enough headroom for a full scan of
#: the 1777-archive skills DB on a loaded host (see the module docstring).
#:
#: MEASURED 2026-12-11: the budget must scale with the host's load,
#: because the server reads the archives with an `await` between each
#: file -- every read is a scheduler round trip, so the wall time of a
#: full scan grows with the load:
#:
#:     load 12 -> 18.1 s   (the round-3 measurement, unloaded)
#:     load 75 -> 182  s   (MEASURED: a 120 s budget reached only 66%
#:                           coverage -- 1170 of 1777 archives)
#:
#: So the budget is DERIVED from the measured load instead of being a
#: constant: `_scan_budget_ms()` below.  A constant budget is exactly the
#: "hard-coded timeout with negative margin under load" defect this
#: round was asked to find.
SCAN_BUDGET_MS = "120000"

#: The measured full-scan cost on an unloaded host, and the load at which
#: that measurement was taken (the round-3 baseline).
SCAN_BASE_COST_S = 18.1
SCAN_BASE_LOAD = 12.0

#: The wall-time stretch of the scan per unit of load, MEASURED between
#: load 12 (18.1 s) and load 75 (182 s).
SCAN_STRETCH_PER_LOAD = 9.0 / 63.0

#: The multiplier applied to the derived scan cost, so the budget has
#: real headroom rather than sitting exactly on the measured cost.
SCAN_MARGIN = 4


def _scan_budget_ms():
    """The scan budget, DERIVED from the host's current load.

    The server's scan reads ~1777 archives with an `await` between each
    one, so its wall time is a function of the machine's load, not of
    the code.  A constant budget therefore has a margin that shrinks as
    the host fills up -- MEASURED at load 75, the round-3 constant
    (120_000 ms) reached only 66% coverage and the upstream's own
    "100%" assertion failed.

    The budget here is the measured cost at the CURRENT load, times a
    margin, with a floor at the round-3 constant so an idle host is
    never given a smaller budget than the one already proven to work.
    """
    try:
        load = os.getloadavg()[0]
    except (OSError, AttributeError):
        load = SCAN_BASE_LOAD
    stretch = 1.0 + max(0.0, load - SCAN_BASE_LOAD) * SCAN_STRETCH_PER_LOAD
    cost_s = SCAN_BASE_COST_S * stretch
    budget_ms = int(cost_s * 1000 * SCAN_MARGIN)
    return max(int(SCAN_BUDGET_MS), budget_ms)

#: The multiplier applied to the upstream's PER-TEST timeout literals.
#: MEASURED 2026-12-11: the "a miss covers everything" test costs 57.9 s
#: at load average 38 against the upstream's own 120_000 ms ceiling -- a
#: 2.1x margin that is NEGATIVE at the load averages this host routinely
#: reaches.  x10 puts the ceiling at 1_200_000 ms = 20 min, which no
#: healthy test reaches (the slowest upstream test is 58 s), so the bound
#: only changes behaviour in the failing case.
TEST_TIMEOUT_SCALE = 10

#: The outer bound on the whole upstream suite run.  It must be above
#: the derived scan budget, or the suite is killed before its own
#: budget is reached.
SUITE_TIMEOUT_S = 3600


def _write_loader():
    """Write the platform-side node loader and return its path."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "decompile_test_timeout",
        os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "fixtures", "decompile_test_timeout.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    path = os.path.join(tempfile.gettempdir(), "platform-decompile-loader.mjs")
    mod.write_loader(path)
    return path


def register(item):
    item("infra.decompile.server.suite", "INFRA",
         "the decompile MCP server's own 143-test suite runs from the "
         "platform suite and passes",
         server_suite)
    item("infra.decompile.server.suite.count", "INFRA",
         "the decompile suite reports its test COUNT -- a suite that "
         "silently degrades to zero tests must not pass",
         server_suite_count)
    item("infra.decompile.test.timeout.raised", "INFRA",
         "the upstream's hardcoded millisecond bounds are raised from the "
         "platform side, and the upstream's files are NOT modified",
         test_timeout_raised)


def test_timeout_raised():
    """The upstream's hardcoded bounds are raised, and the upstream is intact.

    Two independent things are checked:

    1. The REWRITE happens and is real: a fixture that has a literal
       bound is rewritten to a larger one by the loader, and the loader
       does not touch a file that has no bound in it.
    2. The upstream's files are NOT modified on disk -- the fix lives at
       the seam, so a fresh clone must be byte-identical to the clone
       that is on disk now.

    The control that makes this non-vacuous: the same fixture WITHOUT
    the loader must keep its original bound.  If the loader could not
    tell the difference, the first check would pass for any loader at
    all, including none.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "decompile_test_timeout",
        os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "fixtures", "decompile_test_timeout.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    lines = []
    problems = []

    # (1) the rewrite, and the control that it needs the loader.
    #     The numbers are compared as VALUES, not as substrings: "120000"
    #     is a substring of "1200000", so a substring test would report
    #     a correct rewrite as a failure.
    import re as _re

    def _bounds(text):
        """Every hardcoded millisecond bound in `text`, as VALUES."""
        found = [int(x.replace("_", ""))
                 for x in _re.findall(r"timeout:\s*(\d[\d_]*)", text)]
        found += [int(x.replace("_", ""))
                  for x in _re.findall(r"setTimeout\([^\n]*?,\s*(\d[\d_]*)\)",
                                       text)]
        return found

    src = 'test("x", { timeout: 120_000 }, async () => {});\n'
    setsrc = ('const t = setTimeout(() => reject(new Error("rpc timeout")), '
              '15000);\n')
    for label, text, before, after in (
            ("node test option", src, 120000, 1200000),
            ("rpc deadline", setsrc, 15000, 150000)):
        got = _bounds(mod._rewrite(text))
        ok = _bounds(text) == [before] and got == [after]
        lines.append("  %-18s %d -> %d : %s"
                     % (label, before, after,
                        "REWRITTEN" if ok else "NOT REWRITTEN (%s)" % got))
        if not ok:
            problems.append("the loader did not rewrite the %s (got %s)"
                            % (label, got))
    # The CONTROL: with the rewrite disabled (scale 1), the bound's VALUE
    # must be left exactly as it was.  Without this, a loader that
    # rewrote EVERYTHING -- including files with no bound in them --
    # would look correct.
    os.environ["PLATFORM_DECOMPILE_TEST_TIMEOUT_SCALE"] = "1"
    try:
        ctl = mod._rewrite(src)
    finally:
        os.environ.pop("PLATFORM_DECOMPILE_TEST_TIMEOUT_SCALE", None)
    if _bounds(ctl) != [120000]:
        problems.append("CONTROL FAILED: with the scale at 1 the bound "
                        "became %s instead of 120000" % _bounds(ctl))
    else:
        lines.append("  control            scale=1 leaves the bound at "
                     "120000 : OK")

    # (2) the upstream is untouched on disk.
    upstream = os.path.join(TESTS, "archive-scan.test.mjs")
    if os.path.isfile(upstream):
        with open(upstream) as fh:
            text = fh.read()
        if "timeout: 120_000" not in text:
            problems.append("the upstream's own bound is NOT 120_000 any "
                            "more -- the fix was applied to the upstream "
                            "clone instead of at the seam")
        else:
            lines.append("  upstream on disk    timeout: 120_000 still "
                         "present : UNTOUCHED")
    else:
        problems.append("missing %s" % upstream)

    if problems:
        lines.append("VIOLATION: %s" % problems)
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def _run_suite():
    if not os.path.isdir(TESTS):
        return None, "missing %s" % TESTS
    files = sorted(f for f in os.listdir(TESTS) if f.endswith(".test.mjs"))
    if not files:
        return None, "no *.test.mjs files in %s" % TESTS
    # The upstream's test files carry PER-TEST timeout literals
    # (`{ timeout: 120_000 }`), and node's `--test-timeout` can only
    # LOWER a per-test timeout, never raise it -- so the ceiling has to
    # be changed where the option is written.  A platform-side loader
    # hook rewrites those literals as the upstream's files are loaded;
    # the files on disk are NOT modified.  See
    # tests/fixtures/decompile_test_timeout.py.
    loader = _write_loader()
    reg = os.path.join(os.path.dirname(loader), "decompile_loader_register.mjs")
    with open(reg, "w") as fh:
        fh.write('import { register } from "node:module";\n'
                 'register(%r, import.meta.url);\n' % loader)
    cmd = ["node", "--import", reg, "--test"] + \
          [os.path.join(TESTS, f) for f in files]
    budget = _scan_budget_ms()
    env = {"MCP_SCAN_BUDGET_MS": str(budget),
           "PLATFORM_DECOMPILE_TEST_TIMEOUT_SCALE": str(TEST_TIMEOUT_SCALE)}
    # The outer bound must be above the INNER one, or the suite is killed
    # before its own budget can be reached and the run reports a
    # timeout instead of the coverage it actually achieved.  MEASURED:
    # at load 75 the suite alone takes ~900 s, and the derived scan
    # budget can reach 1500 s at the load averages this host hits.
    rc, out = run(cmd, timeout=SUITE_TIMEOUT_S, cwd=SERVER, env=env)
    return (rc, out), None


def _counts(out):
    """Pull the TAP summary counts out of node --test output."""
    def g(key):
        m = re.search(r"^# %s (\d+)$" % key, out, re.M)
        return int(m.group(1)) if m else None
    return {
        "tests": g("tests"),
        "pass": g("pass"),
        "fail": g("fail"),
        "skipped": g("skipped"),
        "cancelled": g("cancelled"),
        "todo": g("todo"),
    }


def server_suite():
    res, why = _run_suite()
    if res is None:
        return False, why
    rc, out = res
    c = _counts(out)
    lines = ["$ MCP_SCAN_BUDGET_MS=%s node --import <loader> --test "
             "tests/*.test.mjs   (cwd=%s)"
             % (_scan_budget_ms(), SERVER),
             "  load average: %.2f (the scan budget is DERIVED from it)"
             % os.getloadavg()[0],
             "rc=%d" % rc,
             "reported counts: %s" % c]
    problems = []
    if rc != 0:
        problems.append("node --test exited %d" % rc)
    if c["fail"]:
        problems.append("%d tests FAILED" % c["fail"])
    if not c["tests"]:
        problems.append("the suite reported NO tests -- it has stopped "
                        "testing anything")
    if c["tests"] and c["tests"] < 100:
        problems.append("only %d tests ran; the suite is expected to have "
                        "143" % c["tests"])
    tail = out.strip().split("\n")
    lines.append("--- output (last 25 lines) ---")
    lines.extend(tail[-25:])
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def server_suite_count():
    """The count must be exactly what the server's own test files declare.

    This is the anti-degradation check: if someone deletes a test file,
    the suite still passes -- but the count drops, and this item fails.
    """
    res, why = _run_suite()
    if res is None:
        return False, why
    rc, out = res
    c = _counts(out)
    files = sorted(f for f in os.listdir(TESTS) if f.endswith(".test.mjs"))
    lines = ["test files: %d" % len(files),
             "reported tests: %s" % c.get("tests")]
    problems = []
    if c["tests"] is None:
        problems.append("the TAP summary has no '# tests N' line")
    elif c["tests"] < 143:
        problems.append("the suite reports %d tests; it had 143. A test "
                        "file was removed or a test was deleted."
                        % c["tests"])
    if c["skipped"]:
        problems.append("%d tests are skipped" % c["skipped"])
    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
