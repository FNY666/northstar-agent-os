#!/usr/bin/env python3
"""Full-Featured Platform regression suite -- single entry point.

    python3 platform-improve/tests/run.py            # run everything
    python3 platform-improve/tests/run.py -k macho   # run matching items
    python3 platform-improve/tests/run.py -v          # show full output

Design rules (from full-featured-platform-v13-roadmap.md section 7):

  * ZERO external dependencies.  No network, no MCP server, no emulator, no
    device.  A regression suite that needs a live service is a suite that
    gets skipped, and skipped tests are how suites go quietly red.
  * ONE test per capability.  The count grows as capabilities are added; it
    never shrinks.
  * DETERMINISTIC.  No wall-clock timing, no random input, no live service.
  * SELF-DESCRIBING.  Each item prints the command it ran and the real
    output, so a failure is a receipt rather than a stack trace.

A test that cannot run without something external is still allowed to exist,
but it must be marked `skip` with a reason -- never silently pass.
"""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
WORK = os.path.join(BASE, "work")
TOOLS = os.path.join(BASE, "tools")

# ---------------------------------------------------------------- registry

ITEMS = []


def item(name, cap, desc, fn=None, skip=None):
    """Register a regression item.

    name  -- stable id, used by -k
    cap   -- the platform capability this item guards
    desc  -- one line, what the item proves
    fn    -- callable() -> (ok: bool, detail: str)
    skip  -- reason string if the item cannot run here
    """
    ITEMS.append(dict(name=name, cap=cap, desc=desc, fn=fn, skip=skip))


def _load_cases():
    """Import the case modules.  Each defines items via @item."""
    import importlib.util
    here = os.path.join(HERE, "cases")
    if here not in sys.path:
        sys.path.insert(0, here)
    for fn in sorted(os.listdir(here)):
        if not fn.endswith(".py") or fn.startswith("_"):
            continue
        path = os.path.join(here, fn)
        spec = importlib.util.spec_from_file_location("cases." + fn[:-3], path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        reg = getattr(mod, "register", None)
        if reg is not None:
            reg(item)


# ---------------------------------------------------------------- helpers

# The SKIP sentinel lives in ONE module, and both this file and
# `tests/cases/_common.py` import it from there.  MEASURED 2026-12-12:
# they used to define their OWN `object()`, so a `_common.skipped()`
# verdict was never recognised here and was recorded as a PASS -- the
# item had skipped and the suite counted it as evidence.  See
# `tests/skip_verdict.py` for the full account.
if HERE not in sys.path:
    sys.path.insert(0, HERE)
from skip_verdict import SKIP, is_skip, skip_reason   # noqa: E402


def skipped(reason):
    """Return the value a test fn must return to be recorded as SKIPPED."""
    return (SKIP, reason)


def run(cmd, timeout=900, cwd=None, env=None):
    """Run a command, return (rc, stdout+stderr)."""
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd, env=e)
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after %ss: %s" % (timeout, " ".join(cmd))
    except FileNotFoundError as ex:
        return 127, "NOT FOUND: %s (%s)" % (" ".join(cmd), ex)
    out = (r.stdout or "") + (r.stderr or "")
    return r.returncode, out


def expect(cmd, must_contain, timeout=900, cwd=None, env=None, name=None):
    """Run cmd; pass if rc==0 and every needle appears in the output."""
    rc, out = run(cmd, timeout=timeout, cwd=cwd, env=env)
    label = name or " ".join(cmd[:3])
    missing = [n for n in must_contain if n not in out]
    ok = (rc == 0 and not missing)
    detail = []
    detail.append("$ %s" % (" ".join(cmd) if len(" ".join(cmd)) < 300
                             else " ".join(cmd)[:300] + " ..."))
    detail.append("rc=%d" % rc)
    if missing:
        detail.append("MISSING: %s" % missing)
    tail = out.strip().split("\n")
    detail.append("--- output (last 40 lines) ---")
    detail.extend(tail[-40:])
    return ok, "\n".join(detail)


def file_contains(path, needles):
    try:
        with open(path, "r", errors="replace") as fh:
            data = fh.read()
    except OSError as e:
        return False, "cannot read %s: %s" % (path, e)
    missing = [n for n in needles if n not in data]
    return (not missing), ("%s\nmissing=%s" % (path, missing) if missing
                           else "%s contains all %d needles" % (path, len(needles)))


# ---------------------------------------------------------------- runner


def main(argv):
    verbose = "-v" in argv or "--verbose" in argv
    pattern = None
    if "-k" in argv:
        pattern = argv[argv.index("-k") + 1]

    # --results-json PATH: write the per-item verdicts to PATH as JSON.
    #
    # WHY (measured 2026-12-10): the gap tracker has to know whether a
    # gap's evidence test PASSES, not merely that it EXISTS.  A gap named
    # a test that had been FAILING for two days and the tracker still
    # counted it as closed-and-verified, because "exists" was the whole
    # check.  To make the tracker able to ask "did it pass?", the suite
    # has to publish its verdicts in a form a machine can read -- the
    # human-readable output above is deliberately not parseable (it is
    # prose with a receipt).
    results_json = None
    if "--results-json" in argv:
        results_json = argv[argv.index("--results-json") + 1]

    # --only a,b,c: run ONLY the named items.
    #
    # WHY (measured 2026-12-10): the gap tracker needs the verdict of
    # each test that a gap names, and nothing else.  Running the WHOLE
    # suite for that is slow -- and the suite contains a test that runs
    # the tracker, so the tracker running the whole suite from inside
    # the suite is both slow and a recursion hazard.  With --only, the
    # tracker runs exactly the evidence tests it needs to verify.
    only = None
    if "--only" in argv:
        only = set(x for x in argv[argv.index("--only") + 1].split(",") if x)

    _load_cases()

    # The gap tracker runs this suite to find out whether a gap's
    # evidence test PASSES.  The suite ALSO runs the tracker (the
    # `v13.gap.ranking` item), and the tracker can be run by a test
    # that is itself IN this suite.  If the tracker ran the suite while
    # the suite was running the tracker, that is an infinite regress --
    # MEASURED 2026-12-10: it hung the machine with four nested suite
    # runs before it was killed.
    #
    # Two guards, both needed:
    #
    #   * HEX_GAP_TRACKER_IN_SUITE -- the tracker refuses to run the
    #     suite when it sees this, so a tracker running INSIDE the suite
    #     degrades to the existence-only rule instead of recursing.
    #   * IN_SUITE_DEPTH -- how deep this suite run is.  A test that
    #     needs the tracker to run the suite must only do it at depth
    #     1; at depth 2 it is already inside the tracker's own suite
    #     run and must not start another one.
    #
    # The depth is captured BEFORE the flag is set, because the flag is
    # what the tracker sets when it runs the suite -- so a suite run
    # that the tracker started is at depth 2 and knows it is nested.
    IN_SUITE_DEPTH = int(os.environ.get("HEX_SUITE_DEPTH", "0")) + 1
    os.environ["HEX_SUITE_DEPTH"] = str(IN_SUITE_DEPTH)
    os.environ["HEX_GAP_TRACKER_IN_SUITE"] = "1"

    chosen = [i for i in ITEMS
              if pattern is None or pattern in i["name"] or pattern in i["cap"]]
    if only is not None:
        chosen = [i for i in chosen if i["name"] in only]

    print("=" * 78)
    print("Full-Featured Platform -- regression suite")
    print("items: %d   filter: %s" % (len(chosen), pattern or "(none)"))
    print("=" * 78)

    results = []
    t_all = time.time()
    for idx, it in enumerate(chosen, 1):
        head = "[%2d/%2d] %-34s %s" % (idx, len(chosen), it["name"], it["cap"])
        t0 = time.time()
        if it["skip"]:
            status, detail = "SKIP", "skip reason: %s" % it["skip"]
        else:
            try:
                verdict = it["fn"]()
                # The verdict a skip travels in is the TUPLE
                # `(SKIP, reason)`, so the test must recognise the tuple,
                # not the bare sentinel.  MEASURED 2026-12-12: the loop
                # tested `verdict is SKIP`, which never matched, and the
                # tuple then unpacked to a TRUTHY `ok` (the sentinel
                # object), so every skip was recorded as a PASS.
                if is_skip(verdict):
                    status = "SKIP"
                    detail = "skip reason: %s" % skip_reason(verdict)
                else:
                    ok, detail = verdict
                    status = "PASS" if ok else "FAIL"
                    # A verdict that is neither a skip nor a
                    # (ok, detail) pair is a broken item, not a pass.
                    if not isinstance(ok, bool):
                        status = "FAIL"
                        detail = ("the item returned a verdict that is "
                                  "neither a skip nor a (bool, str) pair: "
                                  "%r" % (verdict,))
            except Exception as ex:      # a crashing test is a failing test
                status = "FAIL"
                detail = "EXCEPTION %s: %s" % (type(ex).__name__, ex)
                import traceback
                detail += "\n" + traceback.format_exc()
        dt = time.time() - t0
        print("\n%s  (%s)  %.2fs" % (head, status, dt))
        print("        %s" % it["desc"])
        if status == "FAIL" or verbose:
            for line in (detail or "").split("\n"):
                print("        | %s" % line)
        results.append((it["name"], it["cap"], status, dt))

    print("\n" + "=" * 78)
    npass = sum(1 for r in results if r[2] == "PASS")
    nfail = sum(1 for r in results if r[2] == "FAIL")
    nskip = sum(1 for r in results if r[2] == "SKIP")
    print("RESULT  %d/%d passed   %d failed   %d skipped   (%.1fs)"
          % (npass, len(results), nfail, nskip, time.time() - t_all))
    if nfail:
        print("\nFAILED:")
        for n, c, s, _ in results:
            if s == "FAIL":
                print("   %-34s [%s]" % (n, c))
    print("=" * 78)

    if results_json:
        # The machine-readable verdict.  `passed` is a BOOL per item, so
        # a consumer cannot confuse "the item ran and failed" with "the
        # item was skipped" -- a skipped evidence test proves nothing,
        # and the tracker must treat it as NOT passing.
        import json
        payload = {
            "suite": "full-featured-platform",
            "items": len(results),
            "passed": npass,
            "failed": nfail,
            "skipped": nskip,
            "results": [
                {"name": n, "cap": c, "status": s, "seconds": round(dt, 3)}
                for (n, c, s, dt) in results
            ],
        }
        d = os.path.dirname(os.path.abspath(results_json))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        with open(results_json, "w") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
        print("results written to %s" % results_json)
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
