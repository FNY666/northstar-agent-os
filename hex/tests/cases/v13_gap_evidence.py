"""The tracker's evidence file must not be SHARED between trackers.

THE DEFECT THIS EXISTS TO CATCH (measured 2026-12-11)
------------------------------------------------------
The tracker ran its child suite with

    --results-json work/.gap_tracker_suite_results.json

-- a FIXED name.  There are several windows on this host and each one
runs the tracker, so two trackers can be inside `suite_verdicts` at the
same time.  MEASURED: at 17:31 two child suites were running at once,
both with the identical `--results-json` path.

The consequence is not a flaky test, it is a WRONG VERDICT: the
tracker reads the file back after its child exits, so tracker A can
read tracker B's verdicts, or a half-written file, and then report a
gap CLOSED on evidence that was never measured for it.  A gap closed
on another window's evidence is not closed.

THE FIX
-------
The results path is now per-PID (`.gap_tracker_suite_results.<pid>.json`)
and the file is unlinked when it is read, so a stale file from an
earlier run can never be read as this run's evidence.

HOW THIS TEST IS BUILT
----------------------
It does NOT read the tracker's source text and look for a string.  It
calls the tracker's OWN `suite_verdicts` -- the same instrument the
tracker uses -- and checks the property the caller depends on:

  * two trackers running at the same time must use DIFFERENT paths, so
    neither can read the other's evidence.

The teeth are demonstrated: the same property is measured against a
REVERTED copy of the tracker (one that puts the path back to the fixed
name), and that copy MUST be shown to violate it.  A control that
cannot fail is not a control.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, skipped, work

TRACKER = work("gap_tracker.py")
RESULTS_DIR = work("")


def register(item):
    item("v13.gap.tracker.evidence.file.is.not.shared",
         "v13.8 self-improvement",
         "two trackers running at the same time must not read each "
         "other's evidence: the child suite's results path is per-PID "
         "and is unlinked when it is read",
         tracker_evidence_file_is_not_shared)
    item("v13.gap.tracker.evidence.file.has.teeth",
         "v13.8 self-improvement",
         "the per-PID evidence path is a real property: a tracker with "
         "the path reverted to the fixed name MUST be shown to collide",
         tracker_evidence_file_has_teeth)


# ---------------------------------------------------------------- helpers

def _load_tracker(tmp, source=None):
    """Import the tracker as a module, optionally from MUTATED source.

    MEASURED (2026-12-11): the mutation is applied to a COPY, in a
    temp directory, and loaded from there.  The LIVE tracker file is
    never modified -- the shared working tree is read by other windows
    and by a running suite, and a probe that mutates a live file
    corrupts their runs.
    """
    path = os.path.join(tmp, "mutant-%d.py" % os.getpid())
    with open(path, "w") as fh:
        fh.write(source if source is not None
                 else open(TRACKER, encoding="utf-8").read())
    name = "gap_tracker_mutant_%d" % os.getpid()
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _results_path_of(mod, pid):
    """The path the tracker WOULD use for its child suite's results.

    MEASURED (2026-12-11): the path is computed the way the tracker
    computes it, by calling the tracker's own code, not by reading the
    source.  The tracker has no public accessor for it, so the test
    instruments the module's `subprocess.run` to capture the
    `--results-json` argument the tracker actually passes.

    That is the point: the check measures the ARGUMENT THE TRACKER
    PASSES, not a string in the file.  A tracker that computed the
    path differently but still passed a per-PID path would pass; a
    tracker that passed the fixed path would fail, however it spelled
    it.
    """
    captured = {}

    class _FakeCompleted(object):
        returncode = 0
        stdout = ""
        stderr = ""

    def _fake_run(cmd, **kw):
        if "--results-json" in cmd:
            captured["path"] = cmd[cmd.index("--results-json") + 1]
        # write a plausible results file at that path, so the tracker
        # can read it back and finish
        try:
            with open(captured.get("path", "/dev/null"), "w") as fh:
                json.dump({"results": []}, fh)
        except OSError:
            pass
        return _FakeCompleted()

    real_run = mod.subprocess.run
    mod.subprocess.run = _fake_run
    # The tracker refuses to run its child suite when it sees
    # HEX_GAP_TRACKER_IN_SUITE -- and the suite sets that flag for
    # every item it runs, including this one.  So the flag must be
    # cleared for the call, or the tracker returns early and never
    # passes --results-json to anything.
    #
    # MEASURED (2026-12-11): the first version of this test did not
    # clear it, and the instrument measured an EMPTY path -- which the
    # test then reported as "the tracker passed no --results-json".
    # The instrument was broken, not the tracker.
    saved = os.environ.pop("HEX_GAP_TRACKER_IN_SUITE", None)
    try:
        try:
            mod.suite_verdicts(timeout=5, only=set(["x"]))
        except Exception as e:
            return "ERROR: %s" % e
    finally:
        if saved is not None:
            os.environ["HEX_GAP_TRACKER_IN_SUITE"] = saved
        mod.subprocess.run = real_run
    return captured.get("path", "")


# ---------------------------------------------------------------- the tests

def tracker_evidence_file_is_not_shared():
    """Two trackers must not share one evidence file."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="gap-evidence-")
    try:
        mod = _load_tracker(tmp)

        # ---- the instrument: ask the tracker where it puts the file ---
        mine = _results_path_of(mod, os.getpid())
        lines.append("this tracker's results path: %s" % mine)
        if not mine:
            lines.append("VIOLATION: the tracker passed no "
                         "--results-json to its child suite at all, so "
                         "its verdicts cannot be read back")
            return False, "\n".join(lines)

        # ---- the property: a DIFFERENT tracker must use a DIFFERENT
        # path.  Two trackers are distinguished by their PID, so the
        # check spawns a second tracker process and asks IT.
        other_pid = _pid_of_a_second_tracker(tmp)
        lines.append("the second tracker's pid: %s" % other_pid)
        theirs = _results_path_of_second_process(tmp, other_pid)
        lines.append("the second tracker's results path: %s" % theirs)
        if not theirs:
            lines.append("VIOLATION: the second tracker passed no "
                         "--results-json either")
            return False, "\n".join(lines)

        if theirs == mine:
            lines.append("VIOLATION: two trackers running at the same "
                         "time use the SAME results path (%s) -- one can "
                         "read the other's evidence, and a gap closed "
                         "on another window's verdict is not closed"
                         % mine)
            return False, "\n".join(lines)

        lines.append("OK: the two trackers use different paths")

        # ---- and the file must be GONE once it has been read, so a
        # stale file can never be read as this run's evidence.
        #
        # MEASURED (2026-12-11): two bugs in the first version of this
        # check.  (1) The recursion flag was still set, so the tracker
        # returned early and never touched the file -- the check then
        # blamed the tracker for a file IT had never been allowed to
        # read.  (2) The restore line was
        #     mod.subprocess.run = __import__("subprocess").run
        # but `mod.subprocess` IS the global `subprocess` module, so
        # that line read back the LAMBDA it had just installed and
        # left `subprocess.run` broken for the REST OF THE SUITE.  The
        # real function is captured BEFORE the overwrite and put back
        # from that binding.
        stale = os.path.join(BASE, "work",
                              ".gap_tracker_suite_results.%d.json"
                              % os.getpid())
        with open(stale, "w") as fh:
            json.dump({"results": []}, fh)
        real_run = mod.subprocess.run
        mod.subprocess.run = lambda cmd, **kw: None  # no file written
        saved = os.environ.pop("HEX_GAP_TRACKER_IN_SUITE", None)
        try:
            mod.suite_verdicts(timeout=5, only=set(["x"]))
        except Exception:
            pass
        finally:
            mod.subprocess.run = real_run
            if saved is not None:
                os.environ["HEX_GAP_TRACKER_IN_SUITE"] = saved
        if os.path.exists(stale):
            os.unlink(stale)
            lines.append("FAIL: the stale results file was left on disk")
            return False, "\n".join(lines)
        lines.append("OK: the results file is removed when it is read")

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _pid_of_a_second_tracker(tmp):
    """A PID that is not this process's -- a real second process."""
    out = subprocess.run([sys.executable, "-c",
                          "import os; print(os.getpid())"],
                         capture_output=True, text=True)
    return out.stdout.strip()


def _results_path_of_second_process(tmp, pid):
    """Run the tracker in a child process and ask it for its path."""
    helper = os.path.join(tmp, "ask.py")
    with open(helper, "w") as fh:
        fh.write(
            "import importlib.util, json, os, sys\n"
            "spec = importlib.util.spec_from_file_location("
            "'gt', %r)\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "captured = {}\n"
            "class _C(object):\n"
            "    returncode = 0\n"
            "    stdout = ''\n"
            "    stderr = ''\n"
            "def _fake(cmd, **kw):\n"
            "    if '--results-json' in cmd:\n"
            "        captured['p'] = cmd[cmd.index('--results-json')+1]\n"
            "    return _C()\n"
            "mod.subprocess.run = _fake\n"
            "import os\n"
            "os.environ.pop('HEX_GAP_TRACKER_IN_SUITE', None)\n"
            "try:\n"
            "    mod.suite_verdicts(timeout=5, only=set(['x']))\n"
            "except Exception:\n"
            "    pass\n"
            "sys.stdout.write(captured.get('p',''))\n" % TRACKER)
    env = dict(os.environ)
    env.pop("HEX_GAP_TRACKER_IN_SUITE", None)
    out = subprocess.run([sys.executable, helper], capture_output=True,
                         text=True, cwd=BASE, env=env)
    return out.stdout.strip()


def tracker_evidence_file_has_teeth():
    """The per-PID path must be a property that can be LOST."""
    lines = []
    tmp = tempfile.mkdtemp(prefix="gap-evidence-teeth-")
    try:
        source = open(TRACKER, encoding="utf-8").read()

        # ---- the REVERT: put the fixed name back ------------------
        broken = source.replace(
            '"work",\n                       ".gap_tracker_suite_results.%d.json"'
            ' % os.getpid()',
            '"work", ".gap_tracker_suite_results.json"')
        if broken == source:
            lines.append("VIOLATION: the revert did not apply -- the "
                         "tracker no longer has the per-PID path this "
                         "test is written against")
            return False, "\n".join(lines)

        mod = _load_tracker(tmp, source=broken)
        path = _results_path_of(mod, os.getpid())
        lines.append("the reverted tracker's results path: %s" % path)

        # The reverted tracker MUST collide -- that is the tooth.
        if "gap_tracker_suite_results.json" not in path:
            lines.append("FAIL: teeth -- the reverted tracker did NOT "
                         "collide (path %r), so the control cannot fail "
                         "and proves nothing" % path)
            return False, "\n".join(lines)
        lines.append("teeth: the reverted tracker puts its evidence back "
                     "in the SHARED file, so two trackers collide")

        # ---- and the live tracker must NOT collide ------------------
        live = _load_tracker(tmp)
        live_path = _results_path_of(live, os.getpid())
        lines.append("the live tracker's results path: %s" % live_path)
        if live_path == path:
            lines.append("FAIL: the live tracker collides exactly like "
                         "the reverted one -- the fix is not in place")
            return False, "\n".join(lines)

        return True, "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
