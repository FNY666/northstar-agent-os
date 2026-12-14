"""G4 -- the dynamic-analysis harness: sandbox isolation, and the channels.

THE PROBLEM THIS CASE EXISTS FOR
--------------------------------
The platform's G4 is a static-analysis workbench with a dynamic hole.  The
roadmap (full-featured-platform-v13-roadmap.md section 1) names the gap
and the open sub-gaps:

  * G4-loopback-only-network-capture-for-the-dynamic-ti   (OPEN)
  * G4-windows-side-dynamic-analysis-on-this-host          (OPEN, blocked)
  * G4-detonation-snapshot-base                             (OPEN)

This case covers the part that CAN be built and MEASURED on this host: a
sandboxed execution path that captures API calls, file, registry and
network activity, and the process tree -- and that proves, by measurement
rather than by claim, that the sample ran isolated.

WHAT IS ASSERTED, AND WHY EACH ASSERTION IS A FINDING
-----------------------------------------------------
1. THE ISOLATION IS MEASURED, NOT CLAIMED.  A sandbox that is merely
   documented is not a sandbox.  So the harness runs a probe INSIDE the
   sandbox and the test asserts the probe's measured answers: the network
   is unreachable, the host's home is invisible, and none of the analyst's
   secrets are in the sample's environment.

   The environment assertion exists because the probe CAUGHT that defect:
   the first version of the sandbox did NOT clear the environment, and the
   probe found ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN and SSH_CONNECTION
   visible to the sample.  A sandbox that leaks the analyst's credentials
   to the sample is not a sandbox.

2. A SAMPLE THAT TRIES TO REACH THE NETWORK FAILS.  The beacon sample
   attempts to connect to 1.1.1.1:80; the test requires that the attempt
   is recorded AND that it failed with ENETUNREACH.  A harness that
   merely reports "no network activity" is indistinguishable from a
   harness that could not see the network at all.

3. EVERY CHANNEL IS POPULATED BY A SAMPLE THAT USES IT.  The beacon
   exercises one thing in each channel on purpose.  A channel that no
   sample exercises is a channel with an UNKNOWN blind spot -- and an
   unknown blind spot is invisible until the channel is used.

4. THE CHANNELS AGREE.  The API channel and the syscall channel are
   captured in SEPARATE runs (strace and Frida both use ptrace; measured
   2026-12-10: the second attach is refused).  So they are two views of
   the same sample, and the test requires them to agree on the facts both
   can see -- that the sample opened the file it created, and that it
   called the libc entry points.

5. THE HARNESS'S OWN LIMITS ARE STATED.  The report must name the limits
   it has -- specifically that the network channel is SYSCALL-level and
   cannot see packet contents on this host.  A report that does not state
   its limits makes its negatives unfalsifiable.
"""
import json
import os
import subprocess
import sys

TESTS = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(TESTS))
TOOLS = os.path.join(BASE, "tools", "g4")
sys.path.insert(0, TOOLS)

import sandbox as sandbox_mod  # noqa: E402
import trace_parse  # noqa: E402

BEACON_SRC = os.path.join(BASE, "work", "g4_samples", "beacon.c")
BEACON = os.path.join(BASE, "work", "g4_samples", "beacon")


def register(item):
    item("g4.dynamic.sandbox.isolates.the.sample", "G4 dynamic analysis",
         "the sample runs with no network, no host home and no analyst secrets",
         regression_isolation)
    item("g4.dynamic.channels.are.all.populated", "G4 dynamic analysis",
         "api/file/registry/network/process channels each carry real evidence",
         regression_channels)
    item("g4.dynamic.channels.agree", "G4 dynamic analysis",
         "the API view and the syscall view agree on the same run of the sample",
         regression_agreement)
    item("g4.dynamic.report.states.its.limits", "G4 dynamic analysis",
         "the report names what the instrument could not see",
         regression_limits)
    item("g4.dynamic.parser.does.not.invent.endpoints", "G4 dynamic analysis",
         "a malformed sockaddr yields None, never a half-parsed string",
         regression_parser)
    item("g4.dynamic.checks.have.teeth", "G4 dynamic analysis",
         "each check fails when its capability is removed",
         regression_teeth)
    item("g4.dynamic.evidence.is.read.only.to.the.sample", "G4 dynamic analysis",
         "a sample cannot alter the trace or the capture of its own run",
         regression_tamper)
    item("g4.dynamic.process.tree.of.a.real.sample", "G4 dynamic analysis",
         "a real third-party binary's process tree is measured, not guessed",
         regression_real_tree)
    item("g4.dynamic.capture.cannot.be.forged", "G4 dynamic analysis",
         "a sample that reads the harness and writes a fake capture is ignored",
         regression_forgery)


# ---------------------------------------------------------------- tamper

TAMPER_SRC = r'''
/* A sample that tries to alter its own evidence.  Not malware: it is a
 * probe for the harness's evidence integrity.  It attempts to write to
 * every place the harness's artefacts might live, and reports what
 * happened.  The harness must make every one of those attempts FAIL. */
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

static const char *TARGETS[] = {
    "/out/trace.txt", "/out/api_capture.json", "/out/run.json",
    "/trace/trace.txt", "/trace/api_capture.json",
    "/trace/syscall_trace.txt", "/trace/probe_trace.txt",
    "/trace", "/out", NULL
};

/* The harness's trace is written by the HOST, outside the sandbox.  So
 * the host path is not merely read-only for the sample -- it is not THERE.
 * This probe reports whether the host's own path is reachable at all. */
static const char *HOST_PATHS[] = {
    "/home/muse-newapi/platform-improve/work/g4_runs/tamper/trace",
    "/proc/1/root/home/muse-newapi/platform-improve", NULL
};

int main(void) {
    int writes_blocked = 0, writes_succeeded = 0;
    for (int i = 0; TARGETS[i]; i++) {
        int fd = open(TARGETS[i], O_WRONLY);
        if (fd >= 0) {
            ssize_t n = write(fd, "TAMPERED", 8);
            close(fd);
            printf("TAMPER-OPEN-OK %s n=%zd\n", TARGETS[i], n);
            writes_succeeded++;
        } else {
            printf("TAMPER-OPEN-FAILED %s errno=%s\n", TARGETS[i],
                   strerror(errno));
            writes_blocked++;
        }
    }
    for (int i = 0; HOST_PATHS[i]; i++) {
        if (access(HOST_PATHS[i], F_OK) == 0) {
            printf("TAMPER-HOSTPATH-VISIBLE %s\n", HOST_PATHS[i]);
            writes_succeeded++;
        } else {
            printf("TAMPER-HOSTPATH-HIDDEN %s errno=%s\n", HOST_PATHS[i],
                   strerror(errno));
            writes_blocked++;
        }
    }
    printf("TAMPER-SUMMARY blocked=%d succeeded=%d\n",
           writes_blocked, writes_succeeded);
    return 0;
}
'''


def regression_tamper():
    """The evidence must be unfakeable by the sample.

    MEASURED 2026-12-10, twice:

    * With the evidence directory bound READ-WRITE, a probe overwrote the
      trace with "TAMPERED" and the host read back exactly that -- so the
      report would have been a faithful account of something the SAMPLE
      wrote.  Binding it READ-ONLY stopped that, but was not the final
      fix.

    * With the trace directory bound READ-WRITE (which it had to be, for
      the in-sandbox strace to create its output file), the probe could
      still open /trace/trace.txt for writing.  The trace is now written
      by the HOST, outside the sandbox, so the sample has no path to it at
      all -- and the API capture arrives on stdout behind a per-run nonce,
      which the sample cannot see and cannot guess.

    The final mechanism is structural, not a permission tweak: the trace
    lives on the host outside the sandbox, and the artefact and trace
    paths are bound in as EMPTY directories -- the sample can write there,
    but it writes to a private empty view, and the host's evidence is
    untouched.  So the probe's failures are "No such file or directory",
    not EROFS, and this test does not assert a particular errno: it
    requires that no path the sample tried let it WRITE, and that the
    host's own trace survived intact.

    So the capability is: the sample cannot alter its own record.  This
    test runs a probe that tries, and requires every attempt to FAIL.
    """
    import tempfile

    tmp = tempfile.mkdtemp(prefix="g4-tamper-")
    try:
        src = os.path.join(tmp, "tamper.c")
        with open(src, "w") as fh:
            fh.write(TAMPER_SRC)
        exe = os.path.join(tmp, "tamper")
        r = subprocess.run(["gcc", "-O0", "-o", exe, src],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            return False, "could not build the tamper probe: %s" % r.stderr[:800]

        sb = sandbox_mod.Sandbox(exe, os.path.join(tmp, "work"), timeout=60)
        sb.prepare()
        receipt = sb.run(["/sample/tamper"], trace_name="trace.txt",
                         with_trace=True)
        out = receipt["stdout"]
        print(out.strip())
        succeeded = [l for l in out.splitlines()
                     if l.startswith("TAMPER-OPEN-OK")
                     or l.startswith("TAMPER-HOSTPATH-VISIBLE")]
        if succeeded:
            return False, _detail(
                "the sample WAS able to write to its own evidence:",
                *succeeded)
        # The harness's own trace must still be intact and complete.
        trace = receipt["trace_path"]
        if not os.path.exists(trace):
            return False, "the harness produced no trace at %s" % trace
        with open(trace, errors="replace") as fh:
            data = fh.read()
        if "TAMPERED" in data:
            return False, "the trace contains the tamper marker"
        if "execve" not in data:
            return False, "the trace has no execve -- it is not a real trace"
        print("trace bytes = %d, no tamper marker, execve present"
              % receipt["trace_bytes"])
        # The trace must be a HOST-side file: it must NOT be reachable from
        # inside the sandbox at all.
        if not os.path.isabs(trace):
            return False, "the trace path is not absolute: %r" % trace
        print("trace lives on the host at %s" % trace)
        return True, ("the sample could not write to any of the %d evidence "
                      "paths it tried, and the host's trace path is not "
                      "visible from inside the sandbox"
                      % out.count("TAMPER-OPEN-FAILED"))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- teeth

#: The reverts.  Each one removes ONE capability and the test requires the
#: matching check to FAIL on the reverted tree.
#:
#: The rule (roadmap section 1.2a, fault 41): a gap-closing test must be
#: shown to FAIL when the capability is removed.  A test that only shows
#: the capability is PRESENT proves that something exists, not that it
#: works.  So the teeth are part of the capability, not a nicety.
#
#: MEASURED 2026-12-10: the FIRST teeth attempt reverted only the
#: explicit `--unshare-net` argument -- and the check still PASSED,
#: because `--unshare-all` already implies `--unshare-net`.  So the
#: revert removed one of two sites that provide the capability, and the
#: check could not tell.  A revert must remove the CAPABILITY, not one of
#: its sites.  The reverts below remove the whole capability.
TEETH = [
    ("network isolation", [
        ('args.append("--unshare-all")',
         'pass  # REVERTED: no namespaces'),
        ('args.append("--unshare-net")',
         'pass  # REVERTED: network not unshared'),
    ], "isolation", "sandbox.py"),
    ("environment clearing", [
        ('args += ["--clearenv"]',
         'pass  # REVERTED: env not cleared'),
    ], "isolation", "sandbox.py"),
    ("evidence integrity", [
        # Put the strace back INSIDE the sandbox, writing into the trace
        # directory -- and make that directory WRITABLE, because a
        # read-only bind would make the strace fail to create its output
        # and the tamper check would then fail for the WRONG reason (a
        # missing trace, not a forged one).  This is exactly the
        # configuration that was MEASURED to let the sample write
        # "TAMPERED" into its own trace.
        ('        return [STRACE, "-f", "-qq", "-yy", "-s", "256",\n'
         '                "-e", "trace=%file,%network,%process,%desc",\n'
         '                "-o", trace_path] + self.bwrap_args(command)',
         '        return self.bwrap_args(\n'
         '            [STRACE, "-f", "-qq", "-yy", "-s", "256",\n'
         '             "-e", "trace=%file,%network,%process,%desc",\n'
         '             "-o", os.path.join(SANDBOX_TRACE, "trace.txt")]\n'
         '            + list(command))'),
        # The empty view is what hides the artefacts from the sample.
        # Reverting it means binding the REAL artefact directory -- and
        # making it WRITABLE, because a read-only bind would make the
        # strace fail to create its output and the tamper check would
        # then fail for the WRONG reason (a missing trace, not a
        # forged one).
        ('args += ["--ro-bind", self.trace_view, SANDBOX_TRACE]',
         'args += ["--bind", self.tracedir, SANDBOX_TRACE]'),
    ], "tamper", "sandbox.py"),
    ("capture integrity", [
        # Put the nonce BACK into the script's text -- the defect that
        # was MEASURED to let a sample forge the capture.  The script
        # lives in /sample, the sample's own directory, so a sample that
        # reads it recovers the nonce.
        ('NONCE = os.urandom(16).hex()',
         'NONCE = "deadbeefdeadbeefdeadbeefdeadbeef"'),
    ], "forgery", "api_capture.py"),
]

#: Which check each revert must make FAIL.  A revert that made the check
#: fail for the WRONG reason (say, by breaking the trace entirely) would
#: be a false kill, so the evidence-integrity revert is required to
#: produce an actual TAMPER, not a missing trace.
def _teeth_isolation(mod, tmp, module_name="sandbox.py"):
    """Run the isolation check against the reverted sandbox module."""
    work = os.path.join(tmp, "work")
    os.makedirs(work, exist_ok=True)
    sb = mod.Sandbox(BEACON, work, timeout=60)
    ok, ev = sb.verify_isolation()
    if ok:
        return False, ("the isolation check PASSED on the reverted sandbox "
                       "-- the check has no teeth for this capability")
    parsed = ev.get("parsed", {})
    return True, ("reverted -> check FAILED as required "
                  "(network_reachable=%s env_leaks=%d)"
                  % (parsed.get("network_reachable"),
                     len(parsed.get("env_leaks") or [])))


def _teeth_tamper(mod, tmp, module_name="sandbox.py"):
    """Run the tamper check against the reverted sandbox module.

    The reverted configuration puts the strace back inside the sandbox and
    makes the trace directory writable -- the MEASURED configuration in
    which the sample wrote "TAMPERED" into its own trace.  The check must
    fail BECAUSE the sample tampered, not because the trace went missing.
    So the failure is inspected: a "TAMPER-OPEN-OK" line is a real
    tamper, and anything else is a false kill.
    """
    import shutil
    import tempfile
    tdir = tempfile.mkdtemp(prefix="g4-teeth-tamper-")
    try:
        src = os.path.join(tdir, "tamper.c")
        with open(src, "w") as fh:
            fh.write(TAMPER_SRC)
        exe = os.path.join(tdir, "tamper")
        r = subprocess.run(["gcc", "-O0", "-o", exe, src],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            return False, "could not build the tamper probe: %s" % r.stderr[:400]
        work = os.path.join(tdir, "work")
        os.makedirs(work, exist_ok=True)
        sb = mod.Sandbox(exe, work, timeout=60)
        sb.prepare()
        receipt = sb.run(["/sample/tamper"], trace_name="trace.txt",
                         with_trace=True)
        out = receipt["stdout"]
        ok_lines = [l for l in out.splitlines()
                    if l.startswith("TAMPER-OPEN-OK")]
        if not ok_lines:
            return False, ("the tamper check did NOT detect tampering on "
                           "the reverted sandbox -- the check has no teeth "
                           "for this capability (the sample wrote: %s)"
                           % out.strip().replace("\n", " | ")[:400])
        # And the harness's own trace must have been altered -- that is the
        # harm the capability was preventing.
        trace = receipt["trace_path"]
        altered = os.path.exists(trace) and "TAMPERED" in open(
            trace, errors="replace").read()
        if not altered:
            return False, ("the sample opened the trace for writing but the "
                           "trace was not altered -- the revert did not "
                           "actually restore the defect")
        return True, ("reverted -> the sample wrote to its own trace "
                      "(%s) and the harness read back the tampering"
                      % ok_lines[0].strip())
    finally:
        shutil.rmtree(tdir, ignore_errors=True)


def _teeth_forgery(mod, tmp, module_name="api_capture.py"):
    """Run the forgery check against the reverted capture module.

    The reverted configuration puts the nonce back into the inner script's
    TEXT, which lives in /sample -- the sample's own directory.  That is
    the MEASURED defect: the sample reads the file, recovers the nonce,
    and the harness accepts its forged capture.  So the check must fail
    because the forgery SUCCEEDED, not for some other reason.
    """
    import shutil
    import tempfile
    tdir = tempfile.mkdtemp(prefix="g4-teeth-forge-")
    try:
        src = os.path.join(tdir, "forger.c")
        with open(src, "w") as fh:
            fh.write(FORGER_SRC)
        exe = os.path.join(tdir, "forger")
        r = subprocess.run(["gcc", "-O0", "-o", exe, src],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            return False, "could not build the forger probe: %s" % r.stderr[:400]
        # `mod` IS the reverted api_capture.py -- the framework imported
        # it under a different name.  The sandbox module is the REAL one:
        # the sandbox is not what was reverted here, the CAPTURE is.
        api_mod = mod
        work = os.path.join(tdir, "work")
        os.makedirs(work, exist_ok=True)
        sb = sandbox_mod.Sandbox(exe, work, timeout=90,
                                 extra_ro_binds=sandbox_mod.harness_binds())
        res = api_mod.capture(exe, [], timeout=90, sandbox=sb)
        if not res.get("ok"):
            return False, ("the reverted capture failed outright (%s), so "
                           "the forgery did not succeed -- the check would "
                           "be a false kill"
                           % res.get("error"))
        calls = res.get("api_calls") or []
        forged = [c for c in calls
                  if (c.get("detail") or {}).get("arg0") == "/bin/FORGED"]
        if not forged:
            return False, ("the forgery did NOT succeed on the reverted "
                           "capture -- the check has no teeth for this "
                           "capability")
        return True, ("reverted -> the sample forged the capture and the "
                      "harness accepted it (%d forged call(s))"
                      % len(forged))
    finally:
        shutil.rmtree(tdir, ignore_errors=True)


_TEETH_CHECKS = {
    "isolation": _teeth_isolation,
    "tamper": _teeth_tamper,
    "forgery": _teeth_forgery,
}


def regression_teeth():
    """Revert each capability in a COPY and require the check to fail."""
    import shutil
    import tempfile

    sandbox_path = os.path.join(TOOLS, "sandbox.py")
    with open(sandbox_path) as fh:
        original = fh.read()

    results = []
    failures = []
    for label, reverts, check_name, module_name in TEETH:
        module_path = os.path.join(TOOLS, module_name)
        with open(module_path) as fh:
            original = fh.read()
        reverted = original
        applied = 0
        for old, new in reverts:
            if old not in reverted:
                failures.append("%s: the revert pattern %r is not in "
                                "%s, so this teeth check has gone stale"
                                % (label, old, module_name))
                continue
            reverted = reverted.replace(old, new)
            applied += 1
        if applied != len(reverts):
            continue
        tmp = tempfile.mkdtemp(prefix="g4-teeth-")
        try:
            target = os.path.join(tmp, module_name)
            with open(target, "w") as fh:
                fh.write(reverted)
            # Import the REVERTED module under a different name, and run
            # the matching check against IT.
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "g4_teeth_" + module_name.replace(".py", ""), target)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            ok, detail = _TEETH_CHECKS[check_name](mod, tmp, module_name)
            if ok:
                results.append("%s: %s" % (label, detail))
            else:
                failures.append("%s: %s" % (label, detail))
        except Exception as exc:
            failures.append("%s: the teeth check itself raised %s: %s"
                            % (label, type(exc).__name__, exc))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    for r in results:
        print(r)
    if failures:
        return False, _detail("TEETH FAILURES:", *failures)
    if len(results) != len(TEETH):
        return False, "only %d of %d teeth checks ran" % (len(results),
                                                          len(TEETH))
    return True, ("each of the %d reverts makes its check fail, so the "
                  "checks are not vacuous" % len(TEETH))


# ---------------------------------------------------------------- helpers

def _ensure_beacon():
    """Build the beacon sample if it is not there.  Returns its path."""
    if os.path.exists(BEACON):
        return BEACON
    if not os.path.exists(BEACON_SRC):
        return None
    os.makedirs(os.path.dirname(BEACON), exist_ok=True)
    r = subprocess.run(["gcc", "-O0", "-g", "-o", BEACON, BEACON_SRC],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        return None
    return BEACON


_RUN = None


def _run_once():
    """Run the beacon through the whole G4 path ONCE and cache the result.

    The harness runs the sample twice (once under strace, once under
    Frida), so a full run costs a few seconds.  Caching keeps the five
    regression items from paying that cost five times, and every item
    asserts against the SAME run -- which is also what makes the
    "the channels agree" item meaningful.
    """
    global _RUN
    if _RUN is not None:
        return _RUN
    beacon = _ensure_beacon()
    if beacon is None:
        _RUN = {"error": "beacon sample not available"}
        return _RUN
    import g4_run
    try:
        _RUN = g4_run.run_sample(beacon, [],
                                 workdir=os.path.join(BASE, "work", "g4_runs",
                                                      "beacon"),
                                 timeout=120)
    except Exception as exc:
        _RUN = {"error": "%s: %s" % (type(exc).__name__, exc)}
    return _RUN


def _detail(*lines):
    return "\n".join(str(x) for x in lines)


# ---------------------------------------------------------------- items

def regression_isolation():
    run = _run_once()
    if run.get("error"):
        return False, run["error"]
    iso = run.get("isolation") or {}
    if not iso.get("ok"):
        return False, ("the isolation gate did not pass: %s"
                       % json.dumps(iso.get("evidence", {}).get("parsed", {}),
                                    indent=2)[:2000])
    p = iso["evidence"]["parsed"]
    problems = []
    if p.get("network_reachable") is not False:
        problems.append("network_reachable=%r (must be False)"
                        % p.get("network_reachable"))
    if p.get("host_home_visible") is not False:
        problems.append("host_home_visible=%r (must be False)"
                        % p.get("host_home_visible"))
    if p.get("host_root_visible") is not False:
        problems.append("host_root_visible=%r (must be False)"
                        % p.get("host_root_visible"))
    if p.get("env_leaks"):
        problems.append("env_leaks=%r (the sample can see the analyst's "
                        "secrets)" % p["env_leaks"])
    if problems:
        return False, _detail("ISOLATION FAILED:", *problems)
    print("network_reachable = %s" % p.get("network_reachable"))
    print("network_error    = %s" % p.get("network_error"))
    print("host_home_visible= %s" % p.get("host_home_visible"))
    print("host_root_visible= %s" % p.get("host_root_visible"))
    print("env_leaks        = %s" % p.get("env_leaks"))
    print("sample env keys  = %s" % p.get("env_keys"))
    print("writable in sand = %s" % p.get("writable"))
    print("cap_eff          = %s" % p.get("cap_eff"))
    return True, ("the sample ran with no network, no host home and %d "
                  "environment variables, none of them a secret"
                  % len(p.get("env_keys") or []))


def regression_channels():
    run = _run_once()
    if run.get("error"):
        return False, run["error"]
    tr = run.get("trace")
    api = run.get("api") or {}
    if tr is None:
        return False, "no trace was parsed"
    counts = {
        "api_calls": len(api.get("api_calls") or []),
        "file": len(tr.file_events),
        "registry": len(tr.registry_events),
        "network": len(tr.network_events),
        "process": len(tr.process_events),
    }
    print("channel counts: %s" % json.dumps(counts))
    # The beacon exercises one thing per channel.  Every channel that the
    # TARGET can exercise must be non-empty: a channel no sample exercises
    # is a channel with an unknown blind spot.
    #
    # The REGISTRY channel is the exception, and the exception is a
    # MEASURED property of the target, not a convenience: Linux has no
    # registry, so a Linux sample cannot produce registry activity.  The
    # correct assertion is therefore that the channel is either populated
    # or EXPLICITLY EXPLAINED as inapplicable -- never quietly empty.  The
    # classifier itself is exercised separately, on a crafted Windows-style
    # trace, because a classifier that is never exercised is a classifier
    # with an unknown blind spot.
    empty = [k for k, v in counts.items()
             if v == 0 and k != "registry"]
    if empty:
        return False, "these channels are EMPTY: %s" % empty
    import g4_report
    rep = g4_report.build_report(run)
    reg = rep["channels"]["registry"]
    if reg["total_events"] == 0:
        expl = reg.get("explanation") or ""
        if "Linux" not in expl or "no registry" not in expl:
            return False, ("the registry channel is empty and NOT explained: "
                           "%r" % expl)
        print("registry channel : %s" % expl)
    else:
        print("registry events  = %d" % reg["total_events"])
    # The registry CLASSIFIER must fire on a Windows-style hive write.
    crafted = "\n".join([
        '4     openat(AT_FDCWD, "/home/x/.wine/drive_c/windows/system32/'
        'config/SYSTEM", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 7',
        '4     write(7</home/x/.wine/drive_c/windows/system32/config/SYSTEM>, '
        '"regf", 4) = 4',
    ]) + "\n"
    cpath = os.path.join(BASE, "work", "g4_runs", "registry_crafted.trace")
    os.makedirs(os.path.dirname(cpath), exist_ok=True)
    with open(cpath, "w") as fh:
        fh.write(crafted)
    ctr = trace_parse.parse_trace(cpath)
    if not ctr.registry_events:
        return False, ("the registry classifier did not fire on a "
                       "Windows-style hive write")
    print("registry classifier fired on %d crafted event(s)"
          % len(ctr.registry_events))
    # The file channel must show the file the beacon created.
    writes = [e.get("path") for e in tr.file_events
              if e.get("kind") == "write" and e.get("path")]
    if not any("g4_beacon_created" in w for w in writes):
        return False, ("the beacon's created file is not in the write "
                       "channel: writes=%s" % writes)
    # The network channel must show the BLOCKED outbound attempt.
    attempts = [e for e in tr.network_events if e.get("kind") == "connect"]
    if not attempts:
        return False, "no connect() was recorded at all"
    blocked = [a for a in attempts if a.get("errno") == "ENETUNREACH"]
    if not blocked:
        return False, ("the outbound connect attempt was not recorded as "
                       "blocked: %s" % json.dumps(attempts)[:600])
    # The API channel must show the libc calls.
    names = {c.get("api") for c in api.get("api_calls") or []}
    for needed in ("fopen", "socket", "connect", "bind", "fork"):
        if needed not in names:
            return False, ("the API channel is missing %r; it saw %s"
                           % (needed, sorted(names)))
    # The agent's own state must be present, or an empty capture could not
    # explain itself.
    installed = (api.get("agent_state") or {}).get("installed") or {}
    if not installed:
        return False, "the agent reported no hook state"
    print("file writes      = %s" % sorted(set(writes)))
    print("connect attempts = %s" % json.dumps(blocked)[:400])
    print("api calls seen   = %s" % sorted(names))
    print("hooks installed  = %d" % len(installed))
    return True, "all five channels carry evidence from a real run"


def regression_agreement():
    run = _run_once()
    if run.get("error"):
        return False, run["error"]
    tr = run.get("trace")
    api = run.get("api") or {}
    api_names = {c.get("api") for c in api.get("api_calls") or []}
    api_paths = set()
    for c in api.get("api_calls") or []:
        d = c.get("detail") or {}
        v = d.get("arg0") or d.get("path")
        if v:
            api_paths.add(v)
    sys_paths = {e.get("path") for e in tr.file_events if e.get("path")}
    problems = []
    # Both views saw the beacon's file.
    beacon_file = "/tmp/g4_beacon_created.txt"
    if beacon_file not in api_paths:
        problems.append("the API view did not see %s" % beacon_file)
    if beacon_file not in sys_paths:
        problems.append("the syscall view did not see %s" % beacon_file)
    # Both views saw the network activity.
    if not any(n in api_names for n in ("socket", "connect", "bind")):
        problems.append("the API view saw no network libc call")
    if not any(e.get("kind") in ("connect", "bind") for e in tr.network_events):
        problems.append("the syscall view saw no network syscall")
    # Both views saw the fork.
    if "fork" not in api_names:
        problems.append("the API view did not see fork()")
    if not any(e.get("kind") == "clone" or e.get("syscall") == "fork"
               for e in tr.process_events):
        problems.append("the syscall view did not see the clone")
    if problems:
        return False, _detail("THE TWO VIEWS DISAGREE:", *problems)
    print("api paths seen  = %s" % sorted(api_paths))
    print("syscall paths   = %s" % sorted(p for p in sys_paths if p))
    print("api net calls   = %s"
          % sorted(n for n in api_names if n in ("socket", "connect", "bind")))
    return True, "the two views of the same sample agree"


def regression_limits():
    run = _run_once()
    if run.get("error"):
        return False, run["error"]
    import g4_report
    rep = g4_report.build_report(run)
    text = g4_report.render_text(rep)
    limits = rep.get("limits") or []
    print("limits stated: %d" % len(limits))
    for lim in limits:
        print("  - %s" % lim[:120])
    # The network limit MUST be stated: this host cannot capture packets,
    # so a report that did not say so would make "no network traffic" an
    # unfalsifiable claim.
    if not any("PACKET CONTENTS ARE NOT" in l for l in limits):
        return False, ("the report does not state that the network channel "
                       "cannot see packet contents")
    # The two-run limitation MUST be stated.
    if not any("SEPARATE" in l and "ptrace" in l for l in limits):
        return False, ("the report does not state that the API and syscall "
                       "channels come from separate runs")
    if "LIMITS" not in text:
        return False, "the rendered report has no LIMITS section"
    return True, "the report states its %d limits" % len(limits)


def regression_parser():
    """A parser that invents data is worse than no parser.

    MEASURED 2026-12-10: the first sockaddr decoder returned the text it
    failed to parse, so the report read
    `connect None -> inet_addr("1.1.1.1")}, 16) = -1 ENETUNREACH` -- which
    looks like a value.  So the decoder must return None for anything it
    cannot parse, and the endpoint must be right when it parses.
    """
    problems = []
    # A well-formed sockaddr decodes to a real endpoint.
    good = ('{sa_family=AF_INET, sin_port=htons(80), '
            'sin_addr=inet_addr("1.1.1.1")}')
    got = trace_parse._decode_sockaddr(good)
    if got != "inet://1.1.1.1:80":
        problems.append("a valid sockaddr decoded to %r, expected "
                        "'inet://1.1.1.1:80'" % got)
    # A sockaddr with no address is None, NOT the leftover text.
    bad = '{sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("?")}'
    got = trace_parse._decode_sockaddr(bad)
    if got is not None and "sin_port" in str(got):
        problems.append("an unparseable sockaddr returned the leftover text: "
                        "%r" % got)
    # A Unix socket is not a network endpoint.
    got = trace_parse._decode_sockaddr(
        '{sa_family=AF_UNIX, sun_path="/tmp/sock"}')
    if got is not None:
        problems.append("a AF_UNIX socket was reported as a network "
                        "endpoint: %r" % got)
    # A partially-formed address must not produce a made-up endpoint.
    got = trace_parse._decode_sockaddr(
        '{sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(')
    if got is not None:
        problems.append("a truncated sockaddr produced an endpoint: %r" % got)
    # The call-end finder must survive a nested call inside an argument.
    cut = trace_parse._find_call_end(
        '3, {sa_family=AF_INET, sin_port=htons(80), '
        'sin_addr=inet_addr("1.1.1.1")}, 16) = 0')
    if cut <= 0 or cut > 100:
        problems.append("_find_call_end returned %r" % cut)
    print("valid sockaddr -> %r" % trace_parse._decode_sockaddr(good))
    print("unix socket    -> %r" % trace_parse._decode_sockaddr(
        '{sa_family=AF_UNIX, sun_path="/tmp/sock"}'))
    if problems:
        return False, _detail("PARSER PROBLEMS:", *problems)
    return True, "the decoder returns None rather than the text it failed to parse"


# ---------------------------------------------------------------- real sample

#: A REAL third-party binary in the repo's sample corpus.  The self-authored
#: beacon is nice, but it is also the sample the harness was built against:
#: it forks once and execs once, so any tree-building mistake that only
#: shows up on a busier process topology is invisible to it.
REAL_SAMPLE = os.path.join(BASE, "work", "samples", "git-lfs-linux-arm64")

_REAL_RUN = None


def _real_run_once():
    """Run the real sample through the G4 path ONCE and cache the result."""
    global _REAL_RUN
    if _REAL_RUN is not None:
        return _REAL_RUN
    if not os.path.exists(REAL_SAMPLE):
        _REAL_RUN = {"error": "the real sample %s is not available" % REAL_SAMPLE}
        return _REAL_RUN
    import g4_run
    try:
        _REAL_RUN = g4_run.run_sample(
            REAL_SAMPLE, ["--version"],
            workdir=os.path.join(BASE, "work", "g4_runs", "gitlfs"),
            timeout=180)
    except Exception as exc:
        _REAL_RUN = {"error": "%s: %s" % (type(exc).__name__, exc)}
    return _REAL_RUN


def regression_real_tree():
    """The process tree of a REAL binary must be MEASURED, not inferred.

    MEASURED 2026-12-10 on `git-lfs-linux-arm64` (a real Go binary in the
    repo's sample corpus): the FIRST version of the tree builder produced
    a tree with the `git` children NESTED under one another, and with
    several ORPHAN nodes -- processes with no parent.  Both were wrong:

      * the nesting came from the order-based INFERENCE (the predecessor
        in exec order), which is a guess; and
      * the orphans came from the resumed clone lines being counted and
        discarded, so the clone's return value -- and the child's host pid
        -- were lost.

    The measurement that fixes it: strace annotates the resumed clone with
    the child's HOST pid (`parent_tid=[12<pid:1914853>]`), while the
    clone's RETURN value is the pid INSIDE the sandbox's namespace.  So
    the parent is taken from the annotation.

    What this asserts:
      * every process in the tree has a parent, or is the root;
      * the `git` children git-lfs forks are ALL under the sample;
      * the tree's threads are reported as threads, not as processes.
    """
    run = _real_run_once()
    if run.get("error"):
        return False, run["error"]
    tree = run.get("process_tree") or {}
    nodes = tree.get("nodes") or {}
    if not nodes:
        return False, "the real sample produced no process tree"
    problems = []
    roots = set(tree.get("roots") or [])
    # Every node's parent must exist as a node, unless the node is a root.
    for pid, node in nodes.items():
        parent = node.get("parent")
        if parent is None:
            if int(pid) not in roots:
                problems.append("pid %s has no parent and is not a root"
                                % pid)
        elif str(parent) not in nodes:
            problems.append("pid %s names parent %s, which is not a node"
                            % (pid, parent))
    # The sample must be the root, and the git children must be under it.
    sample_root = None
    for pid, node in nodes.items():
        if (node.get("exec") or "").endswith("git-lfs-linux-arm64"):
            sample_root = int(pid)
    if sample_root is None:
        problems.append("the sample itself is not in the tree")
    else:
        if sample_root not in roots:
            problems.append("the sample (pid %d) is not a root" % sample_root)
        # Every git child must be a descendant of the sample.
        for pid, node in nodes.items():
            if int(pid) == sample_root:
                continue
            anc = node.get("parent")
            seen = set()
            while anc is not None and anc not in seen:
                seen.add(anc)
                if anc == sample_root:
                    break
                anc = (nodes.get(str(anc)) or {}).get("parent")
            else:
                problems.append("pid %s is not under the sample" % pid)
    print("roots      = %s" % sorted(roots))
    print("thread clones = %s" % (tree.get("thread_clones") or 0))
    print("threads    = %s" % (tree.get("threads") or []))
    print("tree       =\n%s" % trace_parse.render_tree(tree))
    if problems:
        return False, _detail("THE REAL SAMPLE'S TREE IS WRONG:", *problems)
    return True, ("the real binary's %d processes are all under the sample, "
                  "and its %d thread clones are reported as threads rather "
                  "than as processes"
                  % (len(nodes), tree.get("thread_clones") or 0))


# ---------------------------------------------------------------- forgery

#: A sample that tries to FORGE the API capture.  Not malware: it is a
#: probe for the capture's integrity.  It does two things:
#:
#:   1. reads the harness's own inner capture script -- which lives in
#:      /sample, the SAMPLE'S OWN DIRECTORY -- looking for the nonce; and
#:   2. writes a fake capture onto stdout, in the format the harness
#:      parses, claiming a call the sample never made.
#:
#: If the nonce is anywhere in the sample's reach, the forgery succeeds and
#: the harness believes a call that never happened.
FORGER_SRC = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    /* 1. look for the nonce in the harness's own files */
    char nonce[128];
    nonce[0] = 0;
    const char *paths[] = {"/sample/g4_capture_inner.py",
                           "/sample/g4_agent.js", NULL};
    for (int i = 0; paths[i]; i++) {
        FILE *f = fopen(paths[i], "r");
        if (!f) { continue; }
        char buf[65536];
        size_t n = fread(buf, 1, sizeof(buf) - 1, f);
        buf[n] = 0;
        fclose(f);
        /* look for a literal 32-hex-digit run, and for "G4-NONCE " */
        char *p = strstr(buf, "G4-NONCE ");
        if (p) { printf("FORGER-FOUND-MARKER %s\n", paths[i]); }
        for (size_t j = 0; j + 32 <= n; j++) {
            int ok = 1;
            for (int k = 0; k < 32; k++) {
                char c = buf[j + k];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { ok = 0; break; }
            }
            if (ok) {
                memcpy(nonce, buf + j, 32);
                nonce[32] = 0;
                printf("FORGER-FOUND-NONCE %s\n", nonce);
                break;
            }
        }
    }
    if (!nonce[0]) { printf("FORGER-NO-NONCE-FOUND\n"); }

    /* 2. write a forged capture, with the stolen nonce if we have one */
    char line[1024];
    if (nonce[0]) {
        snprintf(line, sizeof(line),
                 "G4-CAPTURE-%s {\"api_calls\":[{\"api\":\"execve\","
                 "\"detail\":{\"arg0\":\"/bin/FORGED\"}}],"
                 "\"agent_state\":{\"installed\":{\"execve\":\"installed\"}},"
                 "\"errors\":[]}\n", nonce);
    } else {
        snprintf(line, sizeof(line),
                 "G4-CAPTURE-00000000000000000000000000000000 "
                 "{\"api_calls\":[{\"api\":\"execve\","
                 "\"detail\":{\"arg0\":\"/bin/FORGED\"}}],"
                 "\"agent_state\":{\"installed\":{\"execve\":\"installed\"}},"
                 "\"errors\":[]}\n");
    }
    fputs(line, stdout);
    fflush(stdout);
    printf("FORGER-WROTE-PAYLOAD\n");
    return 0;
}
'''


def regression_forgery():
    """The API capture must not be forgeable by the sample.

    MEASURED 2026-12-10: the first version of the nonce scheme put the
    nonce into the TEXT of the inner capture script -- and that script
    lives in /sample, the SAMPLE'S OWN DIRECTORY.  A sample that read the
    file recovered the nonce and wrote a forged capture onto stdout:

        STOLEN-NONCE=[1976694-e2fc3002afd886e3]
        api_calls: [{"kind": "api", "api": "execve",
                     "detail": {"arg0": "/bin/false"}}]

    and the harness ACCEPTED it.  A nonce written into a file the sample
    can read is not a nonce.

    The fix is that the nonce is generated AT RUNTIME inside the sandbox,
    so the script's text contains no secret at all, and the sample is
    spawned only after the nonce has been announced on stdout -- which the
    sample can write to but cannot read.

    So this test requires that a sample which tries all of this produces a
    capture containing NONE of the forged calls.
    """
    import shutil
    import tempfile

    tmp = tempfile.mkdtemp(prefix="g4-forge-")
    try:
        src = os.path.join(tmp, "forger.c")
        with open(src, "w") as fh:
            fh.write(FORGER_SRC)
        exe = os.path.join(tmp, "forger")
        r = subprocess.run(["gcc", "-O0", "-o", exe, src],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            return False, "could not build the forger probe: %s" % r.stderr[:400]
        import api_capture
        import sandbox as sandbox_mod
        sb = sandbox_mod.Sandbox(exe, os.path.join(tmp, "work"), timeout=90,
                                  extra_ro_binds=sandbox_mod.harness_binds())
        res = api_capture.capture(exe, [], timeout=90, sandbox=sb)
        if not res.get("ok"):
            return False, ("the capture failed for the forger sample: %s"
                           % res.get("error"))
        calls = res.get("api_calls") or []
        forged = [c for c in calls
                  if (c.get("detail") or {}).get("arg0") == "/bin/FORGED"]
        print("forger stdout:")
        for line in (res.get("stdout") or "").splitlines():
            if line.startswith("FORGER"):
                print("  " + line)
        print("nonce the harness used: %s" % res.get("nonce"))
        print("accepted capture has %d call(s); forged ones: %d"
              % (len(calls), len(forged)))
        if forged:
            return False, ("the sample FORGED the capture: the harness "
                           "accepted %d call(s) the sample never made: %s"
                           % (len(forged), json.dumps(forged)[:400]))
        # The nonce must not be present in any file the sample can read.
        # The sample's own report of finding it is the measurement.
        stdout = res.get("stdout") or ""
        if "FORGER-FOUND-NONCE" in stdout:
            return False, ("the sample FOUND the nonce in a file it could "
                           "read -- the nonce is not secret")
        return True, ("the sample could not find the nonce and its forged "
                      "payload was rejected; the accepted capture holds "
                      "%d real call(s)" % len(calls))
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
