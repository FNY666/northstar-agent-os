#!/usr/bin/env python3
"""G4 run: the smallest working dynamic-analysis path, end to end.

    python3 tools/g4/g4_run.py <sample> -- <args...>

What it does, in order:

  1. MEASURES the isolation.  The sample's sandbox is built and then
     PROBED from inside: can it reach the network?  can it see the host's
     home?  did it inherit the analyst's secrets?  A run that cannot show
     the isolation is not a dynamic analysis run, so the isolation gate
     comes FIRST and it can stop the run.
  2. Runs the sample under strace inside the sandbox -> the syscall
     channels: file, registry, network, process tree.
  3. Runs the sample again under Frida inside the sandbox -> the API
     channel: which libc calls it made, with which arguments.
  4. Merges the two runs into one report, and states the limits.

Two runs, not one, because MEASURED 2026-12-10: strace and Frida both
use ptrace, and the second one to attach is refused with "ptrace failed:
Operation not permitted".  The two channels are therefore two runs of the
same sample, and the report says so.

THE VERDICT

  The verdict is mechanical and it is about the RUN, not about the sample's
  malice.  A sample is not "safe" because it made no network calls; it is
  not "malicious" because it did.  The verdict states what was observed:

    ISOLATED        -- the isolation gate passed; the sample ran sandboxed
    ISOLATION-FAIL  -- the isolation could not be established; the run is
                       NOT evidence and the sample must not be trusted
    SAMPLE-EXITED   -- the sample ran to completion in the sandbox
    SAMPLE-CRASHED  -- the sample died (signal or non-zero exit)
    SAMPLE-TIMEOUT  -- the sample was still running when the budget expired
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import api_capture  # noqa: E402
import sandbox as sandbox_mod  # noqa: E402
import trace_parse  # noqa: E402

DEFAULT_WORKDIR = os.path.join(os.path.dirname(HERE), "..", "work", "g4_runs")


def run_sample(sample, argv=None, workdir=None, timeout=120,
               verify_isolation=True, keep=True):
    """Run one sample through the whole G4 path.  Returns the run record."""
    argv = list(argv or [])
    sample = os.path.abspath(sample)
    if not os.path.exists(sample):
        raise FileNotFoundError(sample)
    workdir = os.path.abspath(workdir or os.path.join(
        DEFAULT_WORKDIR, os.path.basename(sample)))
    os.makedirs(workdir, exist_ok=True)

    rec = {
        "sample": sample,
        "argv": argv,
        "workdir": workdir,
        "isolation": {},
        "syscall_run": {},
        "api_run": {},
        "channels_present": [],
        "channels_empty": [],
    }

    # ---------------------------------------------------------------- 1. iso
    sb = sandbox_mod.Sandbox(sample, workdir, timeout=timeout,
                              extra_ro_binds=sandbox_mod.harness_binds())
    sb.prepare()
    if verify_isolation:
        ok, ev = sb.verify_isolation()
        rec["isolation"] = {"ok": ok, "evidence": ev,
                            "claim": sb.isolation_claim()}
        if not ok:
            rec["verdict"] = "ISOLATION-FAIL"
            rec["verdict_reason"] = (
                "the isolation could not be measured; the sample's behaviour "
                "is not admissible evidence: %s" % ev.get("why"))
            _finish(rec, workdir)
            return rec
    else:
        rec["isolation"] = {"ok": None, "skipped": True,
                            "claim": sb.isolation_claim()}

    # ------------------------------------------------------------ 2. syscall
    cmd = ["/sample/" + os.path.basename(sample)] + argv
    sysrun = sb.run(cmd, trace_name="syscall_trace.txt", with_trace=True)
    rec["syscall_run"] = {
        "rc": sysrun["rc"], "timed_out": sysrun["timed_out"],
        "stdout": sysrun["stdout"][:8000], "stderr": sysrun["stderr"][:8000],
        "trace_bytes": sysrun["trace_bytes"],
        "bwrap_argv": sysrun["bwrap_argv"],
        "trace_path": sysrun["trace_path"],
    }
    # The strace runs on the HOST (so the sample cannot reach the trace),
    # which means the trace also contains bubblewrap's own setup syscalls.
    # Filter it to the sample's process subtree and RECORD that the filter
    # was applied -- a silently-filtered trace would understate what the
    # instrument saw.
    filt_path, filt_stats = trace_parse.filter_to_sample_subtree(
        sysrun["trace_path"], "/sample/" + os.path.basename(sample))
    rec["trace_filter"] = filt_stats
    tr = trace_parse.parse_trace(filt_path)
    rec["trace"] = tr
    rec["process_tree"] = trace_parse.build_process_tree(
        tr, ns_pid_map=filt_stats.get("namespace_pids"),
        parent_map=filt_stats.get("parent_map"),
        child_of=filt_stats.get("child_of"),
        thread_tids=filt_stats.get("thread_tids"),
        thread_clones=filt_stats.get("thread_clones"))

    # ------------------------------------------------------------- 3. the API
    api = api_capture.capture(sample, argv, timeout=timeout,
                              sandbox=sandbox_mod.Sandbox(
                                  sample, workdir, timeout=timeout,
                                  extra_ro_binds=sandbox_mod.harness_binds()),
                              trace=tr)
    rec["api_run"] = {
        "ok": api.get("ok"), "rc": api.get("rc"),
        "errors": api.get("errors", []),
        "syntax_check": api.get("syntax_check"),
    }
    rec["api"] = api

    # ------------------------------------------------------------ 4. verdict
    rec["verdict"] = _verdict(sysrun)
    if sysrun["timed_out"]:
        rec["verdict_reason"] = ("the sample was still running when the "
                                  "%ds budget expired" % timeout)
    elif sysrun["rc"] != 0:
        rec["verdict_reason"] = "the sample exited with rc=%d" % sysrun["rc"]

    for name, present in (
            ("api_calls", bool(api.get("api_calls"))),
            ("file", bool(tr.file_events)),
            ("network", bool(tr.network_events)),
            ("registry", bool(tr.registry_events)),
            ("process", bool(tr.process_events))):
        (rec["channels_present"] if present
         else rec["channels_empty"]).append(name)

    _finish(rec, workdir)
    return rec


def _verdict(sysrun):
    if sysrun["timed_out"]:
        return "SAMPLE-TIMEOUT"
    rc = sysrun["rc"]
    if rc < 0:
        return "SAMPLE-CRASHED"
    if rc == 0:
        return "SAMPLE-EXITED"
    return "SAMPLE-CRASHED"


def _finish(rec, workdir):
    """Persist the run record and the raw artefacts."""
    out = os.path.join(workdir, "run.json")
    serialisable = dict(rec)
    # The report is built from the record WITH the trace still attached.
    # MEASURED 2026-12-10: popping the trace first (because it is not
    # JSON-serialisable) and building the report afterwards produced a
    # persisted report whose file, network and process channels were all
    # EMPTY -- while the report printed to the terminal was complete.  The
    # persisted report is the artefact of record, so it must be the
    # complete one.
    serialisable["report"] = _report_of(serialisable)
    tr = serialisable.pop("trace", None)
    serialisable["trace_summary"] = tr.summary() if tr else None
    with open(out, "w") as fh:
        json.dump(serialisable, fh, indent=2, default=str)
    rec["run_json"] = out


def _report_of(rec):
    import g4_report
    return g4_report.build_report(rec)


def main(argv):
    argv = list(argv)
    if "--" in argv:
        cut = argv.index("--")
        own, sample_args = argv[:cut], argv[cut + 1:]
    else:
        own, sample_args = argv, []
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("sample")
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--no-verify", action="store_true",
                    help="skip the isolation gate (NOT recommended)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(own)

    rec = run_sample(a.sample, sample_args, workdir=a.workdir,
                     timeout=a.timeout, verify_isolation=not a.no_verify)
    import g4_report
    rep = g4_report.build_report(rec)
    if a.json:
        print(json.dumps(rep, indent=2, default=str))
    else:
        print(g4_report.render_text(rep))
    print("run record: %s" % rec.get("run_json"))
    return 0 if rec.get("verdict") not in ("ISOLATION-FAIL",) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
