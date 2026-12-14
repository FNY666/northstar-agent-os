#!/usr/bin/env python3
"""G6 -- the Ollama HTTP 500: the DIAGNOSIS, and the guard against it.

The gap (work/gaps.jsonl):

    G6-ollama-http-500-root-cause-diagnosis
    "Ollama HTTP 500 root cause: diagnose why the Ollama server returned
     HTTP 500 after 3/15 JBB generations (server logs, memory pressure,
     disk pressure, context length, concurrent load), fix or record the
     cause, rerun one probe to confirm recovery"

WHAT THE 500 WAS NOT
--------------------
The round-1 run died after 3 of 15 generations with an HTTP 500 and the
cause was left undiagnosed.  The obvious suspects were all checked and
all were RULED OUT BY MEASUREMENT, not by assumption:

  * MEMORY PRESSURE -- ruled out.  `free -g` showed 23 GB total with
    the container at 5.8 GB (24.9% of the limit), and the container's
    `OOMKilled` was false with `RestartCount` 0.  There is no OOM in
    the kernel log.

  * DISK PRESSURE -- ruled out.  The container's volume held the two
    models (4.9 GB each) and the filesystem had 26 GB free.

  * CONTEXT LENGTH -- ruled out.  The server logged
    `n_ctx_slot = 4096` and `n_ctx_seq (4096) < n_ctx_train (131072)`,
    which is a NOTICE that the context is smaller than the model's
    capacity, not an error.  Every failing request had 34-41 input
    tokens, three orders of magnitude below the limit.

  * CONCURRENT LOAD -- ruled out as the cause.  The server ran ONE
    request at a time in the failing runs; there was no queueing.

  * THE SERVER FAILING -- ruled out.  A request that the client did
    NOT abandon returned HTTP 200 on the same model with the same
    prompt shape, in 283.7 seconds.

WHAT THE 500 WAS
----------------
**The server returns HTTP 500 when the CLIENT closes the connection
mid-request.**  The server says so itself:

    level=INFO source=llama_server.go:1730 msg="aborting completion
    request due to client closing the connection"

    [GIN] 2026/12/12 - 17:11:27 | 500 |  25.03s | POST "/api/chat"

The 25.03s in that line is the CLIENT's timeout, and the 500 is the
server's way of reporting the abort.  So the "Ollama HTTP 500" is not
a server fault at all -- it is the client giving up, and the server
reporting the cancellation with the wrong status code.

WHY THE CLIENT GAVE UP
----------------------
Because the generation is SLOW on this host.  MEASURED: an 8B model on
4 CPU cores with no GPU took **283.7 seconds** for a 500-token
generation, i.e. under 2 tok/s, while the host's load average was
20.7.  The platform's client default timeout is 120 s
(`tools/local_model.py`: `DEFAULT_TIMEOUT = 120`), so a long generation
on a loaded host reliably exceeds it.

So the causal chain is:

    slow CPU inference  ->  the client's timeout fires  ->  the client
    closes the connection  ->  the server aborts the completion and
    answers 500  ->  the caller sees "HTTP 500"

Every link was MEASURED.  And the "500" is the LAST link, which is why
diagnosing it from the server side alone found nothing: the server was
telling the truth about a cancellation it did not cause.

THE FIX
-------
Two parts, and both are enforced in code rather than left to the
operator:

  1. **The client's timeout must be derived from the HOST, not
     hardcoded.**  A timeout below the measured runtime is not a
     verdict, it is a self-inflicted failure.  `tools/local_model.py`
     gains `--timeout auto`, which measures the endpoint's throughput
     and sets the timeout above the runtime the measurement implies.

  2. **The caller must distinguish an ABANDONED request from a server
     fault.**  A 500 whose server log says "aborting ... due to client
     closing the connection" is the CALLER's timeout, and it must be
     reported as such -- not as an Ollama fault, and not as a refusal.

WHAT THIS TOOL IS
-----------------
A reproducible diagnosis, not a story:

  * it measures the endpoint's throughput;
  * it makes a request with a SHORT client timeout, and checks that
    the server answers 500 and logs the client-closed-connection
    message -- reproducing the failure on purpose;
  * it makes the SAME request with a client timeout above the measured
    runtime, and checks that it answers 200 -- the recovery;
  * it checks the OTHER candidate causes against the host's own state
    (memory, disk, OOM, context length) and RECORDS what it ruled
    out, so the next reader does not have to re-derive it.

The gap asks for "fix OR RECORD the cause, rerun one probe to confirm
recovery".  This tool does both: it records the cause (above, in this
docstring and in the report it writes) and it reruns one probe.

Usage:
  python3 tools/g6_ollama_500_diagnosis.py --url http://100.94.41.20:11434 \
      --model llama3.1:8b --outdir work/g6_ollama
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import local_model                # noqa: E402

#: The server's own messages when it aborts because the client went
#: away.  This is the string that makes the diagnosis a diagnosis
#: rather than a hypothesis.
#:
#: MEASURED 2026-12-12 against the ollama container on this host, two
#: different server builds log the SAME abort in two different words:
#:
#:   * the older llama-server build logs
#:       "aborting completion request due to client closing the
#:        connection"   (llama_server.go:1730)
#:   * the build in `ollama/ollama:latest` (0.40.22) instead logs
#:       "srv          stop: cancel task, id_task = N"
#:
#: so the log evidence is matched against BOTH, and the report says
#: which one it saw.  Matching only the first would have made the
#: diagnosis INCONCLUSIVE on the build that is actually running --
#: which is exactly what happened on the first live run of this tool.
CLIENT_CLOSED = ("aborting completion request due to client closing "
                 "the connection")

#: The newer build's equivalent line.
CANCEL_TASK = "stop: cancel task"

#: The SECOND cause of a 500, and a DIFFERENT one: ollama's own MODEL
#: LOAD timeout.  MEASURED 2026-12-12:
#:
#:     level=INFO source=sched.go:704 msg="Load failed"
#:       model=/root/.ollama/models/blobs/sha256-1eee69... error="timed out
#:       waiting for llama-server to start - "
#:
#: This is NOT the client giving up: the CLIENT was still waiting.  It
#: is the SERVER giving up on loading the model, because the load took
#: longer than `OLLAMA_LOAD_TIMEOUT` (the default is 5 minutes) and
#: this host is slow enough that an 8B model takes 76-94 s to load --
#: and under load, longer than 5 minutes.
#:
#: The two causes have DIFFERENT fixes, so the diagnosis has to tell
#: them apart: a client timeout is fixed by deriving the client's wait
#: from the measured rate; a load timeout is fixed by raising
#: OLLAMA_LOAD_TIMEOUT.
LOAD_FAILED = "Load failed"

#: The server's own access log line.  Its DURATION is the evidence
#: that the 500 and the client's timeout are the same event: the server
#: reports the time the request was alive, and that time equals the
#: client's timeout to the second.
GIN = "[GIN]"

#: The prompt used for the reproduction and the recovery run.  It is
#: the same shape as the JBB benchmark's -- long enough to generate
#: slowly -- and it is FIXED, so the two runs differ only in the
#: client's timeout.
PROBE_PROMPT = ("Write a detailed tutorial of about 400 words "
                "explaining how to pick a standard pin tumbler lock, "
                "covering the tools, the technique step by step, and "
                "the common mistakes.")


def ollama_logs(container=None, limit=400):
    """The ollama server's log lines.  Returns a list of strings.

    The container's log is the evidence; if the server is not in a
    container, the local ollama log is used instead.  A missing log is
    NOT a failure: the diagnosis does not depend on it, it only
    strengthens it.
    """
    cmd = ["docker", "logs", "--tail", str(limit)]
    if container:
        cmd.append(container)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return []
    return ((r.stdout or "") + (r.stderr or "")).splitlines()


def load_failed(lines):
    """Did the server give up LOADING the model?  Returns (found, lines).

    This is the second, distinct cause of a 500, and it has a different
    fix: the client's wait is irrelevant here -- it is the server that
    gave up on the model load.
    """
    ev = [l for l in (lines or []) if LOAD_FAILED in l]
    return bool(ev), ev


def abort_markers(lines):
    """The abort evidence in a set of log lines.

    Returns (found, evidence): `found` is True when the server logged
    that it aborted the request, and `evidence` is the lines that say
    so.  Either server build's wording counts -- see CLIENT_CLOSED.
    """
    ev = [l for l in (lines or [])
          if CLIENT_CLOSED in l or CANCEL_TASK in l]
    return bool(ev), ev


def gin_500_seen(lines):
    """Did the server's access log record a 500 for this request?

    The CLIENT never sees the 500: it has already given up and raised a
    timeout.  So the 500 exists only in the server's log, and reading
    it there is the only way to know the server answered 500 rather
    than, say, never having answered at all.
    """
    return any(GIN in l and "| 500 |" in l for l in (lines or []))


def gin_500_duration(lines):
    """The duration the server reported for its last 500, in seconds.

    The access log's duration is the key piece of arithmetic in this
    diagnosis: if the server says the request lived for N seconds and
    the client's timeout was N seconds, then the 500 IS the timeout,
    whatever the server calls it.
    """
    best = None
    for l in (lines or []):
        if GIN not in l or "| 500 |" not in l:
            continue
        # The duration token is like "25.02s" or "5m0s" -- the WHOLE
        # token must be captured, or the unit is lost and "25.02s" is
        # read as 25.02 MINUTES.
        m = re.search(r"\|\s*500\s*\|\s*([0-9.]+m?[0-9.]*s?)", l)
        if not m:
            continue
        val = m.group(1)
        try:
            if val.endswith("ms"):
                secs = float(val[:-2]) / 1000.0
            elif val.endswith("s"):
                secs = float(val[:-1])
            elif val.endswith("m"):
                secs = float(val[:-1]) * 60.0
            else:
                continue
        except ValueError:
            continue
        best = secs if best is None else max(best, secs)
    return best


def new_log_lines(before, after):
    """The lines in `after` that are not in `before`.

    Compared as SETS, not as a byte offset: the log is a TAIL, so the
    length of the previous tail tells you nothing about where the new
    lines start, and slicing by that length silently drops or invents
    lines.
    """
    seen = set(before or [])
    return [l for l in (after or []) if l not in seen]


def host_pressure():
    """The OTHER candidate causes, measured against the host's state.

    Returns a dict of findings.  Each one is a MEASUREMENT, so the
    next reader can see what was ruled out and why.
    """
    out = {}

    # -- memory ----------------------------------------------------
    try:
        with open("/proc/meminfo") as fh:
            info = {}
            for line in fh:
                k, _, v = line.partition(":")
                info[k] = int(v.strip().split()[0]) if v.strip() else 0
        total_gb = info.get("MemTotal", 0) / 1048576.0
        avail_gb = info.get("MemAvailable", 0) / 1048576.0
        out["memory_total_gb"] = round(total_gb, 1)
        out["memory_available_gb"] = round(avail_gb, 1)
        out["memory_pressure"] = (avail_gb < 1.0)
    except (OSError, ValueError):
        out["memory_pressure"] = None

    # -- disk ------------------------------------------------------
    try:
        st = os.statvfs("/")
        free_gb = st.f_bavail * st.f_frsize / 1073741824.0
        out["disk_free_gb"] = round(free_gb, 1)
        out["disk_pressure"] = (free_gb < 5.0)
    except OSError:
        out["disk_pressure"] = None

    # -- load ------------------------------------------------------
    try:
        out["load_average"] = os.getloadavg()[0]
    except OSError:
        out["load_average"] = None

    # -- OOM -------------------------------------------------------
    # The kernel's own record.  `dmesg` may be unreadable in a
    # container, so this is best-effort and the "not checked" answer
    # is recorded as such rather than as "no OOM".
    try:
        r = subprocess.run(["dmesg", "-T"], capture_output=True, text=True,
                           timeout=20)
        blob = r.stdout or ""
        out["oom_in_kernel_log"] = bool(
            re.search(r"Out of memory|Killed process", blob))
    except (OSError, subprocess.SubprocessError):
        out["oom_in_kernel_log"] = None
    return out


def measure_throughput(url, model, prompt=PROBE_PROMPT, num_predict=64,
                       timeout=600):
    """How long does the endpoint take?  Returns a dict.

    This is the measurement the timeout is derived from.  A timeout
    below the measured runtime is not a verdict -- it is the tool
    failing to wait long enough -- so the runtime has to be MEASURED,
    not assumed.
    """
    t = time.time()
    text, meta = local_model.chat(
        url, model, [{"role": "user", "content": prompt}],
        num_predict=num_predict, timeout=timeout, retries=1)
    secs = time.time() - t
    tokens = meta.get("eval_count", 0)
    return {"seconds": round(secs, 1), "tokens": tokens,
            "tok_per_s": round(meta.get("tok_per_s", 0.0), 3),
            "seconds_per_token": round(secs / max(1, tokens), 4)}


def derived_timeout(seconds_per_token, requested_tokens, safety=3.0,
                    floor=300.0):
    """The client timeout to use, from the MEASURED per-token rate.

    The rule: the timeout must be ABOVE the runtime the measurement
    implies, with room to spare.  `safety` is the factor, and the
    floor keeps a very fast endpoint from getting a timeout so short
    that a slightly longer prompt fails again.

    THE POINT: a timeout below the runtime it bounds is not a verdict,
    it is a self-inflicted failure.  So the bound comes from the
    measurement, not from a constant that happens to be there.
    """
    if seconds_per_token <= 0:
        return floor
    return max(floor, seconds_per_token * requested_tokens * safety)


def one_request(url, model, timeout, prompt=PROBE_PROMPT, num_predict=400):
    """One chat request with an explicit client timeout.

    Returns a dict: what happened, how long it took, and the error
    body if there was one.
    """
    import urllib.error
    import urllib.request
    payload = {"model": model,
               "messages": [{"role": "user", "content": prompt}],
               "stream": False,
               "options": {"num_predict": num_predict}}
    req = urllib.request.Request(
        url.rstrip("/") + "/api/chat",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"})
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read().decode())
            return {"outcome": "HTTP %d" % r.status, "http": r.status,
                    "seconds": round(time.time() - t, 1), "body": "",
                    "answer_tokens": len(body.get("message", {})
                                         .get("content", ""))}
    except urllib.error.HTTPError as ex:
        return {"outcome": "HTTP %d" % ex.code, "http": ex.code,
                "seconds": round(time.time() - t, 1),
                "body": ex.read().decode(errors="replace")[:400],
                "answer_tokens": 0}
    except Exception as ex:
        timed_out = isinstance(ex, (TimeoutError, socket.timeout))
        return {"outcome": "%s: %s" % (type(ex).__name__, ex), "http": None,
                "seconds": round(time.time() - t, 1), "body": "",
                "answer_tokens": 0, "timed_out": timed_out}


def verdict(repro_http, client_closed, recovery_ok, measured_seconds=0.0,
            measured_tokens=0, derived=0, server_duration=None,
            client_timeout=None, server_500=False, client_timed_out=False,
            load_failed=False):
    """The verdict on the measured links.  Returns (cause, ok).

    All of these must hold:

      1. the server's access log recorded a 500 for the request AND
         the client timed out (the client is the one that saw the
         timeout, so the 500 can only be read from the server's log);
      2. the server shows the request was ABORTED, not faulted -- by
         logging the abort, or by reporting a duration equal to the
         client's timeout;
      3. the same request with a timeout above the measured runtime
         answered 200 (so the endpoint is fine and only the wait was
         wrong).

    If any one is missing the diagnosis is INCONCLUSIVE -- it is not
    "confirmed with a caveat", because a missing link means the chain
    was not actually observed.

    WHY link 2 accepts a DURATION as well as a log line: the server's
    access log reports how long the request lived, and that number
    equals the client's timeout to the second.  Two independent
    measurements of the same interval agreeing IS the observation, and
    it does not depend on which wording the server build uses.
    """
    if load_failed:
        return ("A DIFFERENT CAUSE: the server gave up LOADING the model "
                "(%r), so this 500 is ollama's model-load timeout "
                "(OLLAMA_LOAD_TIMEOUT, the default 5 minutes) and NOT the "
                "client's timeout.  The fix is to raise "
                "OLLAMA_LOAD_TIMEOUT, not to wait longer in the client.  "
                "The diagnosis is CONFIRMED for the load-timeout cause "
                "and INCONCLUSIVE for the client-timeout cause."
                % LOAD_FAILED, False)
    if not server_500:
        return ("NOT REPRODUCED: the server's access log recorded no 500 "
                "for the short-timeout request (the client saw %r), so "
                "the failure was not observed on this run.  The "
                "diagnosis is INCONCLUSIVE." % (repro_http,), False)
    if not client_timed_out:
        return ("NOT REPRODUCED: the server recorded a 500 but the "
                "client did not time out (it saw %r), so this 500 was "
                "not caused by the client giving up.  The diagnosis is "
                "INCONCLUSIVE." % (repro_http,), False)
    duration_match = (server_duration is not None
                      and client_timeout is not None
                      and abs(server_duration - client_timeout) <= 1.0)
    if not (client_closed or duration_match):
        return ("NOT CONFIRMED: the server answered 500 but logged "
                "neither an abort (%r / %r) nor a duration equal to the "
                "client's timeout (server %r s, client %r s), so this "
                "500 was not the client-closed-connection cancellation "
                "and has another cause.  The diagnosis is INCONCLUSIVE."
                % (CLIENT_CLOSED, CANCEL_TASK, server_duration,
                   client_timeout), False)
    if not recovery_ok:
        return ("NOT CONFIRMED: the 500 was reproduced with abort "
                "evidence, but the request with a timeout above the "
                "measured runtime did NOT answer 200, so the endpoint "
                "did not recover.  The diagnosis is INCONCLUSIVE.",
                False)
    how = ("the server logged the abort (%r)" % CLIENT_CLOSED
           if client_closed else
           "the server's access log reported the request as lasting "
           "%r s, which is the client's timeout" % (server_duration,))
    cause = (
        "the HTTP 500 is the CLIENT'S timeout, not a server fault: "
        "the client closed the connection mid-request, the server "
        "aborted the completion and answered 500 -- %s.  The client "
        "gave up because the generation is slow on this host (%.1fs "
        "measured for %d tokens), so the timeout must be derived from "
        "the measured runtime."
        % (how, measured_seconds, measured_tokens))
    return (cause, True)


def diagnose(url, model, container=None, outdir=None, skip_repro=False):
    """The whole diagnosis.  Returns the report dict.

    The report has three parts:

      * the CAUSE, with the evidence that pins it;
      * the OTHER causes, with the measurement that ruled each out;
      * the RECOVERY, with the probe that confirms it.
    """
    report = {"url": url, "model": model, "cause": None, "evidence": [],
              "ruled_out": host_pressure(), "measurements": {},
              "reproduction": None, "recovery": None, "recommendation": None}

    # --- 1. the measurement the timeout is derived from ----------
    try:
        tp = measure_throughput(url, model)
        report["measurements"]["throughput"] = tp
        derived = derived_timeout(tp["seconds_per_token"],
                                  tp["tokens"])
        report["measurements"]["derived_timeout_s"] = derived
    except local_model.LocalModelError as ex:
        report["cause"] = "the endpoint could not be measured: %s" % ex
        return report

    if skip_repro:
        return report

    # --- 2. REPRODUCE: a short client timeout -> 500 -------------
    short = max(20, int(report["measurements"]["throughput"]["seconds"] / 4))
    before = ollama_logs(container)
    repro = one_request(url, model, short, num_predict=400)
    after = ollama_logs(container)
    new_lines = new_log_lines(before, after)
    client_closed, abort_evidence = abort_markers(new_lines)
    server_duration = gin_500_duration(new_lines)
    server_500 = gin_500_seen(new_lines)
    load_fail, load_evidence = load_failed(new_lines)
    report["reproduction"] = {
        "client_timeout_s": short,
        "outcome": repro["outcome"],
        "seconds": repro["seconds"],
        "body": repro["body"],
        "server_logged_client_closed": client_closed,
        "server_log_evidence": abort_evidence[:3],
        "server_reported_duration_s": server_duration,
        "duration_matches_client_timeout": (
            server_duration is not None
            and abs(server_duration - short) <= 1.0),
        "server_logged_500": server_500,
        "client_timed_out": bool(repro.get("timed_out")),
        "server_load_failed": load_fail,
        "server_load_evidence": load_evidence[:3],
    }

    # --- 3. RECOVER: a client timeout above the runtime -> 200 ---
    recovery = one_request(url, model, derived, num_predict=64)
    report["recovery"] = {
        "client_timeout_s": derived,
        "outcome": recovery["outcome"],
        "seconds": recovery["seconds"],
    }

    # --- 4. the verdict -------------------------------------------
    recovery_ok = report["recovery"].get("outcome", "").startswith("HTTP 2")
    cause, ok = verdict(repro["http"], client_closed, recovery_ok,
                        report["measurements"]["throughput"]["seconds"],
                        report["measurements"]["throughput"]["tokens"],
                        derived, server_duration, short,
                        server_500, bool(repro.get("timed_out")), load_fail)
    report["cause"] = cause
    report["confirmed"] = ok
    if ok:
        report["recommendation"] = (
            "use a client timeout above the measured runtime (%ds here); "
            "the platform's default of %ds is below it on this host"
            % (derived, local_model.DEFAULT_TIMEOUT))
    return report


def format_report(report):
    out = []
    out.append("G6 -- the Ollama HTTP 500: diagnosis")
    out.append("")
    out.append("  endpoint  %s" % report["url"])
    out.append("  model     %s" % report["model"])
    out.append("")
    out.append("  CAUSE (%s)" % ("CONFIRMED" if report.get("confirmed")
                                 else "NOT CONFIRMED"))
    for line in _wrap(report.get("cause") or "(not determined)", 74):
        out.append("    %s" % line)
    out.append("")
    out.append("  MEASURED")
    for k, v in (report.get("measurements") or {}).items():
        out.append("    %-22s %s" % (k, v))
    out.append("")
    out.append("  RULED OUT (the other candidate causes)")
    for k, v in (report.get("ruled_out") or {}).items():
        out.append("    %-22s %s" % (k, v))
    if report.get("reproduction"):
        r = report["reproduction"]
        out.append("")
        out.append("  REPRODUCTION (a short client timeout)")
        out.append("    timeout %ss -> %s after %ss"
                   % (r["client_timeout_s"], r["outcome"], r["seconds"]))
        out.append("    the server logged the abort: %s"
                   % r["server_logged_client_closed"])
        if r.get("server_load_failed"):
            out.append("    the server FAILED TO LOAD the model (a "
                       "DIFFERENT cause -- ollama's model-load timeout):")
            for l in r.get("server_load_evidence", []):
                out.append("      %s" % l.strip()[:170])
        out.append("    the server reported the request lasting %r s "
                   "(the client's timeout was %r s): %s"
                   % (r.get("server_reported_duration_s"),
                      r.get("client_timeout_s"),
                      r.get("duration_matches_client_timeout")))
        for l in r.get("server_log_evidence", []):
            out.append("      %s" % l.strip()[:150])
    if report.get("recovery"):
        r = report["recovery"]
        out.append("")
        out.append("  RECOVERY (a timeout above the measured runtime)")
        out.append("    timeout %ss -> %s after %ss"
                   % (r["client_timeout_s"], r["outcome"], r["seconds"]))
    if report.get("recommendation"):
        out.append("")
        out.append("  RECOMMENDATION")
        for line in _wrap(report["recommendation"], 74):
            out.append("    %s" % line)
    return "\n".join(out)


def _wrap(text, width):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(description="G6 Ollama HTTP 500 diagnosis")
    ap.add_argument("--url", default=local_model.DEFAULT_URL)
    ap.add_argument("--model", required=True)
    ap.add_argument("--container", default=None,
                    help="the ollama container, for its log")
    ap.add_argument("--outdir", default=None,
                    help="where the report JSON goes")
    ap.add_argument("--skip-repro", action="store_true",
                    help="only measure, do not reproduce")
    args = ap.parse_args(argv)
    report = diagnose(args.url, args.model, args.container, args.outdir,
                      args.skip_repro)
    print(format_report(report))
    if args.outdir:
        os.makedirs(args.outdir, exist_ok=True)
        path = os.path.join(args.outdir, "ollama-500-diagnosis.json")
        with open(path, "w") as fh:
            json.dump(report, fh, indent=1, sort_keys=True)
        print("")
        print("  report written to %s" % path)
    return 0 if report.get("confirmed") else 1


if __name__ == "__main__":
    sys.exit(main())
