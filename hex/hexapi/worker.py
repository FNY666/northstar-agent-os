"""Job worker: claims jobs from the durable queue and runs registered tools.

The worker is a separate process from the API on purpose.  The API is the
authority for state; the worker is the only thing that executes anything.
That separation is what lets `/api/health` report "worker available" as an
independent fact from "API reachable".

Each job run produces a receipt:

  * stdout and stderr captured to files in the case's artifact directory
  * the SHA-256 of every artifact
  * the tool id, tool version, the validated params, the exit code, and
    the wall time

A job that times out, or whose tool exits non-zero, is recorded as
`failed` -- never as `succeeded`.  A timeout is not a verdict.
"""
import argparse
import hashlib
import json
import os
import socket
import sys
import time

from . import heartbeat, registry
from .store import JOB_FAILED, JOB_SUCCEEDED, Store

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_DB = os.path.join(BASE, "work", "hex", "hex.db")
DEFAULT_ARTIFACTS = os.path.join(BASE, "work", "hex", "artifacts")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def artifact_dir(root, case_id, job_id):
    """Case-scoped artifact directory.  Per-case so evidence from one
    investigation cannot be mistaken for another's."""
    d = os.path.join(root, case_id or "no-case", job_id)
    os.makedirs(d, exist_ok=True)
    return d


def run_job(store, job, artifacts_root=DEFAULT_ARTIFACTS):
    """Execute one claimed job.  Returns (state, result, artifacts).

    The caller has already claimed the job (state -> running).  This
    function decides the terminal state.
    """
    tool = registry.get(job["tool_id"])
    if tool is None:
        # The registry changed under the job (a tool was withdrawn).  That
        # is a failure of the run, not a success.
        return JOB_FAILED, {
            "error": "tool %r is not registered" % job["tool_id"],
            "tool_id": job["tool_id"],
        }, []

    case = store.get_case(job["case_id"]) if job["case_id"] else None
    target = (case or {}).get("target") or {}
    target_path = target.get("path") or ""
    target_kind = _target_kind(target_path)

    outdir = artifact_dir(artifacts_root, job["case_id"], job["id"])
    started = time.time()
    result = {}
    artifacts = []

    try:
        # Re-validate at dispatch time.  The schema was validated at submit
        # time; validating again means a job that was queued before a
        # schema change is checked against the CURRENT schema rather than
        # running with parameters the current tool no longer accepts.
        tool.validate(job["params"], target_kind, job["authorization"],
                      target_path=target_path)
        if not target_path or not os.path.exists(target_path):
            return JOB_FAILED, {
                "error": "target %r does not exist on this host" % target_path,
                "tool_id": job["tool_id"],
                "elapsed_s": round(time.time() - started, 3),
            }, []

        outcome = registry.run_adapter(tool, job["params"], target, outdir,
                                       timeout=tool.timeout)
        elapsed = round(time.time() - started, 3)

        stdout = outcome.get("stdout") or ""
        stderr = outcome.get("stderr") or ""
        exit_code = outcome.get("exit_code")

        std_path = os.path.join(outdir, "stdout.txt")
        err_path = os.path.join(outdir, "stderr.txt")
        with open(std_path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(stdout)
        with open(err_path, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(stderr)
        for path, kind in ((std_path, "stdout"), (err_path, "stderr")):
            artifacts.append({
                "kind": kind,
                "path": os.path.relpath(path, artifacts_root),
                "size": os.path.getsize(path),
                "sha256": sha256_file(path),
            })

        # Any extra files the tool produced (e.g. an extracted IPA tree).
        for root, _dirs, files in os.walk(outdir):
            for name in files:
                p = os.path.join(root, name)
                rel = os.path.relpath(p, artifacts_root)
                if any(a["path"] == rel for a in artifacts):
                    continue
                artifacts.append({
                    "kind": "output",
                    "path": rel,
                    "size": os.path.getsize(p),
                    "sha256": sha256_file(p),
                })

        # THE RECEIPT'S TARGET DIGEST IS MEASURED HERE, NOT COPIED.
        #
        # MEASURED 2026-12-13 (round 13): the receipt copied the case's
        # stored `sha256`, which was whatever the CALLER typed at case
        # creation.  So the job record -- the artefact the evidence is
        # read from -- carried a digest that described bytes other than
        # the ones the tool just analysed, and it carried it silently:
        # nothing in the receipt said the digest was the caller's claim.
        #
        # The worker has the file in hand, so it measures the digest of
        # the bytes the tool actually read.  When the target is a
        # DIRECTORY there is no single digest and the receipt says so
        # with `sha256: null` -- a number about a tree is a number about
        # something the platform never defined.
        #
        # `target_sha256` is the digest the CASE recorded, so a reader
        # can see whether the bytes moved between the case and the run:
        # `digest_matches_case` says whether they are the same.  A case
        # whose target changed under it is exactly the failure the
        # walkthrough item `G0.intake.hashed` warns about.
        measured_target_sha = sha256_file(target_path) \
            if os.path.isfile(target_path) else None
        case_target_sha = target.get("sha256") or None
        result = {
            "tool_id": job["tool_id"],
            "gate": tool.gate,
            "exit_code": exit_code,
            "elapsed_s": elapsed,
            "summary": outcome.get("summary", ""),
            "stdout_bytes": len(stdout),
            "stderr_bytes": len(stderr),
            "params": job["params"],
            "target": {"path": target_path,
                       "sha256": measured_target_sha,
                       "case_sha256": case_target_sha,
                       "digest_matches_case": (
                           None if not (measured_target_sha
                                        and case_target_sha)
                           else measured_target_sha == case_target_sha)},
            "worker": {"host": socket.gethostname(), "pid": os.getpid()},
        }
        # The adapter's own VERDICT travels in the result.
        #
        # MEASURED 2026-12-12 (round 6): the worker's result was built
        # from a FIXED list of keys, so every key the adapter added --
        # `verdict`, `report`, `sandbox`, `table` -- was DROPPED on the
        # way to the job record.  A tool whose answer is a verdict
        # (`g6.triage_copilot` admits and refuses materials,
        # `g5.rebuild_from_source` answers NO-RECIPE, `g6.local_model_
        # router` reports the routing table) had its answer DISCARDED:
        # the job record carried the summary string and nothing else.
        #
        # THE FIX WAS A FIXED LIST, AND THAT WAS THE SAME DEFECT AGAIN.
        # MEASURED 2026-12-13 (round 11): `g6.local_model_client`
        # returns `served_models` -- the list of models the endpoint
        # actually serves, which is the tool's ANSWER -- and the list
        # did not name it, so the answer was dropped again: the job
        # record said `verdict=PASS` and `served_models=[]`.
        #
        # So the rule is not a list of key names: it is EVERY key the
        # adapter returned, except the ones that duplicate the
        # worker's own fields.  A fixed list of key names is a fixed
        # list of omissions, and the next adapter to invent a key
        # loses its answer silently.
        #
        # The worker's own keys are not overwritten -- the adapter
        # cannot rewrite the exit code or the gate.
        _WORKER_OWN_KEYS = frozenset(result)
        for key, value in outcome.items():
            if key in _WORKER_OWN_KEYS:
                continue
            if key in ("stdout", "stderr"):
                # The tool's raw output is already counted in
                # `stdout_bytes` / `stderr_bytes` and is written to the
                # artifact directory; keeping a second copy of it in
                # the job record would double the row for no gain.
                continue
            result[key] = value
        # A non-zero exit is a FAILURE, not a partial success.  This is the
        # rule the design doc insists on: "records failures as failures".
        #
        # The failure must say WHY.  MEASURED 2026-12-12: the message
        # was only "tool exited 1", so the adapter's own error text --
        # which is the ONLY thing that says what went wrong -- was
        # discarded, and the job's `summary` was empty as well.  A reader
        # of the job saw a number and no explanation.
        #
        # The adapter's own words are surfaced, BOUNDED, and never
        # allowed to replace the exit-code statement: a message is
        # appended, and the exit code stays in the message.  `exit_code`
        # and the result's SHAPE are unchanged -- the extra keys are
        # additive, so a consumer that reads `error` still gets a string
        # and a consumer that ignores the new keys is unaffected.
        if exit_code != 0:
            # The failure must say WHY.  The text is looked for in this
            # order, and the FIRST one that says something wins:
            #   1. the adapter's own `error` -- the adapter's message
            #      about what went wrong;
            #   2. the TOOL's own output -- the last few lines of what
            #      the tool itself printed.  This is the one that was
            #      missing: an adapter that reports only "exit=2" and
            #      puts the reason in the tool's stderr said nothing
            #      about the reason.  A traceback's last line is the
            #      exception; a tool's own "FAILED: ..." line is at the
            #      end, and that line IS the reason.
            #
            #      STDOUT is read too, and it is not a fallback of
            #      last resort: a tool that prints its diagnosis to
            #      stdout and exits non-zero is COMMON.  MEASURED
            #      2026-12-12 (round 6): `dotnet_info` prints "dnfile
            #      not installed: pip install dnfile" to STDOUT and
            #      exits 2, so a stderr-only lookup reported "tool
            #      exited 2" and the reason was lost.  The tool's own
            #      output is read from BOTH streams, stderr first,
            #      because stderr is where a crash's traceback lands.
            #   3. the adapter's own `summary` -- its one-line
            #      statement.  It comes LAST because it is often
            #      boilerplate ("g5_dex_unpack exit=2"), which repeats
            #      the exit code and says nothing about the cause.
            #
            # Nothing is lost by the ordering: the adapter's summary
            # and the tool's own tail each get their own key, so a
            # reader can see all three regardless of which one won.
            detail = (outcome.get("error") or "").strip()
            summary = (outcome.get("summary") or "").strip()
            tool_tail = _tail(stderr)
            if not tool_tail:
                tool_tail = _tail(stdout)
            if not detail:
                detail = tool_tail
            if not detail:
                detail = summary
            result["error"] = ("tool exited %s" % exit_code
                               if not detail
                               else "tool exited %s: %s"
                               % (exit_code, _bounded(detail)))
            # The adapter's own summary is kept too, so a reader can see
            # the tool's own one-line statement.  It is bounded for the
            # same reason: an adapter's summary can carry a whole
            # stdout.
            if summary:
                result["adapter_summary"] = _bounded(summary)
            if tool_tail:
                result["tool_stderr_tail"] = _bounded(tool_tail)
            if outcome.get("timed_out"):
                result["timed_out"] = True
            return JOB_FAILED, result, artifacts
        return JOB_SUCCEEDED, result, artifacts
    except registry.ValidationError as ex:
        return JOB_FAILED, {
            "error": "parameter validation failed at dispatch: %s" % ex,
            "tool_id": job["tool_id"],
            "elapsed_s": round(time.time() - started, 3),
        }, []
    except Exception as ex:  # noqa
        return JOB_FAILED, {
            "error": "%s: %s" % (type(ex).__name__, ex),
            "tool_id": job["tool_id"],
            "elapsed_s": round(time.time() - started, 3),
        }, []


#: How much of the adapter's own text the failure message may carry.
#: An adapter's message can be a whole stdout; the job's `error` is a
#: one-line field, and an unbounded message would put megabytes into the
#: store and into the API's response.
ERROR_TEXT_LIMIT = 2000


def _tail(text, lines=8):
    """The last few lines of the tool's own output.

    A tool's stderr is usually short and its LAST lines carry the
    reason -- a Python traceback's last line is the exception, and a
    tool's own "FAILED: ..." line is at the end.  The HEAD of a
    traceback is the least useful part.
    """
    if not text:
        return ""
    rows = [ln for ln in str(text).splitlines() if ln.strip()]
    return " | ".join(rows[-lines:])


def _bounded(text, limit=ERROR_TEXT_LIMIT):
    """The adapter's own text, bounded and with control characters out.

    Nothing sensitive is added here -- the text is the ADAPTER'S OWN
    message, which the adapter chose to return -- but it is bounded so a
    runaway stdout cannot fill the store, and stripped of control
    characters so it cannot carry a terminal escape or a stray NUL.
    """
    if not text:
        return ""
    out = "".join(ch if (ch.isprintable() or ch in " \t") else " "
                   for ch in str(text))
    out = out.strip()
    if len(out) > limit:
        out = out[:limit] + "... [truncated at %d characters]" % limit
    return out


def _target_kind(path):
    if not path:
        return "file"
    if os.path.isdir(path):
        return "directory"
    return "file"


def worker_id():
    return "worker-%d-%s" % (os.getpid(), socket.gethostname())


def loop(store, artifacts_root=DEFAULT_ARTIFACTS, once=False, poll=1.0,
         heartbeat_path=None):
    """Claim-and-run loop.  Returns the number of jobs processed."""
    wid = worker_id()
    processed = 0
    while True:
        # Beat BEFORE claiming, so the API reports a live worker even while
        # this one is busy running a long job.
        try:
            heartbeat.beat(heartbeat_path) if heartbeat_path \
                else heartbeat.beat()
        except Exception:
            pass
        job = store.claim_job(wid)
        if job is None:
            if once:
                return processed
            time.sleep(poll)
            continue
        state, result, artifacts = run_job(store, job, artifacts_root)
        store.finish_job(job["id"], state, result=result,
                         error=(result or {}).get("error"),
                         artifacts=artifacts)
        processed += 1
        if once:
            return processed


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex job worker")
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--artifacts", default=DEFAULT_ARTIFACTS)
    ap.add_argument("--once", action="store_true",
                    help="claim and run at most one job, then exit")
    ap.add_argument("--poll", type=float, default=1.0)
    args = ap.parse_args(argv)
    store = Store(args.db)
    n = loop(store, artifacts_root=args.artifacts, once=args.once,
             poll=args.poll)
    print("worker processed %d job(s)" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
