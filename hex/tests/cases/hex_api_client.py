"""The browser client's contract.

The page's client is `hexapi/hex-api-client.js`.  The rules it enforces
are the ones that stop the workbench from LIEING about dispatch:

  1. Offline is a distinct, visible state -- not a silent failure.
  2. A job is "dispatched" only on a durable job id in the `queued` state.
  3. A duplicate request_id returns the SAME job.
  4. On a submit timeout the dispatch status is UNKNOWN, and the client
     says so instead of pretending the work was rejected.
  5. A lost update is a conflict to surface, not a write to force.

These are checked by running the client under node against a live
in-process API server.  The check is skipped -- never silently passed --
if node is not available.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)

from hexapi import api                       # noqa: E402
from hexapi.store import Store               # noqa: E402

CLIENT = os.path.join(BASE, "hexapi", "hex-api-client.js")
NODE = shutil.which("node")


def register(item):
    item("hexapi.client.offline", "Hex API client",
         "an unreachable API produces a distinct offline state and a banner "
         "that says Tier 0 still works",
         client_offline)
    item("hexapi.client.dispatch.claims", "Hex API client",
         "the client labels queued, running and terminal jobs as three "
         "DIFFERENT claims",
         client_dispatch_claims)
    item("hexapi.client.idempotent", "Hex API client",
         "the client reuses one request_id and gets the same job back",
         client_idempotent)
    item("hexapi.client.queue.fact", "Hex API client",
         "the client reports the QUEUE as a third fact, separate from API "
         "reachability and worker liveness",
         client_queue_fact)
    item("hexapi.client.timeout.bound", "Hex API client",
         "the client's default request bound is derived from the MEASURED "
         "load-latency with a stated margin, and it is overridable",
         client_timeout_bound)
    item("hexapi.client.timeout.control", "Hex API client",
         "the timeout check is not vacuous: with the bound reverted to the "
         "old 8 s value the same check FAILS",
         client_timeout_control)


class _Server:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="hexapi-client-")
        self.store = Store(os.path.join(self.dir, "hex.db"))
        handler = api.make_handler(self.store)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        time.sleep(0.2)

    def close(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)


def _node(script, server=None, client=None):
    """Run a node script against the client file.  Returns (rc, out).

    `client` selects the client file the script requires; it defaults
    to the real one and is overridden to point at a COPY by the
    mutation control.
    """
    if not NODE:
        return None, ""
    client = client or CLIENT
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False,
                                     dir=os.path.dirname(client)) as fh:
        fh.write("const HexApiClient = require(%s);\n"
                 % json.dumps(client))
        fh.write(script)
        path = fh.name
    try:
        r = subprocess.run([NODE, path], capture_output=True, text=True,
                           timeout=60)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    finally:
        os.unlink(path)


def _skip_reason():
    if not NODE:
        return "node is not available on this host"
    if not os.path.isfile(CLIENT):
        return "client file missing: %s" % CLIENT
    return None


def client_offline():
    reason = _skip_reason()
    if reason:
        from _common import skipped
        return skipped(reason)
    rc, out = _node("""
(async () => {
  const c = new HexApiClient({base:'http://127.0.0.1:9997', timeoutMs:1500});
  try { await c.health(); console.log('RESOLVED'); }
  catch (e) { console.log('THREW:' + e.kind); }
  console.log('state:' + c.state);
  const b = c.statusBanner();
  console.log('severity:' + b.severity);
  console.log('title:' + b.title);
  console.log('canSubmitJobs:' + b.canSubmitJobs);
  try {
    await c.submitJob({case_id:'x', tool_id:'g1.pe_info', request_id:'off-1'});
    console.log('SUBMIT_RESOLVED');
  } catch (e) {
    console.log('submit:' + e.kind + ':' + e.dispatchUnknown + ':' + e.requestId);
  }
})().catch(e => { console.log('FATAL:' + e.message); process.exit(1); });
""")
    lines = ["$ node (offline probe)", "rc=%d" % rc, out.strip()]
    ok = rc == 0
    # The state must be the distinct offline state, not a generic error.
    ok = ok and "state:api-unreachable" in out
    # The banner must say Tier 0 still works AND that tasks are not sent.
    ok = ok and "Tier 0 local analysis is available" in out
    ok = ok and "server tasks are not being sent" in out
    ok = ok and "severity:error" in out
    # Submission must be disabled while offline.
    ok = ok and "canSubmitJobs:false" in out
    # A failed submit must be marked dispatch-unknown, not a clean rejection.
    # The script prints "<kind>:<dispatchUnknown>:<requestId>".
    ok = ok and "submit:network:true:off-1" in out
    if not ok:
        lines.append("VIOLATION: the offline path is not honest")
    return ok, "\n".join(lines)


def client_dispatch_claims():
    reason = _skip_reason()
    if reason:
        from _common import skipped
        return skipped(reason)
    srv = _Server()
    try:
        rc, out = _node("""
(async () => {
  const c = new HexApiClient({base:'http://127.0.0.1:%d'});
  const cs = await c.createCase({title:'Client Claims'});
  const j = await c.submitJob({case_id: cs.id, tool_id:'g1.pe_info',
                                request_id:'claims-1'});
  console.log('queued:' + c.jobLabel(j.job));
  console.log('terminal:' + c.isTerminal(j.job));
  console.log('state:' + j.job.state);
})().catch(e => { console.log('FATAL:' + e.message); process.exit(1); });
""" % srv.port)
        lines = ["$ node (dispatch claims)", "rc=%d" % rc, out.strip()]
        ok = rc == 0
        ok = ok and "state:queued" in out
        # A queued job is NOT terminal, and its label must say "dispatched"
        # rather than "running" or "complete".
        ok = ok and "terminal:false" in out
        ok = ok and "Dispatched (queued)" in out
        ok = ok and "not yet running" in out
        if not ok:
            lines.append("VIOLATION: a queued job is described as something "
                         "it is not")
        return ok, "\n".join(lines)
    finally:
        srv.close()


def client_idempotent():
    reason = _skip_reason()
    if reason:
        from _common import skipped
        return skipped(reason)
    srv = _Server()
    try:
        rc, out = _node("""
(async () => {
  const c = new HexApiClient({base:'http://127.0.0.1:%d'});
  const cs = await c.createCase({title:'Client Idem'});
  const a = await c.submitJob({case_id: cs.id, tool_id:'g1.pe_info',
                                request_id:'idem-1'});
  const b = await c.submitJob({case_id: cs.id, tool_id:'g1.pe_info',
                                request_id:'idem-1'});
  console.log('same:' + (a.job.id === b.job.id));
  console.log('replay:' + b.idempotentReplay);
  console.log('id:' + a.job.id);
  const found = await c.findJobByRequest('idem-1');
  console.log('found:' + (found && found.id));
})().catch(e => { console.log('FATAL:' + e.message); process.exit(1); });
""" % srv.port)
        lines = ["$ node (idempotency)", "rc=%d" % rc, out.strip()]
        ok = rc == 0
        ok = ok and "same:true" in out
        ok = ok and "replay:true" in out
        # The lookup by request_id must return the SAME job id.
        job_id = ""
        for line in out.split("\n"):
            if line.startswith("id:"):
                job_id = line[3:].strip()
        found = ""
        for line in out.split("\n"):
            if line.startswith("found:"):
                found = line[6:].strip()
        lines.append("submitted id=%s  found by request_id=%s"
                     % (job_id, found))
        ok = ok and bool(job_id) and found == job_id
        if not ok:
            lines.append("VIOLATION: the client did not get one job for one "
                         "request_id")
        return ok, "\n".join(lines)
    finally:
        srv.close()


def client_queue_fact():
    """The client must carry the QUEUE as a third fact.

    "The API is down", "the worker is down" and "the queue is deep" are
    three different problems.  A client that reports only the first two
    forces the page to guess about the third -- and a page that guesses
    says "everything is fine" over a backed-up queue.

    The backlog must also NOT change whether a job can be submitted: a
    deep queue is a note, not a refusal.
    """
    reason = _skip_reason()
    if reason:
        from _common import skipped
        return skipped(reason)
    srv = _Server()
    try:
        rc, out = _node("""
(async () => {
  const c = new HexApiClient({base:'http://127.0.0.1:%d'});
  const h = await c.health();
  console.log('state:' + c.state);
  console.log('worker:' + h.workerAvailable);
  console.log('queued:' + h.queue.queued);
  console.log('running:' + h.queue.running);
  const b0 = c.statusBanner();
  console.log('banner0:' + b0.title);
  console.log('submit0:' + b0.canSubmitJobs);
  const cs = await c.createCase({title:'Client Queue'});
  await c.submitJob({case_id: cs.id, tool_id:'g1.pe_info', request_id:'q-1'});
  const h2 = await c.health();
  console.log('queued2:' + h2.queue.queued);
  const b1 = c.statusBanner();
  console.log('banner1:' + b1.title);
  console.log('submit1:' + b1.canSubmitJobs);
  console.log('severity1:' + b1.severity);
})().catch(e => { console.log('FATAL:' + e.message); process.exit(1); });
""" % srv.port)
        lines = ["$ node (queue fact)", "rc=%d" % rc, out.strip()]
        ok = rc == 0
        # The three facts must be separately readable.
        ok = ok and "state:api-unreachable" not in out  # reachable now
        ok = ok and "worker:false" in out   # no worker on this harness
        ok = ok and "queued:0" in out
        ok = ok and "running:0" in out
        # After a submit, the queue count must MOVE.
        ok = ok and "queued2:1" in out
        # And the banner must mention the backlog without blocking submits.
        ok = ok and "1 job(s) queued" in out
        ok = ok and "submit1:true" in out
        if not ok:
            lines.append("VIOLATION: the client does not report the queue "
                         "as a fact separate from API and worker readiness")
        return ok, "\n".join(lines)
    finally:
        srv.close()


# ------------------------------------------------------- the request bound

#: The measured worst-case total (createCase + submitJob) at the highest
#: host load measured on 2026-12-12.  See the client's own comment for
#: the whole table.  This constant is the MEASUREMENT; the bound is
#: derived from it below, so the two cannot drift apart silently.
MEASURED_WORST_TOTAL_MS = 12225

#: The margin the derived bound carries over the measurement.
TIMEOUT_MARGIN = 3


def _timeout_requirements():
    """What the bound must satisfy, read from the client itself.

    The bound must be:
      1. at least MARGIN x the measured worst case;
      2. strictly greater than the OLD bound (8000 ms), which is the
         value that was measured FAILING at load 273;
      3. overridable -- the constructor's option must win.
    """
    return [
        ("the bound covers the measured worst case with a margin",
         MEASURED_WORST_TOTAL_MS * TIMEOUT_MARGIN),
        ("the bound is above the old 8 s value that was measured failing",
         8000),
    ]


def _client_default_timeout_ms(client=CLIENT):
    """Read the client's own default, out of the file it lives in.

    The value is read by RUNNING node against the client, not by
    grepping the source: a grep proves the source says a number, not
    that the running client uses it.

    `client` may point at a COPY -- that is how the control runs THIS
    function against a mutated client instead of re-implementing the
    rule.
    """
    script = """
console.log('default:' + HexApiClient.DEFAULT_TIMEOUT_MS);
const a = new HexApiClient({base:'http://127.0.0.1:9997'});
console.log('instance:' + a.timeoutMs);
const b = new HexApiClient({base:'http://127.0.0.1:9997', timeoutMs:1234});
console.log('override:' + b.timeoutMs);
globalThis.HEX_API_TIMEOUT_MS = 4321;
const c = new HexApiClient({base:'http://127.0.0.1:9997'});
console.log('global:' + c.timeoutMs);
delete globalThis.HEX_API_TIMEOUT_MS;
"""
    rc, out = _node(script, client=client)
    vals = {}
    for line in (out or "").splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            vals[k.strip()] = v.strip()
    return rc, out, vals


def client_timeout_bound(client=None):
    """The default bound is derived, has margin, and is overridable.

    MEASURED 2026-12-12: the client's default was 8000 ms while the
    MEASURED worst-case total for the two calls the client makes was
    12225 ms at host load 192.7 -- and the item
    `hexapi.client.dispatch.claims` failed with
    `FATAL:timeout after 8000ms` at load 273.  The bound had NEGATIVE
    margin.

    The new bound is derived from the measurement: MEASURED_WORST_TOTAL_MS
    x TIMEOUT_MARGIN, and it must be overridable so a caller with a
    different budget can set its own.
    """
    reason = _skip_reason()
    if reason:
        from _common import skipped
        return skipped(reason)
    lines = []
    problems = []

    rc, out, vals = _client_default_timeout_ms(client)
    lines.append("$ node (read the client's default bound%s)"
                 % ("" if client is None else " -- the mutated COPY"))
    lines.append("rc=%d  %s" % (rc, (out or "").strip().replace("\n", " | ")))
    if rc != 0:
        return False, "\n".join(lines + ["VIOLATION: node could not read "
                                         "the client's default bound"])

    try:
        default_ms = int(vals.get("default", ""))
        instance_ms = int(vals.get("instance", ""))
        override_ms = int(vals.get("override", ""))
        global_ms = int(vals.get("global", ""))
    except (KeyError, ValueError):
        return False, "\n".join(lines + [
            "VIOLATION: node did not answer with four numbers: %r"
            % (out or "")])

    lines.append("  default bound               : %d ms" % default_ms)
    lines.append("  an instance uses it         : %d ms" % instance_ms)
    lines.append("  the constructor overrides it: %d ms" % override_ms)
    lines.append("  a global overrides it       : %d ms" % global_ms)

    if instance_ms != default_ms:
        problems.append("an instance does not use the default bound "
                        "(%d vs %d)" % (instance_ms, default_ms))
    if override_ms != 1234:
        problems.append("the constructor's timeoutMs does NOT override the "
                        "default (got %d)" % override_ms)
    if global_ms != 4321:
        problems.append("HEX_API_TIMEOUT_MS does NOT override the default "
                        "(got %d)" % global_ms)

    # The margin, checked against the MEASUREMENT and not against a
    # number typed here.
    for what, need in _timeout_requirements():
        ok = default_ms >= need
        lines.append("  %-52s need>=%d  have=%d  %s"
                     % (what, need, default_ms, "OK" if ok else "VIOLATION"))
        if not ok:
            problems.append("%s: the bound is %d ms, needs >= %d ms"
                            % (what, default_ms, need))
    # And the derived bound must be EXACTLY the measured x the margin,
    # so the derivation is the thing being checked and not a number
    # that happens to be big enough.
    expected = MEASURED_WORST_TOTAL_MS * TIMEOUT_MARGIN
    lines.append("  the bound is the measurement x the margin: %d x %d = %d"
                 % (MEASURED_WORST_TOTAL_MS, TIMEOUT_MARGIN, expected))
    if default_ms != expected:
        problems.append("the bound %d is not the derived value %d "
                        "(measured %d x margin %d)"
                        % (default_ms, expected, MEASURED_WORST_TOTAL_MS,
                           TIMEOUT_MARGIN))

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def client_timeout_control():
    """The check must be ABLE to fail: revert the bound and it must.

    The mutation is applied to a COPY of the client -- the shared file is
    never modified, because the workbench page and another window may be
    reading it.

    The control calls `client_timeout_bound` ITSELF, against the
    mutated copy.  Re-implementing the rule here would prove this
    function, not the item it is meant to control.
    """
    lines = []
    problems = []

    with tempfile.TemporaryDirectory(prefix="w12-client-control-") as tmp:
        mutated = os.path.join(tmp, "hex-api-client.js")
        shutil.copy(CLIENT, mutated)
        with open(mutated) as fh:
            src = fh.read()
        # THE MUTATION: put the old bound back.  The literal is matched
        # by PATTERN, not by a typed-in value, so the control keeps
        # working when the bound is re-derived.
        reverted, nsub = re.subn(r"var DEFAULT_TIMEOUT_MS = \d+;",
                                 "var DEFAULT_TIMEOUT_MS = 8000;", src)
        if nsub != 1:
            lines.append("VIOLATION: the mutation did not apply -- found %d "
                         "declarations of DEFAULT_TIMEOUT_MS, expected 1"
                         % nsub)
            return False, "\n".join(lines)
        with open(mutated, "w") as fh:
            fh.write(reverted)
        lines.append("  the mutation reverted the bound to 8 s in a COPY")

        # THE INSTRUMENT, against the mutated copy.
        ok, detail = client_timeout_bound(client=mutated)
        lines.append("  the bound item against the mutated copy: %s"
                     % ("PASS" if ok else "FAIL"))
        for ln in (detail or "").splitlines():
            lines.append("    | %s" % ln)

        # The whole point: with the old bound the requirement MUST be
        # violated, i.e. the instrument must fail.  If the reverted
        # bound still satisfied the requirement, the instrument would
        # prove nothing.
        if ok:
            problems.append("CONTROL FAILED: the instrument PASSED against "
                            "the reverted bound, so it cannot tell the two "
                            "apart")
        else:
            lines.append("    -> the instrument FAILED against the reverted "
                         "bound, so it bites")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
