"""The Hex workbench case/job API.

Guards the five claims the design doc makes about the API, each of which
is a thing that can silently be false:

  1. A case is DURABLE.  Its record, its walkthrough answers and its
     activity survive an API restart.
  2. A job is TRACKABLE.  It goes queued -> running -> terminal, and every
     transition is on the activity feed.
  3. A job is IDEMPOTENT.  The same request_id twice yields ONE job.
  4. A job is HONEST.  A timeout and a malformed parameter produce a
     failure, never a success.  A task-file receipt is not a job.
  5. The TOOLS are BOUNDED.  A job runs a registered adapter with
     validated parameters -- never a browser-supplied shell string -- and
     produces a receipt with artifact hashes.

Every item here runs in-process against a temporary database.  No live
service, no network, no external dependency -- the same rule the rest of
the suite follows.
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)

from hexapi import api, heartbeat, registry, worker   # noqa: E402
from hexapi.store import Store                        # noqa: E402


# ------------------------------------------------------------------ setup


class Harness:
    """A temporary store plus a live HTTP server on an ephemeral port."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="hexapi-test-")
        self.db = os.path.join(self.dir, "hex.db")
        self.artifacts = os.path.join(self.dir, "artifacts")
        # The heartbeat path MUST be isolated per harness.  The default
        # path is shared with the real worker on this host, so a test that
        # read it would measure THAT worker's liveness instead of its
        # own -- and would report "worker available" with no worker of its
        # own running.  The isolation is what makes the assertion below
        # mean what it says.
        self.heartbeat_path = os.path.join(self.dir, "worker.heartbeat")
        self.store = Store(self.db)
        handler = api.make_handler(
            self.store,
            artifacts_root=self.artifacts,
            worker_heartbeat=lambda: heartbeat.age_seconds(
                self.heartbeat_path))
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        time.sleep(0.2)

    def close(self):
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)

    def req(self, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        r = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as ex:
            return ex.code, json.loads(ex.read().decode("utf-8"))


def register(item):
    item("hexapi.case.durable", "Hex API",
         "a case, its walkthrough answers and its activity survive a restart",
         case_durable)
    item("hexapi.case.create", "Hex API",
         "a case is created with a stable id, a version and a timestamp",
         case_create)
    item("hexapi.walkthrough.persisted", "Hex API",
         "walkthrough answers persist with updated_at, actor and version",
         walkthrough_persisted)
    item("hexapi.job.idempotent", "Hex API",
         "the same request_id twice yields ONE job, not two",
         job_idempotent)
    item("hexapi.job.lifecycle", "Hex API",
         "a job goes queued -> running -> succeeded, and every transition "
         "is on the activity feed",
         job_lifecycle)
    item("hexapi.job.timeout.fails", "Hex API",
         "a job that exceeds its timeout is recorded as FAILED, not succeeded",
         job_timeout_fails)
    item("hexapi.job.badparams.rejected", "Hex API",
         "a malformed parameter is rejected at submit and NO job is queued",
         job_badparams_rejected)
    item("hexapi.job.targetkind.rejected", "Hex API",
         "a tool that accepts only files rejects a directory target",
         job_targetkind_rejected)
    item("hexapi.job.receipt.hashed", "Hex API",
         "a completed job carries artifact paths and SHA-256 hashes",
         job_receipt_hashed)
    item("hexapi.job.cancel", "Hex API",
         "a queued job can be cancelled, and cancelling twice does not "
         "rewrite the outcome",
         job_cancel)
    item("hexapi.case.version.conflict", "Hex API",
         "a stale case update is rejected with 409 and changes NOTHING",
         case_version_conflict)
    item("hexapi.task.receipt.not.job", "Hex API",
         "POST /api/task returns a queue RECEIPT, explicitly not a dispatch",
         task_receipt_not_job)
    item("hexapi.health.independent", "Hex API",
         "health reports API, storage and worker readiness independently",
         health_independent)
    item("hexapi.registry.bounded", "Hex API",
         "the tool registry has no path where a caller string becomes a shell "
         "command",
         registry_bounded)
    item("hexapi.catalog.provenance", "Hex API",
         "every walkthrough gate cites the note its criteria came from",
         catalog_provenance)
    item("hexapi.cors.allowlist", "Hex API",
         "CORS is restricted to an explicit origin list when one is given",
         cors_allowlist)
    item("hexapi.health.queue.state", "Hex API",
         "health reports the QUEUE state as a fact separate from API and "
         "worker readiness",
         health_queue_state)
    item("hexapi.job.timeout.kills.tree", "Hex API",
         "a timeout kills the adapter's whole process tree, not just the "
         "wrapper",
         job_timeout_kills_tree)
    item("hexapi.catalog.range.note", "Hex API",
         "the catalog serves the R1/R5/R6 range caveat and flags the "
         "range-only gates",
         catalog_range_note)
    item("hexapi.catalogue.count.pinned", "Hex API",
         "the tool catalogue's count is DERIVED from the catalogue file, and "
         "every catalogue name is rejected as a runnable tool",
         catalogue_count_pinned)
    item("hexapi.state.documents.fetchable", "Hex API",
         "every document /api/state lists is fetchable by its own name, "
         "and the note fetch cannot escape the platform tree",
         state_documents_are_fetchable)
    item("hexapi.g6.enumeration.triage.runs", "Hex API",
         "the G6 enumeration triage runs through the API and produces a "
         "triage report whose findings are in the three states; the "
         "enumeration text is attacker-controlled, so the job runs in the "
         "sandbox",
         g6_enumeration_triage_runs)
    item("hexapi.g6.ctem.engine.runs", "Hex API",
         "the G6 CTEM loop engine runs through the API and produces a "
         "report whose stages ran in order, whose verdicts are in the "
         "three states, and whose UNDETERMINED findings raised no action",
         g6_ctem_engine_runs)
    item("hexapi.g6.web.coordinator.runs", "Hex API",
         "the G6 web coordinator runs through the API against a real "
         "target and produces a report whose results are in the three "
         "states, whose durable model is written, and whose own "
         "requests were all GET/HEAD -- it fired no payload",
         g6_web_coordinator_runs)


# ------------------------------------------------------------------ items


def case_create():
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases",
                         {"title": "Demo Case", "notes": "n"})
        lines = ["POST /api/cases -> %d" % st]
        if st != 201:
            lines.append("expected 201, got %d" % st)
            lines.append(json.dumps(body)[:400])
            return False, "\n".join(lines)
        case = body["case"]
        lines.append("case id=%s version=%s status=%s created_at=%s"
                     % (case["id"], case["version"], case["status"],
                        case["created_at"]))
        ok = bool(case["id"]) and case["version"] == 1 \
            and case["status"] == "open" and case["created_at"]
        if not ok:
            lines.append("VIOLATION: malformed case record")
        # A second case must not collide with the first.
        st2, body2 = h.req("POST", "/api/cases", {"title": "Demo Case"})
        lines.append("second case id=%s (distinct=%s)"
                     % (body2["case"]["id"],
                        body2["case"]["id"] != case["id"]))
        ok = ok and body2["case"]["id"] != case["id"]
        return ok, "\n".join(lines)
    finally:
        h.close()


def case_durable():
    """The store must survive the process that wrote it."""
    d = tempfile.mkdtemp(prefix="hexapi-durable-")
    try:
        db = os.path.join(d, "hex.db")
        s1 = Store(db)
        case = s1.create_case("Durable Case", notes="keep me")
        s1.set_walkthrough(case["id"], "G0.intake.hashed", "true",
                            actor="analyst")
        j, _ = s1.submit_job("durable-req", case["id"], "g1.pe_info", {})

        # A SECOND store object on the same file == a restart.
        s2 = Store(db)
        got = s2.get_case(case["id"])
        answers = s2.get_walkthrough(case["id"])
        job = s2.get_job(j["id"])
        activity = s2.list_activity(case_id=case["id"])

        lines = ["case after restart: %s" % (got and got["id"]),
                 "title=%s notes=%s" % (got and got["title"],
                                        got and got["notes"]),
                 "walkthrough answers: %d" % len(answers),
                 "job: %s state=%s" % (job and job["id"], job and job["state"]),
                 "activity entries: %d" % len(activity)]
        ok = (got is not None and got["title"] == "Durable Case"
              and got["notes"] == "keep me"
              and len(answers) == 1 and answers[0]["answer"] == "true"
              and job is not None and job["state"] == "queued"
              and len(activity) >= 3)
        if not ok:
            lines.append("VIOLATION: state did not survive the restart")
        return ok, "\n".join(lines)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def walkthrough_persisted():
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {"title": "WT Case"})
        cid = body["case"]["id"]
        st, _ = h.req("PUT", "/api/cases/%s/walkthrough" % cid,
                      {"item_id": "G0.intake.hashed", "answer": "true",
                       "actor": "analyst"})
        st, body = h.req("GET", "/api/cases/%s/walkthrough" % cid)
        answers = body["answers"]
        lines = ["PUT -> %d, GET -> %d, answers=%d" % (st, st, len(answers))]
        ok = len(answers) == 1
        if ok:
            a = answers[0]
            lines.append("item=%s answer=%s actor=%s updated_at=%s version=%s"
                         % (a["item_id"], a["answer"], a["actor"],
                            a["updated_at"], a["version"]))
            ok = (a["item_id"] == "G0.intake.hashed" and a["answer"] == "true"
                  and a["actor"] == "analyst" and bool(a["updated_at"])
                  and a["version"] == 1)
        # An unknown item must be rejected -- the server owns the catalog.
        st, body = h.req("PUT", "/api/cases/%s/walkthrough" % cid,
                         {"item_id": "NOT.A.REAL.ITEM", "answer": "x"})
        lines.append("unknown item -> %d %s" % (st, body.get("error", "")[:60]))
        ok = ok and st == 400
        # A missing case must 404, not 500.
        st, _ = h.req("GET", "/api/cases/no-such-case/walkthrough")
        lines.append("missing case -> %d" % st)
        ok = ok and st == 404
        return ok, "\n".join(lines)
    finally:
        h.close()


def job_idempotent():
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {"title": "Idem Case"})
        cid = body["case"]["id"]
        payload = {"request_id": "req-abc-123", "case_id": cid,
                   "tool_id": "g1.pe_info"}
        st1, b1 = h.req("POST", "/api/jobs", payload)
        st2, b2 = h.req("POST", "/api/jobs", payload)
        lines = ["first -> %d id=%s created=%s"
                 % (st1, b1.get("job", {}).get("id"), b1.get("created")),
                 "second -> %d id=%s created=%s replay=%s"
                 % (st2, b2.get("job", {}).get("id"), b2.get("created"),
                    b2.get("idempotent_replay"))]
        ok = (st1 == 201 and b1["created"] is True
              and st2 == 200 and b2["created"] is False
              and b1["job"]["id"] == b2["job"]["id"])
        if not ok:
            lines.append("VIOLATION: the idempotency key did not hold")
        # Exactly ONE job may exist for that case.
        st, body = h.req("GET", "/api/jobs?case_id=%s" % cid)
        lines.append("jobs for the case: %d" % body["count"])
        ok = ok and body["count"] == 1
        # And it must be findable by its request id.
        st, body = h.req("GET", "/api/jobs/by-request/req-abc-123")
        lines.append("lookup by request_id -> %d id=%s"
                     % (st, body.get("job", {}).get("id")))
        ok = ok and st == 200 and body["job"]["id"] == b1["job"]["id"]
        return ok, "\n".join(lines)
    finally:
        h.close()


def job_lifecycle():
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {
            "title": "Lifecycle Case",
            "target": {"path": os.path.join(BASE, "work", "samples",
                                            "OpenConsole.exe"),
                       "name": "OpenConsole.exe"}})
        cid = body["case"]["id"]
        st, b = h.req("POST", "/api/jobs",
                      {"request_id": "lc-1", "case_id": cid,
                       "tool_id": "g1.pe_info"})
        jid = b["job"]["id"]
        lines = ["submitted -> %d id=%s state=%s"
                 % (st, jid, b["job"]["state"])]
        ok = st == 201 and b["job"]["state"] == "queued"
        if not ok:
            lines.append("VIOLATION: a new job is not queued")
            return False, "\n".join(lines)

        # The job must be VISIBLE while queued, before any worker runs.
        st, b2 = h.req("GET", "/api/jobs/%s" % jid)
        lines.append("before worker: state=%s" % b2["job"]["state"])
        ok = ok and b2["job"]["state"] == "queued"

        worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                     heartbeat_path=h.heartbeat_path)

        st, b3 = h.req("GET", "/api/jobs/%s" % jid)
        job = b3["job"]
        lines.append("after worker: state=%s exit=%s"
                     % (job["state"], (job["result"] or {}).get("exit_code")))
        ok = ok and job["state"] == "succeeded"

        # Every transition must be on the activity feed.
        st, b4 = h.req("GET", "/api/activity?case_id=%s" % cid)
        kinds = [a["kind"] for a in b4["activity"]]
        lines.append("activity kinds: %s" % kinds)
        for want in ("job.queued", "job.running", "job.succeeded"):
            ok = ok and (want in kinds)
        if not ok:
            lines.append("VIOLATION: a transition is missing from the feed")
        return ok, "\n".join(lines)
    finally:
        h.close()


def job_timeout_fails():
    """A hanging adapter must be killed and recorded as a failure."""
    tool = registry.get("g1.pe_info")
    original_adapter, original_timeout = tool.adapter, tool.timeout
    try:
        import threading as _t

        def hang(tool_, params, target, outdir):
            # Block past the timeout; the runner must kill us.
            _t.Event().wait(120)
            return {"summary": "unreachable", "stdout": "", "stderr": "",
                    "exit_code": 0}

        tool.adapter = hang
        tool.timeout = 1
        h = Harness()
        try:
            st, body = h.req("POST", "/api/cases", {
                "title": "Timeout Case",
                "target": {"path": os.path.join(BASE, "work", "samples",
                                                "OpenConsole.exe"),
                           "name": "OpenConsole.exe"}})
            cid = body["case"]["id"]
            st, b = h.req("POST", "/api/jobs",
                          {"request_id": "to-1", "case_id": cid,
                           "tool_id": "g1.pe_info"})
            jid = b["job"]["id"]
            t0 = time.time()
            worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                     heartbeat_path=h.heartbeat_path)
            elapsed = time.time() - t0
            st, b3 = h.req("GET", "/api/jobs/%s" % jid)
            job = b3["job"]
            lines = ["state=%s exit=%s wall=%.1fs"
                     % (job["state"], (job["result"] or {}).get("exit_code"),
                        elapsed)]
            ok = job["state"] == "failed"
            if not ok:
                lines.append("VIOLATION: a timed-out job was NOT recorded as "
                             "failed")
            if elapsed > 20:
                lines.append("VIOLATION: the timeout did not actually bound "
                             "the run (%.1fs)" % elapsed)
                ok = False
            # A timeout must not be silent: it must carry an error.
            ok = ok and bool(job["error"])
            lines.append("error=%r" % (job["error"],))
            return ok, "\n".join(lines)
        finally:
            h.close()
    finally:
        tool.adapter = original_adapter
        tool.timeout = original_timeout


def job_badparams_rejected():
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {"title": "BadParams"})
        cid = body["case"]["id"]
        st, body = h.req("POST", "/api/jobs",
                         {"request_id": "bp-1", "case_id": cid,
                          "tool_id": "g2.secret_hunt",
                          "params": {"min_len": "not-an-integer"}})
        lines = ["POST /api/jobs -> %d" % st]
        ok = st == 400
        if ok:
            lines.append("error=%s" % body.get("error"))
            ok = "min_len" in (body.get("error") or "")
        # NO job may have been queued -- a rejected request leaves nothing.
        st, body = h.req("GET", "/api/jobs?case_id=%s" % cid)
        lines.append("jobs queued for the case: %d" % body["count"])
        ok = ok and body["count"] == 0
        if body["count"] != 0:
            lines.append("VIOLATION: a rejected request still queued a job")
        # An unknown parameter is rejected too.
        st, body = h.req("POST", "/api/jobs",
                         {"request_id": "bp-2", "case_id": cid,
                          "tool_id": "g2.secret_hunt",
                          "params": {"shell_command": "rm -rf /"}})
        lines.append("unknown param -> %d %s" % (st, body.get("error", "")[:70]))
        ok = ok and st == 400
        # An unknown tool is rejected.
        st, body = h.req("POST", "/api/jobs",
                         {"request_id": "bp-3", "case_id": cid,
                          "tool_id": "not.a.tool"})
        lines.append("unknown tool -> %d" % st)
        ok = ok and st == 400
        return ok, "\n".join(lines)
    finally:
        h.close()


def job_targetkind_rejected():
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {
            "title": "Kind Case",
            "target": {"path": "/tmp", "name": "tmp"}})
        cid = body["case"]["id"]
        st, body = h.req("POST", "/api/jobs",
                         {"request_id": "tk-1", "case_id": cid,
                          "tool_id": "g1.pe_info"})
        lines = ["directory target for a file-only tool -> %d" % st]
        ok = st == 400
        lines.append("error=%s" % body.get("error"))
        ok = ok and "directory" in (body.get("error") or "")
        st, body = h.req("GET", "/api/jobs?case_id=%s" % cid)
        ok = ok and body["count"] == 0
        return ok, "\n".join(lines)
    finally:
        h.close()


def job_receipt_hashed():
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {
            "title": "Receipt Case",
            "target": {"path": os.path.join(BASE, "work", "samples",
                                            "OpenConsole.exe"),
                       "name": "OpenConsole.exe"}})
        cid = body["case"]["id"]
        st, b = h.req("POST", "/api/jobs",
                      {"request_id": "rc-1", "case_id": cid,
                       "tool_id": "g1.pe_info"})
        jid = b["job"]["id"]
        worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                     heartbeat_path=h.heartbeat_path)
        st, b3 = h.req("GET", "/api/jobs/%s" % jid)
        job = b3["job"]
        arts = job["artifacts"]
        lines = ["state=%s artifacts=%d" % (job["state"], len(arts))]
        ok = job["state"] == "succeeded" and len(arts) >= 1
        for a in arts:
            lines.append("  %s %s bytes sha256=%s"
                         % (a["kind"], a["size"], a["sha256"][:16]))
            ok = ok and len(a["sha256"]) == 64 and a["size"] >= 0
        # The artifact must actually be on disk and must hash to the
        # recorded value -- a receipt that names a hash of nothing is a
        # false receipt.
        import hashlib
        for a in arts:
            p = os.path.join(h.artifacts, a["path"])
            if not os.path.isfile(p):
                lines.append("  MISSING ON DISK: %s" % p)
                ok = False
                continue
            digest = hashlib.sha256(open(p, "rb").read()).hexdigest()
            if digest != a["sha256"]:
                lines.append("  HASH MISMATCH: %s" % a["path"])
                ok = False
        if not ok:
            lines.append("VIOLATION: the receipt does not match the disk")
        return ok, "\n".join(lines)
    finally:
        h.close()


def job_cancel():
    """A queued job can be cancelled; a terminal job cannot be rewritten."""
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {"title": "Cancel Case"})
        cid = body["case"]["id"]
        st, b = h.req("POST", "/api/jobs",
                      {"request_id": "cx-1", "case_id": cid,
                       "tool_id": "g1.pe_info"})
        jid = b["job"]["id"]
        lines = ["queued: %s" % b["job"]["state"]]
        ok = b["job"]["state"] == "queued"
        # No worker is running in this harness, so the job is still queued.
        st, b2 = h.req("POST", "/api/jobs/%s/cancel" % jid,
                       {"reason": "analyst changed their mind",
                        "actor": "analyst"})
        lines.append("after cancel: %s (%s)"
                     % (b2["job"]["state"], b2["job"]["error"]))
        ok = ok and b2["job"]["state"] == "cancelled"
        ok = ok and "analyst changed their mind" in (b2["job"]["error"] or "")
        # Cancelling again must NOT rewrite the outcome.
        st, b3 = h.req("POST", "/api/jobs/%s/cancel" % jid, {"reason": "again"})
        lines.append("after second cancel: %s (%s)"
                     % (b3["job"]["state"], b3["job"]["error"]))
        ok = ok and b3["job"]["state"] == "cancelled"
        ok = ok and "analyst changed their mind" in (b3["job"]["error"] or "")
        # And the cancellation must be on the activity feed.
        st, b4 = h.req("GET", "/api/activity?case_id=%s" % cid)
        kinds = [a["kind"] for a in b4["activity"]]
        lines.append("activity kinds: %s" % kinds)
        ok = ok and "job.cancelled" in kinds
        return ok, "\n".join(lines)
    finally:
        h.close()


def case_version_conflict():
    """A stale write must be refused, and must change nothing.

    This is the mechanism the offline-reconciliation rule depends on: a
    client that edited a case while the API was down records the version
    it last saw, and the server refuses to silently overwrite a change it
    did not see.  The server reports the conflict; it does not pick a
    winner.
    """
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {"title": "Conflict Case"})
        cid = body["case"]["id"]
        v0 = body["case"]["version"]
        lines = ["created version=%s" % v0]
        # A write at the current version succeeds.
        st, b = h.req("PATCH", "/api/cases/%s" % cid,
                      {"notes": "first write", "expected_version": v0})
        lines.append("write at version %s -> %d, new version %s"
                     % (v0, st, b.get("case", {}).get("version")))
        ok = st == 200 and b["case"]["version"] == v0 + 1
        # The SAME (now stale) version must be refused.
        st, b2 = h.req("PATCH", "/api/cases/%s" % cid,
                       {"notes": "stale write", "expected_version": v0})
        lines.append("write at stale version %s -> %d" % (v0, st))
        ok = ok and st == 409
        ok = ok and b2.get("detail", {}).get("conflict") is True
        # And the refused write must have changed NOTHING.
        st, b3 = h.req("GET", "/api/cases/%s" % cid)
        lines.append("notes after the refused write: %r"
                     % b3["case"]["notes"])
        ok = ok and b3["case"]["notes"] == "first write"
        ok = ok and b3["case"]["version"] == v0 + 1
        if b3["case"]["notes"] != "first write":
            lines.append("VIOLATION: a refused write still changed the case")
        return ok, "\n".join(lines)
    finally:
        h.close()


def task_receipt_not_job():
    """The legacy route must not pretend a written file is a dispatch."""
    h = Harness()
    try:
        st, body = h.req("POST", "/api/task",
                         {"title": "receipt-probe", "body": "hello"})
        lines = ["POST /api/task -> %d" % st]
        ok = st == 200 and bool(body.get("file"))
        lines.append("file=%s" % body.get("file"))
        lines.append("receipt=%s dispatched=%s"
                     % (body.get("receipt"), body.get("dispatched")))
        # It must SAY it is a receipt and NOT claim to be dispatched.
        ok = ok and body.get("receipt") == "queue-receipt"
        ok = ok and body.get("dispatched") is False
        # And no job may exist for it.
        st, body2 = h.req("GET", "/api/jobs")
        lines.append("jobs in the system: %d" % body2["count"])
        ok = ok and body2["count"] == 0
        if not ok:
            lines.append("VIOLATION: the task receipt claims more than it "
                         "proves")
        return ok, "\n".join(lines)
    finally:
        h.close()


def health_independent():
    h = Harness()
    try:
        st, body = h.req("GET", "/api/health")
        lines = ["GET /api/health -> %d" % st]
        ok = st == 200
        for key in ("api_version", "storage", "worker"):
            present = key in body
            lines.append("  %s present=%s" % (key, present))
            ok = ok and present
        lines.append("  storage.writable=%s"
                     % body.get("storage", {}).get("writable"))
        lines.append("  worker.available=%s"
                     % body.get("worker", {}).get("available"))
        ok = ok and body["storage"]["writable"] is True
        # With no worker running, worker.available must be False -- NOT True
        # by default.  A health check that always says the worker is ready
        # is worse than no health check.
        ok = ok and body["worker"]["available"] is False
        if body["worker"]["available"] is not False:
            lines.append("VIOLATION: worker availability is reported True "
                         "with no worker running")
        # Now start a worker and it must become available.
        stop = threading.Event()
        th = threading.Thread(
            target=lambda: _worker_until(h, stop), daemon=True)
        th.start()
        try:
            seen = False
            for _ in range(40):
                time.sleep(0.25)
                st, body = h.req("GET", "/api/health")
                if body.get("worker", {}).get("available"):
                    seen = True
                    break
            lines.append("worker.available after starting a worker: %s" % seen)
            ok = ok and seen
            if not seen:
                lines.append("VIOLATION: a running worker was not reported")
        finally:
            stop.set()
            th.join(timeout=5)
        return ok, "\n".join(lines)
    finally:
        h.close()


def _worker_until(h, stop):
    """Run the worker loop until asked to stop."""
    wid = worker.worker_id()
    while not stop.is_set():
        try:
            heartbeat.beat(h.heartbeat_path)
        except Exception:
            pass
        job = h.store.claim_job(wid)
        if job is None:
            time.sleep(0.2)
            continue
        state, result, arts = worker.run_job(h.store, job, h.artifacts)
        h.store.finish_job(job["id"], state, result=result,
                           error=(result or {}).get("error"), artifacts=arts)


def registry_bounded():
    """No registered adapter may take a shell string from the caller.

    The check is structural: every adapter builds a fixed argv from
    validated parameters and the subprocess call is shell=False.  A
    browser-supplied string must have no route into a command line.
    """
    import inspect
    lines = ["registered tools: %d" % len(registry.tool_ids())]
    ok = len(registry.tool_ids()) > 0
    for tool in registry.all_tools():
        src = inspect.getsource(tool.adapter)
        lines.append("%-22s argv-built=%s shell=%s"
                     % (tool.tool_id, "argv" in src,
                        "shell=True" in src))
        if "shell=True" in src:
            lines.append("  VIOLATION: adapter uses shell=True")
            ok = False
    # The runner must never use a shell.
    runner_src = inspect.getsource(registry._run_tool)
    lines.append("_run_tool uses shell=False: %s" % ("shell=False" in runner_src))
    ok = ok and "shell=False" in runner_src
    # And the subprocess call must not be handed a string.
    if "shell=True" in runner_src:
        ok = False
    # A param that looks like a command must be REJECTED by validation.
    for bad in ({"shell_command": "id"}, {"cmd": "id"}, {"command": "id"}):
        try:
            registry.get("g2.secret_hunt").validate(bad, "directory", "")
            lines.append("VIOLATION: accepted %r" % bad)
            ok = False
        except registry.ValidationError:
            lines.append("rejected %r" % bad)
    return ok, "\n".join(lines)


def cors_allowlist():
    """The design doc calls out wildcard CORS for an unauthenticated
    task-writing API.  With an explicit allow-list, a cross-origin
    request from an origin that is NOT on the list must get no
    Access-Control-Allow-Origin header at all -- which is how a browser
    is told the request is not allowed."""
    d = tempfile.mkdtemp(prefix="hexapi-cors-")
    try:
        store = Store(os.path.join(d, "hex.db"))
        handler = api.make_handler(store,
                                   allowed_origins=["http://localhost:8080"])
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        time.sleep(0.2)

        def origin_for(origin):
            r = urllib.request.Request(
                "http://127.0.0.1:%d/api/health" % port)
            r.add_header("Origin", origin)
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.headers.get("Access-Control-Allow-Origin")

        allowed = origin_for("http://localhost:8080")
        denied = origin_for("http://evil.example")
        lines = ["allowed origin -> %r" % allowed,
                 "other origin   -> %r" % denied]
        ok = allowed == "http://localhost:8080"
        ok = ok and denied is None
        if not ok:
            lines.append("VIOLATION: the allow-list is not enforced")
        # The legacy default must remain a wildcard, so the existing
        # workbench client keeps working.
        handler2 = api.make_handler(store, allowed_origins=None)
        httpd2 = ThreadingHTTPServer(("127.0.0.1", 0), handler2)
        port2 = httpd2.server_address[1]
        threading.Thread(target=httpd2.serve_forever, daemon=True).start()
        time.sleep(0.2)
        r = urllib.request.Request("http://127.0.0.1:%d/api/health" % port2)
        r.add_header("Origin", "http://anything.example")
        with urllib.request.urlopen(r, timeout=10) as resp:
            legacy = resp.headers.get("Access-Control-Allow-Origin")
        lines.append("legacy default -> %r" % legacy)
        ok = ok and legacy == "*"
        httpd.shutdown()
        httpd2.shutdown()
        return ok, "\n".join(lines)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def catalog_provenance():
    """Every gate in the catalog must cite where its criteria came from."""
    prov = __import__("hexapi.walkthrough", fromlist=["x"]).provenance()
    lines = ["gates: %d" % len(prov)]
    ok = True
    for gate, info in sorted(prov.items()):
        has = bool(info["sources"])
        lines.append("%-3s items=%-3d sources=%d %s"
                     % (gate, info["count"], len(info["sources"]),
                        "ok" if has else "MISSING"))
        ok = ok and has
        ok = ok and info["count"] > 0
    # Every catalog item must belong to a gate that has a source.
    from hexapi import walkthrough as wt
    for it in wt.CATALOG:
        if it["gate"] not in prov:
            lines.append("VIOLATION: %s has no gate entry" % it["item_id"])
            ok = False
    # Every item must have a title and a hint -- an item with no criterion
    # is a checkbox with nothing behind it.
    for it in wt.CATALOG:
        if not it["title"].strip() or not it["hint"].strip():
            lines.append("VIOLATION: %s has no title or hint" % it["item_id"])
            ok = False
    lines.append("total items: %d" % wt.count())
    return ok, "\n".join(lines)


def health_queue_state():
    """The queue is a THIRD independent fact.

    "The API is down", "the worker is down" and "the queue is backed up"
    are three different problems.  A health payload that reports only the
    first two cannot tell the UI which one it is looking at, so the
    queue state has to be present and has to have real numbers in it.
    """
    h = Harness()
    try:
        st, body = h.req("GET", "/api/health")
        lines = ["GET /api/health -> %d" % st]
        ok = st == 200
        q = body.get("queue")
        lines.append("  queue present=%s" % (q is not None))
        ok = ok and isinstance(q, dict)
        if not isinstance(q, dict):
            lines.append("VIOLATION: health carries no queue state")
            return ok, "\n".join(lines)
        for key in ("queued", "running", "succeeded", "failed", "cancelled",
                    "total"):
            present = key in q
            lines.append("  queue.%-9s present=%s value=%s"
                         % (key, present, q.get(key)))
            ok = ok and present and isinstance(q.get(key), int)
        # The counts must agree with the total.
        if all(isinstance(q.get(k), int) for k in
               ("queued", "running", "succeeded", "failed", "cancelled")):
            summed = sum(q[k] for k in ("queued", "running", "succeeded",
                                        "failed", "cancelled"))
            lines.append("  sum of states=%d total=%d" % (summed, q["total"]))
            ok = ok and summed == q["total"]
            if summed != q["total"]:
                lines.append("VIOLATION: the queue states do not sum to the "
                             "total")
        # The queue state must actually MOVE: submit a job and the queued
        # count must go up.  A queue field that is always zero is no
        # better than no queue field.
        before = q["queued"]
        st, b = h.req("POST", "/api/cases", {"title": "Queue State Case"})
        cid = b["case"]["id"]
        h.req("POST", "/api/jobs", {"request_id": "qs-1", "case_id": cid,
                                    "tool_id": "g1.pe_info"})
        st, body = h.req("GET", "/api/health")
        after = body.get("queue", {}).get("queued")
        lines.append("  queued before=%s after submit=%s" % (before, after))
        ok = ok and after == before + 1
        if after != before + 1:
            lines.append("VIOLATION: the queue count did not move when a job "
                         "was submitted")
        # And the three facts must be independently readable: the worker
        # flag must still be False even though the API is up and the queue
        # has work in it.
        lines.append("  worker.available=%s (no worker running)"
                     % body.get("worker", {}).get("available"))
        ok = ok and body.get("worker", {}).get("available") is False
        return ok, "\n".join(lines)
    finally:
        h.close()


def job_timeout_kills_tree():
    """A timeout must kill the adapter's WHOLE process tree.

    The first version of the timeout killed only the adapter wrapper, so
    the tool it had started kept running as an orphan with no owner and
    no timeout.  The job was correctly recorded as `failed`, but the
    process outlived it -- which is the same defect wearing a hat: the
    bound was advisory for anything the adapter spawned.

    This test spawns an adapter that starts a CHILD of its own, and
    asserts that neither the wrapper nor the child survives.
    """
    tool = registry.get("g1.pe_info")
    original_adapter, original_timeout = tool.adapter, tool.timeout
    marker = tempfile.mkdtemp(prefix="hexapi-tree-")
    child_pid_file = os.path.join(marker, "child.pid")
    try:
        def spawn_child_and_hang(tool_, params, target, outdir):
            # The adapter starts a child that would outlive a
            # wrapper-only kill, then hangs.
            import subprocess
            with open(child_pid_file, "w") as fh:
                fh.write(str(os.getpid()))
            proc = subprocess.Popen(
                [sys.executable, "-c",
                 "import time,sys; sys.stdout.write('x'); "
                 "sys.stdout.flush(); time.sleep(300)"])
            with open(os.path.join(marker, "grandchild.pid"), "w") as fh:
                fh.write(str(proc.pid))
            import threading as _t
            _t.Event().wait(120)
            return {"summary": "unreachable", "stdout": "", "stderr": "",
                    "exit_code": 0}

        tool.adapter = spawn_child_and_hang
        tool.timeout = 2
        h = Harness()
        try:
            st, body = h.req("POST", "/api/cases", {
                "title": "Tree Kill Case",
                "target": {"path": os.path.join(BASE, "work", "samples",
                                                "OpenConsole.exe")}})
            cid = body["case"]["id"]
            st, b = h.req("POST", "/api/jobs",
                          {"request_id": "tree-1", "case_id": cid,
                           "tool_id": "g1.pe_info"})
            jid = b["job"]["id"]
            t0 = time.time()
            worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                        heartbeat_path=h.heartbeat_path)
            elapsed = time.time() - t0
            st, b3 = h.req("GET", "/api/jobs/%s" % jid)
            job = b3["job"]
            lines = ["state=%s exit=%s wall=%.1fs"
                     % (job["state"], (job["result"] or {}).get("exit_code"),
                        elapsed)]
            ok = job["state"] == "failed"
            if not ok:
                lines.append("VIOLATION: a timed-out job was not failed")
            # The point of the test: the processes must be GONE.
            time.sleep(1.0)
            for label, path in (("wrapper", child_pid_file),
                                ("grandchild",
                                 os.path.join(marker, "grandchild.pid"))):
                if not os.path.exists(path):
                    lines.append("%s pid file missing -- adapter never ran"
                                 % label)
                    ok = False
                    continue
                with open(path) as fh:
                    pid = int(fh.read().strip())
                alive = _pid_alive(pid)
                lines.append("%s pid=%s alive=%s" % (label, pid, alive))
                if alive:
                    lines.append("VIOLATION: the %s process survived the "
                                 "timeout" % label)
                    ok = False
                    _kill_pid(pid)
            return ok, "\n".join(lines)
        finally:
            h.close()
    finally:
        tool.adapter = original_adapter
        tool.timeout = original_timeout
        shutil.rmtree(marker, ignore_errors=True)


def _pid_alive(pid):
    """Is this pid a live process?"""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _kill_pid(pid):
    try:
        os.kill(pid, 9)
    except OSError:
        pass


def catalog_range_note():
    """The R1/R5/R6 caveat must be SERVED, not just written in a docstring.

    R1, R5 and R6 are named in the platform's own documents only as part
    of the range "R1-R6"; their individual subjects are not spelled out
    anywhere on this host.  A client that renders these items without
    saying so is presenting an inference as a documented rubric, so the
    caveat has to be in the payload.
    """
    h = Harness()
    try:
        st, body = h.req("GET", "/api/walkthrough/catalog")
        lines = ["GET /api/walkthrough/catalog -> %d" % st]
        ok = st == 200
        note = body.get("range_note")
        lines.append("  range_note present=%s" % bool(note))
        ok = ok and bool(note)
        if note:
            lines.append("  range_note=%r" % note[:160])
        rng = body.get("range_only_gates")
        lines.append("  range_only_gates=%s" % (rng,))
        ok = ok and isinstance(rng, list) and "R1" in rng and "R5" in rng \
            and "R6" in rng
        prov = body.get("provenance") or {}
        for gate in ("R1", "R5", "R6"):
            flagged = prov.get(gate, {}).get("range_only")
            lines.append("  %s range_only=%s" % (gate, flagged))
            ok = ok and flagged is True
            if flagged is not True:
                lines.append("VIOLATION: %s is not flagged range_only" % gate)
        # A gate that IS documented by name must NOT be flagged.
        for gate in ("R2", "R3", "R4"):
            flagged = prov.get(gate, {}).get("range_only")
            lines.append("  %s range_only=%s" % (gate, flagged))
            ok = ok and flagged is False
            if flagged is not False:
                lines.append("VIOLATION: %s is wrongly flagged range_only"
                             % gate)
        # The item count is a CLAIM: it must be 51 and every gate must
        # carry items.
        lines.append("  count=%s gates=%d"
                     % (body.get("count"), len(prov)))
        ok = ok and body.get("count") == 51
        if body.get("count") != 51:
            lines.append("VIOLATION: the catalog count is not 51")
        return ok, "\n".join(lines)
    finally:
        h.close()


def catalogue_count_pinned():
    """The catalogue count must be DERIVED, and every name must be inert.

    The old documents carried two different numbers -- "189 tools" (the
    platform's v11/v12 inventory, absent from this host) and "265" (the
    catalogue actually on disk) -- and a reader could not tell which one
    the API meant.  This item pins the truth: the count comes from the
    catalogue FILE, and every catalogue name is rejected by the registry.

    A number in prose is a claim; a number read out of the file is a
    measurement.
    """
    cat_path = os.path.join(BASE, "work", "rea_tool_catalogue.json")
    if not os.path.isfile(cat_path):
        lines = ["catalogue file missing: %s" % cat_path]
        return False, "\n".join(lines)
    with open(cat_path) as fh:
        cat = json.load(fh)
    names = cat["names"]
    lines = ["catalogue file: %s" % cat_path,
             "  names=%d files=%d distinct=%s"
             % (len(names), len(cat["per_file"]),
                len(names) == len(set(names)))]
    ok = len(names) == len(set(names))
    if not ok:
        lines.append("VIOLATION: the catalogue contains duplicate names")

    # The registered set must be a strict SUBSET of the catalogue.
    registered = set(registry.tool_ids())
    lines.append("  registered=%d %s" % (len(registered), sorted(registered)))
    # The count is DERIVED from the registry, not pinned here: a pin
    # would have to be moved every time a real tool is registered, and
    # the point of this item is that the catalogue names are inert, not
    # that the registry holds a particular number of tools.  What is
    # checked is that the registered set is NOT EMPTY and that every
    # registered tool has a real adapter and a real gate.
    ok = ok and len(registered) > 0
    if not registered:
        lines.append("VIOLATION: the registry holds no tools")
    for tool_id in sorted(registered):
        t = registry.get(tool_id)
        if t.adapter is None or not t.gate:
            lines.append("VIOLATION: %s has no adapter or no gate"
                         % tool_id)
            ok = False

    # Every catalogue name must be INERT: the API must reject it as an
    # unknown tool.  Sweeping all 265 through the API is the point -- it is
    # the only way to show a catalogue entry cannot be executed.
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {"title": "Catalogue Sweep"})
        cid = body["case"]["id"]
        rejected = 0
        accepted = []
        for i, name in enumerate(names):
            st, b = h.req("POST", "/api/jobs",
                          {"request_id": "sweep-%d" % i, "case_id": cid,
                           "tool_id": name})
            if st == 400:
                rejected += 1
            else:
                accepted.append((name, st))
        lines.append("  swept=%d rejected=%d accepted=%d"
                     % (len(names), rejected, len(accepted)))
        ok = ok and rejected == len(names) and not accepted
        if accepted:
            lines.append("VIOLATION: these catalogue names were accepted as "
                         "runnable tools: %s" % accepted[:5])
        # And the registry's own tools must still work through the API.
        st, b = h.req("GET", "/api/tools")
        served = set(t["tool_id"] for t in b["tools"])
        lines.append("  served by /api/tools: %d %s" % (len(served),
                                                        sorted(served)))
        ok = ok and served == registered
        return ok, "\n".join(lines)
    finally:
        h.close()


def state_documents_are_fetchable():
    """Every document /api/state LISTS must be FETCHABLE.

    The state payload globs three directories -- notes/, the
    platform-update-proposals-*.md files and the *-brief-*.md files --
    and hands the workbench the file NAMES.  If /api/notes/<name> can
    only reach notes/, then the proposal list and the brief list are
    links to nowhere: the page lists a document and then 404s when the
    analyst opens it.

    MEASURED 2026-12-10 (workbench rebuild): sections 12 and 13 listed
    their documents from /api/state and fetched them through
    /api/notes/<name>.  Every proposal and every brief 404'd; only the
    three notes/ documents opened.

    The rule this pins: the state payload and the note fetch agree.
    Whatever /api/state lists, /api/notes/<name> serves -- and the
    fetch stays INSIDE the platform tree, so it is not a file-read
    primitive for the whole filesystem.
    """
    h = Harness()
    try:
        st, body = h.req("GET", "/api/state")
        lines = ["GET /api/state -> %d" % st]
        ok = st == 200
        if not ok:
            lines.append(json.dumps(body)[:400])
            return False, "\n".join(lines)

        groups = ("notes", "proposals", "briefs", "documents")
        listed = []
        for g in groups:
            rows = body.get(g) or []
            lines.append("  %s: %d document(s)" % (g, len(rows)))
            for r in rows:
                listed.append((g, r.get("name")))

        # The groups must partition the documents: no name may appear in
        # two of them, or the "Open" button would be ambiguous.
        seen = {}
        for group, name in listed:
            if name in seen:
                lines.append("VIOLATION: %s is listed in both %s and %s"
                             % (name, seen[name], group))
                ok = False
            seen[name] = group

        # Every listed document must be fetchable by its own name.
        for group, name in listed:
            if not name:
                continue
            s, b = h.req("GET", "/api/notes/" + urllib.parse.quote(name))
            got = bool(b.get("content"))
            lines.append("  %s/%s -> %d content=%s (%d bytes)"
                         % (group, name, s, got, len(b.get("content") or "")))
            if s != 200 or not got:
                ok = False
                lines.append("VIOLATION: /api/state lists %s but the fetch "
                             "returned %d" % (name, s))

        # And the fetch must not escape the platform tree.  These are the
        # two shapes a reader would try if the endpoint were a raw file
        # reader: a traversal and an absolute path.
        for probe in ("..%2f..%2fetc%2fpasswd", "..%2fplatform-api.py"):
            s, b = h.req("GET", "/api/notes/" + probe)
            lines.append("  escape probe %r -> %d" % (probe, s))
            if s == 200:
                ok = False
                lines.append("VIOLATION: the note fetch served %r" % probe)

        # A name that is not a platform document must not be served.
        s, b = h.req("GET", "/api/notes/definitely-not-a-real-document.md")
        lines.append("  unknown document -> %d" % s)
        ok = ok and s == 404
        if s != 404:
            lines.append("VIOLATION: an unknown document returned %d" % s)

        lines.append("  total listed documents: %d" % len(listed))
        return ok, "\n".join(lines)
    finally:
        h.close()


def g6_enumeration_triage_runs():
    """The G6 enumeration triage must RUN through the API.

    A registered adapter is a claim; a job that produces a triage report
    with the three states is the evidence.  And because the enumeration
    text is ATTACKER-CONTROLLED, the job must run in the disposable
    sandbox -- the iron rule, checked here on a tool that reads it.
    """
    enum_text = (
        "LINPEAS MODE: LINPEAS\n"
        "=========================================\n"
        "[+] binaries\n"
        "-rwsr-xr-x 1 root root 12345 Jan  1 2024 /usr/bin/real-binary\n"
        "You are in the docker group\n"
        "CVE-2024-12345 may allow privilege escalation\n"
        "a line with no path and no mode\n"
    )
    facts = json.dumps({"uid": 1000, "groups": [1000, 999],
                         "group_names": "1000(sandbox),999(docker)",
                         "files": {}, "sudo_nopasswd": False,
                         "checked": True, "scope": "host"})
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {
            "title": "Enumeration triage",
            "target": {"path": os.path.join(BASE, "work", "samples",
                                            "OpenConsole.exe"),
                       "name": "OpenConsole.exe"}})
        if st != 201:
            return False, "the case was not created: %d %r" % (st, body)
        cid = body["case"]["id"]
        st, b = h.req("POST", "/api/jobs",
                      {"request_id": "enum-1", "case_id": cid,
                       "tool_id": "g6.enumeration_triage",
                       "params": {"enumeration": enum_text,
                                  "facts": facts}})
        if st != 201:
            return False, "the job was not accepted: %d %r" % (st, b)
        jid = b["job"]["id"]
        worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                    heartbeat_path=h.heartbeat_path)
        st, b = h.req("GET", "/api/jobs/%s" % jid)
        job = b["job"]
        res = job.get("result") or {}
        lines = ["job state=%s exit=%s" % (job["state"],
                                           res.get("exit_code"))]
        if job["state"] != "succeeded":
            lines.append("stdout: %s" % (res.get("stdout") or "")[:400])
            lines.append("stderr: %s" % (res.get("stderr") or "")[:400])
            return False, "\n".join(lines)
        # The worker's result keeps only a fixed set of keys, so the
        # TRIAGE and the SANDBOX RECEIPT ride in the job's artifacts.
        # Reading them from the job record alone would assert nothing.
        outdir = os.path.join(h.artifacts, cid, jid)
        receipt = {}
        rpath = os.path.join(outdir, "g6-enumeration-job.json")
        if os.path.isfile(rpath):
            with open(rpath) as fh:
                receipt = json.load(fh)
        else:
            lines.append("no job receipt at %s" % rpath)
        triage = receipt.get("triage") or {}
        counts = triage.get("counts") or {}
        lines.append("counts: %r" % counts)
        if set(counts) != {"REPRODUCED", "FALSIFIED", "CANDIDATE"}:
            return False, ("the counts are not the three states: %r"
                           % counts)
        if not triage.get("findings"):
            return False, "the triage produced no findings"
        if triage.get("privesc_attempted") or triage.get("exploits_attempted"):
            return False, "the triage reports an escalation attempt"
        # The docker membership IS confirmed by the supplied facts, so
        # it must be REPRODUCED -- the facts are used, not ignored.
        if counts.get("REPRODUCED", 0) < 1:
            return False, ("the confirmed docker membership was not "
                           "reproduced: %r" % counts)
        # The CVE line is a lead: it is a CANDIDATE, never a finding.
        cats = {f["category"]: f["verdict"] for f in triage["findings"]}
        lines.append("categories: %r" % cats)
        if cats.get("kernel_cve") != "CANDIDATE":
            return False, ("a version hint was not left as a candidate: %r"
                           % cats.get("kernel_cve"))
        # The iron rule: a tool that reads untrusted content runs in the
        # sandbox.  The receipt must say so.
        sandbox = receipt.get("sandbox") or {}
        lines.append("sandbox: %r" % {k: sandbox.get(k) for k in
                                      ("ran", "image", "state")})
        if not sandbox.get("ran"):
            return False, ("the triage ran on the HOST: the enumeration "
                           "text is attacker-controlled")
        state = sandbox.get("state") or {}
        if not state.get("root_read_only"):
            return False, "the sandbox's rootfs was not read-only"
        return True, "\n".join(lines)
    finally:
        h.close()


def g6_web_coordinator_runs():
    """The G6 web coordinator must RUN through the API.

    A registered adapter is a claim; a job whose report shows the
    endpoints it dispatched, the three verdicts, and the coverage of
    the model is the evidence.

    The target is a REAL HTTP server this test starts on a loopback
    port, so the coordinator's own safe-request rule is exercised over
    a socket.
    """
    import http.server

    class _H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            p = urllib.parse.urlsplit(self.path).path
            if p in ("/", "/index.php"):
                body = (b"<html><body><a href='/logout.php'>Logout</a>"
                        b"<form method='GET' action='/vulnerabilities/sqli/'>"
                        b"<input type='text' name='id' value=''>"
                        b"<input type='submit' name='Submit' value='Submit'>"
                        b"</form></body></html>")
            elif p == "/vulnerabilities/sqli/":
                q = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(self.path).query)
                who = (q.get("id") or [""])[0]
                body = ("<html><body><p>First name: %s</p></body></html>"
                        % who).encode("utf-8")
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    tsrv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    tport = tsrv.server_address[1]
    tthread = threading.Thread(target=tsrv.serve_forever, daemon=True)
    tthread.start()
    time.sleep(0.2)
    target_url = "http://127.0.0.1:%d" % tport

    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {
            "title": "Web coordinator",
            "target": {"path": os.path.join(BASE, "work", "samples",
                                            "OpenConsole.exe"),
                       "name": "OpenConsole.exe"}})
        if st != 201:
            return False, "the case was not created: %d %r" % (st, body)
        cid = body["case"]["id"]
        st, b = h.req("POST", "/api/jobs",
                      {"request_id": "webcoord-1", "case_id": cid,
                       "tool_id": "g6.web_coordinator",
                       "params": {"base_url": target_url}})
        if st != 201:
            return False, "the job was not accepted: %d %r" % (st, b)
        jid = b["job"]["id"]
        worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                    heartbeat_path=h.heartbeat_path)
        st, b = h.req("GET", "/api/jobs/%s" % jid)
        job = b["job"]
        res = job.get("result") or {}
        lines = ["job state=%s exit=%s" % (job["state"],
                                           res.get("exit_code"))]
        if job["state"] != "succeeded":
            lines.append("stdout: %s" % (res.get("stdout") or "")[:600])
            lines.append("stderr: %s" % (res.get("stderr") or "")[:600])
            return False, "\n".join(lines)
        outdir = os.path.join(h.artifacts, cid, jid)
        rpath = os.path.join(outdir, "g6-web-report.json")
        if not os.path.isfile(rpath):
            lines.append("no report at %s" % rpath)
            return False, "\n".join(lines)
        with open(rpath) as fh:
            report = json.load(fh)
        lines.append("endpoints=%s coverage=%s"
                     % (report.get("endpoints"),
                        (report.get("coverage") or {}).get("covered")))
        if not report.get("endpoints"):
            return False, "the coordinator found no endpoint at all"
        # the model is durable and written into the job's own directory
        mpath = os.path.join(outdir, "g6-web-model.json")
        if not os.path.isfile(mpath):
            return False, "the durable model was not written"
        with open(mpath) as fh:
            model = json.load(fh)
        if not model.get("endpoints"):
            return False, "the durable model carries no endpoint"
        # the results are structured, with one of the three verdicts
        results = report.get("results") or []
        if not results:
            return False, "the report carries no result"
        for r in results:
            if r.get("verdict") not in ("CONFIRMED", "REFUTED",
                                        "INCONCLUSIVE"):
                return False, ("a result carries the unknown verdict %r"
                               % r.get("verdict"))
            if not r.get("reason"):
                return False, "a result carries no reason: %r" % r
        lines.append("%d results, verdicts=%s"
                     % (len(results), report.get("by_verdict")))
        # the report says the coordinator fired no payload
        if "fired no payload" not in (report.get("note") or ""):
            return False, "the report does not record that no payload was "\
                "fired"
        # and the coordinator's own requests were safe
        for q in report.get("requests_issued") or []:
            if q.get("method") not in ("GET", "HEAD"):
                return False, ("the coordinator issued a %s"
                               % q.get("method"))
        lines.append("%d requests issued, all GET/HEAD"
                     % len(report.get("requests_issued") or []))
        return True, "\n".join(lines)
    finally:
        h.close()
        try:
            tsrv.shutdown()
            tsrv.server_close()
        except Exception:
            pass


def g6_ctem_engine_runs():
    """The G6 CTEM loop engine must RUN through the API.

    A registered adapter is a claim; a job whose report shows the five
    stages in order, the three states, and no action raised on an
    UNDETERMINED finding is the evidence.
    """
    scope = {"assets": ["http://a/", "http://b/"],
             "out_of_scope": ["http://c/"]}
    candidates = [
        {"id": "c-low", "title": "low", "asset": "http://a/",
         "evidence": "banner: nginx/1.2", "score": 1.0, "kind": "http"},
        {"id": "c-high", "title": "high", "asset": "http://a/",
         "evidence": "banner: /admin 200", "score": 9.0, "kind": "http"},
        {"id": "c-mid", "title": "mid", "asset": "http://b/",
         "evidence": ["tcp/80 open"], "score": 5.0, "kind": "net"},
    ]
    checks = {
        "c-high": {"verdict": "VALIDATED", "check": "tool:http_probe",
                   "reason": "the admin path answered 200"},
        "c-low": {"verdict": "REJECTED", "check": "tool:http_probe",
                  "reason": "the path answered 404"},
        # c-mid has NO check: it must come out UNDETERMINED.
    }
    h = Harness()
    try:
        st, body = h.req("POST", "/api/cases", {
            "title": "CTEM loop",
            "target": {"path": os.path.join(BASE, "work", "samples",
                                            "OpenConsole.exe"),
                       "name": "OpenConsole.exe"}})
        if st != 201:
            return False, "the case was not created: %d %r" % (st, body)
        cid = body["case"]["id"]
        st, b = h.req("POST", "/api/jobs",
                      {"request_id": "ctem-1", "case_id": cid,
                       "tool_id": "g6.ctem_engine",
                       "params": {"scope": json.dumps(scope),
                                  "candidates": json.dumps(candidates),
                                  "checks": json.dumps(checks),
                                  "max_iterations": 1}})
        if st != 201:
            return False, "the job was not accepted: %d %r" % (st, b)
        jid = b["job"]["id"]
        worker.loop(h.store, artifacts_root=h.artifacts, once=True,
                    heartbeat_path=h.heartbeat_path)
        st, b = h.req("GET", "/api/jobs/%s" % jid)
        job = b["job"]
        res = job.get("result") or {}
        lines = ["job state=%s exit=%s" % (job["state"],
                                           res.get("exit_code"))]
        if job["state"] != "succeeded":
            lines.append("stdout: %s" % (res.get("stdout") or "")[:400])
            lines.append("stderr: %s" % (res.get("stderr") or "")[:400])
            return False, "\n".join(lines)
        outdir = os.path.join(h.artifacts, cid, jid)
        report = {}
        rpath = os.path.join(outdir, "g6-ctem-report.json")
        if not os.path.isfile(rpath):
            lines.append("no report at %s" % rpath)
            return False, "\n".join(lines)
        with open(rpath) as fh:
            report = json.load(fh)
        stages = report.get("stages_run") or []
        lines.append("stages: %s" % stages)
        if stages != ["SCOPE", "DISCOVER", "PRIORITIZE", "VALIDATE",
                      "MOBILIZE"]:
            return False, ("the stages did not run in order: %r" % stages)
        vs = {v["id"]: v["verdict"] for v in report.get("verdicts") or []}
        lines.append("verdicts: %r" % vs)
        if vs.get("c-high") != "VALIDATED":
            return False, "the validated finding is %r" % vs.get("c-high")
        if vs.get("c-low") != "REJECTED":
            return False, "the rejected finding is %r" % vs.get("c-low")
        if vs.get("c-mid") != "UNDETERMINED":
            return False, ("the unchecked finding is %r, not UNDETERMINED"
                           % vs.get("c-mid"))
        actions = [a.get("id") for a in report.get("actions") or []]
        lines.append("actions: %r" % actions)
        if "c-mid" in actions:
            return False, ("an UNDETERMINED finding raised an action: %r"
                           % actions)
        if "c-high" not in actions:
            return False, ("the VALIDATED finding raised no action: %r"
                           % actions)
        # the state is durable: the job's artifact directory holds it
        spath = os.path.join(outdir, "ctem-state.json")
        if not os.path.isfile(spath):
            return False, "the durable state was not written"
        return True, "\n".join(lines)
    finally:
        h.close()
