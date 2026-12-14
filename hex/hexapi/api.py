"""HTTP API for the Hex workbench.

This is the authority.  The browser is a client of this API and a cache of
its state, not the other way round.  The routes are:

  GET  /api/health                 readiness, reported independently
  GET  /api/state                  the legacy live-state payload (unchanged)
  GET  /api/notes/<name>           fetch a platform document by name
  POST /api/task                   legacy task-file receipt (unchanged)
  GET  /api/tools                  the registered tool catalog
  GET  /api/walkthrough/catalog    the walkthrough item catalog
  GET  /api/cases                  list cases
  POST /api/cases                  create a case
  GET  /api/cases/<id>             fetch one case
  PATCH /api/cases/<id>            update case fields
  GET  /api/cases/<id>/walkthrough fetch walkthrough answers
  PUT  /api/cases/<id>/walkthrough set one walkthrough answer
  GET  /api/jobs                   list jobs
  POST /api/jobs                   submit a job (idempotent on request_id)
  GET  /api/jobs/<id>              fetch one job
  POST /api/jobs/<id>/cancel       cancel a queued or running job
  GET  /api/activity               the activity feed

Two rules the routes enforce that the legacy API did not:

  1. A job is only `queued` after a durable row exists.  The old
     POST /api/task returned a FILENAME, which proved only that a file was
     written.  It still does that, but it is explicitly labelled a receipt
     and it is NOT a job.

  2. `request_id` is the idempotency key.  Submitting the same request_id
     twice returns the SAME job id and does not launch a second job.
"""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote, parse_qs

from . import registry, walkthrough
from . import scopes as scope_table
from .store import Store, TargetDigestMismatch

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 8899
API_VERSION = "hex-api-v1"
SCHEMA_VERSION = 1

# The legacy /api/state payload keeps its shape.  It is the "does the
# platform look alive" view, and the workbench already consumes it.  The
# new state lives under /api/cases, /api/jobs and /api/activity.
#
# One group was ADDED on 2026-12-10: `documents`, the platform's
# root-level markdown.  The workbench fetched the roadmap by name and it
# 404'd, because no group listed it.  Existing groups are unchanged --
# a client that reads notes/proposals/tools/briefs sees the same thing.

CASE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
JOB_ID_RE = re.compile(r"^job-[0-9a-f]{16}$")
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def read_text(path, limit=200000):
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read(limit)
    except Exception:
        return ""


def file_info(path):
    try:
        st = os.stat(path)
        return {"name": os.path.basename(path), "size": st.st_size,
                "mtime": time.strftime("%Y-%m-%d %H:%M:%S",
                                       time.localtime(st.st_mtime))}
    except Exception:
        return None


def window_status(pid, transcript):
    alive = False
    try:
        os.kill(pid, 0)
        alive = True
    except Exception:
        alive = False
    info = {"pid": pid, "alive": alive}
    try:
        st = os.stat(transcript)
        info["transcript_size"] = st.st_size
        info["transcript_mtime"] = time.strftime(
            "%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))
    except Exception:
        pass
    return info


DOCUMENT_GLOBS = (
    ("notes", "notes/*.md"),
    ("proposals", "platform-update-proposals-*.md"),
    ("briefs", "*-brief-*.md"),
    ("documents", "*.md"),
)


def _is_proposal(name):
    return name.startswith("platform-update-proposals-")


def _is_brief(name):
    return "-brief-" in name


def root_documents():
    """The platform's ROOT-level markdown documents.

    These are the documents that describe the platform itself -- the
    roadmap, the codex brief, the round reports.  The proposals and the
    briefs have groups of their own and are NOT repeated here.
    """
    import glob
    out = []
    for p in sorted(glob.glob(os.path.join(BASE, "*.md"))):
        name = os.path.basename(p)
        if _is_proposal(name) or _is_brief(name):
            continue
        fi = file_info(p)
        if fi:
            out.append(fi)
    return out


def document_index():
    """The platform's documents, by BASENAME, with the path each one lives at.

    /api/state LISTS these documents and /api/notes/<name> FETCHES them, so
    the two must be resolved by the same rule -- otherwise the state payload
    hands out a name the fetch cannot serve.

    MEASURED 2026-12-10 (workbench rebuild): the fetch only knew about
    notes/, while the state payload also listed the proposals and the
    briefs.  The workbench listed 30 documents and 5 of them 404'd.

    The index is deliberately closed: a name resolves ONLY if it is a
    basename of a file matching one of the globs above.  There is no path
    syntax, so there is no traversal, and it stays a document reader
    rather than a filesystem reader.
    """
    import glob
    index = {}
    for group, pattern in DOCUMENT_GLOBS:
        for p in sorted(glob.glob(os.path.join(BASE, pattern))):
            index.setdefault(os.path.basename(p), p)
    return index


def build_state():
    """The legacy live-state payload.  Unchanged in shape."""
    import glob
    notes = []
    for p in sorted(glob.glob(os.path.join(BASE, "notes", "*.md"))):
        fi = file_info(p)
        if fi:
            notes.append(fi)
    proposals = []
    for p in sorted(glob.glob(os.path.join(BASE, "platform-update-proposals-*.md"))):
        fi = file_info(p)
        if fi:
            proposals.append(fi)
    tools = []
    for p in sorted(glob.glob(os.path.join(BASE, "tools", "*.py"))):
        fi = file_info(p)
        if fi:
            tools.append(fi)
    briefs = []
    for p in sorted(glob.glob(os.path.join(BASE, "*-brief-*.md"))):
        fi = file_info(p)
        if fi:
            briefs.append(fi)
    return {
        "version": "v11-live",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "windows": {
            "platform": window_status(
                2757811,
                "/home/muse-newapi/.claude/projects/"
                "-home-muse-newapi-platform-improve/"
                "1e773b51-7c87-4d92-b362-0226ef5b7245.jsonl"),
            "memory_systems": window_status(
                1782998,
                "/home/muse-newapi/.claude/projects/-home-muse-newapi/"
                "11624a10-f1eb-4821-b735-68ad51386d4e.jsonl"),
        },
        "notes": notes,
        "proposals": proposals,
        "tools": tools,
        "briefs": briefs,
        # The platform's ROOT-level documents (roadmap, codex brief, the
        # round reports).  Added 2026-12-10: the workbench fetched the
        # roadmap by name and it 404'd, because no group listed it.
        "documents": root_documents(),
    }


class ApiError(Exception):
    def __init__(self, code, message, detail=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail or {}


def make_handler(store, artifacts_root=None, worker_heartbeat=None,
                 allowed_origins=None, scope_grants=None):
    """Build the request handler bound to a store.

    `worker_heartbeat` is a callable returning the age in seconds of the
    last worker claim, or None when no worker has ever run.  Health
    reports worker availability from it, so "worker available" is a
    measured fact and not a guess.

    `allowed_origins` is a list of origins permitted to make cross-origin
    requests, or None for the legacy behaviour of allowing any origin.
    The design doc calls wildcard CORS out specifically: "avoid wildcard
    CORS for an unauthenticated task-writing API".  This API has no
    authentication and can create cases and queue jobs, so a wildcard
    would let ANY page the analyst visits queue jobs against this host.

    The default stays a wildcard so that the EXISTING workbench client
    keeps working -- changing it silently would break a client we cannot
    see.  A deployment that does not need it should set
    `--cors-origin` (or HEX_API_CORS_ORIGINS) to an explicit list; the
    contract says so.  An empty string in the list means "allow no
    cross-origin request at all".

    `scope_grants` is the GRANT TABLE -- a mapping from a token's
    SHA-256 digest to the scope names that token holds.  It is the
    SERVER-SIDE answer to "may this caller run a tool that needs a
    scope", and it is the reason the request body's `authorization`
    field is no longer trusted (see `hexapi/scopes.py` and the
    `_granted_scopes` method).  None means "read the table from disk",
    which is the fail-closed default: no table, no scopes.
    """
    if allowed_origins is None:
        allowed_origins = ["*"]
    allowed = set(o.strip() for o in allowed_origins if o.strip())

    class H(BaseHTTPRequestHandler):
        server_version = "HexAPI/" + API_VERSION

        def log_message(self, *a):
            pass

        # ------------------------------------------------------ plumbing

        def _presented_token(self):
            """The token the client presented, or None.

            The same channels `api_auth.py` accepts: the
            `Authorization: Bearer <token>` header, a bare token in
            that header, or `X-Hex-Token`.  A QUERY parameter is NOT
            accepted -- a query string lands in proxy logs, browser
            history and `Referer` headers.

            The token is used here ONLY to look up a grant.  It is
            never compared against the expected value and never
            printed.
            """
            raw = self.headers.get("Authorization") or ""
            if raw:
                parts = raw.split(None, 1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    return parts[1].strip()
                return raw.strip()
            raw = self.headers.get("X-Hex-Token")
            if raw:
                return raw.strip()
            return None

        def _granted_scopes(self):
            """The scope names this caller HOLDS, per the server's table.

            The table is read from disk on every submission, so a grant
            can be revoked without restarting the API.  A table that
            cannot be read grants NOTHING (fail closed).
            """
            if scope_grants is not None:
                table = scope_grants
                _reason = None
            else:
                table, _reason = scope_table.load_grants()
            return scope_table.scopes_for_token(self._presented_token(),
                                                table=table)

        def _cors_origin(self):
            """The Origin header value to echo, or None to send no CORS
            header at all.

            Sending no header is how a browser is told "this cross-origin
            request is not allowed" -- which is the correct outcome for an
            origin that is not on the allow-list.
            """
            if "*" in allowed:
                return "*"
            origin = self.headers.get("Origin")
            if origin and origin in allowed:
                return origin
            return None

        def _send(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            origin = self._cors_origin()
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Headers",
                                 "Content-Type")
                self.send_header("Access-Control-Allow-Methods",
                                 "GET, POST, PUT, PATCH, OPTIONS")
                if origin != "*":
                    self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(body)

        def _error(self, code, message, detail=None):
            self._send(code, {"ok": False, "error": message,
                              "detail": detail or {}})

        def _body(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                raise ApiError(400, "bad Content-Length")
            if n <= 0:
                return {}
            if n > 8 * 1024 * 1024:
                raise ApiError(413, "request body too large")
            raw = self.rfile.read(n)
            try:
                data = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                raise ApiError(400, "bad json")
            if not isinstance(data, dict):
                raise ApiError(400, "body must be a JSON object")
            return data

        def do_OPTIONS(self):
            self._send(204, {})

        # ---------------------------------------------------------- GET

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            path = u.path
            try:
                if path == "/api/health":
                    return self._send(200, self._health())
                if path == "/api/state":
                    return self._send(200, build_state())
                if path == "/api/tools":
                    return self._send(200, {
                        "ok": True,
                        "tools": registry.describe_all(),
                        "count": len(registry.tool_ids()),
                    })
                if path == "/api/walkthrough/catalog":
                    return self._send(200, {
                        "ok": True,
                        "schema_version": SCHEMA_VERSION,
                        "items": walkthrough.CATALOG,
                        "gates": walkthrough.gates(),
                        "count": walkthrough.count(),
                        "provenance": walkthrough.provenance(),
                        # The caveat about the R1/R5/R6 gates is served
                        # WITH the catalog, so a client can show it.  It
                        # is otherwise only in a module docstring.
                        "range_note": walkthrough.RANGE_NOTE,
                        "range_only_gates": list(walkthrough.RANGE_ONLY_GATES),
                    })
                if path == "/api/cases":
                    limit = _int_arg(q, "limit", 100, 1, 500)
                    offset = _int_arg(q, "offset", 0, 0, 10 ** 9)
                    status = (q.get("status") or [None])[0]
                    cases = store.list_cases(limit=limit, offset=offset,
                                             status=status)
                    return self._send(200, {"ok": True, "cases": cases,
                                            "count": len(cases)})
                if path == "/api/jobs":
                    limit = _int_arg(q, "limit", 100, 1, 500)
                    offset = _int_arg(q, "offset", 0, 0, 10 ** 9)
                    case_id = (q.get("case_id") or [None])[0]
                    state = (q.get("state") or [None])[0]
                    jobs = store.list_jobs(case_id=case_id, state=state,
                                           limit=limit, offset=offset)
                    return self._send(200, {"ok": True, "jobs": jobs,
                                            "count": len(jobs)})
                if path == "/api/activity":
                    limit = _int_arg(q, "limit", 100, 1, 500)
                    offset = _int_arg(q, "offset", 0, 0, 10 ** 9)
                    case_id = (q.get("case_id") or [None])[0]
                    since = q.get("since_seq")
                    since_seq = None
                    if since:
                        since_seq = _int_arg({"v": since[0]}, "v", 0, 0,
                                              10 ** 12)
                    items = store.list_activity(case_id=case_id, limit=limit,
                                               offset=offset,
                                               since_seq=since_seq)
                    return self._send(200, {"ok": True, "activity": items,
                                            "count": len(items)})
                m = re.match(r"^/api/cases/([^/]+)/walkthrough$", path)
                if m:
                    cid = unquote(m.group(1))
                    case = store.get_case(cid)
                    if not case:
                        raise ApiError(404, "no such case: %s" % cid)
                    return self._send(200, {
                        "ok": True, "case_id": cid,
                        "answers": store.get_walkthrough(cid)})
                m = re.match(r"^/api/cases/([^/]+)$", path)
                if m:
                    cid = unquote(m.group(1))
                    case = store.get_case(cid)
                    if not case:
                        raise ApiError(404, "no such case: %s" % cid)
                    return self._send(200, {"ok": True, "case": case})
                m = re.match(r"^/api/jobs/([^/]+)$", path)
                if m:
                    jid = unquote(m.group(1))
                    job = store.get_job(jid)
                    if not job:
                        raise ApiError(404, "no such job: %s" % jid)
                    return self._send(200, {"ok": True, "job": job})
                m = re.match(r"^/api/jobs/by-request/([^/]+)$", path)
                if m:
                    rid = unquote(m.group(1))
                    job = store.get_job_by_request(rid)
                    if not job:
                        raise ApiError(404, "no such job for request_id: %s"
                                       % rid)
                    return self._send(200, {"ok": True, "job": job})
                if path.startswith("/api/notes/"):
                    name = unquote(path[len("/api/notes/"):])
                    if "/" in name or ".." in name:
                        raise ApiError(400, "bad name")
                    # Resolve by the SAME index the state payload is
                    # built from, so a name the state lists is a name the
                    # fetch can serve.  A name that is not in the index
                    # is not a platform document, and saying so is the
                    # honest answer -- not an empty 200.
                    p = document_index().get(name)
                    if not p:
                        raise ApiError(404, "not found")
                    return self._send(200, {"name": name,
                                            "content": read_text(p)})
                raise ApiError(404, "unknown route")
            except ApiError as ex:
                return self._error(ex.code, ex.message, ex.detail)
            except Exception as ex:  # noqa
                return self._error(500, "%s: %s" % (type(ex).__name__, ex))

        # --------------------------------------------------------- POST

        def do_POST(self):
            u = urlparse(self.path)
            path = u.path
            try:
                if path == "/api/task":
                    return self._legacy_task()
                if path == "/api/cases":
                    return self._create_case()
                if path == "/api/jobs":
                    return self._submit_job()
                m = re.match(r"^/api/jobs/([^/]+)/cancel$", path)
                if m:
                    jid = unquote(m.group(1))
                    body = self._body()
                    job = store.cancel_job(jid, actor=str(body.get("actor")
                                                         or "api"),
                                           reason=str(body.get("reason")
                                                      or ""))
                    if not job:
                        raise ApiError(404, "no such job: %s" % jid)
                    return self._send(200, {"ok": True, "job": job})
                raise ApiError(404, "unknown route")
            except ApiError as ex:
                return self._error(ex.code, ex.message, ex.detail)
            except Exception as ex:  # noqa
                return self._error(500, "%s: %s" % (type(ex).__name__, ex))

        # --------------------------------------------------- PUT / PATCH

        def do_PUT(self):
            u = urlparse(self.path)
            try:
                m = re.match(r"^/api/cases/([^/]+)/walkthrough$", u.path)
                if m:
                    cid = unquote(m.group(1))
                    body = self._body()
                    item_id = str(body.get("item_id") or "")
                    if not item_id:
                        raise ApiError(400, "item_id is required")
                    known = set(walkthrough.item_ids())
                    if item_id not in known:
                        raise ApiError(
                            400, "unknown walkthrough item: %s" % item_id,
                            {"known_count": len(known)})
                    answer = body.get("answer")
                    if answer is None:
                        answer = ""
                    if isinstance(answer, bool):
                        answer = "true" if answer else ""
                    if not isinstance(answer, (str, int, float)):
                        raise ApiError(400, "answer must be a string")
                    actor = str(body.get("actor") or "api")
                    store.set_walkthrough(cid, item_id, str(answer),
                                          actor=actor)
                    return self._send(200, {
                        "ok": True, "case_id": cid, "item_id": item_id,
                        "answers": store.get_walkthrough(cid)})
                raise ApiError(404, "unknown route")
            except ApiError as ex:
                return self._error(ex.code, ex.message, ex.detail)
            except KeyError:
                return self._error(404, "no such case")
            except Exception as ex:  # noqa
                return self._error(500, "%s: %s" % (type(ex).__name__, ex))

        def do_PATCH(self):
            u = urlparse(self.path)
            try:
                m = re.match(r"^/api/cases/([^/]+)$", u.path)
                if m:
                    cid = unquote(m.group(1))
                    body = self._body()
                    expected = body.get("expected_version")
                    if expected is not None:
                        if isinstance(expected, bool) or \
                                not isinstance(expected, int):
                            raise ApiError(400,
                                           "expected_version must be an "
                                           "integer")
                    case, conflict = store.update_case(
                        cid,
                        title=body.get("title"),
                        notes=body.get("notes"),
                        status=body.get("status"),
                        actor=str(body.get("actor") or "api"),
                        expected_version=expected)
                    if not case:
                        raise ApiError(404, "no such case: %s" % cid)
                    if conflict:
                        # A lost update.  The server changes NOTHING and
                        # refuses to pick a winner; the client must surface
                        # the conflict for the analyst to resolve.
                        return self._send(409, {
                            "ok": False,
                            "error": "version conflict: the case changed "
                                     "since the client last read it",
                            "detail": {"case": case,
                                       "conflict": True},
                        })
                    return self._send(200, {"ok": True, "case": case})
                raise ApiError(404, "unknown route")
            except ApiError as ex:
                return self._error(ex.code, ex.message, ex.detail)
            except ValueError as ex:
                return self._error(400, str(ex))
            except Exception as ex:  # noqa
                return self._error(500, "%s: %s" % (type(ex).__name__, ex))

        # ----------------------------------------------------- handlers

        def _health(self):
            """Readiness, reported as independent facts.

            The facts are reported separately because the UI must be able
            to tell them apart:

              * the API is reachable and serving (this response)
              * the storage is writable (durable state can be written)
              * a worker is alive (jobs can actually be executed)
              * the queue's state (how much work is waiting / running)

            "API up but worker down" and "API up, worker up, but 40 jobs
            queued" are different problems and need different messages.
            The worker check is NEVER defaulted to True: an absent
            heartbeat means no worker, not a working one.
            """
            writable = store.writable()
            schema = store.schema_version()
            worker_age = None
            worker_alive = False
            if worker_heartbeat is not None:
                try:
                    worker_age = worker_heartbeat()
                    worker_alive = worker_age is not None
                except Exception:
                    worker_age = None
                    worker_alive = False
            try:
                queue = store.queue_state()
            except Exception:
                # The queue is unreadable; say so rather than implying
                # an empty queue.
                queue = {"error": "queue state unavailable"}
            return {
                "ok": True,
                "api_version": API_VERSION,
                "schema_version": schema,
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                "storage": {
                    "writable": writable,
                    "path": store.path,
                    "schema_version": schema,
                },
                "worker": {
                    "available": worker_alive,
                    "last_seen_s": worker_age,
                },
                "queue": queue,
                "tools_registered": len(registry.tool_ids()),
                "walkthrough_items": walkthrough.count(),
            }
            # NOTE: the scope table's contents are deliberately NOT in
            # the health payload.  `/api/health` is the one PUBLIC route
            # (it answers without a token), so a scope NAME published
            # there would tell an attacker exactly which string to type
            # into a request body -- which is the defect this whole
            # change exists to close.  The scope state belongs in the
            # server's startup line and in the token-guarded 403 detail.

        def _create_case(self):
            body = self._body()
            title = str(body.get("title") or "").strip()
            if not title:
                raise ApiError(400, "title is required")
            target = body.get("target")
            if target is not None and not isinstance(target, dict):
                raise ApiError(400, "target must be an object")
            try:
                case = store.create_case(
                    title,
                    notes=str(body.get("notes") or ""),
                    target=target,
                    actor=str(body.get("actor") or "api"))
            except TargetDigestMismatch as ex:
                # THE CLAIMED DIGEST CONTRADICTS THE MEASUREMENT.
                #
                # MEASURED 2026-12-13 (round 13): the case's `sha256` was
                # stored as the caller typed it, so a caller could record
                # the digest of DIFFERENT bytes than the file every tool
                # would analyse -- and the platform would serve that
                # fabrication back through GET /api/cases/<id> and stamp
                # it on the job receipt.  The walkthrough item
                # `G0.intake.hashed` defines this field as "sha256sum of
                # the exact bytes analysed", so the value the gates cite
                # has to be the server's own measurement.
                #
                # 400, and NOTHING is created: the case is not recorded
                # with a digest the server cannot vouch for.
                raise ApiError(400, str(ex),
                               {"created": False,
                                "reason": "target digest mismatch"})
            return self._send(201, {"ok": True, "case": case})

        def _submit_job(self):
            body = self._body()
            request_id = str(body.get("request_id") or "").strip()
            if not request_id:
                raise ApiError(400, "request_id is required")
            if not REQUEST_ID_RE.match(request_id):
                raise ApiError(
                    400, "request_id must match %s" % REQUEST_ID_RE.pattern)
            case_id = str(body.get("case_id") or "").strip()
            if not case_id:
                raise ApiError(400, "case_id is required")
            case = store.get_case(case_id)
            if not case:
                raise ApiError(404, "no such case: %s" % case_id)
            tool_id = str(body.get("tool_id") or "").strip()
            tool = registry.get(tool_id)
            if tool is None:
                raise ApiError(
                    400, "unknown tool_id: %s" % tool_id,
                    {"registered": registry.tool_ids()})
            target = case.get("target") or {}
            target_path = target.get("path") or ""
            target_kind = "directory" if (target_path
                                          and os.path.isdir(target_path)) \
                else "file"
            authorization = str(body.get("authorization") or "")
            # THE SCOPE IS NOT WHAT THE CLIENT SAYS IT IS.
            # MEASURED 2026-12-13: the check was
            #     tool.validate(params, target_kind, authorization)
            # with `authorization` read straight out of the request
            # body, so the gate was opened by the caller TYPING the
            # scope name -- and the scope name is published by
            # `GET /api/tools`.  The granted scopes now come from the
            # SERVER's table (`hexapi/scopes.py`), and the body's
            # string is only accepted if the server granted it.
            granted = self._granted_scopes()
            claimed = [s.strip() for s in authorization.split() if s.strip()]
            ungranted = [s for s in claimed if s not in granted]
            if ungranted:
                raise ApiError(
                    403,
                    "the caller does not hold the authorization scope(s) "
                    "%s" % ", ".join(repr(s) for s in ungranted),
                    {"required_scope": tool.authorization,
                     "claimed": claimed,
                     "granted": granted,
                     "queued": False})
            if tool.authorization and tool.authorization not in granted:
                # The tool needs a capability this caller does not
                # hold.  403, not 400: the request is well formed, the
                # caller is simply not permitted.  Nothing is queued.
                raise ApiError(
                    403,
                    "tool %s requires the authorization scope %r, which "
                    "this caller does not hold" % (tool_id,
                                                    tool.authorization),
                    {"required_scope": tool.authorization,
                     "granted": granted,
                     "queued": False})
            # The job records the SCOPE THE SERVER GRANTED, not the
            # string the client typed: the worker re-validates the job
            # at dispatch time with this field, and it must be a grant
            # the server can stand behind.
            if tool.authorization:
                effective = tool.authorization
            else:
                effective = authorization
            params = body.get("params") or {}
            try:
                params = tool.validate(params, target_kind, effective,
                                       target_path=target_path)
            except registry.ValidationError as ex:
                # A validation failure is a 400 with NO job queued.  Nothing
                # is claimed later, so nothing can later be a "job".
                raise ApiError(400, str(ex),
                               {"tool_id": tool_id, "queued": False})
            job, created = store.submit_job(
                request_id, case_id, tool_id, params=params,
                authorization=effective,
                actor=str(body.get("actor") or "api"))
            # A duplicate request_id returns the ORIGINAL job, and
            # `created` is False.  The client can tell the difference.
            return self._send(200 if not created else 201, {
                "ok": True,
                "job": job,
                "created": created,
                "idempotent_replay": not created,
            })

        def _legacy_task(self):
            """The legacy POST /api/task.

            It writes a task file and returns the filename.  That filename
            is a QUEUE RECEIPT: it proves a file was written and nothing
            more.  It is NOT proof that a worker accepted or ran the task.
            The response now says so explicitly, and points at the job API
            for anything that needs to be tracked to a terminal state.
            """
            body = self._body()
            title = str(body.get("title", "task"))[:80].replace("/", "_")
            ts = time.strftime("%Y%m%d-%H%M%S")
            path = os.path.join(BASE, "tasks", f"{ts}-{title}.md")
            os.makedirs(os.path.join(BASE, "tasks"), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"# Task {ts}\n\n{body.get('body','')}\n")
            return self._send(200, {
                "ok": True,
                "file": os.path.basename(path),
                "receipt": "queue-receipt",
                "dispatched": False,
                "note": ("A task file was written.  This is a queue receipt, "
                         "not proof of execution.  Use POST /api/jobs for a "
                         "tracked job with a durable id and a terminal "
                         "state."),
            })

    return H


def _int_arg(q, key, default, lo, hi):
    vals = q.get(key)
    if not vals:
        return default
    try:
        v = int(vals[0])
    except (TypeError, ValueError):
        raise ApiError(400, "%s must be an integer" % key)
    if v < lo or v > hi:
        raise ApiError(400, "%s must be between %d and %d" % (key, lo, hi))
    return v


def serve(store, port=PORT, artifacts_root=None, worker_heartbeat=None):
    handler = make_handler(store, artifacts_root, worker_heartbeat)
    httpd = ThreadingHTTPServer(("0.0.0.0", port), handler)
    httpd.serve_forever()
