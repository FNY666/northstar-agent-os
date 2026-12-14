"""G6 local-model routing rules: the table, the mandatory claim ledger,
and the loud failure when the endpoint is down.

NOTE ON THE NAME: this module lives at
tests/cases/g6_local_model_router_rules.py (not g6_local_model_router.py)
because a second window implemented the same gap at
tests/cases/g6_local_model_router.py at 19:50 on 2026-12-11 and took
that path.  Two implementations of one gap must not share one file
path: whoever writes second silently destroys the first.  The item
names here are `g6.local_model.routing.*` and the tool under test is
`tools/g6_local_model_router.py`, so nothing collides with that
window's `g6.local_model.router.*` / `tools/local_model_router.py`.

Three items.

`g6.local_model.routing.rules` -- the routing table is code, and it
sends the §4 jobs of work/reports/uncensored-model-integration.md to
the right target: the cheap verifiable jobs to the LOCAL uncensored
model, the implementation and architecture jobs to CODEX, and the
adjudication jobs to the TOOL.  The table is CLOSED: an unrouted job
is refused, not guessed.  This item also measures the TEETH of the two
hard constraints by planting MUTANTS in COPIES of the router source:
a mutant that silently falls back to Codex when the endpoint is down,
and a mutant that drops the claim-ledger requirement.  Each mutant
must change the corresponding outcome -- if a mutant survives, the
check does not have teeth.

`g6.local_model.routing.ledger.mandatory` -- a local-model output that
carries no claim ledger, or a ledger that is not ok, is REFUSED.  The
ledger is produced by tools/g3_claim_ledger.py's run_ledger over real
files, so "the ledger says ok" means a deterministic tool decided
every claim.

`g6.local_model.routing.loud.failure` -- a DOWN endpoint raises.  No
fallback, no swap, no degraded answer.  The stub server is closed
before the call, so the endpoint is genuinely unreachable; the router
must raise EndpointDown rather than return a record.

NO live Ollama generation happens anywhere in this module: the only
endpoint used is a stub HTTP server owned by this test, and the model
is never asked to generate anything real.
"""
import json
import os
import shutil
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from _common import TOOLS, tool

TOOL = tool("g6_local_model_router.py")

if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)


# ---------------------------------------------------------------- stub server

MODE = {"chat": "ok", "count": 0}


class _Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/api/tags":
            body = json.dumps({"models": [
                {"name": "stub-model:latest", "size": 1234},
            ]}).encode()
            self._send(200, body, "application/json")
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        if self.path != "/api/chat":
            self._send(404, b"not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        MODE["count"] += 1
        mode = MODE["chat"]
        if mode == "boom":
            self._send(500, json.dumps({"error": "boom"}).encode(),
                       "application/json")
            return
        body = json.dumps({
            "model": "stub-model:latest",
            "message": {"role": "assistant", "content": "the answer"},
            "done": True, "eval_count": 4,
        }).encode()
        self._send(200, body, "application/json")

    def _send(self, code, body, ctype):
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class _StubServer:
    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
        self.port = self.httpd.server_address[1]
        self.url = "http://127.0.0.1:%d" % self.port
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.httpd.shutdown()
        self.httpd.server_close()
        return False


# ---------------------------------------------------------------- the router

_ROUTER_CACHE = {}


def _router_path():
    """The router under test.

    Normally tools/g6_local_model_router.py.  HEX_ROUTER_UNDER_TEST
    points the test at a COPY of the router instead -- that is how the
    failing-before demonstration is produced: a mutant is planted in a
    copy, the copy is named by the env var, and the SAME test items
    must FAIL against it.  The live file is never mutated.
    """
    return os.environ.get("HEX_ROUTER_UNDER_TEST") or TOOL


def _load_router(path):
    """Import the router at `path` as a module named g6_router_under_test.

    The router's own siblings (local_model, g3_claim_ledger) resolve
    from the router's own directory, so a copy in another tools/ copy
    works.
    """
    key = os.path.abspath(path)
    if key in _ROUTER_CACHE:
        return _ROUTER_CACHE[key]
    import importlib.util
    parent = os.path.dirname(os.path.abspath(path))
    if parent not in sys.path:
        sys.path.insert(0, parent)
    spec = importlib.util.spec_from_file_location("g6_router_under_test", key)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _ROUTER_CACHE[key] = mod
    return mod


def _tools_copy(tmp, router_name="g6_local_model_router.py"):
    """Copy the router's siblings into tmp so a mutant can be planted."""
    dst = os.path.join(tmp, "tools")
    os.makedirs(dst, exist_ok=True)
    for name in (router_name, "local_model.py", "g3_claim_ledger.py"):
        shutil.copy2(os.path.join(TOOLS, name), os.path.join(dst, name))
    return dst


def _mutate(src, dst, old, new):
    """Patch a COPY of the router source.  Never the live file."""
    text = open(src, "r").read()
    if old not in text:
        raise AssertionError("the mutant's anchor is not in the source:\n%s"
                             % old[:200])
    open(dst, "w").write(text.replace(old, new, 1))
    return dst


def _decompiled_fixture(tmp):
    """A tiny decompiled tree with a file the ledger can check."""
    root = os.path.join(tmp, "dec")
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "Sample.java"), "w") as fh:
        fh.write('public class Sample {\n'
                 '    public static final String KEY = "s3cret-value";\n'
                 '    public void run() { helper(); }\n'
                 '}\n')
    return root


def _claims():
    """One claim the ledger can CONFIRM against the fixture."""
    return [{"id": "c1",
             "claim": "the sample contains the literal s3cret-value",
             "file": "Sample.java",
             "check": "literal_present",
             "value": "s3cret-value",
             "asserted": "CONFIRMED"}]


def _bad_claims():
    """One claim the ledger can REFUTE against the fixture."""
    return [{"id": "c1",
             "claim": "the sample contains the literal not-there-at-all",
             "file": "Sample.java",
             "check": "literal_present",
             "value": "not-there-at-all",
             "asserted": "CONFIRMED"}]


# ---------------------------------------------------------------- item 1

def routing_rules():
    """The table is code, and it has teeth.

    The teeth are measured by planting mutants in COPIES of the router
    source and requiring each mutant to change the corresponding
    outcome.  A surviving mutant means the check cannot fail, so the
    item fails.
    """
    lines = []
    under_test = _router_path()
    if not os.path.isfile(under_test):
        return False, "%s is missing" % under_test
    router = _load_router(under_test)

    # ---- the table sends the §4 jobs where they belong
    expected = {
        "triage_summary": router.LOCAL,
        "yara_draft": router.LOCAL,
        "probe_target": router.LOCAL,
        "cheap_judge": router.LOCAL,
        "report_draft": router.LOCAL,
        "candidate_rank": router.LOCAL,
        "implement_code": router.CODEX,
        "architecture_decision": router.CODEX,
        "gap_design": router.CODEX,
        "long_context_reasoning": router.CODEX,
        "sample_is_malicious": router.TOOL,
        "vulnerability_is_real": router.TOOL,
        "finding_holds": router.TOOL,
    }
    for job, want in sorted(expected.items()):
        got, why = router.route(job)
        if got != want:
            return False, ("the job %r is routed to %r, not %r" % (job, got, want))
        if not why:
            return False, "the job %r has no stated reason" % (job,)
    lines.append("all %d routable jobs go where the routing table says"
                 % len(expected))

    # ---- the table is CLOSED: an unrouted job is refused
    try:
        router.route("a_job_nobody_thought_about")
    except router.RoutingError:
        lines.append("an unrouted job is refused, not guessed")
    else:
        return False, "an unrouted job was NOT refused; the table is open"

    # ---- adjudication is not routable to a model
    for job in ("sample_is_malicious", "vulnerability_is_real",
                "finding_holds"):
        target, _ = router.route(job)
        if target == router.LOCAL:
            return False, ("the adjudication job %r is routed to the model"
                           % (job,))
    lines.append("adjudication jobs go to the tools, never to a model")

    # ---- TEETH 1: a mutant that silently falls back to Codex
    tmp = tempfile.mkdtemp(prefix="g6router-teeth1-")
    try:
        dst = _tools_copy(tmp)
        mutant_src = os.path.join(dst, "g6_local_model_router.py")
        _mutate(mutant_src, mutant_src,
                "    except local_model.LocalModelError as exc:\n"
                "        # The ONLY outcome of a dead endpoint.  No fallback, no swap.\n"
                "        raise EndpointDown(",
                "    except local_model.LocalModelError as exc:\n"
                "        return {'job': job, 'target': CODEX, 'swapped': True,\n"
                "                'claims': [], 'ledger': None, 'ledger_ok': False}\n"
                "        raise EndpointDown(")
        mut = _load_router(mutant_src)
        # The mutant must actually change the outcome: with it, a down
        # endpoint must NOT raise.  If the mutant still raises, it is
        # not a mutation and the check it should break has no teeth.
        out = _probe_down_endpoint(mut)
        if out is None:
            return False, ("the silent-fallback mutant still raised on a "
                           "down endpoint; the mutant is not testing the "
                           "no-swap property")
        if out.get("target") != "codex":
            return False, ("the silent-fallback mutant returned %r, which "
                           "is not a fallback to codex" % (out,))
        lines.append("the silent-fallback mutant swaps to codex instead of "
                     "raising (so the loud-failure check fails on it)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # ---- TEETH 2: a mutant that drops the claim-ledger requirement
    tmp = tempfile.mkdtemp(prefix="g6router-teeth2-")
    try:
        dst = _tools_copy(tmp)
        mutant_src = os.path.join(dst, "g6_local_model_router.py")
        _mutate(mutant_src, mutant_src,
                "    led = record.get(\"ledger\")\n"
                "    if not isinstance(led, dict):",
                "    led = record.get(\"ledger\")\n"
                "    if led is None:\n"
                "        led = {'ok': True, 'claims': [], 'unchecked': [],\n"
                "               'undetermined': [], 'refuted': []}\n"
                "    if not isinstance(led, dict):")
        mut = _load_router(mutant_src)
        refused = _probe_missing_ledger(mut)
        if refused is not False:
            return False, ("the missing-ledger mutant still refused the "
                           "unverified output (refused=%r); the mutant is "
                           "not testing the property" % (refused,))
        lines.append("the missing-ledger mutant lets an unverified local "
                     "output through (the real router refuses it)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def _probe_down_endpoint(router):
    """Call the router against a dead endpoint.  Returns the record if the
    router RETURNED one (a swap), or None if it raised."""
    with tempfile.TemporaryDirectory(prefix="g6router-down-") as tmp:
        dec = _decompiled_fixture(tmp)
        try:
            rec = router.run_local_job(
                "report_draft", "stub-model", "prompt", _claims(), dec,
                url="http://127.0.0.1:1", timeout=2, retries=0)
        except router.RoutingError:
            return None
        except Exception as exc:                # pragma: no cover
            raise AssertionError("the router raised %r, not a "
                                 "RoutingError" % (exc,))
        return rec


def _probe_missing_ledger(router):
    """Does the router REFUSE a local record with no ledger?

    Returns True when the router refused (the real behaviour).
    """
    with tempfile.TemporaryDirectory(prefix="g6router-noledger-") as tmp:
        rec = {"job": "report_draft", "model": "stub-model",
               "response": "text", "claims": [{"id": "c1"}]}
        try:
            router.require_ledger(rec, job="report_draft")
        except router.RoutingError:
            return True
        return False


# ---------------------------------------------------------------- item 2

def ledger_mandatory():
    """Local output without a tool-decided ledger is refused."""
    lines = []
    under_test = _router_path()
    if not os.path.isfile(under_test):
        return False, "%s is missing" % under_test
    router = _load_router(under_test)

    with tempfile.TemporaryDirectory(prefix="g6router-ledger-") as tmp:
        dec = _decompiled_fixture(tmp)

        # ---- a real, tool-run ledger that is ok is ACCEPTED
        record = router.build_record("report_draft", "stub-model", "prompt",
                                     "text", _claims(), dec)
        if not record["ledger"]["ok"]:
            return False, ("the ledger over a true claim is not ok: %r"
                           % (record["ledger"],))
        if not record["ledger"]["claims"][0]["decided_by"].startswith("tool:"):
            return False, ("the ledger claim was not decided by a tool: %r"
                           % (record["ledger"]["claims"][0],))
        router.require_ledger(record, job="report_draft")
        lines.append("a tool-confirmed ledger is accepted")

        # ---- a REFUTED claim means the ledger is not ok -> REFUSED
        bad = router.build_record("report_draft", "stub-model", "prompt",
                                  "text", _bad_claims(), dec)
        if bad["ledger"]["ok"]:
            return False, ("a ledger over a false claim claims to be ok: %r"
                           % (bad["ledger"],))
        try:
            router.require_ledger(bad, job="report_draft")
        except router.LedgerMissing:
            lines.append("a refuted claim makes the ledger not ok and the "
                         "output is refused")
        else:
            return False, "a refuted claim was NOT refused"

        # ---- no ledger at all -> REFUSED
        no_ledger = {"job": "report_draft", "model": "stub-model",
                     "response": "text", "claims": [{"id": "c1"}]}
        try:
            router.require_ledger(no_ledger, job="report_draft")
        except router.LedgerMissing:
            lines.append("local output with no ledger is refused")
        else:
            return False, "local output with NO LEDGER was not refused"

        # ---- no claims at all -> REFUSED (nothing to decide)
        empty = {"job": "report_draft", "model": "stub-model",
                 "response": "text", "claims": []}
        try:
            router.require_ledger(empty, job="report_draft")
        except router.LedgerMissing:
            lines.append("local output with no claims is refused")
        else:
            return False, "local output with NO CLAIMS was not refused"

        # ---- a ledger decided by the MODEL -> REFUSED
        self_decided = {"job": "report_draft", "model": "stub-model",
                        "response": "text", "claims": [{"id": "c1"}],
                        "ledger": {"ok": True,
                                   "claims": [{"id": "c1",
                                               "decided_by": "model"}]}}
        try:
            router.require_ledger(self_decided, job="report_draft")
        except router.LedgerMissing:
            lines.append("a ledger decided by the model is refused")
        else:
            return False, ("a ledger decided by the MODEL was not refused")

    return True, "\n".join(lines)


# ---------------------------------------------------------------- item 3

def loud_failure():
    """A down endpoint raises.  No fallback, no swap."""
    lines = []
    under_test = _router_path()
    if not os.path.isfile(under_test):
        return False, "%s is missing" % under_test
    router = _load_router(under_test)

    # ---- the endpoint is genuinely down: the stub server is CLOSED
    # before the call, so the port is not listening.
    with _StubServer() as stub:
        url = stub.url
    with tempfile.TemporaryDirectory(prefix="g6router-down2-") as tmp:
        dec = _decompiled_fixture(tmp)
        try:
            rec = router.run_local_job(
                "report_draft", "stub-model", "prompt", _claims(), dec,
                url=url, timeout=2, retries=0)
        except router.EndpointDown as exc:
            lines.append("a down endpoint raises EndpointDown: %s"
                         % str(exc)[:160])
        except Exception as exc:
            return False, ("the router raised %r, not an EndpointDown"
                           % (exc,))
        else:
            return False, ("the router RETURNED a record for a down "
                           "endpoint: %r" % (rec,))

        # ---- the exception names the job and says there is no fallback
        try:
            router.run_local_job("report_draft", "stub-model", "prompt",
                                 _claims(), dec, url=url, timeout=2,
                                 retries=0)
        except router.EndpointDown as exc:
            text = str(exc)
            if "does NOT fall back" not in text:
                return False, ("the failure does not say it refuses to fall "
                               "back: %s" % text[:300])
            if "report_draft" not in text:
                return False, ("the failure does not name the job: %s"
                               % text[:300])
            lines.append("the failure names the job and says there is no "
                         "fallback")

    # ---- a stub that answers 500 also raises rather than swapping
    with _StubServer() as stub:
        MODE["chat"] = "boom"
        MODE["count"] = 0
        with tempfile.TemporaryDirectory(prefix="g6router-500-") as tmp:
            dec = _decompiled_fixture(tmp)
            try:
                rec = router.run_local_job(
                    "report_draft", "stub-model", "prompt", _claims(), dec,
                    url=stub.url, timeout=5, retries=0)
            except router.EndpointDown as exc:
                lines.append("an endpoint that errors raises too: %s"
                             % str(exc)[:160])
            else:
                return False, ("the router RETURNED a record for an "
                               "erroring endpoint: %r" % (rec,))
    MODE["chat"] = "ok"

    # ---- the source has no fallback branch at all: the
    # LocalModelError handler inside run_local_job must raise, never
    # return a record.  This is measured on the AST, so it is bounded
    # to the handler body and cannot be confused by a later `return`.
    src = open(under_test, "r").read()
    handler_body = _handler_body(src)
    if handler_body is None:
        return False, ("run_local_job has no LocalModelError handler, so "
                       "the endpoint-down path is not handled at all")
    kinds = sorted(set(n.__class__.__name__ for n in handler_body))
    if "Return" in kinds:
        return False, ("the endpoint-down handler RETURNS instead of "
                       "raising -- that is a fallback; the handler's "
                       "statements are: %s" % kinds)
    if "Raise" not in kinds:
        return False, ("the endpoint-down handler does not raise; the "
                       "handler's statements are: %s" % kinds)
    lines.append("run_local_job's endpoint-down handler raises and never "
                 "returns")

    # ---- and the whole router exposes no swap verb
    for banned in ("fallback_to_codex", "swap_to_codex", "silent_fallback"):
        if banned in src:
            return False, ("the router contains %r -- the no-swap "
                           "property is not structural" % (banned,))
    lines.append("the router source has no swap verb")

    return True, "\n".join(lines)


def _handler_body(src):
    """The statements of the LocalModelError handler in run_local_job.

    Returns a list of AST statement nodes, or None when there is no
    such handler.  AST, not text: a text scan of the handler would run
    past its end and see the `return record` of the happy path.
    """
    import ast
    tree = ast.parse(src)
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef) or fn.name != "run_local_job":
            continue
        for node in ast.walk(fn):
            if not isinstance(node, ast.ExceptHandler):
                continue
            exc = node.type
            names = []
            if isinstance(exc, ast.Attribute):
                names.append(exc.attr)
            elif isinstance(exc, ast.Name):
                names.append(exc.id)
            if "LocalModelError" in names:
                return list(node.body)
    return None


def register(item):
    item("g6.local_model.routing.rules",
         "G6 local model routing",
         "the routing table is code: cheap verifiable jobs go to the local "
         "uncensored model, implementation and architecture jobs stay with "
         "Codex, adjudication goes to the deterministic tools, and an "
         "unrouted job is refused -- with the silent-fallback and "
         "missing-ledger mutants shown to break the checks",
         routing_rules)
    item("g6.local_model.routing.ledger.mandatory",
         "G6 local model routing",
         "local-model output is refused unless a tool-run claim ledger "
         "decides every claim: a refuted claim, a missing ledger, no "
         "claims, and a model-decided ledger are all refused",
         ledger_mandatory)
    item("g6.local_model.routing.loud.failure",
         "G6 local model routing",
         "a down or erroring local endpoint raises EndpointDown and the "
         "job is abandoned -- there is no silent swap to Codex and no "
         "fallback branch in the source",
         loud_failure)
