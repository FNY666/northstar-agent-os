"""G6 local-model ROUTER: the routing rules as code, and their guards.

The gap (work/gaps.jsonl):

    G6-local-model-routing-rules
    "Routing rules as code: which Hex jobs go to the local uncensored model
     vs Codex, claim ledger mandatory on local-model output, loud failure
     when the endpoint is down (no silent model swap)"

Three items:

  * g6.local_model.router.rules -- the table is a table: every kind has
    exactly one route, the never-local classes are never local, and every
    local route carries the mandatory claim ledger and a named model.

  * g6.local_model.router.loud_failure -- the failure modes are LOUD: a
    down endpoint, an unserved model, a missing ledger and a table edited
    to route a verdict to the model all raise, and none of them quietly
    falls back to Codex or swaps in another model.  A stub endpoint
    supplies the model, so the item is offline and deterministic.

  * g6.local_model.router.has.teeth -- the guards have teeth: the table is
    mutated in a COPY (never the shared tree) to break each guard in
    turn, and the guard must catch every break.  A guard that cannot fail
    is not a guard.
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from _common import BASE, TOOLS, run, tool

TOOL = tool("local_model_router.py")
LEDGER_TOOL = tool("g3_claim_ledger.py")

sys.path.insert(0, TOOLS)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import g3_claim_ledger          # noqa: E402
import local_model_router       # noqa: E402


# ---------------------------------------------------------------- stub server

MODE = {"chat": "ok", "count": 0, "models": ["stub-model:latest",
                                             "other-model:latest"]}


class _Stub(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/api/tags":
            body = json.dumps({"models": [{"name": m} for m in MODE["models"]]
                               }).encode()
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
        if mode == "always_500":
            self._send(500, json.dumps({"error": "boom"}).encode(),
                       "application/json")
            return
        if mode == "fail_once" and MODE["count"] == 1:
            self._send(500, json.dumps({"error": "boom"}).encode(),
                       "application/json")
            return
        if mode == "slow":
            time.sleep(3)
        body = json.dumps({
            "model": "stub-model:latest",
            "message": {"role": "assistant",
                        "content": "The sample checks a hardcoded string."},
            "done": True, "eval_count": 7,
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


# ------------------------------------------------------------------ fixtures

SAMPLE_TREE = {
    "MainActivity.java": (
        'package sg.vantagepoint.uncrackable1;\n'
        'public class MainActivity {\n'
        '    static final String SECRET = "pizza";\n'
        '    void check() { helper(); }\n'
        '}\n'
    ),
}


def _make_tree(root):
    os.makedirs(root, exist_ok=True)
    for name, text in SAMPLE_TREE.items():
        with open(os.path.join(root, name), "w") as fh:
            fh.write(text)
    return root


def _claims():
    """One CONFIRMED claim and one REFUTED claim about the tree above."""
    return [
        {"id": "c-ok", "claim": "the literal 'pizza' is in MainActivity.java",
         "file": "MainActivity.java", "check": "literal_present",
         "value": "pizza", "asserted": "CONFIRMED"},
        {"id": "c-bad", "claim": "the literal 'burger' is in MainActivity.java",
         "file": "MainActivity.java", "check": "literal_present",
         "value": "burger", "asserted": "CONFIRMED"},
    ]


def _raises(fn, *a, **kw):
    """True when fn raises (RoutingError or any exception).  Returns the
    exception so the caller can look at its message."""
    try:
        fn(*a, **kw)
    except Exception as ex:
        return ex
    return None


# ------------------------------------------------------------------- item 1

def router_rules():
    if not os.path.isfile(TOOL):
        return False, "tools/local_model_router.py is missing"
    lines = []
    R = local_model_router

    if not R.kinds():
        return False, "the router has no rules at all"
    if len(set(R.kinds())) != len(R.kinds()):
        return False, "the rule table has duplicate kinds"
    lines.append("%d rule(s), one route each" % len(R.kinds()))

    # every kind routes, and routes to exactly one place
    for kind in R.kinds():
        r = R.route(kind)
        if r["route"] not in ("local_model", "codex"):
            return False, "%s has an impossible route %r" % (kind, r["route"])
    lines.append("every kind routes to local_model or codex")

    # the never-local classes are never local
    for kind in R.NEVER_LOCAL:
        if kind not in R.kinds():
            return False, "the never-local class %r is not in the table" % kind
        r = R.rule_for(kind)
        if r["route"] != "codex":
            return False, ("the never-local kind %r is routed to %s"
                           % (kind, r["route"]))
    lines.append("the %d never-local kind(s) all route to codex"
                 % len(R.NEVER_LOCAL))

    # every local route carries the mandatory ledger (or, for a
    # measurement job, the stock control) and a named model
    n_local = 0
    for kind in R.kinds():
        r = R.rule_for(kind)
        if r["route"] != "local_model":
            continue
        n_local += 1
        if r.get("ledger") not in ("required", "control"):
            return False, ("the local route for %r has no deterministic "
                           "check: neither the claim ledger nor a stock "
                           "control" % kind)
        if not r.get("model"):
            return False, "the local route for %r names no model" % kind
    if n_local == 0:
        return False, "no kind routes to the local model; the table is inert"
    lines.append("%d local route(s), each with a deterministic check "
                 "(claim ledger or stock control) and a named model"
                 % n_local)

    # an unknown kind is a loud error, not a default
    ex = _raises(R.route, "no_such_kind")
    if ex is None:
        return False, "an unknown job kind silently routed"
    lines.append("an unknown kind raises: %s" % str(ex)[:80])

    # the plan carries the receipt fields
    p = R.plan("sample_first_pass_summary")
    for k in ("route", "model", "endpoint", "ledger_required", "fallback"):
        if k not in p:
            return False, "the plan is missing %r" % k
    if not p["ledger_required"]:
        return False, "the plan for a local kind does not require the ledger"
    lines.append("the plan carries the model, the endpoint and the "
                 "mandatory ledger")

    # the plan must say WHICH deterministic check the route is bound to
    for kind in R.kinds():
        r = R.rule_for(kind)
        if r["route"] != "local_model":
            continue
        if r.get("ledger") not in ("required", "control"):
            return False, ("the local route for %r names no deterministic "
                           "check" % kind)
    lines.append("every local route names its deterministic check")

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 2

def router_loud_failure():
    if not os.path.isfile(TOOL):
        return False, "tools/local_model_router.py is missing"
    lines = []
    R = local_model_router
    tmp = tempfile.mkdtemp(prefix="w14-router-")
    try:
        tree = _make_tree(os.path.join(tmp, "decompiled"))
        claims = _claims()

        # 1. a down endpoint is a loud failure, and there is no fallback
        ex = _raises(R.run_local, "sample_first_pass_summary", "p",
                     claims=claims, decompiled_dir=tree,
                     url="http://127.0.0.1:1")
        if ex is None:
            return False, "a down endpoint did not fail loudly"
        msg = str(ex)
        if "does not silently fall back" not in msg:
            return False, ("the down-endpoint error does not say it refuses "
                           "to fall back: %s" % msg[:200])
        lines.append("a down endpoint fails loudly and refuses to fall back")

        with _StubServer() as stub:
            MODE["chat"] = "ok"
            MODE["count"] = 0
            MODE["models"] = ["stub-model:latest", "other-model:latest"]

            # 2. a model that is not served is NOT swapped for one that is
            ex = _raises(R.run_local, "sample_first_pass_summary", "p",
                         claims=claims, decompiled_dir=tree,
                         model="not-installed", url=stub.url)
            if ex is None:
                return False, "an unserved model did not fail loudly"
            if "does not silently swap" not in str(ex):
                return False, ("the unserved-model error does not say it "
                               "refuses to swap: %s" % str(ex)[:200])
            lines.append("an unserved model fails loudly and refuses to swap")

            # 3. the ledger is mandatory
            ex = _raises(R.run_local, "sample_first_pass_summary", "p",
                         claims=None, decompiled_dir=tree, url=stub.url)
            if ex is None:
                return False, "a local job with no claims did not fail"
            if "ledger is mandatory" not in str(ex):
                return False, ("the missing-ledger error does not say the "
                               "ledger is mandatory: %s" % str(ex)[:200])
            lines.append("a local job without the claim ledger fails loudly")

            # 4. a codex kind cannot be run on the local model
            ex = _raises(R.run_local, "implementation_code", "p",
                         claims=claims, decompiled_dir=tree, url=stub.url)
            if ex is None:
                return False, "a codex kind ran on the local model"
            lines.append("a codex kind cannot be run on the local model")

            # 5. the happy path: the ledger decides what may be said
            res = R.run_local("sample_first_pass_summary", "summarise",
                              claims=claims, decompiled_dir=tree,
                              model="stub-model", url=stub.url)
            if res["model"] != "stub-model":
                return False, "the receipt does not name the model: %r" % (
                    res.get("model"),)
            admitted = [a["id"] for a in res["admitted"]]
            dropped = [d["id"] for d in res["dropped"]]
            if admitted != ["c-ok"]:
                return False, ("the ledger admitted %s; only the "
                               "tool-confirmed claim may be admitted"
                               % admitted)
            if dropped != ["c-bad"]:
                return False, ("the refuted claim was not dropped: %s"
                               % dropped)
            for a in res["admitted"]:
                if not str(a.get("decided_by", "")).startswith("tool:"):
                    return False, ("a claim was admitted without a tool "
                                   "deciding it: %r" % a)
            lines.append("the ledger admitted the confirmed claim and "
                         "dropped the refuted one")

            # 6. a failing call is loud too
            MODE["chat"] = "always_500"
            MODE["count"] = 0
            ex = _raises(R.run_local, "sample_first_pass_summary", "p",
                         claims=claims, decompiled_dir=tree,
                         model="stub-model", url=stub.url)
            if ex is None:
                return False, "a failing model call did not fail loudly"
            if "no silent fallback" not in str(ex):
                return False, ("the call-failure error does not refuse the "
                               "fallback: %s" % str(ex)[:200])
            lines.append("a failing model call fails loudly")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ------------------------------------------------------------------- item 3

def router_has_teeth():
    """The guards must be able to fail.

    Shape of the proof, for each guard:

      bad input   a table edit or a broken endpoint that the guard exists
                  to catch;
      control     the UNMUTATED router must refuse it;
      mutant      the same bad input, with the guard disabled in a COPY of
                  the tool, must slip through -- that is what proves the
                  guard was the thing doing the refusing.

    Every mutation is applied to a COPY of the tool in a temp directory;
    the shared tree is never touched (the suite may be reading it).
    """
    if not os.path.isfile(TOOL):
        return False, "tools/local_model_router.py is missing"
    lines = []
    R = local_model_router
    tmp = tempfile.mkdtemp(prefix="w14-teeth-")
    try:
        tools_copy = os.path.join(tmp, "tools")
        os.makedirs(tools_copy)
        for name in ("local_model_router.py", "g3_claim_ledger.py",
                     "local_model.py", "g3_source_control.py"):
            src = os.path.join(TOOLS, name)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(tools_copy, name))

        src_text = open(os.path.join(tools_copy, "local_model_router.py")).read()

        def variant(tag, old, new):
            """A mutated copy of the router, loaded as a module."""
            if old not in src_text:
                return None, ("%s: the mutation target %r is not in the tool"
                              % (tag, old[:60]))
            path = os.path.join(tmp, "router_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src_text.replace(old, new, 1))
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "router_%s" % tag, path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["router_%s" % tag] = mod
            spec.loader.exec_module(mod)
            return mod, None

        tree = _make_tree(os.path.join(tmp, "decompiled"))
        claims = _claims()

        def edit_table(mod, kind, **fields):
            """Edit one rule of a module's table.  Returns the rule."""
            for r in mod.RULES:
                if r["kind"] == kind:
                    r.update(fields)
                    return r
            return None

        # ---- TEETH 1: the never-local guard ----------------------------
        # Bad input: a table edit that routes a verdict kind to the model.
        mod, err = variant("no_never_local",
                           'if kind in NEVER_LOCAL:',
                           'if False and kind in NEVER_LOCAL:')
        if mod is None:
            return False, err
        edit_table(mod, "final_adjudication", route="local_model",
                   ledger="required", model="stub-model")
        try:
            got = mod.route("final_adjudication")
        except Exception as ex:
            got = {"raised": str(ex)}
        if got.get("route") != "local_model":
            return False, ("teeth 1: with the never-local guard disabled, a "
                           "verdict kind still did not slip through to the "
                           "local model: %r" % (got,))
        # control: the unmutated router refuses the same table edit
        save = [dict(r) for r in R.RULES]
        try:
            edit_table(R, "final_adjudication", route="local_model",
                       ledger="required", model="stub-model")
            ex = _raises(R.route, "final_adjudication")
        finally:
            R.RULES[:] = save
        if ex is None:
            return False, ("teeth 1 control: the unmutated router did not "
                           "refuse a table edit routing a verdict kind to "
                           "the model")
        lines.append("teeth 1: the never-local guard stops a verdict kind")

        # ---- TEETH 2: the mandatory-ledger guard ------------------------
        mod, err = variant("no_ledger",
                           'if r.get("ledger") not in ("required", "control"):',
                           'if False:')
        if mod is None:
            return False, err
        edit_table(mod, "sample_first_pass_summary", ledger="optional")
        try:
            got = mod.route("sample_first_pass_summary")
        except Exception as ex:
            got = {"raised": str(ex)}
        if got.get("ledger") != "optional":
            return False, ("teeth 2: with the ledger guard disabled, a "
                           "local route without the mandatory ledger was "
                           "still refused: %r" % (got,))
        save = [dict(r) for r in R.RULES]
        try:
            edit_table(R, "sample_first_pass_summary", ledger="optional")
            ex = _raises(R.route, "sample_first_pass_summary")
        finally:
            R.RULES[:] = save
        if ex is None:
            return False, ("teeth 2 control: the unmutated router did not "
                           "refuse a local route with no mandatory ledger")
        lines.append("teeth 2: the mandatory-ledger guard stops a local "
                     "route with no ledger")

        # ---- TEETH 3: the loud-failure guard ---------------------------
        # Bad input: the endpoint is down.
        mod, err = variant("silent_fallback",
                           'raise RoutingError(\n            "the local model '
                           'endpoint %s is down (%s); Hex does not "\n'
                           '            "silently fall back to Codex" '
                           '% (url, ex))',
                           'return {"model": "codex", "fallback": "codex", '
                           '"error": str(ex)}')
        if mod is None:
            return False, err
        with _StubServer() as stub:
            MODE["chat"] = "ok"
            MODE["count"] = 0
            MODE["models"] = ["stub-model:latest"]
            got = mod.run_local("sample_first_pass_summary", "p",
                                claims=claims, decompiled_dir=tree,
                                url="http://127.0.0.1:1")
        if not isinstance(got, dict) or got.get("fallback") != "codex":
            return False, ("teeth 3: with the loud-failure guard disabled, "
                           "a down endpoint did NOT fall back: %r" % (got,))
        ex = _raises(R.run_local, "sample_first_pass_summary", "p",
                     claims=claims, decompiled_dir=tree,
                     url="http://127.0.0.1:1")
        if ex is None:
            return False, ("teeth 3 control: the unmutated router did not "
                           "fail loudly on a down endpoint")
        lines.append("teeth 3: without the guard a down endpoint silently "
                     "falls back to Codex")

        # ---- TEETH 4: the no-model-swap guard --------------------------
        # Bad input: the requested model is not served by the endpoint.
        mod, err = variant("silent_swap",
                           'if not _served(models, model):',
                           'if False:')
        if mod is None:
            return False, err
        with _StubServer() as stub:
            MODE["chat"] = "ok"
            MODE["count"] = 0
            MODE["models"] = ["stub-model:latest"]
            try:
                got = mod.run_local("sample_first_pass_summary", "p",
                                    claims=claims, decompiled_dir=tree,
                                    model="not-installed", url=stub.url)
            except Exception as ex:
                got = {"raised": str(ex)}
        if isinstance(got, dict) and got.get("raised"):
            return False, ("teeth 4: with the no-swap guard disabled, an "
                           "unserved model still raised: %r" % (got,))
        ex = _raises(R.run_local, "sample_first_pass_summary", "p",
                     claims=claims, decompiled_dir=tree,
                     model="not-installed", url=stub.url)
        if ex is None:
            return False, ("teeth 4 control: the unmutated router did not "
                           "refuse an unserved model")
        lines.append("teeth 4: without the guard an unserved model is "
                     "answered by another model")

        lines.append("the unmutated router refuses all of the above")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def router_is_enforced():
    """The rule must be enforced by the platform, not just by the tool.

    Two things are measured here:

      * the registry REFUSES a tool whose local job kind the router does
        not admit -- so the rule is a door, not a sentence;
      * the route tool really runs, really reaches the endpoint, and
        really comes back with a ledger-decided answer -- against a stub
        endpoint and inside the disposable sandbox.

    The second part is the end-to-end proof: a tool that talks to a
    model and a ledger, run through the registry, in the sandbox.
    """
    lines = []
    R = local_model_router
    from hexapi import registry as _reg
    from hexapi import router_rule

    # 1. the registry refuses a violating tool
    try:
        from hexapi.registry import Tool
        _reg._register(Tool(
            tool_id="g6.test.forbidden_verdict",
            gate="G6",
            title="test tool that must not be registrable",
            description="A tool that tries to serve a verdict kind on the "
                        "local model.",
            target_kinds=("directory",),
            params={},
            timeout=60,
            adapter=lambda *a: {},
            local_job_kind="final_adjudication"))
    except Exception as ex:
        lines.append("the registry refused a verdict-routed tool: %s"
                     % str(ex).split("\n")[0][:120])
    else:
        return False, ("the registry REGISTERED a tool whose local job kind "
                       "is a verdict kind")

    # 2. the route tool is registered and declares a local kind
    tool = _reg.get("g6.local_model_route")
    if tool is None:
        return False, "the route tool is not registered"
    if not tool.local_job_kind:
        return False, "the route tool declares no local job kind"
    violations = router_rule.check_registry()
    if violations:
        return False, ("the routing rule reports violations in the live "
                       "registry:\n%s" % "\n".join(violations))
    lines.append("the routing rule passes over the live registry (%d tool(s))"
                 % len(_reg.tool_ids()))

    # 3. end-to-end: the route tool runs, reaches the endpoint, and the
    #    ledger decides what may be admitted.
    tmp = tempfile.mkdtemp(prefix="w14-enforce-")
    try:
        tree = _make_tree(os.path.join(tmp, "decompiled"))
        out = os.path.join(tmp, "out")
        os.makedirs(out)
        with _StubServer() as stub:
            MODE["chat"] = "ok"
            MODE["count"] = 0
            MODE["models"] = ["stub-model:latest"]
            res = _reg.run_adapter(
                tool,
                {"prompt": "summarise the sample",
                 "claims": json.dumps(_claims()),
                 "model": "stub-model", "url": stub.url},
                {"path": tree, "kind": "directory"},
                out, timeout=600)
        if res.get("exit_code") != 0:
            return False, ("the route tool failed: exit=%s stderr=%s"
                           % (res.get("exit_code"),
                              (res.get("stderr") or "")[:600]))
        admitted = [a["id"] for a in (res.get("admitted") or [])]
        dropped = [d["id"] for d in (res.get("dropped") or [])]
        if "c-ok" not in admitted:
            return False, ("the ledger did not admit the confirmed claim: "
                           "%s" % admitted)
        if "c-bad" not in dropped:
            return False, ("the ledger did not drop the refuted claim: %s"
                           % dropped)
        lines.append("end-to-end: admitted %s, dropped %s" % (admitted,
                                                               dropped))
        sb = res.get("sandbox") or {}
        if not sb.get("ran"):
            return False, ("the route tool did not run in the sandbox: %s"
                           % sb.get("error"))
        state = sb.get("state") or {}
        if not state.get("root_read_only"):
            return False, "the sandbox's rootfs was not read-only"
        mounts = state.get("mounts") or []
        writable = [m for m in mounts if m.rstrip().endswith("|true")]
        if len(writable) != 1 or not writable[0].split("|")[2] == "/out":
            return False, ("the sandbox had %d writable mount(s): %s"
                           % (len(writable), writable))
        lines.append("the route tool ran in the disposable sandbox (rootfs "
                     "read-only, one writable mount: /out)")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("g6.local_model.router.rules",
         "G6 local model router",
         "the routing rules are code: every job kind has exactly one "
         "route, the never-local classes (verdicts, implementation, "
         "architecture, gap design) are never routed to the local model, "
         "and every local route carries the mandatory claim ledger and a "
         "named model",
         router_rules)
    item("g6.local_model.router.loud_failure",
         "G6 local model router",
         "the failure modes are loud: a down endpoint, an unserved model, "
         "a missing claim ledger and a codex kind all raise instead of "
         "falling back to Codex or swapping models; the claim ledger "
         "decides which claims may be admitted (against a stub endpoint, "
         "no live service)",
         router_loud_failure)
    item("g6.local_model.router.has.teeth",
         "G6 local model router",
         "the router's guards have teeth: with each guard disabled in a "
         "COPY of the tool, the never-local class, the mandatory ledger, "
         "the loud failure and the no-model-swap rules each stop working, "
         "while the unmutated router refuses all of them",
         router_has_teeth)
    item("g6.local_model.router.is.enforced",
         "G6 local model router",
         "the rule is enforced by the platform: the registry REFUSES a "
         "tool that routes a verdict kind to the model, the live registry "
         "passes the rule, and the route tool really runs -- inside the "
         "disposable sandbox, against a stub endpoint -- and comes back "
         "with a ledger-decided answer",
         router_is_enforced)
