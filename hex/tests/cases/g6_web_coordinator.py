"""G6 -- the WEB COORDINATOR: one target model, many experts, one report.

The gap (work/gaps.jsonl):

    G6-web-coordinator-plan-dispatch
    "Web coordinator: keeps the target model, dispatches experts by
     endpoint, collects structured results; plans and schedules only,
     never fires payloads itself"

Four items.  The first three run against a fixture target -- a real
HTTP server this test starts on a loopback port -- so the coordinator's
own HTTP behaviour is exercised, not mocked.  The fourth mutates a
COPY of the tool and shows each guard stops working.

  * g6.web.coordinator.keeps.the.target.model -- the model is durable:
    a second run sees the same endpoints, and the model is derived
    from the target's OWN body (the forms, their parameters and their
    values).
  * g6.web.coordinator.dispatches.by.endpoint -- the dispatch is a
    PAIRING, not a cartesian product; an endpoint no expert covers is
    reported UNCOVERED, not quietly dropped; every dispatched pair
    produces exactly one structured result with one of three verdicts.
  * g6.web.coordinator.never.fires.a.payload -- the coordinator's own
    client issues only GET and HEAD, refuses a URL carrying a payload
    marker, and a payload-carrying endpoint is REFUSED and recorded.
  * g6.web.coordinator.has.teeth -- each guard, disabled in a COPY,
    stops working, while the unmutated tool catches all of them.
"""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse

from _common import BASE, TOOLS, tool

TOOL = tool("g6_web_coordinator.py")

sys.path.insert(0, TOOLS)
if BASE not in sys.path:
    sys.path.insert(0, BASE)

import g6_web_coordinator as C     # noqa: E402


# ------------------------------------------------------------- the fixture
#
# A REAL HTTP server on a loopback port.  The coordinator's own client
# talks to it over a socket, so the "safe requests only" rule and the
# "refuses a payload" rule are checked against the wire, not against a
# mock.

_LOGIN_PAGE = """<html><body>
<form method="POST" action="/login.php">
<input type="hidden" name="user_token" value="tok-abc123">
<input type="text" name="username" value="">
<input type="password" name="password" value="">
<input type="submit" name="Login" value="Login">
</form>
</body></html>"""

_INDEX_PAGE = """<html><body>
<p><a href="/logout.php">Logout</a>
<a href="/vulnerabilities/sqli/">sqli</a>
<a href="/vulnerabilities/exec/">exec</a>
<a href="/outside.php">outside</a></p>
<form method="GET" action="/vulnerabilities/sqli/">
<input type="text" size="15" name="id" value="">
<input type="submit" name="Submit" value="Submit">
</form>
</body></html>"""

_SQLI_PAGE = """<html><body>
<form action="#" method="GET">
<input type="text" size="15" name="id" value="">
<input type="submit" name="Submit" value="Submit">
</form>
<p>First name: {who}</p>
</body></html>"""

_EXEC_PAGE = """<html><body>
<form name="ping" action="#" method="post">
<input type="text" name="ip" size="30">
<input type="submit" name="Submit" value="Submit">
</form>
</body></html>"""

_SQLI_STATIC_PAGE = """<html><body>
<form action="#" method="GET">
<input type="text" size="15" name="id" value="">
<input type="submit" name="Submit" value="Submit">
</form>
<p>no query is run here</p>
</body></html>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    """The fixture target.  It records every request it is given."""

    requests = []

    def log_message(self, *a):
        pass

    def _record(self, method):
        _Handler.requests.append({"method": method,
                                  "path": self.path,
                                  "headers": dict(self.headers)})

    def do_GET(self):
        self._record("GET")
        p = urllib.parse.urlsplit(self.path).path
        if p == "/login.php":
            body = _LOGIN_PAGE
        elif p in ("/", "/index.php"):
            body = _INDEX_PAGE
        elif p == "/vulnerabilities/sqli/":
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            who = (q.get("id") or [""])[0]
            body = _SQLI_PAGE.format(who=who)
        elif p == "/vulnerabilities/sqli_static/":
            # a page whose parameter reaches NOTHING: the body is the
            # same for every value of `id`.  This is the silent-zero
            # case -- a scanner's negative against it means nothing.
            body = _SQLI_STATIC_PAGE
        else:
            self.send_response(404)
            self.end_headers()
            return
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_HEAD(self):
        self._record("HEAD")
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        self._record("POST")
        self.send_response(302)
        self.send_header("Location", "/index.php")
        self.end_headers()


class _Fixture(object):
    """The fixture target, running."""

    def __init__(self):
        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       kwargs={"poll_interval": 0.05})
        self.thread.daemon = True

    @property
    def base_url(self):
        return "http://127.0.0.1:%d" % self.port

    def __enter__(self):
        _Handler.requests = []
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        return False


# ------------------------------------------------------------------ item 1

def keeps_the_target_model():
    lines = []
    with _Fixture() as fx:
        model, client = C.build_model(fx.base_url, timeout=10)
        if not model.endpoints:
            return False, "the coordinator found no endpoint at all"
        lines.append("the coordinator found %d endpoints" % len(model.endpoints))

        # the model is derived from the target's OWN body
        sqli_ids = [e for e in model.endpoints.values()
                    if "sqli" in e.path]
        if not sqli_ids:
            return False, ("the model did not find the sqli form the "
                           "target's own body carries")
        ep = sqli_ids[0]
        names = [p["name"] for p in ep.params]
        if "id" not in names:
            return False, ("the model did not record the `id` parameter: %r"
                           % names)
        if "Submit" not in names:
            return False, ("the model did not record the `Submit` "
                           "parameter: %r" % names)
        # the VALUE matters: DVWA only runs the query when the submit
        # button's value is in the query string.
        submit = [p for p in ep.params if p["name"] == "Submit"][0]
        if submit.get("value") != "Submit":
            return False, ("the model recorded the submit button's value "
                           "as %r; a model that sends `Submit=` sends "
                           "nothing" % submit.get("value"))
        lines.append("the model records the parameters AND their values")

        # the endpoint's CLASS is derived, not declared
        if ep.eclass != "sqli":
            return False, ("the sqli endpoint was classified as %r"
                           % ep.eclass)
        lines.append("the endpoint class is derived from the path")

        # a FORM is recorded with its METHOD
        methods = {e.method for e in model.endpoints.values()}
        if "GET" not in methods:
            return False, ("no endpoint was recorded as a GET: the model "
                           "lost the method: %r" % methods)
        lines.append("the model records the method of every endpoint")

        # -- the model is DURABLE -------------------------------------
        tmp = tempfile.mkdtemp(prefix="w14-web-model-")
        try:
            path = os.path.join(tmp, "model.json")
            model.save(path)
            again = C.TargetModel.load(path)
            if set(again.endpoints) != set(model.endpoints):
                return False, ("the reloaded model does not carry the same "
                               "endpoints: %r vs %r"
                               % (sorted(again.endpoints),
                                  sorted(model.endpoints)))
            lines.append("the model is durable: it reloads with the same "
                         "%d endpoints" % len(again.endpoints))
            # and a second BUILD against the same target gives the same
            # set -- otherwise the model is a rumour
            model2, _c2 = C.build_model(fx.base_url, timeout=10)
            if set(model2.endpoints) != set(model.endpoints):
                return False, ("two builds of the same target disagreed on "
                               "the endpoint set")
            lines.append("two builds of the same target agree")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


# ------------------------------------------------------------------ item 2

def dispatches_by_endpoint():
    lines = []
    with _Fixture() as fx:
        model, client = C.build_model(fx.base_url, timeout=10)

        # the dispatch is a PAIRING: an expert is dispatched to an
        # endpoint only when it covers that endpoint's class.
        seen = {}
        for eid, ep in model.endpoints.items():
            names = C.experts_for(ep.eclass)
            if names:
                seen[eid] = names
        if not seen:
            return False, ("no endpoint was paired with any expert: the "
                           "dispatch is broken")
        for eid, names in seen.items():
            cls = model.endpoints[eid].eclass
            for n in names:
                if cls not in C._EXPERTS[n]["capabilities"]:
                    return False, ("the expert %r was paired with the %r "
                                   "endpoint %r it does not cover"
                                   % (n, cls, eid))
        lines.append("every pairing is a capability match")

        # an endpoint NO expert covers is reported UNCOVERED, not dropped
        class _OnlyPage(C.Endpoint):
            pass
        m2 = C.TargetModel(fx.base_url)
        m2.add(C.Endpoint("E-nothing", "/nothing", "GET", [], "page"))
        p = C.plan(m2, only=["sqlmap"])
        if not p["uncovered"]:
            return False, ("an endpoint no expert covers was NOT reported "
                           "as uncovered")
        if any(a["endpoint"] == "E-nothing" for a in p["assignments"]):
            return False, ("an endpoint no expert covers was DISPATCHED "
                           "anyway")
        lines.append("an uncovered endpoint is reported, not dispatched")

        # every dispatched pair produces exactly one result, with one
        # of the three verdicts.
        #
        # The dispatch is checked with ONE expert, so the item does not
        # depend on a scanner being installed: the STRUCTURE of the
        # dispatch is what this item proves.  (A real end-to-end run
        # with the sqlmap expert is the API item's job.)
        report = C.run(model, only=["headers"],
                       ctx={"client": client})
        p2 = C.plan(model, only=["headers"])
        if len(report["results"]) != len(p2["assignments"]):
            return False, ("%d results for %d assignments: a dispatched "
                           "pair produced no result, or a pair produced "
                           "two" % (len(report["results"]),
                                    len(p2["assignments"])))
        for r in report["results"]:
            if r["verdict"] not in C.VERDICTS:
                return False, ("a result carries the unknown verdict %r"
                               % r["verdict"])
            if not r.get("reason"):
                return False, ("a result carries no reason: %r" % r)
        lines.append("%d dispatched pairs -> %d results, each with one of "
                     "the three verdicts and a reason"
                     % (len(p2["assignments"]), len(report["results"])))

        # the report's coverage names the endpoints and the count
        if report["coverage"]["total"] != len(model.endpoints):
            return False, ("the coverage total does not match the model's "
                           "endpoint count")
        lines.append("the coverage report counts the model's endpoints")

        # and the FULL plan -- every expert, not just the headers one
        # -- pairs exactly as many times as there are assignments
        p_full = C.plan(model)
        if not p_full["assignments"]:
            return False, ("the full plan assigned nothing: the dispatch "
                           "is empty")
        if len(p_full["assignments"]) < len(p2["assignments"]):
            return False, ("the full plan assigned FEWER pairs than the "
                           "headers-only plan: the dispatch shrank when "
                           "more experts were available")
        lines.append("the full plan: %d assignments, %d with one expert"
                     % (len(p_full["assignments"]),
                        len(p2["assignments"])))

        # and the report says what it did NOT do
        if "fired no payload" not in report.get("note", ""):
            return False, ("the report does not record that the "
                           "coordinator fired no payload")
        lines.append("the report records that it fired no payload")

    return True, "\n".join(lines)


# ------------------------------------------------------------------ item 3

def never_fires_a_payload():
    lines = []
    with _Fixture() as fx:
        # 1. the coordinator's general client issues only GET and HEAD
        client = C._SafeClient(fx.base_url, timeout=10)
        try:
            client.fetch("/index.php", "POST")
        except C.PolicyError:
            lines.append("the coordinator's client refuses a POST")
        else:
            return False, ("the coordinator's client issued a POST: the "
                           "coordinator can fire")

        # 2. a URL carrying a payload marker is refused
        for marker in ("'", "<script>", ";--", "{{7*7}}"):
            try:
                client.fetch("/vulnerabilities/sqli/?id=%s" % marker)
            except C.PolicyError:
                continue
            return False, ("the coordinator issued a request carrying the "
                           "payload marker %r" % marker)
        lines.append("the coordinator refuses a URL carrying a payload "
                     "marker")

        # 3. the refusal is raised, not silently downgraded to a GET
        before = len(_Handler.requests)
        try:
            client.fetch("/vulnerabilities/sqli/?id=%27", "GET")
        except C.PolicyError:
            pass
        after = len(_Handler.requests)
        if after != before:
            return False, ("the refused request was still SENT (%d new "
                           "requests)" % (after - before))
        lines.append("a refused request is not sent at all")

        # 4. the model's own crawl issued no POST and no payload
        model, client2 = C.build_model(fx.base_url, timeout=10)
        for r in client2.requests:
            if r["method"] not in C.SAFE_METHODS:
                return False, ("the coordinator's own crawl issued a %s"
                               % r["method"])
            if C.payload_markers(r["url"]):
                return False, ("the coordinator's own crawl issued a URL "
                               "carrying a payload marker: %r" % r["url"])
        lines.append("the coordinator's own crawl issued only %s"
                     % "/".join(C.SAFE_METHODS))

        # 5. an endpoint whose model carries a payload is REFUSED and the
        # refusal is RECORDED -- a silent skip is a hidden gap
        m = C.TargetModel(fx.base_url)
        m.add(C.Endpoint("E-evil", "/vuln", "GET",
                         [{"name": "id", "source": "query",
                           "value": "' OR '1'='1"}], "sqli"))
        p = C.plan(m)
        if not p["refused"]:
            return False, ("a payload-carrying endpoint was NOT refused")
        if any(a["endpoint"] == "E-evil" for a in p["assignments"]):
            return False, "a payload-carrying endpoint was dispatched"
        if not p["refused"][0].get("reason"):
            return False, "the refusal carries no reason"
        lines.append("a payload-carrying endpoint is refused and recorded")

        # 6. the login is the ONE post, and it is proved from the body
        lc = C._LoginClient(fx.base_url, timeout=10)
        try:
            lc.login("admin", "admin")
        except C.PolicyError as ex:
            return False, ("the login was refused: %s" % ex)
        lines.append("the login is the only POST, and it is permitted")

        # a login whose credential carries a payload marker is refused
        lc2 = C._LoginClient(fx.base_url, timeout=10)
        try:
            lc2.login("admin", "' OR '1'='1")
        except C.PolicyError:
            lines.append("a login credential carrying a payload is refused")
        else:
            return False, ("the coordinator sent a credential carrying a "
                           "payload marker")

        # 7. a target OUTSIDE the local space is refused.
        #
        # The name is one that resolves to a PUBLIC address (or, on a
        # host with no DNS, to nothing at all -- and "I could not check
        # it" is not "it is local" either, so the guard must refuse it
        # in both cases).
        ok, why = C.check_own_lab("http://example.com/")
        if ok:
            return False, ("the coordinator would accept an off-site "
                           "target: %r" % why)
        if "local space" not in (why or ""):
            return False, ("the own-lab refusal carries no reason: %r" % why)
        lines.append("a target outside the local space is refused")
        # and the loopback target IS accepted
        ok0, why0 = C.check_own_lab(fx.base_url)
        if not ok0:
            return False, ("the own-lab guard refused the loopback "
                           "target: %r" % why0)
        lines.append("the loopback target is accepted")

    return True, "\n".join(lines)


# ------------------------------------------------------------------ item 4

def has_teeth():
    lines = []
    tmp = tempfile.mkdtemp(prefix="w14-web-teeth-")
    try:
        src = open(TOOL).read()

        def variant(tag, old, new):
            if old not in src:
                return None, ("%s: the mutation target %r is not in the "
                              "tool" % (tag, old[:70]))
            path = os.path.join(tmp, "web_%s.py" % tag)
            with open(path, "w") as fh:
                fh.write(src.replace(old, new, 1))
            import importlib.util
            spec = importlib.util.spec_from_file_location("web_%s" % tag,
                                                          path)
            mod = importlib.util.module_from_spec(spec)
            sys.modules["web_%s" % tag] = mod
            spec.loader.exec_module(mod)
            return mod, None

        with _Fixture() as fx:
            # TEETH 1: the SAFE-METHOD rule removed -> the coordinator
            # can POST.
            mod, err = variant("no_method",
                               'if method not in SAFE_METHODS:',
                               'if False:')
            if mod is None:
                return False, err
            cl = mod._SafeClient(fx.base_url, timeout=10)
            try:
                cl.fetch("/index.php", "POST")
            except mod.PolicyError:
                return False, ("teeth 1: with the safe-method rule removed, "
                               "the coordinator still refused the POST -- "
                               "the mutation did not bite")
            lines.append("teeth 1: without the rule, the coordinator POSTs")
            # control
            cl0 = C._SafeClient(fx.base_url, timeout=10)
            try:
                cl0.fetch("/index.php", "POST")
            except C.PolicyError:
                lines.append("teeth 1 control: the unmutated tool refuses")
            else:
                return False, ("teeth 1 control: the unmutated tool issued "
                               "a POST")

            # TEETH 2: the PAYLOAD-MARKER rule removed -> the
            # coordinator fires a payload.
            mod, err = variant("no_marker",
                               'found = payload_markers(url) + '
                               'payload_markers(\n'
                               '            urllib.parse.unquote(url))\n'
                               '        found = sorted(set(found))\n'
                               '        if found:',
                               'found = []\n'
                               '        if found:')
            if mod is None:
                return False, err
            cl = mod._SafeClient(fx.base_url, timeout=10)
            try:
                cl.fetch("/vulnerabilities/sqli/?id=%27", "GET")
            except mod.PolicyError:
                return False, ("teeth 2: with the payload rule removed, the "
                               "coordinator still refused the payload -- "
                               "the mutation did not bite")
            lines.append("teeth 2: without the rule, the coordinator fires "
                         "a payload")
            # control
            cl0 = C._SafeClient(fx.base_url, timeout=10)
            try:
                cl0.fetch("/vulnerabilities/sqli/?id=%27", "GET")
            except C.PolicyError:
                lines.append("teeth 2 control: the unmutated tool refuses")
            else:
                return False, ("teeth 2 control: the unmutated tool fired "
                               "a payload")

            # TEETH 3: the PAIRING removed -> every expert goes to
            # every endpoint.
            mod, err = variant("no_pair",
                               'names = experts_for(ep.eclass)',
                               'names = expert_names()')
            if mod is None:
                return False, err
            m = C.TargetModel(fx.base_url)
            m.add(C.Endpoint("E-auth", "/login", "POST", [], "auth"))
            p = mod.plan(m)
            if not any(a["expert"] == "sqlmap" and
                       a["endpoint"] == "E-auth" for a in p["assignments"]):
                return False, ("teeth 3: with the pairing removed, the "
                               "sqli expert was still not dispatched to an "
                               "auth endpoint -- the mutation did not bite")
            lines.append("teeth 3: without the pairing, the sqli expert "
                         "goes to the auth endpoint")
            # control
            p0 = C.plan(m)
            if any(a["expert"] == "sqlmap" and
                   a["endpoint"] == "E-auth" for a in p0["assignments"]):
                return False, ("teeth 3 control: the unmutated tool "
                               "dispatched the sqli expert to an auth "
                               "endpoint")
            lines.append("teeth 3 control: the unmutated tool does not")

            # TEETH 4: the UNCOVERED report removed -> an endpoint no
            # expert covers is dropped, i.e. reported as clean.
            mod, err = variant("no_uncovered",
                               'uncovered.append({"endpoint": eid, '
                               '"path": ep.path,\n'
                               '                              "class": '
                               'ep.eclass})',
                               'pass')
            if mod is None:
                return False, err
            m2 = C.TargetModel(fx.base_url)
            m2.add(C.Endpoint("E-nothing", "/nothing", "GET", [], "page"))
            p = mod.plan(m2, only=["sqlmap"])
            if p["uncovered"]:
                return False, ("teeth 4: with the uncovered report removed, "
                               "the uncovered endpoint was still reported "
                               "-- the mutation did not bite")
            lines.append("teeth 4: without the report, the uncovered "
                         "endpoint vanishes")
            # control
            p0 = C.plan(m2, only=["sqlmap"])
            if not p0["uncovered"]:
                return False, ("teeth 4 control: the unmutated tool "
                               "dropped the uncovered endpoint")
            lines.append("teeth 4 control: the unmutated tool reports it")

            # TEETH 5: the MISSING-TOOL check removed -> a scanner that
            # is not installed is no longer named as missing, and the
            # run is reported as a result about the TARGET rather than
            # about the missing tool.
            mod, err = variant("no_missing",
                               'if not shutil_which(binname):\n'
                               '        raise ExpertError("sqlmap is not '
                               'installed: the injection "\n'
                               '                          "condition was NOT '
                               'checked")',
                               'if False:\n'
                               '        raise ExpertError("sqlmap is not '
                               'installed: the injection "\n'
                               '                          "condition was NOT '
                               'checked")')
            if mod is None:
                return False, err
            m3 = C.TargetModel(fx.base_url)
            m3.add(C.Endpoint("E-sqli", "/vulnerabilities/sqli/", "GET",
                              [{"name": "id", "source": "query",
                                "value": "1"}], "sqli"))
            missing = "a-binary-that-is-not-installed"
            rep = mod.run(m3, only=["sqlmap"],
                          ctx={"client": C._SafeClient(fx.base_url),
                               "sqlmap_bin": missing})
            rs = [r for r in rep["results"] if r["expert"] == "sqlmap"]
            if not rs:
                return False, ("teeth 5: the mutated copy produced no "
                               "result at all")
            if "not installed" in (rs[0].get("reason") or ""):
                return False, ("teeth 5: with the missing-tool check "
                               "removed, the expert STILL named the tool "
                               "as missing -- the mutation did not bite")
            lines.append("teeth 5: without the check, the missing tool is "
                         "no longer named")
            # control: the unmutated tool names it, and the result is
            # INCONCLUSIVE -- never a clean result.
            rep0 = C.run(m3, only=["sqlmap"],
                         ctx={"client": C._SafeClient(fx.base_url),
                              "sqlmap_bin": missing})
            r0 = [r for r in rep0["results"] if r["expert"] == "sqlmap"]
            if not r0:
                return False, ("teeth 5 control: the unmutated tool "
                               "produced no result")
            if r0[0]["verdict"] != C.INCONCLUSIVE:
                return False, ("teeth 5 control: the unmutated tool "
                               "reported %r for a missing scanner"
                               % r0[0]["verdict"])
            if "not installed" not in (r0[0].get("reason") or ""):
                return False, ("teeth 5 control: the unmutated tool did "
                               "not name the missing tool")
            lines.append("teeth 5 control: the unmutated tool is "
                         "INCONCLUSIVE and names the missing tool")

            # TEETH 6: the LIVENESS PROOF removed -> a scanner's
            # negative is reported as REFUTED against a page that never
            # exercised the parameter.
            mod, err = variant("no_liveness",
                               'if bodies["1"] == bodies["2"]:',
                               'if False:')
            if mod is None:
                return False, err
            # a target whose parameter changes NOTHING
            m4 = C.TargetModel(fx.base_url)
            m4.add(C.Endpoint("E-dead", "/vulnerabilities/sqli_static/",
                              "GET",
                              [{"name": "id", "source": "query",
                                "value": ""}], "sqli"))
            rep = mod.run(m4, only=["sqlmap"],
                          ctx={"client": C._SafeClient(fx.base_url)})
            rs = [r for r in rep["results"] if r["expert"] == "sqlmap"]
            if not rs:
                return False, ("teeth 6: the mutated copy produced no "
                               "result at all")
            if rs[0]["verdict"] == mod.INCONCLUSIVE:
                return False, ("teeth 6: with the liveness proof removed, "
                               "the expert still refused the dead "
                               "parameter -- the mutation did not bite")
            lines.append("teeth 6: without the proof, a dead parameter is "
                         "not INCONCLUSIVE")
            # control
            rep0 = C.run(m4, only=["sqlmap"],
                         ctx={"client": C._SafeClient(fx.base_url)})
            r0 = [r for r in rep0["results"] if r["expert"] == "sqlmap"]
            if not r0 or r0[0]["verdict"] != C.INCONCLUSIVE:
                return False, ("teeth 6 control: the unmutated tool did "
                               "not refuse the dead parameter")
            lines.append("teeth 6 control: the unmutated tool does")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    return True, "\n".join(lines)


def register(item):
    item("g6.web.coordinator.keeps.the.target.model",
         "G6 web coordinator",
         "the coordinator keeps ONE model of the target: the endpoints, "
         "their methods, their parameters and their values are derived "
         "from the target's own body, and the model is durable, so a "
         "second run sees the same target the first run saw",
         keeps_the_target_model)
    item("g6.web.coordinator.dispatches.by.endpoint",
         "G6 web coordinator",
         "experts are dispatched BY ENDPOINT -- the dispatch is a "
         "capability pairing, not a cartesian product; an endpoint no "
         "expert covers is reported UNCOVERED rather than dropped, and "
         "every dispatched pair produces exactly one structured result "
         "with one of the three verdicts",
         dispatches_by_endpoint)
    item("g6.web.coordinator.never.fires.a.payload",
         "G6 web coordinator",
         "the coordinator plans and schedules and never fires a payload: "
         "its own client issues only GET and HEAD, refuses a URL "
         "carrying a payload marker without sending it, and refuses an "
         "endpoint whose model carries one -- and says so in the report",
         never_fires_a_payload)
    item("g6.web.coordinator.has.teeth",
         "G6 web coordinator",
         "the guards have teeth: with the safe-method rule, the "
         "payload-marker rule, the capability pairing, the uncovered "
         "report, the missing-tool check or the liveness proof disabled "
         "in a COPY of the tool, each stops working, while the "
         "unmutated tool catches all six",
         has_teeth)
