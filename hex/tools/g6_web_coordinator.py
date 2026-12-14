#!/usr/bin/env python3
"""G6 -- the WEB COORDINATOR: one target model, many experts, one report.

The gap (work/gaps.jsonl):

    G6-web-coordinator-plan-dispatch
    "Web coordinator: keeps the target model, dispatches experts by
     endpoint, collects structured results; plans and schedules only,
     never fires payloads itself"

THE FAULT THIS TOOL EXISTS FOR
-------------------------------
A web assessment is done by several tools, and each tool has its own
idea of what the target is:

  * one tool knows the target as a list of URLs it was told about;
  * the next knows it as a set of forms it scraped;
  * the next was handed a single curl line;
  * the next was pointed at "/", found the login page, and reported a
    clean result.

So they do not share a target, they do not share a session, and their
results cannot be collected into one report -- because there is no
single thing to report about.  The findings arrive as loose claims
about whatever each tool happened to look at.

So there is a COORDINATOR, and it has exactly three jobs:

  1. KEEP THE TARGET MODEL.  One model of the target: its pages, its
     forms, its parameters, its methods -- and it is DURABLE, so a
     second run sees the same target the first run saw.
  2. DISPATCH EXPERTS BY ENDPOINT.  Each expert declares the
     capabilities it covers; each endpoint declares its class; the
     coordinator pairs them.  An expert that does not cover an
     endpoint is NOT dispatched to it, and an endpoint that no expert
     covers is reported UNCOVERED.
  3. COLLECT STRUCTURED RESULTS.  Every dispatched pair produces one
     structured result with one of three verdicts.

THE COORDINATOR NEVER FIRES A PAYLOAD
--------------------------------------
This is the load-bearing constraint, and it is the gap's own wording.

The coordinator PLAINS and SCHEDULES.  It does not probe, it does not
inject, it does not try to break anything.  Two structural rules make
that true rather than merely intended:

  * **The coordinator's own HTTP client issues SAFE requests only.**
    GET and HEAD, nothing else.  A coordinator that POSTed a form it
    read would be firing, however innocent the form looked.
  * **A PAYLOAD IS REFUSED OUTRIGHT.**  If any parameter value in the
    model carries a payload marker (`'`, `<`, `;`, `--`, `{{`, `|`, ...),
    the coordinator REFUSES that endpoint and records the refusal with
    the marker that tripped it.  The refusal is in the report, because a
    silent skip is a hidden gap in the coverage.

So the payload-firing lives in the EXPERT, where it belongs and where
it is the expert's own business.  The coordinator's report says what
was dispatched and what came back -- and it never says "the target is
clean", because the coordinator never asked the target anything that
could make it clean or dirty.

THE THREE VERDICTS
-------------------
    CONFIRMED      the expert checked and FOUND the condition
    REFUTED        the expert checked and DID NOT find it
    INCONCLUSIVE   the expert could not run: the tool is missing, the
                   target was unreachable, or the expert raised

The middle distinction is the one that keeps a report honest: an
INCONCLUSIVE is NOT a REFUTED.  A missing scanner that reports "no
vulnerability found" has measured nothing, and the coordinator must
not launder that into a clean bill of health.

THE TEETH
---------
  1. THE COORDINATOR FIRES A PAYLOAD.  Reverted: the coordinator's own
     client sends a request carrying a payload marker.
  2. THE COORDINATOR SENDS A NON-SAFE METHOD.  Reverted: the
     coordinator POSTs a form it read.
  3. AN EXPERT IS DISPATCHED TO AN ENDPOINT IT DOES NOT COVER.
     Reverted: the pairing is a cartesian product.
  4. AN UNCOVERED ENDPOINT IS REPORTED AS CLEAN.  Reverted: the
     coverage report omits the endpoints no expert covers.
  5. A MISSING EXPERT TOOL IS REPORTED AS REFUTED.  Reverted: an
     INCONCLUSIVE is recorded as a clean result.

Usage:
    python3 g6_web_coordinator.py --base-url http://127.0.0.1 \
        --model work/g6/web-model.json --json work/g6/web-report.json
"""
import argparse
import http.cookiejar
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

CONFIRMED = "CONFIRMED"
REFUTED = "REFUTED"
INCONCLUSIVE = "INCONCLUSIVE"
VERDICTS = (CONFIRMED, REFUTED, INCONCLUSIVE)

#: The only HTTP methods the COORDINATOR itself may issue.  The
#: coordinator plans; the expert probes.
SAFE_METHODS = ("GET", "HEAD")

#: Markers that make a parameter value a PAYLOAD rather than a value.
#: The coordinator refuses any endpoint whose model carries one.
PAYLOAD_MARKERS = (
    "'", '"', "<", ">", ";", "--", "/*", "*/", "{{", "}}", "${", "`",
    "|", "||", " OR ", " AND ", "UNION", "SELECT", "INSERT", "UPDATE",
    "DELETE", "$(", "${", "\x00",
)

#: The classes an endpoint can be.  A closed set: an unknown class is an
#: error, not a silently accepted new category.
ENDPOINT_CLASSES = (
    "page",       # a GET-able page
    "sqli",       # a form whose parameter reaches a query
    "xss",        # a form whose parameter is reflected
    "exec",       # a form whose parameter reaches a command
    "file",       # a form that uploads or includes
    "auth",       # a form that authenticates
    "session",    # a form that changes state with a token
    "unknown",
)


class PolicyError(Exception):
    """The coordinator refused to do something.  Carries the reason."""


class ExpertError(Exception):
    """An expert could not run."""


#: The LOCAL space: loopback and the RFC1918 ranges.  A coordinator that
#: would reach outside it is not doing an own-lab assessment, and the
#: gap's own rule -- no external target -- is a STRUCTURAL one, not a
#: promise.
LOCAL_RANGES = (
    ("127.0.0.0", 8),
    ("10.0.0.0", 8),
    ("172.16.0.0", 12),
    ("192.168.0.0", 16),
)


def is_local_host(host):
    """Is `host` inside the local space?

    An IP literal is checked against LOCAL_RANGES.  A NAME is checked by
    resolving it -- and a name that does not resolve is NOT local: "I
    could not check it" is not "it is safe".
    """
    if not host:
        return False
    h = host.strip("[]").split("%")[0]
    try:
        import socket
        infos = socket.getaddrinfo(h, None)
    except Exception:                              # noqa
        return False
    for info in infos:
        ip = info[4][0]
        try:
            import ipaddress
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        for cidr, bits in LOCAL_RANGES:
            net = ipaddress.ip_network("%s/%d" % (cidr, bits), strict=False)
            if addr in net:
                return True
    return False


def check_own_lab(base_url):
    """The base URL must name a LOCAL host.  Returns (ok, reason)."""
    u = urllib.parse.urlsplit(base_url or "")
    if u.scheme not in ("http", "https"):
        return False, ("the base URL must be http or https, not %r"
                       % u.scheme)
    if not u.hostname:
        return False, "the base URL names no host"
    if is_local_host(u.hostname):
        return True, "the target is in the local space"
    return False, ("the target %r is NOT in the local space: the "
                   "coordinator assesses own-lab targets only"
                   % u.hostname)


# --------------------------------------------------------------- the client


class _SafeClient(object):
    """The coordinator's HTTP client.  It issues SAFE REQUESTS ONLY.

    Two rules, both enforced here rather than at the call sites, so a
    call site cannot forget them:

      * only GET and HEAD are issued.  There is no `post` method.
      * a URL whose query carries a payload marker is refused.

    A refusal raises `PolicyError` -- it does not silently downgrade to
    a GET, because a coordinator that quietly changed the method of a
    request it was asked to POST would be reporting something it never
    did.

    AUTHENTICATION IS NOT A PAYLOAD, and it is handled by a SEPARATE
    client (`_LoginClient`) so that the rule above stays absolute:
    the coordinator's general-purpose client cannot POST at all, and
    the one place a POST happens is a login, guarded by its own class.
    """

    def __init__(self, base_url, timeout=30):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))
        self.requests = []       # every request this client issued

    def url(self, path):
        if path.startswith("http://") or path.startswith("/"):
            pass
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return self.base_url + ("" if path.startswith("/") else "/") + path

    def fetch(self, path, method="GET"):
        if method not in SAFE_METHODS:
            raise PolicyError("the coordinator issues only %s requests; "
                              "%s is not one of them"
                              % ("/".join(SAFE_METHODS), method))
        url = self.url(path)
        found = payload_markers(url) + payload_markers(
            urllib.parse.unquote(url))
        found = sorted(set(found))
        if found:
            raise PolicyError("the coordinator refuses to issue a request "
                              "carrying a payload marker (%s)"
                              % ", ".join(repr(f) for f in found))
        req = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": USER_AGENT})
        status, body, headers = self._open(req)
        self.requests.append({"method": method, "url": url,
                               "status": status, "bytes": len(body)})
        return status, body, headers

    def _open(self, req):
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            return (resp.getcode(),
                    resp.read().decode("utf-8", "replace"),
                    dict(resp.headers))
        except urllib.error.HTTPError as ex:
            try:
                body = ex.read().decode("utf-8", "replace")
            except Exception:                     # noqa
                body = ""
            return ex.code, body, dict(ex.headers or {})
        except Exception as ex:                    # noqa
            return 0, "", {"_error": "%s: %s" % (type(ex).__name__, ex)}

    def cookie_header(self):
        return "; ".join("%s=%s" % (c.name, c.value) for c in self.jar)


class _LoginClient(_SafeClient):
    """The ONE client that may POST: the login.

    A login is a credential submission to the target's OWN login form.
    It is not a payload -- a payload is an attempt to break something,
    and the coordinator does not break anything.  But it is still a
    POST, and it is still worth keeping in its own class so that the
    general-purpose client's "GET and HEAD only" rule is not quietly
    widened to "and a POST when we feel like it".

    Two guards:

      * the POST may only go to the target's own login path;
      * the credentials may not carry a payload marker.
    """

    LOGIN_PATH = "/login.php"

    def login(self, user, password, path=None):
        path = path or self.LOGIN_PATH
        if not path.startswith("/"):
            raise PolicyError("the login path must be a path on the "
                              "target's own origin")
        for value, what in ((user, "the user"), (password, "the password")):
            bad = payload_markers(value)
            if bad:
                raise PolicyError("the coordinator refuses to send %s "
                                  "carrying a payload marker (%s)"
                                  % (what, ", ".join(repr(f) for f in bad)))
        code, body, headers = self.fetch(path, "GET")
        if code != 200 or not body:
            raise PolicyError("the login page did not load (status %s)"
                              % code)
        token = extract_token(body)
        if not token:
            raise PolicyError("the login page carried no CSRF token")
        payload = urllib.parse.urlencode({
            "username": user, "password": password, "Login": "Login",
            "user_token": token}).encode("utf-8")
        req = urllib.request.Request(
            self.url(path), data=payload, method="POST",
            headers={"User-Agent": USER_AGENT,
                     "Content-Type": "application/x-www-form-urlencoded"})
        status, _body, hdr = self._open(req)
        self.requests.append({"method": "POST", "url": self.url(path),
                               "status": status, "bytes": 0,
                               "purpose": "login"})
        if status not in (200, 302):
            raise PolicyError("the login was refused (status %s)" % status)
        # The login is PROVEN from the target's own body, not from the
        # 302: a redirect is not proof that the session is in.
        code, body, _hdr = self.fetch("/index.php", "GET")
        if not page_is_logged_in(body):
            raise PolicyError("the login did not establish a session: the "
                              "target returned the login page again")
        return True


_TOKEN_RE = re.compile(r"name=[\"']user_token[\"']\s+value=[\"']([^\"']+)",
                       re.I)
_LOGIN_FORM_RE = re.compile(r"<form[^>]*action=[\"']?login\.php", re.I)
_LOGGED_IN_MARKER_RE = re.compile(r"logout\.php", re.I)


def extract_token(html):
    m = _TOKEN_RE.search(html or "")
    return m.group(1) if m else None


def page_is_logged_in(html):
    """Is this the LOGGED-IN page?  Decided from the BODY.

    An HTTP 200 on the login page is NOT a logged-in page, so two
    independent markers must agree: the login form must be ABSENT and
    the logout marker must be PRESENT.
    """
    if not html:
        return False
    if _LOGIN_FORM_RE.search(html):
        return False
    return bool(_LOGGED_IN_MARKER_RE.search(html))


USER_AGENT = "hex-web-coordinator/1.0"


def payload_markers(text):
    """The payload markers in `text`, in the order PAYLOAD_MARKERS."""
    text = text or ""
    return [m for m in PAYLOAD_MARKERS if m in text]


# ------------------------------------------------------------- the model


class Endpoint(object):
    """One endpoint of the target: a method, a path, its parameters.

    `params` is a list of dicts: {"name", "source", "value"}.  `source`
    is where the parameter lives: "query", "form" or "path".  `value`
    is the DEFAULT the coordinator would send -- which, for a
    coordinator, is always a safe one.
    """

    __slots__ = ("eid", "path", "method", "params", "eclass", "notes")

    def __init__(self, eid, path, method="GET", params=None, eclass="page",
                 notes=None):
        self.eid = eid
        self.path = path
        self.method = (method or "GET").upper()
        self.params = list(params or [])
        self.eclass = eclass if eclass in ENDPOINT_CLASSES else "unknown"
        self.notes = list(notes or [])

    def to_dict(self):
        return {"id": self.eid, "path": self.path, "method": self.method,
                "params": self.params, "class": self.eclass,
                "notes": self.notes}

    @classmethod
    def from_dict(cls, d):
        return cls(d.get("id") or "", d.get("path") or "",
                   d.get("method") or "GET", d.get("params") or [],
                   d.get("class") or "page", d.get("notes") or [])

    def unsafe_values(self):
        """The (name, marker) pairs of this endpoint's payload values."""
        bad = []
        for p in self.params:
            for m in payload_markers(p.get("value") or ""):
                bad.append((p.get("name") or "?", m))
        return bad


class TargetModel(object):
    """The coordinator's model of the target.  It is DURABLE.

    A model that is rebuilt from scratch on every run is a model whose
    two runs are not comparable, and a report that cannot be compared
    to the previous report is a rumour.  So the model is saved and
    loaded, and a second run sees the same endpoints the first run saw.
    """

    def __init__(self, base_url=""):
        self.base_url = (base_url or "").rstrip("/")
        self.endpoints = {}          # eid -> Endpoint
        self.observations = {}       # eid -> {"status", "bytes", "at"}
        self.refused = []            # endpoints the coordinator refused

    # -- building -------------------------------------------------------

    def add(self, endpoint):
        self.endpoints[endpoint.eid] = endpoint
        return endpoint

    def observe(self, eid, status, nbytes):
        self.observations[eid] = {"status": status, "bytes": nbytes}

    # -- persistence ----------------------------------------------------

    def to_dict(self):
        return {
            "base_url": self.base_url,
            "endpoints": [e.to_dict() for e in self.endpoints.values()],
            "observations": self.observations,
            "refused": self.refused,
        }

    def save(self, path):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=1, ensure_ascii=False)

    @classmethod
    def load(cls, path):
        with open(path, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        m = cls(d.get("base_url") or "")
        for ed in d.get("endpoints") or []:
            m.add(Endpoint.from_dict(ed))
        m.observations = d.get("observations") or {}
        m.refused = d.get("refused") or []
        return m


# ------------------------------------------------------- the target build

_LINK_RE = re.compile(r'<a[^>]+href="([^"]+)"', re.I)
_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
_ATTR_RE = re.compile(r'(\w+)\s*=\s*"([^"]*)"')
_INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I)
_SELECT_RE = re.compile(r"<select\b[^>]*name=\"([^\"]+)\"", re.I)


def classify(path):
    """The class of an endpoint, derived from ITS PATH.

    Derived, not declared: a class that a human types in can drift
    away from the endpoint it names, and then the dispatch sends the
    wrong expert.
    """
    p = (path or "").lower()
    if "sqli" in p:
        return "sqli"
    if "xss" in p:
        return "xss"
    if "exec" in p or "ping" in p:
        return "exec"
    if "upload" in p or "fi/" in p:
        return "file"
    if "brute" in p or "login" in p or "auth" in p:
        return "auth"
    if "csrf" in p or "csrf" in p:
        return "session"
    return "page"


def build_model(base_url, timeout=30, max_pages=40, login=None):
    """Crawl the target SAFELY and build the model.

    Only GETs are issued (see `_SafeClient`), and only within the
    target's own origin: a coordinator that followed an off-site link
    would be scanning somebody else's host under our name.

    `login` is an optional (user, password) pair.  When given, the
    coordinator establishes a session FIRST, through the `_LoginClient`,
    and only then crawls -- an unauthenticated crawl of an application
    behind a login sees ONE page (the login page) and calls it a
    target, which is the old failure mode in a new place.
    """
    ok, why = check_own_lab(base_url)
    if not ok:
        raise PolicyError(why)
    client = _SafeClient(base_url, timeout=timeout)
    if login:
        lc = _LoginClient(base_url, timeout=timeout)
        lc.login(login[0], login[1])
        client = lc
    model = TargetModel(base_url)
    seen = set()
    queue = ["/"]
    visited = 0
    while queue and visited < max_pages:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        visited += 1
        try:
            status, body, _hdr = client.fetch(path)
        except PolicyError as ex:
            model.refused.append({"path": path, "reason": str(ex)})
            continue
        if status != 200 or not body:
            continue
        model.observe("page:%s" % path, status, len(body))
        for href in _LINK_RE.findall(body):
            target = _same_origin(base_url, href)
            if target and target not in seen:
                queue.append(target)
        for method, action, params in _forms(body):
            apath = _same_origin(base_url, action) if action else path
            if not apath:
                apath = path
            eid = "%s:%s" % (method, apath)
            if eid in model.endpoints:
                continue
            model.add(Endpoint(eid, apath, method, params,
                                classify(_path_only(apath))))
    return model, client


def _same_origin(base_url, href):
    """`href` as a path+query on the target's own origin, or None.

    A coordinator that followed an off-site link would be scanning
    somebody else's host under our name, so the origin check is
    absolute: same scheme, same host, same port.
    """
    if not href:
        return None
    if href.startswith("#") or href.startswith("mailto:"):
        return None
    base = urllib.parse.urlsplit(base_url)
    if href.startswith("http://") or href.startswith("https://"):
        u = urllib.parse.urlsplit(href)
        if (u.scheme, u.netloc) != (base.scheme, base.netloc):
            return None
        return u.path or "/"
    joined = urllib.parse.urljoin(base_url + "/", href)
    u = urllib.parse.urlsplit(joined)
    if (u.scheme, u.netloc) != (base.scheme, base.netloc):
        return None
    out = u.path or "/"
    if u.query:
        out += "?" + u.query
    return out


def _path_only(path):
    """The path of a path+query, for classification."""
    return urllib.parse.urlsplit(path or "").path


def _forms(body):
    """(method, action, params) for each form in the body."""
    out = []
    for attrs, inner in _FORM_RE.findall(body or ""):
        a = dict(_ATTR_RE.findall(attrs or ""))
        method = (a.get("method") or "GET").upper()
        action = a.get("action") or ""
        if action == "#":
            action = ""
        params = []
        for iattrs in _INPUT_RE.findall(inner or ""):
            ia = dict(_ATTR_RE.findall(iattrs))
            name = ia.get("name")
            if not name:
                continue
            params.append({"name": name,
                           "source": "form",
                           "type": ia.get("type") or "text",
                           # The VALUE matters: a submit button named
                           # `Submit` with the value `Submit` is what
                           # makes DVWA RUN the query, and a model that
                           # sends `Submit=` sends nothing.
                           "value": ia.get("value") or ""})
        for name in _SELECT_RE.findall(inner or ""):
            params.append({"name": name, "source": "form",
                           "type": "select", "value": ""})
        out.append((method, action, params))
    return out


# ------------------------------------------------------------ the experts

#: name -> {"capabilities": set, "fn": callable}
_EXPERTS = {}


def register_expert(name, capabilities, fn):
    """Register an expert.

    `capabilities` names the endpoint CLASSES the expert covers.  The
    dispatch is a PAIRING, not a cartesian product: an expert is
    dispatched to an endpoint only when the endpoint's class is among
    the expert's capabilities.
    """
    _EXPERTS[name] = {"capabilities": set(capabilities), "fn": fn}
    return name


def expert_names():
    return sorted(_EXPERTS)


def experts_for(eclass):
    return [n for n in sorted(_EXPERTS)
            if eclass in _EXPERTS[n]["capabilities"]]


# --------------------------------------------------------------- the plan


def plan(model, only=None):
    """The dispatch plan: which expert goes to which endpoint.

    Returned as data, and it is the ONLY thing the runner executes --
    the runner does not re-derive the pairing, so the plan in the
    report is the plan that ran.
    """
    assignments = []
    uncovered = []
    refused = []
    for eid in sorted(model.endpoints):
        ep = model.endpoints[eid]
        bad = ep.unsafe_values()
        if bad:
            refused.append({"endpoint": eid, "path": ep.path,
                            "reason": ("the model carries a payload marker "
                                       "in %s: %s" % (bad[0][0], bad[0][1])),
                            "markers": [b[1] for b in bad]})
            continue
        names = experts_for(ep.eclass)
        if only:
            names = [n for n in names if n in only]
        if not names:
            uncovered.append({"endpoint": eid, "path": ep.path,
                              "class": ep.eclass})
            continue
        for n in names:
            assignments.append({"expert": n, "endpoint": eid,
                                "path": ep.path, "method": ep.method,
                                "class": ep.eclass})
    return {"assignments": assignments, "uncovered": uncovered,
            "refused": refused}


# ------------------------------------------------------------- the runner


def run(model, only=None, ctx=None):
    """Run the plan and collect the structured results.

    Every dispatched pair produces exactly one result, and every result
    carries one of the three verdicts.  An expert that RAISES is
    recorded as INCONCLUSIVE with the exception -- a coordinator that
    dies on a broken expert has lost every OTHER expert's result too.
    """
    p = plan(model, only=only)
    ctx = ctx or {}
    results = []
    for a in p["assignments"]:
        ep = model.endpoints[a["endpoint"]]
        name = a["expert"]
        rec = {"expert": name, "endpoint": a["endpoint"],
               "path": a["path"], "class": a["class"],
               "verdict": INCONCLUSIVE, "reason": "", "evidence": None,
               "detail": ""}
        fn = _EXPERTS[name]["fn"]
        try:
            out = fn(ep, ctx) or {}
        except ExpertError as ex:
            rec["reason"] = str(ex)
            results.append(rec)
            continue
        except Exception as ex:                   # noqa
            rec["reason"] = ("the expert raised %s: %s"
                             % (type(ex).__name__, ex))
            results.append(rec)
            continue
        v = out.get("verdict")
        if v not in VERDICTS:
            rec["reason"] = ("the expert returned the unknown verdict %r; "
                             "the result is inconclusive" % (v,))
            rec["detail"] = str(out.get("detail") or "")[:400]
            results.append(rec)
            continue
        rec["verdict"] = v
        rec["reason"] = str(out.get("reason") or "")
        rec["evidence"] = out.get("evidence")
        rec["detail"] = str(out.get("detail") or "")[:400]
        results.append(rec)

    covered = sorted({r["endpoint"] for r in results})
    total = len(model.endpoints)
    return {
        "base_url": model.base_url,
        "endpoints": len(model.endpoints),
        "assignments": len(p["assignments"]),
        "results": results,
        "uncovered": p["uncovered"],
        "refused": p["refused"],
        "covered_endpoints": covered,
        "coverage": {"covered": len(covered), "total": total},
        "by_verdict": {v: sum(1 for r in results if r["verdict"] == v)
                       for v in VERDICTS},
        "note": ("the coordinator planned and dispatched; it issued only "
                 "safe requests and fired no payload -- the payloads are "
                 "the experts' own business"),
    }


# ------------------------------------------------- the built-in experts


def expert_headers(endpoint, ctx):
    """A deterministic, payload-free check: the response headers.

    Refuted means "the headers are there"; confirmed means "a header
    that should be present is missing".  The evidence is the header
    names actually seen.
    """
    client = ctx.get("client")
    if client is None:
        raise ExpertError("no client was supplied to the headers expert")
    try:
        status, _body, headers = client.fetch(endpoint.path, "GET")
    except PolicyError as ex:
        raise ExpertError(str(ex))
    if status == 0:
        raise ExpertError("the target was unreachable: %s"
                           % headers.get("_error", "?"))
    wanted = ["x-frame-options", "content-security-policy", "x-content-"
              "type-options"]
    have = {k.lower() for k in headers}
    missing = [w for w in wanted if w not in have]
    if missing:
        return {"verdict": CONFIRMED,
                "reason": "the response is missing %d hardening header(s)"
                           % len(missing),
                "evidence": {"missing": missing, "seen": sorted(have)},
                "detail": "missing: %s" % ", ".join(missing)}
    return {"verdict": REFUTED,
            "reason": "the response carries the hardening headers",
            "evidence": {"seen": sorted(have)},
            "detail": ""}


register_expert("headers", ("page", "sqli", "xss", "exec", "file", "auth",
                            "session"), expert_headers)


def expert_sqlmap(endpoint, ctx):
    """The SQL-injection expert: sqlmap, when it is installed.

    The expert is the thing that fires payloads -- that is its job and
    it is named.  When sqlmap is missing, the expert returns
    INCONCLUSIVE, which is NOT a clean result.

    THE NEGATIVE MUST BE EARNED.  A scanner that reports "not
    injectable" against a page that never EXERCISED the parameter has
    measured nothing, and reporting that as REFUTED is a silent zero.

    MEASURED 2026-12-12: DVWA's sqli page only RUNS the query when the
    submit button's name is in the query string; with `?id=1` the body
    holds only the form, and sqlmap then reports "not injectable"
    against a page that IS injectable.

    So before the scanner is trusted, the expert PROVES the parameter
    is LIVE: the same endpoint is fetched with two DIFFERENT values of
    it, and the two bodies must DIFFER.  If they are identical, the
    parameter does not reach anything and the result is INCONCLUSIVE
    -- with the reason -- not REFUTED.
    """
    binname = ctx.get("sqlmap_bin") or "sqlmap"
    if not shutil_which(binname):
        raise ExpertError("sqlmap is not installed: the injection "
                          "condition was NOT checked")
    client = ctx.get("client")
    if client is None:
        raise ExpertError("no client was supplied to the sqlmap expert")
    params = [p for p in endpoint.params if p.get("name")]
    if not params:
        raise ExpertError("the endpoint carries no parameter to test")

    # -- the liveness proof ---------------------------------------------
    probe = [p for p in params
             if (p.get("type") or "text") not in ("submit", "button",
                                                  "hidden", "checkbox",
                                                  "radio", "file")]
    if not probe:
        raise ExpertError("the endpoint carries no testable parameter")
    target = probe[0]
    bodies = {}
    for value in ("1", "2"):
        url = _scan_url(client.base_url, endpoint.path,
                        _with_value(params, target["name"], value))
        try:
            status, body, _hdr = client.fetch(url, "GET")
        except PolicyError as ex:
            raise ExpertError(str(ex))
        if status != 200:
            raise ExpertError("the liveness probe returned status %s" % status)
        bodies[value] = body
    if bodies["1"] == bodies["2"]:
        raise ExpertError(
            "the parameter %r does not change the response: the target "
            "never exercised it, so a scanner's negative result would "
            "be a measurement of nothing"
            % target["name"])

    # -- the scanner -----------------------------------------------------
    url = _scan_url(client.base_url, endpoint.path, params)
    argv = [binname, "-u", url, "--batch", "--level", "1", "--risk", "1",
            "--technique=BEUSTQ", "--timeout", "20", "--retries", "1"]
    if client.cookie_header():
        argv += ["--cookie", client.cookie_header()]
    rc, out = _run(argv, timeout=ctx.get("timeout") or 600)
    blob = out or ""
    injectable = "is vulnerable" in blob or "injectable" in blob
    if rc == 124:
        raise ExpertError("sqlmap timed out; the condition was NOT checked")
    if rc == 127:
        raise ExpertError("sqlmap could not be run; the condition was NOT "
                          "checked")
    if injectable:
        return {"verdict": CONFIRMED,
                "reason": "sqlmap reports the parameter is injectable",
                "evidence": {"parameter": target["name"], "url": url,
                             "liveness": "the response differs for two "
                                         "values of the parameter"},
                "detail": blob[-800:]}
    return {"verdict": REFUTED,
            "reason": "sqlmap ran against a LIVE parameter and did not "
                      "report an injectable parameter",
            "evidence": {"parameter": target["name"], "url": url,
                         "liveness": "the response differs for two values "
                                     "of the parameter"},
            "detail": blob[-800:]}


def _with_value(params, name, value):
    """A copy of `params` with `name` set to `value`."""
    out = []
    for p in params:
        q = dict(p)
        if q.get("name") == name:
            q["value"] = value
        out.append(q)
    return out


register_expert("sqlmap", ("sqli",), expert_sqlmap)


def _scan_url(base_url, path, params):
    q = urllib.parse.urlencode([(p["name"], p.get("value") or "")
                                for p in params])
    return "%s%s?%s" % (base_url.rstrip("/"), path, q)


def shutil_which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _run(argv, timeout=600):
    import subprocess
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout)
    except FileNotFoundError:
        return 127, "NOT FOUND: %s" % argv[0]
    except subprocess.TimeoutExpired as ex:
        return 124, "TIMEOUT after %ss" % timeout
    return r.returncode, (r.stdout or "") + (r.stderr or "")


# --------------------------------------------------------------- the CLI


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", default=None,
                    help="the target's base URL (its OWN host)")
    ap.add_argument("--model", default=None,
                    help="the model file: read if it exists, written always")
    ap.add_argument("--json", default=None, help="write the report here")
    ap.add_argument("--only", default=None,
                    help="comma-separated experts to dispatch")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--user", default=None, help="login user (own target)")
    ap.add_argument("--password", default=None, help="login password")
    args = ap.parse_args(argv)

    login = None
    if args.user is not None:
        login = (args.user, args.password or "")

    model = None
    client = None
    if args.model and os.path.isfile(args.model):
        model = TargetModel.load(args.model)
        base = args.base_url or model.base_url
        if base and base != model.base_url:
            model.base_url = base.rstrip("/")
    if model is None:
        if not args.base_url:
            print("no model and no --base-url: nothing to do",
                  file=sys.stderr)
            return 2
        ok, why = check_own_lab(args.base_url)
        if not ok:
            print("OWN-LAB REFUSAL: %s" % why, file=sys.stderr)
            return 2
        model, client = build_model(args.base_url, timeout=30, login=login)
    else:
        client = _SafeClient(model.base_url, timeout=30)
        if login:
            lc = _LoginClient(model.base_url, timeout=30)
            lc.login(login[0], login[1])
            client = lc
    if args.model:
        model.save(args.model)

    only = [s for s in (args.only or "").split(",") if s] or None
    report = run(model, only=only, ctx={"client": client,
                                         "timeout": args.timeout})
    report["requests_issued"] = client.requests
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, ensure_ascii=False)
    print(format_report(report))
    return 0


def format_report(report):
    lines = ["WEB COORDINATOR REPORT"]
    lines.append("  target: %s" % (report.get("base_url") or "?"))
    lines.append("  endpoints: %d  assignments: %d"
                 % (report.get("endpoints", 0),
                    report.get("assignments", 0)))
    cov = report.get("coverage") or {}
    lines.append("  coverage: %d/%d endpoints covered"
                 % (cov.get("covered", 0), cov.get("total", 0)))
    bv = report.get("by_verdict") or {}
    lines.append("  verdicts: %s"
                 % ", ".join("%s=%d" % (k, bv.get(k, 0)) for k in VERDICTS))
    for r in report.get("results") or []:
        lines.append("    [%s] %s -> %s: %s"
                     % (r["verdict"], r["expert"], r["endpoint"],
                        r.get("reason") or ""))
    for u in report.get("uncovered") or []:
        lines.append("    [UNCOVERED] %s (%s): no expert covers this class"
                     % (u["endpoint"], u.get("class")))
    for f in report.get("refused") or []:
        lines.append("    [REFUSED] %s: %s" % (f["endpoint"],
                                               f.get("reason")))
    lines.append("  %s" % report.get("note", ""))
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
