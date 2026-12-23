"""HTTP layer probe: response headers, cache state, reflection positions.

Built for Expert labs (web cache deception / reflected XSS) where clicking
pages blind is too slow. Real HTTP via urllib; analyze() is pure for teeth.
"""
import re
import urllib.request
import urllib.error

CACHE_HEADERS = ("x-cache", "cf-cache-status", "age", "cache-control",
                 "expires", "etag", "vary", "x-served-by")


def fetch(url, headers=None, timeout=10):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            return {"url": url, "status": r.status,
                    "headers": {k.lower(): v for k, v in r.headers.items()},
                    "body": body}
    except urllib.error.HTTPError as e:
        return {"url": url, "status": e.code,
                "headers": {k.lower(): v for k, v in e.headers.items()},
                "body": e.read().decode("utf-8", "replace")}


def cache_state(resp):
    h = resp.get("headers", {})
    out = {k: h[k] for k in CACHE_HEADERS if k in h}
    xc = (h.get("x-cache") or h.get("cf-cache-status") or "").lower()
    out["hit"] = "hit" in xc
    out["cacheable"] = bool(xc) or "public" in h.get("cache-control", "")
    return out


def reflections(resp, marker):
    body = resp.get("body", "")
    hits = []
    for m in re.finditer(re.escape(marker), body):
        ctx = body[max(0, m.start() - 60):m.end() + 60]
        hits.append({"pos": m.start(), "context": ctx,
                     "encoded": "&lt;" in ctx or "&quot;" in ctx})
    return hits


def analyze(authed, anon, marker):
    """Cache-deception verdict: authed page content served to anon = hit."""
    a_ref = reflections(authed, marker)
    n_ref = reflections(anon, marker)
    cs = cache_state(anon)
    if n_ref and anon["status"] == 200:
        return {"verdict": "hit", "reason": "anon served authed marker",
                "cache": cs, "anon_reflections": len(n_ref)}
    if a_ref and cs["cacheable"]:
        return {"verdict": "candidate", "reason": "authed marker + cacheable",
                "cache": cs, "authed_reflections": len(a_ref)}
    return {"verdict": "miss", "reason": "no marker leak", "cache": cs}


def probe_pair(url, cookie=None, marker=""):
    authed = fetch(url, {"Cookie": cookie} if cookie else None)
    anon = fetch(url)
    return {"authed_status": authed["status"], "anon_status": anon["status"],
            "analysis": analyze(authed, anon, marker) if marker else None,
            "anon_cache": cache_state(anon)}
