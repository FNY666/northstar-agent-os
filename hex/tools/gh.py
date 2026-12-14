#!/usr/bin/env python3
"""Cached GitHub API client.

Unauthenticated core limit is 60/hr, so every response is cached on disk.
Re-running a lookup for an already-cached repo costs zero API calls.

CLI:
    gh.py repo  <repo> [<repo>...]
    gh.py search <query> [<query>...]
    gh.py rel   <repo> [<repo>...]

Exit codes:
    no command at all      -> exit 2   (the usage is printed)
    an unknown command     -> exit 2   (the reason and the usage are printed)
    otherwise              -> exit 0

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
---------------------------------------------
MEASURED 2026-12-14, before the fix:

    gh.py           -> IndexError traceback, rc=1
    gh.py bogus     -> rc=0 and NO OUTPUT AT ALL

The second one is the worse of the two.  The command chain had no `else`,
so an unknown command fell off the end of the `if` and the process
exited 0 having printed nothing.  A caller that checks the exit code
was told the lookup succeeded; a caller that reads stdout was told the
repo has no releases.  Both readings are wrong, and the platform's own
`g3.repo_release` adapter reads the tool's STDOUT, so the wrong answer
reached the verdict.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "gh-cache")
CACHE = os.path.normpath(CACHE)
os.makedirs(CACHE, exist_ok=True)

UA = "platform-self-improve-research"

USAGE = ("usage: gh.py repo  <repo> [<repo>...]\n"
         "       gh.py search <query> [<query>...]\n"
         "       gh.py rel   <repo> [<repo>...]")


def _cache_path(key):
    safe = "".join(c if (c.isalnum() or c in "-_.") else "_" for c in key)
    return os.path.join(CACHE, safe + ".json")


def _load(key):
    p = _cache_path(key)
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
    return None


def _save(key, obj):
    """Write a cache record, STAMPING WHEN IT WAS FETCHED.

    MEASURED 2026-12-13 (round 15): the record used to carry exactly
    two keys -- `body` and `status` -- and the body holds the
    REPOSITORY's own fields (`created_at`, `updated_at`, `pushed_at`,
    `stargazers_count`, ...) and NOTHING about when the record was
    written.  So a cached record was INDISTINGUISHABLE fresh from
    stale on disk: the only freshness signal was the file's mtime,
    which `tools/cached.py` never read.

    The GitHub response does not carry a fetch time -- the server's
    clock is not the client's, and it is not what "when did I read
    this" means -- so the WRITE is the only place the fetch time can
    come from.  Hence the stamp is taken HERE, at the write, and not
    somewhere else in the file.

    `fetched_at` is UTC ISO-8601 with a trailing `Z`, so it sorts
    lexicographically and parses without a timezone library.
    """
    obj = dict(obj)
    obj["fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(_cache_path(key), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def api(path, cache=True):
    """GET an API path. Returns (obj, status). status 200 ok, 404 not found."""
    key = path
    if cache:
        hit = _load(key)
        if hit is not None:
            return hit["body"], hit["status"]
    url = "https://api.github.com" + path
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = json.loads(r.read().decode("utf-8"))
            status = r.status
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            body = json.loads(e.read().decode("utf-8"))
        except Exception:
            body = {"message": str(e)}
    except Exception as e:
        status = 0
        body = {"message": repr(e)}
    if cache and status in (200, 404):
        _save(key, {"body": body, "status": status})
    return body, status


def repo(full_name):
    body, status = api("/repos/" + full_name)
    if status != 200:
        return {"repo": full_name, "status": status, "error": body.get("message", "")}
    return {
        "repo": full_name,
        "status": 200,
        "stars": body.get("stargazers_count"),
        "forks": body.get("forks_count"),
        "open_issues": body.get("open_issues_count"),
        "pushed_at": body.get("pushed_at"),
        "updated_at": body.get("updated_at"),
        "created_at": body.get("created_at"),
        "archived": body.get("archived"),
        "license": (body.get("license") or {}).get("spdx_id"),
        "language": body.get("language"),
        "desc": body.get("description"),
        "topics": body.get("topics", []),
        "default_branch": body.get("default_branch"),
        "homepage": body.get("homepage"),
        "url": body.get("html_url"),
    }


def search(q, per_page=30):
    body, status = api("/search/repositories?q=" + urllib.parse.quote(q) + f"&sort=stars&order=desc&per_page={per_page}")
    if status != 200:
        return {"status": status, "error": body.get("message", ""), "items": []}
    return {
        "status": 200,
        "total": body.get("total_count"),
        "items": [
            {
                "repo": it["full_name"],
                "stars": it["stargazers_count"],
                "pushed_at": it["pushed_at"],
                "created_at": it["created_at"],
                "desc": it.get("description"),
                "url": it["html_url"],
            }
            for it in body.get("items", [])
        ],
    }


def latest_release(full_name):
    body, status = api("/repos/" + full_name + "/releases/latest")
    if status != 200:
        return None
    return {"tag": body.get("tag_name"), "published_at": body.get("published_at"), "name": body.get("name")}


def latest_commit_date(full_name):
    body, status = api("/repos/" + full_name + "/commits?per_page=1")
    if status != 200 or not body:
        return None
    c = body[0]
    return {"date": c["commit"]["committer"]["date"], "sha": c["sha"][:10], "msg": c["commit"]["message"].split("\n")[0][:80]}


if __name__ == "__main__":
    import urllib.parse  # noqa
    cmd = sys.argv[1] if len(sys.argv) > 1 else None
    operands = sys.argv[2:]
    if cmd in ("repo", "search", "rel") and not operands:
        # A KNOWN COMMAND WITH NO OPERAND IS ALSO A SILENT SUCCESS.
        # MEASURED 2026-12-14, before the fix: `gh.py repo` printed
        # nothing and exited 0, which reads downstream as "the repo has
        # no releases" -- the platform's own `g3.repo_release` adapter
        # reads the tool's STDOUT to decide its verdict.
        print("%s needs at least one %s" % (cmd, "query" if cmd == "search"
                                            else "repo"))
        print(USAGE)
        sys.exit(2)
    if cmd == "repo":
        for r in operands:
            print(json.dumps(repo(r), ensure_ascii=False))
    elif cmd == "search":
        for q in operands:
            res = search(q)
            print(f"### QUERY: {q}  (total={res.get('total')})")
            for it in res.get("items", []):
                print(f"  {it['stars']:>6}  {it['pushed_at'][:10]}  {it['repo']}  :: {(it['desc'] or '')[:100]}")
    elif cmd == "rel":
        for r in operands:
            print(json.dumps({"repo": r, "release": latest_release(r)}, ensure_ascii=False))
    elif cmd is None:
        print(USAGE)
        sys.exit(2)
    else:
        # An UNKNOWN COMMAND WAS NOT A SILENT SUCCESS.
        #
        # MEASURED 2026-12-14, before the fix: the chain above had no
        # `else`, so `gh.py bogus` printed NOTHING and exited 0.  A
        # caller that checks only the exit code was told the query
        # succeeded and had answered nothing.  A tool that answers
        # nothing must not answer "0".
        print("unknown command: %s" % cmd)
        print(USAGE)
        sys.exit(2)
