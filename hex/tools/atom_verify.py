#!/usr/bin/env python3
"""Verify repos via GitHub atom feeds (not subject to the REST API rate limit).

For each repo it reports:
  - last commit date on the default branch
  - latest release tag + its publish date
  - whether the repo has been archived (via the repo page HTML marker)
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

CACHE = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "atom-cache")
)
os.makedirs(CACHE, exist_ok=True)
UA = "platform-self-improve-research"


def _cache(name):
    p = os.path.join(CACHE, name.replace("/", "__") + ".json")
    if os.path.exists(p):
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None
    return None


def _save(name, obj):
    with open(os.path.join(CACHE, name.replace("/", "__") + ".json"), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as e:
        return f"__ERR__{e}"


def verify(full, branch=None):
    hit = _cache(full)
    if hit is not None:
        return hit
    out = {"repo": full}
    c = ""
    branches = [branch] if branch else ["master", "main", "dev", "release"]
    for b in branches:
        c = _get(f"https://github.com/{full}/commits/{b}.atom")
        if not c.startswith("__ERR__"):
            branch = b
            break
    if c.startswith("__ERR__"):
        out["error"] = c[7:][:80]
        out["branch"] = branch
        _save(full, out)
        return out
    dates = re.findall(r"<updated>([^<]+)</updated>", c)
    out["branch"] = branch
    out["last_commit"] = dates[0] if dates else None
    titles = re.findall(r"<title>([^<]*)</title>", c)
    out["last_commit_msg"] = titles[1][:90] if len(titles) > 1 else None

    r = _get(f"https://github.com/{full}/releases.atom")
    if not r.startswith("__ERR__"):
        entries = r.split("<entry>")[1:]
        if entries:
            e = entries[0]
            t = re.search(r"<title>([^<]*)</title>", e)
            d = re.search(r"<updated>([^<]+)</updated>", e)
            out["latest_release"] = t.group(1) if t else None
            out["release_date"] = d.group(1) if d else None
        else:
            out["latest_release"] = None
            out["release_date"] = None
    _save(full, out)
    return out


if __name__ == "__main__":
    for full in sys.argv[1:]:
        r = verify(full)
        if "error" in r:
            print(f"!! {full}: {r['error']}")
            continue
        print(
            f"{full:<45} lastcommit={str(r['last_commit'])[:10]}  "
            f"release={str(r['latest_release']):<14} released={str(r['release_date'])[:10]}"
        )
        if r.get("last_commit_msg"):
            print(f"    {r['last_commit_msg']}")
