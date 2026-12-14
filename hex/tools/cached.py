#!/usr/bin/env python3
"""Read cached GitHub API repo metadata (stars/license/pushed) from disk.

Usage: python3 cached.py repo1 repo2 ...
Prints a compact table; 'MISS' means not yet fetched via the API.

THE FETCH TIME, AND WHY IT IS IN THE OUTPUT
--------------------------------------------
MEASURED 2026-12-13 (round 15): every one of the 105 `_repos_*.json`
records in `data/gh-cache/` carried exactly two keys -- `body` and
`status` -- and the body holds the REPOSITORY's own fields
(`created_at`, `updated_at`, `pushed_at`, `stargazers_count`, ...) and
NOTHING about when the record was written.  So a cached record was
INDISTINGUISHABLE fresh from stale on disk: the only freshness signal
was the file's mtime, and this tool never read it.  The answer was
therefore "as fresh as the last fetch, and I cannot tell you which" --
and that is not a fact a finding can rest on.

`tools/gh.py` now stamps `fetched_at` (UTC ISO-8601) at the WRITE, and
this tool SURFACES it.  Three answers, not two:

  fetched=<age>   the record carries a fetch time, and this is how old
                  it is
  fetched=UNKNOWN the record carries NO fetch time -- every record
                  written before the writer learned to stamp them
  fetched=FUTURE  the fetch time is in the future (clock skew, or a
                  planted record), so the age cannot be computed

`UNKNOWN` IS FAIL-CLOSED, NOT A GUESS.  A record whose age is unknown
is not reported as fresh; it is reported as unknown.  "I cannot tell"
and "it is new" are different answers, and only the first one is
honest about a record with no fetch time.

THE REPOSITORY'S OWN `pushed_at` IS NOT THE FETCH TIME
------------------------------------------------------
`push=2024-08-20` says when the repository was last pushed TO.  It says
nothing about when this tool last READ it, and the two can be years
apart.  They are printed in separate columns for that reason.
"""
import datetime
import glob
import json
import os
import sys

CACHE = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "gh-cache")
)

#: How a record's age is reported when it carries no fetch time.
UNKNOWN = "UNKNOWN"
#: How a record's age is reported when its fetch time is in the future.
FUTURE = "FUTURE"


def _parse_ts(value):
    """A UTC ISO-8601 timestamp as a datetime, or None if unusable."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def fetched_age(record, now=None):
    """How old the record is, as a string.

    Returns `UNKNOWN` when the record carries no usable fetch time, and
    `FUTURE` when its fetch time is later than now.  Never guesses.
    """
    stamp = record.get("fetched_at")
    dt = _parse_ts(stamp)
    if dt is None:
        return UNKNOWN
    if now is None:
        now = datetime.datetime.now(datetime.timezone.utc)
    delta = now - dt
    if delta.total_seconds() < 0:
        return FUTURE
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm" % (seconds // 60)
    if seconds < 86400:
        return "%dh" % (seconds // 3600)
    return "%dd" % (seconds // 86400)


loaded = {}
for p in glob.glob(os.path.join(CACHE, "_repos_*.json")):
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        # The record's OWN metadata (the fetch time) lives beside the
        # body, so it is read BEFORE the body is unwrapped -- the
        # body is the repository's fields and carries no fetch time.
        fetched_at = d.get("fetched_at")
        body = d.get("body", d)
        key = body.get("full_name") or body.get("repo")
        loaded[key] = (body, fetched_at)
    except Exception:
        pass

for full in sys.argv[1:]:
    entry = loaded.get(full)
    if not entry:
        print(f"{full:<50} MISS")
        continue
    d, fetched_at = entry
    lic = (d.get("license") or {}).get("spdx_id")
    age = fetched_age({"fetched_at": fetched_at})
    print(
        f"{full:<50} stars={str(d.get('stargazers_count')):<8} "
        f"push={str(d.get('pushed_at'))[:10]} lic={str(lic):<12} "
        f"arch={str(d.get('archived')):<5} lang={d.get('language')} "
        f"fetched={age}"
    )
