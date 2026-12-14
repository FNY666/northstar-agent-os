"""v13.7 / v13.8 -- the sample library and the gap-tracking loop.

v13.7: the sample library must be MACHINE-READABLE and GENERATED, not
hand-written.  The generator is `work/build_sample_library.py`; the output
is `data/samples.json`.  The `--check` mode is what makes it a regression:
it fails when the library has drifted from the notes.

v13.8: the self-improvement loop.  A gap is only closed by a measured
capability plus a test.  The loop's job is to make the *remaining* gaps
visible and ranked, so the next capability is chosen by measurement rather
than by taste.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, work

LIBRARY = os.path.join(BASE, "data", "samples.json")
BUILDER = work("build_sample_library.py")
NOTES = os.path.join(BASE, "notes", "sample-inventory-and-authorization.md")

ALLOWED_BASES = {
    "OPEN-SOURCE-RELEASE", "FDROID-OFFICIAL", "LOCAL-INSTALL", "OWN-BUILD",
}


def register(item):
    item("v13.sample.library.exists", "v13.7 sample library",
         "data/samples.json exists and is valid JSON",
         library_exists)
    item("v13.sample.library.current", "v13.7 sample library",
         "the generated library still matches the notes (--check passes)",
         library_current)
    item("v13.sample.library.auth", "v13.7 sample library",
         "every library entry carries an allowed authorization basis",
         library_auth)
    item("v13.sample.library.hashes", "v13.7 sample library",
         "every library entry's sha256 matches the file on disk",
         library_hashes)
    item("v13.sample.library.unique.ids", "v13.7 sample library",
         "every library entry has a UNIQUE id and no empty identity field",
         library_unique_ids)


# The fields that make an entry USABLE: without one of them the entry
# cannot be looked up, re-verified, or authorization-checked.
REQUIRED_FIELDS = ("id", "path", "file", "sha256", "size", "kind",
                    "source", "basis", "project")


def library_unique_ids():
    """A duplicate id makes one sample unaddressable; an empty field
    makes it unverifiable."""
    d = _lib()
    if d is None:
        return False, "library missing"
    samples = d.get("samples", [])
    seen = {}
    dupes = []
    for s in samples:
        sid = s.get("id")
        if not sid:
            continue
        if sid in seen:
            dupes.append("%s (also %s)" % (sid, seen[sid].get("file")))
        else:
            seen[sid] = s
    empty = []
    for s in samples:
        for k in REQUIRED_FIELDS:
            if not s.get(k):
                empty.append("%s: %s is empty" % (s.get("id"), k))
    lines = ["entries: %d" % len(samples),
             "distinct ids: %d" % len(seen),
             "duplicate ids: %d" % len(dupes),
             "empty required fields: %d" % len(empty)]
    lines.extend(dupes[:20])
    lines.extend(empty[:20])
    ok = not dupes and not empty
    if not ok:
        lines.append("VIOLATION: an entry with a duplicate id cannot be "
                     "addressed, and an entry with an empty field cannot "
                     "be re-verified")
    return ok, "\n".join(lines)


def _lib():
    if not os.path.exists(LIBRARY):
        return None
    try:
        return json.load(open(LIBRARY))
    except ValueError:
        return None


def library_exists():
    d = _lib()
    if d is None:
        return False, "missing or invalid: %s" % LIBRARY
    lines = ["library: %s" % LIBRARY, "count: %s" % d.get("count"),
             "generated: %s" % d.get("generated"),
             "source: %s" % d.get("source")]
    ok = d.get("count", 0) >= 20 and len(d.get("samples", [])) == d.get("count")
    lines.append("count matches the array length: %s" % ok)
    return ok, "\n".join(lines)


def library_current():
    if not os.path.exists(BUILDER):
        return False, "missing %s" % BUILDER
    rc, out = run([sys.executable, BUILDER, "--check"], timeout=600)
    lines = ["$ python3 build_sample_library.py --check", "rc=%d" % rc] + \
        out.strip().split("\n")[:30]
    return (rc == 0), "\n".join(lines)


def library_auth():
    d = _lib()
    if d is None:
        return False, "library missing"
    bad = []
    for s in d.get("samples", []):
        if s.get("basis") not in ALLOWED_BASES:
            bad.append("%s -> %r" % (s.get("file"), s.get("basis")))
    lines = ["entries: %d" % len(d.get("samples", [])),
             "entries with a disallowed basis: %d" % len(bad)]
    lines.extend(bad[:20])
    # The verdict MUST be a bool.
    #
    # MEASURED 2026-12-12: this returned `(not bad and d.get("samples"))`
    # -- and `d.get("samples")` is the LIST of entries, so the verdict
    # was a non-empty LIST, not a bool.  It was harmless while the
    # library was EMPTY (an empty list is falsy, so the item failed),
    # and it became a real failure when another window added entries:
    # the harness now rejects a verdict that is neither a skip nor a
    # (bool, str) pair, so the item FAILs on the shape of its own
    # answer rather than on the library's authorization bases -- and
    # the detail it prints is a 28-entry dump instead of the two
    # lines it is meant to print.
    #
    # The check itself is unchanged: every entry's basis must be
    # allowed, and the library must not be empty.
    samples = d.get("samples") or []
    return (not bad and bool(samples)), "\n".join(lines)


def library_hashes():
    d = _lib()
    if d is None:
        return False, "library missing"
    import hashlib
    checked = 0
    bad = []
    missing = []
    for s in d.get("samples", []):
        rel = s.get("path")
        if not rel:
            missing.append(s.get("file"))
            continue
        p = os.path.join(BASE, rel)
        if not os.path.exists(p):
            missing.append("%s (%s)" % (s.get("file"), rel))
            continue
        digest = s.get("sha256")
        if not digest:
            continue
        checked += 1
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != digest:
            bad.append("%s: library %s actual %s" % (s.get("file"), digest,
                                                      h.hexdigest()))
    lines = ["hashes checked: %d   path missing: %d   mismatched: %d"
             % (checked, len(missing), len(bad))]
    lines.extend(missing[:15])
    lines.extend(bad[:15])
    if bad:
        lines.append("VIOLATION: the library's hash does not match the file")
        return False, "\n".join(lines)
    return (checked > 0), "\n".join(lines)
