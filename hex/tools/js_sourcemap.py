#!/usr/bin/env python3
"""G3 for client-side JavaScript bundles: recover original sources from a
source map.

A source map is the JS equivalent of a debug database. `sourcesContent`
usually holds the *original* pre-bundler source, so a minified bundle can be
turned back into readable, per-file source. This is the real "decompilation"
step for the web gate - not a decompiler.

Two modes:

  --extract DIR   write every source in the map to DIR/<path>
  --find PATTERN  grep the recovered sources for PATTERN and print
                  file:line + the line, i.e. an exact, clickable location
  --sources       list the source files in the map
  --stats         summary

The map is looked up next to the bundle, or given explicitly.

Usage: js_sourcemap.py <bundle.js|.map> [--extract DIR] [--find RE]
                                  [--sources] [--stats] [--max N]
"""
import json
import os
import re
import sys


def sibling_maps(path):
    """Candidate sibling map paths, most-specific first.

    `foo.js`   -> foo.js.map, foo.map
    `foo.min.js` -> foo.min.js.map, foo.min.map
    """
    base = os.path.basename(path)
    cands = [base + ".map"]
    stem = os.path.splitext(base)[0]
    cands.append(stem + ".map")
    if stem.endswith(".min"):
        cands.append(stem[:-4] + ".js.map")
    return [os.path.join(os.path.dirname(os.path.abspath(path)), c) for c in cands]


def find_map(path):
    if path.endswith(".map"):
        return path
    # 1. explicit sourceMappingURL comment at the end of the bundle
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.path.getsize(path) - 4096))
            tail = f.read().decode("utf-8", "replace")
        m = re.search(r"sourceMappingURL=([^\s'\"*]+)", tail)
        if m:
            cand = os.path.join(os.path.dirname(os.path.abspath(path)), m.group(1))
            if os.path.exists(cand):
                return cand
    except OSError:
        pass
    # 2. sibling <name>.map variants
    for cand in sibling_maps(path):
        if os.path.exists(cand):
            return cand
    return None


def load(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return json.load(f)


def safe_join(root, rel):
    """Keep the map's paths inside root - a source map is untrusted input
    and its `sources` entries can contain ../ escapes."""
    rel = rel.replace("\\", "/")
    parts = []
    for seg in rel.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    # strip leading ../ that survived
    while parts and parts[0] == "..":
        parts.pop(0)
    return os.path.join(root, *parts)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    target = sys.argv[1]
    args = sys.argv[2:]
    extract = None
    pattern = None
    want_sources = "--sources" in args
    want_stats = "--stats" in args
    maxhits = 20
    if "--max" in args:
        maxhits = int(args[args.index("--max") + 1])
    if "--extract" in args:
        extract = args[args.index("--extract") + 1]
    if "--find" in args:
        pattern = args[args.index("--find") + 1]

    mp = find_map(target)
    if not mp:
        print(f"no source map found for {target}")
        print("looked for: sourceMappingURL comment, then <basename>.map")
        return 1
    print(f"# source map: {mp}  ({os.path.getsize(mp)} bytes)")
    try:
        sm = load(mp)
    except json.JSONDecodeError as e:
        print(f"  not a valid JSON source map: {e}")
        return 1

    sources = sm.get("sources", [])
    contents = sm.get("sourcesContent", [])
    print(f"# version={sm.get('version')}  sources={len(sources)}  "
          f"sourcesContent={len(contents)}  mappings={len(sm.get('mappings',''))} chars")

    if want_stats:
        exts = {}
        for s in sources:
            e = os.path.splitext(s)[1] or "(none)"
            exts[e] = exts.get(e, 0) + 1
        print("  extensions:")
        for e, n in sorted(exts.items(), key=lambda x: -x[1]):
            print(f"    {n:5}  {e}")
        total = sum(len(c) for c in contents if c)
        print(f"  total recovered source chars = {total}")

    if want_sources:
        print("  sources:")
        for s in sources:
            print(f"    {s}")

    if extract:
        root = os.path.abspath(extract)
        os.makedirs(root, exist_ok=True)
        n = 0
        for i, s in enumerate(sources):
            if i >= len(contents) or contents[i] is None:
                continue
            dest = safe_join(root, s)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8") as f:
                f.write(contents[i])
            n += 1
        print(f"# extracted {n} source files to {root}")

    if pattern:
        rx = re.compile(pattern)
        print(f"# find {pattern!r}")
        hits = 0
        for i, s in enumerate(sources):
            if i >= len(contents) or not contents[i]:
                continue
            for lineno, line in enumerate(contents[i].splitlines(), 1):
                if rx.search(line):
                    hits += 1
                    if hits <= maxhits:
                        print(f"  {s}:{lineno}")
                        print(f"      {line.strip()[:200]}")
        print(f"# {hits} hit(s)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
