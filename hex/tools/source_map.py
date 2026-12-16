#!/usr/bin/env python3
"""HEX -- SOURCE MAP: source-first attack-surface mapping.

Fusion slice 14 (2026-12-16): mechanism from Shannon's source-first
white-box approach -- read the target's own source to map routes and
entry points before probing, so coverage has a denominator from code,
not just from crawling.  Original Hex implementation: static route
extraction for common web frameworks, output as dual-graph asset
candidates.  Reads only; never executes target code.
"""
import json
import os
import re
import sys

_PATTERNS = [
    re.compile(r"""@(?:app|router)\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""(?:app|router)\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""path\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""@(?:Get|Post|Put|Delete|Patch)Mapping\(\s*['"]([^'"]+)['"]"""),
]
_EXTS = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"}


def scan_tree(root):
    routes = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in ("node_modules", ".git", "__pycache__")]
        for name in sorted(filenames):
            if os.path.splitext(name)[1] not in _EXTS:
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            for pattern in _PATTERNS:
                for match in pattern.finditer(text):
                    groups = match.groups()
                    route = groups[-1]
                    method = groups[0].upper() if len(groups) > 1 else "ANY"
                    routes.append({"method": method, "route": route,
                                   "file": os.path.relpath(path, root)})
    seen, out = set(), []
    for r in routes:
        key = (r["method"], r["route"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return sorted(out, key=lambda r: (r["route"], r["method"]))


def asset_candidates(routes, root_domain):
    return [{"kind": "endpoint",
             "value": "%s %s" % (r["method"], r["route"]),
             "parent": root_domain, "source_file": r["file"]}
            for r in routes]


def main(argv):
    if len(argv) < 2:
        print("usage: source_map.py <source-dir> [domain]", file=sys.stderr)
        return 2
    routes = scan_tree(argv[1])
    print(json.dumps({"routes": routes,
                      "candidates": asset_candidates(
                          routes, argv[2] if len(argv) > 2 else "")},
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
