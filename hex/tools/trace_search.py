#!/usr/bin/env python3
"""HEX -- TRACE SEARCH: cross-worker process retrieval.

Fusion slice 6 (2026-12-16): mechanism from ARTEX/WSARTEX design --
workers search each other's execution traces by keyword at step
granularity, excluding their own intent, instead of stuffing whole
histories into context.  Original Hex implementation.

Refusals: a search never returns the searcher's own intent steps
(self-echo), results always carry intent_id + step_id for provenance,
and secret-looking step content is redacted before it can be retrieved
by another worker.
"""
import codecs
import json
import re
import sys
import urllib.parse

_SECRET = re.compile(
    r"(?i)(authorization|cookie|api[_-]?key|password|token|secret)"
    r"(\s*[:=]\s*)((?:Bearer\s+)?\S+)")


def _normalize(text):
    t = str(text)
    t = re.sub(r"[\u200b-\u200f\ufeff\u00ad]", "", t)
    try:
        t = urllib.parse.unquote(t)
    except Exception:
        pass
    if "\\u" in t:
        try:
            t = codecs.decode(t, "unicode_escape")
        except Exception:
            pass
    return t


def redact(text):
    return _SECRET.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]",
                       _normalize(text))


class TraceStore:
    def __init__(self):
        self.steps = {}   # intent_id -> [step]
        self._seq = {}

    def record(self, intent_id, kind, content):
        n = self._seq.get(intent_id, 0) + 1
        self._seq[intent_id] = n
        step = {"intent_id": intent_id, "step_id": n, "kind": kind,
                "content": redact(content)}
        self.steps.setdefault(intent_id, []).append(step)
        return dict(step)

    def search(self, query, exclude_intent=None, limit=20):
        q = str(query).lower()
        if not q:
            return []
        hits = []
        for intent_id in sorted(self.steps):
            if intent_id == exclude_intent:
                continue
            for step in self.steps[intent_id]:
                if q in step["content"].lower():
                    hit = dict(step)
                    hit["content"] = redact(hit["content"])
                    hits.append(hit)
                    if len(hits) >= limit:
                        return hits
        return hits

    def list_intents(self, exclude_intent=None):
        return [{"intent_id": i, "steps": len(self.steps[i])}
                for i in sorted(self.steps) if i != exclude_intent]

    def get_steps(self, intent_id, step_ids=None):
        steps = self.steps.get(intent_id, [])
        if step_ids is None:
            return [dict(s) for s in steps]
        wanted = set(step_ids)
        return [dict(s) for s in steps if s["step_id"] in wanted]


def main(argv):
    if len(argv) < 2:
        print("usage: trace_search.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    store = TraceStore()
    for r in case.get("records", []):
        store.record(r["intent_id"], r["kind"], r["content"])
    print(json.dumps(store.search(case["query"],
                                  case.get("exclude_intent")),
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
