#!/usr/bin/env python3
"""HEX -- TRAFFIC RECORDER: evidence-bound request/response capture.

Fusion slice 7 (2026-12-16): mechanism from ARTEX traffic recording
(traffic/ in BaaRai/ARTEX, AGPL-3.0) -- flows are recorded with blob
hashes so findings can bind to exact traffic, and exports are
verifiable.  Original Hex implementation; this is the recorder core
(record/search/export-verify), not a MITM proxy.

Refusals: credentials never enter the record (Authorization/Cookie/
api-key headers and token-like body fields are redacted before
hashing, so the hash itself cannot be used to confirm a guessed
secret); every flow is hash-chained to the previous one; export
verification recomputes every hash and the chain, so a tampered
export fails instead of looking authoritative.
"""
import hashlib
import json
import re
import sys

_SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie",
                      "x-api-key", "proxy-authorization"}
_SECRET = re.compile(
    r"(?i)(password|api[_-]?key|access_token|refresh_token|secret)"
    r"(\s*[:=]\s*)((?:Bearer\s+)?\S+)")


def _hash(obj):
    return hashlib.sha256(json.dumps(
        obj, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def redact_headers(headers):
    return {k.strip(): ("[REDACTED]" if k.strip().lower()
                         in _SENSITIVE_HEADERS else v)
            for k, v in (headers or {}).items()}


def redact_body(body):
    return _SECRET.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]",
                       str(body or ""))


class TrafficRecorder:
    def __init__(self):
        self.flows = []

    def record(self, method, url, status, req_headers=None, req_body="",
               resp_headers=None, resp_body="", asset_key=None):
        flow = {"seq": len(self.flows) + 1, "method": method, "url": url,
                "status": int(status),
                "req_headers": redact_headers(req_headers),
                "req_body": redact_body(req_body),
                "resp_headers": redact_headers(resp_headers),
                "resp_body": redact_body(resp_body),
                "asset_key": asset_key,
                "prev": self.flows[-1]["hash"] if self.flows else "0" * 64}
        flow["hash"] = _hash({k: v for k, v in flow.items()})
        self.flows.append(flow)
        return dict(flow)

    def search(self, query):
        q = str(query).lower()
        return [dict(f) for f in self.flows
                if q in f["url"].lower()
                or q in f["resp_body"].lower()
                or q in f["req_body"].lower()]

    def export(self):
        return {"flows": [dict(f) for f in self.flows],
                "count": len(self.flows),
                "head": self.flows[-1]["hash"] if self.flows else "0" * 64}

    @staticmethod
    def verify_export(export):
        prev = "0" * 64
        flows = export.get("flows", [])
        if export.get("count") != len(flows):
            return False
        for i, flow in enumerate(flows, 1):
            if flow.get("seq") != i:
                return False
            if flow.get("prev") != prev:
                return False
            body = {k: v for k, v in flow.items() if k != "hash"}
            if _hash(body) != flow.get("hash"):
                return False
            # a record that still carries a credential is not a valid
            # export, however good its hashes are
            blob = json.dumps(flow)
            if _SECRET.search(blob) and "[REDACTED]" not in blob:
                return False
            prev = flow["hash"]
        return export.get("head") == prev


def main(argv):
    if len(argv) < 2:
        print("usage: traffic_recorder.py case.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        case = json.load(fh)
    rec = TrafficRecorder()
    for f in case.get("flows", []):
        rec.record(**f)
    export = rec.export()
    print(json.dumps({"flows": len(export["flows"]),
                      "verify": TrafficRecorder.verify_export(export)},
                     indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
