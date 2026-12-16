"""HEX -- TRACE SEARCH + TRAFFIC RECORDER + GRAPH VIEW teeth.

Fusion slices 6-8 (2026-12-16): cross-worker trace retrieval excludes
the searcher's own intent and redacts secrets; traffic flows are
credential-redacted before hashing and exports verify by recomputation;
star-map HTML escapes hostile labels and is deterministic.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import dual_graph as dg        # noqa: E402
import graph_view as gv        # noqa: E402
import trace_search as ts      # noqa: E402
import traffic_recorder as tr  # noqa: E402


def trace_search_teeth():
    store = ts.TraceStore()
    store.record("intent-a", "tool", "nmap found port 443 open")
    store.record("intent-a", "tool", "Authorization: Bearer abc123secret")
    store.record("intent-b", "tool", "curl port 443 banner nginx")
    hits = store.search("443", exclude_intent="intent-b")
    ok = len(hits) == 1 and hits[0]["intent_id"] == "intent-a"
    ok = ok and hits[0]["step_id"] == 1
    secret_hits = store.search("abc123secret")
    ok = ok and secret_hits == []
    redacted = store.get_steps("intent-a", [2])[0]["content"]
    ok = ok and "[REDACTED]" in redacted and "abc123" not in redacted
    store.record("intent-c", "tool", "password%3Dhunter2 encoded")
    ok = ok and store.search("hunter2") == []
    ok = ok and store.list_intents("intent-a") == [
        {"intent_id": "intent-b", "steps": 1}]
    return ok, "hits=%d redacted=%s" % (len(hits), "[REDACTED]" in redacted)


def traffic_recorder_teeth():
    rec = tr.TrafficRecorder()
    rec.record("GET", "https://example.com/login", 200,
               req_headers={"Authorization": "Bearer topsecret",
                            "Accept": "text/html"},
               resp_body="welcome password=hunter2")
    rec.record("POST", "https://example.com/api", 403,
               req_body="api_key=xyz789", resp_body="denied")
    export = rec.export()
    blob = str(export)
    ok = "topsecret" not in blob and "hunter2" not in blob
    ok = ok and "xyz789" not in blob and "[REDACTED]" in blob
    ok = ok and tr.TrafficRecorder.verify_export(export)
    # tamper: change a status, chain verification must fail
    export["flows"][0]["status"] = 500
    ok = ok and not tr.TrafficRecorder.verify_export(export)
    ok = ok and len(rec.search("login")) == 1
    # pojia: truncated export fails on count mismatch
    exp2 = rec.export()
    exp2["flows"] = exp2["flows"][:1]
    ok = ok and not tr.TrafficRecorder.verify_export(exp2)
    return ok, "flows=%d" % len(rec.flows)


def graph_view_teeth():
    g = dg.DualGraph()
    root = g.add_asset("root_domain", "example.com")
    evil = g.add_asset("endpoint", "/<script>alert(1)</script>", root)
    g.add_node("g1", "goal", "done", settled_rounds=9)
    g.add_node("find1", "finding", "done", evidence="d" * 64,
               settled_rounds=9)
    g.add_node("f1", "fact", "done", settled_rounds=9)
    g.add_edge("g1", "spawns", "f1")
    g.add_edge("f1", "proves", "find1")
    g.anchor("find1", evil)
    g.anchor("f1", evil)
    page = gv.render_html(g)
    ok = "<svg" in page and page.count("<circle") == 5
    ok = ok and "<script>alert" not in page
    ok = ok and "&lt;script&gt;" in page
    ok = ok and gv.render_html(g) == page  # deterministic
    return ok, "circles=%d escaped=%s" % (page.count("<circle"),
                                          "&lt;script&gt;" in page)


def register(item):
    item("hex.trace.search.teeth",
         "HEX trace search",
         "cross-worker search excludes own intent, carries provenance, "
         "secrets redacted before retrieval",
         trace_search_teeth)
    item("hex.traffic.recorder.teeth",
         "HEX traffic recorder",
         "credentials redacted before hashing, hash-chained flows, "
         "tampered export fails verification",
         traffic_recorder_teeth)
    item("hex.graph.view.teeth",
         "HEX graph view",
         "star-map SVG renders assets and exploration nodes, hostile "
         "labels escaped, layout deterministic",
         graph_view_teeth)
