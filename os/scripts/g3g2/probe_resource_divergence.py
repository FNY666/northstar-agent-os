#!/usr/bin/env python3
"""Probe: what exactly the G3 (t34) model writes on RESOURCE_STALE_TOKEN, and what G2 writes (nothing)."""
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "t34"))
import t34  # noqa: E402

os.makedirs("/var/tmp/g3g2x", exist_ok=True)
d = tempfile.mkdtemp(prefix="probe_", dir="/var/tmp/g3g2x")
info = t34.bootstrap(d)
store, wit, res = info["store"], info["witness"], info["resource"]
t34.Controller(store, res, wit, 1).issue("W1", "E1", "H1")
res.fence(5)  # a newer owner fences the resource; this controller's store still says gen 1

def dump(name, table):
    c = sqlite3.connect(os.path.join(d, name))
    rows = c.execute(f"SELECT * FROM {table}").fetchall()
    c.close()
    return rows

before = {t: dump("store.db", t) for t in ("warrants", "effects")}
arr_before = len(dump("resource.db", "arrivals"))
try:
    out = t34.Controller(store, res, wit, 1).run("W1", "E1", "H1")
    print("t34 run() returned (no exception):", out)
except t34.Reject as r:
    print("t34 run() raised Reject:", r.code)
print("warrants before:", before["warrants"])
print("warrants after: ", dump("store.db", "warrants"))
print("effects before: ", before["effects"])
print("effects after:  ", dump("store.db", "effects"))
print("resource arrivals before/after:", arr_before, len(dump("resource.db", "arrivals")))
print("resource arrivals rows:", dump("resource.db", "arrivals"))
