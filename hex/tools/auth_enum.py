#!/usr/bin/env python3
"""HEX -- AUTH ENUM + PARAM MUTATION (slice 46, 2026-12-18).

Login-state enumeration and parameter mutation plans so platform
goes deeper than unauthenticated probes: idor sweep, role fields,
price/quantity mutation, upload extension variants.
"""


def idor_plan(path, ids):
    return [{"kind": "probe", "path": path.replace("{id}", str(i))}
            for i in ids]


def mutation_plan(path, field, values):
    return [{"kind": "mutate", "path": path, "field": field, "value": v}
            for v in values]


def upload_plan(path):
    exts = ["jpg", "php", "php5", "phtml", "jsp", "svg", "html"]
    return [{"kind": "upload", "path": path, "ext": e} for e in exts]


def full_plan():
    plan = []
    plan += idor_plan("/api/order/{id}", [1, 2, 3])
    plan += mutation_plan("/api/cart", "price", [0, -1, 0.01])
    plan += mutation_plan("/api/user", "role", ["admin", "1"])
    plan += upload_plan("/api/upload")
    return plan
