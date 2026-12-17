"""HEX -- SPA ENUM teeth (slice 45)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

import spa_enum as se  # noqa: E402


def spa_teeth():
    js = 'fetch("/api/user/cart"); x="/api/products"; y="/api/admin/config"'
    apis = se.enum_apis(js)
    ok = "/api/admin/config" in apis and "/api/products" in apis
    ok = ok and apis[0] in ("/api/admin/config", "/api/user/cart")
    ok = ok and len(se.probe_plan(js)) == 3
    return ok, "spa enum ok"


def register(item):
    item("hex.spa.enum.teeth", "HEX spa enum",
         "SPA JS API enumeration ranked probe plan", spa_teeth)
