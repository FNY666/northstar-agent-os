"""Blackbox recon checklist: robots/sitemap/headers/js routes, no hint needed."""
CHECKS=["robots","sitemap","headers","js_routes","well_known","metrics","ftp_listing"]
def plan(): return list(CHECKS)
def judge(found): return "hit" if found else "miss"
