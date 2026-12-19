"""Finding dedup by target+type+endpoint; duplicate blocked."""
def check(finding,seen):
    key=(finding.get("target"),finding.get("type"),finding.get("endpoint"))
    if key in seen: return "duplicate"
    if not all(key): return "owed:missing_fields"
    return "new"
