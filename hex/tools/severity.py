"""Severity from impact+exploitability; missing -> owed."""
def rate(impact,exploit):
    if impact is None or exploit is None: return "owed"
    s=impact*exploit
    if s>=16: return "critical"
    if s>=9: return "high"
    if s>=4: return "medium"
    return "low"
