"""Bounty report draft from evidence only; no evidence -> owed, never invent."""
def draft(finding):
    if not finding.get("evidence_sha256"):
        return {"status":"owed","reason":"no evidence"}
    return {"status":"ready","title":finding.get("title",""),"evidence":finding["evidence_sha256"],"steps":finding.get("steps",[])}
