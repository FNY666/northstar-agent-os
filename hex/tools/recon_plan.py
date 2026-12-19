"""Recon plan from scope only; empty scope -> owed."""
def plan(scope):
    if not scope: return {"status":"owed","steps":[]}
    return {"status":"ready","steps":[f"dns:{s}" for s in sorted(scope)]+[f"http:{s}" for s in sorted(scope)]}
