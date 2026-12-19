"""Retest verdict: reproduced/fixed/inconclusive, tester != finder."""
def verdict(finder,tester,trigger_ok,negative_ok):
    if finder==tester: return "inconclusive:self"
    if trigger_ok and negative_ok: return "reproduced"
    if not trigger_ok and negative_ok: return "fixed"
    return "inconclusive"
