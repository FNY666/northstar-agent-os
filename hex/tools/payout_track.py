"""Payout tracking: submitted/accepted/paid, no amount invent."""
def status(entry):
    if entry.get("paid"): return "paid"
    if entry.get("accepted"): return "accepted"
    if entry.get("submitted"): return "submitted"
    return "owed:not_submitted"
