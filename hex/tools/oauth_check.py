"""OAuth redirect/state check."""
def judge(redirect_allowed,state_ok):
    if not redirect_allowed: return "hit"
    if not state_ok: return "hit"
    return "miss"
