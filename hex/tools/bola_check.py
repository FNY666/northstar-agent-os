"""BOLA judge: other user resource accessible -> hit."""
def judge(owner,requester,status):
    if owner!=requester and status==200: return "hit"
    if status in (403,404): return "miss"
    return "inconclusive"
