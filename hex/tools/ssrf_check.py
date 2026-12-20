"""SSRF internal metadata reachable."""
def judge(internal_reachable):
    return "hit" if internal_reachable else "miss"
