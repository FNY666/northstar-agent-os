"""WebSocket origin not validated."""
def judge(origin_validated):
    return "miss" if origin_validated else "hit"
