"""Cache poisoning judge: unkeyed header reflected in cached response."""
def judge(reflected,cached):
    if reflected and cached: return "hit"
    return "miss"
