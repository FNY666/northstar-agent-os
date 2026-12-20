"""JWT alg none / weak check."""
def judge(alg,verified):
    if alg=="none": return "hit"
    if not verified: return "hit"
    return "miss"
