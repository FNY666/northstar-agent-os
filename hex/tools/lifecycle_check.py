def judge(state, alive):
    return "hit" if state=="running" and not alive else "miss"
