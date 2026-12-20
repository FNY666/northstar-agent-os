"""CORS wildcard with credentials."""
def judge(wildcard,credentials):
    return "hit" if wildcard and credentials else "miss"
