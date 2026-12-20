"""Auth bypass token issued without valid creds."""
def judge(token_issued):
    return "hit" if token_issued else "miss"
