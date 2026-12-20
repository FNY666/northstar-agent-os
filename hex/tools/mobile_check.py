"""Mobile: hardcoded secret / insecure storage."""
def judge(hardcoded_secret,insecure_storage):
    if hardcoded_secret or insecure_storage: return "hit"
    return "miss"
