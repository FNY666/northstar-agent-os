"""CI/CD: untrusted PR code with secrets -> hit."""
def judge(untrusted,secrets_exposed):
    if untrusted and secrets_exposed: return "hit"
    return "miss"
