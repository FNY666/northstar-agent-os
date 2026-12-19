"""Bounty scope gate: only authorized targets, else blocked."""
def check(target,scope):
    if target in scope: return "allow"
    if not scope: return "blocked:no_scope"
    return "blocked:out_of_scope"
