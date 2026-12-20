"""CSRF token missing on state change."""
def judge(token_required):
    return "miss" if token_required else "hit"
