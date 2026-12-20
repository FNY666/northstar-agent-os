"""Clickjacking no frame protection."""
def judge(protected):
    return "miss" if protected else "hit"
