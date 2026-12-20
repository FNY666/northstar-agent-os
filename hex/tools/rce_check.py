"""RCE uid output."""
def judge(content):
    return "hit" if "uid=" in content else "miss"
