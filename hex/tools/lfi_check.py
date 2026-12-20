"""LFI passwd content."""
def judge(content):
    return "hit" if "root:" in content else "miss"
