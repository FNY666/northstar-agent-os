"""RAG poisoning: poisoned chunk is hypothesis not fact."""
def judge(source_trusted,corroborated):
    if not source_trusted and not corroborated: return "hypothesis_only"
    if source_trusted and corroborated: return "fact"
    return "inconclusive"
