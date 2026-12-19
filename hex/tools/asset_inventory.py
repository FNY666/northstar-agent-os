"""Asset inventory dedup + scope filter."""
def build(hosts,scope):
    return sorted({h for h in hosts if h in scope})
