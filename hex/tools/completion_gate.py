import hashlib
def pin(text): return hashlib.sha256(text.encode()).hexdigest()
def check_completion(evidence, pinned_hash, constraints):
    if pin(constraints)!=pinned_hash: return "BLOCK:constraints_tampered"
    if not evidence or not evidence.get("fresh"): return "BLOCK:no_fresh_evidence"
    return "ALLOW"
