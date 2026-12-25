def guard_decide(fn, payload, max_bytes=65536):
    try:
        if not isinstance(payload, (str, bytes)) or len(payload) > max_bytes:
            return "DENY"
        return "ALLOW" if fn(payload) else "DENY"
    except Exception:
        return "DENY"
