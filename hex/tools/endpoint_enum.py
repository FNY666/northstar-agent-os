"""Endpoint enum from JS routes dedup."""
def extract(routes):
    return sorted({r for r in routes if r.startswith("/api") or r.startswith("/rest")})
