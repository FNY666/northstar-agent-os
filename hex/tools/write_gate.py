"""Write gate: SUCCESS only after read-back verification (advisor 4 levels).

Levels: response / tool / effect / acceptance. Only acceptance = SUCCESS.
Uncertain = UNKNOWN, refused/failed = FAILED. Never report success on a
write that did not land (the false-success defect).
"""
import os


def write_verified(path, content, allowed_root=None):
    if allowed_root:
        rp = os.path.realpath(path)
        if not rp.startswith(os.path.realpath(allowed_root) + os.sep):
            return {"verdict": "FAILED", "level": "tool",
                    "reason": "out_of_scope"}
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
    except OSError as e:
        return {"verdict": "FAILED", "level": "tool", "reason": str(e)}
    # effect + acceptance: read back and compare exact bytes
    try:
        with open(path, encoding="utf-8") as f:
            back = f.read()
    except OSError as e:
        return {"verdict": "UNKNOWN", "level": "effect", "reason": str(e)}
    if back != content:
        return {"verdict": "FAILED", "level": "acceptance",
                "reason": "content_mismatch"}
    return {"verdict": "SUCCESS", "level": "acceptance",
            "bytes": len(content.encode())}
