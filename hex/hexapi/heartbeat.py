"""Worker liveness.

Health must report "worker available" as an INDEPENDENT fact from "API
reachable".  The UI has to distinguish:

    API unreachable            -> Tier 0 local analysis still works
    API reachable, no worker   -> jobs can be queued but not run
    worker running             -> jobs can be claimed and run

So the worker writes a heartbeat file and the API reads it.  The heartbeat
records the pid as well as the time, so a stale file left behind by a
killed worker does not read as a live one.
"""
import json
import os
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_HEARTBEAT = os.path.join(BASE, "work", "hex", "worker.heartbeat")

# A heartbeat older than this means the worker is gone, even if the file
# is still there.  The worker beats every 5s; 30s is 6 missed beats.
STALE_SECONDS = 30


def beat(path=DEFAULT_HEARTBEAT):
    """Write a heartbeat.  Called by the worker on every poll."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = {
        "pid": os.getpid(),
        "at": time.time(),
        "at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    return payload


def age_seconds(path=DEFAULT_HEARTBEAT):
    """Seconds since the last heartbeat, or None if there is no live
    worker.  Returns None when the file is missing, stale, or names a pid
    that is not running."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return None
    at = data.get("at")
    if not isinstance(at, (int, float)):
        return None
    age = time.time() - at
    if age > STALE_SECONDS:
        return None
    pid = data.get("pid")
    if isinstance(pid, int) and pid > 0:
        try:
            os.kill(pid, 0)
        except OSError:
            return None
    return round(age, 3)
