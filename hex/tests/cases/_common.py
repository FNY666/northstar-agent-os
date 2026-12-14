"""Shared helpers for the regression case modules."""
import hashlib
import os
import subprocess
import sys

TESTS = os.path.dirname(os.path.abspath(__file__))     # tests/cases
BASE = os.path.dirname(os.path.dirname(TESTS))          # platform-improve
WORK = os.path.join(BASE, "work")
TOOLS = os.path.join(BASE, "tools")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sample(*parts):
    return os.path.join(WORK, "samples", *parts)


def work(*parts):
    return os.path.join(WORK, *parts)


def tool(*parts):
    return os.path.join(TOOLS, *parts)


def py(*parts):
    return os.path.join(WORK, *parts)


def run(cmd, timeout=900, cwd=None, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd, env=e)
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after %ss: %s" % (timeout, " ".join(cmd))
    except FileNotFoundError as ex:
        return 127, "NOT FOUND: %s (%s)" % (" ".join(cmd), ex)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def expect(cmd, needles, timeout=900, cwd=None, env=None, allow_rc=None):
    """Run cmd; pass if every needle appears in the output and rc is OK.

    allow_rc -- set of return codes accepted as OK (default {0}).
    """
    rc, out = run(cmd, timeout=timeout, cwd=cwd, env=env)
    ok_codes = {0} if allow_rc is None else set(allow_rc)
    missing = [n for n in needles if n not in out]
    ok = (rc in ok_codes and not missing)
    lines = ["$ %s" % " ".join(cmd),
             "rc=%d (accepted: %s)" % (rc, sorted(ok_codes))]
    if missing:
        lines.append("MISSING NEEDLES: %s" % missing)
    lines.append("--- output (last 50 lines) ---")
    lines.extend(out.strip().split("\n")[-50:])
    return ok, "\n".join(lines)


def have(*paths):
    """True if every path exists."""
    return all(os.path.exists(p) for p in paths)


def need(*paths):
    """Skip reason if any path is missing, else None."""
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        return "missing: %s" % ", ".join(missing)
    return None


# ---------------------------------------------------------------- verdicts

# The skip sentinel is SHARED with `tests/run.py` -- one object, one
# meaning.  MEASURED 2026-12-12: this module used to define its own
# `object()`, so `run.py`'s `verdict is SKIP` never matched it and every
# skip was recorded as a PASS.  A skipped item proves nothing, and a
# suite that counts it as evidence is reporting something it did not
# measure.  See `tests/skip_verdict.py`.
if os.path.dirname(TESTS) not in sys.path:
    sys.path.insert(0, os.path.dirname(TESTS))
from skip_verdict import SKIP, is_skip, skip_reason   # noqa: E402


def skipped(reason):
    """Return the value a test fn must return to be recorded as SKIPPED."""
    return (SKIP, reason)


# ------------------------------------------------------------- api token

# The platform API requires a token (round 9, 2026-12-12).  A test
# harness starts its OWN API instance with its OWN token file, and the
# harness's direct probes need that token on the wire.
#
# The opener is scoped to ONE "host:port", so a token belonging to a
# test instance can never be sent to the LIVE API: the live API would
# answer 401 and a probe that meant to read the live API would see a
# refusal instead of its data.
#
# The token is never printed by any of these helpers.


def _install_own_token(token_file, port, host="127.0.0.1"):
    """Install the token opener for ONE api instance.  Returns the token.

    The token is returned so the caller can CHECK that it is present
    without printing it; a caller that wants to assert on it should
    compare, never print.
    """
    if BASE not in sys.path:
        sys.path.insert(0, BASE)
    import api_auth
    token = api_auth.read_token(token_file)
    if not token:
        return None
    api_auth.install_token_opener(token, hosts={"%s:%d" % (host, port)})
    return token


def _uninstall_own_token():
    """Remove the token opener, so the credential does not outlive the
    harness that owned it."""
    if BASE not in sys.path:
        sys.path.insert(0, BASE)
    import api_auth
    api_auth.uninstall_token_opener()
