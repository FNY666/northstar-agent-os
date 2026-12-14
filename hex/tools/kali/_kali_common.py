"""Hex -- Kali tool wrappers: shared helpers.

Hex (formerly the full-featured reverse-engineering platform) absorbs the
Kali toolset that was installed and functionally verified on the dorm PC's
Kali WSL on 2026-12-04 (see notes/kali-tools-integration.md and the
Kali test log C:\\kali-test.log, 211 lines).

Every wrapper in this directory follows the same contract:

  * It locates its binary with shutil.which() and fails loudly (exit 127
    with a clear message) when the binary is absent, instead of dying
    with a bare FileNotFoundError.
  * It runs the tool with the exact command template that was verified
    in the Kali functional test, captures stdout+stderr, and prints a
    short machine-checkable summary (lines starting with "KALI:").
  * It never touches a target outside 127.0.0.1 unless the caller
    explicitly passes --allow-remote.  The default is localhost-only:
    these are offensive tools and the platform's rule is to test
    against local fixtures.
  * It exits 0 when the tool ran and produced the expected evidence,
    1 when the tool ran but the evidence is missing, 2 on bad usage,
    127 when the binary is missing.

The regression cases in tests/cases/kali_tools.py exercise each wrapper
against the same local fixtures the Kali functional test used
(http.server on 8000, SQLite injection target on 8001, Basic Auth on
8002, MD5("password") = 5f4dcc3b5aa765d61d8327deb882cf99).
"""
import shutil
import subprocess
import sys


def find_binary(name):
    """Return the absolute path of a tool binary, or None."""
    return shutil.which(name)


def require_binary(name):
    """Return the binary path, or print a KALI error and exit 127."""
    path = find_binary(name)
    if not path:
        print("KALI: BINARY_MISSING %s" % name, file=sys.stderr)
        print("KALI: %s is not on PATH. Install it (Kali: apt install %s)"
              % (name, name), file=sys.stderr)
        sys.exit(127)
    return path


def run_tool(argv, timeout=300):
    """Run a tool, return (returncode, combined_output).

    stdin is /dev/null: several of these tools prompt at the end
    (nikto asks whether to submit server fingerprints to CIRT.net,
    sqlmap asks whether to exploit).  A prompt waiting on an open
    stdin hangs the wrapper forever -- in the regression run nikto
    sat for the full 600s timeout on exactly that prompt.  EOF on
    stdin makes every prompt take its default and exit.
    """
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after %ss: %s" % (timeout, " ".join(argv))
    except FileNotFoundError as ex:
        return 127, "NOT FOUND: %s (%s)" % (" ".join(argv), ex)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def is_local_target(target):
    """True if the target is a loopback address or localhost name."""
    t = (target or "").strip().lower()
    if t in ("localhost", "127.0.0.1", "::1"):
        return True
    if t.startswith("127."):
        return True
    return False


def check_local(target, allow_remote=False):
    """Refuse non-local targets unless --allow-remote was given."""
    if allow_remote:
        return
    if not is_local_target(target):
        print("KALI: REFUSED non-local target %s (pass --allow-remote "
              "to override)" % target, file=sys.stderr)
        sys.exit(2)
