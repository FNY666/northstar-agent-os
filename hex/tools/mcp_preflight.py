#!/usr/bin/env python3
"""The decompile MCP server's PREFLIGHT: is it SERVING, or only ALIVE?

THE DEFECT THIS EXISTS TO CATCH
-------------------------------
MEASURED 2026-12-13 on this host: the decompile MCP server on
127.0.0.1:7777 had been running since **Dec 3** -- nine days -- and
during that time it answered every new session with

    HTTP 500 transport error: Already connected to a transport.
    Call close() before connecting to a new transport, or use a
    separate Protocol instance per connection.

while its `/healthz` returned `{"status":"ok"}` and its `/metrics`
reported `decompile_active_transports 1`.  The single `McpServer`
object binds one transport at a time; a leaked transport (a client
that vanished without DELETE) leaves `server._transport` set, so the
NEXT `initialize()` is refused -- **for the rest of the process's
life**.  The server's own source already carries the fix (the
`onclose` handler is installed BEFORE `server.connect()`, so the SDK's
wrapper chains to it), but the RUNNING PROCESS predated the fix.

So there were two states, and the health endpoint could only tell
them apart if it were asked the right question:

    ALIVE AND SERVING   /healthz ok AND a real initialize() succeeds
    ALIVE BUT BRICKED   /healthz ok AND every initialize() is refused

The platform has 57 registered tools, several of which speak to this
server.  A tool that reads `/healthz` would have reported the bricked
server as HEALTHY.  A preflight has to ask the question the user
actually cares about: **can a session be opened at all?**

WHY THE PREFLIGHT DOES NOT FIX IT
---------------------------------
Restarting the server is `tools/restart_decompile.sh`, and it is a
HEAVY, OUTWARD-FACING action: it kills a process that other windows'
jobs may be using.  So this tool DIAGNOSES and refuses to touch the
process.  It reports the exact remedy and leaves the decision to a
human.  A preflight that silently restarted the server would be a
preflight that could break a concurrent job.

WHY IT USES THE PLATFORM'S OWN CLIENT
--------------------------------------
The probe is the platform's OWN `tools/mcp_call.py` -- the real
client that does the real initialize handshake -- so the preflight
measures what a real job would experience, not a re-implementation of
the handshake.  A hand-rolled HTTP POST could easily get the header
set wrong and report a healthy server as broken.
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("HEX_BASE") or \
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(BASE, "tools")
MCP_CALL = os.path.join(TOOLS, "mcp_call.py")
RESTART = os.path.join(TOOLS, "restart_decompile.sh")

DEFAULT_URL = "http://127.0.0.1:7777/mcp"
DEFAULT_HEALTH = "http://127.0.0.1:7777/healthz"
DEFAULT_METRICS = "http://127.0.0.1:7777/metrics"


class PreflightError(Exception):
    """The preflight could not be performed at all."""


def health(url=DEFAULT_HEALTH, timeout=10):
    """The server's own health document, or None."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return {"_raw": raw[:400]}


def active_transports(url=DEFAULT_METRICS, timeout=10):
    """The server's own `decompile_active_transports` gauge, or None."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            text = r.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None
    for line in text.split("\n"):
        if line.startswith("decompile_active_transports"):
            try:
                return int(line.split()[-1])
            except ValueError:
                return None
    return None


def probe_session(endpoint=DEFAULT_URL, timeout=120):
    """Open a REAL session with the platform's own client.

    Returns (ok, detail).  `ok` is True only when the handshake
    succeeded AND the server's tool list came back.  The detail carries
    the server's own refusal text, because that text is the diagnosis.
    """
    if not os.path.isfile(MCP_CALL):
        raise PreflightError("the platform's MCP client is missing: %s"
                             % MCP_CALL)
    try:
        proc = subprocess.run(
            [sys.executable, MCP_CALL, endpoint, "--list"],
            capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "the initialize handshake did not finish in %ds" \
            % timeout
    except OSError as ex:
        raise PreflightError("the MCP client could not be run: %s" % ex)
    out = proc.stdout or ""
    err = proc.stderr or ""
    if proc.returncode == 0 and out.strip():
        n = None
        for line in err.split("\n"):
            if line.startswith("# ") and line.endswith(" tools"):
                try:
                    n = int(line[2:].split()[0])
                except (ValueError, IndexError):
                    n = None
        return True, ("the server opened a session and listed %s tools"
                      % (n if n is not None else "some"))
    # The refusal text is the diagnosis: take the first line that names
    # the transport error.
    for line in (err + "\n" + out).split("\n"):
        if "Already connected" in line or "transport error" in line:
            return False, line.strip()
    return False, ("the handshake failed with exit %d: %s"
                   % (proc.returncode, (err.strip() or out.strip())[:300]))


def preflight(endpoint=DEFAULT_URL, health_url=DEFAULT_HEALTH,
              metrics_url=DEFAULT_METRICS, timeout=120):
    """The whole preflight.  Returns the report dict.

    The verdict is the report's, not the exit code's:

      SERVING   the server answers a real session
      BRICKED   the server is ALIVE but refuses every session
      DOWN      the server does not answer at all
      UNKNOWN   the probe could not be performed
    """
    h = health(health_url)
    transports = active_transports(metrics_url)
    report = {
        "endpoint": endpoint,
        "health": h,
        "alive": h is not None,
        "active_transports": transports,
        "verdict": "UNKNOWN",
        "detail": "",
        "remedy": "",
    }
    if h is None:
        report["verdict"] = "DOWN"
        report["detail"] = ("the server does not answer its own health "
                            "endpoint")
        report["remedy"] = ("start it with: bash %s 7777" % RESTART)
        return report
    ok, detail = probe_session(endpoint, timeout=timeout)
    report["detail"] = detail
    if ok:
        report["verdict"] = "SERVING"
        return report
    report["verdict"] = "BRICKED"
    report["remedy"] = ("the server is alive but refuses every session; "
                        "restart it with: bash %s 7777" % RESTART)
    return report


def format_report(report):
    lines = []
    lines.append("decompile MCP server preflight")
    lines.append("  endpoint    : %s" % report["endpoint"])
    lines.append("  health      : %s"
                 % ("answers" if report["alive"] else "DOES NOT ANSWER"))
    if report["health"]:
        lines.append("  health body : %s"
                     % json.dumps(report["health"])[:200])
    lines.append("  transports  : %s"
                 % (report["active_transports"]
                    if report["active_transports"] is not None
                    else "not reported"))
    lines.append("  session     : %s" % report["detail"])
    lines.append("  VERDICT     : %s" % report["verdict"])
    if report["remedy"]:
        lines.append("  remedy      : %s" % report["remedy"])
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--health-url", default=DEFAULT_HEALTH)
    ap.add_argument("--metrics-url", default=DEFAULT_METRICS)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)
    try:
        report = preflight(args.url, args.health_url, args.metrics_url,
                            timeout=args.timeout)
    except PreflightError as ex:
        print("REFUSED: %s" % ex)
        return 2
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1)
    print(format_report(report))
    # The exit code says the preflight RAN; the verdict is the report's.
    return 0 if report["verdict"] in ("SERVING", "BRICKED", "DOWN") else 2


if __name__ == "__main__":
    sys.exit(main())
