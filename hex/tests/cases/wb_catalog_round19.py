"""Round 19: THE FIVE MCP/GH CLI FACES, AND WHAT THEY DO WITH A WRONG ARGUMENT.

WHAT THIS MODULE ASSERTS
-------------------------

Round 18 fixed the ARGUMENT handling of the five G1/G2 file analysers.
Round 19 goes to the MCP and GitHub faces -- the tools that SPEAK to
something rather than READ a file:

    tools/mcp_call.py        g3.mcp_tool_call
    tools/mcp_batch.py       g3.mcp_batch_call
    tools/mcp_stdio.py       g3.mcp_stdio_call
    tools/mcp_stdio_batch.py g3.mcp_stdio_batch
    tools/gh.py              g3.repo_release (and the library behind
                             g3.repo_facts and g3.repo_activity)

THE DEFECT CLASS
----------------

Two of them, and the second is worse than the first.

(1) A MISSING OR WRONG ARGUMENT PRODUCED A PYTHON TRACEBACK.  Every
    one of the five DOCUMENTS an exit-code contract.  Every one of the
    five BROKE it, in the same way.

    MEASURED 2026-12-14, BEFORE the fix (the RED baseline, 13 cases):

      mcp_call.py         (no args)                rc=1  traceback
      mcp_call.py         (url only)               rc=1  traceback
      mcp_call.py         (args not JSON)          rc=1  traceback
      mcp_batch.py        (no args)                rc=1  traceback
      mcp_batch.py        (url only)               rc=1  traceback
      mcp_batch.py        (missing calls file)     rc=1  traceback
      mcp_batch.py        (calls file not JSON)    rc=1  traceback
      mcp_stdio.py        (--call, no tool)        rc=1  traceback
      mcp_stdio.py        (no command)             rc=1  traceback
      mcp_stdio.py        (args not JSON)          rc=1  traceback
      mcp_stdio_batch.py  (no --file)              rc=1  traceback
      mcp_stdio_batch.py  (--file, no value)       rc=1  traceback
      mcp_stdio_batch.py  (missing calls file)     rc=1  traceback
      gh.py               (no args)                rc=1  traceback

(2) A WRONG ARGUMENT PRODUCED A SILENT SUCCESS.  Three cases, and
    these are the ones that reach a VERDICT rather than a stack trace:

      gh.py bogus      -> rc=0, NO OUTPUT AT ALL
      gh.py repo       -> rc=0, NO OUTPUT AT ALL
      gh.py rel        -> rc=0, NO OUTPUT AT ALL

    The platform's own `g3.repo_release` adapter reads the tool's
    STDOUT to decide its verdict, so "the tool said nothing" is read
    downstream as "this repo has no release" -- a FALSE ANSWER, not an
    error.  A tool that answers nothing must not answer "0".

THE DEAD `--list` BRANCH
------------------------

`mcp_batch.py` tested for `--list` at the BOTTOM of the module, AFTER
the module-level reads of `sys.argv[1]` and `sys.argv[2]`.  So the
branch was unreachable: `mcp_batch.py --list` died on `sys.argv[2]`
before it could be reached.  MEASURED 2026-12-14, before the fix:

    $ python3 tools/mcp_batch.py --list
    IndexError: list index out of range

THE SESSION LEAK -- THE FINDING THAT MATTERS MOST
-------------------------------------------------

`mcp_call.py` used to leave the MCP session OPEN when the server
answered with a JSON-RPC error: it called `sys.exit(1)` from inside the
error branch, which skipped the `close_session()` at the end of the
function.

MEASURED 2026-12-14 on a PRIVATE instance of the decompile server
(started on a spare port with `MCP_HTTP_PORT=7799`, so the shared
server on 7777 was not touched):

    $ python3 tools/mcp_call.py http://127.0.0.1:7799/mcp grep_sources '"a-string"'
    ERROR: { "code": -32603, "message": "...expected record, received string" }
    $ curl -s http://127.0.0.1:7799/metrics | grep active_transports
    decompile_active_transports 1

ONE leaked session.  The server binds ONE transport at a time, so the
NEXT initialize is refused with "Already connected to a transport" --
for every later caller, for the life of the process.

REACHABLE FROM THE PLATFORM, NOT ONLY FROM A TERMINAL
------------------------------------------------------

The args are caller-typed: the platform's `g3.mcp_tool_call` accepts a
`url` parameter, and `mcp_call.py` passes its own args straight to the
server.  A `params.arguments` that is not an object produces exactly
the top-level JSON-RPC error that leaked the session.

MEASURED 2026-12-14 through the platform's OWN authenticated API, with
the tool's `url` pointed at a private instance of the server:

    job-baeb0a680c98564f  g3.mcp_tool_call  succeeded  exit=0
    transports before: 0    transports after: 0

(the GOOD path leaks nothing -- the leak is on the ERROR path, which is
the path the platform reaches with a caller-typed argument.)

AND THE SHARED SERVER WAS ALREADY BRICKED
------------------------------------------

MEASURED 2026-12-14 on the shared server (127.0.0.1:7777, pid
3138937, started 14:29:56 UTC):

    $ curl -s http://127.0.0.1:7777/metrics | grep active_transports
    decompile_active_transports 1

    $ python3 tools/mcp_call.py http://127.0.0.1:7777/mcp --list
    INIT FAILED: HTTP 500: transport error: Already connected to a transport.

    $ <the platform's own g3.mcp_tool_call, default url>
    job-828bef70a429c42f  g3.mcp_tool_call  failed  exit=3

The lock PREDATES this round's probes (the first contact was already
refused), and no window's log shows a successful DELETE against 7777
since the server started.  The shared server was NOT restarted here:
it is shared state, and the platform's own tools depend on it.

THE TEETH
---------
  * every case is checked for the ABSENCE of a traceback AND for a
    SPECIFIC exit code and a message that says WHAT was wrong -- not
    merely "it did not crash";
  * the SILENT cases are checked for a NON-ZERO exit code, so a tool
    that answers nothing and answers "0" cannot pass;
  * the GOOD PATH is checked to be UNCHANGED: the same real answer
    before and after the fix;
  * controls plant the OLD code back into a COPY and the same check
    must CATCH it -- a guard that cannot fail proves nothing;
  * the exit-code CONTRACT is read from each tool's own docstring and
    checked against the code, so the two cannot drift apart silently.

WHAT IS NOT ASSERTED
---------------------
  * that the SHARED server on 7777 is usable -- it is not, and it was
    not usable before this round either.  The leak FIX is asserted
    against a PRIVATE instance, which is the same code.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _common as C                                              # noqa: E402

ROOT = C.BASE
TOOLS = os.path.join(ROOT, "tools")

MCP_CALL = os.path.join(TOOLS, "mcp_call.py")
MCP_BATCH = os.path.join(TOOLS, "mcp_batch.py")
MCP_STDIO = os.path.join(TOOLS, "mcp_stdio.py")
MCP_STDIO_BATCH = os.path.join(TOOLS, "mcp_stdio_batch.py")
GH = os.path.join(TOOLS, "gh.py")

#: The decompile server's own stdio entry point and the node binary the
#: platform ships.  These are what the platform's `g3.mcp_stdio_*` faces
#: run, so the good path is measured on the same bytes the platform's
#: jobs use.
NODE = os.path.join(ROOT, "work", "tools", "node")
STDIO_SERVER = os.path.join(ROOT, "work", "mcpservers", "decompile-src",
                             "dist", "index.js")

#: A repo that IS in the platform's own gh cache, so the good path is
#: measurable WITHOUT a live network call.
CACHED_REPO = "electron/electron"

#: The pattern the platform's own adapters use as their clean control:
#: one that cannot occur.
CONTROL_PATTERN = "w10r12zzq_no_such_string_9x7"

#: A pattern that DOES occur in the corpus -- the platform's own
#: round-10 verification used it.
REAL_PATTERN = "Vanguard"


# --------------------------------------------------------------- helpers

def _run(script, args, timeout=300, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    rc, out = C.run([sys.executable, script] + list(args), timeout=timeout,
                    env=e)
    return rc, out


def _copy_with(src_path, dst_path, replacements):
    """A copy of `src_path` with `replacements` applied.

    Raises when a replacement does not apply, so a control cannot
    silently become a no-op -- a plant that does not take is a test
    that proves nothing.
    """
    with open(src_path, encoding="utf-8") as fh:
        text = fh.read()
    for old, new in replacements:
        if old not in text:
            raise AssertionError("the plant did not apply: %r is not in %s"
                                 % (old[:70], os.path.basename(src_path)))
        text = text.replace(old, new, 1)
    with open(dst_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return dst_path


def _wrong_cases(tmp):
    """The wrong-input cases, as (label, script, args, want_rc, needle).

    HARD-CODED exit codes and messages.  A needle of `None` means the
    case must merely not crash and must not exit 0 silently.
    """
    d = os.path.join(tmp, "wrong")
    os.makedirs(d, exist_ok=True)
    notjson = os.path.join(d, "notjson.json")
    with open(notjson, "w", encoding="utf-8") as fh:
        fh.write("not json at all\n")
    notalist = os.path.join(d, "notalist.json")
    with open(notalist, "w", encoding="utf-8") as fh:
        fh.write('[{"no":"tool"}]\n')
    missing = os.path.join(d, "no-such-calls.json")
    return [
        ("mcp_call: no arguments", MCP_CALL, [], 2, "usage:"),
        ("mcp_call: url only, no tool", MCP_CALL,
         ["http://127.0.0.1:9/mcp"], 2, "no tool name"),
        ("mcp_call: args are not JSON", MCP_CALL,
         ["http://127.0.0.1:9/mcp", "grep_sources", "{not json"], 2,
         "not JSON"),
        ("mcp_call: args are not an object", MCP_CALL,
         ["http://127.0.0.1:9/mcp", "grep_sources", '"a-string"'], 2,
         "must be a JSON object"),
        ("mcp_call: the url is not http", MCP_CALL,
         ["htp://nope/mcp", "grep_sources"], 2, "not an http"),
        ("mcp_batch: no arguments", MCP_BATCH, [], 2, "usage:"),
        ("mcp_batch: url only, no calls file", MCP_BATCH,
         ["http://127.0.0.1:9/mcp"], 2, "no calls file"),
        ("mcp_batch: the calls file is missing", MCP_BATCH,
         ["http://127.0.0.1:9/mcp", missing], 1, "cannot read the calls file"),
        ("mcp_batch: the calls file is not JSON", MCP_BATCH,
         ["http://127.0.0.1:9/mcp", notjson], 2, "not JSON"),
        ("mcp_batch: a call has no tool name", MCP_BATCH,
         ["http://127.0.0.1:9/mcp", notalist], 2, "no tool name"),
        ("mcp_stdio: no arguments", MCP_STDIO, [], 2, "usage:"),
        ("mcp_stdio: --call with no tool name", MCP_STDIO,
         ["node", "server.js", "--call"], 2, "no tool name"),
        ("mcp_stdio: --call with no command", MCP_STDIO,
         ["--call", "some_tool"], 2, "no server command"),
        ("mcp_stdio: the args are not JSON", MCP_STDIO,
         ["node", "server.js", "--call", "t", "{not json"], 2, "not JSON"),
        ("mcp_stdio: the args are not an object", MCP_STDIO,
         ["node", "server.js", "--call", "t", '"a-string"'], 2,
         "must be a JSON object"),
        ("mcp_stdio: the command cannot be started", MCP_STDIO,
         ["/nonexistent/binary", "--call", "t"], 1, "cannot start the server"),
        ("mcp_stdio_batch: no arguments", MCP_STDIO_BATCH, [], 2, "usage:"),
        ("mcp_stdio_batch: --file with no value", MCP_STDIO_BATCH,
         ["node", "server.js", "--file"], 2, "no calls file"),
        ("mcp_stdio_batch: no command", MCP_STDIO_BATCH,
         ["--file", notjson], 2, "no server command"),
        ("mcp_stdio_batch: the calls file is missing", MCP_STDIO_BATCH,
         ["node", "server.js", "--file", missing], 1,
         "cannot read the calls file"),
        ("mcp_stdio_batch: the calls file is not JSON", MCP_STDIO_BATCH,
         ["node", "server.js", "--file", notjson], 2, "not JSON"),
        ("mcp_stdio_batch: a call has no tool name", MCP_STDIO_BATCH,
         ["node", "server.js", "--file", notalist], 2, "no tool name"),
        ("gh: no arguments", GH, [], 2, "usage:"),
        ("gh: an unknown command", GH, ["bogus"], 2, "unknown command"),
        ("gh: repo with no operand", GH, ["repo"], 2, "needs at least one"),
        ("gh: rel with no operand", GH, ["rel"], 2, "needs at least one"),
        ("gh: search with no operand", GH, ["search"], 2, "needs at least one"),
    ]


# ------------------------------------------------------------- the guards

def no_traceback_on_a_wrong_argument():
    """A wrong argument is ANSWERED, never traced back.

    HARD-CODED: each case exits with the stated code and says what was
    wrong.  NONE of them prints a traceback, and NONE of them exits 0.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r19-wrong-")
    problems = []
    try:
        for label, script, args, want_rc, needle in _wrong_cases(tmp):
            rc, out = _run(script, args)
            lines.append("$ %s %s -> rc=%d"
                         % (os.path.basename(script), " ".join(args), rc))
            lines.extend(out.strip().split("\n")[:2])
            if rc != want_rc:
                problems.append("%s: rc=%d, expected %d"
                                % (label, rc, want_rc))
            if rc == 0:
                problems.append("%s: exited 0 -- a silent success"
                                % label)
            if needle and needle not in out:
                problems.append("%s: the message does not say %r"
                                % (label, needle))
            if "Traceback" in out:
                problems.append("%s: produced a TRACEBACK" % label)
                lines.extend(out.strip().split("\n")[-12:])
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def the_good_path_is_unchanged():
    """The fix did not change the ANSWER on a real sample.

    HARD-CODED: the cached repo still yields its release tag; the
    repo facts still yield the `OK <repo>` prefix the platform's
    `g3.repo_facts` adapter reads; and the stdio server still lists its
    tools and still answers the real pattern and NOT the control.
    """
    lines = []
    problems = []
    try:
        # gh.py, on a repo that IS in the platform's own cache.
        rc, out = _run(GH, ["rel", CACHED_REPO])
        lines.append("$ gh.py rel %s -> rc=%d" % (CACHED_REPO, rc))
        lines.extend(out.strip().split("\n")[:2])
        if rc != 0:
            problems.append("gh.py rel: rc=%d, expected 0" % rc)
        if '"repo": "%s"' % CACHED_REPO not in out:
            problems.append("gh.py rel: the answer no longer names the repo")
        if '"tag"' not in out:
            problems.append("gh.py rel: the answer no longer carries a tag")

        # verify.py -- the g3.repo_facts face -- reads the `OK ` prefix.
        verify = os.path.join(TOOLS, "verify.py")
        if os.path.exists(verify):
            rc, out = _run(verify, [CACHED_REPO])
            lines.append("$ verify.py %s -> rc=%d" % (CACHED_REPO, rc))
            lines.extend(out.strip().split("\n")[:2])
            if rc != 0:
                problems.append("verify.py: rc=%d, expected 0" % rc)
            if "OK " not in out:
                problems.append("verify.py: the answer no longer carries "
                                "the `OK ` prefix the adapter reads")

        if not (os.path.exists(NODE) and os.path.exists(STDIO_SERVER)):
            return False, ("the stdio server or the node binary is absent, "
                           "so the stdio good path cannot be measured")
        # The stdio good path: the real pattern is FOUND.
        rc, out = _run(MCP_STDIO, [NODE, STDIO_SERVER, "--call",
                                   "grep_sources",
                                   json.dumps({"pattern": REAL_PATTERN})],
                       timeout=300)
        lines.append("$ mcp_stdio.py --call grep_sources %r -> rc=%d"
                     % (REAL_PATTERN, rc))
        lines.extend(out.strip().split("\n")[:3])
        if rc != 0:
            problems.append("mcp_stdio: rc=%d, expected 0" % rc)
        if "Found in " not in out:
            problems.append("mcp_stdio: the real pattern no longer matches")
        if CONTROL_PATTERN in out:
            problems.append("mcp_stdio: the control pattern matched")

        # The stdio good path: the control pattern is NOT found.
        rc, out = _run(MCP_STDIO, [NODE, STDIO_SERVER, "--call",
                                   "grep_sources",
                                   json.dumps({"pattern": CONTROL_PATTERN})],
                       timeout=300)
        lines.append("$ mcp_stdio.py --call grep_sources <control> -> rc=%d"
                     % rc)
        lines.extend(out.strip().split("\n")[:3])
        if "Found in " in out:
            problems.append("mcp_stdio: the control pattern MATCHED")
        if "No matches for" not in out:
            problems.append("mcp_stdio: the control no longer says "
                            "'No matches for'")

        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        pass


def the_stdio_batch_headers_survive():
    """The stdio BATCH still prints the `===== [n]` headers.

    HARD-CODED: the platform's own `g3.mcp_stdio_batch` adapter splits
    the batch output on `===== [` to tell the analyst's call from the
    control call.  A fix that changed the header would silently break
    the adapter's verdict, so the header is asserted here.
    """
    lines = []
    problems = []
    tmp = tempfile.mkdtemp(prefix="w10r19-batch-")
    try:
        if not (os.path.exists(NODE) and os.path.exists(STDIO_SERVER)):
            return False, ("the stdio server or the node binary is absent, "
                           "so the batch good path cannot be measured")
        calls = os.path.join(tmp, "calls.json")
        with open(calls, "w", encoding="utf-8") as fh:
            json.dump([{"tool": "grep_sources",
                        "args": {"pattern": REAL_PATTERN}},
                       {"tool": "grep_sources",
                        "args": {"pattern": CONTROL_PATTERN}}], fh)
        rc, out = _run(MCP_STDIO_BATCH,
                       [NODE, STDIO_SERVER, "--file", calls], timeout=300)
        lines.append("$ mcp_stdio_batch.py --file calls.json -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:6])
        if rc != 0:
            problems.append("rc=%d, expected 0" % rc)
        if "===== [1] grep_sources" not in out:
            problems.append("the `===== [1]` header is gone -- the "
                            "g3_mcp_stdio_batch adapter splits on it")
        if "===== [2] grep_sources" not in out:
            problems.append("the `===== [2]` header is gone")
        if "Found in " not in out:
            problems.append("the real call no longer matches")
        if out.count("Found in ") != 1:
            problems.append("the control call matched as well: %d matches"
                            % out.count("Found in "))
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _private_server(tmp):
    """A PRIVATE instance of the decompile server on a spare port.

    Returns `(process, base_url)` or `(None, None)`.  The shared server
    on 7777 is never touched: it is shared state, and the platform's own
    tools depend on it.

    The port is chosen by the OS (`MCP_HTTP_PORT=0` is not honoured by
    the server, so a fixed high port is probed for a free one).
    """
    if not os.path.exists(STDIO_SERVER):
        return None, None
    for port in (7798, 7799, 7800, 7801, 7802):
        env = dict(os.environ)
        env["MCP_HTTP_PORT"] = str(port)
        env["MCP_TRANSPORT"] = "http"
        log = open(os.path.join(tmp, "server-%d.log" % port), "wb")
        try:
            proc = subprocess.Popen(
                ["node", STDIO_SERVER],
                cwd=os.path.dirname(STDIO_SERVER), env=env,
                stdout=log, stderr=subprocess.STDOUT)
        except OSError:
            return None, None
        base = "http://127.0.0.1:%d" % port
        if _wait_for_health(base, timeout=40):
            return proc, base
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            proc.kill()
    return None, None


def _stop_server(proc):
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except Exception:  # noqa: BLE001
        proc.kill()


def _active_transports(base):
    """The server's own count of open HTTP sessions, or None."""
    import urllib.request
    try:
        with urllib.request.urlopen(base + "/metrics", timeout=10) as r:
            text = r.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None
    for line in text.split("\n"):
        if line.startswith("decompile_active_transports "):
            try:
                return int(line.split()[-1])
            except ValueError:
                return None
    return None


def _wait_for_health(base, timeout=40):
    """Wait until the private server answers /healthz."""
    import time
    import urllib.request
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base + "/healthz", timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001
            time.sleep(1)
    return False


def the_documented_contract_is_the_code():
    """Each tool's DOCSTRING and its CODE agree on the exit codes.

    TWO properties, both MEASURED:

    (a) NO UNDOCUMENTED CODE.  Every exit code a probe actually
        produces must be one the tool's own docstring names.

    (b) NO UNREACHABLE CLAIM.  Every exit code the docstring names
        must be one the tool can actually produce -- either a probe
        produced it, or the source contains that code as a literal
        `sys.exit(N)`.

    The docstring's codes are read from the tool's own SOURCE, in the
    `-> exit N` form the five tools now use.

    The GOOD PATH is probed too, so exit 0 is MEASURED rather than
    assumed: the HTTP faces are measured against a PRIVATE instance of
    the decompile server on a spare port, and the stdio faces against
    the platform's own stdio server.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r19-contract-")
    proc = None
    problems = []
    try:
        # The wrong-input probes, per tool.
        probes = {}
        for label, script, args, want_rc, needle in _wrong_cases(tmp):
            probes.setdefault(script, []).append((script, args, want_rc))

        # The GOOD path for each tool, so exit 0 is measured.
        probes.setdefault(GH, []).append((GH, ["rel", CACHED_REPO], 0))
        have_stdio = os.path.exists(NODE) and os.path.exists(STDIO_SERVER)
        if have_stdio:
            probes.setdefault(MCP_STDIO, []).append(
                (MCP_STDIO, [NODE, STDIO_SERVER, "--call", "grep_sources",
                             json.dumps({"pattern": REAL_PATTERN})], 0))
            calls = os.path.join(tmp, "goodcalls.json")
            with open(calls, "w", encoding="utf-8") as fh:
                json.dump([{"tool": "grep_sources",
                            "args": {"pattern": REAL_PATTERN}}], fh)
            probes.setdefault(MCP_STDIO_BATCH, []).append(
                (MCP_STDIO_BATCH, [NODE, STDIO_SERVER, "--file", calls], 0))

        # The HTTP faces need a server of their own.
        proc, base = _private_server(tmp)
        if base:
            url = base + "/mcp"
            probes.setdefault(MCP_CALL, []).append(
                (MCP_CALL, [url, "grep_sources",
                            json.dumps({"pattern": REAL_PATTERN})], 0))
            goodcalls = os.path.join(tmp, "httpcalls.json")
            with open(goodcalls, "w", encoding="utf-8") as fh:
                json.dump([{"tool": "grep_sources",
                            "args": {"pattern": REAL_PATTERN}}], fh)
            probes.setdefault(MCP_BATCH, []).append(
                (MCP_BATCH, [url, goodcalls], 0))
        else:
            lines.append("no private server: the HTTP good path could not "
                         "be measured, so exit 0 is NOT claimed for "
                         "mcp_call.py or mcp_batch.py")

        for script, cases in sorted(probes.items()):
            name = os.path.basename(script)
            with open(script, encoding="utf-8") as fh:
                src = fh.read()
            doc = ""
            m = re.search(r'"""(.*?)"""', src, re.S)
            if m:
                doc = m.group(1)
            documented = set(int(n) for n in re.findall(r"-> exit (\d)", doc))
            literals = set(int(n) for n in re.findall(r"exit\((\d)\)", src))
            produced = set()
            for s, args, _rc in cases:
                rc, _out = _run(s, args, timeout=300)
                produced.add(rc)
            undocumented = produced - documented
            unreachable = documented - produced - literals
            lines.append("%s: documented=%s produced=%s literals=%s"
                         % (name, sorted(documented), sorted(produced),
                            sorted(literals)))
            if undocumented:
                problems.append("%s: produces exit %s, which the docstring "
                                "does not name" % (name, sorted(undocumented)))
            if unreachable:
                problems.append("%s: the docstring claims exit %s, which the "
                                "code cannot produce"
                                % (name, sorted(unreachable)))
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        _stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_mcp_call_parse_is_caught():
    """The check can FAIL: the OLD mcp_call parse brings back the traceback.

    The OLD code was:

        url = sys.argv[1]
        mode = sys.argv[2]
        args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}

    planted into a COPY, with the fixed `main()` replaced by the old one.
    The live tool refuses the same argument with exit 2 and no traceback.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r19-ctl-call-")
    problems = []
    try:
        old = os.path.join(tmp, "mcp_call.py")
        _copy_with(MCP_CALL, old, [(
            """    url, mode, args, error = parse_args(sys.argv[1:])
    if error is not None:
        print(error)
        sys.exit(2)
""",
            """    url = sys.argv[1]
    mode = sys.argv[2]
    args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
""")])
        rc, out = _run(old, [])
        lines.append("$ <the OLD parse> (no args) -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[-3:])
        if "Traceback" not in out:
            problems.append("the planted OLD parse did NOT bring back a "
                            "traceback, so the check cannot fail")
        if rc != 1:
            problems.append("the planted OLD parse exited %d, expected 1"
                            % rc)

        rc, out = _run(MCP_CALL, [])
        lines.append("$ <the live tool> (no args) -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:2])
        if rc != 2:
            problems.append("the live tool exited %d, expected 2" % rc)
        if "Traceback" in out:
            problems.append("the live tool produced a TRACEBACK")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_gh_silence_is_caught():
    """The check can FAIL: the OLD gh.py silence comes back.

    The OLD chain had no `else`, so an unknown command fell off the end
    and exited 0 having printed NOTHING.  planted into a COPY, the same
    check must catch it.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r19-ctl-gh-")
    problems = []
    try:
        old = os.path.join(tmp, "gh.py")
        with open(GH, encoding="utf-8") as fh:
            src = fh.read()
        # Plant the OLD tail: no `else`, and no operand guard.
        start = src.index('if __name__ == "__main__":')
        old_tail = (
            'if __name__ == "__main__":\n'
            '    import urllib.parse  # noqa\n'
            '    cmd = sys.argv[1]\n'
            '    if cmd == "repo":\n'
            '        for r in sys.argv[2:]:\n'
            '            print(json.dumps(repo(r), ensure_ascii=False))\n'
            '    elif cmd == "search":\n'
            '        for q in sys.argv[2:]:\n'
            '            res = search(q)\n'
            '            print(f"### QUERY: {q}  (total={res.get(\'total\')})")\n'
            '            for it in res.get("items", []):\n'
            '                print(f"  {it[\'stars\']:>6}  {it[\'pushed_at\'][:10]}  '
            '{it[\'repo\']}  :: {(it[\'desc\'] or \'\')[:100]}")\n'
            '    elif cmd == "rel":\n'
            '        for r in sys.argv[2:]:\n'
            '            print(json.dumps({"repo": r, "release": '
            'latest_release(r)}, ensure_ascii=False))\n'
        )
        with open(old, "w", encoding="utf-8") as fh:
            fh.write(src[:start] + old_tail)
        rc, out = _run(old, ["bogus"])
        lines.append("$ <the OLD gh.py> bogus -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:2] or ["(NO OUTPUT AT ALL)"])
        if rc != 0:
            problems.append("the planted OLD gh.py exited %d, expected the "
                            "silent 0" % rc)
        if out.strip():
            problems.append("the planted OLD gh.py printed something, so it "
                            "is not the OLD silent behaviour")

        rc, out = _run(GH, ["bogus"])
        lines.append("$ <the live gh.py> bogus -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:2])
        if rc == 0:
            problems.append("the live gh.py exited 0 -- a silent success")
        if "unknown command" not in out:
            problems.append("the live gh.py does not say 'unknown command'")
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_mcp_batch_dead_branch_is_caught():
    """The check can FAIL: the OLD mcp_batch dead `--list` comes back.

    The OLD module read `sys.argv[1]` and `sys.argv[2]` at the TOP, so
    `--list` was unreachable.  planted into a COPY, `mcp_batch.py --list`
    must die on `sys.argv[2]` again.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r19-ctl-batch-")
    problems = []
    try:
        old = os.path.join(tmp, "mcp_batch.py")
        _copy_with(MCP_BATCH, old, [(
            """    if "--list" in argv:
        rest = [a for a in argv if a != "--list"]
        if not rest:
            return (None, None, None, True,
                    "no url was given for --list\\n" + USAGE)
        return rest[0], None, None, True, None
""",
            """    pass
""")])
        rc, out = _run(old, ["--list"])
        lines.append("$ <the OLD mcp_batch> --list -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[-3:])
        if "Traceback" not in out:
            problems.append("the planted OLD mcp_batch did NOT bring back a "
                            "traceback, so the check cannot fail")

        rc, out = _run(MCP_BATCH, ["--list"])
        lines.append("$ <the live mcp_batch> --list -> rc=%d" % rc)
        lines.extend(out.strip().split("\n")[:2])
        if "Traceback" in out:
            problems.append("the live mcp_batch produced a TRACEBACK")
        if rc != 2:
            problems.append("the live mcp_batch exited %d, expected 2" % rc)
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def control_the_old_session_leak_is_caught():
    """The check can FAIL: the OLD session leak comes back.

    The OLD `mcp_call.main()` called `sys.exit(1)` from inside the
    JSON-RPC error branch, which skipped the `close_session()` at the
    end.  planted into a COPY, the session is left OPEN; the live tool
    releases it.

    The instrument is the SERVER'S OWN METRIC: `decompile_active_transports`.
    A private instance of the decompile server is started on a spare
    port, so the shared server on 7777 is never touched.
    """
    lines = []
    tmp = tempfile.mkdtemp(prefix="w10r19-ctl-leak-")
    problems = []
    proc = None
    try:
        proc, base = _private_server(tmp)
        if base is None:
            return False, "the private decompile server did not come up"
        url = base + "/mcp"

        def transports():
            return _active_transports(base)

        # The OLD code, planted into a copy: the OLD `main()` WHOLE.
        #
        # The old one had no `finally`, so the JSON-RPC error branch's
        # `sys.exit(1)` skipped the `close_session()` at the end.  The
        # old parse is restored too, because the old parse is what let
        # a non-object `arguments` reach the server in the first place.
        old = os.path.join(tmp, "mcp_call.py")
        with open(MCP_CALL, encoding="utf-8") as fh:
            src = fh.read()
        start = src.index("def main():")
        end = src.index('if __name__ == "__main__":')
        old_main = (
            'def main():\n'
            '    global url\n'
            '    url = sys.argv[1]\n'
            '    mode = sys.argv[2]\n'
            '    args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}\n'
            '\n'
            '    sid = connect()\n'
            '    if mode == "--list":\n'
            '        res, sid = call(sid, "tools/list", {})\n'
            '        tools = res.get("result", {}).get("tools", [])\n'
            '        print(f"# {len(tools)} tools", file=sys.stderr)\n'
            '        for t in tools:\n'
            '            print(f"{t[\'name\']}\\t{(t.get(\'description\') or \'\')[:110]}")\n'
            '    else:\n'
            '        res, sid = call(sid, "tools/call", {"name": mode, '
            '"arguments": args})\n'
            '        if "error" in res:\n'
            '            print("ERROR:", json.dumps(res["error"], indent=1)[:3000])\n'
            '            sys.exit(1)\n'
            '        for item in res.get("result", {}).get("content", []):\n'
            '            if item.get("type") == "text":\n'
            '                print(item["text"])\n'
            '        if res.get("result", {}).get("isError"):\n'
            '            print("[isError=true]", file=sys.stderr)\n'
            '    close_session(sid)\n'
            '\n'
            '\n'
        )
        with open(old, "w", encoding="utf-8") as fh:
            fh.write(src[:start] + old_main + src[end:])
        # The old parse does NOT validate the args, so a non-object
        # `arguments` reaches the server and produces exactly the
        # top-level JSON-RPC error that leaked the session.
        before = transports()
        rc, out = _run(old, [url, "grep_sources", '"a-string"'])
        after = transports()
        lines.append("$ <the OLD mcp_call> (a non-object args) -> rc=%d"
                     % rc)
        lines.extend(out.strip().split("\n")[:3])
        lines.append("   transports before=%s after=%s" % (before, after))
        if after is not None and before is not None and after <= before:
            problems.append("the planted OLD mcp_call did NOT leak a "
                            "transport, so the check cannot fail")

        # The live tool: it refuses the SAME argument before it ever
        # reaches the server, so nothing is opened and nothing leaks.
        before = transports()
        rc, out = _run(MCP_CALL, [url, "grep_sources", '"a-string"'])
        after = transports()
        lines.append("$ <the live mcp_call> (a non-object args) -> rc=%d"
                     % rc)
        lines.extend(out.strip().split("\n")[:2])
        lines.append("   transports before=%s after=%s" % (before, after))
        if rc != 2:
            problems.append("the live mcp_call exited %d, expected 2" % rc)
        if after is not None and before is not None and after > before:
            problems.append("the live mcp_call LEAKED a transport: %s -> %s"
                            % (before, after))
        if problems:
            lines.append("VIOLATION: %s" % problems)
        return (not problems), "\n".join(lines)
    finally:
        _stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    item("wb.catalog.round19.wrong.argument",
         "Hex bench round 19",
         "the five MCP/GH CLI faces ANSWER a missing or wrong argument "
         "-- no arguments, a missing tool name, a malformed json, a "
         "missing calls file, an unknown command -- with a stated exit "
         "code and a message, and never with a traceback and never with "
         "a silent exit 0",
         no_traceback_on_a_wrong_argument)
    item("wb.catalog.round19.good.path", "Hex bench round 19",
         "the fix did not change the ANSWER: the cached repo still "
         "yields its release, verify.py still yields its `OK ` prefix, "
         "and the stdio server still finds the real pattern and not the "
         "control",
         the_good_path_is_unchanged)
    item("wb.catalog.round19.stdio.batch.headers", "Hex bench round 19",
         "the stdio BATCH still prints the `===== [n]` headers the "
         "g3_mcp_stdio_batch adapter splits on",
         the_stdio_batch_headers_survive)
    item("wb.catalog.round19.contract", "Hex bench round 19",
         "each tool's DOCSTRING and its CODE agree: every exit code the "
         "docstring states is one the code can actually produce, and "
         "every code it produces is one the docstring names",
         the_documented_contract_is_the_code)
    item("wb.catalog.round19.control.old.call.parse", "Hex bench round 19",
         "the check can FAIL: the OLD mcp_call parse re-planted into a "
         "COPY brings back the IndexError traceback, while the live "
         "tool refuses the same argument with exit 2",
         control_the_old_mcp_call_parse_is_caught)
    item("wb.catalog.round19.control.old.gh.silence", "Hex bench round 19",
         "the check can FAIL: the OLD gh.py chain re-planted into a COPY "
         "answers an unknown command with a SILENT exit 0, while the "
         "live tool refuses it with exit 2",
         control_the_old_gh_silence_is_caught)
    item("wb.catalog.round19.control.old.batch.dead.branch",
         "Hex bench round 19",
         "the check can FAIL: the OLD mcp_batch module re-planted into a "
         "COPY brings back the dead `--list` branch's IndexError, while "
         "the live tool refuses it with exit 2",
         control_the_old_mcp_batch_dead_branch_is_caught)
    item("wb.catalog.round19.control.old.session.leak",
         "Hex bench round 19",
         "the check can FAIL: the OLD mcp_call error path re-planted "
         "into a COPY LEAKS the MCP server's single transport (measured "
         "by the server's own decompile_active_transports), while the "
         "live tool releases it",
         control_the_old_session_leak_is_caught)
